//! HTTP/1.1 keep-alive client for the on-device XCLoomDeviceRunner and XCLoomHotAgent.

use super::wireframe::{is_secure_masked_blank_png, render_wireframe_png};
use super::{
    DeviceActRequest, DeviceActResponse, DeviceReloadDylibResponse, DeviceReloadResourcesResponse,
    DeviceScreenshot, RunnerStatus,
};
use crate::tree::{
    format_compact_tree, invalidate_tree_cache, load_tree_cache, parse_ax_json_to_snapshot,
    resolve_selector_point, save_tree_cache, UiTreeSnapshot,
};
use anyhow::{bail, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct RawHttpResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// One HTTP request as written to the socket.
struct OutgoingRequest<'a> {
    host_hdr: &'a str,
    method: &'a str,
    path: &'a str,
    content_type: &'a str,
    headers: &'a [(&'a str, &'a str)],
    body: Option<&'a [u8]>,
}

/// Where a request failed: before any of its bytes were written, or after.
#[derive(Debug)]
enum SendFailure {
    Unsent(anyhow::Error),
    Sent(anyhow::Error),
}

impl SendFailure {
    fn at(written: usize, err: anyhow::Error) -> Self {
        if written == 0 {
            Self::Unsent(err)
        } else {
            Self::Sent(err)
        }
    }
}

/// `write_all` that counts the bytes it got into the socket.
fn write_counting(stream: &mut TcpStream, buf: &[u8], written: &mut usize) -> std::io::Result<()> {
    let mut rest = buf;
    while !rest.is_empty() {
        match stream.write(rest) {
            Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero)),
            Ok(n) => {
                *written += n;
                rest = &rest[n..];
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A pooled connection can carry the next request only when the peer has not closed it and has
/// not sent anything unasked (`peek` would return EOF or stray bytes).
fn pooled_connection_is_open(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut probe = [0u8; 1];
    let open = matches!(stream.peek(&mut probe), Err(e) if e.kind() == ErrorKind::WouldBlock);
    stream.set_nonblocking(false).is_ok() && open
}

/// Persistent HTTP/1.1 keep-alive client over USB/tunnel (`127.0.0.1:<port>`) compatible with
/// both `XCLoomDeviceRunner` (`POST /xcloom/act` single-roundtrip `< 25ms`) and stock `WebDriverAgent`!
/// Pure Rust `std::net::TcpStream` (`TCP_NODELAY`) — zero async runtime nesting issues, works on Linux & macOS!
pub struct DeviceRunnerClient {
    host: String,
    port: u16,
    timeout: Duration,
    auth_token: Option<String>,
    /// `Host` header value when it differs from `host:port`, e.g. a usbmux-forwarded local
    /// port whose agent on the device only accepts `127.0.0.1:<device port>`.
    host_header: Option<String>,
    conn: Mutex<Option<TcpStream>>,
    session_id: Mutex<Option<String>>,
    reuse_count: AtomicU64,
    /// The device kill ledger and the device's identifier: an app launch through the runner
    /// (`XCUIApplication.launch()`) ends a running instance first, and is recorded there.
    kill_ledger: Option<(std::path::PathBuf, String)>,
}

fn sanitize_runner_token(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

impl DeviceRunnerClient {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let env_token = std::env::var("XCLOOM_RUNNER_TOKEN")
            .ok()
            .and_then(|s| sanitize_runner_token(&s));
        Self {
            host: host.into(),
            port,
            timeout: Duration::from_secs(10),
            auth_token: env_token,
            host_header: None,
            conn: Mutex::new(None),
            session_id: Mutex::new(None),
            reuse_count: AtomicU64::new(0),
            kill_ledger: None,
        }
    }

    pub fn localhost(port: u16) -> Self {
        Self::new("127.0.0.1", port)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let raw = token.into();
        self.auth_token = sanitize_runner_token(&raw);
        self
    }

    /// Sends `Host: <value>` instead of `host:port`. Use it when the client reaches the device
    /// through a forwarded local port: the runner and agent accept only the loopback address and
    /// port they listen on.
    pub fn with_host_header(mut self, value: impl Into<String>) -> Self {
        let v: String = value.into();
        self.host_header = (!v.trim().is_empty()).then(|| v.trim().to_string());
        self
    }

    /// Record each app launch in the device kill ledger at `path` for device `udid` (empty when
    /// the device is not known).
    pub fn with_kill_ledger(
        mut self,
        path: impl Into<std::path::PathBuf>,
        udid: impl Into<String>,
    ) -> Self {
        self.kill_ledger = Some((path.into(), udid.into()));
        self
    }

    pub fn target_cache_key(&self) -> String {
        format!("device-{}-{}", self.host, self.port)
    }

    pub fn connection_reuse_count(&self) -> u64 {
        self.reuse_count.load(Ordering::Relaxed)
    }

    fn connect_fresh(&self) -> Result<TcpStream> {
        let addr_str = format!("{}:{}", self.host, self.port);
        let addr: SocketAddr = addr_str
            .to_socket_addrs()
            .with_context(|| format!("resolving {addr_str}"))?
            .next()
            .ok_or_else(|| anyhow::anyhow!("no socket address for {addr_str}"))?;
        let s = TcpStream::connect_timeout(&addr, self.timeout)
            .with_context(|| format!("connecting to DeviceRunner at {addr}"))?;
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(self.timeout));
        let _ = s.set_write_timeout(Some(self.timeout));
        Ok(s)
    }

    /// Writes one request and reads its reply. The error says whether any request byte reached
    /// the socket, which decides whether the request may be sent again.
    fn send_on_stream(
        stream: &mut TcpStream,
        req: &OutgoingRequest<'_>,
    ) -> std::result::Result<(RawHttpResponse, bool), SendFailure> {
        let body_bytes = req.body.unwrap_or(&[]);
        let mut req_head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nAccept: application/json\r\n",
            req.method, req.path, req.host_hdr
        );
        for &(hk, hv) in req.headers {
            req_head.push_str(&format!("{hk}: {hv}\r\n"));
        }
        if !body_bytes.is_empty() || req.method == "POST" {
            req_head.push_str(&format!(
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                req.content_type,
                body_bytes.len()
            ));
        }
        req_head.push_str("\r\n");

        let mut written = 0usize;
        if body_bytes.len() <= 65_536 {
            let mut req_packet = Vec::with_capacity(req_head.len() + body_bytes.len());
            req_packet.extend_from_slice(req_head.as_bytes());
            req_packet.extend_from_slice(body_bytes);
            write_counting(stream, &req_packet, &mut written)
        } else {
            write_counting(stream, req_head.as_bytes(), &mut written)
                .and_then(|()| write_counting(stream, body_bytes, &mut written))
        }
        .and_then(|()| stream.flush())
        .map_err(|e| SendFailure::at(written, anyhow::Error::new(e)))?;

        // From here on the device may have received the whole request.
        Self::read_response(stream).map_err(SendFailure::Sent)
    }

    fn read_response(stream: &mut TcpStream) -> Result<(RawHttpResponse, bool)> {
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        if read_line_capped(&mut reader, &mut line)? == 0 {
            bail!("connection closed before the reply");
        }
        let status_line = String::from_utf8_lossy(&line).into_owned();
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line: {}", status_line.trim()))?;

        let mut headers = HashMap::new();
        let mut section = FieldSection::new("header");
        while section.next_line(&mut reader, &mut line)? {
            if let Some((k, v)) = String::from_utf8_lossy(&line).split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let peer_close = headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));

        const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
        let resp_body = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            read_chunked_body(&mut reader, MAX_HTTP_BODY_BYTES)?
        } else if let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            if cl > MAX_HTTP_BODY_BYTES {
                bail!("DeviceRunner Content-Length ({cl} bytes) exceeds 64 MiB limit");
            }
            let mut buf = vec![0u8; cl];
            if cl > 0 {
                reader.read_exact(&mut buf)?;
            }
            buf
        } else if status_code == 204 || status_code == 304 {
            Vec::new()
        } else {
            let mut buf = Vec::new();
            reader
                .take(MAX_HTTP_BODY_BYTES as u64)
                .read_to_end(&mut buf)?;
            buf
        };

        Ok((
            RawHttpResponse {
                status_code,
                headers,
                body: resp_body,
            },
            !peer_close,
        ))
    }

    /// Sends one request, reusing the pooled keep-alive connection when it is still open.
    ///
    /// A request is sent again on a fresh connection only when it is safe: no byte of it was
    /// written yet, or it is a `GET`/`HEAD`. A `POST` whose bytes reached the socket is never
    /// repeated, because the device may already have tapped, typed or loaded a patch.
    fn request_bytes(
        &self,
        method: &str,
        path: &str,
        content_type: &str,
        extra_headers: &[(&str, &str)],
        payload: Option<&[u8]>,
    ) -> Result<RawHttpResponse> {
        let host_hdr = self
            .host_header
            .clone()
            .unwrap_or_else(|| format!("{}:{}", self.host, self.port));
        let bearer_value = self.auth_token.as_ref().map(|tok| format!("Bearer {tok}"));
        let mut merged_headers: Vec<(&str, &str)> =
            Vec::with_capacity(extra_headers.len() + usize::from(self.auth_token.is_some()) * 2);
        if let (Some(tok), Some(bearer)) = (&self.auth_token, &bearer_value) {
            if !extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            {
                merged_headers.push(("Authorization", bearer.as_str()));
            }
            if !extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-xcloom-token"))
            {
                merged_headers.push(("X-XCLoom-Token", tok.as_str()));
            }
        }
        merged_headers.extend_from_slice(extra_headers);
        let req = OutgoingRequest {
            host_hdr: &host_hdr,
            method,
            path,
            content_type,
            headers: &merged_headers,
            body: payload,
        };
        let repeatable = matches!(method, "GET" | "HEAD");

        let pooled = self.conn.lock().unwrap().take();
        if let Some(mut existing) = pooled.filter(pooled_connection_is_open) {
            match Self::send_on_stream(&mut existing, &req) {
                Ok((resp, can_keep)) => {
                    self.reuse_count.fetch_add(1, Ordering::Relaxed);
                    if can_keep {
                        *self.conn.lock().unwrap() = Some(existing);
                    }
                    return Ok(resp);
                }
                Err(SendFailure::Unsent(_)) => {}
                Err(SendFailure::Sent(_)) if repeatable => {}
                Err(SendFailure::Sent(e)) => {
                    return Err(e.context(format!(
                        "{method} {path} reached the device runner but the connection failed before \
                         its reply; it was not sent again because the device may have performed it"
                    )));
                }
            }
        }

        let mut fresh = self.connect_fresh()?;
        let (resp, can_keep) = Self::send_on_stream(&mut fresh, &req).map_err(|f| match f {
            SendFailure::Unsent(e) => e.context(format!("sending {method} {path}")),
            SendFailure::Sent(e) => {
                e.context(format!("{method} {path}: no reply from the device runner"))
            }
        })?;
        if can_keep {
            *self.conn.lock().unwrap() = Some(fresh);
        }
        Ok(resp)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&Value>,
    ) -> Result<RawHttpResponse> {
        let payload = match json_body {
            Some(v) => Some(serde_json::to_vec(v)?),
            None => None,
        };
        self.request_bytes(method, path, "application/json", &[], payload.as_deref())
    }

    /// Stream a CMS-signed `patch_<gen>.dylib` over the persistent Keep-Alive HTTP/1.1 connection
    /// (`POST /reload_dylib?gen=<gen>`) into `NSTemporaryDirectory()/patch_<gen>.dylib` on the device,
    /// invoking `dlopen(..., RTLD_NOW)` on the main thread and returning exact rebound Swift/ObjC counts!
    pub fn push_and_reload_dylib(
        &self,
        generation: u64,
        signed_dylib_bytes: &[u8],
    ) -> Result<DeviceReloadDylibResponse> {
        if signed_dylib_bytes.len() < 32 {
            bail!(
                "signed_dylib_bytes is too small ({} bytes) to be a valid Mach-O dylib",
                signed_dylib_bytes.len()
            );
        }
        let magic = u32::from_be_bytes(signed_dylib_bytes[0..4].try_into().unwrap());
        if !matches!(magic, 0xcffa_edfe | 0xfeed_facf | 0xcafe_babe | 0xbeba_feca) {
            bail!("signed_dylib_bytes does not start with a 64-bit or Universal Mach-O header (magic=0x{magic:08x})");
        }

        let generation = generation.max(1);
        let gen_hdr = generation.to_string();
        let path = format!("/reload_dylib?gen={generation}");
        let t0 = Instant::now();
        let resp = self.request_bytes(
            "POST",
            &path,
            "application/octet-stream",
            &[("X-XCLoom-Generation", &gen_hdr)],
            Some(signed_dylib_bytes),
        )?;
        let push_reload_ms = t0.elapsed().as_secs_f64() * 1000.0;

        if resp.status_code >= 300 {
            let err_txt = serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .or_else(|| v.get("detail"))
                        .and_then(|s| s.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| String::from_utf8_lossy(&resp.body).trim().to_string());
            bail!(
                "DeviceRunner /reload_dylib failed (HTTP {}): {}",
                resp.status_code,
                err_txt
            );
        }

        let v: Value =
            serde_json::from_slice(&resp.body).context("decoding /reload_dylib JSON response")?;
        let ok = runner_reply_ok(&v, "/reload_dylib")?;
        if !ok {
            let detail = v["error"]
                .as_str()
                .or_else(|| v["detail"].as_str())
                .unwrap_or("dlopen failed");
            bail!("DeviceRunner /reload_dylib rejected patch_{generation}.dylib: {detail}");
        }
        invalidate_tree_cache(&self.target_cache_key());

        Ok(DeviceReloadDylibResponse {
            ok,
            generation: v["generation"].as_u64().unwrap_or(generation),
            loaded_path: v["loaded_path"].as_str().unwrap_or("").to_string(),
            dlopen_ms: v["dlopen_ms"].as_f64().unwrap_or(0.0),
            push_reload_ms,
            rebound_swift: v["rebound_swift"].as_u64().unwrap_or(0) as usize,
            rebound_objc: v["rebound_objc"].as_u64().unwrap_or(0) as usize,
            detail: v["detail"]
                .as_str()
                .unwrap_or("reloaded signed dylib on main thread")
                .to_string(),
        })
    }

    /// Stream an `XCLRP1` incremental resource-patch wire bundle over Keep-Alive HTTP/1.1
    /// (`POST /reload_resources`) into `XCLoomResourceRouter`, returning exact apply status.
    pub fn push_and_reload_resources(
        &self,
        bundle_bytes: &[u8],
    ) -> Result<DeviceReloadResourcesResponse> {
        if !xcloom_core::edge_tunnel::is_resource_patch_bytes(bundle_bytes) {
            bail!(
                "resource patch payload ({} bytes) does not start with XCLRP1 magic header",
                bundle_bytes.len()
            );
        }
        let t0 = Instant::now();
        let resp = self.request_bytes(
            "POST",
            "/reload_resources",
            "application/octet-stream",
            &[],
            Some(bundle_bytes),
        )?;
        let push_reload_ms = t0.elapsed().as_secs_f64() * 1000.0;

        if resp.status_code >= 300 {
            let parsed = serde_json::from_slice::<Value>(&resp.body).ok();
            let err_kind = parsed
                .as_ref()
                .and_then(|v| v.get("error_kind").and_then(|s| s.as_str()))
                .unwrap_or("rejected");
            let err_txt = parsed
                .as_ref()
                .and_then(|v| {
                    v.get("error")
                        .or_else(|| v.get("detail"))
                        .and_then(|s| s.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| String::from_utf8_lossy(&resp.body).trim().to_string());
            bail!(
                "DeviceRunner /reload_resources failed (HTTP {}, {}): {}",
                resp.status_code,
                err_kind,
                err_txt
            );
        }

        let v: Value = serde_json::from_slice(&resp.body)
            .context("decoding /reload_resources JSON response")?;
        let ok = runner_reply_ok(&v, "/reload_resources")?;
        if !ok {
            let err_kind = v["error_kind"].as_str().unwrap_or("rejected");
            let detail = v["error"]
                .as_str()
                .or_else(|| v["detail"].as_str())
                .unwrap_or("resource reload rejected");
            bail!("DeviceRunner /reload_resources rejected bundle ({err_kind}): {detail}");
        }
        invalidate_tree_cache(&self.target_cache_key());

        Ok(DeviceReloadResourcesResponse {
            ok,
            generation: v["generation"].as_u64().unwrap_or(0),
            active_layers: v["active_layers"].as_u64().unwrap_or(0) as usize,
            updated_assets: v["updated_assets"].as_u64().unwrap_or(0) as usize,
            updated_localized: v["updated_localized"].as_u64().unwrap_or(0) as usize,
            tombstones: v["tombstones"].as_u64().unwrap_or(0) as usize,
            apply_ms: v["apply_ms"].as_f64().unwrap_or(0.0),
            push_reload_ms,
            persisted: v["persisted"].as_bool().unwrap_or(false),
            store_gen_id: v["store_gen_id"].as_u64(),
            resource_object_sha: v["resource_object_sha"].as_str().map(str::to_string),
            pid: v["pid"].as_i64(),
        })
    }

    /// Reset active resource overlays back to Gen 0 via `POST /reload_resources` (`{"reset":true}`).
    pub fn reset_resources(&self) -> Result<()> {
        let resp = self.request("POST", "/reload_resources", Some(&json!({"reset": true})))?;
        if resp.status_code >= 300 {
            bail!(
                "DeviceRunner /reload_resources reset failed (HTTP {}): {}",
                resp.status_code,
                String::from_utf8_lossy(&resp.body).trim()
            );
        }
        let v: Value = serde_json::from_slice(&resp.body)
            .context("decoding /reload_resources reset JSON response")?;
        if !runner_reply_ok(&v, "/reload_resources")? {
            bail!("DeviceRunner /reload_resources reset returned ok=false");
        }
        if v["persisted_clear"].as_bool() != Some(true) {
            bail!("DeviceRunner /reload_resources reset did not confirm persisted_clear=true: {v}");
        }
        invalidate_tree_cache(&self.target_cache_key());
        Ok(())
    }

    fn ensure_wda_session(&self) -> Result<String> {
        if let Some(existing) = self.session_id.lock().unwrap().clone() {
            return Ok(existing);
        }
        let st = self.status()?;
        if let Some(sid) = st.session_id.filter(|s| !s.is_empty()) {
            *self.session_id.lock().unwrap() = Some(sid.clone());
            return Ok(sid);
        }
        let resp = self.request("POST", "/session", Some(&json!({"capabilities": {}})))?;
        if resp.status_code >= 400 {
            bail!(
                "creating WDA session failed (HTTP {}): {}",
                resp.status_code,
                String::from_utf8_lossy(&resp.body)
            );
        }
        let v: Value = serde_json::from_slice(&resp.body)?;
        let sid = v["sessionId"]
            .as_str()
            .or_else(|| v.pointer("/value/sessionId").and_then(|s| s.as_str()))
            .unwrap_or("default")
            .to_string();
        *self.session_id.lock().unwrap() = Some(sid.clone());
        Ok(sid)
    }

    pub fn status(&self) -> Result<RunnerStatus> {
        let resp = self.request("GET", "/status", None)?;
        if resp.status_code >= 400 {
            bail!("DeviceRunner /status returned HTTP {}", resp.status_code);
        }
        let v: Value = serde_json::from_slice(&resp.body)?;
        let val = v.get("value").unwrap_or(&v);
        let session_id = v["sessionId"]
            .as_str()
            .or_else(|| val["sessionId"].as_str())
            .map(|s| s.to_string());
        if let Some(ref sid) = session_id {
            *self.session_id.lock().unwrap() = Some(sid.clone());
        }
        let runner_kind = val["runner"]
            .as_str()
            .unwrap_or(if val.get("xcloomPipelined").is_some() {
                "xcloom-device-runner"
            } else {
                "wda"
            })
            .to_string();
        let active_bundle_id = val["activeBundleId"]
            .as_str()
            .or_else(|| val["active_bundle_id"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        Ok(RunnerStatus {
            // A runner that does not report `ready` has not said it can take commands.
            ready: val["ready"].as_bool().unwrap_or(false),
            os_name: val
                .pointer("/os/name")
                .and_then(|s| s.as_str())
                .unwrap_or("iOS")
                .to_string(),
            os_version: val
                .pointer("/os/version")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string(),
            runner_kind,
            session_id,
            active_bundle_id,
        })
    }

    /// Ensure the runner is targeting `bundle_id` instead of SpringBoard.
    ///
    /// Checks `GET /status` first: if the runner already reports `activeBundleId == bundle_id`,
    /// returns `Ok(false)` without relaunching the app or invalidating the `@eN` tree cache.
    /// Otherwise invokes [`Self::launch_app`] (`POST /wda/apps/launch`) and returns `Ok(true)`.
    pub fn ensure_app_attached(&self, bundle_id: &str) -> Result<bool> {
        let bid = bundle_id.trim();
        if bid.is_empty() {
            bail!("bundle_id must not be empty");
        }
        if let Ok(st) = self.status()
            && st.active_bundle_id.as_deref() == Some(bid)
        {
            return Ok(false);
        }
        self.launch_app(bid, &[])?;
        Ok(true)
    }

    /// `POST /wda/apps/launch`. The runner calls `XCUIApplication.launch()`, which terminates a
    /// running instance of the app first; whether one runs is not checked, so every launch is
    /// recorded in the kill ledger before the request is sent (while the runner blocks waiting
    /// for the relaunched app to settle, the new process may already be reporting the end of the
    /// previous one).
    pub fn launch_app(&self, bundle_id: &str, arguments: &[String]) -> Result<String> {
        if let Some((path, udid)) = &self.kill_ledger
            && !bundle_id.trim().is_empty()
        {
            xcloom_core::device_kill_ledger::record_or_warn(
                path,
                udid,
                bundle_id,
                xcloom_core::device_kill_ledger::now_ms(),
            );
        }
        self.launch_app_unrecorded(bundle_id, arguments)
    }

    fn launch_app_unrecorded(&self, bundle_id: &str, arguments: &[String]) -> Result<String> {
        let body = json!({
            "bundleId": bundle_id,
            "arguments": arguments,
        });
        let r1 = self.request("POST", "/wda/apps/launch", Some(&body))?;
        if r1.status_code < 300 {
            invalidate_tree_cache(&self.target_cache_key());
            return Ok(format!("launched {bundle_id} via DeviceRunner"));
        }
        if matches!(r1.status_code, 401 | 403 | 413) {
            bail!(
                "DeviceRunner /wda/apps/launch failed (HTTP {}): {}",
                r1.status_code,
                String::from_utf8_lossy(&r1.body).trim()
            );
        }
        let sid = self.ensure_wda_session()?;
        let r2 = self.request(
            "POST",
            &format!("/session/{sid}/wda/apps/launch"),
            Some(&body),
        )?;
        if r2.status_code >= 300 {
            bail!(
                "WDA /wda/apps/launch failed (HTTP {}): {}",
                r2.status_code,
                String::from_utf8_lossy(&r2.body)
            );
        }
        invalidate_tree_cache(&self.target_cache_key());
        Ok(format!("launched {bundle_id} in WDA session {sid}"))
    }

    pub fn tap(&self, x: f64, y: f64) -> Result<()> {
        let body = json!({"x": x, "y": y});
        let r1 = self.request("POST", "/wda/tap", Some(&body))?;
        if r1.status_code < 300 {
            invalidate_tree_cache(&self.target_cache_key());
            return Ok(());
        }
        if matches!(r1.status_code, 401 | 403 | 413) {
            bail!(
                "DeviceRunner /wda/tap failed (HTTP {}): {}",
                r1.status_code,
                String::from_utf8_lossy(&r1.body).trim()
            );
        }
        let sid = self.ensure_wda_session()?;
        let r2 = self.request("POST", &format!("/session/{sid}/wda/tap/0"), Some(&body))?;
        if r2.status_code >= 300 {
            bail!(
                "WDA tap failed (HTTP {}): {}",
                r2.status_code,
                String::from_utf8_lossy(&r2.body)
            );
        }
        invalidate_tree_cache(&self.target_cache_key());
        Ok(())
    }

    pub fn drag(
        &self,
        from_x: f64,
        from_y: f64,
        to_x: f64,
        to_y: f64,
        duration_secs: f64,
    ) -> Result<()> {
        let body = json!({
            "fromX": from_x,
            "fromY": from_y,
            "toX": to_x,
            "toY": to_y,
            "duration": duration_secs.clamp(0.05, 10.0),
        });
        let r1 = self.request("POST", "/wda/dragfromtoforduration", Some(&body))?;
        if r1.status_code < 300 {
            invalidate_tree_cache(&self.target_cache_key());
            return Ok(());
        }
        if matches!(r1.status_code, 401 | 403 | 413) {
            bail!(
                "DeviceRunner /wda/dragfromtoforduration failed (HTTP {}): {}",
                r1.status_code,
                String::from_utf8_lossy(&r1.body).trim()
            );
        }
        let sid = self.ensure_wda_session()?;
        let r2 = self.request(
            "POST",
            &format!("/session/{sid}/wda/dragfromtoforduration"),
            Some(&body),
        )?;
        if r2.status_code >= 300 {
            bail!(
                "WDA drag failed (HTTP {}): {}",
                r2.status_code,
                String::from_utf8_lossy(&r2.body)
            );
        }
        invalidate_tree_cache(&self.target_cache_key());
        Ok(())
    }

    pub fn send_keys(&self, text: &str) -> Result<()> {
        let chars: Vec<String> = text.chars().map(|c| c.to_string()).collect();
        let body = json!({"value": chars});
        let r1 = self.request("POST", "/wda/keys", Some(&body))?;
        if r1.status_code < 300 {
            invalidate_tree_cache(&self.target_cache_key());
            return Ok(());
        }
        if matches!(r1.status_code, 401 | 403 | 413) {
            bail!(
                "DeviceRunner /wda/keys failed (HTTP {}): {}",
                r1.status_code,
                String::from_utf8_lossy(&r1.body).trim()
            );
        }
        let sid = self.ensure_wda_session()?;
        let r2 = self.request("POST", &format!("/session/{sid}/wda/keys"), Some(&body))?;
        if r2.status_code >= 300 {
            bail!(
                "WDA keys failed (HTTP {}): {}",
                r2.status_code,
                String::from_utf8_lossy(&r2.body)
            );
        }
        invalidate_tree_cache(&self.target_cache_key());
        Ok(())
    }

    pub fn source_tree(&self) -> Result<UiTreeSnapshot> {
        let resp = self.request("GET", "/source?format=json", None)?;
        if resp.status_code >= 400 {
            bail!(
                "DeviceRunner /source?format=json failed (HTTP {}): {}",
                resp.status_code,
                String::from_utf8_lossy(&resp.body)
            );
        }
        let key = self.target_cache_key();
        let raw_str = String::from_utf8_lossy(&resp.body);
        // Handle WDA returning JSON-encoded string inside `"value": "{...}"`
        let parsed = if let Ok(v) = serde_json::from_str::<Value>(&raw_str) {
            if let Some(inner_s) = v.get("value").and_then(|x| x.as_str()) {
                parse_ax_json_to_snapshot(&key, inner_s)?
            } else {
                parse_ax_json_to_snapshot(&key, &raw_str)?
            }
        } else {
            parse_ax_json_to_snapshot(&key, &raw_str)?
        };
        let _ = save_tree_cache(&parsed);
        Ok(parsed)
    }

    /// Capture a PNG screenshot from `/screenshot`, automatically synthesizing a crisp pure-Rust
    /// semantic Wireframe PNG whenever iOS blocks screen capture on password / Apple Pay / DRM sheets!
    pub fn screenshot(&self) -> Result<DeviceScreenshot> {
        let resp = self.request("GET", "/screenshot", None)?;
        if matches!(resp.status_code, 401 | 403) {
            bail!(
                "DeviceRunner /screenshot unauthorized (HTTP {}): {}",
                resp.status_code,
                String::from_utf8_lossy(&resp.body).trim()
            );
        }
        let mut blocked_reason: Option<String> = None;

        if resp.status_code < 300 && !resp.body.is_empty() {
            if resp
                .headers
                .get("content-type")
                .is_some_and(|ct| ct.contains("image/png"))
            {
                if !is_secure_masked_blank_png(&resp.body) {
                    return Ok(DeviceScreenshot {
                        png_bytes: resp.body,
                        is_wireframe_fallback: false,
                        fallback_reason: None,
                        tree: None,
                    });
                }
                blocked_reason = Some("iOS returned masked all-black secure framebuffer".into());
            } else if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
                if let Some(b64) = v.get("value").and_then(|x| x.as_str()) {
                    let clean_b64: String =
                        b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                    if let Ok(png) = base64::engine::general_purpose::STANDARD.decode(&clean_b64) {
                        if png.len() >= 64 && !is_secure_masked_blank_png(&png) {
                            return Ok(DeviceScreenshot {
                                png_bytes: png,
                                is_wireframe_fallback: false,
                                fallback_reason: None,
                                tree: None,
                            });
                        }
                        blocked_reason =
                            Some("iOS masked secure screen (password / Apple Pay sheet)".into());
                    }
                } else if let Some(err_msg) = v
                    .pointer("/value/message")
                    .or_else(|| v.get("error"))
                    .and_then(|s| s.as_str())
                {
                    blocked_reason = Some(format!("iOS blocked screenshot: {err_msg}"));
                }
            }
        } else {
            blocked_reason = Some(format!(
                "iOS blocked /screenshot (HTTP {} — secure input / Apple Pay protection)",
                resp.status_code
            ));
        }

        let snap = self.source_tree()?;
        let wireframe_png = render_wireframe_png(&snap)?;
        Ok(DeviceScreenshot {
            png_bytes: wireframe_png,
            is_wireframe_fallback: true,
            fallback_reason: blocked_reason,
            tree: Some(snap),
        })
    }

    /// Single-roundtrip pipelined `POST /xcloom/act`: performs tap/swipe/type and returns the
    /// compact `@eN` tree in one request, falling back to WebDriverAgent endpoints when
    /// `/xcloom/act` answers 404. `layout_ms`, `phys_footprint_bytes` and `fps` are copied from
    /// the reply only when the endpoint measured them (the in-app hot agent does; the XCTest
    /// runner does not).
    pub fn act(&self, req: &DeviceActRequest) -> Result<DeviceActResponse> {
        let t0 = Instant::now();
        let key = self.target_cache_key();

        let mut resolved_x = req.x;
        let mut resolved_y = req.y;
        if (resolved_x.is_none() || resolved_y.is_none())
            && let Some(ref sel) = req.target
        {
            let cached = load_tree_cache(&key).ok();
            if let Ok(((px, py), _)) = resolve_selector_point(sel, cached.as_ref()) {
                resolved_x = Some(px);
                resolved_y = Some(py);
            } else if cached.is_none()
                && let Ok(fresh_tree) = self.source_tree()
                && let Ok(((px, py), _)) = resolve_selector_point(sel, Some(&fresh_tree))
            {
                resolved_x = Some(px);
                resolved_y = Some(py);
            }
        }

        let payload = json!({
            "op": req.op,
            "target": req.target,
            "x": resolved_x,
            "y": resolved_y,
            "toX": req.to_x,
            "toY": req.to_y,
            "duration": req.duration_secs.unwrap_or(0.35),
            "text": req.text,
            "button": req.button,
            "returnTree": req.return_tree,
            "includeScreenshot": req.include_screenshot,
        });

        let fast_resp = self.request("POST", "/xcloom/act", Some(&payload))?;
        if fast_resp.status_code < 300 {
            let v: Value = serde_json::from_slice(&fast_resp.body)?;
            let roundtrip_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let layout_ms = v["layout_ms"].as_f64();
            let phys_footprint_bytes = v["phys_footprint_bytes"].as_u64();
            let fps = v["fps"].as_f64();

            let mut tree_opt = None;
            let mut compact_opt = None;
            if let Some(tree_val) = v.get("tree").filter(|t| !t.is_null()) {
                let raw_tree = serde_json::to_string(tree_val)?;
                let snap = parse_ax_json_to_snapshot(&key, &raw_tree)?;
                let _ = save_tree_cache(&snap);
                compact_opt = Some(format_compact_tree(&snap));
                tree_opt = Some(snap);
            } else {
                invalidate_tree_cache(&key);
            }

            let raw_shot_b64 = v["screenshot_png_base64"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string());
            let mut shot_b64 = None;
            let mut is_wf = v["is_wireframe_fallback"].as_bool().unwrap_or(false);

            if req.include_screenshot {
                if let Some(ref b64) = raw_shot_b64 {
                    let clean: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                    if let Ok(png) = base64::engine::general_purpose::STANDARD.decode(&clean) {
                        if png.len() >= 64 && !is_secure_masked_blank_png(&png) {
                            shot_b64 = Some(clean);
                        } else {
                            // iOS returned a masked all-black secure framebuffer -> synthesize wireframe!
                            let snap_for_wf = match tree_opt {
                                Some(ref s) => Some(s.clone()),
                                None => self.source_tree().ok(),
                            };
                            if let Some(ref snap) = snap_for_wf {
                                let wf = render_wireframe_png(snap)?;
                                shot_b64 =
                                    Some(base64::engine::general_purpose::STANDARD.encode(wf));
                                is_wf = true;
                            }
                        }
                    }
                }
                if shot_b64.is_none() {
                    if let Ok(shot) = self.screenshot() {
                        is_wf = shot.is_wireframe_fallback;
                        shot_b64 =
                            Some(base64::engine::general_purpose::STANDARD.encode(&shot.png_bytes));
                    } else if let Some(ref snap) = tree_opt {
                        let wf = render_wireframe_png(snap)?;
                        shot_b64 = Some(base64::engine::general_purpose::STANDARD.encode(wf));
                        is_wf = true;
                    }
                }
            } else {
                shot_b64 = raw_shot_b64;
            }

            let ok = runner_reply_ok(&v, "/xcloom/act")?;
            if !ok {
                bail!("{}", runner_rejection_message(&v, &req.op));
            }
            return Ok(DeviceActResponse {
                ok,
                op: req.op.clone(),
                detail: v["detail"]
                    .as_str()
                    .unwrap_or("executed via pipelined /xcloom/act")
                    .to_string(),
                roundtrip_ms,
                layout_ms,
                phys_footprint_bytes,
                fps,
                used_pipelined_endpoint: true,
                tree: tree_opt,
                compact_tree: compact_opt,
                screenshot_png_base64: shot_b64,
                is_wireframe_fallback: is_wf,
            });
        }

        // A runner that implements /xcloom/act but rejected the action (e.g. `target_not_found`)
        // answers 404 with `"ok": false`; that is a failed action, not a missing endpoint.
        if let Ok(v) = serde_json::from_slice::<Value>(&fast_resp.body)
            && v.get("ok").and_then(Value::as_bool) == Some(false)
        {
            bail!(
                "{} (HTTP {})",
                runner_rejection_message(&v, &req.op),
                fast_resp.status_code
            );
        }
        if fast_resp.status_code != 404 && fast_resp.status_code != 405 {
            bail!(
                "XCLoomDeviceRunner /xcloom/act failed (HTTP {}): {}",
                fast_resp.status_code,
                String::from_utf8_lossy(&fast_resp.body)
            );
        }

        // Seamless fallback for vanilla WebDriverAgent over the same keep-alive socket!
        let detail = match req.op.as_str() {
            "tap" => {
                let (x, y) = resolved_x.zip(resolved_y).ok_or_else(|| {
                    anyhow::anyhow!("tap requires x,y coordinates or a resolvable selector")
                })?;
                self.tap(x, y)?;
                format!("tapped ({x:.0},{y:.0}) via WDA keep-alive fallback")
            }
            "swipe" => {
                let (sx, sy) = resolved_x.zip(resolved_y).ok_or_else(|| {
                    anyhow::anyhow!("swipe requires start x,y coordinates or a resolvable selector")
                })?;
                let (ex, ey) = req
                    .to_x
                    .zip(req.to_y)
                    .ok_or_else(|| anyhow::anyhow!("swipe requires end to_x,to_y coordinates"))?;
                self.drag(sx, sy, ex, ey, req.duration_secs.unwrap_or(0.35))?;
                format!("swiped ({sx:.0},{sy:.0})->({ex:.0},{ey:.0}) via WDA keep-alive fallback")
            }
            "type" => {
                let txt = req.text.as_deref().unwrap_or("");
                self.send_keys(txt)?;
                format!(
                    "typed {} chars via WDA keep-alive fallback",
                    txt.chars().count()
                )
            }
            "tree" => "captured WDA source tree".to_string(),
            other => bail!("unsupported fallback action '{other}' on vanilla WDA"),
        };

        let mut tree_opt = None;
        let mut compact_opt = None;
        if req.return_tree {
            let snap = self.source_tree()?;
            compact_opt = Some(format_compact_tree(&snap));
            tree_opt = Some(snap);
        }

        let mut shot_b64 = None;
        let mut is_wf = false;
        if req.include_screenshot {
            let shot = self.screenshot()?;
            is_wf = shot.is_wireframe_fallback;
            shot_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&shot.png_bytes));
        }

        let roundtrip_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok(DeviceActResponse {
            ok: true,
            op: req.op.clone(),
            detail,
            roundtrip_ms,
            layout_ms: None,
            phys_footprint_bytes: None,
            fps: None,
            used_pipelined_endpoint: false,
            tree: tree_opt,
            compact_tree: compact_opt,
            screenshot_png_base64: shot_b64,
            is_wireframe_fallback: is_wf,
        })
    }
}

/// Reads the runner's boolean `ok` field. A reply without it does not say whether the action
/// ran, so it is an error rather than an assumed success.
fn runner_reply_ok(v: &Value, endpoint: &str) -> Result<bool> {
    v.get("ok").and_then(Value::as_bool).ok_or_else(|| {
        let body: String = v.to_string().chars().take(200).collect();
        anyhow::anyhow!("device runner {endpoint} reply has no boolean `ok` field: {body}")
    })
}

fn runner_rejection_message(v: &Value, op: &str) -> String {
    let reason = v["detail"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .unwrap_or("no reason given");
    match v["target"].as_str().filter(|t| !t.is_empty()) {
        Some(t) => format!("device runner did not perform '{op}' on '{t}': {reason}"),
        None => format!("device runner did not perform '{op}': {reason}"),
    }
}

impl DeviceActResponse {
    /// Fails when the runner reported that the action was not performed.
    pub fn require_ok(&self, what: &str) -> Result<()> {
        if self.ok {
            Ok(())
        } else {
            bail!(
                "{what}: device runner did not perform '{}': {}",
                self.op,
                self.detail
            )
        }
    }
}

impl DeviceActResponse {
    /// Writes the screenshot that came back with the action to `out` and returns its size.
    /// Fails when the reply carried no screenshot or it is not valid base64, so a caller that
    /// asked for a file never succeeds without one.
    pub fn write_screenshot(&self, out: &std::path::Path) -> Result<usize> {
        let b64 = self
            .screenshot_png_base64
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "the device returned no screenshot for '{}'; {} was not written",
                    self.op,
                    out.display()
                )
            })?;
        let clean: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let png = base64::engine::general_purpose::STANDARD
            .decode(clean)
            .with_context(|| format!("decoding the screenshot for {}", out.display()))?;
        if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out, &png).with_context(|| format!("writing {}", out.display()))?;
        Ok(png.len())
    }
}

impl DeviceRunnerClient {
    /// Viewport `(width, height)` in points of the last UI tree read through this endpoint.
    pub fn last_viewport(&self) -> Option<(f64, f64)> {
        let snap = load_tree_cache(&self.target_cache_key()).ok()?;
        (snap.viewport_width > 0.0 && snap.viewport_height > 0.0)
            .then_some((snap.viewport_width, snap.viewport_height))
    }
}

/// Start and end points of a `direction` swipe of `distance` points through the center of a
/// `width` x `height` viewport. The swipe is shortened to stay `EDGE` points inside the screen,
/// away from the system edge gestures.
pub fn swipe_coords_in_viewport(
    direction: &str,
    distance: f64,
    width: f64,
    height: f64,
) -> Result<(f64, f64, f64, f64)> {
    const EDGE: f64 = 24.0;
    if !(width.is_finite() && height.is_finite()) || width <= 2.0 * EDGE || height <= 2.0 * EDGE {
        bail!("viewport {width}x{height} is too small to swipe in");
    }
    if !distance.is_finite() || distance <= 0.0 {
        bail!("swipe distance must be a positive number of points, got {distance}");
    }
    let (cx, cy) = (width / 2.0, height / 2.0);
    let half_x = (distance / 2.0).min(cx - EDGE);
    let half_y = (distance / 2.0).min(cy - EDGE);
    match direction.trim().to_ascii_lowercase().as_str() {
        "up" => Ok((cx, cy + half_y, cx, cy - half_y)),
        "down" => Ok((cx, cy - half_y, cx, cy + half_y)),
        "left" => Ok((cx + half_x, cy, cx - half_x, cy)),
        "right" => Ok((cx - half_x, cy, cx + half_x, cy)),
        other => bail!("unsupported swipe direction '{other}' (expected up, down, left, right)"),
    }
}

/// Decode a `Transfer-Encoding: chunked` body (RFC 9112 §7.1) of at most `max_bytes` bytes.
///
/// A chunk-size line that does not parse, a chunk without its trailing CRLF, and a stream that
/// ends before the last chunk are errors: the DeviceRunner reply is incomplete, and returning the
/// bytes read so far would pass a truncated body off as the whole reply.
fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut line = Vec::new();
    loop {
        if read_line_capped(reader, &mut line)? == 0 {
            bail!("DeviceRunner chunked reply ended before the last chunk");
        }
        // httparse reads an empty size line as 0; RFC 9112 requires at least one hex digit.
        let parsed = match line.first() {
            Some(b) if b.is_ascii_hexdigit() => httparse::parse_chunk_size(&line),
            _ => Err(httparse::InvalidChunkSize),
        };
        let chunk_len = match parsed {
            Ok(httparse::Status::Complete((_, len))) => len,
            Ok(httparse::Status::Partial) | Err(_) => bail!(
                "DeviceRunner chunked reply has an invalid chunk-size line {:?}",
                String::from_utf8_lossy(&line).trim_end()
            ),
        };
        if chunk_len == 0 {
            break;
        }
        let chunk_len = usize::try_from(chunk_len)
            .ok()
            .filter(|len| out.len().saturating_add(*len) <= max_bytes)
            .ok_or_else(|| {
                anyhow::anyhow!("DeviceRunner chunked HTTP response exceeds 64 MiB limit")
            })?;
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..])?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            bail!("DeviceRunner chunk of {chunk_len} bytes is not followed by CRLF");
        }
    }
    // Trailer section: header lines up to an empty line.
    let mut trailer = FieldSection::new("trailer");
    while trailer.next_line(reader, &mut line)? {}
    if !trailer.terminated {
        bail!("DeviceRunner chunked reply ended inside the trailer section");
    }
    Ok(out)
}

/// Longest status, header, chunk-size, or trailer line accepted from the DeviceRunner, CRLF
/// included. Without a cap, a peer that never sends `\n` grows the line buffer without bound.
const MAX_LINE_BYTES: usize = 8 * 1024;
/// Longest header or trailer section accepted from the DeviceRunner.
const MAX_FIELD_SECTION_BYTES: usize = 64 * 1024;

/// Read one `\n`-terminated line of at most [`MAX_LINE_BYTES`] into `line`, replacing its
/// contents. Returns `0` at end of stream; a longer line is an error.
fn read_line_capped<R: BufRead>(reader: &mut R, line: &mut Vec<u8>) -> Result<usize> {
    line.clear();
    let n = reader.take(MAX_LINE_BYTES as u64).read_until(b'\n', line)?;
    if n == MAX_LINE_BYTES && line.last() != Some(&b'\n') {
        bail!("DeviceRunner reply line exceeds {MAX_LINE_BYTES} bytes");
    }
    Ok(n)
}

/// Header or trailer lines up to the empty line that ends them, capped per line and in total.
struct FieldSection {
    what: &'static str,
    bytes: usize,
    terminated: bool,
}

impl FieldSection {
    fn new(what: &'static str) -> Self {
        Self {
            what,
            bytes: 0,
            terminated: false,
        }
    }

    /// Read the next field line into `line`. Returns `false` at the empty line that ends the
    /// section (`terminated` is then set) or at end of stream.
    fn next_line<R: BufRead>(&mut self, reader: &mut R, line: &mut Vec<u8>) -> Result<bool> {
        let n = read_line_capped(reader, line)?;
        if n == 0 {
            return Ok(false);
        }
        if line == b"\r\n" || line == b"\n" {
            self.terminated = true;
            return Ok(false);
        }
        self.bytes += n;
        if self.bytes > MAX_FIELD_SECTION_BYTES {
            bail!(
                "DeviceRunner reply {} section exceeds {MAX_FIELD_SECTION_BYTES} bytes",
                self.what
            );
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
