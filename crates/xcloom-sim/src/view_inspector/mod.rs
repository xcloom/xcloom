//! Opt-in open-source UIKit/SwiftUI view-hierarchy inspector dylib (`--inspect`) and
//! unified Accessibility + View-Inspector tree merger.
//!
//! Reuses `crate::tree::{UiTreeSnapshot, UiElementNode, UiTreeFilterOptions,
//! is_private_uikit_chrome_name, is_sane_ax_frame}` so all filtering and selector resolution
//! lives in one canonical implementation.

#[cfg(target_os = "macos")]
#[path = "compile_macos.rs"]
mod imp;
#[cfg(not(target_os = "macos"))]
#[path = "compile_stub.rs"]
mod imp;

use crate::runtime_launch::CompiledSimDylib;
use crate::tree::{
    is_private_uikit_chrome_name, is_sane_ax_frame, UiElementNode, UiTreeFilterOptions,
    UiTreeSnapshot,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Pure-source MIT/Apache-2.0 Objective-C ARC source compiled on demand for Simulator Debug launches.
pub const XCLOOM_VIEW_INSPECTOR_OBJC: &str = include_str!("inspector_objc.m");

/// Discovery metadata file written inside the app sandbox `tmp/` directory when `--inspect` is active.
pub const VIEW_INSPECTOR_DISCOVERY_FILENAME: &str = "xcloom_view_inspector.json";
/// Discovery metadata file written inside the app sandbox `tmp/` directory when `libXCLoomHotAgent.dylib` is active.
pub const HOT_AGENT_DISCOVERY_FILENAME: &str = "xcloom_hot_agent.json";

/// One node emitted by `GET /views` from `libxcloom_view_inspector.dylib`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectorViewNode {
    pub class_name: String,
    pub role: String,
    #[serde(default)]
    pub identifier: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default = "default_true", deserialize_with = "lenient_bool")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub focused: bool,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub selected: bool,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub interactive: bool,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub has_tap_gesture: bool,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub is_modal: bool,
    #[serde(default, deserialize_with = "lenient_bool")]
    pub is_web_view: bool,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    #[serde(default)]
    pub depth: usize,
}

fn default_true() -> bool {
    true
}

/// A JSON boolean, or `0` / `1`. The inspector dylib writes some flags of SwiftUI accessibility
/// nodes as numbers (`"enabled":1,"has_tap_gesture":1`).
fn lenient_bool<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    match Value::deserialize(d)? {
        Value::Bool(b) => Ok(b),
        Value::Number(n) => Ok(n.as_f64().is_some_and(|f| f != 0.0)),
        other => Err(serde::de::Error::custom(format!(
            "expected a boolean or 0/1, got {other}"
        ))),
    }
}

/// Full view hierarchy returned by `GET /views`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectorHierarchy {
    pub ok: bool,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub bundle_id: String,
    #[serde(default)]
    pub window_count: usize,
    #[serde(default = "default_vw")]
    pub viewport_width: f64,
    #[serde(default = "default_vh")]
    pub viewport_height: f64,
    #[serde(default)]
    pub views: Vec<InspectorViewNode>,
}

fn default_vw() -> f64 {
    393.0
}
fn default_vh() -> f64 {
    852.0
}

/// Discovery JSON published by `libxcloom_view_inspector.dylib` or `libXCLoomHotAgent.dylib`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewInspectorDiscovery {
    pub pid: u32,
    pub port: u16,
    #[serde(default)]
    pub socket_path: String,
    #[serde(default)]
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// Live local-only endpoint for an inspected Simulator Debug app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewInspectorEndpoint {
    TcpLoopback(u16),
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

impl ViewInspectorDiscovery {
    pub fn from_json_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path)
            .with_context(|| format!("reading view inspector discovery {}", path.display()))?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("parsing view inspector discovery {}", path.display()))
    }

    pub fn to_endpoint(&self) -> Result<ViewInspectorEndpoint> {
        #[cfg(unix)]
        if !self.socket_path.trim().is_empty() {
            let p = PathBuf::from(self.socket_path.trim());
            if p.exists() {
                return Ok(ViewInspectorEndpoint::UnixSocket(p));
            }
        }
        if self.port > 0 {
            return Ok(ViewInspectorEndpoint::TcpLoopback(self.port));
        }
        bail!("view inspector discovery has neither a live socket_path nor a bound port")
    }
}

/// Receipt returned when launching a Simulator Debug app with `--inspect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewInspectorLaunchReceipt {
    pub udid: String,
    pub bundle_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub dylib_path: PathBuf,
    pub inspector_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<String>,
    pub note: String,
}

/// Receipt returned by `POST /tap` on `libxcloom_view_inspector.dylib`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectorTapReceipt {
    pub ok: bool,
    #[serde(default)]
    pub activated: bool,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub class_name: String,
    #[serde(default)]
    pub identifier: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub center_x: f64,
    #[serde(default)]
    pub center_y: f64,
}

/// Compile (content-addressed cache under `~/.cache/xcloom/sim-inspector/`) and return
/// `libxcloom_view_inspector.dylib`.
pub fn ensure_view_inspector_dylib() -> Result<CompiledSimDylib> {
    imp::ensure_view_inspector_dylib()
}

/// Compile `libxcloom_view_inspector.dylib` into an explicit cache directory.
pub fn ensure_view_inspector_dylib_in_dir(cache_dir: &Path) -> Result<CompiledSimDylib> {
    imp::ensure_view_inspector_dylib_in_dir(cache_dir)
}

/// Clear cached active view-inspector state for `udid` when launching an uninspected app.
pub fn clear_active_inspector_state(udid: &str) {
    imp::clear_active_inspector_state(udid);
}

/// Discover an active view inspector endpoint (and saved token if launched by XCLoom) on `udid`.
pub fn discover_view_inspector_endpoint(
    udid: &str,
    bundle_id: Option<&str>,
) -> Result<(ViewInspectorEndpoint, Option<String>)> {
    imp::discover_view_inspector_endpoint(udid, bundle_id)
}

/// Discover an active `libXCLoomHotAgent.dylib` endpoint running inside an app on `udid`.
pub fn discover_hot_agent_endpoint(
    udid: &str,
    bundle_id: Option<&str>,
) -> Result<(ViewInspectorEndpoint, Option<String>)> {
    imp::discover_hot_agent_endpoint(udid, bundle_id)
}

/// Launch an installed Simulator Debug app with `libxcloom_view_inspector.dylib` injected via
/// `SIMCTL_CHILD_DYLD_INSERT_LIBRARIES`.
pub fn launch_app_with_view_inspector(
    udid: &str,
    bundle_id: &str,
    args: &[String],
    terminate_existing: bool,
    requested_port: Option<u16>,
) -> Result<ViewInspectorLaunchReceipt> {
    imp::launch_app_with_view_inspector(udid, bundle_id, args, terminate_existing, requested_port)
}

/// Async local HTTP/1.1 client speaking to `libxcloom_view_inspector.dylib`.
#[derive(Debug, Clone)]
pub struct ViewInspectorClient {
    endpoint: ViewInspectorEndpoint,
    auth_token: Option<String>,
}

impl ViewInspectorClient {
    pub fn new(endpoint: ViewInspectorEndpoint, auth_token: Option<String>) -> Self {
        let token = auth_token.or_else(|| {
            std::env::var("XCLOOM_INSPECTOR_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
        Self {
            endpoint,
            auth_token: token,
        }
    }

    pub fn from_tcp_port(port: u16, token: Option<String>) -> Self {
        Self::new(ViewInspectorEndpoint::TcpLoopback(port), token)
    }

    pub async fn fetch_views(&self) -> Result<InspectorHierarchy> {
        let val = self.send_json_request("GET", "/views", None).await?;
        let hierarchy: InspectorHierarchy =
            serde_json::from_value(val).context("decoding view inspector /views response")?;
        if !hierarchy.ok {
            bail!("view inspector /views returned ok=false");
        }
        Ok(hierarchy)
    }

    /// Fetch a UI/accessibility hierarchy from either `libXCLoomHotAgent.dylib` (`/inspector/tree`
    /// or `/tree`) or `libxcloom_view_inspector.dylib` (`/views`), normalizing both schemas into
    /// [`InspectorHierarchy`].
    pub async fn fetch_tree(&self) -> Result<InspectorHierarchy> {
        for path in ["/inspector/tree", "/tree", "/views"] {
            if let Ok(val) = self.send_json_request("GET", path, None).await
                && let Ok(hier) = parse_in_app_tree_json(&val)
            {
                return Ok(hier);
            }
        }
        bail!("in-app inspector endpoint did not return a valid tree on /inspector/tree, /tree, or /views")
    }

    pub async fn tap_by_selector(
        &self,
        identifier: Option<&str>,
        label: Option<&str>,
        text: Option<&str>,
        activate: bool,
    ) -> Result<InspectorTapReceipt> {
        let body = json!({
            "identifier": identifier.unwrap_or(""),
            "label": label.unwrap_or(""),
            "text": text.unwrap_or(""),
            "activate": activate,
        });
        let val = self.send_json_request("POST", "/tap", Some(&body)).await?;
        let receipt: InspectorTapReceipt =
            serde_json::from_value(val).context("decoding view inspector /tap response")?;
        if !receipt.ok {
            bail!("view inspector /tap failed");
        }
        Ok(receipt)
    }

    async fn send_json_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let host_hdr = match &self.endpoint {
            ViewInspectorEndpoint::TcpLoopback(port) => format!("127.0.0.1:{port}"),
            #[cfg(unix)]
            ViewInspectorEndpoint::UnixSocket(_) => "127.0.0.1".to_string(),
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
        if !body_bytes.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if let Some(ref tok) = self.auth_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");

        let mut payload = req.into_bytes();
        payload.extend_from_slice(&body_bytes);

        let raw_resp = match &self.endpoint {
            ViewInspectorEndpoint::TcpLoopback(port) => {
                let mut stream = tokio::time::timeout(
                    std::time::Duration::from_millis(400),
                    tokio::net::TcpStream::connect(("127.0.0.1", *port)),
                )
                .await
                .context("connecting to view inspector loopback TCP")??;
                stream.write_all(&payload).await?;
                stream.flush().await?;
                let mut buf = Vec::with_capacity(8192);
                tokio::time::timeout(
                    std::time::Duration::from_millis(600),
                    stream.read_to_end(&mut buf),
                )
                .await
                .context("reading view inspector TCP response")??;
                buf
            }
            #[cfg(unix)]
            ViewInspectorEndpoint::UnixSocket(sock) => {
                let mut stream = tokio::time::timeout(
                    std::time::Duration::from_millis(400),
                    tokio::net::UnixStream::connect(sock),
                )
                .await
                .with_context(|| {
                    format!("connecting to view inspector socket {}", sock.display())
                })??;
                stream.write_all(&payload).await?;
                stream.flush().await?;
                let mut buf = Vec::with_capacity(8192);
                tokio::time::timeout(
                    std::time::Duration::from_millis(600),
                    stream.read_to_end(&mut buf),
                )
                .await
                .context("reading view inspector socket response")??;
                buf
            }
        };

        let Some(split_pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            bail!("malformed HTTP response from view inspector");
        };
        let header_str = String::from_utf8_lossy(&raw_resp[..split_pos]);
        let status_code = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(500);
        let body_slice = &raw_resp[split_pos + 4..];
        let parsed: Value = serde_json::from_slice(body_slice).with_context(|| {
            format!("parsing JSON body from view inspector (HTTP {status_code})")
        })?;
        if status_code >= 400 {
            let err_msg = parsed["error"].as_str().unwrap_or("request failed");
            bail!("view inspector HTTP {status_code}: {err_msg}");
        }
        Ok(parsed)
    }
}

fn frame_from_in_app_node(obj: &serde_json::Map<String, Value>) -> Option<(f64, f64, f64, f64)> {
    if let Some(frame) = obj.get("frame").and_then(Value::as_object) {
        let x = frame.get("x").and_then(Value::as_f64).unwrap_or(0.0);
        let y = frame.get("y").and_then(Value::as_f64).unwrap_or(0.0);
        let w = frame
            .get("width")
            .or_else(|| frame.get("w"))
            .and_then(Value::as_f64)?;
        let h = frame
            .get("height")
            .or_else(|| frame.get("h"))
            .and_then(Value::as_f64)?;
        return Some((x, y, w, h));
    }
    let x = obj.get("x").and_then(Value::as_f64).unwrap_or(0.0);
    let y = obj.get("y").and_then(Value::as_f64).unwrap_or(0.0);
    let w = obj.get("width").and_then(Value::as_f64)?;
    let h = obj.get("height").and_then(Value::as_f64)?;
    Some((x, y, w, h))
}

fn push_in_app_node(val: &Value, depth: usize, out: &mut Vec<InspectorViewNode>) {
    if depth > 48 || out.len() >= 4000 {
        return;
    }
    if let Some(arr) = val.as_array() {
        for item in arr {
            push_in_app_node(item, depth, out);
        }
        return;
    }
    let Some(obj) = val.as_object() else {
        return;
    };
    if let Some((x, y, width, height)) = frame_from_in_app_node(obj) {
        let role = obj
            .get("role")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("View")
            .to_string();
        let class_name = obj
            .get("class_name")
            .or_else(|| obj.get("swift_type"))
            .and_then(Value::as_str)
            .unwrap_or(&role)
            .to_string();
        let raw_ident = obj
            .get("identifier")
            .or_else(|| obj.get("AXUniqueId"))
            .and_then(Value::as_str)
            .unwrap_or("");
        // Ignore synthetic `@eN` placeholders emitted by older hot-agent builds as identifiers.
        let identifier =
            if raw_ident.starts_with("@e") && raw_ident[2..].chars().all(|c| c.is_ascii_digit()) {
                String::new()
            } else {
                raw_ident.to_string()
            };
        let label = obj
            .get("label")
            .or_else(|| obj.get("title"))
            .or_else(|| obj.get("AXLabel"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let value = obj
            .get("value")
            .or_else(|| obj.get("AXValue"))
            .and_then(|v| {
                v.as_str()
                    .map(String::from)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_f64().map(|n| n.to_string()))
            })
            .unwrap_or_default();
        let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let focused = obj.get("focused").and_then(Value::as_bool).unwrap_or(false);
        let selected = obj
            .get("selected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let interactive = obj
            .get("interactive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_tap_gesture = obj
            .get("has_tap_gesture")
            .and_then(Value::as_bool)
            .unwrap_or(interactive);
        let is_modal = obj
            .get("is_modal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_web_view = obj
            .get("is_web_view")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| class_name.contains("WKWebView") || role == "WebView");
        out.push(InspectorViewNode {
            class_name,
            role,
            identifier,
            label,
            value,
            enabled,
            focused,
            selected,
            interactive,
            has_tap_gesture,
            is_modal,
            is_web_view,
            x,
            y,
            width,
            height,
            depth,
        });
    }
    if let Some(children) = obj.get("children") {
        push_in_app_node(children, depth + 1, out);
    }
}

/// Normalize JSON returned by `libxcloom_view_inspector.dylib` (`/views`) or
/// `libXCLoomHotAgent.dylib` (`/inspector/tree`, `/tree`) into [`InspectorHierarchy`].
pub fn parse_in_app_tree_json(val: &Value) -> Result<InspectorHierarchy> {
    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let err = val["error"].as_str().unwrap_or("ok=false");
        bail!("in-app inspector returned ok=false: {err}");
    }
    if val.get("views").is_some_and(Value::is_array) {
        let hierarchy: InspectorHierarchy =
            serde_json::from_value(val.clone()).context("decoding /views response")?;
        return Ok(hierarchy);
    }
    let vw = val
        .get("viewport")
        .and_then(|v| v.get("width"))
        .and_then(Value::as_f64)
        .or_else(|| {
            val.get("frame")
                .and_then(|f| f.get("width"))
                .and_then(Value::as_f64)
        })
        .unwrap_or(393.0);
    let vh = val
        .get("viewport")
        .and_then(|v| v.get("height"))
        .and_then(Value::as_f64)
        .or_else(|| {
            val.get("frame")
                .and_then(|f| f.get("height"))
                .and_then(Value::as_f64)
        })
        .unwrap_or(852.0);

    let mut views = Vec::new();
    if let Some(children) = val
        .get("children")
        .filter(|c| c.as_array().is_some_and(|a| !a.is_empty()))
    {
        push_in_app_node(children, 0, &mut views);
    } else if let Some(elements) = val.get("elements").filter(|e| e.is_array()) {
        push_in_app_node(elements, 0, &mut views);
    } else {
        bail!("in-app tree response missing views, children, and elements");
    }

    Ok(InspectorHierarchy {
        ok: true,
        pid: val.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
        bundle_id: val
            .get("bundle_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        window_count: val.get("window_count").and_then(Value::as_u64).unwrap_or(1) as usize,
        viewport_width: vw,
        viewport_height: vh,
        views,
    })
}

fn fetch_endpoint_json_blocking(
    endpoint: &ViewInspectorEndpoint,
    auth_token: Option<&str>,
    path: &str,
) -> Result<Value> {
    use std::io::{Read, Write};
    use std::time::Duration;

    let host_hdr = match endpoint {
        ViewInspectorEndpoint::TcpLoopback(port) => format!("127.0.0.1:{port}"),
        #[cfg(unix)]
        ViewInspectorEndpoint::UnixSocket(_) => "127.0.0.1".to_string(),
    };
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nContent-Length: 0\r\n"
    );
    if let Some(tok) = auth_token.filter(|t| !t.trim().is_empty()) {
        req.push_str(&format!("Authorization: Bearer {}\r\n", tok.trim()));
    }
    req.push_str("\r\n");

    let timeout = Duration::from_millis(450);
    let mut raw_resp = Vec::with_capacity(8192);
    match endpoint {
        ViewInspectorEndpoint::TcpLoopback(port) => {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
            let mut stream = std::net::TcpStream::connect_timeout(&addr, timeout)?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            stream.write_all(req.as_bytes())?;
            stream.flush()?;
            let _ = stream.read_to_end(&mut raw_resp);
        }
        #[cfg(unix)]
        ViewInspectorEndpoint::UnixSocket(sock) => {
            let mut stream = std::os::unix::net::UnixStream::connect(sock)?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            stream.write_all(req.as_bytes())?;
            stream.flush()?;
            let _ = stream.read_to_end(&mut raw_resp);
        }
    }

    let Some(split_pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        bail!("malformed HTTP response from in-app inspector");
    };
    let header_str = String::from_utf8_lossy(&raw_resp[..split_pos]);
    let status_code = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    let parsed: Value = serde_json::from_slice(&raw_resp[split_pos + 4..])?;
    if status_code >= 400 {
        bail!("in-app inspector HTTP {status_code}");
    }
    Ok(parsed)
}

/// Synchronously discover and fetch an active in-app UI hierarchy on `udid` from either
/// `libxcloom_view_inspector.dylib` or `libXCLoomHotAgent.dylib`.
pub fn fetch_active_in_app_hierarchy_blocking(
    udid: &str,
    bundle_id: Option<&str>,
) -> Option<(InspectorHierarchy, &'static str)> {
    if let Ok((ep, tok)) = discover_view_inspector_endpoint(udid, bundle_id) {
        for path in ["/views", "/inspector/tree", "/tree"] {
            if let Ok(val) = fetch_endpoint_json_blocking(&ep, tok.as_deref(), path)
                && let Ok(hier) = parse_in_app_tree_json(&val)
            {
                return Some((hier, "inspector"));
            }
        }
    }
    if let Ok((ep, tok)) = discover_hot_agent_endpoint(udid, bundle_id) {
        for path in ["/inspector/tree", "/tree"] {
            if let Ok(val) = fetch_endpoint_json_blocking(&ep, tok.as_deref(), path)
                && let Ok(hier) = parse_in_app_tree_json(&val)
            {
                return Some((hier, "hot_agent"));
            }
        }
    }
    None
}

/// Convert an [`InspectorHierarchy`] into a [`crate::tree::ParsedAxTree`] so occlusion and tree
/// APIs can operate cleanly even when no native AX hierarchy is available.
pub fn inspector_hierarchy_to_parsed_ax_tree(
    udid: &str,
    hierarchy: &InspectorHierarchy,
    opts: UiTreeFilterOptions,
) -> crate::tree::ParsedAxTree {
    let (snap, _) = merge_ax_and_inspector_snapshot(udid, None, Some(hierarchy), opts);
    let mut children = Vec::with_capacity(snap.elements.len());
    let mut paths = Vec::with_capacity(snap.elements.len());
    for (idx, el) in snap.elements.iter().enumerate() {
        paths.push(vec![0, idx]);
        children.push(json!({
            "type": el.role,
            "AXUniqueId": el.identifier,
            "AXLabel": el.label,
            "AXValue": el.value,
            "enabled": el.enabled,
            "focused": el.focused,
            "selected": el.selected,
            "frame": {
                "x": el.x,
                "y": el.y,
                "width": el.width,
                "height": el.height,
            }
        }));
    }
    let raw = json!([{
        "type": "Application",
        "frame": {
            "x": 0.0,
            "y": 0.0,
            "width": snap.viewport_width,
            "height": snap.viewport_height,
        },
        "children": children,
    }]);
    crate::tree::ParsedAxTree {
        snapshot: snap,
        raw,
        paths,
    }
}

/// Merge an Accessibility snapshot (foreground App + WebView + SpringBoard alerts) with an optional
/// in-app debug view-inspector hierarchy using the exact same `UiTreeFilterOptions` and
/// `is_private_uikit_chrome_name` rules as `xcloom sim tree`.
///
/// - Nodes matching an existing AX element (same non-empty `identifier`, OR matching non-empty
///   `label` with center within `12pt`) enrich missing fields instead of duplicating.
/// - Non-AX custom views, modals, and gesture-backed controls from the inspector are appended and
///   assigned clean sequential `@eN` refs.
pub fn merge_ax_and_inspector_snapshot(
    udid: &str,
    ax_snap: Option<UiTreeSnapshot>,
    inspector: Option<&InspectorHierarchy>,
    opts: UiTreeFilterOptions,
) -> (UiTreeSnapshot, Vec<String>) {
    let mut sources = Vec::new();
    let (mut vw, mut vh) = (393.0f64, 852.0f64);
    let mut merged: Vec<UiElementNode> = Vec::new();

    if let Some(ax) = ax_snap {
        sources.push("ax".to_string());
        vw = ax.viewport_width;
        vh = ax.viewport_height;
        merged = ax.elements;
    }

    if let Some(insp) = inspector {
        sources.push("inspector".to_string());
        if sources.len() == 1 && insp.viewport_width > 1.0 && insp.viewport_height > 1.0 {
            vw = insp.viewport_width;
            vh = insp.viewport_height;
        }
        for v in &insp.views {
            if !is_sane_ax_frame(v.x, v.y, v.width, v.height) || v.width <= 0.5 || v.height <= 0.5 {
                continue;
            }
            let is_private = !opts.include_private_views
                && v.identifier.is_empty()
                && (is_private_uikit_chrome_name(&v.class_name)
                    || is_private_uikit_chrome_name(&v.role));
            if is_private {
                continue;
            }
            let meaningful = !v.identifier.is_empty()
                || !v.label.is_empty()
                || !v.value.is_empty()
                || v.has_tap_gesture
                || v.is_web_view;
            if !meaningful {
                continue;
            }

            let v_cx = v.x + v.width * 0.5;
            let v_cy = v.y + v.height * 0.5;

            if let Some(existing) = merged.iter_mut().find(|el| {
                let id_match = !v.identifier.is_empty() && el.identifier == v.identifier;
                let (ecx, ecy) = el.center_point();
                let dist_sq = (ecx - v_cx).powi(2) + (ecy - v_cy).powi(2);
                let label_near_match =
                    !v.label.is_empty() && el.label == v.label && dist_sq <= 144.0;
                id_match || label_near_match
            }) {
                if existing.identifier.is_empty() && !v.identifier.is_empty() {
                    existing.identifier = v.identifier.clone();
                }
                if existing.label.is_empty() && !v.label.is_empty() {
                    existing.label = v.label.clone();
                }
                if existing.value.is_empty() && !v.value.is_empty() {
                    existing.value = v.value.clone();
                }
                continue;
            }

            let role = if v.is_modal && !v.role.starts_with("Modal") && !v.role.starts_with("Alert")
            {
                format!("Modal{}", v.role)
            } else {
                v.role.clone()
            };
            merged.push(UiElementNode {
                ref_id: String::new(),
                role,
                identifier: v.identifier.clone(),
                label: v.label.clone(),
                value: v.value.clone(),
                enabled: v.enabled,
                focused: v.focused,
                selected: v.selected,
                x: v.x,
                y: v.y,
                width: v.width,
                height: v.height,
                depth: v.depth,
            });
        }
    }

    for (idx, el) in merged.iter_mut().enumerate() {
        el.ref_id = format!("e{}", idx + 1);
    }

    let snap = UiTreeSnapshot {
        udid: udid.to_string(),
        viewport_width: vw,
        viewport_height: vh,
        element_count: merged.len(),
        elements: merged,
    };
    (snap, sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{format_agent_snapshot, parse_ax_json_to_snapshot};

    #[test]
    fn merges_ax_and_inspector_deduping_overlaps_and_exposing_custom_modal_views() {
        let ax_raw = r#"[
            {
                "type": "Application",
                "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
                "children": [
                    {
                        "type": "Button",
                        "AXLabel": "Sign In",
                        "frame": {"x": 16, "y": 300, "width": 361, "height": 44}
                    },
                    {
                        "type": "Button",
                        "AXLabel": "Allow While Using App",
                        "frame": {"x": 50, "y": 480, "width": 293, "height": 44}
                    }
                ]
            }
        ]"#;
        let ax = parse_ax_json_to_snapshot("TEST-UDID", ax_raw).unwrap();
        let inspector = InspectorHierarchy {
            ok: true,
            pid: 1234,
            bundle_id: "com.example.App".into(),
            window_count: 2,
            viewport_width: 393.0,
            viewport_height: 852.0,
            views: vec![
                // Matches AX "Sign In" button and enriches its missing accessibilityIdentifier!
                InspectorViewNode {
                    class_name: "UIButton".into(),
                    role: "Button".into(),
                    identifier: "login_btn".into(),
                    label: "Sign In".into(),
                    value: String::new(),
                    enabled: true,
                    focused: false,
                    selected: false,
                    interactive: true,
                    has_tap_gesture: false,
                    is_modal: false,
                    is_web_view: false,
                    x: 16.0,
                    y: 300.0,
                    width: 361.0,
                    height: 44.0,
                    depth: 2,
                },
                // Private UIKit chrome must be filtered out by default.
                InspectorViewNode {
                    class_name: "_UIBarBackground".into(),
                    role: "_UIBarBackground".into(),
                    identifier: String::new(),
                    label: "Bar".into(),
                    value: String::new(),
                    enabled: true,
                    focused: false,
                    selected: false,
                    interactive: false,
                    has_tap_gesture: false,
                    is_modal: false,
                    is_web_view: false,
                    x: 0.0,
                    y: 0.0,
                    width: 393.0,
                    height: 98.0,
                    depth: 1,
                },
                // Non-AX custom tap-gesture modal card that AX missed!
                InspectorViewNode {
                    class_name: "PromoSheetCard".into(),
                    role: "Button".into(),
                    identifier: "promo.dismiss".into(),
                    label: "Dismiss Promo".into(),
                    value: String::new(),
                    enabled: true,
                    focused: false,
                    selected: false,
                    interactive: true,
                    has_tap_gesture: true,
                    is_modal: true,
                    is_web_view: false,
                    x: 40.0,
                    y: 620.0,
                    width: 313.0,
                    height: 48.0,
                    depth: 3,
                },
            ],
        };

        let (merged, sources) = merge_ax_and_inspector_snapshot(
            "TEST-UDID",
            Some(ax),
            Some(&inspector),
            UiTreeFilterOptions::default(),
        );
        assert_eq!(sources, vec!["ax", "inspector"]);
        assert_eq!(merged.element_count, 3);
        assert_eq!(merged.elements[0].ref_id, "e1");
        assert_eq!(merged.elements[0].identifier, "login_btn");
        assert_eq!(merged.elements[1].label, "Allow While Using App");
        assert_eq!(merged.elements[2].ref_id, "e3");
        assert_eq!(merged.elements[2].role, "ModalButton");
        assert_eq!(merged.elements[2].identifier, "promo.dismiss");

        let rendered = format_agent_snapshot(&merged, &sources);
        assert!(
            rendered.contains("@e1 button \"Sign In\" id=\"login_btn\" (196,322)"),
            "unexpected agent snapshot:\n{rendered}"
        );
        assert!(rendered.contains("@e3 modalbutton \"Dismiss Promo\" id=\"promo.dismiss\""));
    }

    #[tokio::test]
    async fn view_inspector_client_reads_views_and_enforces_bearer_token_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_tok = "tok_test_1234";

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let authed = req.contains(&format!("Authorization: Bearer {expected_tok}"));
                let (status, body) = if !authed {
                    ("401 Unauthorized", r#"{"ok":false,"error":"unauthorized"}"#)
                } else {
                    (
                        "200 OK",
                        r#"{"ok":true,"pid":42,"bundle_id":"com.test","window_count":1,"viewport_width":393.0,"viewport_height":852.0,"views":[{"class_name":"UIButton","role":"Button","identifier":"go","label":"Go","value":"","enabled":true,"focused":false,"selected":false,"interactive":true,"has_tap_gesture":false,"is_modal":false,"is_web_view":false,"x":10.0,"y":20.0,"width":100.0,"height":44.0,"depth":1}]}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let bad_client = ViewInspectorClient::from_tcp_port(port, Some("wrong".into()));
        assert!(bad_client.fetch_views().await.is_err());

        let ok_client = ViewInspectorClient::from_tcp_port(port, Some(expected_tok.into()));
        let hier = ok_client.fetch_views().await.unwrap();
        assert_eq!(hier.views.len(), 1);
        assert_eq!(hier.views[0].identifier, "go");

        srv.await.unwrap();
    }

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    #[test]
    fn compiles_view_inspector_dylib_for_ios_simulator_without_errors() {
        // Content-addressed by `(arch, sdk_path, frameworks, XCLOOM_VIEW_INSPECTOR_OBJC)`: any
        // edit to `inspector_objc.m` or SDK change recompiles with `-Werror` + `codesign`, while
        // unchanged runs verify the cached Mach-O slice without re-invoking clang every T0 pass.
        let compiled = ensure_view_inspector_dylib().unwrap();
        assert!(
            compiled.path.is_file(),
            "expected compiled dylib at {}",
            compiled.path.display()
        );
        crate::runtime_launch::verify_ios_simulator_dylib_file(&compiled.path).unwrap();
    }

    #[test]
    fn parses_hot_agent_inspector_tree_with_nested_swiftui_children_and_merges_with_ax() {
        let hot_agent_payload = json!({
            "ok": true,
            "pid": 888,
            "bundle_id": "com.example.SwiftUIApp",
            "viewport": { "width": 393.0, "height": 852.0 },
            "children": [
                {
                    "id": "@e1",
                    "role": "UIWindow",
                    "identifier": "@e1",
                    "label": "",
                    "frame": { "x": 0.0, "y": 0.0, "width": 393.0, "height": 852.0 },
                    "children": [
                        {
                            "id": "@e2",
                            "role": "Button",
                            "swift_type": "SwiftUI.AccessibilityNode",
                            "label": "Save Changes",
                            "title": "Save Changes",
                            "identifier": "settings.save",
                            "value": "",
                            "enabled": true,
                            "interactive": true,
                            "frame": { "x": 20.0, "y": 720.0, "width": 353.0, "height": 50.0 },
                            "children": []
                        },
                        {
                            "id": "@e3",
                            "role": "Switch",
                            "swift_type": "UISwitch",
                            "label": "Dark Mode",
                            "identifier": "settings.dark_mode",
                            "value": "1",
                            "enabled": true,
                            "interactive": true,
                            "frame": { "x": 300.0, "y": 240.0, "w": 51.0, "h": 31.0 }
                        }
                    ]
                }
            ]
        });

        let hier = parse_in_app_tree_json(&hot_agent_payload).unwrap();
        assert_eq!(hier.viewport_width, 393.0);
        assert_eq!(hier.viewport_height, 852.0);
        assert_eq!(hier.views.len(), 3);
        assert_eq!(
            hier.views[0].identifier, "",
            "synthetic @e1 id must not become accessibilityIdentifier"
        );
        assert_eq!(hier.views[1].identifier, "settings.save");
        assert_eq!(hier.views[1].label, "Save Changes");
        assert!(hier.views[1].interactive);
        assert_eq!(hier.views[2].width, 51.0);
        assert_eq!(hier.views[2].value, "1");

        let (snap, sources) = merge_ax_and_inspector_snapshot(
            "TEST-UDID",
            None,
            Some(&hier),
            UiTreeFilterOptions::default(),
        );
        assert_eq!(sources, vec!["inspector"]);
        assert_eq!(snap.element_count, 2);
        assert_eq!(snap.elements[0].identifier, "settings.save");
        assert_eq!(snap.elements[1].identifier, "settings.dark_mode");
        assert_eq!(snap.elements[1].value, "1");
    }
}
