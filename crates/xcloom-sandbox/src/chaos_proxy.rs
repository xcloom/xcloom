use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{HeaderName, HeaderValue, CONNECTION};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

/// Maximum incoming request body size buffered when forwarding through the chaos proxy.
pub const MAX_PROXY_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Serialize UTF-8 fault response bodies as readable JSON strings (never integer byte arrays),
/// falling back to `{"encoding":"base64","data":"..."}` for arbitrary binary bytes, while
/// accepting strings, base64 objects, and legacy byte arrays on deserialization.
mod serde_fault_body {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum FaultBodyRepr {
        Utf8(String),
        Encoded { encoding: String, data: String },
        LegacyBytes(Vec<u8>),
    }

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Ok(text) = std::str::from_utf8(bytes) {
            serializer.serialize_str(text)
        } else {
            let encoded = FaultBodyRepr::Encoded {
                encoding: "base64".to_string(),
                data: base64::engine::general_purpose::STANDARD.encode(bytes),
            };
            encoded.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        match FaultBodyRepr::deserialize(deserializer)? {
            FaultBodyRepr::Utf8(s) => Ok(s.into_bytes()),
            FaultBodyRepr::Encoded { encoding, data } => {
                if encoding.eq_ignore_ascii_case("base64") {
                    base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .map_err(serde::de::Error::custom)
                } else {
                    Err(serde::de::Error::custom(format!(
                        "unsupported fault body encoding '{encoding}' (expected 'base64')"
                    )))
                }
            }
            FaultBodyRepr::LegacyBytes(bytes) => Ok(bytes),
        }
    }
}

/// Runtime-switchable network fault profile for a single [`ChaosProxyServer`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "profile", rename_all = "snake_case")]
pub enum NetworkProfile {
    /// Forward all HTTP and SSE traffic transparently without fault injection.
    Clean,
    /// Simulate complete signal loss (elevator blackhole) by accepting the TCP connection
    /// and stalling without writing any HTTP response bytes until the client times out,
    /// disconnects, or the proxy shuts down (matches `sandbox run-sim` `blackhole` semantics).
    Blackhole,
    /// Immediately abort the TCP connection (`SO_LINGER=0` TCP RST, zero HTTP response bytes)
    /// without contacting the upstream origin (explicit `tcp-reset` / `reset` fault kind).
    BlackholeReset,
    /// Return a deterministic HTTP fault whenever the request path begins with `path_prefix`.
    /// Non-matching paths continue forwarding cleanly to the upstream origin.
    HttpFault {
        path_prefix: String,
        status_code: u16,
        #[serde(with = "serde_fault_body")]
        body: Vec<u8>,
    },
    /// Stream upstream HTTP/SSE response headers and body chunks immediately, then abruptly
    /// terminate the chunked stream after `cut_after_bytes` bytes without a closing chunk
    /// terminator to test client reconnect and resume logic.
    MidStreamCut { cut_after_bytes: usize },
    /// Deterministically drop every N-th request (`1`-based index divisible by `drop_every_nth`)
    /// by aborting the TCP connection (zero HTTP response bytes, zero wall-clock sleeps).
    /// `drop_every_nth == 0` disables drops.
    DeterministicDrop { drop_every_nth: usize },
    /// Inject deterministic forwarding delay (`delay_ms`, capped at `30_000` ms) before forwarding
    /// requests whose path begins with `path_prefix`.
    Latency { path_prefix: String, delay_ms: u64 },
}

/// Snapshot of counters recorded by a [`ChaosProxyServer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaosProxyStats {
    pub total_requests: u64,
    pub forwarded_requests: u64,
    #[serde(default)]
    pub blackhole_stalls: u64,
    pub blackhole_resets: u64,
    pub http_faults: u64,
    pub mid_stream_cuts: u64,
    pub deterministic_drops: u64,
    #[serde(default)]
    pub latency_injections: u64,
    pub bytes_proxied: u64,
}

#[derive(Default)]
struct AtomicProxyStats {
    total_requests: AtomicU64,
    forwarded_requests: AtomicU64,
    blackhole_stalls: AtomicU64,
    blackhole_resets: AtomicU64,
    http_faults: AtomicU64,
    mid_stream_cuts: AtomicU64,
    deterministic_drops: AtomicU64,
    latency_injections: AtomicU64,
    bytes_proxied: AtomicU64,
}

impl AtomicProxyStats {
    fn snapshot(&self) -> ChaosProxyStats {
        ChaosProxyStats {
            total_requests: self.total_requests.load(Ordering::SeqCst),
            forwarded_requests: self.forwarded_requests.load(Ordering::SeqCst),
            blackhole_stalls: self.blackhole_stalls.load(Ordering::SeqCst),
            blackhole_resets: self.blackhole_resets.load(Ordering::SeqCst),
            http_faults: self.http_faults.load(Ordering::SeqCst),
            mid_stream_cuts: self.mid_stream_cuts.load(Ordering::SeqCst),
            deterministic_drops: self.deterministic_drops.load(Ordering::SeqCst),
            latency_injections: self.latency_injections.load(Ordering::SeqCst),
            bytes_proxied: self.bytes_proxied.load(Ordering::SeqCst),
        }
    }

    fn reset(&self) {
        self.total_requests.store(0, Ordering::SeqCst);
        self.forwarded_requests.store(0, Ordering::SeqCst);
        self.blackhole_stalls.store(0, Ordering::SeqCst);
        self.blackhole_resets.store(0, Ordering::SeqCst);
        self.http_faults.store(0, Ordering::SeqCst);
        self.mid_stream_cuts.store(0, Ordering::SeqCst);
        self.deterministic_drops.store(0, Ordering::SeqCst);
        self.latency_injections.store(0, Ordering::SeqCst);
        self.bytes_proxied.store(0, Ordering::SeqCst);
    }
}

struct ChaosProxyState {
    upstream_base_url: String,
    client: reqwest::Client,
    profile: RwLock<NetworkProfile>,
    deterministic_seq: AtomicU64,
    stats: Arc<AtomicProxyStats>,
}

/// Pure deterministic schedule predicate used by [`NetworkProfile::DeterministicDrop`].
///
/// Requests are numbered starting at `1`. When `drop_every_nth == 0` or `one_based_index == 0`,
/// no request is dropped.
pub fn should_drop_request(one_based_index: u64, drop_every_nth: usize) -> bool {
    if drop_every_nth == 0 || one_based_index == 0 {
        return false;
    }
    one_based_index.is_multiple_of(drop_every_nth as u64)
}

/// Per-instance user-space HTTP/SSE network chaos and fault-injection proxy.
///
/// Always binds strictly on `127.0.0.1:0` and forwards via a `no_proxy` HTTP client.
/// Never touches host routing tables, DNS resolvers, or kernel `utun` interfaces.
pub struct ChaosProxyServer {
    addr: SocketAddr,
    upstream_base_url: String,
    state: Arc<ChaosProxyState>,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_handle: Option<JoinHandle<()>>,
}

impl ChaosProxyServer {
    /// Start a new chaos proxy bound to `127.0.0.1:0` forwarding to `upstream_base_url`.
    pub async fn start(
        upstream_base_url: impl Into<String>,
        initial_profile: NetworkProfile,
    ) -> Result<Self> {
        let upstream_raw = upstream_base_url.into();
        let normalized = upstream_raw.trim_end_matches('/').to_string();
        if !(normalized.starts_with("http://") || normalized.starts_with("https://")) {
            bail!("upstream_base_url must begin with http:// or https://, got '{upstream_raw}'");
        }
        let host_part = normalized
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or("");
        if host_part.is_empty() {
            bail!("upstream_base_url must specify a host");
        }

        // Disable system/env proxy lookup and redirect following so loopback forwarding
        // never detours through host proxies and 3xx redirects reach the client app intact.
        static PROXY_HTTP: std::sync::OnceLock<std::result::Result<reqwest::Client, String>> =
            std::sync::OnceLock::new();
        let client = match PROXY_HTTP.get_or_init(|| {
            xcloom_core::http_client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())
        }) {
            Ok(c) => c.clone(),
            Err(msg) => bail!("building reqwest client for ChaosProxyServer: {msg}"),
        };

        let state = Arc::new(ChaosProxyState {
            upstream_base_url: normalized.clone(),
            client,
            profile: RwLock::new(initial_profile),
            deterministic_seq: AtomicU64::new(0),
            stats: Arc::new(AtomicProxyStats::default()),
        });

        let app = Router::new()
            .fallback(proxy_handler)
            .with_state(Arc::clone(&state));

        let inner_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("binding internal HTTP listener for ChaosProxyServer")?;
        let inner_addr = inner_listener
            .local_addr()
            .context("reading internal ChaosProxyServer socket address")?;

        let public_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("binding ChaosProxyServer on 127.0.0.1:0")?;
        let addr = public_listener
            .local_addr()
            .context("reading ChaosProxyServer local socket address")?;

        let (shutdown_tx, mut accept_shutdown_rx) = watch::channel(false);
        let mut inner_shutdown_rx = shutdown_tx.subscribe();
        let stall_shutdown_template = shutdown_tx.subscribe();
        let accept_state = Arc::clone(&state);

        let server_handle = tokio::spawn(async move {
            let inner_task = tokio::spawn(async move {
                let server = axum::serve(inner_listener, app).with_graceful_shutdown(async move {
                    let _ = inner_shutdown_rx.wait_for(|&stopped| stopped).await;
                });
                let _ = server.await;
            });
            const MAX_BLACKHOLE_STALL_TASKS: usize = 256;
            let mut stall_tasks: JoinSet<()> = JoinSet::new();

            loop {
                while stall_tasks.try_join_next().is_some() {}
                let mut transient_backoff = false;
                tokio::select! {
                    biased;
                    _ = accept_shutdown_rx.wait_for(|&stopped| stopped) => {
                        break;
                    }
                    accepted = public_listener.accept() => {
                        let client_stream = match accepted {
                            Ok((stream, _peer)) => Some(stream),
                            Err(err) => {
                                // Recover from transient accept errors (EMFILE/ENFILE/ECONNABORTED/ECONNRESET)
                                // instead of permanently killing the proxy listener.
                                if matches!(
                                    err.kind(),
                                    std::io::ErrorKind::ConnectionAborted
                                        | std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::Interrupted
                                        | std::io::ErrorKind::WouldBlock
                                ) || err.raw_os_error().is_some_and(|code| {
                                    code == libc::EMFILE || code == libc::ENFILE
                                }) {
                                    transient_backoff = true;
                                    None
                                } else {
                                    break;
                                }
                            }
                        };
                        if let Some(client_stream) = client_stream {
                            let profile = accept_state
                                .profile
                                .read()
                                .map(|g| g.clone())
                                .unwrap_or(NetworkProfile::Clean);

                            match profile {
                                NetworkProfile::Blackhole => {
                                    accept_state
                                        .stats
                                        .total_requests
                                        .fetch_add(1, Ordering::SeqCst);
                                    accept_state
                                        .stats
                                        .blackhole_stalls
                                        .fetch_add(1, Ordering::SeqCst);
                                    while stall_tasks.try_join_next().is_some() {}
                                    if stall_tasks.len() < MAX_BLACKHOLE_STALL_TASKS {
                                        let conn_shutdown_rx = stall_shutdown_template.clone();
                                        stall_tasks.spawn(hold_blackhole_connection(
                                            client_stream,
                                            conn_shutdown_rx,
                                        ));
                                    } else {
                                        // Bound concurrent stall tasks/FDs under connection floods.
                                        abort_tcp_stream(client_stream);
                                    }
                                }
                                NetworkProfile::BlackholeReset => {
                                    accept_state
                                        .stats
                                        .total_requests
                                        .fetch_add(1, Ordering::SeqCst);
                                    accept_state
                                        .stats
                                        .blackhole_resets
                                        .fetch_add(1, Ordering::SeqCst);
                                    abort_tcp_stream(client_stream);
                                }
                                NetworkProfile::DeterministicDrop { drop_every_nth } => {
                                    let seq = accept_state
                                        .deterministic_seq
                                        .fetch_add(1, Ordering::SeqCst)
                                        + 1;
                                    if should_drop_request(seq, drop_every_nth) {
                                        accept_state
                                            .stats
                                            .total_requests
                                            .fetch_add(1, Ordering::SeqCst);
                                        accept_state
                                            .stats
                                            .deterministic_drops
                                            .fetch_add(1, Ordering::SeqCst);
                                        abort_tcp_stream(client_stream);
                                    } else {
                                        spawn_tcp_relay(client_stream, inner_addr);
                                    }
                                }
                                NetworkProfile::Clean
                                | NetworkProfile::HttpFault { .. }
                                | NetworkProfile::MidStreamCut { .. }
                                | NetworkProfile::Latency { .. } => {
                                    spawn_tcp_relay(client_stream, inner_addr);
                                }
                            }
                        }
                    }
                }
                if transient_backoff {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }

            while stall_tasks.join_next().await.is_some() {}
            let _ = inner_task.await;
        });

        Ok(Self {
            addr,
            upstream_base_url: normalized,
            state,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
        })
    }

    /// Socket address (`127.0.0.1:<ephemeral_port>`) on which this proxy listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base HTTP URL (`http://127.0.0.1:<port>`) clients should direct requests to.
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Normalized upstream origin URL configured for this proxy.
    pub fn upstream_base_url(&self) -> &str {
        &self.upstream_base_url
    }

    /// Atomically switch the active [`NetworkProfile`] at runtime.
    ///
    /// Resets the `DeterministicDrop` sequence counter so the new schedule starts
    /// cleanly from request #1.
    pub fn set_profile(&self, profile: NetworkProfile) {
        let mut guard = self
            .state
            .profile
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = profile;
        self.state.deterministic_seq.store(0, Ordering::SeqCst);
    }

    /// Return the currently active [`NetworkProfile`].
    pub fn profile(&self) -> NetworkProfile {
        self.state
            .profile
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Snapshot current traffic and fault counters.
    pub fn stats(&self) -> ChaosProxyStats {
        self.state.stats.snapshot()
    }

    /// Reset all counters to zero.
    pub fn reset_stats(&self) {
        self.state.stats.reset();
    }

    /// Gracefully stop the proxy listener and await task termination.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.server_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ChaosProxyServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.server_handle.take() {
            handle.abort();
        }
    }
}

#[cfg(unix)]
fn abort_tcp_stream(stream: TcpStream) {
    use std::os::fd::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `stream.as_raw_fd()` is an open TCP socket owned by `stream`,
    // and `linger` is an initialized `libc::linger` value of matching size.
    unsafe {
        let _ = libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast::<libc::c_void>(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    drop(stream);
}

#[cfg(not(unix))]
fn abort_tcp_stream(stream: TcpStream) {
    drop(stream);
}

/// Hold an accepted TCP connection open without writing any response bytes until the client
/// resets/aborts the socket or `shutdown_rx` signals proxy shutdown.
async fn hold_blackhole_connection(
    mut client_stream: TcpStream,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut drain_buf = [0u8; 512];
    let mut wait_for_shutdown = false;
    loop {
        tokio::select! {
            biased;
            res = shutdown_rx.wait_for(|&stopped| stopped) => {
                let _ = res;
                break;
            }
            read_res = client_stream.read(&mut drain_buf) => {
                match read_res {
                    Ok(0) => {
                        // Client half-closed its write side (`SHUT_WR`) while still awaiting a
                        // response: keep holding the socket open until proxy shutdown so the
                        // client genuinely stalls instead of receiving an immediate FIN.
                        wait_for_shutdown = true;
                        break;
                    }
                    Err(_) => break,
                    Ok(_) => {
                        // Drain client request bytes silently without replying so HTTP clients
                        // finish sending headers and genuinely stall until timeout or cancellation.
                    }
                }
            }
        }
    }
    if wait_for_shutdown {
        let _ = shutdown_rx.wait_for(|&stopped| stopped).await;
    }
    drop(client_stream);
}

fn spawn_tcp_relay(client_stream: TcpStream, inner_addr: SocketAddr) {
    tokio::spawn(async move {
        let Ok(upstream_stream) = TcpStream::connect(inner_addr).await else {
            abort_tcp_stream(client_stream);
            return;
        };
        let (mut cr, mut cw) = client_stream.into_split();
        let (mut ur, mut uw) = upstream_stream.into_split();
        let c2u = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut cr, &mut uw).await;
            let _ = uw.shutdown().await;
        });

        let mut buf = [0u8; 8192];
        let mut header_probe = Vec::with_capacity(512);
        let mut headers_parsed = false;
        let mut is_chunked_cut = false;
        let mut tail = [0u8; 5];
        let mut tail_len = 0usize;

        while let Ok(n) = ur.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            if !headers_parsed {
                let take = chunk
                    .len()
                    .min(4096usize.saturating_sub(header_probe.len()));
                header_probe.extend_from_slice(&chunk[..take]);
                if let Some(end) = header_probe.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_str =
                        String::from_utf8_lossy(&header_probe[..end]).to_ascii_lowercase();
                    is_chunked_cut = hdr_str.contains("x-xcloom-chaos: mid-stream-cut")
                        && hdr_str.contains("transfer-encoding: chunked");
                    headers_parsed = true;
                } else if header_probe.len() >= 4096 {
                    headers_parsed = true;
                }
            }

            if n >= 5 {
                tail.copy_from_slice(&chunk[n - 5..]);
                tail_len = 5;
            } else {
                let keep = tail_len.min(5 - n);
                let shift_start = tail_len - keep;
                tail.copy_within(shift_start..tail_len, 0);
                tail[keep..keep + n].copy_from_slice(chunk);
                tail_len = keep + n;
            }

            if cw.write_all(chunk).await.is_err() {
                break;
            }
            if cw.flush().await.is_err() {
                break;
            }
        }

        // If inner hyper aborted a chunked MidStreamCut response without emitting the final
        // `0\r\n\r\n` terminator, append an incomplete chunk length header (`1\r\n`) with zero
        // payload bytes before EOF so lenient HTTP/1.1 clients (including Apple CFNetwork /
        // URLSession) deterministically observe a genuine truncated-stream transport error.
        if is_chunked_cut && !(tail_len == 5 && &tail == b"0\r\n\r\n") {
            let _ = cw.write_all(b"1\r\n").await;
            let _ = cw.flush().await;
        }
        let _ = cw.shutdown().await;
        c2u.abort();
    });
}

fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "host"
    )
}

enum CutPhase {
    Streaming { remaining: usize },
    FlushThenCut,
    Done,
}

async fn proxy_handler(State(state): State<Arc<ChaosProxyState>>, req: Request) -> Response {
    state.stats.total_requests.fetch_add(1, Ordering::SeqCst);

    let profile = state
        .profile
        .read()
        .map(|g| g.clone())
        .unwrap_or(NetworkProfile::Clean);

    let req_path = req.uri().path().to_string();

    if let NetworkProfile::Latency {
        path_prefix,
        delay_ms,
    } = &profile
        && req_path.starts_with(path_prefix.as_str())
    {
        state
            .stats
            .latency_injections
            .fetch_add(1, Ordering::SeqCst);
        let bounded_ms = (*delay_ms).min(30_000);
        if bounded_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(bounded_ms)).await;
        }
    }

    if let NetworkProfile::HttpFault {
        path_prefix,
        status_code,
        body,
    } = &profile
        && req_path.starts_with(path_prefix.as_str())
    {
        state.stats.http_faults.fetch_add(1, Ordering::SeqCst);
        let status =
            StatusCode::from_u16(*status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        headers.insert(
            HeaderName::from_static("x-xcloom-chaos"),
            HeaderValue::from_static("http-fault"),
        );
        return (status, headers, body.clone()).into_response();
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_url = format!("{}{}", state.upstream_base_url, path_and_query);

    let method = match reqwest::Method::from_bytes(req.method().as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                [(CONNECTION, HeaderValue::from_static("close"))],
                "unsupported HTTP method for chaos proxy",
            )
                .into_response();
        }
    };

    let (parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, MAX_PROXY_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(CONNECTION, HeaderValue::from_static("close"))],
                format!("request body exceeded limit or failed to read: {err}"),
            )
                .into_response();
        }
    };

    let mut upstream_req = state.client.request(method, &target_url);
    for (name, value) in &parts.headers {
        if is_hop_by_hop_header(name) {
            continue;
        }
        upstream_req = upstream_req.header(name.as_str(), value.as_bytes());
    }
    if !body_bytes.is_empty() {
        upstream_req = upstream_req.body(body_bytes);
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                [(CONNECTION, HeaderValue::from_static("close"))],
                format!("chaos proxy failed to reach upstream '{target_url}': {err}"),
            )
                .into_response();
        }
    };

    state
        .stats
        .forwarded_requests
        .fetch_add(1, Ordering::SeqCst);

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    let mid_stream_cut = match profile {
        NetworkProfile::MidStreamCut { cut_after_bytes } => Some(cut_after_bytes),
        _ => None,
    };

    let mut resp_builder = Response::builder()
        .status(status)
        .header(CONNECTION, HeaderValue::from_static("close"));
    for (name, value) in upstream_resp.headers() {
        let Ok(axum_name) = HeaderName::from_bytes(name.as_str().as_bytes()) else {
            continue;
        };
        if is_hop_by_hop_header(&axum_name) {
            continue;
        }
        if mid_stream_cut.is_some() && axum_name.as_str() == "content-length" {
            // Omit Content-Length so hyper streams headers immediately via chunked encoding
            // without waiting to prefetch cut_after_bytes from slow SSE streams.
            continue;
        }
        if let Ok(axum_val) = HeaderValue::from_bytes(value.as_bytes()) {
            resp_builder = resp_builder.header(axum_name, axum_val);
        }
    }

    let stats = Arc::clone(&state.stats);
    let upstream_stream = upstream_resp.bytes_stream();

    let resp_body = match mid_stream_cut {
        None => {
            let passthrough = upstream_stream.map(move |item| match item {
                Ok(chunk) => {
                    stats
                        .bytes_proxied
                        .fetch_add(chunk.len() as u64, Ordering::SeqCst);
                    Ok::<Bytes, io::Error>(chunk)
                }
                Err(err) => Err(io::Error::other(err)),
            });
            Body::from_stream(passthrough)
        }
        Some(cut_after_bytes) => {
            resp_builder = resp_builder.header(
                HeaderName::from_static("x-xcloom-chaos"),
                HeaderValue::from_static("mid-stream-cut"),
            );
            if let Ok(val) = HeaderValue::from_str(&cut_after_bytes.to_string()) {
                resp_builder =
                    resp_builder.header(HeaderName::from_static("x-xcloom-chaos-cut-bytes"), val);
            }

            let initial_phase = if cut_after_bytes == 0 {
                CutPhase::FlushThenCut
            } else {
                CutPhase::Streaming {
                    remaining: cut_after_bytes,
                }
            };

            let cut_stream = stream::unfold(
                (upstream_stream, initial_phase, stats),
                |(mut upstream, phase, stats)| async move {
                    match phase {
                        CutPhase::Done => None,
                        CutPhase::FlushThenCut => {
                            tokio::task::yield_now().await;
                            tokio::task::yield_now().await;
                            stats.mid_stream_cuts.fetch_add(1, Ordering::SeqCst);
                            let err = io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "xcloom chaos mid-stream cut",
                            );
                            Some((Err(err), (upstream, CutPhase::Done, stats)))
                        }
                        CutPhase::Streaming { mut remaining } => loop {
                            match upstream.next().await {
                                None => return None,
                                Some(Err(err)) => {
                                    return Some((
                                        Err(io::Error::other(err)),
                                        (upstream, CutPhase::Done, stats),
                                    ));
                                }
                                Some(Ok(chunk)) => {
                                    if chunk.is_empty() {
                                        continue;
                                    }
                                    if chunk.len() < remaining {
                                        remaining -= chunk.len();
                                        stats
                                            .bytes_proxied
                                            .fetch_add(chunk.len() as u64, Ordering::SeqCst);
                                        return Some((
                                            Ok(chunk),
                                            (upstream, CutPhase::Streaming { remaining }, stats),
                                        ));
                                    }
                                    let slice = chunk.slice(..remaining);
                                    stats
                                        .bytes_proxied
                                        .fetch_add(slice.len() as u64, Ordering::SeqCst);
                                    return Some((
                                        Ok(slice),
                                        (upstream, CutPhase::FlushThenCut, stats),
                                    ));
                                }
                            }
                        },
                    }
                },
            );
            Body::from_stream(cut_stream)
        }
    };

    resp_builder.body(resp_body).unwrap_or_else(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(CONNECTION, HeaderValue::from_static("close"))],
            format!("failed to construct proxy response: {err}"),
        )
            .into_response()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use proptest::prelude::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::oneshot;

    struct LocalUpstream {
        addr: SocketAddr,
        hits: Arc<AtomicUsize>,
        shutdown_tx: Option<oneshot::Sender<()>>,
        handle: Option<JoinHandle<()>>,
    }

    impl LocalUpstream {
        async fn start(payload: Vec<u8>, sse_chunks: Vec<String>) -> Self {
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_payload = Arc::clone(&hits);
            let hits_sse = Arc::clone(&hits);
            let hits_health = Arc::clone(&hits);
            let payload_arc = Arc::new(payload);
            let sse_arc = Arc::new(sse_chunks);

            let app = Router::new()
                .route(
                    "/api/data",
                    get(move || {
                        let hits = Arc::clone(&hits_payload);
                        let data = Arc::clone(&payload_arc);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            (StatusCode::OK, (*data).clone())
                        }
                    }),
                )
                .route(
                    "/health",
                    get(move || {
                        let hits = Arc::clone(&hits_health);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            (StatusCode::OK, "ok")
                        }
                    }),
                )
                .route(
                    "/events",
                    get(move || {
                        let hits = Arc::clone(&hits_sse);
                        let chunks = Arc::clone(&sse_arc);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let items: Vec<Result<Bytes, io::Error>> =
                                chunks.iter().map(|c| Ok(Bytes::from(c.clone()))).collect();
                            let body = Body::from_stream(stream::iter(items));
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .header("cache-control", "no-cache")
                                .body(body)
                                .unwrap()
                        }
                    }),
                );

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await;
            });

            Self {
                addr,
                hits,
                shutdown_tx: Some(tx),
                handle: Some(handle),
            }
        }

        fn base_url(&self) -> String {
            format!("http://127.0.0.1:{}", self.addr.port())
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    impl Drop for LocalUpstream {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(handle) = self.handle.take() {
                handle.abort();
            }
        }
    }

    fn loopback_client() -> reqwest::Client {
        static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        CLIENT
            .get_or_init(xcloom_core::http_client::loopback_client)
            .clone()
    }

    #[tokio::test]
    async fn clean_blackhole_http_fault_and_recovery_lifecycle() {
        let payload = b"hello-from-upstream-payload".to_vec();
        let sse_chunks = vec![
            "data: event-1\n\n".to_string(),
            "data: event-2\n\n".to_string(),
            "data: event-3\n\n".to_string(),
        ];
        let upstream = LocalUpstream::start(payload.clone(), sse_chunks.clone()).await;
        let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::Clean)
            .await
            .unwrap();
        let client = loopback_client();

        // 1. Clean HTTP + SSE passthrough
        let r1 = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.bytes().await.unwrap().as_ref(), payload.as_slice());

        let r_sse = client
            .get(format!("{}/events", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_sse.status(), StatusCode::OK);
        assert_eq!(r_sse.text().await.unwrap(), sse_chunks.concat());
        let hits_before_fault = upstream.hits();
        assert_eq!(hits_before_fault, 2);

        // 2. BlackholeReset aborts TCP connection without HTTP response and never contacts upstream
        proxy.set_profile(NetworkProfile::BlackholeReset);
        let r_bh = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await;
        assert!(
            r_bh.is_err(),
            "BlackholeReset must abort TCP connection instead of returning HTTP 503"
        );
        assert_eq!(upstream.hits(), hits_before_fault);

        // 3. HttpFault matches only path_prefix, allowing /health to pass through
        proxy.set_profile(NetworkProfile::HttpFault {
            path_prefix: "/api/".to_string(),
            status_code: 502,
            body: b"upstream-fault-injected".to_vec(),
        });
        let r_fault = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_fault.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            r_fault.bytes().await.unwrap().as_ref(),
            b"upstream-fault-injected"
        );
        assert_eq!(upstream.hits(), hits_before_fault);

        let r_health = client
            .get(format!("{}/health", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_health.status(), StatusCode::OK);
        assert_eq!(r_health.text().await.unwrap(), "ok");
        assert_eq!(upstream.hits(), hits_before_fault + 1);

        // 4. Clean recovery
        proxy.set_profile(NetworkProfile::Clean);
        let r_recover = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_recover.status(), StatusCode::OK);
        assert_eq!(
            r_recover.bytes().await.unwrap().as_ref(),
            payload.as_slice()
        );

        let stats = proxy.stats();
        assert_eq!(stats.total_requests, 6);
        assert_eq!(stats.blackhole_resets, 1);
        assert_eq!(stats.http_faults, 1);
        assert_eq!(stats.forwarded_requests, 4);

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn mid_stream_cut_allows_shorter_responses_and_cuts_at_zero_bytes() {
        let short_payload = b"short-10b!".to_vec();
        let upstream = LocalUpstream::start(short_payload.clone(), vec![]).await;
        let proxy = ChaosProxyServer::start(
            upstream.base_url(),
            NetworkProfile::MidStreamCut {
                cut_after_bytes: 32,
            },
        )
        .await
        .unwrap();
        let client = loopback_client();

        // Response shorter than cut_after_bytes completes cleanly with exact bytes.
        let r_short = client
            .get(format!("{}/api/data?q=1", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_short.status(), StatusCode::OK);
        assert_eq!(
            r_short.bytes().await.unwrap().as_ref(),
            short_payload.as_slice()
        );
        assert_eq!(proxy.stats().mid_stream_cuts, 0);

        // cut_after_bytes == 0 delivers 0 bytes and triggers a stream truncation error.
        proxy.set_profile(NetworkProfile::MidStreamCut { cut_after_bytes: 0 });
        let r_zero = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_zero.status(), StatusCode::OK);
        let mut got = Vec::new();
        let mut saw_err = false;
        let mut stream = r_zero.bytes_stream();
        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => got.extend_from_slice(&chunk),
                Err(_) => {
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err);
        assert!(got.is_empty());
        assert_eq!(proxy.stats().mid_stream_cuts, 1);

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn mid_stream_cut_delivers_exact_prefix_and_aborts_sse_stream() {
        let sse_chunks = vec![
            "id: 1\ndata: alpha-payload-001\n\n".to_string(), // 31 bytes
            "id: 2\ndata: beta-payload-002\n\n".to_string(),  // 30 bytes
            "id: 3\ndata: gamma-payload-003\n\n".to_string(), // 31 bytes
        ];
        let full = sse_chunks.concat();
        assert!(full.len() > 32);

        let upstream = LocalUpstream::start(full.as_bytes().to_vec(), sse_chunks).await;
        let proxy = ChaosProxyServer::start(
            upstream.base_url(),
            NetworkProfile::MidStreamCut {
                cut_after_bytes: 32,
            },
        )
        .await
        .unwrap();
        let client = loopback_client();

        let resp = client
            .get(format!("{}/events", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let mut received = Vec::new();
        let mut saw_stream_error = false;
        let mut body_stream = resp.bytes_stream();
        while let Some(next) = body_stream.next().await {
            match next {
                Ok(chunk) => received.extend_from_slice(&chunk),
                Err(_) => {
                    saw_stream_error = true;
                    break;
                }
            }
        }

        assert!(
            saw_stream_error,
            "MidStreamCut must abruptly terminate the HTTP/SSE chunked stream with an error"
        );
        assert_eq!(
            received.len(),
            32,
            "MidStreamCut must emit exact cut_after_bytes before dropping stream"
        );
        assert_eq!(received.as_slice(), &full.as_bytes()[..32]);
        assert_eq!(proxy.stats().mid_stream_cuts, 1);

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn deterministic_drop_matches_exact_schedule_over_http() {
        let upstream = LocalUpstream::start(b"ok-body".to_vec(), vec![]).await;
        let proxy = ChaosProxyServer::start(
            upstream.base_url(),
            NetworkProfile::DeterministicDrop { drop_every_nth: 3 },
        )
        .await
        .unwrap();
        let client = loopback_client();

        let mut statuses = Vec::new();
        for _ in 0..9 {
            let r = client
                .get(format!("{}/api/data", proxy.base_url()))
                .send()
                .await;
            statuses.push(r.ok().map(|resp| resp.status().as_u16()));
        }
        assert_eq!(
            statuses,
            vec![
                Some(200),
                Some(200),
                None,
                Some(200),
                Some(200),
                None,
                Some(200),
                Some(200),
                None,
            ]
        );
        assert_eq!(upstream.hits(), 6);
        assert_eq!(proxy.stats().deterministic_drops, 3);

        // Switching profile resets the schedule back to index 1
        proxy.set_profile(NetworkProfile::DeterministicDrop { drop_every_nth: 2 });
        let mut statuses2 = Vec::new();
        for _ in 0..4 {
            let r = client
                .get(format!("{}/api/data", proxy.base_url()))
                .send()
                .await;
            statuses2.push(r.ok().map(|resp| resp.status().as_u16()));
        }
        assert_eq!(statuses2, vec![Some(200), None, Some(200), None]);

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn blackhole_and_deterministic_drop_emit_zero_http_bytes_over_raw_tcp() {
        // 02-11: Verify over raw TCP that BlackholeReset and DeterministicDrop abort/close
        // the connection with zero HTTP bytes (never returning an HTTP 503 response).
        let upstream = LocalUpstream::start(b"ok".to_vec(), vec![]).await;
        let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::BlackholeReset)
            .await
            .unwrap();

        let mut raw = TcpStream::connect(proxy.addr()).await.unwrap();
        let _ = raw
            .write_all(b"GET /api/data HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let read_res = raw.read_to_end(&mut buf).await;
        assert!(
            buf.is_empty(),
            "BlackholeReset must never send an HTTP response; got {:?}",
            String::from_utf8_lossy(&buf)
        );
        assert!(
            read_res.is_err() || matches!(read_res, Ok(0)),
            "expected TCP reset or immediate EOF, got {read_res:?}"
        );
        assert_eq!(upstream.hits(), 0);
        assert_eq!(proxy.stats().blackhole_resets, 1);

        proxy.set_profile(NetworkProfile::DeterministicDrop { drop_every_nth: 1 });
        let mut raw2 = TcpStream::connect(proxy.addr()).await.unwrap();
        let _ = raw2
            .write_all(b"GET /api/data HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf2 = Vec::new();
        let _ = raw2.read_to_end(&mut buf2).await;
        assert!(
            buf2.is_empty(),
            "DeterministicDrop must never send HTTP 503; got {:?}",
            String::from_utf8_lossy(&buf2)
        );
        assert_eq!(upstream.hits(), 0);
        assert_eq!(proxy.stats().deterministic_drops, 1);

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn chaos_proxy_forwards_3xx_redirects_without_following() {
        // 02-11: Upstream 3xx redirect must reach the client intact rather than being followed by reqwest.
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = Arc::clone(&target_hits);

        let app = Router::new()
            .route(
                "/old",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "/new-destination")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/new-destination",
                get(move || {
                    let hits = Arc::clone(&target_hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, "followed")
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let up_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        let proxy = ChaosProxyServer::start(
            format!("http://127.0.0.1:{}", addr.port()),
            NetworkProfile::Clean,
        )
        .await
        .unwrap();

        let client = xcloom_core::http_client::loopback_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = client
            .get(format!("{}/old", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get("location").and_then(|v| v.to_str().ok()),
            Some("/new-destination")
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "proxy must not follow 3xx redirects on behalf of the client"
        );

        proxy.shutdown().await;
        let _ = tx.send(());
        let _ = up_handle.await;
    }

    #[tokio::test]
    async fn mid_stream_cut_streams_headers_and_first_chunk_immediately_on_slow_sse() {
        // 02-11: Slow SSE upstream emits 13 bytes then waits on a oneshot gate before sending
        // more bytes. Before the fix, MidStreamCut prefetched cut_after_bytes=32 before emitting
        // response headers, deadlocking slow SSE streams.
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        let app = Router::new().route(
            "/slow-sse",
            get(move || {
                let rx_holder = Arc::clone(&release_rx);
                async move {
                    let rx = rx_holder.lock().await.take();
                    let body_stream = stream::unfold((0u8, rx), |(stage, rx)| async move {
                        match stage {
                            0 => Some((
                                Ok::<Bytes, io::Error>(Bytes::from_static(b"data: first\n\n")),
                                (1, rx),
                            )),
                            1 => {
                                if let Some(gate) = rx {
                                    let _ = gate.await;
                                }
                                Some((
                                    Ok::<Bytes, io::Error>(Bytes::from_static(
                                        b"data: second-event-padding-0123456789\n\n",
                                    )),
                                    (2, None),
                                ))
                            }
                            _ => None,
                        }
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(body_stream))
                        .unwrap()
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let up_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        let proxy = ChaosProxyServer::start(
            format!("http://127.0.0.1:{}", addr.port()),
            NetworkProfile::MidStreamCut {
                cut_after_bytes: 32,
            },
        )
        .await
        .unwrap();

        let client = loopback_client();
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.get(format!("{}/slow-sse", proxy.base_url())).send(),
        )
        .await
        .expect("MidStreamCut must emit response headers immediately without waiting for cut_after_bytes")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let mut body_stream = resp.bytes_stream();
        let first_chunk =
            tokio::time::timeout(std::time::Duration::from_secs(5), body_stream.next())
                .await
                .expect("first SSE chunk must arrive before upstream sends remaining bytes")
                .unwrap()
                .unwrap();
        assert_eq!(first_chunk.as_ref(), b"data: first\n\n");

        // Now release the second chunk so total exceeds 32 bytes and triggers the cut.
        let _ = release_tx.send(());

        let mut received = first_chunk.to_vec();
        let mut saw_err = false;
        while let Some(item) = body_stream.next().await {
            match item {
                Ok(chunk) => received.extend_from_slice(&chunk),
                Err(_) => {
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(
            saw_err,
            "MidStreamCut must abort stream once cut_after_bytes is reached"
        );
        assert_eq!(received.len(), 32);
        assert_eq!(proxy.stats().mid_stream_cuts, 1);

        proxy.shutdown().await;
        let _ = tx.send(());
        let _ = up_handle.await;
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        #[test]
        fn prop_deterministic_drop_exact_count_and_periodicity(
            drop_every_nth in 0usize..=17,
            total_requests in 1u64..=120
        ) {
            let mut dropped = 0u64;
            for idx in 1..=total_requests {
                let d = should_drop_request(idx, drop_every_nth);
                if drop_every_nth == 0 {
                    prop_assert!(!d);
                } else {
                    prop_assert_eq!(d, idx % (drop_every_nth as u64) == 0);
                }
                if d {
                    dropped += 1;
                }
            }
            let expected = if drop_every_nth == 0 {
                0
            } else {
                total_requests / (drop_every_nth as u64)
            };
            prop_assert_eq!(dropped, expected);
        }

        #[test]
        fn prop_mid_stream_cut_exact_byte_truncation(
            payload_len in 16usize..=512,
            cut_ratio in 0usize..=100,
        ) {
            let cut_after_bytes = (payload_len * cut_ratio) / 100;
            let payload: Vec<u8> = (0..payload_len)
                .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
                .collect();

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result: (Vec<u8>, bool) = rt.block_on(async {
                let upstream = LocalUpstream::start(payload.clone(), vec![]).await;
                let proxy = ChaosProxyServer::start(
                    upstream.base_url(),
                    NetworkProfile::MidStreamCut { cut_after_bytes },
                )
                .await
                .unwrap();
                let client = loopback_client();
                let resp = client
                    .get(format!("{}/api/data", proxy.base_url()))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);

                let mut got = Vec::new();
                let mut saw_err = false;
                let mut stream = resp.bytes_stream();
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(chunk) => got.extend_from_slice(&chunk),
                        Err(_) => {
                            saw_err = true;
                            break;
                        }
                    }
                }
                proxy.shutdown().await;
                (got, saw_err)
            });

            prop_assert!(result.1, "cut_after_bytes={} <= payload_len={} must error", cut_after_bytes, payload_len);
            prop_assert_eq!(result.0.len(), cut_after_bytes);
            prop_assert_eq!(result.0.as_slice(), &payload[..cut_after_bytes]);
        }
    }

    #[test]
    fn http_fault_body_serializes_utf8_string_and_base64_binary() {
        // UTF-8 body serializes as a plain JSON string, NEVER an integer byte array.
        let utf8_profile = NetworkProfile::HttpFault {
            path_prefix: "/check".to_string(),
            status_code: 503,
            body: br#"{"fault_status":503}"#.to_vec(),
        };
        let v = serde_json::to_value(&utf8_profile).unwrap();
        assert_eq!(
            v["body"].as_str(),
            Some(r#"{"fault_status":503}"#),
            "UTF-8 HttpFault body must serialize as a string, got: {v}"
        );
        let rt: NetworkProfile = serde_json::from_value(v).unwrap();
        assert_eq!(rt, utf8_profile);

        // Non-UTF-8 binary body serializes cleanly as base64 object and round-trips losslessly.
        let bin_profile = NetworkProfile::HttpFault {
            path_prefix: "/bin".to_string(),
            status_code: 502,
            body: vec![0xff, 0x00, 0xfe, 0x80],
        };
        let vb = serde_json::to_value(&bin_profile).unwrap();
        assert_eq!(vb["body"]["encoding"].as_str(), Some("base64"));
        assert!(vb["body"]["data"].as_str().is_some());
        let rtb: NetworkProfile = serde_json::from_value(vb).unwrap();
        assert_eq!(rtb, bin_profile);

        // Legacy integer-array payloads remain deserializable for backwards compatibility.
        let legacy: NetworkProfile = serde_json::from_value(serde_json::json!({
            "profile": "http_fault",
            "path_prefix": "/old",
            "status_code": 500,
            "body": [111, 107]
        }))
        .unwrap();
        assert_eq!(
            legacy,
            NetworkProfile::HttpFault {
                path_prefix: "/old".to_string(),
                status_code: 500,
                body: b"ok".to_vec(),
            }
        );
    }

    #[tokio::test]
    async fn blackhole_stalls_until_client_timeout_and_shuts_down_cleanly() {
        let upstream = LocalUpstream::start(b"ok".to_vec(), vec![]).await;
        let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::Blackhole)
            .await
            .unwrap();

        let client = xcloom_core::http_client::loopback_builder()
            .timeout(std::time::Duration::from_millis(100))
            .build()
            .unwrap();
        let started = std::time::Instant::now();
        let err = client
            .get(format!("{}/api/stall", proxy.base_url()))
            .send()
            .await
            .expect_err("NetworkProfile::Blackhole must stall until client timeout");
        assert!(
            err.is_timeout(),
            "expected client timeout from Blackhole stall (not immediate reset/EOF), got: {err}"
        );
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(80),
            "Blackhole returned too quickly ({:?}); must hold connection open until timeout",
            started.elapsed()
        );
        assert_eq!(upstream.hits(), 0);
        let stats = proxy.stats();
        assert_eq!(stats.blackhole_stalls, 1);
        assert_eq!(stats.blackhole_resets, 0);

        // Open a second raw TCP connection that stays stalled while proxy shuts down:
        // shutdown must cancel the stall task promptly and close the socket cleanly.
        let mut raw = TcpStream::connect(proxy.addr()).await.unwrap();
        raw.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        // A blackhole stall has no deadline of its own: if shutdown did not cancel it, both
        // awaits below would never finish. The limits only turn that hang into a failure.
        tokio::time::timeout(std::time::Duration::from_secs(30), proxy.shutdown())
            .await
            .expect("proxy.shutdown() must cancel stalled blackhole tasks");

        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            raw.read_to_end(&mut buf),
        )
        .await
        .expect("stalled socket must close once proxy shuts down");
        assert!(
            buf.is_empty(),
            "Blackhole must never write HTTP bytes before shutdown"
        );
    }
}
