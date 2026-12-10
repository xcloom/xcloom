#[cfg(target_os = "macos")]
#[path = "replay_host/sys_macos.rs"]
mod sys;
#[cfg(not(target_os = "macos"))]
#[path = "replay_host/sys_stub.rs"]
mod sys;

#[cfg(test)]
mod tests;

use crate::capsule::{ExchangeBody, NetworkExchange, ReproCapsulePayload, VirtualClockSpec};
use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Router;
use bytes::Bytes;
use futures_util::stream;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Header attached to every `504` response returned by `ReplayServer` for unrecorded endpoints.
pub const REPRO_MISS_HEADER: &str = "x-xcloom-repro-miss";

/// Header attached by `libXCLoomReproShim.dylib`'s startup self-check request so `ReplayServer`
/// accounts for shim probes separately from real application HTTP hits.
pub const REPRO_SHIM_PROBE_HEADER: &str = "x-xcloom-shim-probe";

/// Darwin C dynamic library source implementing Mach-O `__DATA,__interpose` for
/// `gettimeofday` and `clock_gettime` (driven by `XCLOOM_REPRO_EPOCH_MS` /
/// `XCLOOM_VIRTUAL_EPOCH_MS`), startup JSONL runtime evidence logging (`XCLOOM_REPRO_LOG`,
/// including UserDefaults/SQLite readback and loopback HTTP replay probe), and the exported
/// `xcloom_repro_lookup_keychain_shadow` lookup helper.
pub static XCLOOM_REPRO_SHIM_C: &str = include_str!("../runtime/repro_shim.c");

/// Apple system frameworks required to link `XCLOOM_REPRO_SHIM_C` cleanly across Apple targets
/// (`macos`, `ios-simulator`).
pub const REPRO_SHIM_APPLE_FRAMEWORKS: &[&str] = &["CoreFoundation", "Foundation", "Security"];

/// System libraries (`-l<name>`) required to link `XCLOOM_REPRO_SHIM_C` (`objc_msgSend`,
/// `objc_getClass`).
pub const REPRO_SHIM_APPLE_LIBRARIES: &[&str] = &["objc"];

/// Canonical Apple clang linker flags for `libXCLoomReproShim.dylib` (`-framework` pairs + `-lobjc`).
pub const REPRO_SHIM_APPLE_LINK_ARGS: &[&str] = &[
    "-framework",
    "CoreFoundation",
    "-framework",
    "Foundation",
    "-framework",
    "Security",
    "-lobjc",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRequest {
    pub method: String,
    pub path_and_query: String,
    pub authorization: Option<String>,
    pub matched: bool,
    pub is_shim_probe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum QueryValuePattern {
    Exact(String),
    Wildcard,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RoutePattern {
    method: String,
    path: String,
    path_segments: Vec<PathSegmentPattern>,
    query: Vec<(String, QueryValuePattern)>,
}

fn is_scrubbed_query_sentinel(val: &str) -> bool {
    let trimmed = val.trim();
    if crate::scrubber::is_redacted_token(trimmed)
        || crate::scrubber::is_keychain_shadow_token(trimmed)
    {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "<redacted>" | "<scrubbed>" | "%3credacted%3e" | "%3cscrubbed%3e" | "***"
    )
}

/// Split a recorded path segment into literal pieces around scrubbed tokens
/// (`XCLOOM_REDACTED_<hex>` / `XCLOOM_KC_SHADOW_<hex>`). Returns `None` when the segment has no
/// redacted token, otherwise the literals (always one more than the number of redacted tokens).
fn split_segment_on_redacted_tokens(segment: &str) -> Option<Vec<&str>> {
    const PREFIXES: [&str; 2] = [
        crate::scrubber::REDACTED_PREFIX,
        crate::scrubber::KEYCHAIN_SHADOW_PREFIX,
    ];
    let mut literals = Vec::new();
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while let Some((pos, prefix_len)) = PREFIXES
        .iter()
        .filter_map(|prefix| segment[i..].find(prefix).map(|rel| (i + rel, prefix.len())))
        .min_by_key(|(pos, _)| *pos)
    {
        let hex_start = pos + prefix_len;
        let mut hex_len = segment.as_bytes()[hex_start..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count()
            .min(64);
        hex_len -= hex_len % 2;
        if hex_len >= 8 {
            literals.push(&segment[lit_start..pos]);
            lit_start = hex_start + hex_len;
            i = lit_start;
        } else {
            i = hex_start;
        }
    }
    if literals.is_empty() {
        return None;
    }
    literals.push(&segment[lit_start..]);
    Some(literals)
}

/// Match one incoming path segment against the literals of a recorded segment whose redacted
/// tokens each stand for one or more arbitrary characters.
fn segment_matches_redacted_tokens(literals: &[String], incoming: &str) -> bool {
    let Some((first, rest)) = literals.split_first() else {
        return false;
    };
    let Some(mut remaining) = incoming.strip_prefix(first.as_str()) else {
        return false;
    };
    let Some((last, middle)) = rest.split_last() else {
        return remaining.is_empty();
    };
    for lit in middle {
        // The redacted token before `lit` consumes at least one character.
        let Some(skip) = remaining.chars().next().map(char::len_utf8) else {
            return false;
        };
        let Some(rel) = remaining[skip..].find(lit.as_str()) else {
            return false;
        };
        remaining = &remaining[skip + rel + lit.len()..];
    }
    remaining.len() > last.len() && remaining.ends_with(last.as_str())
}

/// One `/`-separated recorded path segment. Scrubbed tokens inside a segment match any
/// non-empty text within the same segment of the incoming request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PathSegmentPattern {
    Exact(String),
    RedactedPattern(Vec<String>),
}

fn compile_path_pattern(path: &str) -> Vec<PathSegmentPattern> {
    path.split('/')
        .map(|seg| match split_segment_on_redacted_tokens(seg) {
            Some(lits) => {
                PathSegmentPattern::RedactedPattern(lits.into_iter().map(str::to_string).collect())
            }
            None => PathSegmentPattern::Exact(seg.to_string()),
        })
        .collect()
}

fn path_pattern_matches(pattern: &[PathSegmentPattern], path: &str) -> bool {
    let mut incoming = path.split('/');
    for seg_pat in pattern {
        let Some(seg) = incoming.next() else {
            return false;
        };
        let ok = match seg_pat {
            PathSegmentPattern::Exact(expected) => expected == seg,
            PathSegmentPattern::RedactedPattern(lits) => segment_matches_redacted_tokens(lits, seg),
        };
        if !ok {
            return false;
        }
    }
    incoming.next().is_none()
}

fn split_path_and_query(path_and_query: &str) -> (&str, Vec<(String, String)>) {
    let Some((path, raw_query)) = path_and_query.split_once('?') else {
        return (path_and_query, Vec::new());
    };
    let mut pairs = Vec::new();
    for segment in raw_query.split('&') {
        if segment.is_empty() {
            continue;
        }
        if let Some((k, v)) = segment.split_once('=') {
            pairs.push((k.to_string(), v.to_string()));
        } else {
            pairs.push((segment.to_string(), String::new()));
        }
    }
    pairs.sort();
    (path, pairs)
}

impl RoutePattern {
    fn from_recorded(method: &str, path_and_query: &str) -> Self {
        let (path, pairs) = split_path_and_query(path_and_query);
        let mut query: Vec<(String, QueryValuePattern)> = pairs
            .into_iter()
            .map(|(k, v)| {
                let pat = if is_scrubbed_query_sentinel(&v) {
                    QueryValuePattern::Wildcard
                } else {
                    QueryValuePattern::Exact(v)
                };
                (k, pat)
            })
            .collect();
        query.sort();
        Self {
            method: method.to_ascii_uppercase(),
            path: path.to_string(),
            path_segments: compile_path_pattern(path),
            query,
        }
    }

    /// Rank overlapping matches: fewer redacted path segments first, then more exact query values.
    fn exact_specificity(&self) -> (std::cmp::Reverse<usize>, usize) {
        let redacted_segments = self
            .path_segments
            .iter()
            .filter(|seg| matches!(seg, PathSegmentPattern::RedactedPattern(_)))
            .count();
        let exact_query = self
            .query
            .iter()
            .filter(|(_, pat)| matches!(pat, QueryValuePattern::Exact(_)))
            .count();
        (std::cmp::Reverse(redacted_segments), exact_query)
    }

    fn path_matches(&self, path: &str) -> bool {
        self.path == path || path_pattern_matches(&self.path_segments, path)
    }

    fn matches(&self, method: &str, path: &str, incoming_pairs: &[(String, String)]) -> bool {
        if self.method != method
            || self.query.len() != incoming_pairs.len()
            || !self.path_matches(path)
        {
            return false;
        }
        if self.query.is_empty() {
            return true;
        }

        // Group incoming pairs by key (already sorted by key).
        let mut inc_by_key: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, v) in incoming_pairs {
            inc_by_key.entry(k.as_str()).or_default().push(v.as_str());
        }

        let mut pat_by_key: BTreeMap<&str, Vec<&QueryValuePattern>> = BTreeMap::new();
        for (k, pat) in &self.query {
            pat_by_key.entry(k.as_str()).or_default().push(pat);
        }

        if inc_by_key.len() != pat_by_key.len() {
            return false;
        }

        for (key, pats) in pat_by_key {
            let Some(mut inc_vals) = inc_by_key.remove(key) else {
                return false;
            };
            if inc_vals.len() != pats.len() {
                return false;
            }
            let mut wildcards = 0usize;
            for pat in pats {
                match pat {
                    QueryValuePattern::Exact(expected) => {
                        let Some(pos) = inc_vals.iter().position(|v| *v == expected.as_str())
                        else {
                            return false;
                        };
                        inc_vals.remove(pos);
                    }
                    QueryValuePattern::Wildcard => {
                        wildcards += 1;
                    }
                }
            }
            if inc_vals.len() != wildcards {
                return false;
            }
        }
        true
    }

    fn similarity_score(
        &self,
        method: &str,
        path: &str,
        incoming_pairs: &[(String, String)],
    ) -> usize {
        let mut score = 0usize;
        if self.method == method {
            score += 100;
        }
        if self.path_matches(path) {
            score += 200;
        } else {
            let shared_prefix = self
                .path
                .bytes()
                .zip(path.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            if shared_prefix > 1 {
                score += shared_prefix.min(50);
            }
        }
        for (k, v) in incoming_pairs {
            if self.query.iter().any(|(rk, rpat)| {
                rk == k
                    && match rpat {
                        QueryValuePattern::Exact(ev) => ev == v,
                        QueryValuePattern::Wildcard => true,
                    }
            }) {
                score += 20;
            } else if self.query.iter().any(|(rk, _)| rk == k) {
                score += 5;
            }
        }
        score
    }
}

#[derive(Debug)]
struct RouteBucket {
    pattern: RoutePattern,
    recorded_path_and_query: String,
    exchanges: Vec<NetworkExchange>,
    cursor: AtomicUsize,
}

#[derive(Debug)]
struct ReplayState {
    buckets: Vec<RouteBucket>,
    app_hit_count: AtomicUsize,
    app_miss_count: AtomicUsize,
    shim_probe_hit_count: AtomicUsize,
    shim_probe_miss_count: AtomicUsize,
    observed: Mutex<Vec<ObservedRequest>>,
}

/// Deterministic local replay HTTP/SSE server bound to `127.0.0.1:0`.
pub struct ReplayServer {
    addr: SocketAddr,
    state: Arc<ReplayState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl ReplayServer {
    /// Start a deterministic replay server populated from a capsule's recorded network exchanges.
    pub async fn start(exchanges: Vec<NetworkExchange>) -> Result<Self> {
        let mut grouped: BTreeMap<RoutePattern, Vec<NetworkExchange>> = BTreeMap::new();
        for ex in exchanges {
            let pattern = RoutePattern::from_recorded(&ex.method, &ex.path_and_query);
            grouped.entry(pattern).or_default().push(ex);
        }
        let buckets = grouped
            .into_iter()
            .map(|(pattern, v)| {
                let recorded_path_and_query = v
                    .first()
                    .map(|ex| ex.path_and_query.clone())
                    .unwrap_or_else(|| pattern.path.clone());
                RouteBucket {
                    pattern,
                    recorded_path_and_query,
                    exchanges: v,
                    cursor: AtomicUsize::new(0),
                }
            })
            .collect();

        let state = Arc::new(ReplayState {
            buckets,
            app_hit_count: AtomicUsize::new(0),
            app_miss_count: AtomicUsize::new(0),
            shim_probe_hit_count: AtomicUsize::new(0),
            shim_probe_miss_count: AtomicUsize::new(0),
            observed: Mutex::new(Vec::new()),
        });

        let router = Router::new()
            .fallback(handle_replay_request)
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind ReplayServer to 127.0.0.1:0")?;
        let addr = listener
            .local_addr()
            .context("read bound ReplayServer local address")?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _serve = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _rx = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Count of matched requests sent by the target application (excludes shim self-probes).
    pub fn hit_count(&self) -> usize {
        self.state.app_hit_count.load(Ordering::SeqCst)
    }

    /// Count of matched requests sent by the target application (alias of `hit_count`).
    pub fn app_hit_count(&self) -> usize {
        self.state.app_hit_count.load(Ordering::SeqCst)
    }

    /// Count of unmatched requests sent by the target application (excludes shim self-probes).
    pub fn miss_count(&self) -> usize {
        self.state.app_miss_count.load(Ordering::SeqCst)
    }

    /// Count of unmatched requests sent by the target application (alias of `miss_count`).
    pub fn app_miss_count(&self) -> usize {
        self.state.app_miss_count.load(Ordering::SeqCst)
    }

    /// Count of matched startup self-probe requests tagged with `X-XCLoom-Shim-Probe: 1`.
    pub fn shim_probe_hit_count(&self) -> usize {
        self.state.shim_probe_hit_count.load(Ordering::SeqCst)
    }

    /// Count of unmatched startup self-probe requests tagged with `X-XCLoom-Shim-Probe: 1`.
    pub fn shim_probe_miss_count(&self) -> usize {
        self.state.shim_probe_miss_count.load(Ordering::SeqCst)
    }

    pub fn observed_requests(&self) -> Vec<ObservedRequest> {
        self.state
            .observed
            .lock()
            .expect("observed requests lock")
            .clone()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent = tx.send(());
        }
        let _joined = (&mut self.task).await;
    }
}

impl Drop for ReplayServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent = tx.send(());
        }
        self.task.abort();
    }
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

async fn handle_replay_request(State(state): State<Arc<ReplayState>>, req: Request) -> Response {
    let method = req.method().as_str().to_ascii_uppercase();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let authorization = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let is_shim_probe = req
        .headers()
        .get(REPRO_SHIM_PROBE_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1");

    // Match on exact method + path + non-scrubbed query params, treating scrubbed placeholders
    // (XCLOOM_REDACTED_*, <REDACTED>, <SCRUBBED>) as wildcards. Ignore Authorization/Cookie headers.
    let (path, incoming_pairs) = split_path_and_query(&path_and_query);
    let matched_bucket = state
        .buckets
        .iter()
        .filter(|b| b.pattern.matches(&method, path, &incoming_pairs))
        .max_by_key(|b| b.pattern.exact_specificity());

    let Some(bucket) = matched_bucket else {
        if is_shim_probe {
            state.shim_probe_miss_count.fetch_add(1, Ordering::SeqCst);
        } else {
            state.app_miss_count.fetch_add(1, Ordering::SeqCst);
        }
        if let Ok(mut guard) = state.observed.lock() {
            guard.push(ObservedRequest {
                method: method.clone(),
                path_and_query: path_and_query.clone(),
                authorization,
                matched: false,
                is_shim_probe,
            });
        }
        let closest_recorded = state
            .buckets
            .iter()
            .max_by_key(|b| b.pattern.similarity_score(&method, path, &incoming_pairs))
            .map(|b| {
                serde_json::json!({
                    "method": b.pattern.method,
                    "path_and_query": b.recorded_path_and_query,
                })
            });
        let payload = serde_json::json!({
            "error": "xcloom_repro_miss",
            "method": method,
            "path_and_query": path_and_query,
            "closest_recorded": closest_recorded,
        })
        .to_string();

        let mut resp = Response::new(Body::from(payload));
        *resp.status_mut() = StatusCode::GATEWAY_TIMEOUT;
        resp.headers_mut().insert(
            HeaderName::from_static(REPRO_MISS_HEADER),
            HeaderValue::from_static("1"),
        );
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        return resp;
    };

    if is_shim_probe {
        state.shim_probe_hit_count.fetch_add(1, Ordering::SeqCst);
    } else {
        state.app_hit_count.fetch_add(1, Ordering::SeqCst);
    }
    if let Ok(mut guard) = state.observed.lock() {
        guard.push(ObservedRequest {
            method,
            path_and_query,
            authorization,
            matched: true,
            is_shim_probe,
        });
    }

    // Shim self-probes inspect the first recorded exchange without advancing the app's turn cursor.
    let raw_idx = if is_shim_probe {
        0
    } else {
        bucket.cursor.fetch_add(1, Ordering::SeqCst)
    };
    let idx = raw_idx.min(bucket.exchanges.len().saturating_sub(1));
    let exchange = &bucket.exchanges[idx];

    let status = StatusCode::from_u16(exchange.status).unwrap_or(StatusCode::OK);

    let mut resp = match &exchange.body {
        ExchangeBody::Bytes { data } => {
            let mut r = Response::new(Body::from(data.clone()));
            *r.status_mut() = status;
            r
        }
        ExchangeBody::Sse { frames } => {
            // Emit each recorded SSE frame as its own chunk in a deterministic chunked stream.
            let chunks: Vec<std::result::Result<Bytes, Infallible>> = frames
                .iter()
                .map(|frame| Ok(Bytes::from(frame.to_wire_bytes())))
                .collect();
            let mut r = Response::new(Body::from_stream(stream::iter(chunks)));
            *r.status_mut() = status;
            r.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream; charset=utf-8"),
            );
            r.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache"),
            );
            r
        }
        ExchangeBody::WebSocket { frames } => {
            let chunks: Vec<std::result::Result<Bytes, Infallible>> = frames
                .iter()
                .map(|frame| {
                    let mut line = serde_json::to_vec(frame).unwrap_or_default();
                    line.push(b'\n');
                    Ok(Bytes::from(line))
                })
                .collect();
            let mut r = Response::new(Body::from_stream(stream::iter(chunks)));
            *r.status_mut() = status;
            r.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-ndjson"),
            );
            r.headers_mut().insert(
                HeaderName::from_static("x-xcloom-repro-transport"),
                HeaderValue::from_static("websocket-frames"),
            );
            r
        }
    };

    for (k, v) in &exchange.response_headers {
        if is_hop_by_hop_header(k) {
            continue;
        }
        // Preserve canonical text/event-stream content-type on SSE exchanges.
        if matches!(exchange.body, ExchangeBody::Sse { .. })
            && k.eq_ignore_ascii_case("content-type")
        {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(name, val);
        }
    }

    resp
}

fn ensure_empty_or_absent_dir(dst: &Path) -> Result<bool> {
    match fs::symlink_metadata(dst) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("stat destination {}", dst.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write into symlink destination {}",
                    dst.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "refusing to overwrite existing non-directory destination {}",
                    dst.display()
                );
            }
            let has_entries = fs::read_dir(dst)
                .with_context(|| format!("read destination directory {}", dst.display()))?
                .next()
                .is_some();
            if has_entries {
                bail!(
                    "refusing to overwrite non-empty destination directory {}",
                    dst.display()
                );
            }
            Ok(true)
        }
    }
}

/// Clone a file or directory tree via APFS `clonefile(2)` when supported on the same volume,
/// falling back to a symlink- and permission-preserving recursive copy otherwise.
///
/// Refuses to overwrite existing files, symlinks, or non-empty directories (never calls
/// `remove_dir_all` on `dst`). An existing empty directory is atomically replaced via
/// `fs::remove_dir` before cloning.
///
/// Returns `Ok(true)` if `clonefile(2)` succeeded and `Ok(false)` when fallback copy ran.
pub fn clone_or_copy_entry(src: &Path, dst: &Path) -> Result<bool> {
    if ensure_empty_or_absent_dir(dst)? {
        fs::remove_dir(dst)
            .with_context(|| format!("remove empty destination directory {}", dst.display()))?;
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir {}", parent.display()))?;
    }
    if xcloom_core::fs_clone::try_apfs_clonefile(src, dst) {
        return Ok(true);
    }
    copy_recursive_fallback(src, dst)?;
    Ok(false)
}

/// Write `bytes` to `sandbox_root.join(rel_path)` while refusing to traverse or follow any
/// symlink at any ancestor directory or the target file itself (enforced via `symlink_metadata`
/// on every path component and `O_NOFOLLOW` on Unix).
pub fn write_sandbox_file_nofollow(
    sandbox_root: &Path,
    rel_path: &Path,
    bytes: &[u8],
) -> Result<PathBuf> {
    let root_meta = fs::symlink_metadata(sandbox_root)
        .with_context(|| format!("stat sandbox root {}", sandbox_root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!(
            "sandbox root is not a real directory: {}",
            sandbox_root.display()
        );
    }

    let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => comps.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("sandbox relative path escapes root: {}", rel_path.display());
            }
        }
    }
    if comps.is_empty() {
        bail!("sandbox relative path must not be empty");
    }

    let mut cur = sandbox_root.to_path_buf();
    for dir_comp in &comps[..comps.len() - 1] {
        cur.push(dir_comp);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("create sandbox directory {}", cur.display()))?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("stat sandbox path {}", cur.display()))
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to traverse symlink inside repro sandbox: {}",
                        cur.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "expected directory inside repro sandbox, found non-directory: {}",
                        cur.display()
                    );
                }
            }
        }
    }

    let target = cur.join(comps[comps.len() - 1]);
    match fs::symlink_metadata(&target) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("stat sandbox target {}", target.display()))
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write through symlink inside repro sandbox: {}",
                    target.display()
                );
            }
            if meta.is_dir() {
                bail!(
                    "refusing to overwrite directory inside repro sandbox: {}",
                    target.display()
                );
            }
        }
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&target).with_context(|| {
        format!(
            "open sandbox file without following symlinks: {}",
            target.display()
        )
    })?;
    file.write_all(bytes)
        .with_context(|| format!("write sandbox file {}", target.display()))?;
    Ok(target)
}

fn ensure_dir_chain_no_symlinks(sandbox_root: &Path, rel_dir: &Path) -> Result<PathBuf> {
    let mut cur = sandbox_root.to_path_buf();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        fs::create_dir(&cur)
                            .with_context(|| format!("create sandbox dir {}", cur.display()))?;
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("stat sandbox dir {}", cur.display()));
                    }
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            bail!(
                                "refusing to traverse symlink inside repro sandbox: {}",
                                cur.display()
                            );
                        }
                        if !meta.is_dir() {
                            bail!("expected directory inside repro sandbox: {}", cur.display());
                        }
                    }
                }
            }
            Component::CurDir => {}
            _ => bail!("invalid sandbox relative dir: {}", rel_dir.display()),
        }
    }
    Ok(cur)
}

fn copy_recursive_fallback(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src).with_context(|| format!("stat {}", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return sys::copy_symlink(src, dst);
    }
    if ft.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_recursive_fallback(&child_src, &child_dst)?;
        }
        fs::set_permissions(dst, meta.permissions())?;
    } else {
        fs::copy(src, dst)
            .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))?;
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(())
}

fn validate_relative_slice_path(name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.contains('\0') || name.contains('\\') {
        bail!("invalid sqlite slice path `{name}`");
    }
    let rel = Path::new(name);
    if rel.is_absolute() {
        bail!("sqlite slice path `{name}` must be relative");
    }
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("sqlite slice path `{name}` escapes sandbox root");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("sqlite slice path `{name}` resolved to empty path");
    }
    Ok(clean)
}

/// Normalize a single `XCLOOM_API_REWRITE_HOSTS` host or host:port entry, skipping
/// loopback/empty/redacted values and lowercasing for deterministic allowlist matching.
fn normalize_rewrite_host_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || crate::scrubber::is_redacted_token(trimmed)
        || crate::scrubber::is_keychain_shadow_token(trimmed)
    {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_part = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority)
        .trim();
    if host_part.is_empty() || host_part.contains(char::is_whitespace) || host_part.contains(',') {
        return None;
    }
    let lower = host_part.to_ascii_lowercase();
    let bare_host = if lower.starts_with('[') {
        lower
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or("")
    } else {
        lower.split(':').next().unwrap_or("")
    };
    if matches!(
        bare_host,
        "" | "127.0.0.1" | "localhost" | "::1" | "0.0.0.0"
    ) {
        return None;
    }
    Some(lower)
}

/// Derive deterministic API hostnames (`XCLOOM_API_REWRITE_HOSTS` allowlist entries) from
/// recorded capsule `NetworkExchange` `Host` headers and any absolute URLs in `path_and_query`.
pub fn derive_api_rewrite_hosts(exchanges: &[NetworkExchange]) -> Vec<String> {
    let mut hosts = std::collections::BTreeSet::new();
    for ex in exchanges {
        for (k, v) in &ex.request_headers {
            if k.eq_ignore_ascii_case("host")
                && let Some(norm) = normalize_rewrite_host_entry(v)
            {
                hosts.insert(norm);
            }
        }
        let pq = ex.path_and_query.trim();
        if (pq.starts_with("http://") || pq.starts_with("https://"))
            && let Some(norm) = normalize_rewrite_host_entry(pq)
        {
            hosts.insert(norm);
        }
    }
    hosts.into_iter().collect()
}

/// Merge explicit `--api-rewrite-hosts` entries with capsule-derived hostnames into a
/// normalized, deduplicated allowlist ready for `XCLOOM_API_REWRITE_HOSTS`.
pub fn merge_api_rewrite_hosts(explicit: &[String], derived: &[String]) -> Vec<String> {
    let mut hosts = std::collections::BTreeSet::new();
    for entry in explicit.iter().chain(derived.iter()) {
        for token in entry.split(',') {
            if let Some(norm) = normalize_rewrite_host_entry(token) {
                hosts.insert(norm);
            }
        }
    }
    hosts.into_iter().collect()
}

/// Construct deterministic Foundation `NSArgumentDomain` locale and language launch flags
/// (`-AppleLocale <locale> -AppleLanguages (<bcp47>)`) matching `virtual_clock.locale_id`.
pub fn locale_launch_args_for_clock(virtual_clock: &VirtualClockSpec) -> Vec<String> {
    let base_locale = virtual_clock
        .locale_id
        .split('.')
        .next()
        .unwrap_or("en_US")
        .trim();
    let apple_locale = if base_locale.is_empty() {
        "en_US".to_string()
    } else {
        base_locale.replace('-', "_")
    };
    let bcp47 = apple_locale.replace('_', "-");
    vec![
        "-AppleLocale".to_string(),
        apple_locale,
        "-AppleLanguages".to_string(),
        format!("({bcp47})"),
    ]
}

/// On-disk materialized sandbox hydrated from a decrypted `ReproCapsulePayload`.
#[derive(Debug, Clone)]
pub struct MaterializedSandbox {
    pub root_dir: PathBuf,
    pub sqlite_paths: BTreeMap<String, PathBuf>,
    pub user_defaults_path: PathBuf,
    pub keychain_shadow_json_path: PathBuf,
    pub keychain_shadow_tsv_path: PathBuf,
    pub virtual_clock_path: PathBuf,
    pub breadcrumbs_path: PathBuf,
    pub virtual_clock: VirtualClockSpec,
    pub api_rewrite_hosts: Vec<String>,
    pub used_apfs_clonefile: bool,
}

impl MaterializedSandbox {
    /// Construct the deterministic environment variables for launching a target process
    /// against this materialized sandbox, virtual clock shim, and local `ReplayServer`.
    pub fn child_env(
        &self,
        shim_dylib: Option<&Path>,
        replay_base_url: Option<&str>,
    ) -> Vec<(String, String)> {
        self.child_env_with_rewrite_hosts(shim_dylib, replay_base_url, &[])
    }

    /// Like [`Self::child_env`], merging `extra_rewrite_hosts` with hosts derived from the capsule
    /// into `XCLOOM_API_REWRITE_HOSTS` whenever `replay_base_url` is set.
    pub fn child_env_with_rewrite_hosts(
        &self,
        shim_dylib: Option<&Path>,
        replay_base_url: Option<&str>,
        extra_rewrite_hosts: &[String],
    ) -> Vec<(String, String)> {
        let mut env = vec![
            (
                "XCLOOM_VIRTUAL_EPOCH_MS".to_string(),
                self.virtual_clock.anchor_unix_ms.to_string(),
            ),
            ("TZ".to_string(), self.virtual_clock.timezone_iana.clone()),
            ("LANG".to_string(), self.virtual_clock.locale_id.clone()),
            (
                "XCLOOM_KEYCHAIN_SHADOW_PATH".to_string(),
                self.keychain_shadow_tsv_path.display().to_string(),
            ),
            (
                "XCLOOM_REPRO_SANDBOX_DIR".to_string(),
                self.root_dir.display().to_string(),
            ),
        ];
        if let Some(url) = replay_base_url {
            env.push(("XCLOOM_REPRO_BASE_URL".to_string(), url.to_string()));
            env.push(("XCLOOM_REPRO_MOCK_URL".to_string(), url.to_string()));
            let merged_hosts =
                merge_api_rewrite_hosts(extra_rewrite_hosts, &self.api_rewrite_hosts);
            if !merged_hosts.is_empty() {
                env.push((
                    "XCLOOM_API_REWRITE_HOSTS".to_string(),
                    merged_hosts.join(","),
                ));
            }
        }
        if let Some(dylib) = shim_dylib {
            sys::append_dyld_insert_env(&mut env, dylib);
        }
        env
    }

    /// Construct deterministic `SIMCTL_CHILD_*` environment variables for launching an iOS
    /// Simulator app via `xcrun simctl launch` against this sandbox, shim dylib, and `ReplayServer`.
    pub fn simctl_child_env(
        &self,
        shim_dylib: Option<&Path>,
        replay_base_url: Option<&str>,
    ) -> Vec<(String, String)> {
        self.simctl_child_env_with_rewrite_hosts(shim_dylib, replay_base_url, &[])
    }

    /// Like [`Self::simctl_child_env`], merging `extra_rewrite_hosts` with hosts derived from the
    /// capsule into `SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS` whenever `replay_base_url` is set.
    pub fn simctl_child_env_with_rewrite_hosts(
        &self,
        shim_dylib: Option<&Path>,
        replay_base_url: Option<&str>,
        extra_rewrite_hosts: &[String],
    ) -> Vec<(String, String)> {
        let mut env = Vec::with_capacity(10);
        if let Some(dylib) = shim_dylib {
            env.push((
                "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES".to_string(),
                dylib.display().to_string(),
            ));
        }
        let epoch_str = self.virtual_clock.anchor_unix_ms.to_string();
        env.push((
            "SIMCTL_CHILD_XCLOOM_VIRTUAL_EPOCH_MS".to_string(),
            epoch_str.clone(),
        ));
        env.push(("SIMCTL_CHILD_XCLOOM_REPRO_EPOCH_MS".to_string(), epoch_str));
        env.push((
            "SIMCTL_CHILD_TZ".to_string(),
            self.virtual_clock.timezone_iana.clone(),
        ));
        env.push((
            "SIMCTL_CHILD_LANG".to_string(),
            self.virtual_clock.locale_id.clone(),
        ));
        env.push((
            "SIMCTL_CHILD_XCLOOM_KEYCHAIN_SHADOW_PATH".to_string(),
            self.keychain_shadow_tsv_path.display().to_string(),
        ));
        env.push((
            "SIMCTL_CHILD_XCLOOM_REPRO_SANDBOX_DIR".to_string(),
            self.root_dir.display().to_string(),
        ));
        if let Some(url) = replay_base_url {
            env.push((
                "SIMCTL_CHILD_XCLOOM_REPRO_BASE_URL".to_string(),
                url.to_string(),
            ));
            env.push((
                "SIMCTL_CHILD_XCLOOM_REPRO_MOCK_URL".to_string(),
                url.to_string(),
            ));
            let merged_hosts =
                merge_api_rewrite_hosts(extra_rewrite_hosts, &self.api_rewrite_hosts);
            if !merged_hosts.is_empty() {
                env.push((
                    "SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS".to_string(),
                    merged_hosts.join(","),
                ));
            }
        }
        env
    }

    /// Construct deterministic Foundation `NSArgumentDomain` locale and language launch flags
    /// (`-AppleLocale <locale> -AppleLanguages (<bcp47>)`) matching `virtual_clock.locale_id`.
    pub fn launch_args(&self) -> Vec<String> {
        locale_launch_args_for_clock(&self.virtual_clock)
    }
}

/// Hydrate a repro sandbox directory from a decrypted `ReproCapsulePayload`.
///
/// When `base_app_container` is provided, the container is cloned into `destination_dir`
/// using APFS `clonefile(2)` (O(1) copy-on-write on macOS APFS) before overlaying the
/// minimal SQLite slices and shadow manifests. Stale `-wal`/`-shm` sidecars for overlaid
/// SQLite files are removed so untouched base pages cannot leak into replay.
pub fn materialize_repro_sandbox(
    payload: &ReproCapsulePayload,
    base_app_container: Option<&Path>,
    destination_dir: &Path,
) -> Result<MaterializedSandbox> {
    // Validate destination and all slice paths before creating or cloning any files.
    ensure_empty_or_absent_dir(destination_dir)?;
    let mut validated_slices: Vec<(&String, PathBuf, &Vec<u8>)> =
        Vec::with_capacity(payload.sqlite_slices.len());
    for (name, bytes) in &payload.sqlite_slices {
        let rel = validate_relative_slice_path(name)?;
        validated_slices.push((name, rel, bytes));
    }

    let used_apfs_clonefile = if let Some(base_dir) = base_app_container {
        if !base_dir.is_dir() {
            bail!(
                "base app container directory does not exist: {}",
                base_dir.display()
            );
        }
        clone_or_copy_entry(base_dir, destination_dir)?
    } else {
        fs::create_dir_all(destination_dir)
            .with_context(|| format!("create sandbox dir {}", destination_dir.display()))?;
        false
    };

    ensure_dir_chain_no_symlinks(destination_dir, Path::new("sqlite"))?;

    let mut sqlite_paths = BTreeMap::new();
    for (name, rel, bytes) in validated_slices {
        let rel_in_sandbox = Path::new("sqlite").join(&rel);
        if let Some(parent_rel) = rel_in_sandbox.parent() {
            ensure_dir_chain_no_symlinks(destination_dir, parent_rel)?;
        }
        let dst_db = destination_dir.join(&rel_in_sandbox);
        // Check target and WAL/SHM sidecars using symlink_metadata (handles dangling symlinks too).
        for suffix in ["", "-wal", "-shm"] {
            let mut os = dst_db.as_os_str().to_os_string();
            if !suffix.is_empty() {
                os.push(suffix);
            }
            let p = Path::new(&os);
            match fs::symlink_metadata(p) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to touch or write through symlink inside repro sandbox: {}",
                            p.display()
                        );
                    }
                    if meta.is_dir() {
                        bail!(
                            "refusing to overwrite directory at sqlite slice path: {}",
                            p.display()
                        );
                    }
                    fs::remove_file(p)
                        .with_context(|| format!("remove stale sqlite file {}", p.display()))?;
                }
            }
        }
        let written_db = write_sandbox_file_nofollow(destination_dir, &rel_in_sandbox, bytes)
            .with_context(|| format!("write sqlite slice {}", dst_db.display()))?;
        sqlite_paths.insert(name.clone(), written_db);
    }

    let user_defaults_path = write_sandbox_file_nofollow(
        destination_dir,
        Path::new("repro/user_defaults.json"),
        &serde_json::to_vec_pretty(&payload.user_defaults_json)?,
    )?;

    let keychain_shadow_json_path = write_sandbox_file_nofollow(
        destination_dir,
        Path::new("repro/keychain_shadow.json"),
        &serde_json::to_vec_pretty(&payload.keychain_shadow)?,
    )?;

    let tsv = payload.keychain_shadow.to_tsv()?;
    let keychain_shadow_tsv_path = write_sandbox_file_nofollow(
        destination_dir,
        Path::new("repro/keychain_shadow.tsv"),
        tsv.as_bytes(),
    )?;

    let virtual_clock_path = write_sandbox_file_nofollow(
        destination_dir,
        Path::new("repro/virtual_clock.json"),
        &serde_json::to_vec_pretty(&payload.virtual_clock)?,
    )?;

    let breadcrumbs_path = write_sandbox_file_nofollow(
        destination_dir,
        Path::new("repro/breadcrumbs.json"),
        &serde_json::to_vec_pretty(&payload.ui_breadcrumbs)?,
    )?;

    Ok(MaterializedSandbox {
        root_dir: destination_dir.to_path_buf(),
        sqlite_paths,
        user_defaults_path,
        keychain_shadow_json_path,
        keychain_shadow_tsv_path,
        virtual_clock_path,
        breadcrumbs_path,
        virtual_clock: payload.virtual_clock.clone(),
        api_rewrite_hosts: derive_api_rewrite_hosts(&payload.network_exchanges),
        used_apfs_clonefile,
    })
}

/// Compile `XCLOOM_REPRO_SHIM_C` into a Darwin `.dylib` via `clang -dynamiclib`.
///
/// Fails explicitly if `clang` is missing or compilation produces any error or warning.
/// Compile `XCLOOM_REPRO_SHIM_C` into a macOS Darwin `.dylib` via `clang -dynamiclib`.
pub fn compile_repro_shim_dylib(output_dylib: &Path) -> Result<PathBuf> {
    compile_repro_shim_dylib_for_platform(output_dylib, "macos")
}

/// Compile `XCLOOM_REPRO_SHIM_C` into a Darwin `.dylib` for `"macos"` (`LC_BUILD_VERSION` platform `1`)
/// or `"ios-simulator"` / `"iphonesimulator"` (`LC_BUILD_VERSION` platform `7`).
pub fn compile_repro_shim_dylib_for_platform(
    output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    sys::compile_repro_shim_dylib_for_platform(output_dylib, platform)
}

/// Compile `XCLOOM_SQLITE_TRACE_C` into a Darwin `.dylib` (`libXCLoomSqliteTrace.dylib`) for
/// `"macos"` (`LC_BUILD_VERSION` platform `1`) or `"ios-simulator"` (`LC_BUILD_VERSION` platform `7`),
/// linking `libsqlite3` and auto-registering `xcloom_trace_vfs` when `XCLOOM_SQLITE_TRACE_OUT` is set.
pub fn compile_sqlite_trace_dylib_for_platform(
    output_dylib: &Path,
    platform: &str,
) -> Result<PathBuf> {
    sys::compile_sqlite_trace_dylib_for_platform(output_dylib, platform)
}
