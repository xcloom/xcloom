//! Open-core HTTP L2 Remote Direct-CAS server (`xcloom cas serve`).
//!
//! Speaks the exact `/v1/direct-cas/*` wire protocol consumed by [`crate::DirectRemoteCasClient`],
//! adding production multi-tenant controls completely inside open-core `xcloom-cas` (zero dependency
//! on closed-source `xcloom-server`):
//!
//! - Constant-time Bearer token authentication with optional read-only and namespace-pinned tokens.
//! - Tenant/namespace isolation via `X-XCLoom-Namespace` header and separate on-disk directories.
//! - Bounded disk quota with scan-resistant S3-FIFO eviction (small probation FIFO, main protected
//!   FIFO, and ghost ring) plus optional age-based expiry.
//! - Additive manifest merging (`?merge=1` or `X-XCLoom-Manifest-Merge: true`) for cross-repo
//!   per-pin SPM scopes so multiple repositories sharing one external package never clobber each
//!   other's compiled targets.
//! - Structured JSON and Prometheus text `/metrics` endpoint (hit rates, bytes served/ingested,
//!   blob counts, eviction counts, and per-operation latency histograms).

#![allow(clippy::result_large_err)]

use crate::direct_batch::{
    decode_direct_cas_batch, encode_direct_cas_batch, DirectCasBatchItem,
    DirectCasBatchPutResponse, DIRECT_CAS_BATCH_CONTENT_TYPE, MAX_DIRECT_BATCH_DECOMPRESSED_BYTES,
    MAX_DIRECT_BATCH_FETCH_RESPONSE_BYTES, MAX_DIRECT_BATCH_ITEMS,
};
use crate::direct_remote::{
    is_valid_direct_cas_bucket, is_valid_direct_cas_key, is_valid_direct_cas_scope_key,
    verify_direct_cas_blob_envelope, DirectCasBlobPutResponse, DirectCasManifest,
    DirectCasManifestEntry, DirectCasManifestPutResponse, DirectCasMissingRequest,
    DirectCasMissingResponse, DIRECT_CAS_BLOB_CONTENT_TYPE, DIRECT_CAS_BLOB_SHA256_HEADER,
    MAX_DIRECT_CAS_BLOB_WIRE_BYTES, MAX_DIRECT_CAS_MANIFEST_ENTRIES, MAX_DIRECT_CAS_MISSING_BATCH,
};
use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use xcloom_core::constant_time_eq;

mod disk_index;
mod metrics;
mod routes;
mod state;

use disk_index::{BlobId, CasDiskIndex};
pub use disk_index::{S3FifoIndex, S3FifoPutResult, S3FifoStats};
pub use metrics::{
    DirectCasHttpMetrics, DirectCasLatencySnapshots, DirectCasMetricsSnapshot,
    LatencyHistogramSnapshot,
};
pub use routes::build_direct_cas_router;
use state::{
    authorize_metrics_request, authorize_request, json_err, system_now_unix_secs,
    write_atomic_bytes, DirectCasHttpState,
};

/// HTTP header selecting the logical tenant/namespace on an open-core remote Direct-CAS server.
pub const DIRECT_CAS_NAMESPACE_HEADER: &str = "x-xcloom-namespace";
/// HTTP header enabling additive manifest merge on `PUT /v1/direct-cas/manifest/:scope_key`.
pub const DIRECT_CAS_MANIFEST_MERGE_HEADER: &str = "x-xcloom-manifest-merge";
/// Default namespace used when neither token pinning nor `X-XCLoom-Namespace` specifies one.
pub const DEFAULT_DIRECT_CAS_NAMESPACE: &str = "default";

static ATOMIC_FILE_SEQ: AtomicU64 = AtomicU64::new(1);
static BLOB_FILE_GEN: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct AuthorizedNamespace(String);

fn is_orphaned_tmp_filename(fname: &str) -> bool {
    fname.contains(".tmp.")
}

fn parse_blob_filename(fname: &str) -> Option<(String, u64)> {
    let stem = fname.strip_suffix(".xdc1")?;
    if let Some((key, g_str)) = stem.rsplit_once(".g")
        && !g_str.is_empty()
        && g_str.bytes().all(|b| b.is_ascii_digit())
        && is_valid_direct_cas_key(key)
        && let Ok(gen_num) = g_str.parse::<u64>()
    {
        return Some((key.to_string(), gen_num));
    }
    if is_valid_direct_cas_key(stem) {
        return Some((stem.to_string(), 0));
    }
    None
}

/// Validate a tenant/namespace identifier: 1..=64 lowercase ASCII `[a-z0-9._-]`,
/// rejecting `.`, `..`, embedded `..`, slashes, whitespace, and control characters.
pub fn is_valid_direct_cas_namespace(ns: &str) -> bool {
    if ns.is_empty() || ns.len() > 64 || ns == "." || ns == ".." || ns.contains("..") {
        return false;
    }
    ns.bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Bearer token policy for the open-core HTTP Direct-CAS server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasAuthToken {
    /// Secret Bearer token string (compared in constant time).
    pub token: String,
    /// Optional pinned tenant/namespace. When `Some(ns)`, this token may only access `ns` and
    /// presenting any other `X-XCLoom-Namespace` header returns `403 Forbidden`.
    #[serde(default)]
    pub namespace: Option<String>,
    /// When `true`, write endpoints (`PUT`) return `403 Forbidden`.
    #[serde(default)]
    pub read_only: bool,
}

impl CasAuthToken {
    pub fn read_write(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            namespace: None,
            read_only: false,
        }
    }

    pub fn read_only_token(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            namespace: None,
            read_only: true,
        }
    }

    pub fn pinned(token: impl Into<String>, namespace: impl Into<String>, read_only: bool) -> Self {
        Self {
            token: token.into(),
            namespace: Some(namespace.into()),
            read_only,
        }
    }
}

/// Configuration for [`start_direct_cas_http_server`] and [`build_direct_cas_router`].
#[derive(Debug, Clone)]
pub struct DirectCasHttpServerConfig {
    /// Directory storing `namespaces/<ns>/{blobs,manifests}`.
    pub storage_dir: PathBuf,
    /// Bind address (e.g. `127.0.0.1:0` or `0.0.0.0:1925`).
    pub listen_addr: SocketAddr,
    /// Configured Bearer tokens. If empty, `allow_unauthenticated_loopback` must be `true`
    /// and `listen_addr` must be loopback.
    pub tokens: Vec<CasAuthToken>,
    /// Default namespace when a request omits `X-XCLoom-Namespace` and the token is unpinned.
    pub default_namespace: String,
    /// Bounded disk quota across all stored blobs in bytes (`0` = unbounded).
    pub max_bytes: u64,
    /// Optional maximum age in seconds before stored blobs are eligible for eviction (`0` = none).
    pub max_age_secs: u64,
    /// Explicit opt-in for unauthenticated loopback-only local dev usage when `tokens` is empty.
    pub allow_unauthenticated_loopback: bool,
    /// When `true`, `/metrics` also requires a valid Bearer token even from loopback.
    pub metrics_require_auth: bool,
    /// Wall clock in whole Unix seconds for TTL stamps and expiry checks (tests inject one).
    pub now_unix_secs: fn() -> u64,
}

impl DirectCasHttpServerConfig {
    pub fn new(storage_dir: PathBuf, listen_addr: SocketAddr) -> Self {
        Self {
            storage_dir,
            listen_addr,
            tokens: Vec::new(),
            default_namespace: DEFAULT_DIRECT_CAS_NAMESPACE.to_string(),
            max_bytes: 20 * 1024 * 1024 * 1024, // 20 GiB default cap
            max_age_secs: 0,
            allow_unauthenticated_loopback: false,
            metrics_require_auth: false,
            now_unix_secs: system_now_unix_secs,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !is_valid_direct_cas_namespace(&self.default_namespace) {
            bail!(
                "invalid default_namespace '{}': expected 1..=64 [a-z0-9._-] without '..'",
                self.default_namespace
            );
        }
        for (idx, tok) in self.tokens.iter().enumerate() {
            if tok.token.trim().is_empty() {
                bail!("CAS auth token #{idx} is empty");
            }
            if let Some(ref ns) = tok.namespace
                && !is_valid_direct_cas_namespace(ns)
            {
                bail!(
                        "CAS auth token #{idx} has invalid pinned namespace '{ns}': expected 1..=64 [a-z0-9._-] without '..'"
                    );
            }
        }
        if self.tokens.is_empty() {
            if !self.allow_unauthenticated_loopback {
                bail!(
                    "refusing to start remote CAS server without Bearer tokens (configure --token / --token-file / --tokens-json or explicitly pass --allow-unauthenticated-loopback on 127.0.0.1)"
                );
            }
            if !self.listen_addr.ip().is_loopback() {
                bail!(
                    "refusing unauthenticated remote CAS bind on non-loopback address {}",
                    self.listen_addr
                );
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Public Router & Server Lifecycle
// ---------------------------------------------------------------------------

/// Handle to a running open-core HTTP L2 Direct-CAS server.
pub struct DirectCasHttpServerHandle {
    pub listen_addr: SocketAddr,
    pub base_url: String,
    pub metrics: Arc<DirectCasHttpMetrics>,
    pub max_bytes: u64,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl DirectCasHttpServerHandle {
    pub fn metrics_snapshot(&self) -> DirectCasMetricsSnapshot {
        self.metrics.snapshot(self.max_bytes)
    }

    pub async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}

impl Drop for DirectCasHttpServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            j.abort();
        }
    }
}

/// Bind and start the open-core HTTP L2 Direct-CAS server in a background Tokio task.
pub async fn start_direct_cas_http_server(
    config: DirectCasHttpServerConfig,
) -> Result<DirectCasHttpServerHandle> {
    let bind_addr = config.listen_addr;
    let max_bytes = config.max_bytes;
    let (router, metrics) = build_direct_cas_router(config)?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("binding direct-CAS HTTP server on {bind_addr}"))?;
    let listen_addr = listener.local_addr()?;
    let base_url = format!("http://{listen_addr}");

    let (tx, rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let svc = router.into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(listener, svc)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });

    Ok(DirectCasHttpServerHandle {
        listen_addr,
        base_url,
        metrics,
        max_bytes,
        shutdown_tx: Some(tx),
        join: Some(join),
    })
}

#[cfg(test)]
#[path = "http_server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "http_server_batch_tests.rs"]
mod http_server_batch_tests;
