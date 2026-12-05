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
mod tests {
    use super::disk_index::S3FIFO_MIN_GHOST_CAP;
    use super::*;
    use crate::direct_remote::pack_direct_cas_entry;
    use std::collections::HashSet;
    use tempfile::TempDir;

    fn make_test_blob(td: &Path, bucket: &str, key: &str, payload: &[u8]) -> (Vec<u8>, String) {
        let f = td.join(format!("src-{key}"));
        fs::write(&f, payload).unwrap();
        pack_direct_cas_entry(bucket, key, &f, 1).unwrap()
    }

    #[test]
    fn namespace_validation_rejects_traversal_and_uppercase() {
        for ok in ["default", "team-ios", "org_01.prod", "a"] {
            assert!(is_valid_direct_cas_namespace(ok), "expected valid: {ok}");
        }
        for bad in ["", ".", "..", "a..b", "a/b", "Team", "team space", "../etc"] {
            assert!(
                !is_valid_direct_cas_namespace(bad),
                "expected invalid: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn server_enforces_auth_read_only_and_tenant_namespace_isolation() {
        let td = TempDir::new().unwrap();
        let mut cfg = DirectCasHttpServerConfig::new(
            td.path().join("cas-store"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.tokens = vec![
            CasAuthToken::pinned("tok-alpha-rw", "team-alpha", false),
            CasAuthToken::pinned("tok-alpha-ro", "team-alpha", true),
            CasAuthToken::pinned("tok-beta-rw", "team-beta", false),
            CasAuthToken::read_write("tok-admin"),
        ];
        let mut srv = start_direct_cas_http_server(cfg).await.unwrap();
        let http = xcloom_core::http_client::loopback_client();

        let key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.o";
        let (wire, _sha) = make_test_blob(td.path(), "clang", key, b"alpha-secret-object");
        let blob_url = format!("{}/v1/direct-cas/blob/clang/{key}", srv.base_url);

        // 1. Missing token -> 401; wrong token -> 403.
        assert_eq!(
            http.get(&blob_url).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.get(&blob_url)
                .bearer_auth("wrong-token")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 2. Read-only token cannot PUT -> 403.
        assert_eq!(
            http.put(&blob_url)
                .bearer_auth("tok-alpha-ro")
                .body(wire.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 3. Pinned alpha token cannot request team-beta namespace -> 403.
        assert_eq!(
            http.put(&blob_url)
                .bearer_auth("tok-alpha-rw")
                .header(DIRECT_CAS_NAMESPACE_HEADER, "team-beta")
                .body(wire.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 4. Pinned alpha token writes cleanly into team-alpha (implicitly pinned).
        let put_ok = http
            .put(&blob_url)
            .bearer_auth("tok-alpha-rw")
            .body(wire.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(put_ok.status(), StatusCode::OK);

        // 5. Read-only alpha token reads team-alpha blob cleanly (200).
        let get_alpha = http
            .get(&blob_url)
            .bearer_auth("tok-alpha-ro")
            .send()
            .await
            .unwrap();
        assert_eq!(get_alpha.status(), StatusCode::OK);
        assert_eq!(get_alpha.bytes().await.unwrap().as_ref(), wire.as_slice());

        // 6. Beta tenant is strictly isolated: sees 404 on blob and missing check reports missing!
        let get_beta = http
            .get(&blob_url)
            .bearer_auth("tok-beta-rw")
            .send()
            .await
            .unwrap();
        assert_eq!(get_beta.status(), StatusCode::NOT_FOUND);

        let missing_beta: DirectCasMissingResponse = http
            .post(format!("{}/v1/direct-cas/missing", srv.base_url))
            .bearer_auth("tok-beta-rw")
            .json(&vec![crate::DirectCasRef {
                bucket: "clang".into(),
                key: key.into(),
            }])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(missing_beta.missing.len(), 1);

        // 7. Unpinned admin token can explicitly address team-alpha via X-XCLoom-Namespace.
        let get_admin_alpha = http
            .get(&blob_url)
            .bearer_auth("tok-admin")
            .header(DIRECT_CAS_NAMESPACE_HEADER, "team-alpha")
            .send()
            .await
            .unwrap();
        assert_eq!(get_admin_alpha.status(), StatusCode::OK);
        let get_admin_default = http
            .get(&blob_url)
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap();
        assert_eq!(get_admin_default.status(), StatusCode::NOT_FOUND);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn server_enforces_bounded_disk_quota_with_deterministic_lru_eviction() {
        let td = TempDir::new().unwrap();
        let k1 = "1111111111111111111111111111111111111111111111111111111111111111.o";
        let k2 = "2222222222222222222222222222222222222222222222222222222222222222.o";
        let k3 = "3333333333333333333333333333333333333333333333333333333333333333.o";

        // Build 3 incompressible-ish deterministic payloads of ~4 KiB each.
        let p1: Vec<u8> = (0..4096u32).map(|i| ((i * 73 + 17) & 0xFF) as u8).collect();
        let p2: Vec<u8> = (0..4096u32)
            .map(|i| ((i * 131 + 53) & 0xFF) as u8)
            .collect();
        let p3: Vec<u8> = (0..4096u32)
            .map(|i| ((i * 197 + 91) & 0xFF) as u8)
            .collect();

        let (w1, _) = make_test_blob(td.path(), "clang", k1, &p1);
        let (w2, _) = make_test_blob(td.path(), "clang", k2, &p2);
        let (w3, _) = make_test_blob(td.path(), "clang", k3, &p3);

        // Quota fits exactly 2 blobs, never 3!
        let max_bytes = (w1.len() + w2.len() + 64) as u64;
        let mut cfg = DirectCasHttpServerConfig::new(
            td.path().join("lru-store"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.tokens = vec![CasAuthToken::read_write("tok-lru")];
        cfg.max_bytes = max_bytes;

        let mut srv = start_direct_cas_http_server(cfg).await.unwrap();
        let http = xcloom_core::http_client::loopback_client();

        // Put k1, then k2. Both fit.
        for (k, w) in [(k1, &w1), (k2, &w2)] {
            let st = http
                .put(format!("{}/v1/direct-cas/blob/clang/{k}", srv.base_url))
                .bearer_auth("tok-lru")
                .body(w.clone())
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(st, StatusCode::OK);
        }

        // Touch k1 via GET so k2 becomes least-recently-used!
        assert_eq!(
            http.get(format!("{}/v1/direct-cas/blob/clang/{k1}", srv.base_url))
                .bearer_auth("tok-lru")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Put k3 -> quota exceeded -> MUST deterministically evict k2 while preserving k1 and k3!
        assert_eq!(
            http.put(format!("{}/v1/direct-cas/blob/clang/{k3}", srv.base_url))
                .bearer_auth("tok-lru")
                .body(w3.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        assert_eq!(
            http.get(format!("{}/v1/direct-cas/blob/clang/{k1}", srv.base_url))
                .bearer_auth("tok-lru")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
            "recently accessed k1 must survive LRU eviction"
        );
        assert_eq!(
            http.get(format!("{}/v1/direct-cas/blob/clang/{k3}", srv.base_url))
                .bearer_auth("tok-lru")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
            "newly stored k3 must survive LRU eviction"
        );
        assert_eq!(
            http.get(format!("{}/v1/direct-cas/blob/clang/{k2}", srv.base_url))
                .bearer_auth("tok-lru")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "least-recently-used k2 must have been evicted"
        );

        let snap = srv.metrics_snapshot();
        assert_eq!(snap.stored_blobs, 2);
        assert!(snap.stored_bytes <= max_bytes);
        assert_eq!(snap.evictions_total, 1);
        assert_eq!(snap.evicted_bytes_total, w2.len() as u64);
        assert_eq!(snap.s3fifo_promotions_total, 1);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn server_s3fifo_resists_oneshot_pr_scan_pollution_and_promotes_ghost_hits() {
        let td = TempDir::new().unwrap();
        let make_key = |tag: u8, idx: u8| -> String { format!("{tag:02x}{idx:02x}{:060x}.o", 0) };
        let make_payload = |seed: u32| -> Vec<u8> {
            (0..4096u32)
                .map(|i| ((i.wrapping_mul(seed * 2 + 17).wrapping_add(seed * 31)) & 0xFF) as u8)
                .collect()
        };

        let mut hot_blobs = Vec::new();
        for i in 0..6u8 {
            let k = make_key(0xaa, i);
            let p = make_payload(100 + u32::from(i));
            let (w, _) = make_test_blob(td.path(), "clang", &k, &p);
            hot_blobs.push((k, w));
        }
        let mut pr_blobs = Vec::new();
        for i in 0..15u8 {
            let k = make_key(0xbb, i);
            let p = make_payload(300 + u32::from(i));
            let (w, _) = make_test_blob(td.path(), "clang", &k, &p);
            pr_blobs.push((k, w));
        }

        // Quota fits 10 blobs (~41 KiB), leaving ~10% (~1 blob) for the S3-FIFO small probation queue.
        let avg_len = hot_blobs[0].1.len() as u64;
        let max_bytes = avg_len * 10 + 256;
        let mut cfg = DirectCasHttpServerConfig::new(
            td.path().join("s3fifo-store"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.tokens = vec![CasAuthToken::read_write("tok-s3fifo")];
        cfg.max_bytes = max_bytes;

        let mut srv = start_direct_cas_http_server(cfg).await.unwrap();
        let http = xcloom_core::http_client::loopback_client();

        // Populate 6 hot trunk blobs and read each twice so they promote to `main` under pressure.
        for (k, w) in &hot_blobs {
            assert_eq!(
                http.put(format!("{}/v1/direct-cas/blob/clang/{k}", srv.base_url))
                    .bearer_auth("tok-s3fifo")
                    .body(w.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            for _ in 0..2 {
                assert_eq!(
                    http.get(format!("{}/v1/direct-cas/blob/clang/{k}", srv.base_url))
                        .bearer_auth("tok-s3fifo")
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::OK
                );
            }
        }

        // Flood with 15 one-shot PR blobs (never read). Under LRU this would wipe all 6 hot blobs;
        // under S3-FIFO the small probation queue absorbs and evicts one-shot scans without touching `main`.
        for (k, w) in &pr_blobs {
            assert_eq!(
                http.put(format!("{}/v1/direct-cas/blob/clang/{k}", srv.base_url))
                    .bearer_auth("tok-s3fifo")
                    .body(w.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        for (k, _) in &hot_blobs {
            assert_eq!(
                http.get(format!("{}/v1/direct-cas/blob/clang/{k}", srv.base_url))
                    .bearer_auth("tok-s3fifo")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK,
                "hot trunk blob {k} must survive one-shot PR scan flood under S3-FIFO"
            );
        }

        // Re-upload an early evicted PR blob -> must hit the S3-FIFO ghost ring and admit directly to `main`.
        let (ghost_k, ghost_w) = &pr_blobs[0];
        assert_eq!(
            http.get(format!(
                "{}/v1/direct-cas/blob/clang/{ghost_k}",
                srv.base_url
            ))
            .bearer_auth("tok-s3fifo")
            .send()
            .await
            .unwrap()
            .status(),
            StatusCode::NOT_FOUND,
            "one-shot PR blob 0 should have been evicted into ghost queue"
        );
        assert_eq!(
            http.put(format!(
                "{}/v1/direct-cas/blob/clang/{ghost_k}",
                srv.base_url
            ))
            .bearer_auth("tok-s3fifo")
            .body(ghost_w.clone())
            .send()
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );

        let snap = srv.metrics_snapshot();
        assert!(snap.stored_bytes <= max_bytes);
        assert!(snap.s3fifo_promotions_total >= 6);
        assert_eq!(snap.s3fifo_ghost_hits_total, 1);

        let prom = http
            .get(format!("{}/metrics", srv.base_url))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(prom.contains("xcloom_cas_s3fifo_promotions_total "));
        assert!(prom.contains("xcloom_cas_s3fifo_ghost_hits_total 1"));

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn server_merges_shared_manifests_and_exposes_json_and_prometheus_metrics() {
        let td = TempDir::new().unwrap();
        let mut cfg = DirectCasHttpServerConfig::new(
            td.path().join("metrics-store"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.tokens = vec![CasAuthToken::read_write("tok-metrics")];
        let mut srv = start_direct_cas_http_server(cfg).await.unwrap();
        let http = xcloom_core::http_client::loopback_client();

        let k1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let k2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let scope = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let (w1, s1) = make_test_blob(td.path(), "spm-mod", k1, b"target-a");
        let (w2, s2) = make_test_blob(td.path(), "spm-mod", k2, b"target-b");

        for (k, w) in [(k1, &w1), (k2, &w2)] {
            assert_eq!(
                http.put(format!("{}/v1/direct-cas/blob/spm-mod/{k}", srv.base_url))
                    .bearer_auth("tok-metrics")
                    .body(w.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        // Repo 1 publishes k1 with merge=1.
        let mf1 = DirectCasManifest {
            scope_key: scope.into(),
            updated_at: 1,
            entries: vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: k1.into(),
                size_bytes: w1.len() as u64,
                blob_sha256: Some(s1),
            }],
        };
        assert_eq!(
            http.put(format!(
                "{}/v1/direct-cas/manifest/{scope}?merge=1",
                srv.base_url
            ))
            .bearer_auth("tok-metrics")
            .json(&mf1)
            .send()
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );

        // Repo 2 publishes k2 with merge header -> manifest must contain BOTH k1 and k2!
        let mf2 = DirectCasManifest {
            scope_key: scope.into(),
            updated_at: 2,
            entries: vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: k2.into(),
                size_bytes: w2.len() as u64,
                blob_sha256: Some(s2),
            }],
        };
        let put2: DirectCasManifestPutResponse = http
            .put(format!("{}/v1/direct-cas/manifest/{scope}", srv.base_url))
            .bearer_auth("tok-metrics")
            .header(DIRECT_CAS_MANIFEST_MERGE_HEADER, "true")
            .json(&mf2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(put2.entry_count, 2);

        let fetched: DirectCasManifest = http
            .get(format!("{}/v1/direct-cas/manifest/{scope}", srv.base_url))
            .bearer_auth("tok-metrics")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fetched.entries.len(), 2);

        // Verify JSON /metrics?format=json
        let metrics_json: DirectCasMetricsSnapshot = http
            .get(format!("{}/metrics?format=json", srv.base_url))
            .bearer_auth("tok-metrics")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(metrics_json.stored_blobs, 2);
        assert_eq!(metrics_json.stored_manifests, 1);
        assert_eq!(metrics_json.manifest_merges, 2);
        assert_eq!(metrics_json.manifest_hits, 1);
        assert!(metrics_json.bytes_served > 0);
        assert_eq!(metrics_json.bytes_ingested, (w1.len() + w2.len()) as u64);
        assert_eq!(metrics_json.latency_ms.blob_put.count, 2);

        // Verify Prometheus text /metrics
        let prom = http
            .get(format!("{}/metrics", srv.base_url))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(prom.contains("# TYPE xcloom_cas_blob_hit_ratio gauge"));
        assert!(prom.contains("xcloom_cas_stored_blobs 2"));
        assert!(
            prom.contains("xcloom_cas_request_duration_ms_bucket{op=\"blob_put\",le=\"+Inf\"} 2")
        );

        srv.shutdown().await;
    }

    #[test]
    fn s3fifo_index_throttles_ttl_sweep_within_30s_window_and_evicts_after_window() {
        // Production-scale TTL (60s -> sweep interval capped at 30s).
        let mut idx = S3FifoIndex::new(1024 * 1024, 60);

        // t=1000: first PUT runs initial TTL sweep (last_ttl_sweep_unix transitions 0 -> 1000).
        let r1 = idx.put("default", "clang", "k1", 1024, 1000);
        assert_eq!(r1.evicted_count, 0);
        assert_eq!(idx.inner.last_ttl_sweep_unix, 1000);

        // t=1050: delta=50 >= 30 -> sweep runs (cutoff=990, k1@1000 still alive), updates stamp.
        let r2 = idx.put("default", "clang", "k2", 1024, 1050);
        assert_eq!(r2.evicted_count, 0);
        assert_eq!(idx.inner.last_ttl_sweep_unix, 1050);

        // t=1065: k1 is now 65s old (> 60s TTL), but delta=15 < 30s throttle window!
        // Sweep MUST be skipped to preserve amortized O(1) PUT latency.
        let r3 = idx.put("default", "clang", "k3", 1024, 1065);
        assert_eq!(r3.evicted_count, 0);
        assert_eq!(idx.inner.last_ttl_sweep_unix, 1050);
        assert!(idx.contains("default", "clang", "k1"));

        // t=1080: delta=30 >= 30 -> sweep runs (cutoff=1020), k1@1000 is evicted while k2/k3/k4 stay.
        let r4 = idx.put("default", "clang", "k4", 1024, 1080);
        assert_eq!(r4.evicted_count, 1);
        assert_eq!(r4.evicted_bytes, 1024);
        assert_eq!(idx.inner.last_ttl_sweep_unix, 1080);
        assert!(!idx.contains("default", "clang", "k1"));
        assert!(idx.contains("default", "clang", "k2"));
        assert!(idx.contains("default", "clang", "k3"));
        assert!(idx.contains("default", "clang", "k4"));
        assert_eq!(idx.stats().entries, 3);
        assert_eq!(idx.stats().total_bytes, 3 * 1024);

        // Short TTL (max_age_secs = 2 -> sweep interval is max_age_secs.min(30) == 2s).
        let mut short_idx = S3FifoIndex::new(1024 * 1024, 2);
        assert_eq!(
            short_idx
                .put("default", "clang", "s1", 512, 100)
                .evicted_count,
            0
        );
        assert_eq!(short_idx.inner.last_ttl_sweep_unix, 100);

        // t=101: delta=1 < 2 -> throttled.
        assert_eq!(
            short_idx
                .put("default", "clang", "s2", 512, 101)
                .evicted_count,
            0
        );
        assert_eq!(short_idx.inner.last_ttl_sweep_unix, 100);

        // t=103: delta=3 >= 2 -> sweep runs (cutoff=101), evicting s1@100.
        let rs3 = short_idx.put("default", "clang", "s3", 512, 103);
        assert_eq!(rs3.evicted_count, 1);
        assert_eq!(rs3.evicted_bytes, 512);
        assert_eq!(short_idx.inner.last_ttl_sweep_unix, 103);
        assert!(!short_idx.contains("default", "clang", "s1"));
        assert!(short_idx.contains("default", "clang", "s2"));
        assert!(short_idx.contains("default", "clang", "s3"));
    }

    #[test]
    fn s3fifo_index_beats_lru_on_scan_heavy_traffic() {
        // 300-slot cache facing a 150-object hot working set interrupted by 500-object one-shot scans.
        const OBJ_SIZE: u64 = 1024;
        const CAP_OBJECTS: usize = 300;
        const HOT_OBJECTS: usize = 150;
        const SCAN_BURST: usize = 500;

        let mut s3 = S3FifoIndex::new(CAP_OBJECTS as u64 * OBJ_SIZE, 0);

        // Minimal reference LRU (VecDeque with MRU at back, LRU at front; fine for small unit test).
        let mut lru_order: VecDeque<String> = VecDeque::new();
        let mut lru_set: HashSet<String> = HashSet::new();

        let mut s3_hits = 0usize;
        let mut lru_hits = 0usize;
        let mut total_promotions = 0u64;
        let mut scan_seq = 0usize;

        let mut access = |key: &str, now_unix: u64| {
            if s3.get("default", "clang", key, now_unix) {
                s3_hits += 1;
            } else {
                let res = s3.put("default", "clang", key, OBJ_SIZE, now_unix);
                total_promotions += res.promotions;
            }

            if lru_set.contains(key) {
                lru_hits += 1;
                if let Some(pos) = lru_order.iter().position(|k| k == key) {
                    lru_order.remove(pos);
                }
                lru_order.push_back(key.to_string());
            } else {
                if lru_set.len() >= CAP_OBJECTS
                    && let Some(evicted) = lru_order.pop_front()
                {
                    lru_set.remove(&evicted);
                }
                lru_set.insert(key.to_string());
                lru_order.push_back(key.to_string());
            }
        };

        for round in 0..6u64 {
            let now = 1_700_000_000 + round;
            // Two hot working-set passes so trunk objects earn promotion into S3-FIFO main.
            for _pass in 0..2 {
                for i in 0..HOT_OBJECTS {
                    let key = format!("hot-{i:04}");
                    access(&key, now);
                }
            }
            // One-shot cold scan burst larger than entire cache capacity.
            for _ in 0..SCAN_BURST {
                let key = format!("scan-{scan_seq:06}");
                scan_seq += 1;
                access(&key, now);
            }
        }

        let s3_hot_surviving = (0..HOT_OBJECTS)
            .filter(|i| s3.contains("default", "clang", &format!("hot-{i:04}")))
            .count();
        let lru_hot_surviving = (0..HOT_OBJECTS)
            .filter(|i| lru_set.contains(&format!("hot-{i:04}")))
            .count();

        assert!(
            s3_hits > lru_hits,
            "S3-FIFO hits ({s3_hits}) must beat LRU hits ({lru_hits}) under scan storms"
        );
        assert!(
            s3_hot_surviving > lru_hot_surviving,
            "S3-FIFO hot survival ({s3_hot_surviving}/{HOT_OBJECTS}) must beat LRU ({lru_hot_surviving}/{HOT_OBJECTS})"
        );
        assert_eq!(
            lru_hot_surviving, 0,
            "500-object scan burst must completely flush 300-slot LRU"
        );
        assert!(
            s3_hot_surviving >= HOT_OBJECTS * 8 / 10,
            "S3-FIFO should preserve >=80% of hot working set, got {s3_hot_surviving}/{HOT_OBJECTS}"
        );
        assert!(total_promotions >= HOT_OBJECTS as u64);
        assert!(s3.stats().total_bytes <= CAP_OBJECTS as u64 * OBJ_SIZE);
    }

    #[tokio::test]
    async fn unauthenticated_requests_rejected_before_body_buffering_and_json_parsing() {
        use tower::ServiceExt;

        let td = TempDir::new().unwrap();
        let mut cfg = DirectCasHttpServerConfig::new(
            td.path().join("auth-mw-store"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.tokens = vec![CasAuthToken::read_only_token("tok-ro")];
        let (router, _metrics) = build_direct_cas_router(cfg).unwrap();

        // 1. Unauthenticated POST /missing with invalid JSON MUST return 401 (never 400/422 JSON parse error).
        let req_missing = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/v1/direct-cas/missing")
            .header("content-type", "application/json")
            .body(Body::from("{not-valid-json"))
            .unwrap();
        let resp_missing = router.clone().oneshot(req_missing).await.unwrap();
        assert_eq!(resp_missing.status(), StatusCode::UNAUTHORIZED);

        // 2. Unauthenticated PUT /manifest with malformed JSON MUST return 401 before Json extraction.
        let scope = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let req_mf = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/direct-cas/manifest/{scope}"))
            .header("content-type", "application/json")
            .body(Body::from("not-json"))
            .unwrap();
        let resp_mf = router.clone().oneshot(req_mf).await.unwrap();
        assert_eq!(resp_mf.status(), StatusCode::UNAUTHORIZED);

        // 3. Read-only token PUT /blob with invalid payload MUST return 403 before body buffering/envelope check.
        let key = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.o";
        let req_put = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(format!("/v1/direct-cas/blob/clang/{key}"))
            .header("authorization", "Bearer tok-ro")
            .body(Body::from("garbage-not-xdc1"))
            .unwrap();
        let resp_put = router.oneshot(req_put).await.unwrap();
        assert_eq!(resp_put.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn ttl_expired_entries_cannot_be_read_or_resurrected_on_get_or_missing() {
        // 1. Deterministic S3FifoIndex check: expired entry cannot be read or resurrected by get().
        let mut s3 = S3FifoIndex::new(1024 * 1024, 60);
        s3.put("default", "clang", "k1", 512, 1000);
        assert!(s3.get("default", "clang", "k1", 1050));
        // Now advance past TTL (1050 + 61 = 1111 > 60s): get() must return false and evict!
        assert!(!s3.get("default", "clang", "k1", 1111));
        assert!(!s3.contains("default", "clang", "k1"));

        // 2. Full HTTP server check with 1s TTL on an injected clock: after expiry, GET returns
        // 404 and POST /missing reports missing.
        static TTL_NOW: AtomicU64 = AtomicU64::new(1_700_000_000);
        fn ttl_clock() -> u64 {
            TTL_NOW.load(Ordering::SeqCst)
        }
        let td = TempDir::new().unwrap();
        let mut cfg = DirectCasHttpServerConfig::new(
            td.path().join("ttl-store"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.tokens = vec![CasAuthToken::read_write("tok-ttl")];
        cfg.max_age_secs = 1;
        cfg.now_unix_secs = ttl_clock;
        let mut srv = start_direct_cas_http_server(cfg).await.unwrap();
        let http = xcloom_core::http_client::loopback_client();

        let k1 = "1111111111111111111111111111111111111111111111111111111111111111.o";
        let k2 = "2222222222222222222222222222222222222222222222222222222222222222.o";
        let (w1, _) = make_test_blob(td.path(), "clang", k1, b"ttl-blob-1");
        let (w2, _) = make_test_blob(td.path(), "clang", k2, b"ttl-blob-2");

        for (k, w) in [(k1, &w1), (k2, &w2)] {
            assert_eq!(
                http.put(format!("{}/v1/direct-cas/blob/clang/{k}", srv.base_url))
                    .bearer_auth("tok-ttl")
                    .body(w.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        // Move the clock past `max_age_secs = 1` so `updated_unix < now - 1`.
        TTL_NOW.fetch_add(2, Ordering::SeqCst);

        // GET k1 MUST return 404 (not resurrect!).
        assert_eq!(
            http.get(format!("{}/v1/direct-cas/blob/clang/{k1}", srv.base_url))
                .bearer_auth("tok-ttl")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        // POST /missing for k2 MUST report k2 as missing (expired) and evict it!
        let miss: DirectCasMissingResponse = http
            .post(format!("{}/v1/direct-cas/missing", srv.base_url))
            .bearer_auth("tok-ttl")
            .json(&vec![crate::DirectCasRef {
                bucket: "clang".into(),
                key: k2.into(),
            }])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(miss.missing.len(), 1);
        assert_eq!(miss.missing[0].key, k2);

        srv.shutdown().await;
    }

    #[test]
    fn ghost_ring_dedups_repeated_reinsertions_and_generation_filenames_isolate_eviction() {
        let mut idx = CasDiskIndex::new();
        let target = BlobId {
            namespace: "default".into(),
            bucket: "clang".into(),
            key: "hot-ghost".into(),
        };
        // Evict `target` into ghost, re-insert (ghost hit), then re-evict into ghost.
        idx.record_ghost(target.clone());
        let hit = idx.record_put(
            target.clone(),
            100,
            "sha1".into(),
            10,
            "hot-ghost.g1.xdc1".into(),
        );
        assert!(hit.ghost_hit);
        assert!(!idx.ghost_map.contains_key(&target));
        idx.entries.remove(&target);
        idx.record_ghost(target.clone());
        assert!(idx.ghost_map.contains_key(&target));

        // Fill ghost past capacity to pop the stale first tombstone; live entry MUST survive!
        for i in 0..(S3FIFO_MIN_GHOST_CAP - 5) {
            idx.record_ghost(BlobId {
                namespace: "default".into(),
                bucket: "clang".into(),
                key: format!("filler-{i:04}"),
            });
        }
        assert!(
            idx.ghost_map.contains_key(&target),
            "popping stale ghost tombstone must not evict live newer ghost entry"
        );

        // Generation-tagged filename replacement returns old file so concurrent eviction of old gen
        // cannot unlink the newly committed generation file.
        let r1 = idx.record_put(
            target.clone(),
            100,
            "sha1".into(),
            20,
            "hot-ghost.g10.xdc1".into(),
        );
        assert!(r1.replaced_file.is_none());
        let r2 = idx.record_put(
            target.clone(),
            120,
            "sha2".into(),
            21,
            "hot-ghost.g11.xdc1".into(),
        );
        assert_eq!(r2.replaced_file.as_deref(), Some("hot-ghost.g10.xdc1"));
        assert_eq!(idx.entries[&target].file_name, "hot-ghost.g11.xdc1");
    }

    #[test]
    fn startup_load_from_disk_sweeps_orphaned_tmp_files_across_blobs_and_manifests() {
        let td = TempDir::new().unwrap();
        let storage_dir = td.path().join("cas-store");
        let blobs_dir = storage_dir.join("namespaces/default/blobs/clang");
        let manifests_dir = storage_dir.join("namespaces/default/manifests");
        fs::create_dir_all(&blobs_dir).unwrap();
        fs::create_dir_all(&manifests_dir).unwrap();

        let key = "1111111111111111111111111111111111111111111111111111111111111111.o";
        let scope = "2222222222222222222222222222222222222222222222222222222222222222";
        let live_blob = blobs_dir.join(format!("{key}.g1.xdc1"));
        let orphan_blob = blobs_dir.join(format!("{key}.g2.tmp.99999.7"));
        let live_manifest = manifests_dir.join(format!("{scope}.json"));
        let orphan_manifest = manifests_dir.join(format!("{scope}.tmp.99999.8"));
        fs::write(&live_blob, b"live-blob-bytes").unwrap();
        fs::write(&orphan_blob, vec![0xAAu8; 4096]).unwrap();
        fs::write(&live_manifest, b"{}").unwrap();
        fs::write(&orphan_manifest, b"partial-manifest").unwrap();

        let idx = CasDiskIndex::load_from_disk(&storage_dir).unwrap();
        assert!(
            !orphan_blob.exists(),
            "orphaned blob tmp file must be swept"
        );
        assert!(
            !orphan_manifest.exists(),
            "orphaned manifest tmp file must be swept"
        );
        assert!(live_blob.is_file());
        assert!(live_manifest.is_file());
        assert_eq!(idx.entries.len(), 1);
        assert_eq!(idx.total_bytes, b"live-blob-bytes".len() as u64);
        assert_eq!(idx.manifest_keys.len(), 1);
    }
}

#[cfg(test)]
#[path = "http_server_batch_tests.rs"]
mod http_server_batch_tests;
