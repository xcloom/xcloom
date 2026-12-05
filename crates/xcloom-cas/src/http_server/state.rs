//! Shared server state, bearer/namespace request authorization, and small
//! response and file helpers used by the route handlers.

use super::*;

// ---------------------------------------------------------------------------
// Server State & Auth Helpers
// ---------------------------------------------------------------------------

pub(super) struct DirectCasHttpState {
    pub(super) config: DirectCasHttpServerConfig,
    pub(super) metrics: Arc<DirectCasHttpMetrics>,
    pub(super) index: Mutex<CasDiskIndex>,
    pub(super) manifest_lock: Mutex<()>,
}

impl DirectCasHttpState {
    pub(super) fn blob_file_path(&self, namespace: &str, bucket: &str, file_name: &str) -> PathBuf {
        self.config
            .storage_dir
            .join("namespaces")
            .join(namespace)
            .join("blobs")
            .join(bucket)
            .join(file_name)
    }

    pub(super) fn next_blob_filename(&self, key: &str) -> String {
        let fgen = BLOB_FILE_GEN.fetch_add(1, Ordering::Relaxed);
        format!("{key}.g{fgen}.xdc1")
    }

    pub fn has_live_blob(&self, namespace: &str, bucket: &str, key: &str, now_unix: u64) -> bool {
        let id = BlobId {
            namespace: namespace.to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
        };
        let fname = {
            let idx = self.index.lock().unwrap();
            let Some(ent) = idx.entries.get(&id) else {
                return false;
            };
            if CasDiskIndex::is_entry_expired(ent, self.config.max_age_secs, now_unix) {
                return false;
            }
            ent.file_name.clone()
        };
        self.blob_file_path(namespace, bucket, &fname).is_file()
    }

    pub(super) fn manifest_path(&self, namespace: &str, scope_key: &str) -> PathBuf {
        self.config
            .storage_dir
            .join("namespaces")
            .join(namespace)
            .join("manifests")
            .join(format!("{scope_key}.json"))
    }

    pub(super) fn sync_storage_gauges(&self, idx: &CasDiskIndex) {
        self.metrics
            .stored_blobs
            .store(idx.entries.len() as u64, Ordering::Relaxed);
        self.metrics
            .stored_manifests
            .store(idx.manifest_keys.len() as u64, Ordering::Relaxed);
        self.metrics
            .stored_bytes
            .store(idx.total_bytes, Ordering::Relaxed);
    }

    pub(super) fn enforce_evictions(&self, protect_id: Option<&BlobId>) {
        let now_unix = (self.config.now_unix_secs)();
        let plan = {
            let mut idx = self.index.lock().unwrap();
            let p = idx.plan_evictions(
                self.config.max_bytes,
                self.config.max_age_secs,
                now_unix,
                protect_id,
            );
            self.sync_storage_gauges(&idx);
            p
        };
        if plan.promotions > 0 {
            self.metrics
                .s3fifo_promotions_total
                .fetch_add(plan.promotions, Ordering::Relaxed);
        }
        let mut evicted_count = 0u64;
        let mut evicted_bytes = 0u64;
        for (id, sz, file_name) in plan.victims {
            let p = self.blob_file_path(&id.namespace, &id.bucket, &file_name);
            let _ = fs::remove_file(&p);
            evicted_count += 1;
            evicted_bytes = evicted_bytes.saturating_add(sz);
        }
        if evicted_count > 0 {
            self.metrics
                .evictions_total
                .fetch_add(evicted_count, Ordering::Relaxed);
            self.metrics
                .evicted_bytes_total
                .fetch_add(evicted_bytes, Ordering::Relaxed);
        }
    }
}

pub(super) fn system_now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn json_err(code: StatusCode, detail: impl Into<String>) -> Response {
    (code, Json(json!({ "detail": detail.into() }))).into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get("authorization")?.to_str().ok()?;
    raw.strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_direct_loopback_request(headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
    let proxied = headers.contains_key("x-forwarded-for") || headers.contains_key("forwarded");
    if proxied {
        return false;
    }
    match peer {
        Some(addr) => addr.ip().is_loopback(),
        // In-process `tower::ServiceExt::oneshot` tests have no ConnectInfo peer socket.
        None => true,
    }
}

fn parse_requested_namespace(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let Some(raw) = headers.get(DIRECT_CAS_NAMESPACE_HEADER) else {
        return Ok(None);
    };
    let s = raw
        .to_str()
        .map_err(|_| {
            json_err(
                StatusCode::BAD_REQUEST,
                "non-UTF-8 X-XCLoom-Namespace header",
            )
        })?
        .trim();
    if s.is_empty() {
        return Ok(None);
    }
    if !is_valid_direct_cas_namespace(s) {
        return Err(json_err(
            StatusCode::BAD_REQUEST,
            format!("invalid X-XCLoom-Namespace '{s}'"),
        ));
    }
    Ok(Some(s.to_string()))
}

pub(super) fn authorize_request(
    state: &DirectCasHttpState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    write: bool,
) -> Result<String, Response> {
    let requested_ns = parse_requested_namespace(headers)?;

    if !state.config.tokens.is_empty() {
        let Some(presented) = extract_bearer(headers) else {
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            return Err(json_err(StatusCode::UNAUTHORIZED, "missing bearer token"));
        };
        let matched = state
            .config
            .tokens
            .iter()
            .find(|t| constant_time_eq(presented.as_bytes(), t.token.as_bytes()));
        let Some(policy) = matched else {
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            return Err(json_err(StatusCode::FORBIDDEN, "invalid bearer token"));
        };
        if write && policy.read_only {
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            return Err(json_err(
                StatusCode::FORBIDDEN,
                "read-only token cannot write direct-cas entries",
            ));
        }
        if let Some(ref pinned_ns) = policy.namespace {
            if let Some(ref req_ns) = requested_ns
                && req_ns != pinned_ns
            {
                state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
                return Err(json_err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "token is pinned to namespace '{pinned_ns}' and cannot access '{req_ns}'"
                    ),
                ));
            }
            return Ok(pinned_ns.clone());
        }
        return Ok(requested_ns.unwrap_or_else(|| state.config.default_namespace.clone()));
    }

    if state.config.allow_unauthenticated_loopback && is_direct_loopback_request(headers, peer) {
        return Ok(requested_ns.unwrap_or_else(|| state.config.default_namespace.clone()));
    }

    state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
    Err(json_err(
        StatusCode::UNAUTHORIZED,
        "authentication required",
    ))
}

pub(super) fn authorize_metrics_request(
    state: &DirectCasHttpState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<(), Response> {
    if !state.config.metrics_require_auth && is_direct_loopback_request(headers, peer) {
        return Ok(());
    }
    authorize_request(state, headers, peer, false).map(|_| ())
}

pub(super) fn write_atomic_bytes(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = ATOMIC_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("committing {}", dest.display()));
    }
    Ok(())
}
