//! Axum router and route handlers for health, metrics, missing-key queries, blobs,
//! blob batches, and manifests.

use super::*;

// ---------------------------------------------------------------------------
// HTTP Route Handlers
// ---------------------------------------------------------------------------

async fn health_handler(State(state): State<Arc<DirectCasHttpState>>) -> impl IntoResponse {
    let snap = state.metrics.snapshot(state.config.max_bytes);
    Json(json!({
        "ok": true,
        "service": "xcloom-cas",
        "default_namespace": state.config.default_namespace,
        "auth_enabled": !state.config.tokens.is_empty(),
        "stored_blobs": snap.stored_blobs,
        "stored_manifests": snap.stored_manifests,
        "stored_bytes": snap.stored_bytes,
        "max_bytes": snap.max_bytes,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct MetricsQuery {
    format: Option<String>,
}

async fn metrics_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(query): Query<MetricsQuery>,
) -> Response {
    if let Err(resp) = authorize_metrics_request(
        &state,
        &headers,
        peer.map(|Extension(ConnectInfo(addr))| addr),
    ) {
        return resp;
    }
    let wants_json = query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("json"))
        || headers
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.to_ascii_lowercase().contains("application/json"));
    if wants_json {
        let snap = state.metrics.snapshot(state.config.max_bytes);
        (StatusCode::OK, Json(snap)).into_response()
    } else {
        let text = state.metrics.render_prometheus(state.config.max_bytes);
        (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            )],
            text,
        )
            .into_response()
    }
}

async fn cas_auth_middleware(
    State(state): State<Arc<DirectCasHttpState>>,
    mut req: Request,
    next: Next,
) -> Response {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let write = *req.method() == Method::PUT
        || (*req.method() == Method::POST
            && req.uri().path().trim_end_matches('/') == "/v1/direct-cas/blobs/batch");
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    match authorize_request(&state, req.headers(), peer, write) {
        Ok(ns) => {
            req.extensions_mut().insert(AuthorizedNamespace(ns));
            next.run(req).await
        }
        Err(resp) => resp,
    }
}

async fn missing_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    Json(req): Json<DirectCasMissingRequest>,
) -> Response {
    let t0 = Instant::now();
    let entries = req.into_entries();
    if entries.len() > MAX_DIRECT_CAS_MISSING_BATCH {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("missing check exceeds max batch size {MAX_DIRECT_CAS_MISSING_BATCH}"),
        );
    }
    for r in &entries {
        if !is_valid_direct_cas_bucket(&r.bucket) || !is_valid_direct_cas_key(&r.key) {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("invalid direct-cas ref '{}/{}'", r.bucket, r.key),
            );
        }
    }
    let now_unix = (state.config.now_unix_secs)();
    let mut missing = Vec::new();
    let mut candidates: Vec<(crate::DirectCasRef, BlobId, String)> = Vec::new();
    let mut expired_victims: Vec<(BlobId, u64, String)> = Vec::new();
    let checked = entries.len() as u64;
    let mut hits = 0u64;
    let mut misses = 0u64;
    {
        let mut idx = state.index.lock().unwrap();
        for r in entries {
            let id = BlobId {
                namespace: ns.clone(),
                bucket: r.bucket.clone(),
                key: r.key.clone(),
            };
            if let Some((sz, old_file)) =
                idx.remove_if_expired(&id, state.config.max_age_secs, now_unix)
            {
                expired_victims.push((id, sz, old_file));
                misses += 1;
                missing.push(r);
                continue;
            }
            if let Some(ent) = idx.entries.get(&id) {
                candidates.push((r, id, ent.file_name.clone()));
            } else {
                misses += 1;
                missing.push(r);
            }
        }
        if !expired_victims.is_empty() {
            state.sync_storage_gauges(&idx);
        }
    }
    if !expired_victims.is_empty() {
        let mut evicted_count = 0u64;
        let mut evicted_bytes = 0u64;
        for (id, sz, old_file) in expired_victims {
            let _ = fs::remove_file(state.blob_file_path(&id.namespace, &id.bucket, &old_file));
            evicted_count += 1;
            evicted_bytes = evicted_bytes.saturating_add(sz);
        }
        state
            .metrics
            .evictions_total
            .fetch_add(evicted_count, Ordering::Relaxed);
        state
            .metrics
            .evicted_bytes_total
            .fetch_add(evicted_bytes, Ordering::Relaxed);
    }
    let mut vanished: Vec<(BlobId, String)> = Vec::new();
    for (r, id, file_name) in candidates {
        if state
            .blob_file_path(&id.namespace, &id.bucket, &file_name)
            .is_file()
        {
            hits += 1;
        } else {
            vanished.push((id, file_name));
            misses += 1;
            missing.push(r);
        }
    }
    if !vanished.is_empty() {
        let mut idx = state.index.lock().unwrap();
        for (id, file_name) in vanished {
            idx.remove_if_file_matches(&id, &file_name);
        }
        state.sync_storage_gauges(&idx);
    }
    state.metrics.missing_checks.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .missing_refs_checked
        .fetch_add(checked, Ordering::Relaxed);
    state
        .metrics
        .missing_refs_hit
        .fetch_add(hits, Ordering::Relaxed);
    state
        .metrics
        .missing_refs_miss
        .fetch_add(misses, Ordering::Relaxed);
    state.metrics.lat_missing_check.observe(t0.elapsed());

    (StatusCode::OK, Json(DirectCasMissingResponse { missing })).into_response()
}

fn store_verified_blob(
    state: &DirectCasHttpState,
    ns: &str,
    bucket: &str,
    key: &str,
    body: &[u8],
    blob_sha256: String,
) -> Result<u64, Response> {
    let size_bytes = body.len() as u64;
    let file_name = state.next_blob_filename(key);
    let dest = state.blob_file_path(ns, bucket, &file_name);
    if let Err(err) = write_atomic_bytes(&dest, body) {
        return Err(json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("storing blob failed: {err:#}"),
        ));
    }

    let id = BlobId {
        namespace: ns.to_string(),
        bucket: bucket.to_string(),
        key: key.to_string(),
    };
    let put_outcome = {
        let mut idx = state.index.lock().unwrap();
        let out = idx.record_put(
            id.clone(),
            size_bytes,
            blob_sha256,
            (state.config.now_unix_secs)(),
            file_name,
        );
        state.sync_storage_gauges(&idx);
        out
    };
    if let Some(old_file) = put_outcome.replaced_file {
        let _ = fs::remove_file(state.blob_file_path(ns, bucket, &old_file));
    }
    state.enforce_evictions(Some(&id));

    state.metrics.blob_puts.fetch_add(1, Ordering::Relaxed);
    if put_outcome.existed {
        state
            .metrics
            .blob_put_dedup_hits
            .fetch_add(1, Ordering::Relaxed);
    }
    if put_outcome.ghost_hit {
        state
            .metrics
            .s3fifo_ghost_hits_total
            .fetch_add(1, Ordering::Relaxed);
    }
    state
        .metrics
        .bytes_ingested
        .fetch_add(size_bytes, Ordering::Relaxed);
    Ok(size_bytes)
}

enum ReadLiveBlobOutcome {
    Found { raw: Vec<u8>, wire_sha: String },
    NotFound,
    SkippedCap,
}

async fn read_live_blob(
    state: &DirectCasHttpState,
    ns: &str,
    bucket: &str,
    key: &str,
    max_remaining_bytes: Option<usize>,
) -> Result<ReadLiveBlobOutcome, Response> {
    let now_unix = (state.config.now_unix_secs)();
    let id = BlobId {
        namespace: ns.to_string(),
        bucket: bucket.to_string(),
        key: key.to_string(),
    };

    let (file_name, expired_victim, skipped_cap) = {
        let mut idx = state.index.lock().unwrap();
        if let Some((sz, old_file)) =
            idx.remove_if_expired(&id, state.config.max_age_secs, now_unix)
        {
            state.sync_storage_gauges(&idx);
            (None, Some((sz, old_file)), false)
        } else if let Some(ent) = idx.entries.get(&id) {
            if max_remaining_bytes.is_some_and(|rem| ent.size_bytes > rem as u64) {
                (None, None, true)
            } else {
                (Some(ent.file_name.clone()), None, false)
            }
        } else {
            (None, None, false)
        }
    };
    if skipped_cap {
        return Ok(ReadLiveBlobOutcome::SkippedCap);
    }
    if let Some((sz, old_file)) = expired_victim {
        let _ = fs::remove_file(state.blob_file_path(ns, bucket, &old_file));
        state
            .metrics
            .evictions_total
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .evicted_bytes_total
            .fetch_add(sz, Ordering::Relaxed);
        state.metrics.blob_gets.fetch_add(1, Ordering::Relaxed);
        state.metrics.blob_misses.fetch_add(1, Ordering::Relaxed);
        return Ok(ReadLiveBlobOutcome::NotFound);
    }
    let Some(file_name) = file_name else {
        state.metrics.blob_gets.fetch_add(1, Ordering::Relaxed);
        state.metrics.blob_misses.fetch_add(1, Ordering::Relaxed);
        return Ok(ReadLiveBlobOutcome::NotFound);
    };

    let path = state.blob_file_path(ns, bucket, &file_name);
    let raw = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            {
                let mut idx = state.index.lock().unwrap();
                idx.remove_if_file_matches(&id, &file_name);
                state.sync_storage_gauges(&idx);
            }
            state.metrics.blob_gets.fetch_add(1, Ordering::Relaxed);
            state.metrics.blob_misses.fetch_add(1, Ordering::Relaxed);
            return Ok(ReadLiveBlobOutcome::NotFound);
        }
        Err(err) => {
            return Err(json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("reading blob failed: {err}"),
            ));
        }
    };
    if max_remaining_bytes.is_some_and(|rem| raw.len() > rem) {
        return Ok(ReadLiveBlobOutcome::SkippedCap);
    }

    let touch_now = (state.config.now_unix_secs)();
    let (cached_sha, expired_after_read) = {
        let mut idx = state.index.lock().unwrap();
        if let Some((sz, old_file)) =
            idx.remove_if_expired(&id, state.config.max_age_secs, touch_now)
        {
            state.sync_storage_gauges(&idx);
            (None, Some((sz, old_file)))
        } else {
            (idx.touch(&id, touch_now).flatten(), None)
        }
    };
    if let Some((sz, old_file)) = expired_after_read {
        let _ = fs::remove_file(state.blob_file_path(ns, bucket, &old_file));
        state
            .metrics
            .evictions_total
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .evicted_bytes_total
            .fetch_add(sz, Ordering::Relaxed);
        state.metrics.blob_gets.fetch_add(1, Ordering::Relaxed);
        state.metrics.blob_misses.fetch_add(1, Ordering::Relaxed);
        return Ok(ReadLiveBlobOutcome::NotFound);
    }

    let wire_sha = cached_sha.unwrap_or_else(|| hex::encode(Sha256::digest(&raw)));
    let len = raw.len() as u64;
    state.metrics.blob_gets.fetch_add(1, Ordering::Relaxed);
    state.metrics.blob_hits.fetch_add(1, Ordering::Relaxed);
    state.metrics.bytes_served.fetch_add(len, Ordering::Relaxed);
    Ok(ReadLiveBlobOutcome::Found { raw, wire_sha })
}

async fn put_blob_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let t0 = Instant::now();
    if !is_valid_direct_cas_bucket(&bucket) || !is_valid_direct_cas_key(&key) {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("invalid direct-cas bucket/key '{bucket}/{key}'"),
        );
    }
    if body.len() > MAX_DIRECT_CAS_BLOB_WIRE_BYTES {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("blob exceeds max size {MAX_DIRECT_CAS_BLOB_WIRE_BYTES} bytes"),
        );
    }
    if state.config.max_bytes > 0 && (body.len() as u64) > state.config.max_bytes {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "blob size {} exceeds server disk quota {} bytes",
                body.len(),
                state.config.max_bytes
            ),
        );
    }

    let b_verify = bucket.clone();
    let k_verify = key.clone();
    let body_clone = body.clone();
    let verify_res = tokio::task::spawn_blocking(move || {
        verify_direct_cas_blob_envelope(&b_verify, &k_verify, &body_clone)?;
        let sha = hex::encode(Sha256::digest(&body_clone));
        Ok::<String, anyhow::Error>(sha)
    })
    .await;

    let blob_sha256 = match verify_res {
        Ok(Ok(sha)) => sha,
        Ok(Err(err)) => {
            return json_err(StatusCode::BAD_REQUEST, format!("{err:#}"));
        }
        Err(err) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("verification task failed: {err}"),
            );
        }
    };

    let size_bytes =
        match store_verified_blob(&state, &ns, &bucket, &key, &body, blob_sha256.clone()) {
            Ok(sz) => sz,
            Err(resp) => return resp,
        };
    state.metrics.lat_blob_put.observe(t0.elapsed());

    (
        StatusCode::OK,
        Json(DirectCasBlobPutResponse {
            ok: true,
            bucket,
            key,
            size_bytes,
            blob_sha256,
        }),
    )
        .into_response()
}

async fn get_blob_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
) -> Response {
    let t0 = Instant::now();
    if !is_valid_direct_cas_bucket(&bucket) || !is_valid_direct_cas_key(&key) {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("invalid direct-cas bucket/key '{bucket}/{key}'"),
        );
    }

    match read_live_blob(&state, &ns, &bucket, &key, None).await {
        Ok(ReadLiveBlobOutcome::Found { raw, wire_sha }) => {
            state.metrics.lat_blob_get.observe(t0.elapsed());
            let mut resp = Response::new(Body::from(raw));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static(DIRECT_CAS_BLOB_CONTENT_TYPE),
            );
            if let Ok(hv) = HeaderValue::from_str(&wire_sha) {
                resp.headers_mut().insert(DIRECT_CAS_BLOB_SHA256_HEADER, hv);
            }
            resp
        }
        Ok(ReadLiveBlobOutcome::NotFound | ReadLiveBlobOutcome::SkippedCap) => {
            state.metrics.lat_blob_get.observe(t0.elapsed());
            json_err(StatusCode::NOT_FOUND, "direct-cas blob not found")
        }
        Err(resp) => resp,
    }
}

async fn put_blobs_batch_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    body: axum::body::Bytes,
) -> Response {
    let t0 = Instant::now();
    if body.len() > MAX_DIRECT_BATCH_DECOMPRESSED_BYTES {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("batch exceeds max wire size {MAX_DIRECT_BATCH_DECOMPRESSED_BYTES} bytes"),
        );
    }
    let decoded_res = tokio::task::spawn_blocking(move || {
        let items = decode_direct_cas_batch(&body)?;
        let mut with_sha = Vec::with_capacity(items.len());
        for item in items {
            let sha = hex::encode(Sha256::digest(&item.payload));
            with_sha.push((item, sha));
        }
        Ok::<Vec<(DirectCasBatchItem, String)>, anyhow::Error>(with_sha)
    })
    .await;

    let items = match decoded_res {
        Ok(Ok(v)) => v,
        Ok(Err(err)) => return json_err(StatusCode::BAD_REQUEST, format!("{err:#}")),
        Err(err) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("batch decode task failed: {err}"),
            );
        }
    };

    if state.config.max_bytes > 0 {
        for (item, _) in &items {
            if (item.payload.len() as u64) > state.config.max_bytes {
                return json_err(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "blob '{}/{}' size {} exceeds server disk quota {} bytes",
                        item.bucket,
                        item.key,
                        item.payload.len(),
                        state.config.max_bytes
                    ),
                );
            }
        }
    }

    let mut stored = 0usize;
    let mut total_bytes = 0u64;
    for (item, sha) in items {
        let sz = match store_verified_blob(&state, &ns, &item.bucket, &item.key, &item.payload, sha)
        {
            Ok(sz) => sz,
            Err(resp) => return resp,
        };
        stored += 1;
        total_bytes = total_bytes.saturating_add(sz);
    }

    state
        .metrics
        .blob_batch_puts
        .fetch_add(1, Ordering::Relaxed);
    state.metrics.lat_blob_put.observe(t0.elapsed());

    (
        StatusCode::OK,
        Json(DirectCasBatchPutResponse {
            ok: true,
            stored,
            bytes: total_bytes,
        }),
    )
        .into_response()
}

async fn fetch_blobs_batch_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    Json(req): Json<DirectCasMissingRequest>,
) -> Response {
    let t0 = Instant::now();
    let entries = req.into_entries();
    if entries.len() > MAX_DIRECT_BATCH_ITEMS {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("fetch-batch exceeds max item count {MAX_DIRECT_BATCH_ITEMS}"),
        );
    }
    for r in &entries {
        if !is_valid_direct_cas_bucket(&r.bucket) || !is_valid_direct_cas_key(&r.key) {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("invalid direct-cas ref '{}/{}'", r.bucket, r.key),
            );
        }
    }

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut found_items: Vec<DirectCasBatchItem> = Vec::new();
    let mut total_raw_bytes = 0usize;

    for r in entries {
        if !seen.insert((r.bucket.clone(), r.key.clone())) {
            continue;
        }
        let remaining = MAX_DIRECT_BATCH_FETCH_RESPONSE_BYTES.saturating_sub(total_raw_bytes);
        if remaining == 0 {
            break;
        }
        match read_live_blob(&state, &ns, &r.bucket, &r.key, Some(remaining)).await {
            Ok(ReadLiveBlobOutcome::Found { raw, .. }) => {
                total_raw_bytes = total_raw_bytes.saturating_add(raw.len());
                found_items.push(DirectCasBatchItem {
                    bucket: r.bucket,
                    key: r.key,
                    payload: raw,
                });
            }
            Ok(ReadLiveBlobOutcome::NotFound | ReadLiveBlobOutcome::SkippedCap) => {}
            Err(resp) => return resp,
        }
    }

    let encoded_res =
        tokio::task::spawn_blocking(move || encode_direct_cas_batch(&found_items, 1)).await;
    let frame = match encoded_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("encoding XCB1 batch failed: {err:#}"),
            );
        }
        Err(err) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("batch encode task failed: {err}"),
            );
        }
    };

    state
        .metrics
        .blob_batch_fetches
        .fetch_add(1, Ordering::Relaxed);
    state.metrics.lat_blob_get.observe(t0.elapsed());

    let mut resp = Response::new(Body::from(frame));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(DIRECT_CAS_BATCH_CONTENT_TYPE),
    );
    resp
}

#[derive(Debug, Default, Deserialize)]
struct ManifestPutQuery {
    merge: Option<String>,
}

fn should_merge_manifest(headers: &HeaderMap, query: &ManifestPutQuery) -> bool {
    let parse_flag = |s: &str| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    };
    if query.merge.as_deref().is_some_and(parse_flag) {
        return true;
    }
    headers
        .get(DIRECT_CAS_MANIFEST_MERGE_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(parse_flag)
}

async fn put_manifest_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    headers: HeaderMap,
    AxumPath(scope_key): AxumPath<String>,
    Query(query): Query<ManifestPutQuery>,
    Json(mf): Json<DirectCasManifest>,
) -> Response {
    let t0 = Instant::now();
    if !is_valid_direct_cas_scope_key(&scope_key) {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("invalid direct-cas scope key '{scope_key}'"),
        );
    }
    if mf.entries.len() > MAX_DIRECT_CAS_MANIFEST_ENTRIES {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("manifest exceeds max entries {MAX_DIRECT_CAS_MANIFEST_ENTRIES}"),
        );
    }
    for ent in &mf.entries {
        if !is_valid_direct_cas_bucket(&ent.bucket) || !is_valid_direct_cas_key(&ent.key) {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("invalid manifest entry '{}/{}'", ent.bucket, ent.key),
            );
        }
    }

    let merge = should_merge_manifest(&headers, &query);
    let dest = state.manifest_path(&ns, &scope_key);
    let now_unix = (state.config.now_unix_secs)();

    let entry_count = {
        let _guard = state.manifest_lock.lock().unwrap();
        let mut existing_live: Vec<DirectCasManifestEntry> = Vec::new();
        if merge
            && let Ok(existing_bytes) = fs::read(&dest)
            && let Ok(existing) = serde_json::from_slice::<DirectCasManifest>(&existing_bytes)
        {
            for ent in existing.entries {
                if state.has_live_blob(&ns, &ent.bucket, &ent.key, now_unix) {
                    existing_live.push(ent);
                }
            }
        }
        let final_entries = crate::direct_batch::merge_manifest_entries_preserving_metadata(
            &existing_live,
            &mf.entries,
            MAX_DIRECT_CAS_MANIFEST_ENTRIES,
        );
        let final_mf = DirectCasManifest {
            scope_key: scope_key.clone(),
            updated_at: now_unix,
            entries: final_entries,
        };
        let count = final_mf.entries.len();
        let payload = match serde_json::to_vec(&final_mf) {
            Ok(p) => p,
            Err(err) => {
                return json_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("encoding manifest failed: {err}"),
                );
            }
        };
        if let Err(err) = write_atomic_bytes(&dest, &payload) {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("writing manifest failed: {err:#}"),
            );
        }
        count
    };

    {
        let mut idx = state.index.lock().unwrap();
        idx.manifest_keys.insert((ns, scope_key.clone()));
        state.sync_storage_gauges(&idx);
    }

    state.metrics.manifest_puts.fetch_add(1, Ordering::Relaxed);
    if merge {
        state
            .metrics
            .manifest_merges
            .fetch_add(1, Ordering::Relaxed);
    }
    state.metrics.lat_manifest_put.observe(t0.elapsed());

    (
        StatusCode::OK,
        Json(DirectCasManifestPutResponse {
            ok: true,
            scope_key,
            entry_count,
        }),
    )
        .into_response()
}

async fn get_manifest_handler(
    State(state): State<Arc<DirectCasHttpState>>,
    Extension(AuthorizedNamespace(ns)): Extension<AuthorizedNamespace>,
    AxumPath(scope_key): AxumPath<String>,
) -> Response {
    let t0 = Instant::now();
    if !is_valid_direct_cas_scope_key(&scope_key) {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("invalid direct-cas scope key '{scope_key}'"),
        );
    }
    state.metrics.manifest_gets.fetch_add(1, Ordering::Relaxed);
    let path = state.manifest_path(&ns, &scope_key);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let len = bytes.len() as u64;
            state.metrics.manifest_hits.fetch_add(1, Ordering::Relaxed);
            state.metrics.bytes_served.fetch_add(len, Ordering::Relaxed);
            state.metrics.lat_manifest_get.observe(t0.elapsed());
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            state
                .metrics
                .manifest_misses
                .fetch_add(1, Ordering::Relaxed);
            state.metrics.lat_manifest_get.observe(t0.elapsed());
            json_err(StatusCode::NOT_FOUND, "direct-cas manifest not found")
        }
        Err(err) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("reading manifest failed: {err}"),
        ),
    }
}

/// Build the Axum [`Router`] and shared [`DirectCasHttpMetrics`] for the open-core HTTP L2
/// Direct-CAS server.
pub fn build_direct_cas_router(
    config: DirectCasHttpServerConfig,
) -> Result<(Router, Arc<DirectCasHttpMetrics>)> {
    config.validate()?;
    fs::create_dir_all(config.storage_dir.join("namespaces"))
        .with_context(|| format!("creating CAS storage dir {}", config.storage_dir.display()))?;
    let idx = CasDiskIndex::load_from_disk(&config.storage_dir)?;
    let metrics = Arc::new(DirectCasHttpMetrics::new());
    let state = Arc::new(DirectCasHttpState {
        config,
        metrics: Arc::clone(&metrics),
        index: Mutex::new(idx),
        manifest_lock: Mutex::new(()),
    });
    {
        let idx_guard = state.index.lock().unwrap();
        state.sync_storage_gauges(&idx_guard);
    }
    state.enforce_evictions(None);

    let api_routes = Router::new()
        .route("/v1/direct-cas/missing", post(missing_handler))
        .route(
            "/v1/direct-cas/blobs/batch",
            post(put_blobs_batch_handler)
                .layer(DefaultBodyLimit::max(MAX_DIRECT_BATCH_DECOMPRESSED_BYTES)),
        )
        .route(
            "/v1/direct-cas/blobs/fetch-batch",
            post(fetch_blobs_batch_handler).layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .route(
            "/v1/direct-cas/blob/{bucket}/{key}",
            put(put_blob_handler)
                .get(get_blob_handler)
                .layer(DefaultBodyLimit::max(MAX_DIRECT_CAS_BLOB_WIRE_BYTES)),
        )
        .route(
            "/v1/direct-cas/manifest/{scope_key}",
            put(put_manifest_handler)
                .get(get_manifest_handler)
                .layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            cas_auth_middleware,
        ));

    let router = Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .merge(api_routes)
        .with_state(state);

    Ok((router, metrics))
}
