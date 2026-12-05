//! `DirectRemoteCasClient`: async pull/push of direct-CAS entries against the
//! selected remote backend, and the handle for background pushes.

use super::*;

// ---------------------------------------------------------------------------
// Async Remote Direct-CAS Client (HTTP Control Plane, Open-Core S3/R2, or Local/GHA File Dir)
// ---------------------------------------------------------------------------

/// Full push specification for [`DirectRemoteCasClient::push_after_build_request`] and
/// [`DirectRemoteCasClient::start_background_push`].
#[derive(Debug, Clone)]
pub struct DirectCasPushRequest {
    pub cas_dir: PathBuf,
    pub global_cas_dir: Option<PathBuf>,
    pub global_modified_since: Option<SystemTime>,
    pub project_scope_key: Option<String>,
    pub package_resolved_scope_key: Option<String>,
    pub prior_manifest_entries: BTreeMap<(String, String), DirectCasManifestEntry>,
    pub used_global_entries: Vec<(String, String)>,
    pub spm_attribution: Option<crate::spm_scope::SpmAttributionContext>,
}

/// Handle for a non-blocking background remote CAS upload spawned via
/// [`DirectRemoteCasClient::start_background_push`].
pub struct DirectCasPushHandle {
    started_at: Instant,
    join: Option<tokio::task::JoinHandle<Result<DirectCasSyncStats>>>,
}

impl DirectCasPushHandle {
    /// Wait for the background upload to finish, optionally enforcing a bounded flush deadline.
    ///
    /// When `timeout` expires before all uploads complete, the remaining background task is
    /// aborted cleanly (blobs already uploaded remain committed on the remote CAS) and
    /// `background_push_timed_out` is set to `true`.
    pub async fn flush_bounded(
        mut self,
        timeout: Option<std::time::Duration>,
    ) -> Result<DirectCasSyncStats> {
        let Some(mut join) = self.join.take() else {
            return Ok(DirectCasSyncStats::default());
        };
        match timeout {
            None => join.await.context("joining remote direct-cas push task")?,
            Some(dur) => match tokio::time::timeout(dur, &mut join).await {
                Ok(joined) => joined.context("joining remote direct-cas push task")?,
                Err(_) => {
                    join.abort();
                    Ok(DirectCasSyncStats {
                        remote_cas_push_ms: self.started_at.elapsed().as_millis() as u64,
                        background_push_timed_out: true,
                        ..Default::default()
                    })
                }
            },
        }
    }
}

impl Drop for DirectCasPushHandle {
    fn drop(&mut self) {
        if let Some(j) = self.join.take() {
            j.abort();
        }
    }
}

#[derive(Clone)]
pub struct DirectRemoteCasClient {
    pub(crate) backend: DirectRemoteCasBackend,
    pub(crate) config: DirectRemoteCasConfig,
}

impl DirectRemoteCasClient {
    pub fn new(config: DirectRemoteCasConfig) -> Result<Self> {
        let base = config.base_url.trim().trim_end_matches('/').to_string();
        let clean_ns = config
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(ref ns) = clean_ns
            && !crate::http_server::is_valid_direct_cas_namespace(ns)
        {
            bail!("invalid direct-cas namespace '{ns}'");
        }
        let concurrency = config.concurrency.clamp(1, 64);
        let backend = if base.starts_with("http://") || base.starts_with("https://") {
            let http = crate::direct_presign::build_direct_cas_http_client(concurrency)?;
            DirectRemoteCasBackend::Http { http }
        } else if base.starts_with("s3://") || base.starts_with("r2://") {
            let (bucket, mut key_prefix, is_r2) = parse_s3_or_r2_uri(&base)?;
            if let Some(ref ns) = clean_ns {
                key_prefix = s3_join_key(&key_prefix, &format!("namespaces/{ns}"));
            }
            let s3_cfg = resolve_s3_config_from_env(bucket, is_r2)?;
            let client = S3Client::new(s3_cfg)?.with_max_retries(DEFAULT_DIRECT_CAS_S3_MAX_RETRIES);
            DirectRemoteCasBackend::S3 {
                client: Box::new(client),
                key_prefix,
            }
        } else if base.starts_with("file://") {
            let mut root = parse_file_remote_cas_root(&base)?;
            if let Some(ref ns) = clean_ns {
                root = root.join("namespaces").join(ns);
            }
            DirectRemoteCasBackend::File { root }
        } else {
            bail!(
                "invalid --remote-cas URL '{}': expected http://, https://, s3://, r2://, or file://",
                config.base_url
            );
        };
        Ok(Self {
            backend,
            config: DirectRemoteCasConfig {
                base_url: base,
                namespace: clean_ns,
                concurrency,
                ..config
            },
        })
    }

    /// Construct an open-core S3/R2-backed remote Direct CAS client with explicit credentials and
    /// endpoint (avoids reading process-global environment variables).
    pub fn new_with_s3(
        s3_config: S3Config,
        key_prefix: impl Into<String>,
        read_only: bool,
        concurrency: usize,
    ) -> Result<Self> {
        let clean_prefix = key_prefix.into().trim().trim_matches('/').to_string();
        let base_url = if clean_prefix.is_empty() {
            format!("s3://{}", s3_config.bucket)
        } else {
            format!("s3://{}/{clean_prefix}", s3_config.bucket)
        };
        let client = S3Client::new(s3_config)?.with_max_retries(DEFAULT_DIRECT_CAS_S3_MAX_RETRIES);
        Ok(Self {
            backend: DirectRemoteCasBackend::S3 {
                client: Box::new(client),
                key_prefix: clean_prefix,
            },
            config: DirectRemoteCasConfig {
                base_url,
                read_only,
                concurrency: concurrency.clamp(1, 64),
                ..DirectRemoteCasConfig::default()
            },
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.config.read_only
    }

    pub fn base_url(&self) -> &str {
        &self.config.base_url
    }

    pub fn namespace(&self) -> Option<&str> {
        self.config.namespace.as_deref()
    }

    pub(crate) fn apply_auth(&self, mut rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(ref tok) = self.config.bearer_token {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                rb = rb.bearer_auth(trimmed);
            }
        }
        if let Some(ref ns) = self.config.namespace {
            rb = rb.header(crate::http_server::DIRECT_CAS_NAMESPACE_HEADER, ns);
        }
        if let Some(ref bid) = self.config.build_id {
            let trimmed = bid.trim();
            if !trimmed.is_empty() {
                rb = rb.header(DIRECT_CAS_BUILD_ID_HEADER, trimmed);
            }
        }
        if let Some(ref lease) = self.config.lease_token {
            let trimmed = lease.trim();
            if !trimmed.is_empty() {
                rb = rb.header(DIRECT_CAS_LEASE_HEADER, trimmed);
            }
        }
        if let Some(ref wid) = self.config.worker_id {
            let trimmed = wid.trim();
            if !trimmed.is_empty() {
                rb = rb.header(DIRECT_CAS_WORKER_ID_HEADER, trimmed);
            }
        }
        if let Some(repo) = self.config.repo.as_deref().map(str::trim)
            && !repo.is_empty()
        {
            rb = rb.header(DIRECT_CAS_REPO_HEADER, repo);
        }
        rb
    }

    pub async fn check_missing(&self, refs: &[DirectCasRef]) -> Result<Vec<DirectCasRef>> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let mut missing_all = Vec::new();
                for chunk in refs.chunks(5_000) {
                    let url = format!("{}/v1/direct-cas/missing", self.config.base_url);
                    let resp = self
                        .apply_auth(http.post(&url).json(chunk))
                        .send()
                        .await
                        .with_context(|| format!("POST {url}"))?;
                    if !resp.status().is_success() {
                        let code = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        return Err(DirectCasHttpStatus::new("POST", &url, code, body).into());
                    }
                    let parsed: DirectCasMissingResponse = resp
                        .json()
                        .await
                        .with_context(|| format!("decoding POST {url} JSON"))?;
                    missing_all.extend(parsed.missing);
                }
                Ok(missing_all)
            }
            DirectRemoteCasBackend::S3 { client, key_prefix } => {
                let results: Vec<Result<Option<DirectCasRef>>> = stream::iter(refs.iter().cloned())
                    .map(|r| {
                        let cli = client.clone();
                        let pfx = key_prefix.clone();
                        async move {
                            if !is_valid_direct_cas_bucket(&r.bucket)
                                || !is_valid_direct_cas_key(&r.key)
                            {
                                return Ok(None);
                            }
                            let obj_key =
                                s3_join_key(&pfx, &format!("blobs/{}/{}.xdc1", r.bucket, r.key));
                            let exists = cli.head_object(&obj_key).await?;
                            Ok((!exists).then_some(r))
                        }
                    })
                    .buffer_unordered(self.config.concurrency)
                    .collect()
                    .await;
                let mut missing = Vec::new();
                for res in results {
                    if let Some(r) = res? {
                        missing.push(r);
                    }
                }
                Ok(missing)
            }
            DirectRemoteCasBackend::File { root } => {
                let mut missing = Vec::new();
                for r in refs {
                    if !is_valid_direct_cas_bucket(&r.bucket) || !is_valid_direct_cas_key(&r.key) {
                        continue;
                    }
                    let blob_path = root
                        .join("blobs")
                        .join(&r.bucket)
                        .join(format!("{}.xdc1", r.key));
                    if !blob_path.is_file() {
                        missing.push(r.clone());
                    }
                }
                Ok(missing)
            }
        }
    }

    pub async fn get_manifest(&self, scope_key: &str) -> Result<Option<DirectCasManifest>> {
        if !is_valid_direct_cas_scope_key(scope_key) {
            bail!("invalid direct-cas scope key '{scope_key}'");
        }
        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let url = format!(
                    "{}/v1/direct-cas/manifest/{scope_key}",
                    self.config.base_url
                );
                let resp = self
                    .apply_auth(http.get(&url))
                    .send()
                    .await
                    .with_context(|| format!("GET {url}"))?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    let code = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(DirectCasHttpStatus::new("GET", &url, code, body).into());
                }
                let mf: DirectCasManifest = resp
                    .json()
                    .await
                    .with_context(|| format!("decoding GET {url} JSON"))?;
                Ok(Some(mf))
            }
            DirectRemoteCasBackend::S3 { client, key_prefix } => {
                let obj_key = s3_join_key(key_prefix, &format!("manifests/{scope_key}.json"));
                let Some(bytes) = client.get_object(&obj_key).await? else {
                    return Ok(None);
                };
                let mf: DirectCasManifest = serde_json::from_slice(&bytes)
                    .with_context(|| format!("decoding S3 manifest {obj_key}"))?;
                Ok(Some(mf))
            }
            DirectRemoteCasBackend::File { root } => {
                let path = root.join("manifests").join(format!("{scope_key}.json"));
                if !path.is_file() {
                    return Ok(None);
                }
                let bytes = fs::read(&path)
                    .with_context(|| format!("reading file manifest {}", path.display()))?;
                let mf: DirectCasManifest = serde_json::from_slice(&bytes)
                    .with_context(|| format!("decoding file manifest {}", path.display()))?;
                Ok(Some(mf))
            }
        }
    }

    pub async fn put_manifest(
        &self,
        scope_key: &str,
        entries: Vec<DirectCasManifestEntry>,
    ) -> Result<DirectCasManifestPutResponse> {
        self.put_manifest_with_options(scope_key, entries, false)
            .await
    }

    /// Publish a scope manifest, optionally merging additively (`merge = true`) with any
    /// existing entries under `scope_key` so shared per-pin SPM scopes never clobber targets
    /// published by another repository.
    pub async fn put_manifest_with_options(
        &self,
        scope_key: &str,
        entries: Vec<DirectCasManifestEntry>,
        merge: bool,
    ) -> Result<DirectCasManifestPutResponse> {
        if self.config.read_only {
            bail!("refusing PUT direct-cas manifest in read-only mode");
        }
        if !is_valid_direct_cas_scope_key(scope_key) {
            bail!("invalid direct-cas scope key '{scope_key}'");
        }
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let body = DirectCasManifest {
                    scope_key: scope_key.to_string(),
                    updated_at: now_secs,
                    entries,
                };
                let url = if merge {
                    format!(
                        "{}/v1/direct-cas/manifest/{scope_key}?merge=1",
                        self.config.base_url
                    )
                } else {
                    format!(
                        "{}/v1/direct-cas/manifest/{scope_key}",
                        self.config.base_url
                    )
                };
                let mut rb = self.apply_auth(http.put(&url).json(&body));
                if merge {
                    rb = rb.header(crate::http_server::DIRECT_CAS_MANIFEST_MERGE_HEADER, "true");
                }
                let resp = rb.send().await.with_context(|| format!("PUT {url}"))?;
                if !resp.status().is_success() {
                    let code = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(DirectCasHttpStatus::new("PUT", &url, code, txt).into());
                }
                resp.json()
                    .await
                    .with_context(|| format!("decoding PUT {url} JSON"))
            }
            DirectRemoteCasBackend::S3 { client, key_prefix } => {
                if merge {
                    return crate::direct_batch::put_s3_manifest_merged(
                        client, key_prefix, scope_key, &entries, now_secs,
                    )
                    .await;
                }
                let entry_count = entries.len();
                let body = DirectCasManifest {
                    scope_key: scope_key.to_string(),
                    updated_at: now_secs,
                    entries,
                };
                let obj_key = s3_join_key(key_prefix, &format!("manifests/{scope_key}.json"));
                let payload = serde_json::to_vec(&body)?;
                client.put_object(&obj_key, Bytes::from(payload)).await?;
                Ok(DirectCasManifestPutResponse {
                    ok: true,
                    scope_key: scope_key.to_string(),
                    entry_count,
                })
            }
            DirectRemoteCasBackend::File { root } => {
                crate::direct_batch::put_file_manifest_locked(
                    root.clone(),
                    scope_key.to_string(),
                    entries,
                    now_secs,
                    merge,
                )
                .await
            }
        }
    }

    pub async fn pull_blob(
        &self,
        bucket: &str,
        key: &str,
        expected_wire_sha256: Option<&str>,
        cas_dir: &Path,
    ) -> Result<bool> {
        if !is_valid_direct_cas_bucket(bucket) {
            bail!("invalid direct-cas bucket '{bucket}'");
        }
        if !is_valid_direct_cas_key(key) {
            bail!("invalid direct-cas key '{key}'");
        }
        let wire_bytes: Bytes = match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let url = format!("{}/v1/direct-cas/blob/{bucket}/{key}", self.config.base_url);
                let resp = self
                    .apply_auth(http.get(&url))
                    .send()
                    .await
                    .with_context(|| format!("GET {url}"))?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(false);
                }
                if !resp.status().is_success() {
                    let code = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(DirectCasHttpStatus::new("GET", &url, code, txt).into());
                }
                resp.bytes()
                    .await
                    .with_context(|| format!("reading response body for GET {url}"))?
            }
            DirectRemoteCasBackend::S3 { client, key_prefix } => {
                let obj_key = s3_join_key(key_prefix, &format!("blobs/{bucket}/{key}.xdc1"));
                let Some(b) = client.get_object(&obj_key).await? else {
                    return Ok(false);
                };
                b
            }
            DirectRemoteCasBackend::File { root } => {
                let path = root.join("blobs").join(bucket).join(format!("{key}.xdc1"));
                if !path.is_file() {
                    return Ok(false);
                }
                let raw = fs::read(&path)
                    .with_context(|| format!("reading file blob {}", path.display()))?;
                Bytes::from(raw)
            }
        };

        let b_own = bucket.to_string();
        let k_own = key.to_string();
        let exp_own = expected_wire_sha256.map(String::from);
        let dir_own = cas_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            unpack_direct_cas_entry(&b_own, &k_own, &wire_bytes, exp_own.as_deref(), &dir_own)
        })
        .await
        .context("joining direct-cas unpack task")??;
        Ok(true)
    }

    pub async fn push_blob(
        &self,
        bucket: &str,
        key: &str,
        entry_path: &Path,
    ) -> Result<DirectCasBlobPutResponse> {
        if self.config.read_only {
            bail!("refusing PUT direct-cas blob in read-only mode");
        }
        let b_own = bucket.to_string();
        let k_own = key.to_string();
        let p_own = entry_path.to_path_buf();
        let zstd_level = self.config.zstd_level;
        let (wire_bytes, wire_sha) = tokio::task::spawn_blocking(move || {
            pack_direct_cas_entry(&b_own, &k_own, &p_own, zstd_level)
        })
        .await
        .context("joining direct-cas pack task")??;
        let size_bytes = wire_bytes.len() as u64;

        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let url = format!("{}/v1/direct-cas/blob/{bucket}/{key}", self.config.base_url);
                let resp = self
                    .apply_auth(
                        http.put(&url)
                            .header("content-type", DIRECT_CAS_BLOB_CONTENT_TYPE)
                            .body(wire_bytes),
                    )
                    .send()
                    .await
                    .with_context(|| format!("PUT {url}"))?;
                if !resp.status().is_success() {
                    let code = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(DirectCasHttpStatus::new("PUT", &url, code, txt).into());
                }
                resp.json()
                    .await
                    .with_context(|| format!("decoding PUT {url} JSON"))
            }
            DirectRemoteCasBackend::S3 { client, key_prefix } => {
                let obj_key = s3_join_key(key_prefix, &format!("blobs/{bucket}/{key}.xdc1"));
                client.put_object(&obj_key, Bytes::from(wire_bytes)).await?;
                Ok(DirectCasBlobPutResponse {
                    ok: true,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    size_bytes,
                    blob_sha256: wire_sha,
                })
            }
            DirectRemoteCasBackend::File { root } => {
                let path = root.join("blobs").join(bucket).join(format!("{key}.xdc1"));
                write_atomic_file_bytes(&path, &wire_bytes)?;
                Ok(DirectCasBlobPutResponse {
                    ok: true,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    size_bytes,
                    blob_sha256: wire_sha,
                })
            }
        }
    }

    /// Concurrently fetch manifest(s) for `scope_keys`, filter out entries already present locally
    /// in `cas_dir` or `global_cas_dir`, and download + SHA-256 verify + atomically unpack missing
    /// entries concurrently.
    pub async fn prefetch_scopes(
        &self,
        scope_keys: &[String],
        cas_dir: &Path,
        global_cas_dir: Option<&Path>,
    ) -> Result<(
        DirectCasSyncStats,
        BTreeMap<(String, String), DirectCasManifestEntry>,
    )> {
        let t0 = Instant::now();
        let mut unique_scopes = Vec::with_capacity(scope_keys.len());
        let mut seen_scopes = BTreeSet::new();
        for sk in scope_keys {
            if is_valid_direct_cas_scope_key(sk) && seen_scopes.insert(sk.clone()) {
                unique_scopes.push(sk.clone());
            }
        }

        let (union_entries, inline_presigned, presign_batch_advertised, manifest_not_modified_hits) =
            self.fetch_manifests_probe_gated(unique_scopes, cas_dir)
                .await?;

        let manifest_entries = union_entries.len();
        let mut to_pull: Vec<(DirectCasManifestEntry, PathBuf)> = Vec::new();
        let mut skipped_local = 0usize;

        for ent in union_entries.values() {
            let target_dir = if let Some(gdir) = global_cas_dir {
                if GLOBAL_PREF_BUCKETS.contains(&ent.bucket.as_str()) {
                    gdir
                } else {
                    cas_dir
                }
            } else {
                cas_dir
            };
            let rel_dir = direct_cas_bucket_rel_dir(&ent.bucket);
            let in_local = cas_dir.join(rel_dir).join(&ent.key).exists();
            let in_global = global_cas_dir.is_some_and(|g| g.join(rel_dir).join(&ent.key).exists());
            let already_ready = if GLOBAL_PREF_BUCKETS.contains(&ent.bucket.as_str()) {
                if global_cas_dir.is_some() {
                    in_global
                } else {
                    in_local
                }
            } else {
                in_local || in_global
            };
            if already_ready {
                skipped_local += 1;
            } else {
                to_pull.push((ent.clone(), target_dir.to_path_buf()));
            }
        }

        let (pulled, presigned_pulled) = match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                self.prefetch_entries_http_with_presign(
                    http,
                    to_pull,
                    &inline_presigned,
                    presign_batch_advertised,
                )
                .await?
            }
            _ => {
                let client = Arc::new(self.clone());
                let results: Vec<Result<bool>> = stream::iter(to_pull)
                    .map(|(ent, dest_dir)| {
                        let c = Arc::clone(&client);
                        async move {
                            c.pull_blob(
                                &ent.bucket,
                                &ent.key,
                                ent.blob_sha256.as_deref(),
                                &dest_dir,
                            )
                            .await
                        }
                    })
                    .buffer_unordered(self.config.concurrency)
                    .collect()
                    .await;

                let mut pulled = 0usize;
                for r in results {
                    if r? {
                        pulled += 1;
                    }
                }
                (pulled, 0)
            }
        };

        Ok((
            DirectCasSyncStats {
                remote_cas_pulled: pulled,
                remote_cas_pull_ms: t0.elapsed().as_millis() as u64,
                remote_cas_pushed: 0,
                remote_cas_push_ms: 0,
                manifest_entries,
                skipped_local,
                manifest_not_modified_hits,
                presigned_pulled,
                ..Default::default()
            },
            union_entries,
        ))
    }

    /// Spawn a non-blocking background remote CAS upload task returning a [`DirectCasPushHandle`]
    /// that callers can flush later with an optional bounded timeout.
    pub fn start_background_push(&self, req: DirectCasPushRequest) -> DirectCasPushHandle {
        let client = self.clone();
        let started_at = Instant::now();
        let join = tokio::spawn(async move { client.push_after_build_request(&req).await });
        DirectCasPushHandle {
            started_at,
            join: Some(join),
        }
    }

    /// Scan local `direct-cas`, query `/v1/direct-cas/missing`, upload missing blobs concurrently,
    /// and publish private project + fail-closed external per-pin SPM manifests concurrently.
    pub async fn push_after_build_request(
        &self,
        req: &DirectCasPushRequest,
    ) -> Result<DirectCasSyncStats> {
        if self.config.read_only {
            return Ok(DirectCasSyncStats::default());
        }
        // Scan and pack under the roots' shared GC lock so nothing is collected mid-pack.
        let _cas_readers = cas_entry::gate::ReadGuards::acquire(
            std::iter::once(req.cas_dir.as_path()).chain(req.global_cas_dir.as_deref()),
        );
        let t0 = Instant::now();
        let cas_dir_bg = req.cas_dir.clone();
        let global_dir_bg = req.global_cas_dir.clone();
        let since_bg = req.global_modified_since;
        let used_bg = req.used_global_entries.clone();
        let local_entries = tokio::task::spawn_blocking(move || {
            scan_local_direct_cas_with_used(
                &cas_dir_bg,
                global_dir_bg.as_deref(),
                since_bg,
                &used_bg,
            )
        })
        .await
        .context("joining local direct-cas scan task")??;
        if local_entries.is_empty() {
            return Ok(DirectCasSyncStats {
                remote_cas_push_ms: t0.elapsed().as_millis() as u64,
                ..Default::default()
            });
        }

        let refs: Vec<DirectCasRef> = local_entries
            .iter()
            .map(|e| DirectCasRef {
                bucket: e.bucket.clone(),
                key: e.key.clone(),
            })
            .collect();
        let t_missing = Instant::now();
        let (missing, inline_presigned_uploads, presign_batch_advertised) =
            self.check_missing_with_presign(&refs).await?;
        let push_missing_ms = t_missing.elapsed().as_millis() as u64;
        let missing_set: BTreeSet<(String, String)> =
            missing.into_iter().map(|r| (r.bucket, r.key)).collect();

        let to_upload: Vec<DirectCasLocalEntry> = local_entries
            .iter()
            .filter(|e| missing_set.contains(&(e.bucket.clone(), e.key.clone())))
            .cloned()
            .collect();

        let client = Arc::new(self.clone());
        let t_upload = Instant::now();
        let (uploaded_meta, skipped_nonportable, presigned_pushed) = match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                self.push_entries_http_with_presign(
                    http,
                    to_upload,
                    &inline_presigned_uploads,
                    presign_batch_advertised,
                )
                .await?
            }
            _ => {
                let upload_results: Vec<(String, String, Result<DirectCasBlobPutResponse>)> =
                    stream::iter(to_upload)
                        .map(|ent| {
                            let c = Arc::clone(&client);
                            async move {
                                let res = c.push_blob(&ent.bucket, &ent.key, &ent.path).await;
                                (ent.bucket, ent.key, res)
                            }
                        })
                        .buffer_unordered(self.config.concurrency)
                        .collect()
                        .await;

                let mut uploaded_meta: BTreeMap<(String, String), DirectCasBlobPutResponse> =
                    BTreeMap::new();
                let mut skipped_nonportable: BTreeSet<(String, String)> = BTreeSet::new();
                for (bucket, key, r) in upload_results {
                    match r {
                        Ok(res) => {
                            uploaded_meta.insert((res.bucket.clone(), res.key.clone()), res);
                        }
                        Err(err)
                            if format!("{err:#}").contains("escaping direct-cas entry root") =>
                        {
                            eprintln!(
                                "XCLOOM-DIRECT-CAS-SKIP-NONPORTABLE: skipping {bucket}/{key}: {err:#}"
                            );
                            skipped_nonportable.insert((bucket, key));
                        }
                        Err(err) => return Err(err),
                    }
                }
                (uploaded_meta, skipped_nonportable, 0)
            }
        };
        let pushed_count = uploaded_meta.len();
        let push_upload_ms = t_upload.elapsed().as_millis() as u64;

        let mut manifest_entries: Vec<DirectCasManifestEntry> =
            Vec::with_capacity(local_entries.len());
        let mut manifest_by_id: BTreeMap<(String, String), DirectCasManifestEntry> =
            BTreeMap::new();
        for ent in &local_entries {
            let id = (ent.bucket.clone(), ent.key.clone());
            if skipped_nonportable.contains(&id) {
                continue;
            }
            let mf_ent = if let Some(up) = uploaded_meta.get(&id) {
                DirectCasManifestEntry {
                    bucket: ent.bucket.clone(),
                    key: ent.key.clone(),
                    size_bytes: up.size_bytes,
                    blob_sha256: Some(up.blob_sha256.clone()),
                }
            } else if let Some(prev) = req.prior_manifest_entries.get(&id) {
                prev.clone()
            } else {
                DirectCasManifestEntry {
                    bucket: ent.bucket.clone(),
                    key: ent.key.clone(),
                    size_bytes: ent.size_bytes,
                    blob_sha256: None,
                }
            };
            manifest_by_id.insert(id, mf_ent.clone());
            manifest_entries.push(mf_ent);
        }

        // Prepare manifest publications: `(scope_key, entries, merge)`.
        let mut publish_jobs: Vec<(String, Vec<DirectCasManifestEntry>, bool)> = Vec::new();
        if let Some(ref proj_scope) = req.project_scope_key
            && is_valid_direct_cas_scope_key(proj_scope)
        {
            publish_jobs.push((proj_scope.clone(), manifest_entries.clone(), false));
        }

        let mut spm_pin_manifests_published = 0usize;
        let mut spm_pin_entries_published = 0usize;

        if let Some(ref attr_ctx) = req.spm_attribution {
            let ctx_bg = attr_ctx.clone();
            let entries_bg = local_entries;
            let attributed_by_pin = tokio::task::spawn_blocking(move || {
                let attributor = crate::spm_scope::SpmEntryAttributor::build(&ctx_bg, &entries_bg);
                let mut grouped: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
                for ent in &entries_bg {
                    if let Some(pin_scope) = attributor.attribute_entry(ent) {
                        grouped
                            .entry(pin_scope)
                            .or_default()
                            .push((ent.bucket.clone(), ent.key.clone()));
                    }
                }
                grouped
            })
            .await
            .context("joining SPM external attribution task")?;

            let mut external_union: Vec<DirectCasManifestEntry> = Vec::new();
            for (pin_scope, ids) in attributed_by_pin {
                if !is_valid_direct_cas_scope_key(&pin_scope) {
                    continue;
                }
                let mut pin_entries = Vec::new();
                for id in ids {
                    if let Some(me) = manifest_by_id.get(&id) {
                        pin_entries.push(me.clone());
                        external_union.push(me.clone());
                    }
                }
                if !pin_entries.is_empty() {
                    spm_pin_manifests_published += 1;
                    spm_pin_entries_published += pin_entries.len();
                    publish_jobs.push((pin_scope, pin_entries, true));
                }
            }
            if let Some(ref pkg_scope) = req.package_resolved_scope_key
                && is_valid_direct_cas_scope_key(pkg_scope)
                && !external_union.is_empty()
            {
                publish_jobs.push((pkg_scope.clone(), external_union, true));
            }
        } else if let Some(ref pkg_scope) = req.package_resolved_scope_key
            && is_valid_direct_cas_scope_key(pkg_scope)
        {
            let spm_entries: Vec<DirectCasManifestEntry> = manifest_entries
                .iter()
                .filter(|e| SPM_SCOPE_BUCKETS.contains(&e.bucket.as_str()))
                .cloned()
                .collect();
            if !spm_entries.is_empty() {
                publish_jobs.push((pkg_scope.clone(), spm_entries, false));
            }
        }

        let t_manifest = Instant::now();
        let pub_results: Vec<Result<DirectCasManifestPutResponse>> = stream::iter(publish_jobs)
            .map(|(scope_key, ents, merge)| {
                let c = Arc::clone(&client);
                async move { c.put_manifest_with_options(&scope_key, ents, merge).await }
            })
            .buffer_unordered(self.config.concurrency)
            .collect()
            .await;
        for r in pub_results {
            r?;
        }
        let push_manifest_ms = t_manifest.elapsed().as_millis() as u64;

        Ok(DirectCasSyncStats {
            remote_cas_pulled: 0,
            remote_cas_pull_ms: 0,
            remote_cas_pushed: pushed_count,
            remote_cas_push_ms: t0.elapsed().as_millis() as u64,
            manifest_entries: manifest_entries.len(),
            skipped_local: 0,
            spm_pin_manifests_published,
            spm_pin_entries_published,
            background_push_timed_out: false,
            manifest_not_modified_hits: 0,
            presigned_pulled: 0,
            presigned_pushed,
            push_missing_ms,
            push_upload_ms,
            push_manifest_ms,
        })
    }

    /// Scan local `direct-cas`, query `/v1/direct-cas/missing`, upload missing blobs concurrently,
    /// and publish updated scope manifest(s). No-op (`remote_cas_pushed = 0`) in read-only mode.
    pub async fn push_after_build(
        &self,
        cas_dir: &Path,
        global_cas_dir: Option<&Path>,
        global_modified_since: Option<SystemTime>,
        project_scope_key: Option<&str>,
        package_resolved_scope_key: Option<&str>,
        prior_manifest_entries: &BTreeMap<(String, String), DirectCasManifestEntry>,
    ) -> Result<DirectCasSyncStats> {
        self.push_after_build_with_used(
            cas_dir,
            global_cas_dir,
            global_modified_since,
            project_scope_key,
            package_resolved_scope_key,
            prior_manifest_entries,
            &[],
        )
        .await
    }

    /// Like [`Self::push_after_build`], also including explicitly tracked warm-Mac global CAS
    /// `(bucket, key)` hits accessed during the build.
    #[allow(clippy::too_many_arguments)]
    pub async fn push_after_build_with_used(
        &self,
        cas_dir: &Path,
        global_cas_dir: Option<&Path>,
        global_modified_since: Option<SystemTime>,
        project_scope_key: Option<&str>,
        package_resolved_scope_key: Option<&str>,
        prior_manifest_entries: &BTreeMap<(String, String), DirectCasManifestEntry>,
        used_global_entries: &[(String, String)],
    ) -> Result<DirectCasSyncStats> {
        let req = DirectCasPushRequest {
            cas_dir: cas_dir.to_path_buf(),
            global_cas_dir: global_cas_dir.map(Path::to_path_buf),
            global_modified_since,
            project_scope_key: project_scope_key.map(String::from),
            package_resolved_scope_key: package_resolved_scope_key.map(String::from),
            prior_manifest_entries: prior_manifest_entries.clone(),
            used_global_entries: used_global_entries.to_vec(),
            spm_attribution: None,
        };
        self.push_after_build_request(&req).await
    }
}
