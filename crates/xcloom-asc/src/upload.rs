use crate::chunk::{
    backoff_delay, build_upload_uti_for, md5_hex_streaming, parse_retry_after,
    upload_chunk_with_retry, ChunkSource, ASC_BUILD_UPLOAD_PLATFORMS, BUILD_UPLOAD_ASSET_TYPE,
};
use crate::credentials::{AscCredentials, DEFAULT_ASC_BASE_URL};
use crate::error::AscApiError;
use crate::redact::redact_url;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use md5::Md5;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Digest;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UploadHeader {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct UploadOperation {
    pub method: String,
    pub url: String,
    pub length: u64,
    pub offset: u64,
    #[serde(default, rename = "requestHeaders")]
    pub request_headers: Vec<UploadHeader>,
}

/// Presigned upload URLs and request headers can carry credentials: never print them.
impl std::fmt::Debug for UploadOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadOperation")
            .field("method", &self.method)
            .field("url", &redact_url(&self.url))
            .field("length", &self.length)
            .field("offset", &self.offset)
            .field(
                "request_headers",
                &self
                    .request_headers
                    .iter()
                    .map(|h| h.name.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct PreparedBuildUpload {
    pub app_id: String,
    pub build_upload_id: String,
}

#[derive(Debug, Clone)]
pub struct UploadReceipt {
    pub build_upload_id: String,
    pub build_upload_file_id: String,
    pub chunks_uploaded: usize,
    pub bytes_uploaded: u64,
}

/// Bounded exponential backoff for App Store Connect API calls and chunk uploads.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Total attempts including the first one.
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(60),
        }
    }
}

/// Injectable sleeper so retry/poll waits can be observed without wall-clock sleeps in tests.
pub trait AscSleeper: Send + Sync {
    fn sleep(&self, d: Duration) -> futures_util::future::BoxFuture<'static, ()>;
}

/// Default sleeper backed by `tokio::time::sleep`.
pub struct TokioSleeper;

impl AscSleeper for TokioSleeper {
    fn sleep(&self, d: Duration) -> futures_util::future::BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(d))
    }
}

#[derive(Clone)]
pub struct AscUploadClient {
    pub(crate) creds: AscCredentials,
    base_url: String,
    api_http: Client,
    chunk_http: Client,
    concurrency: usize,
    retry: RetryPolicy,
    sleeper: Arc<dyn AscSleeper>,
    write_log: Arc<std::sync::Mutex<Vec<String>>>,
}

pub(crate) fn shared_asc_http_clients() -> Result<(Client, Client)> {
    static CLIENTS: std::sync::OnceLock<std::result::Result<(Client, Client), String>> =
        std::sync::OnceLock::new();
    let res = CLIENTS.get_or_init(|| {
        let api_http = xcloom_core::http_client::builder()
            .tcp_nodelay(true)
            .timeout(Duration::from_secs(45))
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|e| e.to_string())?;
        let chunk_http = xcloom_core::http_client::builder()
            .tcp_nodelay(true)
            .timeout(Duration::from_secs(180))
            .pool_max_idle_per_host(32)
            .build()
            .map_err(|e| e.to_string())?;
        Ok((api_http, chunk_http))
    });
    match res {
        Ok((a, c)) => Ok((a.clone(), c.clone())),
        Err(msg) => bail!("building ASC HTTP clients: {msg}"),
    }
}

impl AscUploadClient {
    pub fn new(
        creds: AscCredentials,
        base_url: Option<String>,
        concurrency: usize,
    ) -> Result<Self> {
        let base_url = base_url
            .unwrap_or_else(|| DEFAULT_ASC_BASE_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        let (api_http, chunk_http) = shared_asc_http_clients()?;
        Ok(Self {
            creds,
            base_url,
            api_http,
            chunk_http,
            concurrency: concurrency.clamp(1, 32),
            retry: RetryPolicy::default(),
            sleeper: Arc::new(TokioSleeper),
            write_log: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    /// Share an external accumulator for every completed non-GET App Store Connect API write.
    pub fn with_write_log(mut self, write_log: Arc<std::sync::Mutex<Vec<String>>>) -> Self {
        self.write_log = write_log;
        self
    }

    /// Snapshot of every completed non-GET App Store Connect write recorded on this client.
    pub fn recorded_write_calls(&self) -> Vec<String> {
        self.write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Replace the retry policy used for API calls and chunk uploads.
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry = policy;
        self
    }

    /// Replace the sleeper used for retry backoff and processing polls.
    pub fn with_sleeper(mut self, sleeper: Arc<dyn AscSleeper>) -> Self {
        self.sleeper = sleeper;
        self
    }

    pub(crate) async fn sleep(&self, d: Duration) {
        self.sleeper.sleep(d).await
    }

    /// Delay before retry number `attempt` (1-based count of failed attempts so far).
    fn backoff_delay(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        backoff_delay(&self.retry, attempt, retry_after)
    }

    /// Resolve `path_or_url` (an API path such as `/v1/apps`, or an absolute `links.next` URL)
    /// to an absolute URL on the configured App Store Connect origin. Absolute URLs on any other
    /// origin are refused so the bearer token is never sent elsewhere.
    fn api_url(&self, path_or_url: &str) -> Result<(String, String)> {
        if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
            let prefix = format!("{}/", self.base_url);
            if !path_or_url.starts_with(&prefix) {
                bail!(
                    "refusing to follow links.next to {} (not on {})",
                    redact_url(path_or_url),
                    self.base_url
                );
            }
            let path = path_or_url[self.base_url.len()..]
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_string();
            Ok((path_or_url.to_string(), path))
        } else {
            Ok((
                format!("{}{path_or_url}", self.base_url),
                path_or_url.to_string(),
            ))
        }
    }

    /// Single entry point for App Store Connect API calls: JWT auth, bounded exponential
    /// backoff on `429` (any method, honoring `Retry-After`) and on `5xx` / transport errors
    /// for idempotent methods, structured [`AscApiError`] on failure, and secret redaction.
    pub(crate) async fn api_request(
        &self,
        method: reqwest::Method,
        path_or_url: &str,
        query: &[(&str, String)],
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let (url, path) = self.api_url(path_or_url)?;
        let idempotent = method != reqwest::Method::POST;
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let jwt = self.creds.mint_jwt(600)?;
            let mut req = self
                .api_http
                .request(method.clone(), &url)
                .bearer_auth(&jwt)
                .header("Accept", "application/json");
            if !query.is_empty() {
                req = req.query(query);
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    // A connect error means the request never reached the server, so even a POST is safe to resend.
                    let retryable = (idempotent
                        && (e.is_timeout() || e.is_connect() || e.is_request()))
                        || e.is_connect();
                    if retryable && attempt < max_attempts {
                        self.sleep(self.backoff_delay(attempt, None)).await;
                        continue;
                    }
                    return Err(anyhow::Error::new(e.without_url()).context(format!(
                        "ASC {method} {path} request failed after {attempt} attempt(s)"
                    )));
                }
            };
            let status = resp.status();
            let retry_after = parse_retry_after(resp.headers());
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    if idempotent && attempt < max_attempts {
                        self.sleep(self.backoff_delay(attempt, None)).await;
                        continue;
                    }
                    return Err(anyhow::Error::new(e.without_url())
                        .context(format!("ASC {method} {path} response body read failed")));
                }
            };
            if status.is_success() {
                if method != reqwest::Method::GET
                    && method != reqwest::Method::HEAD
                    && let Ok(mut guard) = self.write_log.lock()
                {
                    guard.push(format!("{} {}", method.as_str(), path));
                }
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    return Ok(json!({}));
                }
                return serde_json::from_slice(&bytes).with_context(|| {
                    format!("ASC {method} {path} returned a non-JSON success body ({status})")
                });
            }
            let code = status.as_u16();
            let retryable = code == 429 || (idempotent && matches!(code, 500 | 502 | 503 | 504));
            if retryable && attempt < max_attempts {
                self.sleep(self.backoff_delay(attempt, retry_after)).await;
                continue;
            }
            return Err(
                AscApiError::from_response(method.as_str(), &path, status, &bytes, &jwt).into(),
            );
        }
    }

    pub(crate) async fn get_json(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<serde_json::Value> {
        self.api_request(reqwest::Method::GET, path, query, None)
            .await
    }

    /// `GET` a JSON:API collection and follow `links.next` until the last page.
    pub(crate) async fn get_all_pages(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Vec<serde_json::Value>> {
        const MAX_PAGES: usize = 1000;
        let mut out = Vec::new();
        let mut body = self.get_json(path, query).await?;
        for _ in 0..MAX_PAGES {
            let arr = body["data"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("missing data array in GET {path}"))?;
            out.extend(arr.iter().cloned());
            match body["links"]["next"].as_str().filter(|s| !s.is_empty()) {
                Some(next) => {
                    let next = next.to_string();
                    body = self
                        .api_request(reqwest::Method::GET, &next, &[], None)
                        .await?;
                }
                None => return Ok(out),
            }
        }
        bail!("GET {path} returned more than {MAX_PAGES} pages; refusing to continue")
    }

    pub(crate) async fn post_json(
        &self,
        path: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.api_request(reqwest::Method::POST, path, &[], Some(payload))
            .await
    }

    pub(crate) async fn post_json_or_empty(
        &self,
        path: &str,
        payload: &serde_json::Value,
    ) -> Result<()> {
        self.post_json(path, payload).await.map(|_| ())
    }

    pub(crate) async fn patch_json(
        &self,
        path: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.api_request(reqwest::Method::PATCH, path, &[], Some(payload))
            .await
    }

    pub(crate) async fn delete_req(&self, path: &str) -> Result<()> {
        match self
            .api_request(reqwest::Method::DELETE, path, &[], None)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if AscApiError::find(&e).map(|a| a.status) == Some(404) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Resolve the App Store Connect app id for an exact bundle identifier.
    /// Never falls back to a different app: uploading under the wrong app record is not recoverable.
    pub async fn lookup_app_id(&self, bundle_id: &str) -> Result<String> {
        let apps = self
            .get_all_pages(
                "/v1/apps",
                &[
                    ("filter[bundleId]", bundle_id.to_string()),
                    ("limit", "200".to_string()),
                ],
            )
            .await?;
        if let Some(id) = apps
            .iter()
            .find(|item| item["attributes"]["bundleId"].as_str() == Some(bundle_id))
            .and_then(|item| item["id"].as_str())
        {
            return Ok(id.to_string());
        }
        let near: Vec<&str> = apps
            .iter()
            .filter_map(|item| item["attributes"]["bundleId"].as_str())
            .collect();
        if near.is_empty() {
            bail!("no App Store Connect app record found for bundleId '{bundle_id}'")
        }
        bail!(
            "no App Store Connect app record has bundleId exactly '{bundle_id}' (the filter also returned: {}); \
             pass the numeric app id to choose one explicitly",
            near.join(", ")
        )
    }

    /// Pre-warm a `buildUploads` resource before or during compilation so chunk upload starts with zero handshake wait.
    pub async fn prepare_build_upload(
        &self,
        app_id_or_bundle_id: &str,
        short_version: &str,
        build_version: &str,
        platform: &str,
    ) -> Result<PreparedBuildUpload> {
        if !ASC_BUILD_UPLOAD_PLATFORMS.contains(&platform) {
            bail!(
                "unsupported App Store Connect build platform '{platform}' (expected one of {})",
                ASC_BUILD_UPLOAD_PLATFORMS.join(", ")
            );
        }
        let app_id = if app_id_or_bundle_id.chars().all(|c| c.is_ascii_digit()) {
            app_id_or_bundle_id.to_string()
        } else {
            self.lookup_app_id(app_id_or_bundle_id).await?
        };
        let payload = json!({
            "data": {
                "type": "buildUploads",
                "attributes": {
                    "cfBundleShortVersionString": short_version,
                    "cfBundleVersion": build_version,
                    "platform": platform,
                },
                "relationships": {
                    "app": {
                        "data": {
                            "type": "apps",
                            "id": app_id,
                        }
                    }
                }
            }
        });
        let body = self.post_json("/v1/buildUploads", &payload).await?;
        let upload_id = body["data"]["id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing data.id in /v1/buildUploads response"))?
            .to_string();
        Ok(PreparedBuildUpload {
            app_id,
            build_upload_id: upload_id,
        })
    }

    /// Reserve `buildUploadFiles`, push all `uploadOperations` slices concurrently over HTTP/2, and commit `uploaded: true`.
    /// Prefer [`Self::upload_ipa_file`] for large files: it reads one chunk per in-flight request.
    pub async fn upload_ipa_bytes(
        &self,
        prepared: &PreparedBuildUpload,
        file_name: &str,
        ipa_bytes: Bytes,
        precomputed_md5_hex: Option<String>,
        _precomputed_sha256_hex: Option<String>,
    ) -> Result<UploadReceipt> {
        let file_size = ipa_bytes.len() as u64;
        let md5_hex = precomputed_md5_hex.unwrap_or_else(|| hex::encode(Md5::digest(&ipa_bytes)));
        self.upload_from_source(
            prepared,
            file_name,
            ChunkSource::Memory(ipa_bytes),
            file_size,
            md5_hex,
        )
        .await
    }

    /// Stream an `.ipa` / `.pkg` from disk: the MD5 is computed in fixed-size blocks and each
    /// `uploadOperation` slice is read only when its upload starts, so memory stays bounded by
    /// `concurrency` x slice size instead of the file size.
    pub async fn upload_ipa_file(
        &self,
        prepared: &PreparedBuildUpload,
        path: &Path,
        precomputed_md5_hex: Option<String>,
    ) -> Result<UploadReceipt> {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid upload file name {}", path.display()))?
            .to_string();
        self.upload_ipa_file_with_name(prepared, path, &file_name, precomputed_md5_hex)
            .await
    }

    /// Stream an `.ipa` / `.pkg` from disk while reporting an explicit `file_name` to App Store
    /// Connect's `/v1/buildUploadFiles` reservation (falling back to `path`'s basename only when
    /// `file_name` is blank). Keeps memory bounded by `concurrency` x slice size and runs streaming
    /// MD5 off the tokio executor thread when `precomputed_md5_hex` is `None`.
    pub(crate) async fn upload_ipa_file_with_name(
        &self,
        prepared: &PreparedBuildUpload,
        path: &Path,
        file_name: &str,
        precomputed_md5_hex: Option<String>,
    ) -> Result<UploadReceipt> {
        let trimmed_name = file_name.trim();
        let effective_name = if trimmed_name.is_empty() {
            path.file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow::anyhow!("invalid upload file name {}", path.display()))?
        } else {
            trimmed_name
        };
        let file_size = fs::metadata(path)
            .with_context(|| format!("reading size of {}", path.display()))?
            .len();
        let md5_hex = match precomputed_md5_hex {
            Some(h) => h,
            None => {
                let p = path.to_path_buf();
                tokio::task::spawn_blocking(move || md5_hex_streaming(&p)).await??
            }
        };
        self.upload_from_source(
            prepared,
            effective_name,
            ChunkSource::File(Arc::new(path.to_path_buf())),
            file_size,
            md5_hex,
        )
        .await
    }

    async fn upload_from_source(
        &self,
        prepared: &PreparedBuildUpload,
        file_name: &str,
        source: ChunkSource,
        file_size: u64,
        md5_hex: String,
    ) -> Result<UploadReceipt> {
        let uti = build_upload_uti_for(file_name)?;
        let reserve_payload = json!({
            "data": {
                "type": "buildUploadFiles",
                "attributes": {
                    "assetType": BUILD_UPLOAD_ASSET_TYPE,
                    "fileName": file_name,
                    "fileSize": file_size,
                    "uti": uti,
                },
                "relationships": {
                    "buildUpload": {
                        "data": {
                            "type": "buildUploads",
                            "id": prepared.build_upload_id,
                        }
                    }
                }
            }
        });
        let reserve_body = self
            .post_json("/v1/buildUploadFiles", &reserve_payload)
            .await?;

        let file_id = reserve_body["data"]["id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing data.id in /v1/buildUploadFiles response"))?
            .to_string();
        let ops: Vec<UploadOperation> =
            serde_json::from_value(reserve_body["data"]["attributes"]["uploadOperations"].clone())
                .unwrap_or_default();
        if ops.is_empty() {
            bail!("ASC returned empty uploadOperations for buildUploadFile {file_id}");
        }
        for op in &ops {
            let end = op.offset.checked_add(op.length);
            if end.map(|e| e > file_size).unwrap_or(true) {
                bail!(
                    "ASC uploadOperation slice {}..{} exceeds IPA size {}",
                    op.offset,
                    op.offset.saturating_add(op.length),
                    file_size
                );
            }
            reqwest::Method::from_bytes(op.method.as_bytes())
                .with_context(|| format!("invalid uploadOperation method '{}'", op.method))?;
        }

        let sem = Arc::new(Semaphore::new(self.concurrency));
        let mut handles = Vec::with_capacity(ops.len());
        for (idx, op) in ops.iter().cloned().enumerate() {
            let permit_pool = sem.clone();
            let http = self.chunk_http.clone();
            let src = source.clone();
            let policy = self.retry.clone();
            let sleeper = self.sleeper.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit_pool.acquire_owned().await?;
                let chunk = src.read(op.offset, op.length).await?;
                upload_chunk_with_retry(&http, &op, idx, chunk, &policy, sleeper.as_ref()).await
            }));
        }

        // Wait for every chunk (no early abort) so each one gets its full retry budget,
        // then report all failed chunks together.
        let mut failures = Vec::new();
        for h in handles {
            match h.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => failures.push(format!("{e:#}")),
                Err(join_err) => failures.push(format!("chunk task failed: {join_err}")),
            }
        }
        if !failures.is_empty() {
            bail!(
                "{} of {} upload chunk(s) failed for buildUploadFile {file_id}: {}",
                failures.len(),
                ops.len(),
                failures.join("; ")
            );
        }

        let commit_payload = json!({
            "data": {
                "type": "buildUploadFiles",
                "id": file_id,
                "attributes": {
                    "uploaded": true,
                    "sourceFileChecksums": {
                        "file": {
                            "hash": md5_hex,
                            "algorithm": "MD5",
                        }
                    }
                }
            }
        });
        self.patch_json(&format!("/v1/buildUploadFiles/{file_id}"), &commit_payload)
            .await?;

        Ok(UploadReceipt {
            build_upload_id: prepared.build_upload_id.clone(),
            build_upload_file_id: file_id,
            chunks_uploaded: ops.len(),
            bytes_uploaded: file_size,
        })
    }
}
