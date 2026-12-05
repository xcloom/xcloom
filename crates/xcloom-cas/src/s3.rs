//! S3/R2 object client.
//!
//! SigV4 signing (header auth with a signed payload hash, and query-string presigning) is done by
//! `aws-sigv4`, the signer used by the AWS SDKs. Transient failures are retried by `backon` with
//! jittered exponential backoff, so the parallel write-behind uploads do not retry in lockstep.

use anyhow::{anyhow, bail, Context as _, Result};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    sign as sigv4_sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest,
    SignatureLocation, SigningInstructions, SigningSettings, UriPathNormalizationMode,
};
use aws_sigv4::sign::v4;
use backon::{ExponentialBuilder, Retryable as _};
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderName, CONTENT_LENGTH, ETAG};
use reqwest::{Client, RequestBuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::time::{Duration, SystemTime};

/// Default upper bound on a single S3 `GET` response body buffered in memory (1 GiB).
pub const DEFAULT_S3_MAX_OBJECT_BYTES: usize = 1024 * 1024 * 1024;

/// SHA-256 of an empty payload, the `x-amz-content-sha256` of bodiless requests.
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// AWS SigV4 URI path segment encoding set: RFC 3986 unreserved (`A-Z a-z 0-9 - _ . ~`).
const SIGV4_URI_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Percent-encode an S3 object key segment-by-segment per AWS SigV4, preserving `/` separators.
pub fn encode_s3_key_uri(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(|seg| utf8_percent_encode(seg, SIGV4_URI_SEGMENT).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn sigv4_encode(s: &str) -> String {
    utf8_percent_encode(s, SIGV4_URI_SEGMENT).to_string()
}

/// Query string with names and values percent-encoded (`/` and `+` included), pairs sorted, so
/// the URL sent is the canonical form SigV4 signs. Pairs whose encoded name is empty are dropped.
fn encode_query(params: impl IntoIterator<Item = (String, String)>) -> String {
    let mut encoded: Vec<(String, String)> = params
        .into_iter()
        .map(|(k, v)| (sigv4_encode(&k), sigv4_encode(&v)))
        .filter(|(k, _)| !k.is_empty())
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn is_retryable_status(code: u16) -> bool {
    matches!(code, 429 | 500 | 502 | 503 | 504)
}

/// One failed request attempt. Transport errors and HTTP 429/5xx are retryable.
struct Attempt {
    err: anyhow::Error,
    retryable: bool,
}

impl Attempt {
    fn fatal(err: impl Into<anyhow::Error>) -> Self {
        Self {
            err: err.into(),
            retryable: false,
        }
    }

    fn transient(err: impl Into<anyhow::Error>) -> Self {
        Self {
            err: err.into(),
            retryable: true,
        }
    }

    fn status(code: u16, err: anyhow::Error) -> Self {
        Self {
            err,
            retryable: is_retryable_status(code),
        }
    }
}

/// A response header as a trimmed, non-empty string.
fn header_string(headers: &HeaderMap, name: impl reqwest::header::AsHeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// One object `PUT`: header-signed over the body's SHA-256, with optional `Content-Type` and
/// precondition header. A `412` maps to [`S3ConditionalPut::PreconditionFailed`] only when a
/// precondition was sent.
struct PutRequest<'a> {
    label: &'static str,
    uri: String,
    body: Bytes,
    payload_hash: String,
    content_type: &'a str,
    precondition: Option<(HeaderName, &'a str)>,
}

/// Metadata returned by an S3/R2 `HEAD` object request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ObjectHead {
    pub content_length: u64,
    pub etag: Option<String>,
    pub checksum_sha256_b64: Option<String>,
}

/// Result of fetching and validating a Direct-CAS object body from S3/R2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectCasBodyVerify {
    Missing,
    Oversized {
        size_bytes: u64,
    },
    InvalidEnvelope {
        reason: String,
    },
    Valid {
        size_bytes: u64,
        wire_sha256: String,
    },
}

/// Outcome of a conditional S3/R2 `PUT` (`If-Match` or `If-None-Match: *`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3ConditionalPut {
    Written,
    PreconditionFailed,
}

/// A presigned `PUT` URL plus the headers that were signed into it. The client must send every
/// header exactly as listed, or the store rejects the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedPut {
    pub url: String,
    /// Lowercase header names and values, sorted by name.
    pub headers: Vec<(String, String)>,
}

/// Base64 of a SHA-256 digest given as 64 hex characters (the `x-amz-checksum-sha256` format).
pub fn sha256_hex_to_base64(sha256_hex: &str) -> Result<String> {
    use base64::Engine as _;
    let raw =
        hex::decode(sha256_hex.trim()).map_err(|e| anyhow::anyhow!("sha256 is not hex: {e}"))?;
    if raw.len() != 32 {
        bail!("sha256 must be 32 bytes, got {}", raw.len());
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(raw))
}

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

/// Parse an `s3://bucket[/prefix]` or `r2://bucket[/prefix]` URI into `(bucket, prefix, is_r2)`.
pub fn parse_s3_or_r2_uri(raw: &str) -> Result<(String, String, bool)> {
    let (rest, is_r2) = if let Some(r) = raw.strip_prefix("s3://") {
        (r, false)
    } else if let Some(r) = raw.strip_prefix("r2://") {
        (r, true)
    } else {
        bail!("expected s3:// or r2:// URI, got '{raw}'");
    };
    let rest = rest.trim_start_matches('/');
    let (bucket, prefix) = match rest.split_once('/') {
        Some((b, p)) => (b.trim(), p.trim().trim_matches('/')),
        None => (rest.trim(), ""),
    };
    if bucket.is_empty() || bucket.contains("..") || bucket.contains(char::is_whitespace) {
        bail!("invalid S3/R2 bucket name in '{raw}'");
    }
    Ok((bucket.to_string(), prefix.to_string(), is_r2))
}

/// Resolve an `s3://` or `r2://` remote CAS URI into `(S3Config, key_prefix)` using a caller-supplied
/// environment lookup function. Returns `Ok(None)` when `raw` is not an `s3://` or `r2://` URI.
pub fn resolve_s3_config_from_uri_with_env<F>(
    raw: &str,
    mut env_lookup: F,
) -> Result<Option<(S3Config, String)>>
where
    F: FnMut(&str) -> Option<String>,
{
    let trimmed = raw.trim();
    if !(trimmed.starts_with("s3://") || trimmed.starts_with("r2://")) {
        return Ok(None);
    }
    let (bucket, prefix, is_r2) = parse_s3_or_r2_uri(trimmed)?;
    let mut env_nonempty = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(v) = env_lookup(k) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    };
    let region = env_nonempty(&["XCLOOM_S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"])
        .unwrap_or_else(|| {
            if is_r2 {
                "auto".to_string()
            } else {
                "us-east-1".to_string()
            }
        });
    let endpoint = env_nonempty(&[
        "XCLOOM_S3_ENDPOINT",
        "AWS_ENDPOINT_URL_S3",
        "AWS_ENDPOINT_URL",
    ])
    .or_else(|| {
        if is_r2 {
            env_nonempty(&["R2_ACCOUNT_ID", "CLOUDFLARE_ACCOUNT_ID"])
                .map(|acct| format!("https://{acct}.r2.cloudflarestorage.com"))
        } else {
            Some(format!("https://s3.{region}.amazonaws.com"))
        }
    })
    .ok_or_else(|| {
        anyhow::anyhow!(
            "r2:// remote CAS requires XCLOOM_S3_ENDPOINT, AWS_ENDPOINT_URL, or R2_ACCOUNT_ID (e.g. https://<account-id>.r2.cloudflarestorage.com)"
        )
    })?;
    let access_key = if is_r2 {
        env_nonempty(&[
            "XCLOOM_S3_ACCESS_KEY",
            "R2_ACCESS_KEY_ID",
            "AWS_ACCESS_KEY_ID",
        ])
    } else {
        env_nonempty(&["XCLOOM_S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID"])
    }
    .ok_or_else(|| {
        anyhow::anyhow!("S3/R2 remote CAS requires AWS_ACCESS_KEY_ID (or XCLOOM_S3_ACCESS_KEY)")
    })?;
    let secret_key = if is_r2 {
        env_nonempty(&[
            "XCLOOM_S3_SECRET_KEY",
            "R2_SECRET_ACCESS_KEY",
            "AWS_SECRET_ACCESS_KEY",
        ])
    } else {
        env_nonempty(&["XCLOOM_S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY"])
    }
    .ok_or_else(|| {
        anyhow::anyhow!("S3/R2 remote CAS requires AWS_SECRET_ACCESS_KEY (or XCLOOM_S3_SECRET_KEY)")
    })?;
    Ok(Some((
        S3Config {
            endpoint,
            region,
            bucket,
            access_key,
            secret_key,
        },
        prefix,
    )))
}

/// Resolve an `s3://` or `r2://` remote CAS URI into `(S3Config, key_prefix)` from process env.
/// Returns `Ok(None)` when `raw` is not an `s3://` or `r2://` URI.
pub fn resolve_s3_config_from_uri(raw: &str) -> Result<Option<(S3Config, String)>> {
    resolve_s3_config_from_uri_with_env(raw, |k| std::env::var(k).ok())
}

#[derive(Clone)]
pub struct S3Client {
    cfg: S3Config,
    http: Client,
    credentials: Credentials,
    base_url: String,
    path_prefix: String,
    max_retries: usize,
    max_object_bytes: usize,
}

/// Network timeouts for [`S3Client`]. `read` is an inactivity timeout (no bytes received for that
/// long fails the request), so a stalled or blackholed endpoint is detected quickly while large
/// object transfers are still allowed up to `total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3Timeouts {
    pub connect: Duration,
    pub read: Duration,
    pub total: Duration,
}

impl Default for S3Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            read: Duration::from_secs(20),
            total: Duration::from_secs(300),
        }
    }
}

impl S3Client {
    pub fn new(cfg: S3Config) -> Result<Self> {
        Self::new_with_timeouts(cfg, S3Timeouts::default())
    }

    pub fn new_with_timeouts(cfg: S3Config, timeouts: S3Timeouts) -> Result<Self> {
        let base_url = cfg.endpoint.trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&base_url)?;
        let host_header = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("127.0.0.1")),
            None => parsed.host_str().unwrap_or("127.0.0.1").to_string(),
        };
        let raw_prefix = parsed.path().trim_end_matches('/');
        let path_prefix = if raw_prefix == "/" {
            String::new()
        } else {
            raw_prefix.to_string()
        };
        let origin = format!("{}://{}", parsed.scheme(), host_header);
        let http = xcloom_core::http_client::builder()
            .tcp_nodelay(true)
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(Some(Duration::from_secs(15)))
            .pool_max_idle_per_host(32)
            .connect_timeout(timeouts.connect)
            .read_timeout(timeouts.read)
            .timeout(timeouts.total)
            .build()?;
        let credentials = Credentials::new(
            cfg.access_key.clone(),
            cfg.secret_key.clone(),
            None,
            None,
            "xcloom-s3-config",
        );
        Ok(Self {
            cfg,
            http,
            credentials,
            base_url: origin,
            path_prefix,
            max_retries: 0,
            max_object_bytes: DEFAULT_S3_MAX_OBJECT_BYTES,
        })
    }

    /// Enable bounded exponential-backoff retries on transport errors and HTTP 429/5xx for
    /// idempotent object operations (`GET`, `HEAD`, `PUT`). Default is `0` so callers with their
    /// own circuit breaker (`HybridCasStore`) keep single-attempt semantics.
    pub fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries.min(4);
        self
    }

    pub fn max_retries(&self) -> usize {
        self.max_retries
    }

    /// Override the maximum response body size buffered by [`Self::get_object`].
    pub fn with_max_object_bytes(mut self, max_bytes: usize) -> Self {
        self.max_object_bytes = max_bytes.max(1);
        self
    }

    pub fn bucket(&self) -> &str {
        &self.cfg.bucket
    }

    /// Sign one request with SigV4 for service `s3`. `url` is absolute, with its path and query
    /// already percent-encoded; `headers` are signed along with `host`. With `presign_expires`
    /// the signature goes into the query string over `UNSIGNED-PAYLOAD`; otherwise it goes into
    /// headers and `body` is the signed payload hash sent as `x-amz-content-sha256`.
    fn sigv4(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: SignableBody<'_>,
        presign_expires: Option<Duration>,
        time: SystemTime,
    ) -> Result<SigningInstructions> {
        let mut settings = SigningSettings::default();
        // S3 signs the path exactly as sent: no second encoding pass, no dot-segment removal.
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        match presign_expires {
            Some(expires) => {
                settings.signature_location = SignatureLocation::QueryParams;
                settings.expires_in = Some(expires);
            }
            None => settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256,
        }
        let identity = self.credentials.clone().into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.cfg.region)
            .name("s3")
            .time(time)
            .settings(settings)
            .build()
            .context("building SigV4 signing params")?
            .into();
        let request = SignableRequest::new(method, url, headers.iter().copied(), body)
            .context("preparing S3 request for SigV4")?;
        let (instructions, _signature) = sigv4_sign(request, &params)
            .context("SigV4 signing S3 request")?
            .into_parts();
        Ok(instructions)
    }

    fn sign_headers(
        &self,
        method: &str,
        path_and_query: &str,
        payload_hash: &str,
    ) -> Result<Vec<(String, String)>> {
        self.sign_headers_at(method, path_and_query, &[], payload_hash, SystemTime::now())
    }

    /// SigV4 header auth for `path_and_query` (already encoded). Signs `host`,
    /// `x-amz-content-sha256` (= `payload_hash`), `x-amz-date`, and `headers`; returns the
    /// `x-amz-date`, `x-amz-content-sha256`, and `authorization` headers to send.
    fn sign_headers_at(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        payload_hash: &str,
        time: SystemTime,
    ) -> Result<Vec<(String, String)>> {
        let url = format!("{}{path_and_query}", self.base_url);
        let body = SignableBody::Precomputed(payload_hash.to_string());
        let instructions = self.sigv4(method, &url, headers, body, None, time)?;
        Ok(instructions
            .headers()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect())
    }

    fn signed(
        &self,
        method: &str,
        req: RequestBuilder,
        path_and_query: &str,
        payload_hash: &str,
    ) -> Result<RequestBuilder> {
        let headers = self.sign_headers(method, path_and_query, payload_hash)?;
        Ok(headers
            .into_iter()
            .fold(req, |req, (k, v)| req.header(k, v)))
    }

    fn object_uri(&self, key: &str) -> String {
        let encoded_bucket = utf8_percent_encode(&self.cfg.bucket, SIGV4_URI_SEGMENT);
        let encoded_key = encode_s3_key_uri(key);
        format!("{}/{encoded_bucket}/{encoded_key}", self.path_prefix)
    }

    /// Run `attempt` once, then up to `max_retries` more times while it fails with a retryable
    /// error, sleeping 50 ms, 150 ms, 450 ms, then 1 s (each plus up to 100% random jitter).
    async fn with_retries<T, F, Fut>(&self, attempt: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = std::result::Result<T, Attempt>>,
    {
        let (min_delay, max_delay) = if xcloom_core::config::is_cargo_test_process() {
            (Duration::from_millis(2), Duration::from_millis(20))
        } else {
            (Duration::from_millis(50), Duration::from_secs(1))
        };
        let backoff = ExponentialBuilder::default()
            .with_min_delay(min_delay)
            .with_factor(3.0)
            .with_max_delay(max_delay)
            .with_max_times(self.max_retries)
            .with_jitter();
        attempt
            .retry(backoff)
            .when(|a: &Attempt| a.retryable)
            .await
            .map_err(|a| a.err)
    }

    pub async fn get_object(&self, key: &str) -> Result<Option<Bytes>> {
        Ok(self.get_object_with_etag(key).await?.map(|(b, _)| b))
    }

    /// Fetch an object along with its HTTP `ETag` response header (if present), using bounded
    /// streaming reads and exponential-backoff retries on transient 429/5xx/transport errors.
    pub async fn get_object_with_etag(&self, key: &str) -> Result<Option<(Bytes, Option<String>)>> {
        let uri = self.object_uri(key);
        self.with_retries(|| self.get_once(&uri)).await
    }

    async fn get_once(
        &self,
        uri: &str,
    ) -> std::result::Result<Option<(Bytes, Option<String>)>, Attempt> {
        let req = self
            .signed(
                "GET",
                self.http.get(format!("{}{uri}", self.base_url)),
                uri,
                EMPTY_PAYLOAD_SHA256,
            )
            .map_err(Attempt::fatal)?;
        let mut resp = req.send().await.map_err(Attempt::transient)?;
        let code = resp.status().as_u16();
        if code == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            let err = anyhow!("S3 GET {uri} failed (HTTP {code}): {txt}");
            return Err(Attempt::status(code, err));
        }
        let etag = header_string(resp.headers(), ETAG);
        if let Some(cl) = resp.content_length()
            && cl > self.max_object_bytes as u64
        {
            return Err(Attempt::fatal(anyhow!(
                "S3 GET {uri} response Content-Length {cl} exceeds max object limit {} bytes",
                self.max_object_bytes
            )));
        }
        let initial_cap = resp
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.min(self.max_object_bytes))
            .unwrap_or(0)
            .min(16 * 1024 * 1024);
        let mut buf = BytesMut::with_capacity(initial_cap);
        while let Some(chunk) = resp.chunk().await.map_err(Attempt::transient)? {
            if buf.len().saturating_add(chunk.len()) > self.max_object_bytes {
                return Err(Attempt::fatal(anyhow!(
                    "S3 GET {uri} response body exceeds max object limit {} bytes",
                    self.max_object_bytes
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Some((buf.freeze(), etag)))
    }

    pub async fn head_object(&self, key: &str) -> Result<bool> {
        Ok(self.head_object_size(key).await?.is_some())
    }

    /// Issue an S3 `HEAD` request and return `Ok(Some(content_length))` when the object exists
    /// (`0` if `Content-Length` is omitted) or `Ok(None)` on `404`.
    pub async fn head_object_size(&self, key: &str) -> Result<Option<u64>> {
        Ok(self
            .head_object_metadata(key, false)
            .await?
            .map(|h| h.content_length))
    }

    /// Issue an S3/R2 `HEAD` request returning `Content-Length`, `ETag`, and (when
    /// `include_checksum` is true) `x-amz-checksum-sha256`.
    pub async fn head_object_metadata(
        &self,
        key: &str,
        include_checksum: bool,
    ) -> Result<Option<S3ObjectHead>> {
        let uri = self.object_uri(key);
        self.with_retries(|| self.head_once(&uri, include_checksum))
            .await
    }

    async fn head_once(
        &self,
        uri: &str,
        include_checksum: bool,
    ) -> std::result::Result<Option<S3ObjectHead>, Attempt> {
        let mut req = self.http.head(format!("{}{uri}", self.base_url));
        if include_checksum {
            req = req.header("x-amz-checksum-mode", "ENABLED");
        }
        let req = self
            .signed("HEAD", req, uri, EMPTY_PAYLOAD_SHA256)
            .map_err(Attempt::fatal)?;
        let resp = req.send().await.map_err(Attempt::transient)?;
        let code = resp.status().as_u16();
        if code == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(Attempt::status(
                code,
                anyhow!("S3 HEAD {uri} failed (HTTP {code})"),
            ));
        }
        let headers = resp.headers();
        Ok(Some(S3ObjectHead {
            content_length: header_string(headers, CONTENT_LENGTH)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0),
            etag: header_string(headers, ETAG),
            checksum_sha256_b64: header_string(headers, "x-amz-checksum-sha256"),
        }))
    }

    /// Two-step self-test verifying that this S3/R2 endpoint actually enforces
    /// `x-amz-checksum-sha256` on presigned `PUT`s:
    /// 1. Positive control `PUT` with a valid `x-amz-checksum-sha256` (no `If-None-Match: *`)
    ///    must succeed (2xx), followed by a best-effort cleanup `DELETE`.
    /// 2. Negative `PUT` with a mismatched `x-amz-checksum-sha256` (no `If-None-Match: *`)
    ///    must be rejected with HTTP `400` carrying one of [`CHECKSUM_MISMATCH_CODES`].
    ///
    /// Never treats `403 AccessDenied` or `If-None-Match` errors as checksum enforcement.
    pub async fn probe_checksum_enforcement(&self, probe_key: &str) -> Result<bool> {
        const PROBE_BODY: &[u8] = b"xcloom-checksum-enforcement-probe";
        let valid_sha = hex::encode(Sha256::digest(PROBE_BODY));

        // Step 1: positive control PUT (valid checksum, no If-None-Match: *).
        let pos_presigned =
            self.presign_put_url_with_headers(probe_key, 60, None, None, Some(&valid_sha), false)?;
        let mut pos_req = self
            .http
            .put(&pos_presigned.url)
            .body(Bytes::from_static(PROBE_BODY));
        for (k, v) in pos_presigned.headers {
            pos_req = pos_req.header(k, v);
        }
        let pos_resp = pos_req.send().await?;
        let pos_code = pos_resp.status().as_u16();
        if is_retryable_status(pos_code) {
            bail!("S3 checksum enforcement probe positive PUT returned HTTP {pos_code}");
        }
        if !pos_resp.status().is_success() {
            return Ok(false);
        }
        self.delete_probe_object(probe_key).await;

        // Step 2: negative PUT (mismatched checksum, no If-None-Match: *).
        let wrong_sha = "0000000000000000000000000000000000000000000000000000000000000000";
        let neg_presigned =
            self.presign_put_url_with_headers(probe_key, 60, None, None, Some(wrong_sha), false)?;
        let mut neg_req = self
            .http
            .put(&neg_presigned.url)
            .body(Bytes::from_static(PROBE_BODY));
        for (k, v) in neg_presigned.headers {
            neg_req = neg_req.header(k, v);
        }
        let neg_resp = neg_req.send().await?;
        let neg_code = neg_resp.status().as_u16();
        let neg_body = neg_resp.text().await.unwrap_or_default();
        if (200..300).contains(&neg_code) {
            self.delete_probe_object(probe_key).await;
            return Ok(false);
        }
        if is_retryable_status(neg_code) {
            bail!("S3 checksum enforcement probe negative PUT returned HTTP {neg_code}");
        }
        if neg_code == 400 {
            return Ok(CHECKSUM_MISMATCH_CODES
                .iter()
                .any(|code| neg_body.contains(code)));
        }
        Ok(false)
    }

    /// Delete the probe object a checksum-enforcement `PUT` stored. The probe's answer does not
    /// depend on it, so a failure leaves a small object under `probe_key` and is reported on
    /// stderr rather than failing the probe.
    async fn delete_probe_object(&self, probe_key: &str) {
        let del_url = self.presign_url("DELETE", probe_key, 60);
        match self.http.delete(&del_url).send().await {
            Ok(resp) if resp.status().is_success() => {}
            Ok(resp) => eprintln!(
                "xcloom-cas: checksum probe cleanup DELETE {probe_key} returned HTTP {}",
                resp.status()
            ),
            Err(err) => {
                eprintln!("xcloom-cas: checksum probe cleanup DELETE {probe_key} failed: {err}")
            }
        }
    }

    /// Fetch `obj_key` from S3/R2, enforce `max_bytes`, validate the `XDC1` Direct-CAS envelope
    /// for `(bucket, key)`, and return its authoritative `(size_bytes, wire_sha256)`.
    pub async fn verify_direct_cas_object_body(
        &self,
        obj_key: &str,
        bucket: &str,
        key: &str,
        max_bytes: u64,
    ) -> Result<DirectCasBodyVerify> {
        let Some(body) = self.get_object(obj_key).await? else {
            return Ok(DirectCasBodyVerify::Missing);
        };
        let size_bytes = body.len() as u64;
        if size_bytes == 0 {
            return Ok(DirectCasBodyVerify::InvalidEnvelope {
                reason: "empty direct-cas object".to_string(),
            });
        }
        if size_bytes > max_bytes {
            return Ok(DirectCasBodyVerify::Oversized { size_bytes });
        }
        let b_own = bucket.to_string();
        let k_own = key.to_string();
        tokio::task::spawn_blocking(move || {
            if let Err(err) =
                crate::direct_remote::verify_direct_cas_blob_envelope(&b_own, &k_own, &body)
            {
                return DirectCasBodyVerify::InvalidEnvelope {
                    reason: format!("{err:#}"),
                };
            }
            let wire_sha256 = hex::encode(Sha256::digest(&body));
            DirectCasBodyVerify::Valid {
                size_bytes,
                wire_sha256,
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("joining direct-cas XDC1 verification task: {e}"))
    }

    /// Probe-gated object verification: when `trust_head_checksum` is true (confirmed by
    /// [`Self::probe_checksum_enforcement`]), validates `Content-Length` and `x-amz-checksum-sha256`
    /// via metadata-only `HEAD` (zero body bytes transferred), falling back automatically to
    /// streaming `GET` + SHA-256 on unverified stores or objects missing the checksum header.
    pub async fn verify_object_sha256_probe_gated(
        &self,
        key: &str,
        expected_size: u64,
        expected_sha256_hex: &str,
        trust_head_checksum: bool,
    ) -> Result<bool> {
        let expected_norm = expected_sha256_hex.trim().to_ascii_lowercase();
        let expected_b64 = sha256_hex_to_base64(&expected_norm)?;
        if trust_head_checksum {
            let Some(head) = self.head_object_metadata(key, true).await? else {
                return Ok(false);
            };
            if head.content_length != expected_size {
                return Ok(false);
            }
            if let Some(ref b64) = head.checksum_sha256_b64 {
                return Ok(b64 == &expected_b64);
            }
        }
        let Some(body) = self.get_object(key).await? else {
            return Ok(false);
        };
        if body.len() as u64 != expected_size {
            return Ok(false);
        }
        let actual_hex = hex::encode(Sha256::digest(&body));
        Ok(actual_hex == expected_norm)
    }

    /// One `ListObjectsV2` page (`GET /<bucket>?list-type=2&prefix=...`). Single attempt; a
    /// non-2xx status is an error carrying the response text, and so is a body that is not a
    /// `ListBucketResult`.
    pub async fn list_objects_v2_page(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        continuation_token: Option<&str>,
    ) -> Result<ListObjectsV2Page> {
        let encoded_bucket = utf8_percent_encode(&self.cfg.bucket, SIGV4_URI_SEGMENT);
        let uri = format!("{}/{encoded_bucket}", self.path_prefix);
        let mut params = vec![("list-type", "2"), ("prefix", prefix)];
        if let Some(d) = delimiter {
            params.push(("delimiter", d));
        }
        if let Some(t) = continuation_token {
            params.push(("continuation-token", t));
        }
        let query = encode_query(
            params
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        let path_and_query = format!("{uri}?{query}");
        let req = self.http.get(format!("{}{path_and_query}", self.base_url));
        let resp = self
            .signed("GET", req, &path_and_query, EMPTY_PAYLOAD_SHA256)?
            .send()
            .await?;
        let code = resp.status().as_u16();
        let body = resp.text().await?;
        if !(200..300).contains(&code) {
            let excerpt: String = body.chars().take(512).collect();
            bail!("S3 ListObjectsV2 {uri} prefix '{prefix}' failed (HTTP {code}): {excerpt}");
        }
        ListObjectsV2Page::parse(&body)
            .with_context(|| format!("S3 ListObjectsV2 {uri} prefix '{prefix}'"))
    }

    /// Generate an AWS SigV4 query-string presigned URL (`UNSIGNED-PAYLOAD`) for `GET` or `PUT`.
    /// `expires_secs` is clamped to AWS SigV4's `1..=604_800` second range (max 7 days).
    ///
    /// # Panics
    ///
    /// Never in practice: the URL is built from the parsed endpoint origin plus a percent-encoded
    /// path and query, and no extra headers are signed, so `aws-sigv4` has nothing to reject.
    pub fn presign_url(&self, method: &str, key: &str, expires_secs: u32) -> String {
        self.presign_url_at(method, key, expires_secs, Utc::now())
    }

    /// Generate a short-lived SigV4 presigned `PUT` URL for direct-to-R2/S3 uploads.
    pub fn presign_put_url(&self, key: &str, expires_secs: u32) -> String {
        self.presign_url("PUT", key, expires_secs)
    }

    /// Generate a short-lived SigV4 presigned `GET` URL for direct-from-R2/S3 downloads.
    pub fn presign_get_url(&self, key: &str, expires_secs: u32) -> String {
        self.presign_url("GET", key, expires_secs)
    }

    /// Generate a short-lived SigV4 presigned `GET` URL with extra signed query parameters
    /// (such as `response-content-disposition` so browsers save under the logical filename).
    pub fn presign_get_url_with_query(
        &self,
        key: &str,
        expires_secs: u32,
        extra_query: &[(&str, &str)],
    ) -> String {
        self.presign_url_with_query_at("GET", key, expires_secs, extra_query, Utc::now())
    }

    fn presign_url_at(
        &self,
        method: &str,
        key: &str,
        expires_secs: u32,
        now: chrono::DateTime<Utc>,
    ) -> String {
        self.presign_url_with_query_at(method, key, expires_secs, &[], now)
    }

    fn presign_url_with_query_at(
        &self,
        method: &str,
        key: &str,
        expires_secs: u32,
        extra_query: &[(&str, &str)],
        now: chrono::DateTime<Utc>,
    ) -> String {
        self.presign_signed_at(method, key, expires_secs, extra_query, &[], now)
            .expect("SigV4 presign of an encoded URL without extra headers cannot fail")
    }

    /// Presigned `PUT` that binds the upload to one body and forbids overwrites: the SHA-256 is
    /// signed as `x-amz-checksum-sha256` (base64 of the 32-byte digest) and `If-None-Match: *`
    /// is signed as well, so the URL is only valid when the client sends exactly those headers.
    ///
    /// Whether a store enforces either header on a presigned PUT is the store's behaviour and is
    /// not assumed here: callers must still verify the stored object before they trust it.
    pub fn presign_put_url_with_checksum(
        &self,
        key: &str,
        expires_secs: u32,
        sha256_hex: &str,
    ) -> Result<PresignedPut> {
        self.presign_put_url_with_checksum_at(key, expires_secs, sha256_hex, Utc::now())
    }

    /// Presigned `PUT` binding `content-type`, optional `content-length`, optional
    /// `x-amz-checksum-sha256`, and optional `if-none-match: *` into the SigV4 signature.
    pub fn presign_put_url_with_headers(
        &self,
        key: &str,
        expires_secs: u32,
        content_type: Option<&str>,
        content_length: Option<u64>,
        sha256_hex: Option<&str>,
        if_none_match_star: bool,
    ) -> Result<PresignedPut> {
        self.presign_put_url_with_headers_at(
            key,
            expires_secs,
            content_type,
            content_length,
            sha256_hex,
            if_none_match_star,
            Utc::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn presign_put_url_with_headers_at(
        &self,
        key: &str,
        expires_secs: u32,
        content_type: Option<&str>,
        content_length: Option<u64>,
        sha256_hex: Option<&str>,
        if_none_match_star: bool,
        now: chrono::DateTime<Utc>,
    ) -> Result<PresignedPut> {
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(len) = content_length {
            headers.push(("content-length".to_string(), len.to_string()));
        }
        if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
            headers.push(("content-type".to_string(), ct.to_string()));
        }
        if if_none_match_star {
            headers.push(("if-none-match".to_string(), "*".to_string()));
        }
        if let Some(sha) = sha256_hex.map(str::trim).filter(|s| !s.is_empty()) {
            let checksum = sha256_hex_to_base64(sha)?;
            headers.push(("x-amz-checksum-sha256".to_string(), checksum));
        }
        let signed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = self.presign_signed_at("PUT", key, expires_secs, &[], &signed, now)?;
        Ok(PresignedPut { url, headers })
    }

    fn presign_put_url_with_checksum_at(
        &self,
        key: &str,
        expires_secs: u32,
        sha256_hex: &str,
        now: chrono::DateTime<Utc>,
    ) -> Result<PresignedPut> {
        let checksum = sha256_hex_to_base64(sha256_hex)?;
        let headers = vec![
            ("if-none-match".to_string(), "*".to_string()),
            ("x-amz-checksum-sha256".to_string(), checksum),
        ];
        let signed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = self.presign_signed_at("PUT", key, expires_secs, &[], &signed, now)?;
        Ok(PresignedPut { url, headers })
    }

    /// SigV4 query presign of object `key`. `signed_headers` are lowercase names the client must
    /// send verbatim; they join `host` in `X-Amz-SignedHeaders`.
    fn presign_signed_at(
        &self,
        method: &str,
        key: &str,
        expires_secs: u32,
        extra_query: &[(&str, &str)],
        signed_headers: &[(&str, &str)],
        now: chrono::DateTime<Utc>,
    ) -> Result<String> {
        let uri = self.object_uri(key);
        self.presign_path_at(method, &uri, expires_secs, extra_query, signed_headers, now)
    }

    /// SigV4 query presign of an encoded `path`. `expires_secs` is clamped to `1..=604_800`.
    /// The query is emitted sorted, with `X-Amz-Signature` last.
    fn presign_path_at(
        &self,
        method: &str,
        path: &str,
        expires_secs: u32,
        extra_query: &[(&str, &str)],
        signed_headers: &[(&str, &str)],
        now: chrono::DateTime<Utc>,
    ) -> Result<String> {
        let extra = || {
            extra_query
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
        };
        let unsigned_query = encode_query(extra());
        let url = if unsigned_query.is_empty() {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}{path}?{unsigned_query}", self.base_url)
        };
        let expires = Duration::from_secs(u64::from(expires_secs.clamp(1, 604_800)));
        let instructions = self.sigv4(
            method,
            &url,
            signed_headers,
            SignableBody::UnsignedPayload,
            Some(expires),
            SystemTime::from(now),
        )?;
        let (_, params) = instructions.into_parts();
        let mut signature = None;
        let mut auth_params = Vec::with_capacity(params.len());
        for (name, value) in params {
            if name == "X-Amz-Signature" {
                signature = Some(value);
            } else {
                auth_params.push((name.to_string(), value.into_owned()));
            }
        }
        let signature = signature.context("aws-sigv4 returned no X-Amz-Signature")?;
        let query = encode_query(extra().chain(auth_params));
        Ok(format!(
            "{}{path}?{query}&X-Amz-Signature={signature}",
            self.base_url
        ))
    }

    pub async fn put_object(&self, key: &str, body: Bytes) -> Result<()> {
        let put = PutRequest {
            label: "S3 PUT",
            uri: self.object_uri(key),
            payload_hash: hex::encode(Sha256::digest(&body)),
            body,
            content_type: "",
            precondition: None,
        };
        self.with_retries(|| self.put_once(&put)).await?;
        Ok(())
    }

    /// Perform an S3/R2 conditional `PUT` carrying `If-Match: <etag>` or `If-None-Match: *`.
    ///
    /// Returns [`S3ConditionalPut::PreconditionFailed`] immediately on HTTP `412` (without
    /// retrying `412`), while retrying transient 429/5xx/transport errors up to `self.max_retries`.
    pub async fn put_object_conditional(
        &self,
        key: &str,
        body: Bytes,
        content_type: &str,
        if_match: Option<&str>,
        if_none_match_star: bool,
    ) -> Result<S3ConditionalPut> {
        if if_match.is_some() && if_none_match_star {
            bail!("S3 conditional PUT cannot specify both If-Match and If-None-Match: *");
        }
        let precondition = match (if_match, if_none_match_star) {
            (Some(etag), _) => Some((reqwest::header::IF_MATCH, etag)),
            (None, true) => Some((reqwest::header::IF_NONE_MATCH, "*")),
            (None, false) => None,
        };
        let put = PutRequest {
            label: "S3 conditional PUT",
            uri: self.object_uri(key),
            payload_hash: hex::encode(Sha256::digest(&body)),
            body,
            content_type,
            precondition,
        };
        self.with_retries(|| self.put_once(&put)).await
    }

    async fn put_once(
        &self,
        put: &PutRequest<'_>,
    ) -> std::result::Result<S3ConditionalPut, Attempt> {
        let uri = &put.uri;
        let mut req = self
            .http
            .put(format!("{}{uri}", self.base_url))
            .header("Content-Length", put.body.len().to_string())
            .body(put.body.clone());
        if !put.content_type.is_empty() {
            req = req.header("Content-Type", put.content_type);
        }
        if let Some((name, value)) = &put.precondition {
            req = req.header(name, *value);
        }
        let req = self
            .signed("PUT", req, uri, &put.payload_hash)
            .map_err(Attempt::fatal)?;
        let resp = req.send().await.map_err(Attempt::transient)?;
        let code = resp.status().as_u16();
        if code == 412 && put.precondition.is_some() {
            return Ok(S3ConditionalPut::PreconditionFailed);
        }
        if resp.status().is_success() {
            return Ok(S3ConditionalPut::Written);
        }
        let txt = resp.text().await.unwrap_or_default();
        let err = anyhow!("{} {uri} failed (HTTP {code}): {txt}", put.label);
        Err(Attempt::status(code, err))
    }

    pub async fn create_bucket_idempotent(&self) -> Result<()> {
        let uri = format!("{}/{}", self.path_prefix, self.cfg.bucket);
        let req = self
            .http
            .put(format!("{}{}", self.base_url, uri))
            .header("Content-Length", "0");
        let resp = self
            .signed("PUT", req, &uri, EMPTY_PAYLOAD_SHA256)?
            .send()
            .await?;
        let code = resp.status().as_u16();
        if resp.status().is_success() || code == 409 {
            return Ok(());
        }
        let txt = resp.text().await.unwrap_or_default();
        bail!(
            "S3 create bucket {} failed (HTTP {code}): {txt}",
            self.cfg.bucket
        )
    }
}

/// S3 error codes that mean "the body does not match its declared checksum": `BadDigest`
/// (AWS S3, R2), `XAmzContentSHA256Mismatch` (AWS S3, R2), and
/// `XAmzContentChecksumMismatch` (MinIO, for `x-amz-checksum-*` headers).
pub const CHECKSUM_MISMATCH_CODES: &[&str] = &[
    "BadDigest",
    "XAmzContentSHA256Mismatch",
    "XAmzContentChecksumMismatch",
];

/// One `ListObjectsV2` result page (the fields XCLoom reads).
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ListObjectsV2Page {
    #[serde(default)]
    pub is_truncated: bool,
    #[serde(default)]
    pub next_continuation_token: Option<String>,
    #[serde(default)]
    pub contents: Vec<ListedObject>,
    #[serde(default)]
    pub common_prefixes: Vec<ListedPrefix>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ListedObject {
    pub key: String,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ListedPrefix {
    pub prefix: String,
}

impl ListObjectsV2Page {
    /// Parse a `ListObjectsV2` response body with `quick-xml`. A body whose root element is
    /// not `ListBucketResult` (an S3 `<Error>` document, a proxy's HTML page) is an error, so
    /// an error page is never read as an empty listing.
    pub fn parse(xml: &str) -> Result<Self> {
        let mut reader = quick_xml::Reader::from_str(xml);
        loop {
            match reader.read_event().context("reading ListObjectsV2 XML")? {
                quick_xml::events::Event::Start(e) | quick_xml::events::Event::Empty(e) => {
                    let name = e.local_name();
                    if name.as_ref() != "ListBucketResult" {
                        bail!(
                            "object listing response is <{}>, not a ListBucketResult",
                            name.as_ref()
                        );
                    }
                    break;
                }
                quick_xml::events::Event::Eof => bail!("empty object listing response"),
                _ => {}
            }
        }
        quick_xml::de::from_str(xml).context("parsing ListObjectsV2 XML")
    }
}

#[cfg(test)]
#[path = "s3_tests.rs"]
mod tests;
