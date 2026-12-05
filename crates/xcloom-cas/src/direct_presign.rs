//! Direct-to-R2 presigned URL transfers, defensive URL validation, single-pass streaming
//! SHA-256 verification, and probe-gated manifest caching (`ETag` / `If-None-Match` 304 / S3 HEAD)
//! for [`crate::DirectRemoteCasClient`].

use crate::direct_remote::{
    direct_cas_bucket_rel_dir, is_syncable_direct_cas_bucket, is_valid_direct_cas_bucket,
    is_valid_direct_cas_key, is_valid_direct_cas_scope_key, pack_direct_cas_entry, s3_join_key,
    unpack_direct_cas_entry, DirectCasBlobPutResponse, DirectCasHttpStatus, DirectCasLocalEntry,
    DirectCasManifest, DirectCasManifestEntry, DirectCasRef, DirectRemoteCasBackend,
    DirectRemoteCasClient, DIRECT_CAS_BLOB_CONTENT_TYPE, MAX_DIRECT_CAS_BLOB_WIRE_BYTES,
};
use anyhow::{anyhow, bail, Context, Result};
use bytes::BytesMut;
use futures_util::stream::{self, StreamExt};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static MANIFEST_CACHE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Presigned object transfer descriptor returned by Direct-CAS presign or batch endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCasPresignedUrl {
    pub bucket: String,
    pub key: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

/// Upload windows ([`crate::direct_batch::DIRECT_CAS_BATCH_MAX_ITEMS`] entries each) a push
/// works on at once.
const PUSH_WINDOWS_IN_FLIGHT: usize = 2;

/// What one upload window produced.
struct PushWindowOutcome {
    uploaded_meta: BTreeMap<(String, String), DirectCasBlobPutResponse>,
    skipped_nonportable: BTreeSet<(String, String)>,
    presigned_pushed: usize,
}

pub const DIRECT_CAS_PRESIGN_CAPABILITY_HEADER: &str = "x-xcloom-direct-cas-presign";

/// Wire response for `POST /v1/direct-cas/missing`, accepting legacy `{"missing":[...]}` as
/// well as servers that attach direct R2 `presigned_uploads` or advertise `presign_batch`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasMissingWireResponse {
    pub missing: Vec<DirectCasRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presigned_uploads: Vec<DirectCasPresignedUrl>,
    #[serde(default)]
    pub presign_batch: bool,
}

/// Wire response for `GET /v1/direct-cas/manifest/:scope_key`, backwards-compatible with
/// `DirectCasManifest` while accepting optional inline `presigned_downloads` or `presign_batch`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasManifestWireResponse {
    #[serde(flatten)]
    pub manifest: DirectCasManifest,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presigned_downloads: Vec<DirectCasPresignedUrl>,
    #[serde(default)]
    pub presign_batch: bool,
}

/// Operation selector for `POST /v1/direct-cas/presign-batch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectCasPresignOp {
    Get,
    Put,
}

/// Single key descriptor sent in `POST /v1/direct-cas/presign-batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCasPresignRequestItem {
    pub bucket: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

/// Request body for `POST /v1/direct-cas/presign-batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasPresignBatchRequest {
    pub op: DirectCasPresignOp,
    pub entries: Vec<DirectCasPresignRequestItem>,
}

/// Response body for `POST /v1/direct-cas/presign-batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasPresignBatchResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presigned_downloads: Vec<DirectCasPresignedUrl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presigned_uploads: Vec<DirectCasPresignedUrl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_present: Vec<DirectCasRef>,
    /// Authoritative `(size_bytes, blob_sha256)` for entries in `already_present` so clients do
    /// not publish their own unverified local wire SHA when an object already exists remotely.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_present_entries: Vec<DirectCasCommitEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<DirectCasRef>,
    /// When `false`, the server does not require a follow-up `commit-batch` call.
    #[serde(default = "default_true")]
    pub requires_commit: bool,
}

impl Default for DirectCasPresignBatchResponse {
    fn default() -> Self {
        Self {
            presigned_downloads: Vec::new(),
            presigned_uploads: Vec::new(),
            already_present: Vec::new(),
            already_present_entries: Vec::new(),
            missing: Vec::new(),
            requires_commit: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn unpack_direct_cas_entry_preverified_wire_sha(
    bucket: &str,
    key: &str,
    wire_bytes: &[u8],
    actual_wire_sha256: &str,
    expected_wire_sha256: Option<&str>,
    cas_dir: &Path,
) -> Result<PathBuf> {
    if let Some(exp) = expected_wire_sha256 {
        let exp_norm = exp.trim().to_ascii_lowercase();
        let act_norm = actual_wire_sha256.trim().to_ascii_lowercase();
        if act_norm != exp_norm {
            bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: wire sha256 mismatch for {bucket}/{key}: expected {exp_norm}, got {act_norm}"
            );
        }
    }
    unpack_direct_cas_entry(bucket, key, wire_bytes, None, cas_dir)
}

/// One uploaded entry registered with `POST /v1/direct-cas/commit-batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCasCommitEntry {
    pub bucket: String,
    pub key: String,
    pub size_bytes: u64,
    pub blob_sha256: String,
}

/// Request body for `POST /v1/direct-cas/commit-batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCasCommitBatchRequest {
    pub entries: Vec<DirectCasCommitEntry>,
    /// Subset of `entries` whose presigned `PUT` with `If-None-Match: *` returned HTTP `412
    /// Precondition Failed`, requesting server-side `XDC1` orphan verification and reconciliation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub precondition_failed: Vec<DirectCasRef>,
}

/// Response body for `POST /v1/direct-cas/commit-batch`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasCommitBatchResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub committed: usize,
    /// Authoritative `(size_bytes, blob_sha256)` entries committed by the server (including any
    /// `412`-reconciled entries whose stored wire digest differs from the client's local pack).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committed_entries: Vec<DirectCasCommitEntry>,
}

/// Build the HTTP/2-tuned `reqwest::Client` used by Direct-CAS control-plane and presigned R2 transfers.
pub(crate) fn build_direct_cas_http_client(concurrency: usize) -> Result<Client> {
    xcloom_core::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(15)))
        .pool_max_idle_per_host(concurrency.max(16))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .context("building direct remote-cas HTTP client")
}

fn parse_normalized_host_ip(host: &str) -> Option<IpAddr> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip = trimmed.parse::<IpAddr>().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    })
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    parse_normalized_host_ip(host).is_some_and(|ip| ip.is_loopback())
}

fn is_link_local_host(host: &str) -> bool {
    match parse_normalized_host_ip(host) {
        Some(IpAddr::V4(v4)) => v4.is_link_local(),
        Some(IpAddr::V6(v6)) => v6.is_unicast_link_local(),
        None => false,
    }
}

fn is_unspecified_host(host: &str) -> bool {
    parse_normalized_host_ip(host).is_some_and(|ip| ip.is_unspecified())
}

/// Returns `true` when `base_url` is explicitly an `http://` loopback endpoint (tests / local dev).
pub fn base_url_allows_http_loopback(base_url: &str) -> bool {
    reqwest::Url::parse(base_url)
        .ok()
        .is_some_and(|u| u.scheme() == "http" && u.host_str().is_some_and(is_loopback_host))
}

/// Defensively validate a presigned R2/S3 URL before issuing any request.
///
/// - Rejects embedded userinfo (`user:pass@host`).
/// - Rejects unspecified (`0.0.0.0`, `::`) and link-local (`169.254.0.0/16`, `fe80::/10`,
///   including IPv4-mapped IPv6 forms) addresses.
/// - Requires `https://` for every non-loopback host, and allows `http://` on loopback ONLY
///   when `allow_http_loopback` is true.
pub fn validate_presigned_cas_url(
    raw_url: &str,
    allow_http_loopback: bool,
) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw_url.trim())
        .with_context(|| format!("invalid presigned Direct-CAS URL '{raw_url}'"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("refusing presigned Direct-CAS URL with embedded credentials");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("presigned Direct-CAS URL missing host"))?;
    if is_unspecified_host(host) {
        bail!("refusing unspecified presigned Direct-CAS host '{host}'");
    }
    if is_link_local_host(host) {
        bail!("refusing link-local presigned Direct-CAS host '{host}'");
    }
    match parsed.scheme() {
        "https" => {
            if !allow_http_loopback && is_loopback_host(host) {
                bail!("refusing loopback presigned Direct-CAS host '{host}' in non-loopback mode");
            }
            Ok(parsed)
        }
        "http" if allow_http_loopback && is_loopback_host(host) => Ok(parsed),
        other => {
            bail!("refusing non-HTTPS presigned Direct-CAS URL scheme '{other}' for host '{host}'")
        }
    }
}

fn is_allowed_presigned_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && !matches!(
            lower.as_str(),
            "host" | "authorization" | "cookie" | "proxy-authorization" | "transfer-encoding"
        )
        && lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Stream a presigned blob download in a single pass, enforcing `max_bytes` on both
/// `Content-Length` and received chunks while incrementally computing SHA-256.
pub async fn download_presigned_blob_verified(
    http: &Client,
    desc: &DirectCasPresignedUrl,
    fallback_expected_sha: Option<&str>,
    allow_http_loopback: bool,
) -> Result<(bytes::Bytes, String)> {
    match download_presigned_blob_verified_opt(
        http,
        desc,
        fallback_expected_sha,
        allow_http_loopback,
    )
    .await?
    {
        Some(pair) => Ok(pair),
        None => bail!(
            "presigned blob not found (404) for {}/{}",
            desc.bucket,
            desc.key
        ),
    }
}

async fn download_presigned_blob_verified_opt(
    http: &Client,
    desc: &DirectCasPresignedUrl,
    fallback_expected_sha: Option<&str>,
    allow_http_loopback: bool,
) -> Result<Option<(bytes::Bytes, String)>> {
    let valid_url = validate_presigned_cas_url(&desc.url, allow_http_loopback)?;
    let cap_bytes = desc
        .max_bytes
        .unwrap_or(MAX_DIRECT_CAS_BLOB_WIRE_BYTES as u64)
        .min(MAX_DIRECT_CAS_BLOB_WIRE_BYTES as u64)
        .max(1);

    let desc_sha = desc
        .expected_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mf_sha = fallback_expected_sha
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (&desc_sha, &mf_sha)
        && a != b
    {
        bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: presigned descriptor sha256 ({a}) disagrees with manifest sha256 ({b}) for {}/{}",
                desc.bucket,
                desc.key
            );
    }
    let expected_sha = desc_sha.or(mf_sha);

    let mut req = http.get(valid_url);
    for (k, v) in &desc.headers {
        if is_allowed_presigned_header(k) {
            req = req.header(k.as_str(), v.as_str());
        }
    }
    // `without_url`: a presigned URL carries its signature in the query, and these errors end
    // up in build logs.
    let mut resp = req
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("presigned GET for {}/{}", desc.bucket, desc.key))?;
    let status = resp.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        bail!(
            "presigned GET failed ({status}) for {}/{}",
            desc.bucket,
            desc.key
        );
    }
    if let Some(cl) = resp.content_length()
        && cl > cap_bytes
    {
        bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: presigned GET Content-Length {cl} exceeds max limit {cap_bytes} for {}/{}",
                desc.bucket,
                desc.key
            );
    }

    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(cap_bytes as usize))
        .unwrap_or(0)
        .min(16 * 1024 * 1024);
    let mut buf = BytesMut::with_capacity(initial_cap);
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("streaming presigned GET for {}/{}", desc.bucket, desc.key))?
    {
        let next_len = (buf.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > cap_bytes {
            bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: presigned GET body exceeded max limit {cap_bytes} for {}/{}",
                desc.bucket,
                desc.key
            );
        }
        hasher.update(&chunk);
        buf.extend_from_slice(&chunk);
    }

    let actual_sha = hex::encode(hasher.finalize());
    if let Some(ref exp) = expected_sha
        && &actual_sha != exp
    {
        bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: presigned download sha256 mismatch for {}/{}: expected {exp}, got {actual_sha}",
                desc.bucket,
                desc.key
            );
    }
    Ok(Some((buf.freeze(), actual_sha)))
}

/// Upload a single compressed `XDC1`-in-`VXB1` wire blob directly to a presigned R2/S3 `PUT` URL
/// without outer `XCB1` re-compression and without leaking XCLoom auth headers.
pub async fn upload_presigned_blob(
    http: &Client,
    desc: &DirectCasPresignedUrl,
    wire_bytes: Vec<u8>,
    allow_http_loopback: bool,
) -> Result<()> {
    // HTTP 412 (`If-None-Match: *`) means the content-addressed key already holds this blob,
    // which is the outcome the caller asked for, so both answers are success here.
    upload_presigned_blob_with_precondition(http, desc, wire_bytes, allow_http_loopback)
        .await
        .map(|_already_stored| ())
}

/// Returns `Ok(true)` when R2/S3 returned HTTP `412 Precondition Failed` (`If-None-Match: *`),
/// or `Ok(false)` on a normal 2xx upload.
async fn upload_presigned_blob_with_precondition(
    http: &Client,
    desc: &DirectCasPresignedUrl,
    wire_bytes: Vec<u8>,
    allow_http_loopback: bool,
) -> Result<bool> {
    let valid_url = validate_presigned_cas_url(&desc.url, allow_http_loopback)?;
    let mut req = http.put(valid_url).body(wire_bytes);
    let mut has_content_type = false;
    for (k, v) in &desc.headers {
        if is_allowed_presigned_header(k) {
            if k.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            }
            req = req.header(k.as_str(), v.as_str());
        }
    }
    if !has_content_type {
        req = req.header("content-type", DIRECT_CAS_BLOB_CONTENT_TYPE);
    }
    let resp = req
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("presigned PUT for {}/{}", desc.bucket, desc.key))?;
    if resp.status() == StatusCode::PRECONDITION_FAILED {
        return Ok(true);
    }
    if resp.status().is_success() {
        return Ok(false);
    }
    let status = resp.status();
    let mut txt = resp.text().await.unwrap_or_default();
    txt.truncate(txt.floor_char_boundary(512));
    bail!(
        "presigned PUT failed ({status}) for {}/{}: {txt}",
        desc.bucket,
        desc.key
    );
}

// ---------------------------------------------------------------------------
// Local Probe-Gated Manifest Cache (`ETag` / `If-None-Match` 304 / S3 HEAD)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedScopeManifest {
    scope_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    manifest_sha256: String,
    manifest: DirectCasManifest,
}

fn manifest_cache_file(cas_dir: &Path, scope_key: &str) -> PathBuf {
    cas_dir
        .join(".manifest-cache")
        .join(format!("{scope_key}.json"))
}

fn load_cached_scope_manifest(cas_dir: &Path, scope_key: &str) -> Option<CachedScopeManifest> {
    let path = manifest_cache_file(cas_dir, scope_key);
    let raw = fs::read(path).ok()?;
    let parsed: CachedScopeManifest = serde_json::from_slice(&raw).ok()?;
    if parsed.scope_key != scope_key {
        return None;
    }
    let canonical = serde_json::to_vec(&parsed.manifest).ok()?;
    let actual_sha = hex::encode(Sha256::digest(&canonical));
    if parsed.manifest_sha256.trim().to_ascii_lowercase() != actual_sha {
        return None;
    }
    Some(parsed)
}

fn save_cached_scope_manifest(
    cas_dir: &Path,
    scope_key: &str,
    etag: Option<String>,
    manifest: &DirectCasManifest,
) {
    let Ok(canonical) = serde_json::to_vec(manifest) else {
        return;
    };
    let manifest_sha256 = hex::encode(Sha256::digest(&canonical));
    let record = CachedScopeManifest {
        scope_key: scope_key.to_string(),
        etag,
        manifest_sha256,
        manifest: manifest.clone(),
    };
    let Ok(bytes) = serde_json::to_vec(&record) else {
        return;
    };
    let dst = manifest_cache_file(cas_dir, scope_key);
    if let Some(parent) = dst.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return;
    }
    let seq = MANIFEST_CACHE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dst.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    if fs::write(&tmp, &bytes).is_ok() && fs::rename(&tmp, &dst).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

pub(crate) struct FetchedManifestWithHints {
    pub(crate) manifest: DirectCasManifest,
    pub(crate) presigned_downloads: Vec<DirectCasPresignedUrl>,
    pub(crate) presign_batch_advertised: bool,
    pub(crate) not_modified_hit: bool,
}

fn header_advertises_presign(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(DIRECT_CAS_PRESIGN_CAPABILITY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

impl DirectRemoteCasClient {
    /// Fetch a scope manifest with probe-gated validation (`If-None-Match` 304 on HTTP,
    /// `HEAD` `ETag` short-circuit on S3) using `<cas_dir>/.manifest-cache/<scope_key>.json`.
    pub(crate) async fn get_manifest_probe_gated(
        &self,
        scope_key: &str,
        cas_dir: &Path,
    ) -> Result<Option<FetchedManifestWithHints>> {
        if !is_valid_direct_cas_scope_key(scope_key) {
            bail!("invalid direct-cas scope key '{scope_key}'");
        }
        let cached = load_cached_scope_manifest(cas_dir, scope_key);

        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let url = format!(
                    "{}/v1/direct-cas/manifest/{scope_key}",
                    self.config.base_url
                );
                let mut rb = self.apply_auth(http.get(&url));
                if let Some(etag) = cached.as_ref().and_then(|c| c.etag.as_deref()) {
                    rb = rb.header(reqwest::header::IF_NONE_MATCH, etag);
                }
                let resp = rb.send().await.with_context(|| format!("GET {url}"))?;
                let status = resp.status();
                let hdr_presign = header_advertises_presign(resp.headers());
                if status == StatusCode::NOT_MODIFIED {
                    if let Some(hit) = cached {
                        return Ok(Some(FetchedManifestWithHints {
                            manifest: hit.manifest,
                            presigned_downloads: Vec::new(),
                            presign_batch_advertised: hdr_presign,
                            not_modified_hit: true,
                        }));
                    }
                    // Server sent 304 without local entry; re-fetch unconditionally.
                    let fresh = self.get_manifest(scope_key).await?;
                    return Ok(fresh.map(|m| FetchedManifestWithHints {
                        manifest: m,
                        presigned_downloads: Vec::new(),
                        presign_batch_advertised: hdr_presign,
                        not_modified_hit: false,
                    }));
                }
                if status == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(DirectCasHttpStatus::new("GET", &url, status, body).into());
                }
                let etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let wire: DirectCasManifestWireResponse = resp
                    .json()
                    .await
                    .with_context(|| format!("decoding GET {url} JSON"))?;
                save_cached_scope_manifest(cas_dir, scope_key, etag, &wire.manifest);
                Ok(Some(FetchedManifestWithHints {
                    manifest: wire.manifest,
                    presigned_downloads: wire.presigned_downloads,
                    presign_batch_advertised: hdr_presign || wire.presign_batch,
                    not_modified_hit: false,
                }))
            }
            DirectRemoteCasBackend::S3 { client, key_prefix } => {
                let obj_key = s3_join_key(key_prefix, &format!("manifests/{scope_key}.json"));
                if let Some(ref hit) = cached
                    && let Some(ref cached_etag) = hit.etag
                {
                    match client.head_object_metadata(&obj_key, false).await {
                        Ok(None) => return Ok(None),
                        Ok(Some(head)) if head.etag.as_deref() == Some(cached_etag.as_str()) => {
                            return Ok(Some(FetchedManifestWithHints {
                                manifest: hit.manifest.clone(),
                                presigned_downloads: Vec::new(),
                                presign_batch_advertised: false,
                                not_modified_hit: true,
                            }));
                        }
                        Ok(_) | Err(_) => {}
                    }
                }
                let Some((bytes, etag)) = client.get_object_with_etag(&obj_key).await? else {
                    return Ok(None);
                };
                let mf: DirectCasManifest = serde_json::from_slice(&bytes)
                    .with_context(|| format!("decoding S3 manifest {obj_key}"))?;
                save_cached_scope_manifest(cas_dir, scope_key, etag, &mf);
                Ok(Some(FetchedManifestWithHints {
                    manifest: mf,
                    presigned_downloads: Vec::new(),
                    presign_batch_advertised: false,
                    not_modified_hit: false,
                }))
            }
            DirectRemoteCasBackend::File { .. } => {
                let mf = self.get_manifest(scope_key).await?;
                Ok(mf.map(|m| FetchedManifestWithHints {
                    manifest: m,
                    presigned_downloads: Vec::new(),
                    presign_batch_advertised: false,
                    not_modified_hit: false,
                }))
            }
        }
    }

    /// Query `POST /v1/direct-cas/missing`, returning missing refs, any inline
    /// `presigned_uploads`, and whether the server advertised `/v1/direct-cas/presign-batch`.
    pub(crate) async fn check_missing_with_presign(
        &self,
        refs: &[DirectCasRef],
    ) -> Result<(
        Vec<DirectCasRef>,
        BTreeMap<(String, String), DirectCasPresignedUrl>,
        bool,
    )> {
        if refs.is_empty() {
            return Ok((Vec::new(), BTreeMap::new(), false));
        }
        match &self.backend {
            DirectRemoteCasBackend::Http { http } => {
                let mut missing_all = Vec::new();
                let mut presigned_map = BTreeMap::new();
                let mut presign_batch_advertised = false;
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
                    if header_advertises_presign(resp.headers()) {
                        presign_batch_advertised = true;
                    }
                    let parsed: DirectCasMissingWireResponse = resp
                        .json()
                        .await
                        .with_context(|| format!("decoding POST {url} JSON"))?;
                    if parsed.presign_batch {
                        presign_batch_advertised = true;
                    }
                    missing_all.extend(parsed.missing);
                    for pu in parsed.presigned_uploads {
                        if is_valid_direct_cas_bucket(&pu.bucket)
                            && is_valid_direct_cas_key(&pu.key)
                        {
                            presigned_map.insert((pu.bucket.clone(), pu.key.clone()), pu);
                        }
                    }
                }
                Ok((missing_all, presigned_map, presign_batch_advertised))
            }
            _ => {
                let missing = self.check_missing(refs).await?;
                Ok((missing, BTreeMap::new(), false))
            }
        }
    }

    async fn request_presign_batch(
        &self,
        http: &Client,
        op: DirectCasPresignOp,
        entries: Vec<DirectCasPresignRequestItem>,
    ) -> Result<Option<DirectCasPresignBatchResponse>> {
        if entries.is_empty() {
            return Ok(Some(DirectCasPresignBatchResponse::default()));
        }
        let url = format!("{}/v1/direct-cas/presign-batch", self.config.base_url);
        let resp = self
            .apply_auth(
                http.post(&url)
                    .json(&DirectCasPresignBatchRequest { op, entries }),
            )
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND
            || status == StatusCode::METHOD_NOT_ALLOWED
            || status == StatusCode::NOT_IMPLEMENTED
        {
            return Ok(None);
        }
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(DirectCasHttpStatus::new("POST", &url, status, txt).into());
        }
        let parsed: DirectCasPresignBatchResponse = resp
            .json()
            .await
            .with_context(|| format!("decoding POST {url} JSON"))?;
        Ok(Some(parsed))
    }

    async fn commit_presigned_uploads(
        &self,
        http: &Client,
        entries: Vec<DirectCasCommitEntry>,
        precondition_failed: Vec<DirectCasRef>,
        require_endpoint: bool,
    ) -> Result<Vec<DirectCasCommitEntry>> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let url = format!("{}/v1/direct-cas/commit-batch", self.config.base_url);
        let resp = self
            .apply_auth(http.post(&url).json(&DirectCasCommitBatchRequest {
                entries,
                precondition_failed,
            }))
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        if !require_endpoint
            && (status == StatusCode::NOT_FOUND
                || status == StatusCode::METHOD_NOT_ALLOWED
                || status == StatusCode::NOT_IMPLEMENTED)
        {
            return Ok(Vec::new());
        }
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(DirectCasHttpStatus::new("POST", &url, status, txt).into());
        }
        let parsed: DirectCasCommitBatchResponse = resp
            .json()
            .await
            .with_context(|| format!("decoding POST {url} JSON"))?;
        if !parsed.ok {
            bail!("POST {url} returned ok=false");
        }
        Ok(parsed.committed_entries)
    }

    /// Prefetch missing entries over HTTP, preferring direct presigned R2 GET URLs (either
    /// inline from manifest responses or via `POST /v1/direct-cas/presign-batch`) with
    /// single-pass streaming SHA-256 verification and automatic fallback to legacy `fetch-batch`.
    pub(crate) async fn prefetch_entries_http_with_presign(
        &self,
        http: &Client,
        to_pull: Vec<(DirectCasManifestEntry, PathBuf)>,
        inline_presigned: &BTreeMap<(String, String), DirectCasPresignedUrl>,
        presign_batch_advertised: bool,
    ) -> Result<(usize, usize)> {
        if to_pull.is_empty() {
            return Ok((0, 0));
        }
        let allow_http_loopback = base_url_allows_http_loopback(&self.config.base_url);
        let mut presign_map: BTreeMap<(String, String), DirectCasPresignedUrl> =
            inline_presigned.clone();
        if presign_batch_advertised {
            let mut need_presign_req: Vec<DirectCasPresignRequestItem> = Vec::new();
            for (ent, _) in &to_pull {
                let id = (ent.bucket.clone(), ent.key.clone());
                if !presign_map.contains_key(&id) {
                    need_presign_req.push(DirectCasPresignRequestItem {
                        bucket: ent.bucket.clone(),
                        key: ent.key.clone(),
                        wire_sha256: ent.blob_sha256.clone(),
                        size_bytes: Some(ent.size_bytes),
                    });
                }
            }
            if !need_presign_req.is_empty() {
                for chunk in
                    need_presign_req.chunks(crate::direct_batch::DIRECT_CAS_BATCH_MAX_ITEMS)
                {
                    match self
                        .request_presign_batch(http, DirectCasPresignOp::Get, chunk.to_vec())
                        .await?
                    {
                        Some(resp) => {
                            for pd in resp.presigned_downloads {
                                if is_valid_direct_cas_bucket(&pd.bucket)
                                    && is_valid_direct_cas_key(&pd.key)
                                {
                                    presign_map.insert((pd.bucket.clone(), pd.key.clone()), pd);
                                }
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        let mut direct_jobs: Vec<(DirectCasManifestEntry, PathBuf, DirectCasPresignedUrl)> =
            Vec::new();
        let mut fallback_proxy: Vec<(DirectCasManifestEntry, PathBuf)> = Vec::new();
        for (ent, dest_dir) in to_pull {
            let id = (ent.bucket.clone(), ent.key.clone());
            if let Some(desc) = presign_map.get(&id) {
                direct_jobs.push((ent, dest_dir, desc.clone()));
            } else {
                fallback_proxy.push((ent, dest_dir));
            }
        }

        enum PresignedFetchOutcome {
            Pulled,
            NotFound(DirectCasManifestEntry, PathBuf),
        }

        let mut presigned_pulled = 0usize;
        let mut proxy_heal_fallback: Vec<(DirectCasManifestEntry, PathBuf)> = Vec::new();
        if !direct_jobs.is_empty() {
            let http_ref = http.clone();
            let results: Vec<Result<PresignedFetchOutcome>> = stream::iter(direct_jobs)
                .map(|(ent, dest_dir, desc)| {
                    let h = http_ref.clone();
                    async move {
                        let Some((wire_bytes, actual_sha)) = download_presigned_blob_verified_opt(
                            &h,
                            &desc,
                            ent.blob_sha256.as_deref(),
                            allow_http_loopback,
                        )
                        .await?
                        else {
                            return Ok(PresignedFetchOutcome::NotFound(ent, dest_dir));
                        };
                        let bucket = ent.bucket.clone();
                        let key = ent.key.clone();
                        tokio::task::spawn_blocking(move || {
                            unpack_direct_cas_entry_preverified_wire_sha(
                                &bucket,
                                &key,
                                &wire_bytes,
                                &actual_sha,
                                ent.blob_sha256.as_deref(),
                                &dest_dir,
                            )
                        })
                        .await
                        .context("joining presigned direct-cas unpack task")??;
                        Ok(PresignedFetchOutcome::Pulled)
                    }
                })
                .buffer_unordered(self.config.concurrency)
                .collect()
                .await;
            for r in results {
                match r? {
                    PresignedFetchOutcome::Pulled => presigned_pulled += 1,
                    PresignedFetchOutcome::NotFound(ent, dest_dir) => {
                        proxy_heal_fallback.push((ent, dest_dir));
                    }
                }
            }
        }

        // Fall back to proxy `GET /v1/direct-cas/blob/:b/:k` on presigned 404 so xcloom-server
        // evicts stale zombie index rows and treats absent blobs as cache misses.
        let mut heal_pulled = 0usize;
        if !proxy_heal_fallback.is_empty() {
            let client = Arc::new(self.clone());
            let heal_results: Vec<Result<bool>> = stream::iter(proxy_heal_fallback)
                .map(|(ent, dest_dir)| {
                    let c = Arc::clone(&client);
                    async move {
                        c.pull_blob(&ent.bucket, &ent.key, ent.blob_sha256.as_deref(), &dest_dir)
                            .await
                    }
                })
                .buffer_unordered(self.config.concurrency)
                .collect()
                .await;
            for r in heal_results {
                if r? {
                    heal_pulled += 1;
                }
            }
        }

        let proxy_pulled = if fallback_proxy.is_empty() {
            0
        } else {
            self.prefetch_entries_http_batched(http, fallback_proxy)
                .await?
        };
        Ok((
            presigned_pulled + heal_pulled + proxy_pulled,
            presigned_pulled,
        ))
    }

    /// Push missing entries over HTTP, preferring direct presigned R2 PUT URLs (inline from
    /// `/missing` or via `POST /v1/direct-cas/presign-batch`) with zero double-Zstd compression
    /// and automatic fallback to legacy `XCB1` batch / single-blob `PUT`.
    pub(crate) async fn push_entries_http_with_presign(
        &self,
        http: &Client,
        to_upload: Vec<DirectCasLocalEntry>,
        inline_presigned: &BTreeMap<(String, String), DirectCasPresignedUrl>,
        presign_batch_advertised: bool,
    ) -> Result<(
        BTreeMap<(String, String), DirectCasBlobPutResponse>,
        BTreeSet<(String, String)>,
        usize,
    )> {
        if to_upload.is_empty() {
            return Ok((BTreeMap::new(), BTreeSet::new(), 0));
        }
        let batch_supported = AtomicBool::new(presign_batch_advertised);
        let windows: Vec<Vec<DirectCasLocalEntry>> = to_upload
            .chunks(crate::direct_batch::DIRECT_CAS_BATCH_MAX_ITEMS)
            .map(<[_]>::to_vec)
            .collect();
        // Windows overlap so one window's presign and commit round trips never leave the
        // uploads idle; at most PUSH_WINDOWS_IN_FLIGHT windows of packed blobs are held at once.
        let outcomes: Vec<Result<PushWindowOutcome>> = stream::iter(windows)
            .map(|w| self.push_presign_window(http, w, inline_presigned, &batch_supported))
            .buffer_unordered(PUSH_WINDOWS_IN_FLIGHT)
            .collect()
            .await;
        let mut uploaded_meta: BTreeMap<(String, String), DirectCasBlobPutResponse> =
            BTreeMap::new();
        let mut skipped_nonportable: BTreeSet<(String, String)> = BTreeSet::new();
        let mut presigned_pushed = 0usize;
        for outcome in outcomes {
            let o = outcome?;
            uploaded_meta.extend(o.uploaded_meta);
            skipped_nonportable.extend(o.skipped_nonportable);
            presigned_pushed += o.presigned_pushed;
        }
        Ok((uploaded_meta, skipped_nonportable, presigned_pushed))
    }

    /// Pack, presign, upload, and commit one window of at most `DIRECT_CAS_BATCH_MAX_ITEMS`
    /// entries. `batch_supported` turns off for every window once the server lacks
    /// `presign-batch`.
    async fn push_presign_window(
        &self,
        http: &Client,
        window: Vec<DirectCasLocalEntry>,
        inline_presigned: &BTreeMap<(String, String), DirectCasPresignedUrl>,
        batch_supported: &AtomicBool,
    ) -> Result<PushWindowOutcome> {
        let allow_http_loopback = base_url_allows_http_loopback(&self.config.base_url);
        let zstd_level = self.config.zstd_level;
        let mut uploaded_meta: BTreeMap<(String, String), DirectCasBlobPutResponse> =
            BTreeMap::new();
        let mut skipped_nonportable: BTreeSet<(String, String)> = BTreeSet::new();
        let mut presigned_pushed = 0usize;
        let mut presign_map = inline_presigned.clone();
        let mut presign_batch_used = false;
        let mut requires_commit = false;
        let mut packed_items: Vec<(DirectCasLocalEntry, Vec<u8>, String)> = Vec::new();

        let pack_results: Vec<_> = stream::iter(window.iter().cloned())
            .map(|ent| async move {
                let b = ent.bucket.clone();
                let k = ent.key.clone();
                let p = ent.path.clone();
                let packed = tokio::task::spawn_blocking(move || {
                    pack_direct_cas_entry(&b, &k, &p, zstd_level)
                })
                .await
                .context("joining direct-cas pack task")
                .and_then(|inner| inner);
                (ent, packed)
            })
            .buffer_unordered(self.config.concurrency)
            .collect()
            .await;

        for (ent, res) in pack_results {
            match res {
                Ok((wire_bytes, wire_sha)) => packed_items.push((ent, wire_bytes, wire_sha)),
                Err(err) if format!("{err:#}").contains("escaping direct-cas entry root") => {
                    eprintln!(
                        "XCLOOM-DIRECT-CAS-SKIP-NONPORTABLE: skipping {}/{}: {err:#}",
                        ent.bucket, ent.key
                    );
                    skipped_nonportable.insert((ent.bucket, ent.key));
                }
                Err(err) => return Err(err),
            }
        }

        let mut need_presign: Vec<DirectCasPresignRequestItem> = Vec::new();
        for (ent, wire_bytes, wire_sha) in &packed_items {
            if !presign_map.contains_key(&(ent.bucket.clone(), ent.key.clone())) {
                need_presign.push(DirectCasPresignRequestItem {
                    bucket: ent.bucket.clone(),
                    key: ent.key.clone(),
                    wire_sha256: Some(wire_sha.clone()),
                    size_bytes: Some(wire_bytes.len() as u64),
                });
            }
        }
        let mut already_present: BTreeSet<(String, String)> = BTreeSet::new();
        let mut already_present_entries: BTreeMap<(String, String), DirectCasCommitEntry> =
            BTreeMap::new();
        if batch_supported.load(Ordering::Relaxed) && !need_presign.is_empty() {
            match self
                .request_presign_batch(http, DirectCasPresignOp::Put, need_presign)
                .await?
            {
                Some(resp) => {
                    presign_batch_used = true;
                    if resp.requires_commit {
                        requires_commit = true;
                    }
                    for r in resp.already_present {
                        already_present.insert((r.bucket, r.key));
                    }
                    for ent in resp.already_present_entries {
                        let sha = ent.blob_sha256.trim().to_ascii_lowercase();
                        if ent.size_bytes > 0 && sha.len() == 64 {
                            already_present_entries.insert(
                                (ent.bucket.clone(), ent.key.clone()),
                                DirectCasCommitEntry {
                                    bucket: ent.bucket,
                                    key: ent.key,
                                    size_bytes: ent.size_bytes,
                                    blob_sha256: sha,
                                },
                            );
                        }
                    }
                    for pu in resp.presigned_uploads {
                        if is_valid_direct_cas_bucket(&pu.bucket)
                            && is_valid_direct_cas_key(&pu.key)
                        {
                            presign_map.insert((pu.bucket.clone(), pu.key.clone()), pu);
                        }
                    }
                }
                None => {
                    batch_supported.store(false, Ordering::Relaxed);
                }
            }
        }

        let mut direct_uploads: Vec<(DirectCasLocalEntry, Vec<u8>, String, DirectCasPresignedUrl)> =
            Vec::new();
        let mut fallback_packed: Vec<(String, String, Vec<u8>, String)> = Vec::new();

        for (ent, wire_bytes, wire_sha) in packed_items {
            let id = (ent.bucket.clone(), ent.key.clone());
            if already_present.contains(&id) {
                // Use ONLY the server's authoritative `(size_bytes, blob_sha256)`. If talking
                // to an older server that omitted `already_present_entries`, skip `uploaded_meta`
                // so the manifest emits `blob_sha256: None` rather than our unverified local SHA.
                if let Some(auth_ent) = already_present_entries.get(&id) {
                    uploaded_meta.insert(
                        id,
                        DirectCasBlobPutResponse {
                            ok: true,
                            bucket: auth_ent.bucket.clone(),
                            key: auth_ent.key.clone(),
                            size_bytes: auth_ent.size_bytes,
                            blob_sha256: auth_ent.blob_sha256.clone(),
                        },
                    );
                }
                continue;
            }
            if let Some(desc) = presign_map.get(&id) {
                direct_uploads.push((ent, wire_bytes, wire_sha, desc.clone()));
            } else {
                fallback_packed.push((ent.bucket, ent.key, wire_bytes, wire_sha));
            }
        }

        if !direct_uploads.is_empty() {
            let http_ref = http.clone();
            let results: Vec<Result<(DirectCasCommitEntry, bool)>> = stream::iter(direct_uploads)
                .map(|(ent, wire_bytes, wire_sha, desc)| {
                    let h = http_ref.clone();
                    async move {
                        let size_bytes = wire_bytes.len() as u64;
                        let hit_412 = upload_presigned_blob_with_precondition(
                            &h,
                            &desc,
                            wire_bytes,
                            allow_http_loopback,
                        )
                        .await?;
                        Ok((
                            DirectCasCommitEntry {
                                bucket: ent.bucket,
                                key: ent.key,
                                size_bytes,
                                blob_sha256: wire_sha,
                            },
                            hit_412,
                        ))
                    }
                })
                .buffer_unordered(self.config.concurrency)
                .collect()
                .await;

            let mut commit_entries: Vec<DirectCasCommitEntry> = Vec::new();
            let mut precondition_failed: Vec<DirectCasRef> = Vec::new();
            let mut precondition_failed_ids: BTreeSet<(String, String)> = BTreeSet::new();
            for r in results {
                let (c, hit_412) = r?;
                presigned_pushed += 1;
                let id = (c.bucket.clone(), c.key.clone());
                if hit_412 {
                    precondition_failed_ids.insert(id.clone());
                    precondition_failed.push(DirectCasRef {
                        bucket: c.bucket.clone(),
                        key: c.key.clone(),
                    });
                } else {
                    uploaded_meta.insert(
                        id,
                        DirectCasBlobPutResponse {
                            ok: true,
                            bucket: c.bucket.clone(),
                            key: c.key.clone(),
                            size_bytes: c.size_bytes,
                            blob_sha256: c.blob_sha256.clone(),
                        },
                    );
                }
                commit_entries.push(c);
            }
            let committed_entries = self
                .commit_presigned_uploads(
                    http,
                    commit_entries,
                    precondition_failed,
                    presign_batch_used && requires_commit,
                )
                .await?;
            for ce in committed_entries {
                let sha = ce.blob_sha256.trim().to_ascii_lowercase();
                if ce.size_bytes > 0 && sha.len() == 64 {
                    uploaded_meta.insert(
                        (ce.bucket.clone(), ce.key.clone()),
                        DirectCasBlobPutResponse {
                            ok: true,
                            bucket: ce.bucket,
                            key: ce.key,
                            size_bytes: ce.size_bytes,
                            blob_sha256: sha,
                        },
                    );
                }
            }
            // Any `412` entry not reconciled by an older server stays omitted from
            // `uploaded_meta` so we emit `blob_sha256: None` instead of an unverified local SHA.
            let _ = precondition_failed_ids;
        }

        if !fallback_packed.is_empty() {
            self.push_prepacked_blobs_http_batched(http, fallback_packed, &mut uploaded_meta)
                .await?;
        }
        Ok(PushWindowOutcome {
            uploaded_meta,
            skipped_nonportable,
            presigned_pushed,
        })
    }

    /// Helper used by `prefetch_scopes` to fetch all scopes via probe-gated manifest validation
    /// and collect union entries + inline presigned download hints + 304 hit count.
    pub(crate) async fn fetch_manifests_probe_gated(
        &self,
        unique_scopes: Vec<String>,
        cas_dir: &Path,
    ) -> Result<(
        BTreeMap<(String, String), DirectCasManifestEntry>,
        BTreeMap<(String, String), DirectCasPresignedUrl>,
        bool,
        usize,
    )> {
        let client = Arc::new(self.clone());
        let cas_dir_owned = cas_dir.to_path_buf();
        let fetched: Vec<Result<Option<FetchedManifestWithHints>>> = stream::iter(unique_scopes)
            .map(|sk| {
                let c = Arc::clone(&client);
                let dir = cas_dir_owned.clone();
                async move { c.get_manifest_probe_gated(&sk, &dir).await }
            })
            .buffer_unordered(self.config.concurrency)
            .collect()
            .await;

        let mut union_entries: BTreeMap<(String, String), DirectCasManifestEntry> = BTreeMap::new();
        let mut inline_presigned: BTreeMap<(String, String), DirectCasPresignedUrl> =
            BTreeMap::new();
        let mut presign_batch_advertised = false;
        let mut not_modified_hits = 0usize;

        for res in fetched {
            if let Some(item) = res? {
                if item.not_modified_hit {
                    not_modified_hits += 1;
                }
                if item.presign_batch_advertised {
                    presign_batch_advertised = true;
                }
                for ent in item.manifest.entries {
                    if is_syncable_direct_cas_bucket(&ent.bucket)
                        && is_valid_direct_cas_key(&ent.key)
                    {
                        union_entries.insert((ent.bucket.clone(), ent.key.clone()), ent);
                    }
                }
                for pd in item.presigned_downloads {
                    if is_valid_direct_cas_bucket(&pd.bucket) && is_valid_direct_cas_key(&pd.key) {
                        inline_presigned.insert((pd.bucket.clone(), pd.key.clone()), pd);
                    }
                }
            }
        }
        let _ = direct_cas_bucket_rel_dir;
        Ok((
            union_entries,
            inline_presigned,
            presign_batch_advertised,
            not_modified_hits,
        ))
    }
}

#[cfg(test)]
#[path = "direct_presign_tests.rs"]
mod tests;
