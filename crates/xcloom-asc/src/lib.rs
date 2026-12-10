#[cfg(test)]
mod contract;
pub mod keychain;
pub mod provision;
#[cfg(test)]
mod regression_tests;
pub mod testflight;

pub use keychain::{
    check_unimported_keychain_identity_error, check_unimported_keychain_identity_error_for,
    import_keychain_identity, list_keychain_signing_identities,
    select_unimported_keychain_identity_error_for, IdentityChannel, IdentityScope,
    KeychainDiscoveryOptions, KeychainDiscoveryReport, KeychainExportError, KeychainHintTarget,
    KeychainIdentitySummary, KeychainImportOptions, KeychainImportResult,
    ERR_CODE_AMBIGUOUS_IDENTITY, ERR_CODE_AUTH_FAILED, ERR_CODE_DISTRIBUTION_OPT_IN,
    ERR_CODE_IDENTITY_NOT_FOUND, ERR_CODE_IGNORE_OWNERSHIP_VOLUME,
    ERR_CODE_INTERACTION_NOT_ALLOWED, ERR_CODE_KEYCHAIN_UNIMPORTED, ERR_CODE_KEY_NON_EXTRACTABLE,
    ERR_CODE_TTY_REQUIRED, ERR_CODE_UNSUPPORTED_PLATFORM, ERR_CODE_WWDR_CHAIN_MISSING,
};
pub use provision::{
    check_volume_ownership_enforced, compute_dev_manual_checklist, compute_signing_identity_digest,
    default_provisioning_cache_dir, ensure_signing_assets_blocking,
    ensure_signing_assets_with_options_and_log_blocking,
    ensure_signing_assets_with_options_blocking, format_device_quota_warning, generate_p256_csr,
    generate_rsa2048_csr, infer_asc_capabilities_from_entitlements, is_asc_cert_expired,
    legacy_flat_store_pending, list_cached_team_ids, load_team_manifest,
    match_cached_cert_for_explicit_profile, match_cached_cert_for_explicit_profile_readonly,
    migrate_legacy_flat_store, profile_matches_cert_and_bundle, provisioning_cache_has_entries,
    provisioning_cache_has_usable_cert_readonly, read_team_manifest, resolve_local_signing_bundle,
    resolve_local_signing_bundle_readonly, resolve_local_signing_bundle_simple,
    resolve_provisioning_cache_dir, resolve_provisioning_cache_dir_with, save_team_manifest_locked,
    scan_cached_team_ids, set_macos_backup_exclude_xattr, spki_sha256_of_cert_der,
    spki_sha256_of_private_key, try_load_cached_signing_assets,
    try_load_cached_signing_assets_for_team, try_load_cached_signing_assets_with_options,
    write_secret_file_0600, AmbiguousTeamError, AscBundleId, AscCertificate, AscCertificateType,
    AscDevice, AscProfile, AscProfileType, CachedCertEntry, CachedProfileEntry, CertSource,
    DevProvisionDiscoverySummary, DevProvisionTargetSummary, ExplicitProfileStoreLookup,
    LocalSigningResolveRequest, ManualChecklistItem, MigrationReport, PlannedChange, ProvisionLock,
    ProvisionOptions, ProvisionPlan, ProvisionRequest, ProvisionedAssets, ResolvedProfileMatch,
    ResolvedSigningBundle, TeamManifestRead, TeamProvisionManifest, EXPIRY_REFRESH_MARGIN_SECS,
    PROVISION_MANIFEST_SCHEMA_VERSION,
};
pub use testflight::{
    BetaGroupInfo, PostUploadSummary, ProcessedBuild, TestFlightReleaseOptions, WaitForBuildOptions,
};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE_NO_PAD,
};
use base64::Engine;
use bytes::Bytes;
use ecdsa::signature::Signer;
use md5::Md5;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Digest;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

pub const DEFAULT_ASC_BASE_URL: &str = "https://api.appstoreconnect.apple.com";

#[derive(Debug, Clone)]
pub struct AscCredentials {
    pub key_id: String,
    pub issuer_id: String,
    pub p8_path: PathBuf,
}

/// Decode an inline `ASC_PRIVATE_KEY` value (raw PKCS#8 PEM, `\n`-escaped PEM, base64-encoded
/// PEM, or base64-encoded PKCS#8 DER) into normalized PEM text.
///
/// Returns `Ok(None)` when `raw` is empty or points to an existing file on disk (so callers can
/// treat `ASC_PRIVATE_KEY` as a file path fallback). Returns `Err` when non-empty input is neither
/// an existing file nor a valid ES256 PKCS#8 key.
pub fn decode_inline_asc_private_key_pem(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let normalized = if trimmed.contains("-----BEGIN") && trimmed.contains("\\n") {
        trimmed.replace("\\r\\n", "\n").replace("\\n", "\n")
    } else {
        trimmed.replace("\r\n", "\n")
    };
    if normalized.contains("-----BEGIN") {
        SigningKey::from_pkcs8_pem(&normalized)
            .context("parsing inline ASC_PRIVATE_KEY PEM as PKCS#8 ES256 key")?;
        return Ok(Some(normalized));
    }

    // File path fallback when `ASC_PRIVATE_KEY` holds a path to a `.p8` file.
    if Path::new(trimmed).is_file() {
        return Ok(None);
    }

    // Try base64-encoded PEM or base64-encoded PKCS#8 DER.
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = B64_STD
        .decode(&compact)
        .or_else(|_| B64_STD_NO_PAD.decode(&compact))
        .context("ASC_PRIVATE_KEY is neither an existing file path, valid PEM, nor valid base64")?;
    if let Ok(decoded_txt) = std::str::from_utf8(&decoded) {
        let dec_norm = decoded_txt.trim().replace("\r\n", "\n");
        if dec_norm.contains("-----BEGIN") {
            SigningKey::from_pkcs8_pem(&dec_norm)
                .context("parsing base64-decoded ASC_PRIVATE_KEY PEM as PKCS#8 ES256 key")?;
            return Ok(Some(dec_norm));
        }
    }
    let key = SigningKey::from_pkcs8_der(&decoded)
        .context("parsing base64-decoded ASC_PRIVATE_KEY as PKCS#8 ES256 DER")?;
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .context("encoding PKCS#8 ES256 key to PEM")?;
    Ok(Some(pem.to_string()))
}

fn default_inline_asc_key_dir() -> PathBuf {
    if cfg!(test) || xcloom_core::config::is_cargo_test_process() {
        std::env::temp_dir().join(format!("xcloom-asc-inline-keys-{}", std::process::id()))
    } else {
        xcloom_core::cache_root::cache_root().join("asc-inline-keys")
    }
}

fn materialize_inline_asc_private_key(key_dir: &Path, key_id: &str, pem: &str) -> Result<PathBuf> {
    fs::create_dir_all(key_dir)
        .with_context(|| format!("creating inline ASC key directory {}", key_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700));
    }
    let safe_kid: String = key_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let kid_part = if safe_kid.is_empty() {
        "inline"
    } else {
        safe_kid.as_str()
    };
    let digest = hex::encode(sha2::Sha256::digest(pem.as_bytes()));
    let dest = key_dir.join(format!("AuthKey_{kid_part}_{}.p8", &digest[..16]));
    if fs::read_to_string(&dest).ok().as_deref() != Some(pem) {
        provision::write_secret_file_0600(&dest, pem.as_bytes())?;
    }
    Ok(dest)
}

impl AscCredentials {
    /// Build credentials from an inline `ASC_PRIVATE_KEY` (raw PEM, base64-encoded PEM/DER, or
    /// existing `.p8` file path), materializing inline key material with `0600` permissions in
    /// `key_dir` so both pure-Rust JWT signing and `xcodebuild -authenticationKeyPath` work.
    pub fn from_inline_key(
        key_id: impl Into<String>,
        issuer_id: impl Into<String>,
        raw_key: &str,
        key_dir: &Path,
    ) -> Result<Self> {
        let key_id = key_id.into().trim().to_string();
        let issuer_id = issuer_id.into().trim().to_string();
        if key_id.is_empty() || issuer_id.is_empty() {
            bail!("ASC_KEY_ID and ASC_ISSUER_ID must be non-empty");
        }
        let p8_path = match decode_inline_asc_private_key_pem(raw_key)? {
            Some(pem) => materialize_inline_asc_private_key(key_dir, &key_id, &pem)?,
            None => {
                let p = PathBuf::from(raw_key.trim());
                if p.is_file() {
                    p
                } else {
                    bail!("ASC_PRIVATE_KEY is empty or does not point to an existing .p8 file");
                }
            }
        };
        Ok(Self {
            key_id,
            issuer_id,
            p8_path,
        })
    }

    pub(crate) fn discover_local_with<F>(
        env_var: F,
        home: Option<PathBuf>,
        inline_key_dir: &Path,
    ) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut key_id = env_var("ASC_KEY_ID").unwrap_or_default().trim().to_string();
        let mut issuer_id = env_var("ASC_ISSUER_ID")
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut explicit_p8 = env_var("ASC_PRIVATE_KEY_PATH")
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut inline_key = env_var("ASC_PRIVATE_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();

        let needs_env_files = key_id.is_empty()
            || issuer_id.is_empty()
            || (explicit_p8.is_empty() && inline_key.is_empty());
        if needs_env_files && let Some(ref h) = home {
            let asc_dir = h.join(".appstoreconnect");
            xcloom_core::config::guard_no_real_host_user_path_in_tests(
                &asc_dir,
                "AscCredentials::discover_local",
            );
            if asc_dir.is_dir() {
                let mut env_files = vec![asc_dir.join("asc.env")];
                if let Ok(entries) = fs::read_dir(&asc_dir) {
                    let mut others: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.extension().and_then(|s| s.to_str()) == Some("env")
                                && p.file_name().and_then(|s| s.to_str()) != Some("asc.env")
                        })
                        .collect();
                    others.sort();
                    env_files.extend(others);
                }
                for env_file in env_files {
                    if !env_file.is_file() {
                        continue;
                    }
                    if let Ok(txt) = fs::read_to_string(&env_file) {
                        for raw_line in txt.lines() {
                            let line = raw_line.trim().trim_start_matches("export ").trim();
                            if line.is_empty() || line.starts_with('#') {
                                continue;
                            }
                            if let Some((k, v)) = line.split_once('=') {
                                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                                match k.trim() {
                                    "ASC_KEY_ID" if key_id.is_empty() => key_id = val,
                                    "ASC_ISSUER_ID" if issuer_id.is_empty() => issuer_id = val,
                                    "ASC_PRIVATE_KEY_PATH" if explicit_p8.is_empty() => {
                                        explicit_p8 = val;
                                    }
                                    "ASC_PRIVATE_KEY" if inline_key.is_empty() => {
                                        inline_key = val;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if !key_id.is_empty()
                        && !issuer_id.is_empty()
                        && (!explicit_p8.is_empty() || !inline_key.is_empty())
                    {
                        break;
                    }
                }
            }
        }

        if key_id.is_empty() || issuer_id.is_empty() {
            return None;
        }
        let p8_path = if !explicit_p8.is_empty() && Path::new(&explicit_p8).is_file() {
            PathBuf::from(explicit_p8)
        } else if !inline_key.is_empty() {
            match decode_inline_asc_private_key_pem(&inline_key) {
                Ok(Some(pem)) => {
                    materialize_inline_asc_private_key(inline_key_dir, &key_id, &pem).ok()?
                }
                Ok(None) if Path::new(&inline_key).is_file() => PathBuf::from(inline_key),
                _ => return None,
            }
        } else {
            let h = home?;
            let asc_dir = h.join(".appstoreconnect");
            xcloom_core::config::guard_no_real_host_user_path_in_tests(
                &asc_dir,
                "AscCredentials::discover_local",
            );
            let cand = asc_dir
                .join("private_keys")
                .join(format!("AuthKey_{key_id}.p8"));
            if cand.is_file() {
                cand
            } else {
                return None;
            }
        };
        Some(Self {
            key_id,
            issuer_id,
            p8_path,
        })
    }

    /// Locate local App Store Connect API credentials on this signing Mac only.
    /// Supports `ASC_PRIVATE_KEY_PATH`, inline `ASC_PRIVATE_KEY` (raw PEM, base64-encoded PEM/DER,
    /// or file path fallback), and `~/.appstoreconnect/private_keys/AuthKey_<KEY_ID>.p8`.
    /// Private keys never leave this machine and are never logged.
    pub fn discover_local() -> Option<Self> {
        Self::discover_local_with(
            |k| std::env::var(k).ok(),
            std::env::var_os("HOME").map(PathBuf::from),
            &default_inline_asc_key_dir(),
        )
    }

    /// Generate a short-lived ES256 App Store Connect Bearer JWT in pure Rust.
    pub fn mint_jwt(&self, ttl_secs: u64) -> Result<String> {
        let raw_pem = fs::read_to_string(&self.p8_path)
            .with_context(|| format!("reading ASC key {}", self.p8_path.display()))?;
        let signing_key = SigningKey::from_pkcs8_pem(&raw_pem)
            .or_else(|first_err| {
                decode_inline_asc_private_key_pem(&raw_pem)
                    .ok()
                    .flatten()
                    .and_then(|decoded| SigningKey::from_pkcs8_pem(&decoded).ok())
                    .ok_or(first_err)
            })
            .context("parsing PKCS#8 ES256 .p8 key")?;

        // Backdated so a host clock a few seconds ahead of Apple's is not rejected as "issued in
        // the future"; Apple caps exp - iat at 20 minutes.
        let iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .saturating_sub(JWT_BACKDATE_SECS);
        let exp = iat + ttl_secs.min(1200);
        let header = json!({
            "alg": "ES256",
            "kid": self.key_id,
            "typ": "JWT",
        });
        let claims = json!({
            "iss": self.issuer_id,
            "iat": iat,
            "exp": exp,
            "aud": "appstoreconnect-v1",
        });

        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{h_b64}.{c_b64}");
        let sig: Signature = signing_key.sign(signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{s_b64}"))
    }

    /// Extract `(key_id, issuer_id, p8_path)` from `xcodebuild` `-authenticationKey*` CLI flags when present.
    pub fn from_xcodebuild_flags(flags: &[String]) -> Option<Self> {
        let mut key_id = String::new();
        let mut issuer_id = String::new();
        let mut p8_path = PathBuf::new();
        let mut i = 0usize;
        while i + 1 < flags.len() {
            match flags[i].as_str() {
                "-authenticationKeyID" => key_id = flags[i + 1].trim().to_string(),
                "-authenticationKeyIssuerID" => issuer_id = flags[i + 1].trim().to_string(),
                "-authenticationKeyPath" => p8_path = PathBuf::from(flags[i + 1].trim()),
                _ => {}
            }
            i += 1;
        }
        if !key_id.is_empty() && !issuer_id.is_empty() && p8_path.is_file() {
            Some(Self {
                key_id,
                issuer_id,
                p8_path,
            })
        } else {
            None
        }
    }
}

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

/// Error wrapper preserving the exact list of App Store Connect write calls that already
/// executed on the server before a later step failed mid-flight.
#[derive(Debug, Clone)]
pub struct AscWriteTrackedError {
    pub message: String,
    pub asc_write_calls: Vec<String>,
}

impl std::fmt::Display for AscWriteTrackedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AscWriteTrackedError {}

/// Attach any recorded `asc_write_calls` to an error so callers (CLI JSON/stderr, worker finish)
/// can report partial ASC mutations that completed before failure.
pub fn attach_asc_write_calls(err: anyhow::Error, calls: Vec<String>) -> anyhow::Error {
    if calls.is_empty() {
        return err;
    }
    let mut merged = extract_asc_write_calls(&err);
    for c in calls {
        if !merged.contains(&c) {
            merged.push(c);
        }
    }
    let message = format!("{err:#}");
    anyhow::Error::new(AscWriteTrackedError {
        message,
        asc_write_calls: merged,
    })
}

/// Extract any `asc_write_calls` attached along an error chain.
pub fn extract_asc_write_calls(err: &anyhow::Error) -> Vec<String> {
    err.chain()
        .find_map(|e| e.downcast_ref::<AscWriteTrackedError>())
        .map(|w| w.asc_write_calls.clone())
        .unwrap_or_default()
}

#[derive(Clone)]
pub struct AscUploadClient {
    creds: AscCredentials,
    base_url: String,
    api_http: Client,
    chunk_http: Client,
    concurrency: usize,
    retry: RetryPolicy,
    sleeper: Arc<dyn AscSleeper>,
    write_log: Arc<std::sync::Mutex<Vec<String>>>,
}

fn shared_asc_http_clients() -> Result<(Client, Client)> {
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
            &file_name,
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

/// `Platform` values accepted by `BuildUploadCreateRequest` (Apple docs: `platform`).
pub const ASC_BUILD_UPLOAD_PLATFORMS: &[&str] = &["IOS", "MAC_OS", "TV_OS", "VISION_OS"];

/// `BuildUploadFileCreateRequest.attributes.assetType` for the app binary
/// (allowed values: `ASSET`, `ASSET_DESCRIPTION`, `ASSET_SPI`).
pub const BUILD_UPLOAD_ASSET_TYPE: &str = "ASSET";

/// Map an upload file name to a `BuildUploadFileCreateRequest.attributes.uti` value.
pub fn build_upload_uti_for(file_name: &str) -> Result<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".ipa") {
        Ok("com.apple.ipa")
    } else if lower.ends_with(".pkg") {
        Ok("com.apple.pkg")
    } else if lower.ends_with(".zip") {
        Ok("com.pkware.zip-archive")
    } else {
        bail!("cannot upload '{file_name}': App Store Connect build uploads accept .ipa, .pkg or .zip files")
    }
}

fn backoff_delay(policy: &RetryPolicy, attempt: u32, retry_after: Option<Duration>) -> Duration {
    if let Some(ra) = retry_after {
        return ra.min(policy.max_delay);
    }
    let shift = attempt.saturating_sub(1).min(20);
    policy
        .base_delay
        .saturating_mul(1u32 << shift)
        .min(policy.max_delay)
}

/// Seconds `mint_jwt` backdates `iat` by.
const JWT_BACKDATE_SECS: u64 = 30;

/// Parse `Retry-After` as delta-seconds or an HTTP-date (RFC 9110 section 10.2.3). A delay of
/// zero or a date in the past is `None`, so the caller's exponential backoff applies instead of
/// retrying in a tight loop.
fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    let secs = match raw.parse::<u64>() {
        Ok(secs) => secs,
        Err(_) => {
            let when = chrono::DateTime::parse_from_rfc2822(raw).ok()?;
            let delta = when.timestamp() - chrono::Utc::now().timestamp();
            u64::try_from(delta).ok()?
        }
    };
    (secs > 0).then(|| Duration::from_secs(secs))
}

fn md5_hex_streaming(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Md5::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[derive(Clone)]
enum ChunkSource {
    Memory(Bytes),
    File(Arc<PathBuf>),
}

impl ChunkSource {
    async fn read(&self, offset: u64, length: u64) -> Result<Bytes> {
        match self {
            Self::Memory(b) => Ok(b.slice(offset as usize..(offset + length) as usize)),
            Self::File(p) => {
                let p = p.clone();
                tokio::task::spawn_blocking(move || read_file_range(&p, offset, length)).await?
            }
        }
    }
}

fn read_file_range(path: &Path, offset: u64, length: u64) -> Result<Bytes> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; usize::try_from(length)?];
    f.read_exact(&mut buf).with_context(|| {
        format!(
            "reading {length} bytes at offset {offset} of {}",
            path.display()
        )
    })?;
    Ok(Bytes::from(buf))
}

async fn upload_chunk_with_retry(
    http: &Client,
    op: &UploadOperation,
    idx: usize,
    chunk: Bytes,
    policy: &RetryPolicy,
    sleeper: &dyn AscSleeper,
) -> Result<()> {
    let method = reqwest::Method::from_bytes(op.method.as_bytes())?;
    let shown_url = redact_url(&op.url);
    let max_attempts = policy.max_attempts.max(1);
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let mut req = http
            .request(method.clone(), &op.url)
            .header("Content-Length", chunk.len().to_string())
            .body(chunk.clone());
        for h in &op.request_headers {
            req = req.header(&h.name, &h.value);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) => {
                let st = resp.status();
                let retry_after = parse_retry_after(resp.headers());
                let retryable = matches!(st.as_u16(), 408 | 429 | 500 | 502 | 503 | 504);
                if retryable && attempt < max_attempts {
                    sleeper
                        .sleep(backoff_delay(policy, attempt, retry_after))
                        .await;
                    continue;
                }
                let txt = resp.text().await.unwrap_or_default();
                let txt = redact_query_values(&truncate_chars(&txt, 400), &op.url);
                bail!("chunk {idx} upload to {shown_url} failed after {attempt} attempt(s) ({st}): {txt}");
            }
            Err(e) => {
                if attempt < max_attempts {
                    sleeper.sleep(backoff_delay(policy, attempt, None)).await;
                    continue;
                }
                return Err(anyhow::Error::new(e.without_url()).context(format!(
                    "chunk {idx} upload to {shown_url} failed after {attempt} attempt(s)"
                )));
            }
        }
    }
}

/// One entry of an App Store Connect JSON:API `ErrorResponse.errors` array.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AscApiErrorItem {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub detail: String,
}

/// Structured failure of an App Store Connect API call (non-2xx response).
#[derive(Debug, Clone)]
pub struct AscApiError {
    pub method: String,
    /// Request path without query string (e.g. `/v1/certificates`).
    pub path: String,
    pub status: u16,
    pub status_line: String,
    pub errors: Vec<AscApiErrorItem>,
    /// Response body with bearer tokens redacted, truncated.
    pub body: String,
}

impl AscApiError {
    fn from_response(
        method: &str,
        path: &str,
        status: reqwest::StatusCode,
        bytes: &[u8],
        jwt: &str,
    ) -> Self {
        let raw = String::from_utf8_lossy(bytes);
        let body = redact_tokens(&truncate_chars(&raw, 2000), jwt);
        let errors = serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|v| serde_json::from_value::<Vec<AscApiErrorItem>>(v["errors"].clone()).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|mut e| {
                e.detail = redact_tokens(&e.detail, jwt);
                e.title = redact_tokens(&e.title, jwt);
                e
            })
            .collect();
        Self {
            method: method.to_string(),
            path: path.to_string(),
            status: status.as_u16(),
            status_line: status.to_string(),
            errors,
            body,
        }
    }

    /// Find the first [`AscApiError`] in an error chain.
    pub fn find(err: &anyhow::Error) -> Option<&AscApiError> {
        err.chain().find_map(|e| e.downcast_ref::<AscApiError>())
    }

    /// `429` and `5xx` responses are worth retrying later.
    pub fn is_transient(&self) -> bool {
        self.status == 429 || (500..=599).contains(&self.status)
    }

    /// `POST /v1/certificates` refused because the account already holds the maximum number of
    /// certificates of that type. Identified from the JSON:API error `code` + `detail`, not from
    /// the HTTP status alone (other `409` entity errors, e.g. an invalid CSR, are not quota errors).
    pub fn is_certificate_quota_conflict(&self) -> bool {
        if self.status != 409 || self.method != "POST" || self.path != "/v1/certificates" {
            return false;
        }
        self.errors.iter().any(|e| {
            let d = e.detail.to_ascii_lowercase();
            let code_ok = e.code.is_empty() || e.code.starts_with("ENTITY_ERROR");
            code_ok
                && ((d.contains("already have a current") && d.contains("certificate"))
                    || d.contains("maximum number of certificates")
                    || d.contains("certificate limit"))
        })
    }

    /// `POST /v1/buildUploads` (or related build upload call) rejected because App Store Connect
    /// has already closed the marketing version train (`CFBundleShortVersionString`).
    pub fn is_closed_train_conflict(&self) -> bool {
        if !matches!(self.status, 409 | 422) {
            return false;
        }
        if !self.path.contains("/buildUploads") && !self.path.contains("/builds") {
            return false;
        }
        if self.errors.iter().any(|e| {
            text_indicates_closed_train(&e.code)
                || text_indicates_closed_train(&e.title)
                || text_indicates_closed_train(&e.detail)
        }) {
            return true;
        }
        text_indicates_closed_train(&self.body)
    }

    pub fn first_code_and_detail(&self) -> String {
        self.errors
            .first()
            .map(|e| format!("{}: {}", e.code, e.detail))
            .unwrap_or_default()
    }
}

fn text_indicates_closed_train(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("closed train")
        || low.contains("train is closed")
        || low.contains("train has been closed")
        || low.contains("version has been closed")
        || low.contains("version train is closed")
        || low.contains("cannot upload builds for this version")
        || low.contains("cannot upload new builds for this version")
        || low.contains("no longer accepting builds")
        || low.contains("itms-90062")
        || low.contains("itms-90186")
        || (low.contains("redundant binary upload") && low.contains("short version"))
}

/// True when an App Store Connect upload or build-validation error indicates that the
/// `CFBundleShortVersionString` train is closed and requires a bumped marketing version.
pub fn is_closed_train_error(err: &anyhow::Error) -> bool {
    if let Some(api) = AscApiError::find(err)
        && api.is_closed_train_conflict()
    {
        return true;
    }
    let full = format!("{err:#}");
    text_indicates_closed_train(&full)
}

/// Increment the patch component of an Apple marketing version string (`CFBundleShortVersionString`).
///
/// Examples: `"1.0.2"` -> `Some("1.0.3")`, `"1.0"` -> `Some("1.0.1")`, `"2"` -> `Some("2.0.1")`.
/// Returns `None` for empty or non-numeric version strings.
pub fn bump_patch_marketing_version(short_version: &str) -> Option<String> {
    let trimmed = short_version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums: Vec<u64> = Vec::with_capacity(3);
    for p in &parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums.push(p.parse::<u64>().ok()?);
    }
    match nums.len() {
        1 => Some(format!("{}.0.1", nums[0])),
        2 => Some(format!("{}.{}.1", nums[0], nums[1])),
        3 => Some(format!(
            "{}.{}.{}",
            nums[0],
            nums[1],
            nums[2].checked_add(1)?
        )),
        _ => None,
    }
}

/// Actionable diagnostic hint appended when an App Store Connect version train is closed.
pub fn format_closed_train_hint(short_version: &str) -> String {
    match bump_patch_marketing_version(short_version) {
        Some(next) => format!(
            "App Store Connect closed version train '{short_version}' (suggested next: '{next}'). Bump MARKETING_VERSION / CFBundleShortVersionString to '{next}' in your project, or re-run with `--auto-bump-closed-train` to bump the uploaded IPA automatically."
        ),
        None => format!(
            "App Store Connect closed version train '{short_version}'. Bump MARKETING_VERSION / CFBundleShortVersionString in your project before uploading."
        ),
    }
}

impl std::fmt::Display for AscApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ASC {} {} failed ({}): {}",
            self.method, self.path, self.status_line, self.body
        )
    }
}

impl std::error::Error for AscApiError {}

/// True for `429` / `5xx` API errors and transport-level timeouts or connection failures.
pub fn is_transient_asc_error(err: &anyhow::Error) -> bool {
    if let Some(api) = AscApiError::find(err) {
        return api.is_transient();
    }
    err.chain().any(|e| {
        e.downcast_ref::<reqwest::Error>()
            .map(|r| r.is_timeout() || r.is_connect() || r.is_request() || r.is_body())
            .unwrap_or(false)
    })
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push_str("...");
        t
    }
}

/// Remove a URL's query and fragment (presigned upload URLs carry credentials there).
pub(crate) fn redact_url(url: &str) -> String {
    match url.find(['?', '#']) {
        Some(i) => format!("{}?<redacted>", &url[..i]),
        None => url.to_string(),
    }
}

/// Replace every query parameter value of `url` (8+ chars) that appears in `text`.
fn redact_query_values(text: &str, url: &str) -> String {
    let mut out = text.to_string();
    if let Some(q) = url.split_once('?').map(|(_, q)| q) {
        for kv in q.split('&') {
            if let Some((_, v)) = kv.split_once('=')
                && v.len() >= 8
            {
                out = out.replace(v, "<redacted>");
            }
        }
    }
    out
}

/// Redact the given bearer token and anything shaped like a JWT (`eyJ...x.y.z`).
pub(crate) fn redact_tokens(text: &str, jwt: &str) -> String {
    let mut s = if jwt.is_empty() {
        text.to_string()
    } else {
        text.replace(jwt, "<redacted-jwt>")
    };
    let mut out = String::with_capacity(s.len());
    while let Some(pos) = s.find("eyJ") {
        let tail = &s[pos..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
            .unwrap_or(tail.len());
        let token = &tail[..end];
        out.push_str(&s[..pos]);
        if token.matches('.').count() >= 2 {
            out.push_str("<redacted-jwt>");
        } else {
            out.push_str(token);
        }
        s = tail[end..].to_string();
    }
    out.push_str(&s);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path as AxumPath;
    use axum::routing::{get, patch, post};
    use axum::{Json, Router};
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use std::sync::Mutex;

    #[tokio::test]
    async fn end_to_end_mock_asc_parallel_chunk_upload() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::generate();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let p8_path = tmp.path().join("AuthKey_TESTKEY123.p8");
        fs::write(&p8_path, pem.as_bytes()).unwrap();

        let creds = AscCredentials {
            key_id: "TESTKEY123".into(),
            issuer_id: "00000000-0000-0000-0000-000000000001".into(),
            p8_path,
        };
        let jwt = creds.mint_jwt(300).unwrap();
        assert_eq!(jwt.split('.').count(), 3);
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (iat, exp) = (
            claims["iat"].as_u64().unwrap(),
            claims["exp"].as_u64().unwrap(),
        );
        assert!(iat + JWT_BACKDATE_SECS <= now + 1 && iat + JWT_BACKDATE_SECS + 5 >= now);
        assert_eq!(exp - iat, 300);
        let long: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(creds.mint_jwt(86_400).unwrap().split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            long["exp"].as_u64().unwrap() - long["iat"].as_u64().unwrap(),
            1200
        );

        #[derive(Default)]
        struct MockState {
            chunks: Mutex<Vec<Vec<u8>>>,
            committed_md5: Mutex<String>,
            base_url: Mutex<String>,
        }
        let state = Arc::new(MockState {
            chunks: Mutex::new(vec![Vec::new(); 4]),
            committed_md5: Mutex::new(String::new()),
            base_url: Mutex::new(String::new()),
        });

        let app = Router::new()
            .route(
                "/v1/apps",
                get(|| async {
                    Json(json!({
                        "data": [{"id": "6829166596", "attributes": {"bundleId": "com.example.app"}}]
                    }))
                }),
            )
            .route(
                "/v1/buildUploads",
                post(|| async { Json(json!({"data": {"id": "bu_123"}})) }),
            )
            .route(
                "/v1/buildUploadFiles",
                post({
                    let st = state.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        let base = st.base_url.lock().unwrap().clone();
                        let fname = req["data"]["attributes"]["fileName"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        let got_uti = req["data"]["attributes"]["uti"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        if fname.ends_with(".pkg") {
                            assert_eq!(got_uti, "com.apple.pkg");
                        } else {
                            assert_eq!(got_uti, "com.apple.ipa");
                        }
                        async move {
                            let sz = req["data"]["attributes"]["fileSize"].as_u64().unwrap();
                            let part = sz / 4;
                            let ops: Vec<serde_json::Value> = (0..4u64)
                                .map(|i| {
                                    let off = i * part;
                                    let len = if i == 3 { sz - off } else { part };
                                    json!({
                                        "method": "PUT",
                                        "url": format!("{base}/upload-part/{i}"),
                                        "offset": off,
                                        "length": len,
                                        "requestHeaders": [{"name": "x-part", "value": i.to_string()}]
                                    })
                                })
                                .collect();
                            Json(json!({
                                "data": {
                                    "id": "buf_456",
                                    "attributes": { "uploadOperations": ops }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/upload-part/{idx}",
                axum::routing::put({
                    let st = state.clone();
                    move |AxumPath(idx): AxumPath<usize>, body: Bytes| {
                        st.chunks.lock().unwrap()[idx] = body.to_vec();
                        async { "ok" }
                    }
                }),
            )
            .route(
                "/v1/buildUploadFiles/{id}",
                patch({
                    let st = state.clone();
                    move |AxumPath(_id): AxumPath<String>, Json(req): Json<serde_json::Value>| {
                        assert_eq!(req["data"]["attributes"]["uploaded"], json!(true));
                        let h = req["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        *st.committed_md5.lock().unwrap() = h;
                        async { Json(json!({"data": {"id": "buf_456"}})) }
                    }
                }),
            )
            .with_state(());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        *state.base_url.lock().unwrap() = format!("http://{addr}");
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.layer(axum::middleware::from_fn(crate::contract::enforce)),
            )
            .await
            .unwrap();
        });

        let payload: Vec<u8> = (0..10_000usize).map(|i| (i % 251) as u8).collect();
        let expected_md5 = hex::encode(Md5::digest(&payload));

        let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 8).unwrap();
        let prep = client
            .prepare_build_upload("com.example.app", "1.0", "202611171400", "IOS")
            .await
            .unwrap();
        assert_eq!(prep.app_id, "6829166596");
        assert_eq!(prep.build_upload_id, "bu_123");

        let receipt = client
            .upload_ipa_bytes(&prep, "App.ipa", Bytes::from(payload.clone()), None, None)
            .await
            .unwrap();
        assert_eq!(receipt.chunks_uploaded, 4);
        assert_eq!(receipt.bytes_uploaded, payload.len() as u64);

        let reassembled: Vec<u8> = state
            .chunks
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .copied()
            .collect();
        assert_eq!(reassembled, payload);
        assert_eq!(*state.committed_md5.lock().unwrap(), expected_md5);

        // Also verify macOS `.pkg` upload sets `"uti": "com.apple.pkg"`
        let pkg_receipt = client
            .upload_ipa_bytes(&prep, "MacApp.pkg", Bytes::from(payload), None, None)
            .await
            .unwrap();
        assert_eq!(pkg_receipt.chunks_uploaded, 4);
    }

    #[tokio::test]
    async fn end_to_end_auto_provisioning_mints_csr_cert_devices_and_profile_with_0600_cache() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use plist::{Dictionary, Value};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
        use xcloom_sign::der_cms::{
            build_x500_name_cn, build_x509_certificate_der, extract_x509_meta,
            verify_pkcs10_csr_der, CodeSignPrivateKey,
        };
        use xcloom_sign::SigningMaterial;

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("prov-cache");
        let p8_key = SigningKey::generate();
        let p8_path = tmp.path().join("AuthKey_PROVKEY1.p8");
        fs::write(
            &p8_path,
            p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();

        let creds = AscCredentials {
            key_id: "PROVKEY1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000002".into(),
            p8_path,
        };

        struct ProvMock {
            api_hits: AtomicUsize,
            ca_key: CodeSignPrivateKey,
            minted_cert_der: Mutex<Vec<u8>>,
            registered_udids: Mutex<Vec<String>>,
            registered_bundle_ids: Mutex<Vec<String>>,
        }
        let mock = Arc::new(ProvMock {
            api_hits: AtomicUsize::new(0),
            ca_key: CodeSignPrivateKey::test_fixture_rsa_2048(1),
            minted_cert_der: Mutex::new(Vec::new()),
            registered_udids: Mutex::new(Vec::new()),
            registered_bundle_ids: Mutex::new(Vec::new()),
        });

        let app = Router::new()
            .route(
                "/v1/certificates",
                get({
                    let m = mock.clone();
                    move || {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let der = m.minted_cert_der.lock().unwrap().clone();
                        async move {
                            if der.is_empty() {
                                Json(json!({ "data": [] }))
                            } else {
                                Json(json!({
                                    "data": [{
                                        "id": "CERT_777",
                                        "attributes": {
                                            "certificateType": "IOS_DEVELOPMENT",
                                            "displayName": "XCLoom Dev",
                                            "serialNumber": "777",
                                            "certificateContent": B64_STD.encode(&der),
                                        }
                                    }]
                                }))
                            }
                        }
                    }
                })
                .post({
                    let m = mock.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let csr_b64 = req["data"]["attributes"]["csrContent"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let csr_der = B64_STD.decode(csr_b64).unwrap();
                        // Cryptographically verify the RFC 2986 PKCS#10 CSR generated by `xcloom-asc`!
                        let spki_tlv = verify_pkcs10_csr_der(&csr_der)
                            .expect("CSR sent to ASC must have a valid cryptographic self-signature!");

                        let wwdr_meta = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                        let subj = build_x500_name_cn("Apple Development: XCLoom Test", "US");
                        let cert_der = build_x509_certificate_der(
                            0x777,
                            &wwdr_meta.subject_tlv,
                            &subj,
                            &spki_tlv,
                            &m.ca_key,
                            false,
                        )
                        .unwrap();
                        *m.minted_cert_der.lock().unwrap() = cert_der.clone();
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "CERT_777",
                                    "type": "certificates",
                                    "attributes": {
                                        "certificateType": req["data"]["attributes"]["certificateType"],
                                        "displayName": "Apple Development: XCLoom Test",
                                        "serialNumber": "0777",
                                        "certificateContent": B64_STD.encode(&cert_der),
                                    }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/v1/devices",
                get({
                    let m = mock.clone();
                    move || {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let udids = m.registered_udids.lock().unwrap().clone();
                        async move {
                            let items: Vec<serde_json::Value> = udids
                                .iter()
                                .enumerate()
                                .map(|(i, u)| {
                                    json!({
                                        "id": format!("DEV_{i}"),
                                        "attributes": {
                                            "name": "Test Phone",
                                            "udid": u,
                                            "platform": "IOS",
                                            "deviceClass": "IPHONE",
                                            "status": "ENABLED",
                                        }
                                    })
                                })
                                .collect();
                            Json(json!({ "data": items }))
                        }
                    }
                })
                .post({
                    let m = mock.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let udid = req["data"]["attributes"]["udid"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let mut list = m.registered_udids.lock().unwrap();
                        let idx = list.len();
                        list.push(udid.clone());
                        async move {
                            Json(json!({
                                "data": {
                                    "id": format!("DEV_{idx}"),
                                    "attributes": {
                                        "name": req["data"]["attributes"]["name"],
                                        "udid": udid,
                                        "platform": "IOS",
                                        "deviceClass": "IPHONE",
                                        "status": "ENABLED",
                                    }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/v1/bundleIds",
                get({
                    let m = mock.clone();
                    move || {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let bids = m.registered_bundle_ids.lock().unwrap().clone();
                        async move {
                            let items: Vec<serde_json::Value> = bids
                                .iter()
                                .enumerate()
                                .map(|(i, b)| {
                                    json!({
                                        "id": format!("BID_{i}"),
                                        "attributes": {
                                            "identifier": b,
                                            "name": "Example App",
                                            "platform": "IOS",
                                            "seedId": "TEAMABC123",
                                        }
                                    })
                                })
                                .collect();
                            Json(json!({ "data": items }))
                        }
                    }
                })
                .post({
                    let m = mock.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let bid = req["data"]["attributes"]["identifier"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let mut list = m.registered_bundle_ids.lock().unwrap();
                        let idx = list.len();
                        list.push(bid.clone());
                        async move {
                            Json(json!({
                                "data": {
                                    "id": format!("BID_{idx}"),
                                    "attributes": {
                                        "identifier": bid,
                                        "name": req["data"]["attributes"]["name"],
                                        "platform": "IOS",
                                        "seedId": "TEAMABC123",
                                    }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/v1/profiles",
                get({
                    let m = mock.clone();
                    move || {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        async { Json(json!({ "data": [] })) }
                    }
                })
                .post({
                    let m = mock.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        m.api_hits.fetch_add(1, Ordering::SeqCst);
                        let cert_der = m.minted_cert_der.lock().unwrap().clone();
                        let udids = m.registered_udids.lock().unwrap().clone();
                        let bid_id = req["data"]["relationships"]["bundleId"]["data"]["id"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let idx: usize = bid_id.strip_prefix("BID_").unwrap().parse().unwrap();
                        let bid_str = m.registered_bundle_ids.lock().unwrap()[idx].clone();

                        // Synthesize a valid CMS-like `.mobileprovision` wrapping the XML plist
                        let mut ent = Dictionary::new();
                        ent.insert(
                            "application-identifier".into(),
                            Value::String(format!("TEAMABC123.{bid_str}")),
                        );
                        ent.insert(
                            "com.apple.developer.team-identifier".into(),
                            Value::String("TEAMABC123".into()),
                        );
                        ent.insert("get-task-allow".into(), Value::Boolean(true));

                        let mut pl = Dictionary::new();
                        pl.insert("UUID".into(), Value::String(format!("uuid-{idx}")));
                        pl.insert(
                            "TeamIdentifier".into(),
                            Value::Array(vec![Value::String("TEAMABC123".into())]),
                        );
                        pl.insert("Entitlements".into(), Value::Dictionary(ent));
                        pl.insert(
                            "DeveloperCertificates".into(),
                            Value::Array(vec![Value::Data(cert_der)]),
                        );
                        pl.insert(
                            "ProvisionedDevices".into(),
                            Value::Array(udids.into_iter().map(Value::String).collect()),
                        );
                        pl.insert(
                            "ExpirationDate".into(),
                            Value::Date(plist::Date::from(
                                SystemTime::now() + Duration::from_secs(86_400 * 300),
                            )),
                        );
                        let mut xml = Vec::new();
                        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                        let cms_wrap = xcloom_test_support::cms_signed_data(&xml);

                        async move {
                            Json(json!({
                                "data": {
                                    "id": format!("PROF_{idx}"),
                                    "attributes": {
                                        "name": req["data"]["attributes"]["name"],
                                        "uuid": format!("uuid-{idx}"),
                                        "profileType": req["data"]["attributes"]["profileType"],
                                        "profileState": "ACTIVE",
                                        "profileContent": B64_STD.encode(&cms_wrap),
                                    }
                                }
                            }))
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.layer(axum::middleware::from_fn(crate::contract::enforce)),
            )
            .await
            .unwrap();
        });

        let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
        let prov_req = ProvisionRequest {
            bundle_ids: vec!["com.example.demo".into(), "com.example.demo.widget".into()],
            profile_type: AscProfileType::IosAppDevelopment,
            certificate_type: None,
            team_id: None,
            register_devices: vec![("00008130-0011223344556677".into(), "QA Test Device".into())],
            cache_dir: Some(cache_dir.clone()),
            p12_password: "test-p12-pw".into(),
            force_refresh: false,
        };

        let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let assets = client
            .ensure_signing_assets_with_mint_key(
                &ProvisionOptions::from_request(prov_req.clone()),
                Some(&mint_key),
            )
            .await
            .unwrap();
        assert!(!assets.cache_hit);
        assert_eq!(assets.team_id, "TEAMABC123");
        assert_eq!(assets.profiles_by_bundle_id.len(), 2);
        assert!(assets.cert_path.is_file());
        assert!(assets.p12_path.is_file());
        assert!(assets.primary_profile_path.is_file());
        // The private key lives only inside the password-protected `.p12`.
        assert!(
            assets.key_path.as_os_str().is_empty(),
            "{:?}",
            assets.key_path
        );
        let team_dir = assets.p12_path.parent().unwrap();
        let plaintext_keys: Vec<_> = fs::read_dir(team_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".key.pem"))
            .collect();
        assert!(plaintext_keys.is_empty(), "{plaintext_keys:?}");
        assert!(assets
            .load_signing_material(None)
            .is_ok_and(|m| m.is_apple_issued()));

        // The cache `.p12` uses its own generated password (never the requested one), so the
        // store loads without user input; it unlocks and completes the Apple WWDR chain.
        let pw_path = assets
            .p12_password_path
            .as_ref()
            .expect("cache p12 password file");
        let store_pw = fs::read_to_string(pw_path).unwrap();
        assert_ne!(store_pw.trim(), "test-p12-pw");
        let mat = SigningMaterial::from_p12_file(&assets.p12_path, store_pw.trim(), None).unwrap();
        assert!(mat.is_apple_issued());

        // Verify `0600` file permissions on Unix!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [
                &assets.cert_path,
                &assets.p12_path,
                &assets.primary_profile_path,
            ] {
                let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "{} must have 0600 permissions, got {:o}",
                    p.display(),
                    mode
                );
            }
        }

        // Second call MUST be an instant local cache hit with 0 additional HTTP requests!
        let hits_before = mock.api_hits.load(Ordering::SeqCst);
        let assets2 = client.ensure_signing_assets(&prov_req).await.unwrap();
        assert!(assets2.cache_hit);
        assert_eq!(mock.api_hits.load(Ordering::SeqCst), hits_before);
    }

    #[tokio::test]
    async fn end_to_end_testflight_wait_whats_new_and_beta_groups() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let p8_key = SigningKey::generate();
        let p8_path = tmp.path().join("AuthKey_TFKEY1.p8");
        fs::write(
            &p8_path,
            p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let creds = AscCredentials {
            key_id: "TFKEY1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000003".into(),
            p8_path,
        };

        struct TfState {
            polls: AtomicUsize,
            whats_new: Mutex<Option<String>>,
            assigned_groups: Mutex<Vec<String>>,
        }
        let st = Arc::new(TfState {
            polls: AtomicUsize::new(0),
            whats_new: Mutex::new(None),
            assigned_groups: Mutex::new(Vec::new()),
        });

        let app = Router::new()
            .route(
                "/v1/apps",
                get(|| async {
                    Json(json!({
                        "data": [{"id": "99887766", "attributes": {"bundleId": "com.example.tfapp"}}]
                    }))
                }),
            )
            .route(
                "/v1/buildUploads/{id}",
                get({
                    let s = st.clone();
                    move |AxumPath(id): AxumPath<String>| {
                        let n = s.polls.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if n == 0 {
                                Json(json!({
                                    "data": {
                                        "id": id,
                                        "attributes": {
                                            "cfBundleShortVersionString": "2.0",
                                            "cfBundleVersion": "200",
                                            "state": { "state": "PROCESSING" }
                                        }
                                    }
                                }))
                            } else {
                                Json(json!({
                                    "data": {
                                        "id": id,
                                        "attributes": {
                                            "cfBundleShortVersionString": "2.0",
                                            "cfBundleVersion": "200",
                                            "state": { "state": "COMPLETE" }
                                        },
                                        "relationships": {
                                            "build": { "data": { "type": "builds", "id": "BLD_200" } }
                                        }
                                    }
                                }))
                            }
                        }
                    }
                }),
            )
            .route(
                "/v1/builds/{id}",
                get({
                    let s = st.clone();
                    move |AxumPath(id): AxumPath<String>| {
                        let n = s.polls.fetch_add(1, Ordering::SeqCst);
                        async move {
                            let pstate = if n < 3 { "PROCESSING" } else { "VALID" };
                            Json(json!({
                                "data": {
                                    "id": id,
                                    "attributes": {
                                        "version": "200",
                                        "processingState": pstate,
                                    }
                                }
                            }))
                        }
                    }
                })
                .patch(|AxumPath(id): AxumPath<String>, Json(_body): Json<serde_json::Value>| async move {
                    Json(json!({ "data": { "id": id } }))
                }),
            )
            .route(
                "/v1/betaBuildLocalizations",
                get({
                    let s = st.clone();
                    move || {
                        let cur = s.whats_new.lock().unwrap().clone();
                        async move {
                            if let Some(txt) = cur {
                                Json(json!({
                                    "data": [{
                                        "id": "LOC_1",
                                        "attributes": { "locale": "en-US", "whatsNew": txt }
                                    }]
                                }))
                            } else {
                                Json(json!({ "data": [] }))
                            }
                        }
                    }
                })
                .post({
                    let s = st.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        let wn = req["data"]["attributes"]["whatsNew"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        *s.whats_new.lock().unwrap() = Some(wn);
                        async { Json(json!({ "data": { "id": "LOC_1" } })) }
                    }
                }),
            )
            .route(
                "/v1/betaBuildLocalizations/{id}",
                patch({
                    let s = st.clone();
                    move |AxumPath(id): AxumPath<String>, Json(req): Json<serde_json::Value>| {
                        let wn = req["data"]["attributes"]["whatsNew"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        *s.whats_new.lock().unwrap() = Some(wn);
                        async move { Json(json!({ "data": { "id": id } })) }
                    }
                }),
            )
            .route(
                "/v1/betaGroups",
                get(|| async {
                    Json(json!({
                        "data": [
                            {"id": "BG_INT", "attributes": {"name": "Core Team", "isInternalGroup": true}},
                            {"id": "BG_EXT", "attributes": {"name": "Public Beta", "isInternalGroup": false}}
                        ]
                    }))
                }),
            )
            .route(
                "/v1/betaGroups/{id}/relationships/builds",
                post({
                    let s = st.clone();
                    move |AxumPath(id): AxumPath<String>, Json(req): Json<serde_json::Value>| {
                        assert_eq!(req["data"][0]["id"], json!("BLD_200"));
                        s.assigned_groups.lock().unwrap().push(id);
                        async { axum::http::StatusCode::NO_CONTENT }
                    }
                }),
            )
            .route(
                "/v1/betaAppReviewSubmissions",
                post(|| async { Json(json!({ "data": { "id": "BARS_1" } })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.layer(axum::middleware::from_fn(crate::contract::enforce)),
            )
            .await
            .unwrap();
        });

        let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
        let summary = client
            .complete_testflight_post_upload(
                &WaitForBuildOptions {
                    build_upload_id: Some("bu_789".into()),
                    app_id_or_bundle_id: Some("com.example.tfapp".into()),
                    short_version: Some("2.0".into()),
                    build_version: Some("200".into()),
                    timeout: Duration::from_secs(5),
                    poll_interval: Duration::from_millis(10),
                },
                Some("Initial release notes"),
                "en-US",
                &["Core Team,Public Beta".to_string()],
                // Explicit opt-in to both declarations (the pre-fix code made them implicitly).
                &TestFlightReleaseOptions {
                    uses_non_exempt_encryption: Some(false),
                    submit_beta_review: true,
                },
            )
            .await
            .unwrap();

        assert_eq!(summary.uses_non_exempt_encryption, Some(false));
        assert_eq!(summary.beta_review_submission_id.as_deref(), Some("BARS_1"));
        assert_eq!(summary.build.build_id, "BLD_200");
        assert_eq!(summary.build.processing_state, "VALID");
        assert_eq!(summary.localization_id.as_deref(), Some("LOC_1"));
        assert_eq!(summary.assigned_beta_groups.len(), 2);
        assert_eq!(
            *st.assigned_groups.lock().unwrap(),
            vec!["BG_INT".to_string(), "BG_EXT".to_string()]
        );

        // Verify idempotent PATCH path when `whatsNew` already exists!
        let loc2 = client
            .set_build_whats_new("BLD_200", "en-US", "Updated release notes")
            .await
            .unwrap();
        assert_eq!(loc2, "LOC_1");
        assert_eq!(
            st.whats_new.lock().unwrap().as_deref(),
            Some("Updated release notes")
        );
    }

    #[tokio::test]
    async fn spki_public_key_reuse_across_fresh_cache_skips_csr_mint() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use plist::{Dictionary, Value};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
        use xcloom_sign::der_cms::{
            build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, CodeSignPrivateKey,
        };

        let tmp = tempfile::tempdir().unwrap();
        let fresh_cache = tmp.path().join("fresh-cache");
        let p8_key = SigningKey::generate();
        let p8_path = tmp.path().join("AuthKey_SPKI1.p8");
        fs::write(
            &p8_path,
            p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let creds = AscCredentials {
            key_id: "SPKI1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000011".into(),
            p8_path,
        };

        // Pre-existing keypair from Machine A, with its certificate already active on ASC
        let ca_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
        let existing_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let existing_spki = existing_key.public_key_spki_der().unwrap();
        let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
        let subj = build_x500_name_cn("Apple Distribution: Shared Team", "US");
        let existing_cert_der = build_x509_certificate_der(
            0x9001,
            &wwdr.subject_tlv,
            &subj,
            &existing_spki,
            &ca_key,
            false,
        )
        .unwrap();
        assert_eq!(
            spki_sha256_of_private_key(&existing_key).unwrap(),
            spki_sha256_of_cert_der(&existing_cert_der).unwrap()
        );

        // Fresh Machine B ONLY has `machine_a_signing.key.pem` (zero `.cer`, zero `manifest.json`!)
        let standalone_key_path = tmp.path().join("machine_a_signing.key.pem");
        fs::write(&standalone_key_path, existing_key.to_pkcs8_pem().unwrap()).unwrap();

        let post_cert_calls = Arc::new(AtomicUsize::new(0));
        let cert_der_srv = existing_cert_der.clone();

        let app = Router::new()
            .route(
                "/v1/certificates",
                get({
                    let c_der = cert_der_srv.clone();
                    move || {
                        let b64 = B64_STD.encode(&c_der);
                        async move {
                            Json(json!({
                                "data": [{
                                    "id": "CERT_EXISTING_SPKI",
                                    "attributes": {
                                        "certificateType": "IOS_DISTRIBUTION",
                                        "displayName": "Apple Distribution: Shared Team",
                                        "serialNumber": "9001",
                                        "expirationDate": "2028-05-01T00:00:00.000+0000",
                                        "certificateContent": b64,
                                    }
                                }]
                            }))
                        }
                    }
                })
                .post({
                    let cnt = post_cert_calls.clone();
                    move || {
                        cnt.fetch_add(1, Ordering::SeqCst);
                        async {
                            (
                                axum::http::StatusCode::CONFLICT,
                                Json(json!({ "errors": [{ "code": "MAX_CERTIFICATES" }] })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v1/bundleIds",
                get(|| async {
                    Json(json!({
                        "data": [{
                            "id": "BID_SPKI",
                            "attributes": {
                                "identifier": "com.example.spkiapp",
                                "name": "SPKI App",
                                "platform": "IOS",
                                "seedId": "TEAMSPKI01",
                            }
                        }]
                    }))
                }),
            )
            .route(
                "/v1/profiles",
                get(|| async { Json(json!({ "data": [] })) }).post({
                    let c_der = existing_cert_der.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        assert_eq!(
                            req["data"]["relationships"]["certificates"]["data"][0]["id"],
                            json!("CERT_EXISTING_SPKI")
                        );
                        let mut ent = Dictionary::new();
                        ent.insert(
                            "application-identifier".into(),
                            Value::String("TEAMSPKI01.com.example.spkiapp".into()),
                        );
                        ent.insert("get-task-allow".into(), Value::Boolean(false));
                        ent.insert("beta-reports-active".into(), Value::Boolean(true));

                        let mut pl = Dictionary::new();
                        pl.insert("UUID".into(), Value::String("uuid-spki-1".into()));
                        pl.insert(
                            "TeamIdentifier".into(),
                            Value::Array(vec![Value::String("TEAMSPKI01".into())]),
                        );
                        pl.insert("Entitlements".into(), Value::Dictionary(ent));
                        pl.insert(
                            "DeveloperCertificates".into(),
                            Value::Array(vec![Value::Data(c_der.clone())]),
                        );
                        pl.insert(
                            "ExpirationDate".into(),
                            Value::Date(plist::Date::from(
                                SystemTime::now() + Duration::from_secs(86_400 * 180),
                            )),
                        );
                        let mut xml = Vec::new();
                        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                        let cms = xcloom_test_support::cms_signed_data(&xml);
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "PROF_SPKI_1",
                                    "attributes": {
                                        "name": "XCLoom IOS_APP_STORE com.example.spkiapp",
                                        "uuid": "uuid-spki-1",
                                        "profileType": "IOS_APP_STORE",
                                        "profileState": "ACTIVE",
                                        "profileContent": B64_STD.encode(&cms),
                                    }
                                }
                            }))
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.layer(axum::middleware::from_fn(crate::contract::enforce)),
            )
            .await
            .unwrap();
        });

        let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
        let assets = client
            .ensure_signing_assets_with_options(&ProvisionOptions {
                request: ProvisionRequest {
                    bundle_ids: vec!["com.example.spkiapp".into()],
                    profile_type: AscProfileType::IosAppStore,
                    certificate_type: None,
                    team_id: None,
                    register_devices: Vec::new(),
                    cache_dir: Some(fresh_cache.clone()),
                    p12_password: "spki-pw".into(),
                    force_refresh: false,
                },
                candidate_key_paths: vec![standalone_key_path],
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(
            post_cert_calls.load(Ordering::SeqCst),
            0,
            "SPKI match MUST reuse existing ASC cert without calling POST /v1/certificates"
        );
        assert!(assets.reused_existing_cert);
        assert_eq!(assets.certificate_id, "CERT_EXISTING_SPKI");
        assert!(assets.cert_path.is_file());
        assert!(assets.p12_path.is_file());
        assert!(assets.primary_profile_path.is_file());
    }

    #[tokio::test]
    async fn http_409_cert_quota_conflict_formats_active_table_and_revoke_expired_cleans_up() {
        use axum::routing::delete;
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use plist::{Dictionary, Value};
        use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
        use xcloom_sign::der_cms::{
            build_x500_name_cn, build_x509_certificate_der, extract_x509_meta,
            verify_pkcs10_csr_der, CodeSignPrivateKey,
        };

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("quota-cache");
        let p8_key = SigningKey::generate();
        let p8_path = tmp.path().join("AuthKey_QUOTA1.p8");
        fs::write(
            &p8_path,
            p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let creds = AscCredentials {
            key_id: "QUOTA1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000012".into(),
            p8_path,
        };

        #[derive(Clone)]
        struct SlotCert {
            id: String,
            cert_type: String,
            display_name: String,
            serial: String,
            expires: String,
            der: Vec<u8>,
        }

        let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
        let slots = Arc::new(Mutex::new(vec![
            SlotCert {
                id: "CERT_ACT_1".into(),
                cert_type: "IOS_DISTRIBUTION".into(),
                display_name: "Apple Distribution: Primary CI".into(),
                serial: "AA0011".into(),
                expires: "2028-01-15T00:00:00Z".into(),
                der: Vec::new(),
            },
            SlotCert {
                id: "CERT_EXPIRED_OLD".into(),
                cert_type: "IOS_DISTRIBUTION".into(),
                display_name: "Apple Distribution: Legacy Build Mac".into(),
                serial: "DEAD99".into(),
                expires: "2022-06-01T00:00:00.000+0000".into(),
                der: Vec::new(),
            },
            SlotCert {
                id: "CERT_ACT_2".into(),
                cert_type: "DISTRIBUTION".into(),
                display_name: "Apple Distribution: Backup Signer".into(),
                serial: "BB0022".into(),
                expires: "2028-09-01T00:00:00Z".into(),
                der: Vec::new(),
            },
        ]));
        let deleted_ids = Arc::new(Mutex::new(Vec::<String>::new()));

        let app = Router::new()
            .route(
                "/v1/certificates",
                get({
                    let sl = slots.clone();
                    move || {
                        let list = sl.lock().unwrap().clone();
                        async move {
                            let items: Vec<serde_json::Value> = list
                                .into_iter()
                                .map(|c| {
                                    json!({
                                        "id": c.id,
                                        "attributes": {
                                            "certificateType": c.cert_type,
                                            "displayName": c.display_name,
                                            "serialNumber": c.serial,
                                            "expirationDate": c.expires,
                                            "certificateContent": if c.der.is_empty() { String::new() } else { B64_STD.encode(&c.der) },
                                        }
                                    })
                                })
                                .collect();
                            Json(json!({ "data": items }))
                        }
                    }
                })
                .post({
                    let sl = slots.clone();
                    let ca = ca_key.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        let mut list = sl.lock().unwrap();
                        if list.len() >= 3 {
                            return async {
                                (
                                    axum::http::StatusCode::CONFLICT,
                                    Json(json!({
                                        "errors": [{
                                            "status": "409",
                                            "code": "ENTITY_ERROR.RELATIONSHIP.INVALID",
                                            "detail": "You already have a current Distribution certificate or a pending certificate request."
                                        }]
                                    })),
                                )
                            }
                            .left_future();
                        }
                        let csr_b64 = req["data"]["attributes"]["csrContent"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let spki =
                            verify_pkcs10_csr_der(&B64_STD.decode(csr_b64).unwrap()).unwrap();
                        let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                        let subj = build_x500_name_cn("Apple Distribution: Fresh Minted", "US");
                        let cert_der = build_x509_certificate_der(
                            0x4444,
                            &wwdr.subject_tlv,
                            &subj,
                            &spki,
                            &ca,
                            false,
                        )
                        .unwrap();
                        list.push(SlotCert {
                            id: "CERT_FRESH_4".into(),
                            cert_type: "IOS_DISTRIBUTION".into(),
                            display_name: "Apple Distribution: Fresh Minted".into(),
                            serial: "4444".into(),
                            expires: "2028-11-17T00:00:00Z".into(),
                            der: cert_der.clone(),
                        });
                        async move {
                            (
                                axum::http::StatusCode::CREATED,
                                Json(json!({
                                    "data": {
                                        "id": "CERT_FRESH_4",
                                        "attributes": {
                                            "certificateType": "IOS_DISTRIBUTION",
                                            "displayName": "Apple Distribution: Fresh Minted",
                                            "serialNumber": "4444",
                                            "expirationDate": "2028-11-17T00:00:00Z",
                                            "certificateContent": B64_STD.encode(&cert_der),
                                        }
                                    }
                                })),
                            )
                        }
                        .right_future()
                    }
                }),
            )
            .route(
                "/v1/certificates/{id}",
                delete({
                    let sl = slots.clone();
                    let del = deleted_ids.clone();
                    move |AxumPath(id): AxumPath<String>| {
                        sl.lock().unwrap().retain(|c| c.id != id);
                        del.lock().unwrap().push(id);
                        async { axum::http::StatusCode::NO_CONTENT }
                    }
                }),
            )
            .route(
                "/v1/bundleIds",
                get(|| async {
                    Json(json!({
                        "data": [{
                            "id": "BID_Q",
                            "attributes": {
                                "identifier": "com.example.quotaapp",
                                "name": "Quota App",
                                "platform": "IOS",
                                "seedId": "TEAMQUOTA1",
                            }
                        }]
                    }))
                }),
            )
            .route(
                "/v1/profiles",
                get(|| async { Json(json!({ "data": [] })) }).post({
                    let sl = slots.clone();
                    move || {
                        let cert_der = sl
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|c| c.id == "CERT_FRESH_4")
                            .unwrap()
                            .der
                            .clone();
                        let mut ent = Dictionary::new();
                        ent.insert(
                            "application-identifier".into(),
                            Value::String("TEAMQUOTA1.com.example.quotaapp".into()),
                        );
                        ent.insert("get-task-allow".into(), Value::Boolean(false));
                        ent.insert("beta-reports-active".into(), Value::Boolean(true));
                        let mut pl = Dictionary::new();
                        pl.insert("UUID".into(), Value::String("uuid-quota-4".into()));
                        pl.insert(
                            "TeamIdentifier".into(),
                            Value::Array(vec![Value::String("TEAMQUOTA1".into())]),
                        );
                        pl.insert("Entitlements".into(), Value::Dictionary(ent));
                        pl.insert(
                            "DeveloperCertificates".into(),
                            Value::Array(vec![Value::Data(cert_der)]),
                        );
                        pl.insert(
                            "ExpirationDate".into(),
                            Value::Date(plist::Date::from(
                                SystemTime::now() + Duration::from_secs(86_400 * 180),
                            )),
                        );
                        let mut xml = Vec::new();
                        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                        let cms = xcloom_test_support::cms_signed_data(&xml);
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "PROF_QUOTA_4",
                                    "attributes": {
                                        "name": "XCLoom IOS_APP_STORE com.example.quotaapp",
                                        "uuid": "uuid-quota-4",
                                        "profileType": "IOS_APP_STORE",
                                        "profileState": "ACTIVE",
                                        "profileContent": B64_STD.encode(&cms),
                                    }
                                }
                            }))
                        }
                    }
                }),
            );

        use futures_util::FutureExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.layer(axum::middleware::from_fn(crate::contract::enforce)),
            )
            .await
            .unwrap();
        });

        let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
        let base_req = ProvisionRequest {
            bundle_ids: vec!["com.example.quotaapp".into()],
            profile_type: AscProfileType::IosAppStore,
            certificate_type: None,
            team_id: None,
            register_devices: Vec::new(),
            cache_dir: Some(cache_dir.clone()),
            p12_password: "quota-pw".into(),
            force_refresh: false,
        };

        let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        // 1) `revoke_expired: false` MUST NOT delete anything and MUST surface the crystal-clear active cert table!
        let err = client
            .ensure_signing_assets_with_mint_key(
                &ProvisionOptions {
                    request: base_req.clone(),
                    revoke_expired: false,
                    ..Default::default()
                },
                Some(&mint_key),
            )
            .await
            .expect_err("expected actionable 409 error when revoke_expired is false");
        let err_txt = format!("{err:#}");
        assert!(err_txt.contains("409 Conflict"), "got: {err_txt}");
        assert!(err_txt.contains("CERT_ACT_1"), "got: {err_txt}");
        assert!(err_txt.contains("AA0011"), "got: {err_txt}");
        assert!(err_txt.contains("CERT_EXPIRED_OLD"), "got: {err_txt}");
        assert!(err_txt.contains("[EXPIRED]"), "got: {err_txt}");
        assert!(deleted_ids.lock().unwrap().is_empty());

        // 2) `revoke_expired: true` revokes `CERT_EXPIRED_OLD` via DELETE and succeeds on retry!
        let assets = client
            .ensure_signing_assets_with_mint_key(
                &ProvisionOptions {
                    request: base_req,
                    revoke_expired: true,
                    ..Default::default()
                },
                Some(&mint_key),
            )
            .await
            .unwrap();
        assert_eq!(assets.certificate_id, "CERT_FRESH_4");
        assert_eq!(
            assets.revoked_certificate_ids,
            vec!["CERT_EXPIRED_OLD".to_string()]
        );
        assert_eq!(
            *deleted_ids.lock().unwrap(),
            vec!["CERT_EXPIRED_OLD".to_string()]
        );
    }

    #[tokio::test]
    async fn entitlements_plist_syncs_missing_asc_bundle_id_capabilities_idempotently() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use plist::{Dictionary, Value};
        use std::collections::BTreeMap;
        use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
        use xcloom_sign::der_cms::{
            build_x500_name_cn, build_x509_certificate_der, extract_x509_meta,
            verify_pkcs10_csr_der, CodeSignPrivateKey,
        };

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cap-cache");
        let p8_key = SigningKey::generate();
        let p8_path = tmp.path().join("AuthKey_CAP1.p8");
        fs::write(
            &p8_path,
            p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let creds = AscCredentials {
            key_id: "CAP1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000013".into(),
            p8_path,
        };

        let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
        let minted_der = Arc::new(Mutex::new(Vec::<u8>::new()));
        // Pre-seed `PUSH_NOTIFICATIONS` as already enabled; the other 6 capabilities must be POSTed!
        let enabled_caps = Arc::new(Mutex::new(vec!["PUSH_NOTIFICATIONS".to_string()]));
        let posted_caps = Arc::new(Mutex::new(Vec::<String>::new()));

        let app = Router::new()
            .route(
                "/v1/certificates",
                get(|| async { Json(json!({ "data": [] })) }).post({
                    let ca = ca_key.clone();
                    let md = minted_der.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        let csr_b64 = req["data"]["attributes"]["csrContent"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let spki =
                            verify_pkcs10_csr_der(&B64_STD.decode(csr_b64).unwrap()).unwrap();
                        let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                        let subj = build_x500_name_cn("Apple Distribution: Cap Test", "US");
                        let cert_der = build_x509_certificate_der(
                            0x5555,
                            &wwdr.subject_tlv,
                            &subj,
                            &spki,
                            &ca,
                            false,
                        )
                        .unwrap();
                        *md.lock().unwrap() = cert_der.clone();
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "CERT_CAP_5",
                                    "attributes": {
                                        "certificateType": "IOS_DISTRIBUTION",
                                        "displayName": "Apple Distribution: Cap Test",
                                        "serialNumber": "5555",
                                        "certificateContent": B64_STD.encode(&cert_der),
                                    }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/v1/bundleIds",
                get(|| async {
                    Json(json!({
                        "data": [{
                            "id": "BID_CAP_0",
                            "attributes": {
                                "identifier": "com.example.capapp",
                                "name": "Cap App",
                                "platform": "IOS",
                                "seedId": "TEAMCAP001",
                            }
                        }]
                    }))
                }),
            )
            .route(
                "/v1/bundleIds/{id}/bundleIdCapabilities",
                get({
                    let ec = enabled_caps.clone();
                    move |AxumPath(id): AxumPath<String>| {
                        assert_eq!(id, "BID_CAP_0");
                        let cur = ec.lock().unwrap().clone();
                        async move {
                            let items: Vec<serde_json::Value> = cur
                                .iter()
                                .enumerate()
                                .map(|(i, c)| {
                                    json!({
                                        "id": format!("CAP_{i}"),
                                        "type": "bundleIdCapabilities",
                                        "attributes": { "capabilityType": c }
                                    })
                                })
                                .collect();
                            Json(json!({ "data": items }))
                        }
                    }
                }),
            )
            .route(
                "/v1/bundleIdCapabilities",
                post({
                    let ec = enabled_caps.clone();
                    let pc = posted_caps.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        assert_eq!(
                            req["data"]["relationships"]["bundleId"]["data"]["id"],
                            json!("BID_CAP_0")
                        );
                        let cap = req["data"]["attributes"]["capabilityType"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        ec.lock().unwrap().push(cap.clone());
                        pc.lock().unwrap().push(cap.clone());
                        async move {
                            Json(json!({
                                "data": {
                                    "id": format!("CAP_NEW_{cap}"),
                                    "type": "bundleIdCapabilities",
                                    "attributes": { "capabilityType": cap }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/v1/profiles",
                get(|| async { Json(json!({ "data": [] })) }).post({
                    let md = minted_der.clone();
                    move || {
                        let cert_der = md.lock().unwrap().clone();
                        let mut ent = Dictionary::new();
                        ent.insert(
                            "application-identifier".into(),
                            Value::String("TEAMCAP001.com.example.capapp".into()),
                        );
                        ent.insert("aps-environment".into(), Value::String("production".into()));
                        ent.insert(
                            "com.apple.security.application-groups".into(),
                            Value::Array(vec![Value::String("group.com.example.capapp".into())]),
                        );
                        ent.insert(
                            "com.apple.developer.associated-domains".into(),
                            Value::Array(vec![Value::String("applinks:example.com".into())]),
                        );
                        ent.insert(
                            "com.apple.developer.applesignin".into(),
                            Value::Array(vec![Value::String("Default".into())]),
                        );
                        ent.insert(
                            "com.apple.developer.icloud-services".into(),
                            Value::Array(vec![Value::String("CloudKit".into())]),
                        );
                        ent.insert(
                            "com.apple.developer.in-app-payments".into(),
                            Value::Array(vec![Value::String("merchant.com.example".into())]),
                        );
                        ent.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));
                        ent.insert("get-task-allow".into(), Value::Boolean(false));
                        ent.insert("beta-reports-active".into(), Value::Boolean(true));

                        let mut pl = Dictionary::new();
                        pl.insert("UUID".into(), Value::String("uuid-cap-5".into()));
                        pl.insert(
                            "TeamIdentifier".into(),
                            Value::Array(vec![Value::String("TEAMCAP001".into())]),
                        );
                        pl.insert("Entitlements".into(), Value::Dictionary(ent));
                        pl.insert(
                            "DeveloperCertificates".into(),
                            Value::Array(vec![Value::Data(cert_der)]),
                        );
                        pl.insert(
                            "ExpirationDate".into(),
                            Value::Date(plist::Date::from(
                                SystemTime::now() + Duration::from_secs(86_400 * 180),
                            )),
                        );
                        let mut xml = Vec::new();
                        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                        let cms = xcloom_test_support::cms_signed_data(&xml);
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "PROF_CAP_5",
                                    "attributes": {
                                        "name": "XCLoom IOS_APP_STORE com.example.capapp",
                                        "uuid": "uuid-cap-5",
                                        "profileType": "IOS_APP_STORE",
                                        "profileState": "ACTIVE",
                                        "profileContent": B64_STD.encode(&cms),
                                    }
                                }
                            }))
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.layer(axum::middleware::from_fn(crate::contract::enforce)),
            )
            .await
            .unwrap();
        });

        // Write a real `.entitlements` XML plist file containing all 7 capability families
        let mut app_ent = Dictionary::new();
        app_ent.insert(
            "aps-environment".into(),
            Value::String("development".into()),
        );
        app_ent.insert(
            "com.apple.security.application-groups".into(),
            Value::Array(vec![Value::String("group.com.example.capapp".into())]),
        );
        app_ent.insert(
            "com.apple.developer.associated-domains".into(),
            Value::Array(vec![Value::String("applinks:example.com".into())]),
        );
        app_ent.insert(
            "com.apple.developer.applesignin".into(),
            Value::Array(vec![Value::String("Default".into())]),
        );
        app_ent.insert(
            "com.apple.developer.icloud-services".into(),
            Value::Array(vec![Value::String("CloudKit".into())]),
        );
        app_ent.insert(
            "com.apple.developer.in-app-payments".into(),
            Value::Array(vec![Value::String("merchant.com.example".into())]),
        );
        app_ent.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));

        let ent_file = tmp.path().join("CapApp.entitlements");
        let mut ent_xml = Vec::new();
        Value::Dictionary(app_ent.clone())
            .to_writer_xml(&mut ent_xml)
            .unwrap();
        fs::write(&ent_file, &ent_xml).unwrap();

        let mut ent_paths = BTreeMap::new();
        ent_paths.insert("com.example.capapp".to_string(), ent_file);

        let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
        let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let assets = client
            .ensure_signing_assets_with_mint_key(
                &ProvisionOptions {
                    request: ProvisionRequest {
                        bundle_ids: vec!["com.example.capapp".into()],
                        profile_type: AscProfileType::IosAppStore,
                        certificate_type: None,
                        team_id: None,
                        register_devices: Vec::new(),
                        cache_dir: Some(cache_dir),
                        p12_password: "cap-pw".into(),
                        force_refresh: false,
                    },
                    entitlements_paths: ent_paths,
                    ..Default::default()
                },
                Some(&mint_key),
            )
            .await
            .unwrap();

        // Sign in with Apple is the documented `CapabilityType` value `APPLE_ID_AUTH`.
        let expected_synced = vec![
            "APPLE_ID_AUTH".to_string(),
            "APPLE_PAY".to_string(),
            "APP_GROUPS".to_string(),
            "ASSOCIATED_DOMAINS".to_string(),
            "HEALTHKIT".to_string(),
            "ICLOUD".to_string(),
        ];
        assert_eq!(
            *posted_caps.lock().unwrap(),
            expected_synced,
            "must POST only the 6 missing capabilities and skip already-enabled PUSH_NOTIFICATIONS"
        );
        assert_eq!(
            assets
                .synced_capabilities_by_bundle_id
                .get("com.example.capapp"),
            Some(&expected_synced)
        );
    }

    #[test]
    fn closed_train_detection_and_patch_version_bump() {
        let closed = AscApiError {
            method: "POST".into(),
            path: "/v1/buildUploads".into(),
            status: 409,
            status_line: "409 Conflict".into(),
            errors: vec![AscApiErrorItem {
                status: "409".into(),
                code: "STATE_ERROR.ENTITY_STATE_INVALID".into(),
                title: "The version train is closed".into(),
                detail:
                    "You cannot upload builds to a version train that is already closed for 1.0.2"
                        .into(),
            }],
            body: String::new(),
        };
        assert!(closed.is_closed_train_conflict());
        let wrapped = anyhow::Error::new(closed).context("creating buildUpload");
        assert!(is_closed_train_error(&wrapped));

        let non_closed = AscApiError {
            method: "POST".into(),
            path: "/v1/buildUploads".into(),
            status: 409,
            status_line: "409 Conflict".into(),
            errors: vec![AscApiErrorItem {
                status: "409".into(),
                code: "ENTITY_ERROR.ATTRIBUTE.INVALID".into(),
                title: "Invalid bundle version".into(),
                detail: "Duplicate build number 42".into(),
            }],
            body: String::new(),
        };
        assert!(!non_closed.is_closed_train_conflict());

        assert_eq!(
            bump_patch_marketing_version("1.0.2").as_deref(),
            Some("1.0.3")
        );
        assert_eq!(
            bump_patch_marketing_version("1.2").as_deref(),
            Some("1.2.1")
        );
        assert_eq!(bump_patch_marketing_version("2").as_deref(), Some("2.0.1"));
        assert!(bump_patch_marketing_version("1.0.beta").is_none());

        let hint = format_closed_train_hint("1.0.2");
        assert!(hint.contains("1.0.3"));
        assert!(hint.contains("--auto-bump-closed-train"));
    }
}
