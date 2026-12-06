//! Over-the-air (OTA) `.dev` companion app packaging, CMS re-signing, and HTTPS/206 delivery.

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use bytes::Bytes;
use clap::Args;
use futures_util::stream::Stream;
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use xcloom_core::config::env_var_compat;
use xcloom_core::edge_tunnel::CloudflaredTunnelHandle;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_pack::ota::{
    check_device_installability, generate_ota_manifest_plist, itms_services_url_problem,
    ota_router, percent_encode_url_param, prepare_side_by_side_app, signing_leaf_certificate,
    EntitlementsPolicy, InstallabilityReport, OtaArtifact, OtaServeState, SideBySideOptions,
};
use xcloom_pack::unpack_ipa_confined_with_limits;
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_sign::SigningMaterial;

const MAX_OTA_IPA_UNPACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_OTA_SINGLE_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_OTA_ARCHIVE_ENTRIES: usize = 32_768;
/// IPAs larger than 64 MiB use R2 multipart upload to stay under Cloudflare's 100 MB request-body cap.
pub(crate) const OTA_MULTIPART_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const OTA_MULTIPART_PART_BYTES: u64 = 64 * 1024 * 1024;
const OTA_UPLOAD_TOKEN_HEADER: &str = "x-xcloom-upload-token";
const MAX_OTA_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Args, Clone)]
pub struct OtaArgs {
    #[arg(help = "Target .ipa, .app, or .xcarchive path")]
    pub target: PathBuf,
    #[arg(
        long = "side-by-side",
        help = "Clone into an idempotent co-installable `.dev` companion app (`dev-` URL schemes + icon badge)"
    )]
    pub side_by_side: bool,
    #[arg(
        long = "bundle-id-suffix",
        default_value = ".dev",
        help = "Suffix appended to the bundle ID of the companion app (only used with --side-by-side)"
    )]
    pub bundle_id_suffix: String,
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "DEV",
        help = "Overlay pill badge onto app icons (`--badge` or `--badge DEV`; enabled by default with `--side-by-side`)"
    )]
    pub badge: Option<String>,
    #[arg(long = "no-badge", help = "Disable icon badge overlay")]
    pub no_badge: bool,
    #[arg(
        long,
        default_value = "local",
        num_args = 0..=1,
        default_missing_value = "cloudflare",
        help = "Distribution transport: local | cloudflare | relay (bare `--tunnel` selects `cloudflare`)"
    )]
    pub tunnel: String,
    #[arg(
        long = "relay-url",
        help = "Cloudflare Worker / HTTPS edge relay URL for `--tunnel relay`"
    )]
    pub relay_url: Option<String>,
    #[arg(
        long = "relay-token",
        help = "Optional bearer upload token for `--tunnel relay` (defaults to XCLOOM_OTA_UPLOAD_TOKEN / OTA_UPLOAD_TOKEN)"
    )]
    pub relay_token: Option<String>,
    #[arg(
        long,
        default_value_t = 0,
        help = "Local HTTP listen port (0 = ephemeral port)"
    )]
    pub port: u16,
    #[arg(
        long,
        help = "Optional PKCS#12 (.p12) keystore for in-memory CMS re-signing"
    )]
    pub p12: Option<PathBuf>,
    #[arg(
        long = "p12-password-env",
        default_value = "XCLOOM_P12_PASSWORD",
        help = "Name of the environment variable that holds the --p12 password"
    )]
    pub p12_password_env: String,
    #[arg(long, help = "Optional X.509 signing certificate PEM/DER")]
    pub cert: Option<PathBuf>,
    #[arg(long, help = "Optional private key PEM/DER")]
    pub key: Option<PathBuf>,
    #[arg(long, help = "Optional intermediate CA certificate chain PEM/DER")]
    pub chain: Option<PathBuf>,
    #[arg(
        long,
        help = "Development or Ad Hoc .mobileprovision for the main app (must list the device UDID)"
    )]
    pub profile: Option<PathBuf>,
    #[arg(
        long = "extension-profile",
        value_name = "PROFILE",
        help = "Profile for an extension / Watch app (repeatable); each nested bundle gets the most specific profile covering its rewritten bundle ID"
    )]
    pub extension_profile: Vec<PathBuf>,
    #[arg(
        long = "entitlements",
        default_value = "verify",
        value_parser = ["verify", "rewrite", "strip"],
        help = "Keychain / App Group / iCloud / KVS / Associated Domains entitlements: verify (keep; must be granted by the profile), rewrite (append the bundle-id suffix; drop associated domains), strip (remove)"
    )]
    pub entitlements: String,
    #[arg(
        long = "url-scheme-include",
        value_name = "SCHEME",
        help = "Prefix this URL scheme even if it looks like a third-party SDK callback (repeatable)"
    )]
    pub url_scheme_include: Vec<String>,
    #[arg(
        long = "url-scheme-exclude",
        value_name = "SCHEME",
        help = "Never prefix this URL scheme (repeatable)"
    )]
    pub url_scheme_exclude: Vec<String>,
    #[arg(
        long = "adhoc-inspect",
        help = "Inspection only: allow ad-hoc signing, missing profiles and non-HTTPS URLs; the result is reported as not installable on a device"
    )]
    pub adhoc_inspect: bool,
    #[arg(
        long = "team-id",
        default_value = "",
        hide_default_value = true,
        help = "Apple Developer Team ID written into the re-signed companion app"
    )]
    pub team_id: String,
    #[arg(
        long,
        help = "Exit automatically only after the final byte of the IPA download finishes streaming"
    )]
    pub once: bool,
    #[arg(
        long = "dry-run",
        help = "Prepare `.dev` IPA & validate OTA manifest without blocking"
    )]
    pub dry_run: bool,
    #[arg(long, help = "Print the install link and file details as JSON")]
    pub json: bool,
}

/// Programmatic, clap-free options for OTA `.dev` preparation, signing, and delivery.
///
/// Built with `OtaOptions::from(&OtaArgs)` for CLI runs, deserialized from MCP `xcloom_ota`
/// arguments (same field names, same defaults), or built directly by callers such as
/// `xcloom preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OtaOptions {
    pub target: PathBuf,
    pub side_by_side: bool,
    pub bundle_id_suffix: String,
    /// Badge text; MCP also accepts `true` (`DEV`) and `false` (none).
    #[serde(deserialize_with = "badge_from_json")]
    pub badge: Option<String>,
    pub no_badge: bool,
    /// `local`, `cloudflare`, or `relay`; MCP also accepts `true` (`cloudflare`) / `false`.
    #[serde(deserialize_with = "tunnel_from_json")]
    pub tunnel: String,
    pub relay_url: Option<String>,
    pub relay_token: Option<String>,
    pub port: u16,
    pub p12: Option<PathBuf>,
    pub p12_password_env: String,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub chain: Option<PathBuf>,
    pub profile: Option<PathBuf>,
    #[serde(alias = "extension_profiles", deserialize_with = "one_or_many")]
    pub extension_profile: Vec<PathBuf>,
    pub entitlements: String,
    #[serde(deserialize_with = "one_or_many")]
    pub url_scheme_include: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    pub url_scheme_exclude: Vec<String>,
    pub adhoc_inspect: bool,
    pub team_id: String,
    pub once: bool,
    pub dry_run: bool,
    pub json: bool,
}

impl Default for OtaOptions {
    fn default() -> Self {
        Self {
            target: PathBuf::new(),
            side_by_side: false,
            bundle_id_suffix: ".dev".to_string(),
            badge: None,
            no_badge: false,
            tunnel: "local".to_string(),
            relay_url: None,
            relay_token: None,
            port: 0,
            p12: None,
            p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
            cert: None,
            key: None,
            chain: None,
            profile: None,
            extension_profile: Vec::new(),
            entitlements: "verify".to_string(),
            url_scheme_include: Vec::new(),
            url_scheme_exclude: Vec::new(),
            adhoc_inspect: false,
            team_id: String::new(),
            once: false,
            dry_run: false,
            json: false,
        }
    }
}

fn badge_from_json<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Bool(false) => Some("false".to_string()),
        Value::Bool(true) => Some("DEV".to_string()),
        Value::String(s) => Some(s),
        Value::Null => None,
        other => {
            return Err(serde::de::Error::custom(format!(
                "`badge` must be a string or boolean, got {other}"
            )))
        }
    })
}

/// Accept either one value or a list (`"a"` or `["a", "b"]`); blank strings are dropped.
fn one_or_many<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let items = match Value::deserialize(d)? {
        Value::Null => Vec::new(),
        Value::Array(items) => items,
        one => vec![one],
    };
    items
        .into_iter()
        .filter(|v| v.as_str().is_none_or(|s| !s.trim().is_empty()))
        .map(|v| serde_json::from_value(v).map_err(serde::de::Error::custom))
        .collect()
}

fn tunnel_from_json<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Bool(true) => "cloudflare".to_string(),
        Value::Bool(false) | Value::Null => "local".to_string(),
        Value::String(s) if s.trim().is_empty() => "local".to_string(),
        Value::String(s) => s,
        other => {
            return Err(serde::de::Error::custom(format!(
                "`tunnel` must be local, cloudflare, relay, or a boolean, got {other}"
            )))
        }
    })
}

impl OtaOptions {
    /// Treat empty strings from JSON callers as "not given".
    fn without_empty_values(mut self) -> Self {
        fn none_if_empty_path(p: &mut Option<PathBuf>) {
            if p.as_ref().is_some_and(|v| v.as_os_str().is_empty()) {
                *p = None;
            }
        }
        fn none_if_empty(s: &mut Option<String>) {
            if s.as_deref().is_some_and(|v| v.trim().is_empty()) {
                *s = None;
            }
        }
        for p in [
            &mut self.p12,
            &mut self.cert,
            &mut self.key,
            &mut self.chain,
            &mut self.profile,
        ] {
            none_if_empty_path(p);
        }
        none_if_empty(&mut self.relay_url);
        none_if_empty(&mut self.relay_token);
        self.extension_profile.retain(|p| !p.as_os_str().is_empty());
        if self.entitlements.trim().is_empty() {
            self.entitlements = "verify".to_string();
        }
        if self.p12_password_env.trim().is_empty() {
            self.p12_password_env = "XCLOOM_P12_PASSWORD".to_string();
        }
        self
    }
}

/// MCP `xcloom_ota` `action: "stop"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct OtaStopOptions {
    pub token: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtaAction {
    #[default]
    Serve,
    Stop,
    Preview,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct OtaMcpRequest {
    action: OtaAction,
}

impl From<&OtaArgs> for OtaOptions {
    fn from(args: &OtaArgs) -> Self {
        Self {
            target: args.target.clone(),
            side_by_side: args.side_by_side,
            bundle_id_suffix: args.bundle_id_suffix.clone(),
            badge: args.badge.clone(),
            no_badge: args.no_badge,
            tunnel: args.tunnel.clone(),
            relay_url: args.relay_url.clone(),
            relay_token: args.relay_token.clone(),
            port: args.port,
            p12: args.p12.clone(),
            p12_password_env: args.p12_password_env.clone(),
            cert: args.cert.clone(),
            key: args.key.clone(),
            chain: args.chain.clone(),
            profile: args.profile.clone(),
            extension_profile: args.extension_profile.clone(),
            entitlements: args.entitlements.clone(),
            url_scheme_include: args.url_scheme_include.clone(),
            url_scheme_exclude: args.url_scheme_exclude.clone(),
            adhoc_inspect: args.adhoc_inspect,
            team_id: args.team_id.clone(),
            once: args.once,
            dry_run: args.dry_run,
            json: args.json,
        }
    }
}

pub(crate) fn no_redirect_http_client(timeout: Duration) -> Result<Client> {
    if timeout == Duration::from_secs(10) {
        static CLIENT_10S: std::sync::OnceLock<std::result::Result<Client, String>> =
            std::sync::OnceLock::new();
        let res = CLIENT_10S.get_or_init(|| {
            xcloom_core::http_client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .tcp_nodelay(true)
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| e.to_string())
        });
        return match res {
            Ok(c) => Ok(c.clone()),
            Err(msg) => bail!("building no-redirect HTTP client: {msg}"),
        };
    }
    xcloom_core::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .context("building no-redirect HTTP client")
}

/// Read at most `limit` bytes of a response body and decode it as JSON; larger bodies fail
/// instead of growing memory without bound.
pub(crate) async fn read_json_capped<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    limit: usize,
    what: &str,
) -> Result<T> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        bail!("{what} response is larger than {limit} bytes");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading {what} response"))?
    {
        if body.len() + chunk.len() > limit {
            bail!("{what} response is larger than {limit} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).with_context(|| format!("decoding {what} response"))
}

/// Read at most `limit` bytes of an HTTP error response body as lossy UTF-8 text so an oversized
/// error body from a misbehaving server cannot exhaust memory.
pub(crate) async fn read_error_text_capped(mut resp: reqwest::Response, limit: usize) -> String {
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = limit.saturating_sub(body.len());
        if room == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() >= limit {
            break;
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Request timeout for uploading `bytes`: one minute plus the transfer time at 256 KiB/s,
/// capped at two hours, so large IPAs on slow uplinks are not cut off at a fixed limit.
pub(crate) fn upload_timeout_for(bytes: u64) -> Duration {
    const MIN_UPLOAD_RATE: u64 = 256 * 1024;
    (Duration::from_secs(60) + Duration::from_secs(bytes / MIN_UPLOAD_RATE))
        .min(Duration::from_secs(2 * 60 * 60))
}

/// Request body that streams `path` from disk in 256 KiB reads (the file is never held in
/// memory), with its length for `Content-Length`.
pub(crate) async fn file_upload_body(path: &Path) -> Result<(reqwest::Body, u64)> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("opening '{}' for upload", path.display()))?;
    let len = file.metadata().await?.len();
    let stream = futures_util::stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 256 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    Ok((reqwest::Body::wrap_stream(stream), len))
}

/// `PUT` one file to `url` as a streamed body with an explicit `Content-Length`.
pub(crate) async fn put_file_streaming(
    url: &str,
    path: &Path,
    content_type: &str,
    bearer: Option<&str>,
) -> Result<reqwest::Response> {
    let (body, len) = file_upload_body(path).await?;
    let http = no_redirect_http_client(upload_timeout_for(len))?;
    let mut req = http
        .put(url)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len)
        .body(body);
    if let Some(tok) = bearer {
        req = req.bearer_auth(tok);
    }
    req.send()
        .await
        .with_context(|| format!("uploading {} ({len} bytes) to {url}", path.display()))
}

/// Build a no-redirect HTTP client that relies on per-request `.timeout(...)` overrides so one
/// connection pool can be reused across multipart init, parts, complete, and abort requests.
fn no_redirect_http_client_pooled() -> Result<Client> {
    xcloom_core::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(10))
        .build()
        .context("building pooled no-redirect HTTP client")
}

/// Request body that streams `[offset, offset + len)` of an already-opened `source_file` handle
/// in 256 KiB reads (never buffering a 64 MiB part in memory). Cloning the open handle keeps all
/// parts pinned to the original inode across atomic renames, and verifying the inode length before
/// streaming catches in-place truncation or growth immediately.
async fn file_slice_upload_body(
    source_file: &std::fs::File,
    offset: u64,
    len: u64,
    expected_total_bytes: u64,
) -> Result<reqwest::Body> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let cloned = source_file
        .try_clone()
        .context("cloning open IPA file handle for multipart upload")?;
    let mut file = tokio::fs::File::from_std(cloned);
    let current_len = file
        .metadata()
        .await
        .context("checking IPA file size before multipart part upload")?
        .len();
    if current_len != expected_total_bytes {
        bail!(
            "IPA file size changed mid-upload (expected {expected_total_bytes} bytes, now {current_len} bytes)"
        );
    }
    file.seek(std::io::SeekFrom::Start(offset))
        .await
        .with_context(|| format!("seeking IPA file handle to byte offset {offset}"))?;
    let limited = file.take(len);
    let stream =
        futures_util::stream::unfold((limited, len), |(mut reader, remaining)| async move {
            if remaining == 0 {
                return None;
            }
            let chunk_cap = (256 * 1024usize).min(remaining as usize);
            let mut buf = vec![0u8; chunk_cap];
            match reader.read(&mut buf).await {
                Ok(0) => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("file truncated mid-upload ({remaining} bytes remaining)"),
                    )),
                    (reader, 0),
                )),
                Ok(n) => {
                    buf.truncate(n);
                    let next_rem = remaining.saturating_sub(n as u64);
                    Some((
                        Ok::<Bytes, std::io::Error>(Bytes::from(buf)),
                        (reader, next_rem),
                    ))
                }
                Err(e) => Some((Err(e), (reader, 0))),
            }
        });
    Ok(reqwest::Body::wrap_stream(stream))
}

/// Replace any occurrences of the OTA capability token or multipart upload token with placeholders.
pub(crate) fn redact_ota_secrets(
    text: &str,
    cap_token: &str,
    upload_token: Option<&str>,
) -> String {
    let mut out = if cap_token.is_empty() {
        text.to_string()
    } else {
        text.replace(cap_token, "<capability>")
    };
    if let Some(tok) = upload_token.filter(|t| !t.is_empty()) {
        out = out.replace(tok, "<upload-token>");
    }
    out
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after_open = lower[start..].find('>')? + start + 1;
    let end = lower[after_open..].find("</title>")? + after_open;
    let raw = html.get(after_open..end)?;
    let compact = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        None
    } else {
        Some(compact.chars().take(120).collect())
    }
}

/// Collapse raw HTML error pages (such as a proxy 413/502 page) into a clean single-line message.
pub(crate) fn summarize_relay_error_body(
    status: u16,
    content_type: Option<&str>,
    raw_body: &str,
) -> String {
    let trimmed = raw_body.trim();
    let lower_ct = content_type.unwrap_or("").to_ascii_lowercase();
    let lower_prefix: String = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    let looks_html = lower_ct.contains("text/html")
        || lower_prefix.starts_with("<!doctype html")
        || lower_prefix.starts_with("<html")
        || lower_prefix.starts_with("<head")
        || lower_prefix.starts_with("<title");
    if looks_html {
        let title = extract_html_title(trimmed);
        return match (status, title) {
            (413, Some(t)) => format!(
                "proxy rejected request body as too large ({t}); ensure the relay supports multipart OTA uploads"
            ),
            (413, None) => {
                "proxy rejected request body as too large; ensure the relay supports multipart OTA uploads"
                    .to_string()
            }
            (_, Some(t)) => format!("upstream proxy returned an HTML error page ({t})"),
            (_, None) => "upstream proxy returned an HTML error page".to_string(),
        };
    }
    trimmed.to_string()
}

async fn relay_http_status_error(
    action: String,
    resp: reqwest::Response,
    cap_token: &str,
    upload_token: Option<&str>,
) -> anyhow::Error {
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let raw = read_error_text_capped(resp, 4096).await;
    let summarized = summarize_relay_error_body(status, content_type.as_deref(), &raw);
    let body = redact_ota_secrets(&summarized, cap_token, upload_token);
    let shown_action = redact_ota_secrets(&action, cap_token, upload_token);
    anyhow::Error::new(xcloom_core::edge_tunnel::RelayHttpStatus {
        action: shown_action,
        status,
        body,
    })
}

#[derive(Debug, Deserialize)]
struct OtaMultipartInitResponse {
    upload_id: String,
    upload_token: String,
    part_size: u64,
    part_count: u64,
}

#[derive(Debug, Deserialize)]
struct OtaMultipartPartResponse {
    etag: String,
}

#[derive(Debug, Serialize)]
struct OtaMultipartCompletedPart {
    part_number: u64,
    etag: String,
}

pub(crate) struct OtaSinglePutAsset<'a> {
    pub(crate) asset_name: &'a str,
    pub(crate) content_type: &'a str,
    pub(crate) file: &'a Path,
    pub(crate) ttl_secs: Option<u64>,
    pub(crate) pair_claim_id: Option<&'a str>,
}

/// Upload a single OTA asset using single-PUT (`PUT /v1/ota/bundles/:cap/:asset`).
pub(crate) async fn upload_ota_asset_single_put(
    relay_base_url: &str,
    cap_token: &str,
    bearer: Option<&str>,
    asset: &OtaSinglePutAsset<'_>,
) -> Result<()> {
    let asset_name = asset.asset_name;
    let mut put_url = format!("{relay_base_url}/v1/ota/bundles/{cap_token}/{asset_name}");
    let mut sep = '?';
    if let Some(ttl) = asset.ttl_secs {
        put_url.push_str(&format!("{sep}ttl={ttl}"));
        sep = '&';
    }
    if asset_name == "manifest.plist"
        && let Some(claim_id) = asset.pair_claim_id
    {
        put_url.push_str(&format!(
            "{sep}pair_claim={}",
            percent_encode_url_param(claim_id)
        ));
    }
    let shown_url = redact_ota_secrets(&put_url, cap_token, None);
    let resp = put_file_streaming(&put_url, asset.file, asset.content_type, bearer)
        .await
        .map_err(|e| {
            anyhow!(
                "uploading OTA {asset_name} to {shown_url}: {}",
                redact_ota_secrets(&format!("{e:#}"), cap_token, None)
            )
        })?;
    if !resp.status().is_success() {
        return Err(relay_http_status_error(
            format!("relay OTA upload PUT {shown_url}"),
            resp,
            cap_token,
            None,
        )
        .await);
    }
    Ok(())
}

/// Upload `app.ipa` to the relay, automatically switching to R2 multipart upload when
/// `file_len > multipart_threshold_bytes` (with clean fallback to single-PUT on 404/405).
pub(crate) async fn upload_ota_ipa_to_relay_with_limits(
    relay_base_url: &str,
    cap_token: &str,
    bearer: Option<&str>,
    ipa_path: &Path,
    ttl_secs: Option<u64>,
    multipart_threshold_bytes: u64,
    multipart_part_bytes: u64,
) -> Result<()> {
    // Open the IPA once so all multipart parts read from the same inode across atomic renames.
    let source_file = std::fs::File::open(ipa_path)
        .with_context(|| format!("opening '{}' for upload", ipa_path.display()))?;
    let total_bytes = source_file
        .metadata()
        .with_context(|| format!("reading metadata for '{}'", ipa_path.display()))?
        .len();
    if total_bytes <= multipart_threshold_bytes || multipart_part_bytes == 0 {
        drop(source_file);
        return upload_ota_asset_single_put(
            relay_base_url,
            cap_token,
            bearer,
            &OtaSinglePutAsset {
                asset_name: "app.ipa",
                content_type: "application/octet-stream",
                file: ipa_path,
                ttl_secs,
                pair_claim_id: None,
            },
        )
        .await;
    }

    let init_url = format!("{relay_base_url}/v1/ota/bundles/{cap_token}/app.ipa/multipart");
    let shown_init_url = redact_ota_secrets(&init_url, cap_token, None);
    let mut init_payload = json!({
        "total_bytes": total_bytes,
        "part_size": multipart_part_bytes,
    });
    if let Some(ttl) = ttl_secs {
        init_payload["ttl"] = json!(ttl);
    }

    // Reuse one connection-pooled HTTP client across init, parts, complete, and abort.
    let http = no_redirect_http_client_pooled()?;
    let mut init_req = http
        .post(&init_url)
        .timeout(Duration::from_secs(30))
        .json(&init_payload);
    if let Some(tok) = bearer {
        init_req = init_req.bearer_auth(tok);
    }
    let init_resp = init_req.send().await.map_err(|e| {
        anyhow!(
            "initializing OTA multipart upload at {shown_init_url}: {}",
            redact_ota_secrets(&format!("{e:#}"), cap_token, None)
        )
    })?;

    if matches!(
        init_resp.status(),
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
    ) {
        drop(source_file);
        return upload_ota_asset_single_put(
            relay_base_url,
            cap_token,
            bearer,
            &OtaSinglePutAsset {
                asset_name: "app.ipa",
                content_type: "application/octet-stream",
                file: ipa_path,
                ttl_secs,
                pair_claim_id: None,
            },
        )
        .await;
    }
    if !init_resp.status().is_success() {
        return Err(relay_http_status_error(
            format!("relay OTA multipart init POST {shown_init_url}"),
            init_resp,
            cap_token,
            None,
        )
        .await);
    }

    let init: OtaMultipartInitResponse = read_json_capped(
        init_resp,
        MAX_OTA_CONTROL_RESPONSE_BYTES,
        "OTA multipart init",
    )
    .await
    .map_err(|e| anyhow!("{}", redact_ota_secrets(&format!("{e:#}"), cap_token, None)))?;
    if init.upload_id.trim().is_empty()
        || init.upload_token.trim().is_empty()
        || init.part_size == 0
    {
        bail!("relay OTA multipart init returned incomplete session metadata");
    }
    let expected_parts = total_bytes.div_ceil(init.part_size);
    if init.part_count == 0 || init.part_count != expected_parts || init.part_count > 10_000 {
        bail!(
            "relay OTA multipart init returned inconsistent part_count {} (expected {expected_parts})",
            init.part_count
        );
    }

    let encoded_upload_id = percent_encode_url_param(&init.upload_id);
    let upload_tok = init.upload_token.as_str();

    let upload_res: Result<()> = async {
        let mut completed_parts = Vec::with_capacity(init.part_count as usize);
        for part_number in 1..=init.part_count {
            let offset = (part_number - 1) * init.part_size;
            let part_len = (total_bytes - offset).min(init.part_size);
            let part_url = format!(
                "{relay_base_url}/v1/ota/bundles/{cap_token}/app.ipa/multipart/{encoded_upload_id}/parts/{part_number}"
            );
            let shown_part_url = redact_ota_secrets(&part_url, cap_token, Some(upload_tok));
            let body = file_slice_upload_body(&source_file, offset, part_len, total_bytes).await?;
            let resp = http
                .put(&part_url)
                .timeout(upload_timeout_for(part_len))
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, part_len)
                .header(OTA_UPLOAD_TOKEN_HEADER, upload_tok)
                .body(body)
                .send()
                .await
                .map_err(|e| {
                    anyhow!(
                        "uploading OTA multipart part {part_number}/{} ({part_len} bytes) to {shown_part_url}: {}",
                        init.part_count,
                        redact_ota_secrets(&format!("{e:#}"), cap_token, Some(upload_tok))
                    )
                })?;
            if !resp.status().is_success() {
                return Err(relay_http_status_error(
                    format!("relay OTA multipart part {part_number} PUT {shown_part_url}"),
                    resp,
                    cap_token,
                    Some(upload_tok),
                )
                .await);
            }
            let part_res: OtaMultipartPartResponse = read_json_capped(
                resp,
                MAX_OTA_CONTROL_RESPONSE_BYTES,
                "OTA multipart part upload",
            )
            .await
            .map_err(|e| {
                anyhow!(
                    "{}",
                    redact_ota_secrets(&format!("{e:#}"), cap_token, Some(upload_tok))
                )
            })?;
            if part_res.etag.trim().is_empty() {
                bail!("relay OTA multipart part {part_number} returned empty etag");
            }
            completed_parts.push(OtaMultipartCompletedPart {
                part_number,
                etag: part_res.etag,
            });
        }

        let complete_url = format!(
            "{relay_base_url}/v1/ota/bundles/{cap_token}/app.ipa/multipart/{encoded_upload_id}/complete"
        );
        let shown_complete_url = redact_ota_secrets(&complete_url, cap_token, Some(upload_tok));
        let complete_resp = http
            .post(&complete_url)
            .timeout(Duration::from_secs(30))
            .header(OTA_UPLOAD_TOKEN_HEADER, upload_tok)
            .json(&json!({ "parts": completed_parts }))
            .send()
            .await
            .map_err(|e| {
                anyhow!(
                    "completing OTA multipart upload at {shown_complete_url}: {}",
                    redact_ota_secrets(&format!("{e:#}"), cap_token, Some(upload_tok))
                )
            })?;
        if !complete_resp.status().is_success() {
            return Err(relay_http_status_error(
                format!("relay OTA multipart complete POST {shown_complete_url}"),
                complete_resp,
                cap_token,
                Some(upload_tok),
            )
            .await);
        }
        Ok(())
    }
    .await;

    if upload_res.is_err() {
        let abort_url = format!(
            "{relay_base_url}/v1/ota/bundles/{cap_token}/app.ipa/multipart/{encoded_upload_id}"
        );
        let shown_abort_url = redact_ota_secrets(&abort_url, cap_token, Some(upload_tok));
        match http
            .delete(&abort_url)
            .timeout(Duration::from_secs(10))
            .header(OTA_UPLOAD_TOKEN_HEADER, upload_tok)
            .send()
            .await
        {
            Ok(resp) if !resp.status().is_success() => {
                eprintln!(
                    "warning: failed to abort OTA multipart upload at {shown_abort_url} (HTTP {})",
                    resp.status().as_u16()
                );
            }
            Ok(_) => {}
            Err(abort_err) => {
                eprintln!(
                    "warning: failed to abort OTA multipart upload at {shown_abort_url}: {}",
                    redact_ota_secrets(&format!("{abort_err:#}"), cap_token, Some(upload_tok))
                );
            }
        }
    }

    upload_res
}

/// Upload `app.ipa` (single-PUT `<= 64 MiB`, R2 multipart `> 64 MiB`) and `manifest.plist`
/// (single-PUT) to a relay. Shared by `xcloom ota` and `xcloom preview`.
pub(crate) async fn upload_ota_bundle_assets_to_relay(
    relay_base_url: &str,
    cap_token: &str,
    bearer: Option<&str>,
    ipa_path: &Path,
    manifest_xml: &[u8],
    ttl_secs: Option<u64>,
    pair_claim_id: Option<&str>,
) -> Result<()> {
    // Relay server renders `/ota/:cap/install` directly with strict CSP and rejects HTML uploads.
    // The IPA streams from disk (chunked via multipart above 64 MiB); manifest.plist is tiny.
    let manifest_tmp = tempfile::NamedTempFile::new().context("staging manifest for upload")?;
    fs::write(manifest_tmp.path(), manifest_xml)?;
    upload_ota_ipa_to_relay_with_limits(
        relay_base_url,
        cap_token,
        bearer,
        ipa_path,
        ttl_secs,
        OTA_MULTIPART_THRESHOLD_BYTES,
        OTA_MULTIPART_PART_BYTES,
    )
    .await?;
    upload_ota_asset_single_put(
        relay_base_url,
        cap_token,
        bearer,
        &OtaSinglePutAsset {
            asset_name: "manifest.plist",
            content_type: "application/xml",
            file: manifest_tmp.path(),
            ttl_secs,
            pair_claim_id,
        },
    )
    .await?;
    Ok(())
}

pub(crate) fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub(crate) fn find_app_info_plist(app_dir: &Path) -> Option<PathBuf> {
    let ios = app_dir.join("Info.plist");
    if ios.is_file() {
        return Some(ios);
    }
    let mac = app_dir.join("Contents").join("Info.plist");
    if mac.is_file() {
        return Some(mac);
    }
    None
}

pub(crate) fn locate_app_in_extracted_dir(search_dir: &Path) -> Result<PathBuf> {
    if !search_dir.is_dir() {
        bail!(
            "extracted directory does not exist: {}",
            search_dir.display()
        );
    }
    for ent in fs::read_dir(search_dir)?.flatten() {
        let p = ent.path();
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !sm.file_type().is_symlink()
            && sm.is_dir()
            && p.extension().and_then(|s| s.to_str()) == Some("app")
        {
            return Ok(p);
        }
    }
    bail!("no *.app bundle found inside {}", search_dir.display())
}

pub(crate) fn unpack_ipa_for_ota(ipa_path: &Path, stage_dir: &Path) -> Result<PathBuf> {
    unpack_ipa_confined_with_limits(
        ipa_path,
        stage_dir,
        MAX_OTA_ARCHIVE_ENTRIES,
        MAX_OTA_SINGLE_ENTRY_BYTES,
        MAX_OTA_IPA_UNPACK_BYTES,
    )?;
    let payload_dir = stage_dir.join("Payload");
    let search = if payload_dir.is_dir() {
        payload_dir
    } else {
        stage_dir.to_path_buf()
    };
    locate_app_in_extracted_dir(&search)
        .with_context(|| format!("unpacking {}", ipa_path.display()))
}

/// Signing identity from `--p12` or `--cert`/`--key`; `None` when none was given. Ad-hoc signing
/// is never chosen here: only `--adhoc-inspect` selects it, at the call site.
fn resolve_ota_signing_material(args: &OtaOptions) -> Result<Option<SigningMaterial>> {
    if let Some(ref p12_p) = args.p12 {
        let pw = std::env::var(&args.p12_password_env).unwrap_or_default();
        return Ok(Some(SigningMaterial::from_p12_file(
            p12_p,
            &pw,
            args.chain.as_deref(),
        )?));
    }
    match (&args.cert, &args.key) {
        (Some(cp), Some(kp)) => Ok(Some(SigningMaterial::from_files(
            cp,
            kp,
            args.chain.as_deref(),
        )?)),
        (None, None) => Ok(None),
        _ => bail!("provide `--p12` or both `--cert` and `--key` for OTA CMS re-signing"),
    }
}

fn resolve_badge_config(args: &OtaOptions) -> (bool, String) {
    if args.no_badge {
        return (false, "DEV".to_string());
    }
    if let Some(ref raw) = args.badge {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("false")
            || trimmed == "0"
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return (false, "DEV".to_string());
        }
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
            return (true, "DEV".to_string());
        }
        return (true, trimmed.to_string());
    }
    (args.side_by_side, "DEV".to_string())
}

/// Parse RFC 9110 `Content-Range: bytes <start>-<end>/<total>` response header.
pub(crate) fn parse_content_range_bounds(header_val: &str) -> Option<(u64, u64, u64)> {
    let rest = header_val.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    let total = total_part.trim().parse::<u64>().ok()?;
    (start <= end && end < total).then_some((start, end, total))
}

/// Body stream wrapper that signals `notify` ONLY after the response stream covering the final
/// byte (`end + 1 == total_len`) yields all expected bytes and reaches EOF (`redteam` #7).
struct FinalByteCompletionStream<S> {
    inner: Pin<Box<S>>,
    range_start: u64,
    range_end_inclusive: u64,
    expected_bytes: u64,
    yielded_bytes: u64,
    completed_eof: bool,
    total_ipa_bytes: u64,
    completed_ranges: Arc<Mutex<Vec<(u64, u64)>>>,
    notify: Arc<Notify>,
}

pub(crate) fn record_completed_byte_range(
    intervals: &mut Vec<(u64, u64)>,
    start: u64,
    end_inclusive: u64,
    total_ipa_bytes: u64,
) -> bool {
    if total_ipa_bytes == 0 || start > end_inclusive || end_inclusive >= total_ipa_bytes {
        return false;
    }
    intervals.push((start, end_inclusive));
    intervals.sort_unstable_by_key(|r| r.0);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals.drain(..) {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    *intervals = merged;
    intervals.len() == 1 && intervals[0] == (0, total_ipa_bytes - 1)
}

impl<S, E> Stream for FinalByteCompletionStream<S>
where
    S: Stream<Item = std::result::Result<Bytes, E>>,
{
    type Item = std::result::Result<Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.yielded_bytes = self.yielded_bytes.saturating_add(chunk.len() as u64);
                if self.expected_bytes > 0 && self.yielded_bytes >= self.expected_bytes {
                    self.completed_eof = true;
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => {
                if self.yielded_bytes >= self.expected_bytes {
                    self.completed_eof = true;
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> Drop for FinalByteCompletionStream<S> {
    fn drop(&mut self) {
        if self.completed_eof {
            let full_covered = {
                let mut guard = self
                    .completed_ranges
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                record_completed_byte_range(
                    &mut guard,
                    self.range_start,
                    self.range_end_inclusive,
                    self.total_ipa_bytes,
                )
            };
            if full_covered {
                self.notify.notify_waiters();
                self.notify.notify_one();
            }
        }
    }
}

pub(crate) fn ota_router_with_once_completion(
    serve_state: Arc<OtaServeState>,
    total_ipa_bytes: u64,
    once_flag: bool,
    once_notify: Arc<Notify>,
) -> axum::Router {
    let completed_ranges: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    ota_router(serve_state).layer(middleware::from_fn(move |req: Request, next: Next| {
        let notify = once_notify.clone();
        let ranges = completed_ranges.clone();
        let is_get_ipa = req.method() == Method::GET && req.uri().path().starts_with("/ipa/");
        async move {
            let resp: Response = next.run(req).await;
            if !once_flag || !is_get_ipa || total_ipa_bytes == 0 {
                return resp;
            }
            let stream_bounds: Option<(u64, u64, u64)> = match resp.status() {
                StatusCode::OK => Some((0, total_ipa_bytes - 1, total_ipa_bytes)),
                StatusCode::PARTIAL_CONTENT => resp
                    .headers()
                    .get(header::CONTENT_RANGE)
                    .and_then(|h| h.to_str().ok())
                    .and_then(parse_content_range_bounds)
                    .filter(|&(start, end, total)| {
                        total == total_ipa_bytes && start <= end && end < total
                    })
                    .map(|(start, end, _total)| (start, end, end - start + 1)),
                _ => None,
            };

            let Some((range_start, range_end_inclusive, expected_bytes)) = stream_bounds else {
                return resp;
            };

            let (mut parts, body) = resp.into_parts();
            parts.headers.insert(
                header::CONNECTION,
                axum::http::HeaderValue::from_static("close"),
            );
            let wrapped = FinalByteCompletionStream {
                inner: Box::pin(body.into_data_stream()),
                range_start,
                range_end_inclusive,
                expected_bytes,
                yielded_bytes: 0,
                completed_eof: false,
                total_ipa_bytes,
                completed_ranges: ranges,
                notify,
            };
            Response::from_parts(parts, Body::from_stream(wrapped))
        }
    }))
}

async fn upload_ota_bundle_to_relay(
    relay_base_url: &str,
    cap_token: &str,
    relay_token: Option<&str>,
    ipa_path: &Path,
    manifest_xml: &[u8],
) -> Result<()> {
    let auth_tok =
        crate::preview_cli::relay_auth::resolve_relay_upload_token(relay_token, relay_base_url);
    upload_ota_bundle_assets_to_relay(
        relay_base_url,
        cap_token,
        auth_tok.as_deref(),
        ipa_path,
        manifest_xml,
        None,
        None,
    )
    .await
}

/// What a device needs before an OTA build can install (also printed on gate failures).
pub const OTA_DEVICE_PREREQUISITES: &str = "Device install prerequisites: (1) the device UDID is registered in your Apple Developer account and listed in the Development / Ad Hoc profile; \
(2) sign with that profile's Apple Development (or Apple Distribution for Ad Hoc) certificate: `--p12 cert.p12` (password in XCLOOM_P12_PASSWORD) or `--cert` + `--key`, \
plus `--profile app.mobileprovision` and one `--extension-profile` per extension whose bundle ID the app profile does not cover; \
(3) serve over a device-reachable HTTPS URL (`--tunnel cloudflare` or `--tunnel relay --relay-url https://...`); \
(4) on first install of a development-signed app, trust the developer in Settings > General > VPN & Device Management (iOS 16+ also needs Developer Mode on). \
To only inspect the transformed bundle, pass `--adhoc-inspect`.";

fn ota_missing_identity_message(args: &OtaOptions) -> String {
    let what = if args.side_by_side {
        "`--side-by-side` rewrites the bundle, so it must be re-signed"
    } else {
        "badging / re-provisioning modifies the bundle, so it must be re-signed"
    };
    format!(
        "{what}, but no signing identity was given. An ad-hoc signed build cannot be installed on an iPhone or iPad.\n{OTA_DEVICE_PREREQUISITES}"
    )
}

/// `Ok(true)` when `base_url` can back an `itms-services` link; with `--adhoc-inspect` a bad URL
/// becomes a warning (`Ok(false)`), otherwise an error.
fn enforce_itms_url(
    base_url: &str,
    adhoc_inspect: bool,
    warnings: &mut Vec<String>,
) -> Result<bool> {
    match itms_services_url_problem(base_url) {
        None => Ok(true),
        Some(problem) if adhoc_inspect => {
            warnings.push(problem);
            Ok(false)
        }
        Some(problem) => bail!(
            "{problem}. Use `--tunnel cloudflare` or `--tunnel relay --relay-url https://<host>` (or pass `--adhoc-inspect` to only inspect the build)"
        ),
    }
}

pub(crate) fn format_ota_text_report(report: &Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let tunnel = report["tunnel"].as_str().unwrap_or("local");
    let dry_run = report["dry_run"].as_bool().unwrap_or(false);
    let ipa_mb = report["ipa_bytes"].as_u64().unwrap_or(0) as f64 / 1e6;
    let badged_icons = report["badged_icons"].as_u64().unwrap_or(0);
    let bid = report["bundle_id"].as_str().unwrap_or("");
    let title = report["display_name"].as_str().unwrap_or("");
    let ver = report["version"].as_str().unwrap_or("");

    if dry_run {
        let _ = writeln!(
            out,
            "xcloom ota --dry-run ({tunnel}): {bid} ({title} v{ver}, {ipa_mb:.2} MB, badged_icons={badged_icons})"
        );
        let _ = writeln!(
            out,
            "  Status        : {}",
            report["status"].as_str().unwrap_or("dry_run")
        );
        if let Some(listen) = report["planned_listen"].as_str() {
            let _ = writeln!(
                out,
                "  Planned Listen: {listen} (port_checked={}, cloudflared_checked={})",
                report["port_checked"].as_bool().unwrap_or(false),
                report["cloudflared_checked"].as_bool().unwrap_or(false),
            );
        }
        if let Some(relay_base) = report["planned_relay_base_url"].as_str() {
            let _ = writeln!(
                out,
                "  Planned Relay : {relay_base} (relay_uploaded={})",
                report["relay_uploaded"].as_bool().unwrap_or(false),
            );
        }
    } else if tunnel == "relay" {
        let _ = writeln!(
            out,
            "xcloom ota (relay): {bid} ({title} v{ver}, {ipa_mb:.2} MB, badged_icons={badged_icons})"
        );
    } else {
        let _ = writeln!(
            out,
            "xcloom ota: {bid} ({title} v{ver}, {ipa_mb:.2} MB, badged_icons={badged_icons})"
        );
    }

    let url_or_unavail = |key: &str| -> &str {
        report[key]
            .as_str()
            .unwrap_or("unavailable (assigned at runtime)")
    };
    let _ = writeln!(out, "  Install Page : {}", url_or_unavail("install_url"));
    let _ = writeln!(out, "  Manifest URL : {}", url_or_unavail("manifest_url"));
    let _ = writeln!(out, "  IPA 206 URL  : {}", url_or_unavail("ipa_url"));
    let _ = writeln!(
        out,
        "  itms-services: {}",
        url_or_unavail("itms_services_url")
    );
    if dry_run
        && let Some(changes) = report["external_changes"].as_array()
        && !changes.is_empty()
    {
        let _ = writeln!(out, "  External Changes:");
        for ch in changes.iter().filter_map(Value::as_str) {
            let _ = writeln!(out, "    - {ch}");
        }
    }
    out
}

fn print_ota_warnings(report: &Value) {
    if report["dry_run"].as_bool() == Some(true) {
        if report["installable"].as_bool() != Some(true) {
            eprintln!("xcloom ota: dry-run only (no upload or listener started; URLs unavailable until live run)");
        }
    } else if report["installable"].as_bool() != Some(true) {
        eprintln!("xcloom ota: NOT INSTALLABLE on a device (inspection build)");
    }
    if let Some(ws) = report["warnings"].as_array() {
        for w in ws.iter().filter_map(Value::as_str) {
            eprintln!("  warning: {w}");
        }
    }
}

pub async fn run_ota_options(opts: &OtaOptions) -> Result<()> {
    let _ = execute_ota_options(opts, true).await?;
    Ok(())
}

pub async fn run_ota_cmd(args: &OtaArgs, out: crate::output::Output) -> Result<()> {
    let mut opts = OtaOptions::from(args);
    opts.json = out.json_with(opts.json);
    run_ota_options(&opts).await
}

pub(crate) struct McpActiveService {
    pub(crate) kind: &'static str,
    pub(crate) id: String,
    pub(crate) local_port: u16,
    pub(crate) stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

pub(crate) const MCP_SERVICE_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

static MCP_ACTIVE_SERVICES: std::sync::OnceLock<std::sync::Mutex<Vec<McpActiveService>>> =
    std::sync::OnceLock::new();

fn mcp_active_services() -> &'static std::sync::Mutex<Vec<McpActiveService>> {
    MCP_ACTIVE_SERVICES.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

pub(crate) fn register_mcp_active_service(svc: McpActiveService) {
    if let Ok(mut guard) = mcp_active_services().lock() {
        guard.retain(|s| !s.task.is_finished());
        guard.push(svc);
    }
}

pub(crate) async fn stop_mcp_active_services(
    kind: &'static str,
    filter_id: Option<&str>,
    filter_port: Option<u16>,
) -> (usize, Vec<String>) {
    let to_stop: Vec<McpActiveService> = {
        let Ok(mut guard) = mcp_active_services().lock() else {
            return (0, Vec::new());
        };
        guard.retain(|s| !s.task.is_finished());
        let mut drained = Vec::new();
        let mut kept = Vec::with_capacity(guard.len());
        for svc in guard.drain(..) {
            let matches_kind = svc.kind == kind;
            let matches_id = filter_id.is_none_or(|want| svc.id == want);
            let matches_port = filter_port
                .filter(|&p| p > 0)
                .is_none_or(|want| svc.local_port == want);
            if matches_kind && matches_id && matches_port {
                drained.push(svc);
            } else {
                kept.push(svc);
            }
        }
        *guard = kept;
        drained
    };

    let mut stopped_ids = Vec::with_capacity(to_stop.len());
    for mut svc in to_stop {
        stopped_ids.push(svc.id);
        if let Some(tx) = svc.stop_tx.take() {
            let _ = tx.send(());
        }
        let _ = svc.task.await;
    }
    (stopped_ids.len(), stopped_ids)
}

/// How long an MCP server that reached the end of its input waits for its background services
/// (OTA servers, tunnels, `preview --live` sessions) to stop. Longer than a live session's own
/// shutdown (`LIVE_SHUTDOWN_TIMEOUT`, 10 s) plus stopping its local hub.
pub(crate) const MCP_EXIT_STOP_BUDGET: Duration = Duration::from_secs(20);

/// Stop every `ota` and `tunnel` service this MCP server started, all at once, waiting at most
/// `budget`. Returns how many had not finished by then (still running in blocking code), so the
/// caller can exit without waiting for them; none of them is left running unasked.
pub(crate) async fn stop_all_mcp_services_on_exit(budget: Duration) -> usize {
    stop_mcp_services_matching(budget, |s| matches!(s.kind, "ota" | "tunnel")).await
}

/// [`stop_all_mcp_services_on_exit`] for the services `pick` selects; the rest stay registered.
async fn stop_mcp_services_matching(
    budget: Duration,
    pick: impl Fn(&McpActiveService) -> bool,
) -> usize {
    let services: Vec<McpActiveService> = match mcp_active_services().lock() {
        Ok(mut guard) => {
            let (picked, kept) = guard.drain(..).partition(|s| pick(s));
            *guard = kept;
            picked
        }
        Err(_) => return 0,
    };
    let mut tasks = Vec::with_capacity(services.len());
    for mut svc in services {
        if let Some(tx) = svc.stop_tx.take() {
            let _ = tx.send(());
        }
        tasks.push(svc.task);
    }
    let deadline = tokio::time::Instant::now() + budget;
    let mut unfinished = 0;
    for task in tasks {
        if tokio::time::timeout_at(deadline, task).await.is_err() {
            unfinished += 1;
        }
    }
    unfinished
}

pub async fn execute_ota_options(opts: &OtaOptions, print_stdout: bool) -> Result<Value> {
    execute_ota_internal(opts, print_stdout, false).await
}

#[allow(dead_code)]
pub async fn execute_ota(args: &OtaArgs, print_stdout: bool) -> Result<Value> {
    execute_ota_options(&OtaOptions::from(args), print_stdout).await
}

async fn execute_ota_internal(
    args: &OtaOptions,
    print_stdout: bool,
    background_for_mcp: bool,
) -> Result<Value> {
    if !args.target.exists() {
        bail!("OTA target does not exist: {}", args.target.display());
    }
    let stage_tmp = tempfile::tempdir().context("creating temporary OTA staging directory")?;
    let ext = args
        .target
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let src_app = if args.target.is_dir() && ext == "app" {
        args.target.clone()
    } else if args.target.is_dir() && ext == "xcarchive" {
        let apps = args.target.join("Products").join("Applications");
        let mut found = None;
        if let Ok(entries) = fs::read_dir(&apps) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app") {
                    found = Some(p);
                    break;
                }
            }
        }
        found.ok_or_else(|| {
            anyhow!(
                "no .app found under {}/Products/Applications",
                args.target.display()
            )
        })?
    } else if args.target.is_file() && (ext == "ipa" || ext == "zip") {
        let unpack_dir = stage_tmp.path().join("unpacked");
        fs::create_dir_all(&unpack_dir)?;
        unpack_ipa_for_ota(&args.target, &unpack_dir)?
    } else {
        bail!(
            "unsupported OTA target '{}' (expected .ipa, .app, or .xcarchive)",
            args.target.display()
        );
    };

    let info_p = find_app_info_plist(&src_app)
        .ok_or_else(|| anyhow!("missing Info.plist inside {}", src_app.display()))?;
    let (orig_dict, _) = read_plist_preserving_format(&info_p)?;
    let orig_bid = orig_dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "{} has no CFBundleIdentifier: set PRODUCT_BUNDLE_IDENTIFIER in the app target and rebuild",
                info_p.display()
            )
        })?
        .to_string();
    let orig_ver = orig_dict
        .get("CFBundleShortVersionString")
        .or_else(|| orig_dict.get("CFBundleVersion"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("1.0")
        .trim()
        .to_string();
    let orig_build = orig_dict
        .get("CFBundleVersion")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let orig_title = orig_dict
        .get("CFBundleDisplayName")
        .or_else(|| orig_dict.get("CFBundleName"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            src_app
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
        })
        .trim()
        .to_string();

    let (badge_icons, badge_label) = resolve_badge_config(args);
    let explicit_sign = args.p12.is_some() || args.cert.is_some() || args.key.is_some();
    let need_transform = args.side_by_side
        || badge_icons
        || explicit_sign
        || args.profile.is_some()
        || !args.extension_profile.is_empty();
    let entitlements_policy: EntitlementsPolicy = args.entitlements.parse()?;
    let mut warnings: Vec<String> = Vec::new();
    let mut effective_team_id = args.team_id.trim().to_string();
    let mut effective_profile = args.profile.clone();
    let effective_ext_profiles = args.extension_profile.clone();

    if effective_team_id.is_empty() {
        let embedded_prof = src_app.join("embedded.mobileprovision");
        if embedded_prof.is_file()
            && let Ok(pm) = xcloom_sign::ProvisioningProfileMeta::from_file(&embedded_prof)
            && !pm.team_id.is_empty()
        {
            effective_team_id = pm.team_id;
        }
        if effective_team_id.is_empty() {
            effective_team_id = crate::doctor_cli::detect_team_id_in_repo(Path::new("."));
        }
    }

    let sign_mat = match resolve_ota_signing_material(args)? {
        Some(m) => Some(m),
        None if need_transform && args.adhoc_inspect => {
            warnings.push(
                "--adhoc-inspect: signed ad-hoc for inspection only; iOS devices will refuse to install this build".into(),
            );
            Some(SigningMaterial::AdHoc)
        }
        None if need_transform => {
            let target_bid = if args.side_by_side {
                let suf = args.bundle_id_suffix.trim();
                if suf.is_empty() || orig_bid.ends_with(suf) {
                    orig_bid.clone()
                } else {
                    format!("{orig_bid}{suf}")
                }
            } else {
                orig_bid.clone()
            };
            let prov_cache = xcloom_core::cache_root::local_cache_override()
                .map(|d| d.join("provisioning"))
                .or_else(|| {
                    (!xcloom_core::config::is_cargo_test_process())
                        .then(xcloom_asc::default_provisioning_cache_dir)
                });
            let mut resolved_from_store: Option<SigningMaterial> = None;
            if let Some(ref cr) = prov_cache
                && cr.is_dir()
            {
                for ch in [
                    xcloom_sign::profile::ProfileChannel::Development,
                    xcloom_sign::profile::ProfileChannel::AdHoc,
                ] {
                    let req = xcloom_asc::LocalSigningResolveRequest {
                        cache_root: cr.clone(),
                        team_id: (!effective_team_id.is_empty()).then(|| effective_team_id.clone()),
                        channel: ch,
                        bundle_ids: vec![target_bid.clone()],
                        required_device_udid: None,
                        entitlements_by_bundle_id: BTreeMap::new(),
                        require_refresh_margin: false,
                        certificate_type: None,
                        now_unix: None,
                    };
                    if let Ok(resolved) = xcloom_asc::resolve_local_signing_bundle(&req) {
                        let mat = resolved.load_signing_material(None)?;
                        if effective_team_id.is_empty() {
                            effective_team_id = resolved.team_id;
                        }
                        if effective_profile.is_none() {
                            effective_profile = Some(resolved.primary_profile_path);
                        }
                        warnings.extend(resolved.warnings);
                        resolved_from_store = Some(mat);
                        break;
                    }
                }
            }
            if let Some(mat) = resolved_from_store {
                Some(mat)
            } else {
                if let Some(kc_err) = xcloom_asc::check_unimported_keychain_identity_error_for(
                    (!effective_team_id.is_empty()).then_some(effective_team_id.as_str()),
                    Some(xcloom_asc::IdentityChannel::Development),
                    prov_cache.as_deref(),
                    None,
                    &xcloom_asc::KeychainHintTarget {
                        platform: Some(xcloom_core::config::ApplePlatform::Ios),
                        simulator_alternative: false,
                    },
                ) {
                    return Err(kc_err.into());
                }
                bail!("{}", ota_missing_identity_message(args));
            }
        }
        None => None,
    };

    let app_folder_name = src_app
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app");

    let mut preserved_url_schemes: Vec<String> = Vec::new();
    let mut entitlement_changes: Vec<String> = Vec::new();
    let installability: Option<InstallabilityReport>;
    let (
        served_ipa_path,
        final_bundle_id,
        original_bundle_id,
        final_title,
        badged_icons,
        nested_bundle_ids,
        url_schemes,
    ) = if need_transform {
        let pack_root = stage_tmp.path().join("repack");
        let dst_app = pack_root.join("Payload").join(app_folder_name);
        fs::create_dir_all(pack_root.join("Payload"))?;
        let sbs_opts = SideBySideOptions {
            bundle_id_suffix: if args.side_by_side {
                args.bundle_id_suffix.clone()
            } else {
                String::new()
            },
            display_suffix: if args.side_by_side {
                " Dev".to_string()
            } else {
                String::new()
            },
            url_scheme_prefix: if args.side_by_side {
                "dev-".to_string()
            } else {
                String::new()
            },
            badge_icons,
            badge_label,
            team_id: effective_team_id,
            profile_path: effective_profile,
            extra_profile_paths: effective_ext_profiles,
            entitlements_policy,
            url_scheme_include: args.url_scheme_include.clone(),
            url_scheme_exclude: args.url_scheme_exclude.clone(),
            ..SideBySideOptions::default()
        };
        let rep = prepare_side_by_side_app(&src_app, &dst_app, &sbs_opts, sign_mat.as_ref())?;
        warnings.extend(rep.warnings.iter().cloned());
        preserved_url_schemes = rep.preserved_url_schemes.clone();
        entitlement_changes = rep.entitlement_changes.clone();
        installability = Some(check_device_installability(
            &dst_app,
            sign_mat.as_ref().and_then(signing_leaf_certificate),
        )?);
        let out_ipa = stage_tmp.path().join("ota-side-by-side.ipa");
        pack_directory_to_ipa_zip(&pack_root, &["Payload"], &out_ipa)?;
        (
            out_ipa,
            rep.bundle_id,
            rep.original_bundle_id,
            rep.display_name,
            rep.badged_icons,
            rep.nested_bundle_ids,
            rep.url_schemes,
        )
    } else if args.target.is_file() && ext == "ipa" {
        installability = Some(check_device_installability(&src_app, None)?);
        (
            args.target.clone(),
            orig_bid.clone(),
            orig_bid,
            orig_title,
            0usize,
            BTreeMap::new(),
            Vec::new(),
        )
    } else {
        let pack_root = stage_tmp.path().join("repack");
        let dst_app = pack_root.join("Payload").join(app_folder_name);
        fs::create_dir_all(pack_root.join("Payload"))?;
        xcloom_core::fs_clone::clone_or_copy_entry(&src_app, &dst_app)?;
        installability = Some(check_device_installability(&dst_app, None)?);
        let out_ipa = stage_tmp.path().join("ota-bundle.ipa");
        pack_directory_to_ipa_zip(&pack_root, &["Payload"], &out_ipa)?;
        (
            out_ipa,
            orig_bid.clone(),
            orig_bid,
            orig_title,
            0usize,
            BTreeMap::new(),
            Vec::new(),
        )
    };

    // Never report success for a build a device would refuse: the gate is the evidence.
    let installable = installability.as_ref().is_some_and(|r| r.installable);
    if !installable {
        let lines = installability
            .as_ref()
            .map(InstallabilityReport::problem_lines)
            .unwrap_or_default();
        if args.adhoc_inspect {
            warnings.extend(lines.iter().map(|l| format!("not installable: {l}")));
        } else {
            bail!(
                "OTA build would not install on a device:\n  - {}\n{}",
                lines.join("\n  - "),
                OTA_DEVICE_PREREQUISITES
            );
        }
    }

    let ipa_bytes = fs::metadata(&served_ipa_path)?.len();
    let cap_token = format!("ota_{}", random_hex(16));
    let tunnel_mode = args.tunnel.trim().to_ascii_lowercase();

    if tunnel_mode == "relay" {
        let raw_relay = args
            .relay_url
            .clone()
            .or_else(|| env_var_compat("XCLOOM_RELAY_URL", "VELOX_RELAY_URL"))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("`--tunnel relay` requires `--relay-url <https://...>`"))?;
        let base_url = raw_relay.trim().trim_end_matches('/').to_string();
        if !(base_url.starts_with("https://")
            || base_url.starts_with("http://127.0.0.1")
            || base_url.starts_with("http://localhost"))
        {
            bail!("OTA `--relay-url` must use https:// (or loopback http://): got '{base_url}'");
        }
        let url_ok = enforce_itms_url(&base_url, args.adhoc_inspect, &mut warnings)?;

        let report = if args.dry_run {
            warnings.push(
                "dry-run did not upload bundle assets to relay; install URLs are unavailable until live execution".into(),
            );
            let external_changes = vec![format!(
                "upload app.ipa and manifest.plist to relay {base_url}"
            )];
            json!({
                "ok": true,
                "status": "dry_run",
                "install_url": Value::Null,
                "manifest_url": Value::Null,
                "ipa_url": Value::Null,
                "itms_services_url": Value::Null,
                "local_port": Value::Null,
                "planned_relay_base_url": base_url,
                "port_checked": false,
                "cloudflared_checked": false,
                "url_assigned_at_runtime": true,
                "external_changes": external_changes,
                "token": Value::Null,
                "bundle_id": final_bundle_id,
                "original_bundle_id": original_bundle_id,
                "display_name": final_title,
                "version": orig_ver,
                "build": orig_build,
                "badged_icons": badged_icons,
                "nested_bundle_ids": nested_bundle_ids,
                "url_schemes": url_schemes,
                "ipa_bytes": ipa_bytes,
                "tunnel": "relay",
                "relay_uploaded": false,
                "dry_run": true,
                "installable": false,
                "installability": installability,
                "preserved_url_schemes": preserved_url_schemes,
                "entitlement_changes": entitlement_changes,
                "warnings": warnings,
            })
        } else {
            let install_url = format!("{base_url}/ota/{cap_token}/install");
            let manifest_url = format!("{base_url}/ota/{cap_token}/manifest.plist");
            let ipa_url = format!("{base_url}/ota/{cap_token}/app.ipa");
            let itms_services_url = format!(
                "itms-services://?action=download-manifest&url={}",
                percent_encode_url_param(&manifest_url)
            );
            let manifest_xml =
                generate_ota_manifest_plist(&ipa_url, &final_bundle_id, &orig_ver, &final_title)?;
            upload_ota_bundle_to_relay(
                &base_url,
                &cap_token,
                args.relay_token.as_deref(),
                &served_ipa_path,
                &manifest_xml,
            )
            .await?;
            json!({
                "ok": true,
                "status": "uploaded",
                "install_url": install_url,
                "manifest_url": manifest_url,
                "ipa_url": ipa_url,
                "itms_services_url": itms_services_url,
                "local_port": Value::Null,
                "planned_relay_base_url": base_url,
                "port_checked": false,
                "cloudflared_checked": false,
                "url_assigned_at_runtime": false,
                "external_changes": [],
                "token": cap_token,
                "bundle_id": final_bundle_id,
                "original_bundle_id": original_bundle_id,
                "display_name": final_title,
                "version": orig_ver,
                "build": orig_build,
                "badged_icons": badged_icons,
                "nested_bundle_ids": nested_bundle_ids,
                "url_schemes": url_schemes,
                "ipa_bytes": ipa_bytes,
                "tunnel": "relay",
                "relay_uploaded": true,
                "dry_run": false,
                "installable": installable && url_ok,
                "installability": installability,
                "preserved_url_schemes": preserved_url_schemes,
                "entitlement_changes": entitlement_changes,
                "warnings": warnings,
            })
        };

        if print_stdout {
            if args.json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_ota_text_report(&report));
            }
            let _ = std::io::stdout().flush();
            print_ota_warnings(&report);
        }
        return Ok(report);
    }

    if !matches!(tunnel_mode.as_str(), "local" | "" | "cloudflare") {
        bail!(
            "invalid `--tunnel` mode '{tunnel_mode}' (expected `local`, `cloudflare`, or `relay`)"
        );
    }

    let effective_tunnel = if tunnel_mode.is_empty() {
        "local"
    } else {
        tunnel_mode.as_str()
    };
    let planned_listen = if args.port == 0 {
        "127.0.0.1:ephemeral".to_string()
    } else {
        format!("127.0.0.1:{}", args.port)
    };

    if args.dry_run {
        if effective_tunnel == "local" {
            // Loopback HTTP can never back an iOS itms-services:// install; reject early unless
            // `--adhoc-inspect` is set, without fabricating a `:0` URL.
            let _ = enforce_itms_url("http://127.0.0.1", args.adhoc_inspect, &mut warnings)?;
        } else {
            warnings.push(
                "dry-run did not bind a local port or spawn cloudflared; runtime HTTPS URLs are unavailable until live execution".into(),
            );
            if args
                .relay_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                warnings.push("`--relay-url` is ignored in `--tunnel cloudflare` mode".into());
            }
        }

        let mut external_changes = vec![format!(
            "bind local HTTP server on {planned_listen} (port_checked=false)"
        )];
        if effective_tunnel == "cloudflare" {
            external_changes.push(
                "spawn `cloudflared` quick tunnel to obtain a runtime HTTPS URL (cloudflared_checked=false)".into(),
            );
        }

        let report = json!({
            "ok": true,
            "status": "dry_run",
            "install_url": Value::Null,
            "manifest_url": Value::Null,
            "ipa_url": Value::Null,
            "itms_services_url": Value::Null,
            "local_port": Value::Null,
            "planned_listen": planned_listen,
            "port_checked": false,
            "cloudflared_checked": false,
            "url_assigned_at_runtime": true,
            "external_changes": external_changes,
            "token": cap_token,
            "bundle_id": final_bundle_id,
            "original_bundle_id": original_bundle_id,
            "display_name": final_title,
            "version": orig_ver,
            "build": orig_build,
            "badged_icons": badged_icons,
            "nested_bundle_ids": nested_bundle_ids,
            "url_schemes": url_schemes,
            "ipa_bytes": ipa_bytes,
            "tunnel": effective_tunnel,
            "dry_run": true,
            "installable": false,
            "installability": installability,
            "preserved_url_schemes": preserved_url_schemes,
            "entitlement_changes": entitlement_changes,
            "warnings": warnings,
        });

        if print_stdout {
            if args.json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_ota_text_report(&report));
            }
            let _ = std::io::stdout().flush();
            print_ota_warnings(&report);
        }
        return Ok(report);
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", args.port))
        .await
        .with_context(|| format!("binding local OTA HTTP server on 127.0.0.1:{}", args.port))?;
    let local_port = listener.local_addr()?.port();

    let mut _cf_guard: Option<CloudflaredTunnelHandle> = None;
    let base_url = match effective_tunnel {
        "local" => format!("http://127.0.0.1:{local_port}"),
        "cloudflare" => {
            let cf = tokio::task::spawn_blocking(move || {
                CloudflaredTunnelHandle::spawn(local_port, Duration::from_secs(20))
            })
            .await
            .context("joining cloudflared spawn task")??;
            let u = cf.public_url.trim_end_matches('/').to_string();
            _cf_guard = Some(cf);
            u
        }
        _ => unreachable!("tunnel_mode validated above"),
    };
    let url_ok = enforce_itms_url(&base_url, args.adhoc_inspect, &mut warnings)?;

    let install_url = format!("{base_url}/install/{cap_token}");
    let manifest_url = format!("{base_url}/manifest/{cap_token}/manifest.plist");
    let ipa_url = format!("{base_url}/ipa/{cap_token}/app.ipa");
    let itms_services_url = format!(
        "itms-services://?action=download-manifest&url={}",
        percent_encode_url_param(&manifest_url)
    );

    // Validate XML manifest generation upfront so malformed bundle IDs / URLs fail fast.
    let _ = generate_ota_manifest_plist(&ipa_url, &final_bundle_id, &orig_ver, &final_title)?;

    let report = json!({
        "ok": true,
        "status": "serving",
        "install_url": install_url,
        "manifest_url": manifest_url,
        "ipa_url": ipa_url,
        "itms_services_url": itms_services_url,
        "local_port": local_port,
        "planned_listen": format!("127.0.0.1:{local_port}"),
        "port_checked": true,
        "cloudflared_checked": effective_tunnel == "cloudflare",
        "url_assigned_at_runtime": false,
        "external_changes": [],
        "token": cap_token,
        "bundle_id": final_bundle_id,
        "original_bundle_id": original_bundle_id,
        "display_name": final_title,
        "version": orig_ver,
        "build": orig_build,
        "badged_icons": badged_icons,
        "nested_bundle_ids": nested_bundle_ids,
        "url_schemes": url_schemes,
        "ipa_bytes": ipa_bytes,
        "tunnel": effective_tunnel,
        "dry_run": false,
        "installable": installable && url_ok,
        "installability": installability,
        "preserved_url_schemes": preserved_url_schemes,
        "entitlement_changes": entitlement_changes,
        "warnings": warnings,
    });

    if print_stdout {
        if args.json {
            crate::emit_json_line(serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", format_ota_text_report(&report));
        }
        let _ = std::io::stdout().flush();
        print_ota_warnings(&report);
    }

    let serve_state = Arc::new(OtaServeState::single(
        OtaArtifact {
            token: report["token"].as_str().unwrap_or("").to_string(),
            ipa_path: served_ipa_path,
            bundle_id: report["bundle_id"].as_str().unwrap_or("").to_string(),
            version: report["version"].as_str().unwrap_or("").to_string(),
            title: report["display_name"].as_str().unwrap_or("").to_string(),
            build: report["build"].as_str().map(String::from),
            ..Default::default()
        },
        Some(base_url),
    ));

    let once_flag = args.once;
    let once_notify = Arc::new(Notify::new());
    let app =
        ota_router_with_once_completion(serve_state, ipa_bytes, once_flag, once_notify.clone());

    if background_for_mcp {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let svc_id = cap_token.clone();
        let task = tokio::spawn(async move {
            let _keep_stage_tmp = stage_tmp;
            let _keep_cf = _cf_guard;
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    if once_flag {
                        tokio::select! {
                            _ = stop_rx => {}
                            _ = once_notify.notified() => {}
                            _ = tokio::time::sleep(MCP_SERVICE_IDLE_TTL) => {}
                        }
                    } else {
                        tokio::select! {
                            _ = stop_rx => {}
                            _ = tokio::time::sleep(MCP_SERVICE_IDLE_TTL) => {}
                        }
                    }
                })
                .await;
        });
        register_mcp_active_service(McpActiveService {
            kind: "ota",
            id: svc_id,
            local_port,
            stop_tx: Some(stop_tx),
            task,
        });
        return Ok(report);
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            if once_flag {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = once_notify.notified() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        })
        .await
        .context("serving OTA HTTP router")?;

    Ok(report)
}

pub async fn run_mcp_ota(args_obj: &Value) -> Result<String> {
    let parse_err = |e: serde_json::Error| anyhow!("xcloom_ota: {e}");
    let req: OtaMcpRequest = serde_json::from_value(args_obj.clone()).map_err(parse_err)?;
    match req.action {
        OtaAction::Preview => {
            let mut opts: crate::preview_cli::PreviewOptions =
                serde_json::from_value(args_obj.clone()).map_err(parse_err)?;
            opts.json = true;
            let rep = crate::preview_cli::execute_preview(&opts, true).await?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        OtaAction::Stop => {
            let opts: OtaStopOptions =
                serde_json::from_value(args_obj.clone()).map_err(parse_err)?;
            let token = opts
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (stopped, tokens) =
                stop_mcp_active_services("ota", token, opts.port.filter(|&p| p > 0)).await;
            Ok(serde_json::to_string_pretty(&json!({
                "ok": true,
                "stopped": stopped,
                "tokens": tokens,
            }))?)
        }
        OtaAction::Serve => {
            let mut opts: OtaOptions = serde_json::from_value::<OtaOptions>(args_obj.clone())
                .map_err(parse_err)?
                .without_empty_values();
            if opts.target.as_os_str().is_empty() {
                bail!("xcloom_ota requires `target`");
            }
            // MCP never defaults `once` to true; it is honored only when passed explicitly.
            opts.json = true;
            let rep = execute_ota_internal(&opts, false, true).await?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
    }
}

#[cfg(test)]
#[path = "ota_cli_tests.rs"]
mod tests;
