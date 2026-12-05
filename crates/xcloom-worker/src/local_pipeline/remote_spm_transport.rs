//! Presigned HTTP transport for the remote SwiftPM cache: `POST /v1/cas/spm-cache/presign`,
//! presigned URL validation (HTTPS only, no credentials, loopback or link-local hosts, or
//! redirects), capped streaming downloads with SHA-256 checks, and `Content-Length` uploads.

use super::{
    open_file_create_nofollow, BareSpmArchiveLimits, BareSpmCacheKey, BareSpmRestoreOutcome,
    BareSpmSaveOutcome, PackedBareRepos, RemoteSpmCacheConfig, SpmCacheTrustLevel,
    REMOTE_SPM_AUTH_ERRORS, STAGE_SEQ,
};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Which `spm-v2` artifact namespace a presign request targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpmPresignArtifact {
    Bare,
    Checkouts,
}

impl SpmPresignArtifact {
    fn as_str(self) -> &'static str {
        match self {
            Self::Bare => "bare",
            Self::Checkouts => "checkouts",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct RemoteSpmPresignRequest<'a> {
    package_resolved_sha256: &'a str,
    xcode_build: &'a str,
    swift_version: &'a str,
    trust_namespace: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_format: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pins_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    build_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'a str>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RemoteSpmPresignResponse {
    #[serde(default)]
    read_urls: Vec<String>,
    #[serde(default)]
    get_url: Option<String>,
    #[serde(default)]
    write_url: Option<String>,
    #[serde(default)]
    put_url: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    max_wire_bytes: Option<u64>,
}

impl RemoteSpmPresignResponse {
    fn effective_read_urls(&self) -> Vec<&str> {
        let mut urls: Vec<&str> = self
            .read_urls
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if urls.is_empty()
            && let Some(u) = self
                .get_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            urls.push(u);
        }
        urls
    }

    fn effective_write_url(&self) -> Option<&str> {
        self.write_url
            .as_deref()
            .or(self.put_url.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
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
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    parse_normalized_host_ip(host).is_some_and(|ip| ip.is_loopback())
}

fn is_link_local_host(host: &str) -> bool {
    match parse_normalized_host_ip(host) {
        Some(IpAddr::V4(v4)) => v4.is_link_local(),
        Some(IpAddr::V6(v6)) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        None => false,
    }
}

fn is_unspecified_host(host: &str) -> bool {
    parse_normalized_host_ip(host).is_some_and(|ip| ip.is_unspecified())
}

pub(super) fn validate_presigned_transfer_url(
    raw: &str,
    allow_http_loopback: bool,
) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw.trim()).context("parsing presigned SPM cache URL")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("refusing presigned SPM cache URL with embedded credentials");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("presigned SPM cache URL missing host"))?;
    if is_unspecified_host(host) {
        bail!("refusing unspecified presigned SPM cache host '{host}'");
    }
    if is_link_local_host(host) {
        bail!("refusing link-local presigned SPM cache host '{host}'");
    }
    match parsed.scheme() {
        "https" => {
            if !allow_http_loopback && is_loopback_host(host) {
                bail!("refusing loopback presigned SPM cache host '{host}' in non-loopback mode");
            }
            Ok(parsed)
        }
        "http" if allow_http_loopback && is_loopback_host(host) => Ok(parsed),
        other => {
            bail!("refusing non-HTTPS presigned SPM cache URL scheme '{other}' for host '{host}'")
        }
    }
}

fn build_spm_http_client(timeout: Duration) -> Result<Client> {
    xcloom_core::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .http2_adaptive_window(true)
        .connect_timeout(Duration::from_secs(5))
        .timeout(timeout)
        .build()
        .context("building remote SPM cache HTTP client")
}

fn is_cli_spm_presign(cfg: &RemoteSpmCacheConfig, trust: &SpmCacheTrustLevel) -> bool {
    cfg.use_cli_endpoint || matches!(trust, SpmCacheTrustLevel::LocalDev)
}

fn has_worker_context(cfg: &RemoteSpmCacheConfig) -> bool {
    cfg.build_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || cfg
            .lease_token
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        || cfg
            .worker_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
}

fn apply_control_plane_auth(
    cfg: &RemoteSpmCacheConfig,
    cli_mode: bool,
    mut rb: reqwest::RequestBuilder,
) -> reqwest::RequestBuilder {
    let send_worker_headers = !cli_mode && has_worker_context(cfg);
    if let Some(tok) = cfg
        .bearer_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        rb = rb.bearer_auth(tok);
        // Send `x-worker-token` only for worker calls; CLI tokens authenticate via Bearer only.
        if send_worker_headers {
            rb = rb.header("x-worker-token", tok);
        }
    }
    if send_worker_headers {
        if let Some(bid) = cfg
            .build_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            rb = rb.header("x-xcloom-build-id", bid);
        }
        if let Some(lease) = cfg
            .lease_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            rb = rb.header("x-xcloom-lease", lease);
        }
        if let Some(wid) = cfg
            .worker_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            rb = rb.header("x-xcloom-worker-id", wid);
        }
    }
    rb
}

fn sanitize_error_snippet(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let compact = single_line.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() > 240 {
        compact.chars().take(240).collect()
    } else {
        compact
    }
}

async fn request_remote_spm_presign(
    http: &Client,
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    artifact: SpmPresignArtifact,
    content_length: Option<u64>,
    cli_action: Option<&str>,
) -> Result<Option<RemoteSpmPresignResponse>> {
    let cli_mode = is_cli_spm_presign(cfg, trust);
    let url = if cli_mode {
        format!("{}/v1/spm-cache/presign", cfg.server_url)
    } else {
        format!("{}/v1/cas/spm-cache/presign", cfg.server_url)
    };
    let trust_ns = trust.label();
    let build_id = if cli_mode {
        None
    } else {
        cfg.build_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let repo = cfg.repo.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (cache_format, pins_digest, artifact_kind) = match key.pins_digest.as_deref() {
        Some(d) => (Some("spm-v2"), Some(d), Some(artifact.as_str())),
        None => (None, None, None),
    };
    let req_body = RemoteSpmPresignRequest {
        package_resolved_sha256: &key.package_resolved_sha256,
        xcode_build: &key.xcode_build,
        swift_version: &key.swift_version,
        trust_namespace: &trust_ns,
        cache_format,
        pins_digest,
        artifact_kind,
        build_id,
        content_length,
        repo,
        action: cli_mode.then_some(cli_action).flatten(),
    };
    let presign_timeout = if cli_mode {
        super::CLI_REMOTE_SPM_PRESIGN_TIMEOUT.min(cfg.timeout)
    } else {
        cfg.timeout
    };
    let resp = apply_control_plane_auth(
        cfg,
        cli_mode,
        http.post(&url).timeout(presign_timeout).json(&req_body),
    )
    .send()
    .await
    .with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
        return Ok(None);
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        let count = REMOTE_SPM_AUTH_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
        let body_text = resp.text().await.unwrap_or_default();
        let detail = sanitize_error_snippet(&body_text);
        let detail_suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(" ({detail})")
        };
        let bid_label = build_id.unwrap_or("<none>");
        let wid_label = cfg
            .worker_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("<none>");
        eprintln!(
            "xcloom-worker: warning: remote_spm_cache_auth_rejected status={} count={} build_id={} worker_id={} url={}{}",
            status.as_u16(),
            count,
            bid_label,
            wid_label,
            url,
            detail_suffix
        );
        bail!(
            "remote SPM cache presign auth rejected with HTTP {}{}",
            status.as_u16(),
            detail_suffix
        );
    }
    if !status.is_success() {
        let body_text = resp.text().await.unwrap_or_default();
        let detail = sanitize_error_snippet(&body_text);
        if detail.is_empty() {
            bail!("POST {url} returned HTTP {status}");
        }
        bail!("POST {url} returned HTTP {status}: {detail}");
    }
    let parsed: RemoteSpmPresignResponse = resp
        .json()
        .await
        .with_context(|| format!("decoding POST {url} response"))?;
    Ok(Some(parsed))
}

/// Outcome of fetching one presigned SwiftPM cache archive and running its extractor.
pub(crate) enum RemoteArchiveFetch<T> {
    Hit {
        namespace: String,
        value: T,
        elapsed_ms: u64,
    },
    Miss {
        reason: String,
        elapsed_ms: u64,
    },
}

/// Result of a pack callback handed to [`upload_remote_spm_archive`].
pub(crate) enum PackOutcome {
    Packed(PackedBareRepos),
    Skipped(BareSpmSaveOutcome),
}

fn allow_http_loopback_for(cfg: &RemoteSpmCacheConfig) -> bool {
    reqwest::Url::parse(&cfg.server_url)
        .ok()
        .is_some_and(|u| u.scheme() == "http" && u.host_str().is_some_and(is_loopback_host))
}

fn effective_max_wire_bytes(
    presign: &RemoteSpmPresignResponse,
    limits: &BareSpmArchiveLimits,
) -> u64 {
    presign
        .max_wire_bytes
        .filter(|&b| b > 0)
        .map_or(limits.max_wire_bytes, |srv| limits.max_wire_bytes.min(srv))
}

/// Presign `key`, download the first readable archive (size-capped, SHA-256 checked while
/// streaming) and pass it to `extract` on a blocking thread. Archives failing `extract` fall
/// through to the next read URL. Misses and a missing endpoint are `Miss`, never errors.
pub(crate) async fn fetch_remote_spm_archive_for<T, F>(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    artifact: SpmPresignArtifact,
    limits: &BareSpmArchiveLimits,
    extract: F,
) -> Result<RemoteArchiveFetch<T>>
where
    T: Send + 'static,
    F: Fn(PathBuf) -> Result<T> + Clone + Send + 'static,
{
    let t0 = Instant::now();
    let http = build_spm_http_client(cfg.timeout)?;
    let allow_http_loopback = allow_http_loopback_for(cfg);
    let Some(presign) =
        request_remote_spm_presign(&http, cfg, key, trust, artifact, None, Some("get")).await?
    else {
        return Ok(RemoteArchiveFetch::Miss {
            reason: "remote SPM presign endpoint unavailable (HTTP 404/405)".to_string(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
        });
    };
    let eff_max_wire_bytes = effective_max_wire_bytes(&presign, limits);
    let tmp_dir = tempfile::Builder::new()
        .prefix("xcloom-remote-spm-")
        .tempdir()
        .context("creating temp dir for remote SPM download")?;
    let expected_sha = presign
        .expected_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let mut last_err: Option<String> = None;
    let read_urls = presign.effective_read_urls();
    for (idx, raw_url) in read_urls.iter().enumerate() {
        let valid_url = match validate_presigned_transfer_url(raw_url, allow_http_loopback) {
            Ok(u) => u,
            Err(e) => {
                eprintln!(
                    "xcloom-worker: warning: remote_spm_cache_invalid_read_url idx={idx}: {e:#}"
                );
                last_err = Some(e.to_string());
                continue;
            }
        };
        let mut resp = match http.get(valid_url).send().await {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "xcloom-worker: warning: remote_spm_cache_get_transport_error idx={idx}: {e:#}"
                );
                last_err = Some(e.to_string());
                continue;
            }
        };
        let status = resp.status();
        // Only HTTP 404 is a clean cache miss that silently falls back from spm-v2 to spm-v1.
        if status == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let count = REMOTE_SPM_AUTH_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            eprintln!(
                "xcloom-worker: warning: remote_spm_cache_get_auth_rejected idx={idx} status={} count={count}",
                status.as_u16()
            );
            last_err = Some(format!(
                "presigned GET auth rejected with HTTP {}",
                status.as_u16()
            ));
            continue;
        }
        if !status.is_success() {
            eprintln!(
                "xcloom-worker: warning: remote_spm_cache_get_http_error idx={idx} status={}",
                status.as_u16()
            );
            last_err = Some(format!("presigned GET returned HTTP {status}"));
            continue;
        }
        if let Some(cl) = resp.content_length()
            && cl > eff_max_wire_bytes
        {
            eprintln!(
                "xcloom-worker: warning: remote_spm_cache_oversized idx={idx} content_length={cl} cap={eff_max_wire_bytes}"
            );
            last_err = Some(format!(
                "presigned archive Content-Length {cl} exceeds cap {eff_max_wire_bytes}"
            ));
            continue;
        }
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dl_path = tmp_dir.path().join(format!("download-{seq}.tar.zst"));
        let mut out = open_file_create_nofollow(&dl_path)?;
        let mut hasher = Sha256::new();
        let mut received = 0u64;
        let mut stream_err: Option<String> = None;
        while let Some(chunk_res) = resp.chunk().await.transpose() {
            match chunk_res {
                Ok(chunk) => {
                    received = received.saturating_add(chunk.len() as u64);
                    if received > eff_max_wire_bytes {
                        stream_err = Some(format!(
                            "presigned archive body exceeded cap {eff_max_wire_bytes}"
                        ));
                        break;
                    }
                    hasher.update(&chunk);
                    if let Err(e) = out.write_all(&chunk) {
                        stream_err = Some(e.to_string());
                        break;
                    }
                }
                Err(e) => {
                    stream_err = Some(e.to_string());
                    break;
                }
            }
        }
        drop(out);
        if let Some(err) = stream_err {
            let _ = fs::remove_file(&dl_path);
            eprintln!("xcloom-worker: warning: remote_spm_cache_stream_failed idx={idx}: {err}");
            last_err = Some(err);
            continue;
        }
        let actual_sha = hex::encode(hasher.finalize());
        if let Some(ref exp) = expected_sha
            && &actual_sha != exp
        {
            let _ = fs::remove_file(&dl_path);
            eprintln!(
                "xcloom-worker: warning: remote_spm_cache_sha_mismatch idx={idx} expected={exp} actual={actual_sha}"
            );
            last_err = Some(format!(
                "presigned SPM archive SHA-256 mismatch: expected {exp}, got {actual_sha}"
            ));
            continue;
        }
        // SHA-256 already verified during the streaming download above.
        let extract_bg = extract.clone();
        let dl_bg = dl_path.clone();
        let extracted = tokio::task::spawn_blocking(move || extract_bg(dl_bg))
            .await
            .context("joining remote SPM extract task")?;
        let _ = fs::remove_file(&dl_path);
        match extracted {
            Ok(value) => {
                return Ok(RemoteArchiveFetch::Hit {
                    namespace: presign.namespace.unwrap_or_else(|| trust.label()),
                    value,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            }
            Err(e) => {
                eprintln!(
                    "xcloom-worker: warning: remote_spm_cache_verify_rejected idx={idx} (possible corruption or cache poisoning): {e:#}"
                );
                last_err = Some(format!("{e:#}"));
            }
        }
    }

    Ok(RemoteArchiveFetch::Miss {
        reason: last_err.unwrap_or_else(|| "remote SPM cache miss".to_string()),
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Presign `key` for writing, build the archive with `pack` on a blocking thread and stream it to
/// the presigned write URL with an explicit `Content-Length`, enforcing `limits.max_wire_bytes`.
/// Hard security invariant: `UntrustedPr` returns `SkippedUntrusted` without contacting any URL.
pub(crate) async fn upload_remote_spm_archive_for<F>(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    artifact: SpmPresignArtifact,
    limits: &BareSpmArchiveLimits,
    pack: F,
) -> Result<BareSpmSaveOutcome>
where
    F: FnOnce(PathBuf) -> Result<PackOutcome> + Send + 'static,
{
    let Some(write_ns) = trust.write_namespace() else {
        return Ok(BareSpmSaveOutcome::SkippedUntrusted);
    };
    let http = build_spm_http_client(cfg.timeout)?;
    let allow_http_loopback = allow_http_loopback_for(cfg);
    let Some(presign) =
        request_remote_spm_presign(&http, cfg, key, trust, artifact, None, Some("put")).await?
    else {
        return Ok(BareSpmSaveOutcome::SkippedReadOnly);
    };
    let Some(raw_write_url) = presign.effective_write_url() else {
        return Ok(BareSpmSaveOutcome::SkippedReadOnly);
    };
    let eff_max_wire_bytes = effective_max_wire_bytes(&presign, limits);
    let valid_url = validate_presigned_transfer_url(raw_write_url, allow_http_loopback)?;

    let tmp_dir = tempfile::Builder::new()
        .prefix("xcloom-remote-spm-up-")
        .tempdir()
        .context("creating temp dir for remote SPM upload")?;
    let archive_path = tmp_dir.path().join("upload.tar.zst");
    let packed = match tokio::task::spawn_blocking(move || pack(archive_path))
        .await
        .context("joining remote SPM pack task")??
    {
        PackOutcome::Packed(p) => p,
        PackOutcome::Skipped(outcome) => return Ok(outcome),
    };
    if packed.wire_bytes > eff_max_wire_bytes {
        return Ok(BareSpmSaveOutcome::SkippedOversized {
            wire_bytes: packed.wire_bytes,
            max_wire_bytes: eff_max_wire_bytes,
        });
    }

    let file = tokio::fs::File::open(&packed.archive_path)
        .await
        .with_context(|| format!("opening packed archive {}", packed.archive_path.display()))?;
    let resp = http
        .put(valid_url)
        .header("content-type", "application/octet-stream")
        .header(reqwest::header::CONTENT_LENGTH, packed.wire_bytes)
        .body(reqwest::Body::from(file))
        .send()
        .await
        .context("uploading SPM cache archive to presigned write URL")?;
    if !resp.status().is_success() {
        bail!("presigned SPM cache PUT failed with HTTP {}", resp.status());
    }
    Ok(BareSpmSaveOutcome::Saved {
        namespace: write_ns,
        repo_count: packed.repo_count,
        file_count: packed.file_count,
        wire_bytes: packed.wire_bytes,
        sha256_hex: packed.sha256_hex,
    })
}

/// Restore bare `repositories/` from the remote presigned SwiftPM cache endpoint.
/// Cache misses and disabled endpoints return `Ok(BareSpmRestoreOutcome::Miss { .. })`.
pub async fn restore_remote_bare_spm(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    dest_source_packages: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<BareSpmRestoreOutcome> {
    let dest = dest_source_packages.to_path_buf();
    let lim = *limits;
    let fetched = fetch_remote_spm_archive_for(
        cfg,
        key,
        trust,
        SpmPresignArtifact::Bare,
        limits,
        move |dl: PathBuf| super::extract_bare_repositories_archive(&dl, &dest, None, &lim),
    )
    .await?;
    Ok(match fetched {
        RemoteArchiveFetch::Hit {
            namespace,
            value: (repo_count, file_count),
            elapsed_ms,
        } => BareSpmRestoreOutcome::Hit {
            namespace,
            repo_count,
            file_count,
            elapsed_ms,
        },
        RemoteArchiveFetch::Miss { reason, elapsed_ms } => {
            BareSpmRestoreOutcome::Miss { reason, elapsed_ms }
        }
    })
}

/// Restore bare `repositories/` from the remote presigned SwiftPM cache (`spm-v2` first,
/// `spm-v1` fallback), verifying every pin commit revision against `resolved_path` before
/// atomically publishing into `dest_source_packages/repositories/`.
pub async fn restore_remote_bare_spm_verified(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    dest_source_packages: &Path,
    resolved_path: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<BareSpmRestoreOutcome> {
    let dest = dest_source_packages.to_path_buf();
    let resolved = resolved_path.to_path_buf();
    let lim = *limits;
    let fetched = fetch_remote_spm_archive_for(
        cfg,
        key,
        trust,
        SpmPresignArtifact::Bare,
        limits,
        move |dl: PathBuf| {
            super::extract_and_verify_bare_repositories_archive(&dl, &dest, &resolved, None, &lim)
        },
    )
    .await?;
    Ok(match fetched {
        RemoteArchiveFetch::Hit {
            namespace,
            value: (repo_count, file_count),
            elapsed_ms,
        } => BareSpmRestoreOutcome::Hit {
            namespace,
            repo_count,
            file_count,
            elapsed_ms,
        },
        RemoteArchiveFetch::Miss { reason, elapsed_ms } => {
            BareSpmRestoreOutcome::Miss { reason, elapsed_ms }
        }
    })
}

/// Upload sanitized bare `repositories/` archive to the presigned write URL for trusted builds.
/// Hard security invariant: `UntrustedPr` returns `SkippedUntrusted` without contacting any URL.
pub async fn save_remote_bare_spm(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    source_packages_dir: &Path,
) -> Result<BareSpmSaveOutcome> {
    save_remote_bare_spm_with_limits(
        cfg,
        key,
        trust,
        source_packages_dir,
        &BareSpmArchiveLimits::default(),
    )
    .await
}

/// Upload sanitized bare `repositories/` archive enforcing `limits.max_wire_bytes` and streaming
/// from disk via `tokio::fs::File` with an explicit `Content-Length` header.
pub async fn save_remote_bare_spm_with_limits(
    cfg: &RemoteSpmCacheConfig,
    key: &BareSpmCacheKey,
    trust: &SpmCacheTrustLevel,
    source_packages_dir: &Path,
    limits: &BareSpmArchiveLimits,
) -> Result<BareSpmSaveOutcome> {
    let src = source_packages_dir.to_path_buf();
    upload_remote_spm_archive_for(
        cfg,
        key,
        trust,
        SpmPresignArtifact::Bare,
        limits,
        move |dst: PathBuf| {
            Ok(match super::pack_bare_repositories_zstd(&src, &dst)? {
                Some(packed) => PackOutcome::Packed(packed),
                None => PackOutcome::Skipped(BareSpmSaveOutcome::SkippedEmpty),
            })
        },
    )
    .await
}
