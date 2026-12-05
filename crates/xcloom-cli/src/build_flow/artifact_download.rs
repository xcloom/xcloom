//! Downloads build artifacts from presigned URLs: redirect-free client, URL and artifact-kind
//! checks, and bounded unpacking of `--download-app` `.app.zip` archives.

use super::is_loopback_host;

use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use reqwest::Client;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Maximum compressed `.app.zip` artifact size accepted by `--download-app` (512 MiB).
pub(crate) const MAX_DOWNLOAD_APP_ZIP_BYTES: u64 = 512 * 1024 * 1024;
const MAX_DOWNLOAD_APP_ENTRIES: usize = 65_536;
const MAX_DOWNLOAD_APP_SINGLE_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_DOWNLOAD_APP_UNPACK_BYTES: u64 = 1024 * 1024 * 1024;

/// Remove a URL's query and fragment before interpolating it into error messages
/// (presigned R2/S3 URLs carry SigV4 credentials in query parameters).
fn redact_presigned_url_for_error(raw: &str) -> String {
    match raw.find(['?', '#']) {
        Some(i) => format!("{}?<redacted>", &raw[..i]),
        None => raw.to_string(),
    }
}

fn redact_query_values_for_error(text: &str, url: &str) -> String {
    let mut out = text.to_string();
    if let Some(q) = url.split_once('?').map(|(_, q)| q) {
        let q = q.split('#').next().unwrap_or(q);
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

/// Validate a presigned artifact download redirect target (`Location` header).
/// Allows ONLY `https://` URLs or loopback `http://127.0.0.1` / `http://localhost` / `http://[::1]`
/// (for local tests), rejecting cleartext non-loopback `http://`, `file://`, relative paths,
/// missing hosts, and embedded credentials.
pub(crate) fn validate_presigned_download_url(loc: &str) -> Result<reqwest::Url> {
    let trimmed = loc.trim();
    if trimmed.is_empty() {
        bail!("empty presigned redirect Location header");
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
        anyhow::anyhow!(
            "invalid presigned redirect URL '{}': {e}",
            redact_presigned_url_for_error(trimmed)
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!(
            "refusing presigned redirect URL with embedded credentials '{}'",
            redact_presigned_url_for_error(trimmed)
        );
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        bail!(
            "refusing presigned redirect URL without host '{}'",
            redact_presigned_url_for_error(trimmed)
        );
    };
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_host(host) => Ok(parsed),
        scheme => bail!(
            "refusing presigned redirect URL with disallowed scheme/host '{scheme}://{host}' (only https:// or loopback http:// is allowed)"
        ),
    }
}

fn validate_expected_artifact_kind(
    build_id: &str,
    expected_kind: Option<&str>,
    actual_kind: Option<&str>,
) -> Result<()> {
    if let (Some(expected), Some(actual)) = (expected_kind, actual_kind)
        && !actual.eq_ignore_ascii_case(expected)
    {
        bail!("artifact for {build_id} has kind '{actual}', expected '{expected}'");
    }
    Ok(())
}

/// An HTTP client that never follows redirects. Artifact downloads take this type rather than a
/// plain [`Client`] so a presigned `Location` is always validated here and fetched without the
/// `Authorization` header, whichever client the caller holds.
#[derive(Clone)]
pub(crate) struct NoRedirectClient(Client);

impl NoRedirectClient {
    /// The one client a remote build uses for its API calls, SSE stream, and artifact downloads,
    /// so the download reuses the connection the stream already opened.
    pub(crate) fn for_remote_build() -> Result<Self> {
        xcloom_core::http_client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .pool_max_idle_per_host(16)
            .timeout(Duration::from_secs(300))
            .build()
            .map(Self)
            .context("building remote build HTTP client")
    }

    pub(crate) fn http(&self) -> &Client {
        &self.0
    }

    /// Loopback-only variant for tests: skips the trust-store load.
    #[cfg(test)]
    pub(crate) fn loopback() -> Self {
        Self(
            xcloom_core::http_client::loopback_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("loopback client builds"),
        )
    }
}

struct OpenedArtifactDownload {
    resp: reqwest::Response,
    #[allow(dead_code)]
    artifact_kind: Option<String>,
}

/// Request `GET {base}/v1/builds/{build_id}/artifact?redirect=1` using a no-redirect HTTP client.
/// If the server replies `302`/`307`/`303`, validate `X-XCLoom-Artifact-Kind` on the redirect
/// response, validate `Location` via [`validate_presigned_download_url`], and issue a second `GET`
/// with ZERO `Authorization` header so XCLoom's Bearer token never leaks to external object storage.
/// If the server replies `200 OK` (local-disk mode or older server), stream directly from that body.
async fn open_build_artifact_download(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    expected_kind: Option<&str>,
    label: &str,
) -> Result<OpenedArtifactDownload> {
    let http = http.http();
    let base = base_url.trim_end_matches('/');
    let first = http
        .get(format!("{base}/v1/builds/{build_id}/artifact?redirect=1"))
        .bearer_auth(token)
        .send()
        .await
        .with_context(|| format!("downloading {label} for {build_id}"))?;

    let first_status = first.status();
    let artifact_kind = first
        .headers()
        .get("x-xcloom-artifact-kind")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if matches!(
        first_status,
        reqwest::StatusCode::FOUND
            | reqwest::StatusCode::TEMPORARY_REDIRECT
            | reqwest::StatusCode::SEE_OTHER
    ) {
        validate_expected_artifact_kind(build_id, expected_kind, artifact_kind.as_deref())?;
        let raw_loc = first
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{label} download for {build_id} returned HTTP {first_status} without a Location header"
                )
            })?;
        let target_url = validate_presigned_download_url(&raw_loc)?;
        drop(first);

        let second = http.get(target_url).send().await.map_err(|e| {
            let msg = redact_query_values_for_error(&e.to_string(), &raw_loc);
            anyhow::anyhow!(
                "downloading {label} for {build_id} from presigned storage failed: {msg}"
            )
        })?;
        let second_status = second.status();
        if !second_status.is_success() {
            let body = second.text().await.unwrap_or_default();
            let snippet: String = body.trim().chars().take(512).collect();
            bail!(
                "{label} presigned download for {build_id} failed (HTTP {second_status}): {snippet}"
            );
        }
        return Ok(OpenedArtifactDownload {
            resp: second,
            artifact_kind,
        });
    }

    if !first_status.is_success() {
        let t = first.text().await.unwrap_or_default();
        bail!("{label} download for {build_id} failed (HTTP {first_status}): {t}");
    }

    validate_expected_artifact_kind(build_id, expected_kind, artifact_kind.as_deref())?;
    Ok(OpenedArtifactDownload {
        resp: first,
        artifact_kind,
    })
}

/// Download a finished remote build's unsigned `.app.zip` artifact with a no-redirect client
/// (safely following a `302`/`307`/`303` presigned redirect with zero `Authorization` forwarding),
/// stream it into a temporary file capped at 512 MiB, unpack strictly confined into `dest_dir`,
/// and return the verified `*.app` bundle path.
pub(crate) async fn download_and_unpack_unsigned_app(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    dest_dir: &Path,
) -> Result<PathBuf> {
    download_and_unpack_unsigned_app_with_cap(
        http,
        base_url,
        token,
        build_id,
        dest_dir,
        MAX_DOWNLOAD_APP_ZIP_BYTES,
    )
    .await
}

pub(super) async fn download_and_unpack_unsigned_app_with_cap(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    dest_dir: &Path,
    max_zip_bytes: u64,
) -> Result<PathBuf> {
    use std::io::Write;

    let opened = open_build_artifact_download(
        http,
        base_url,
        token,
        build_id,
        Some("app_bundle"),
        "unsigned .app artifact",
    )
    .await?;
    let resp = opened.resp;
    if let Some(cl_hdr) = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        && let Ok(cl) = cl_hdr.trim().parse::<u64>()
        && cl > max_zip_bytes
    {
        bail!(
            "unsigned .app artifact for {build_id} ({cl} bytes) exceeds {} byte limit",
            max_zip_bytes
        );
    }

    if let Ok(sm) = fs::symlink_metadata(dest_dir)
        && sm.file_type().is_symlink()
    {
        bail!(
            "refusing symlinked --download-app output directory '{}'",
            dest_dir.display()
        );
    }
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("creating --download-app directory '{}'", dest_dir.display()))?;

    let mut tmp_zip = tempfile::NamedTempFile::new_in(dest_dir)
        .with_context(|| format!("creating temp zip in '{}'", dest_dir.display()))?;
    let mut total = 0u64;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.context("reading unsigned .app artifact stream")?;
        let next = total.saturating_add(chunk.len() as u64);
        if next > max_zip_bytes {
            bail!(
                "unsigned .app artifact for {build_id} exceeds {} byte limit",
                max_zip_bytes
            );
        }
        tmp_zip
            .write_all(&chunk)
            .context("writing unsigned .app artifact temp file")?;
        total = next;
    }
    tmp_zip.flush()?;

    xcloom_pack::unpack_ipa_confined_with_limits(
        tmp_zip.path(),
        dest_dir,
        MAX_DOWNLOAD_APP_ENTRIES,
        MAX_DOWNLOAD_APP_SINGLE_ENTRY_BYTES,
        MAX_DOWNLOAD_APP_UNPACK_BYTES,
    )
    .with_context(|| format!("unpacking unsigned .app artifact for {build_id}"))?;

    let search_dir = if dest_dir.join("Payload").is_dir()
        && crate::ota_cli::locate_app_in_extracted_dir(dest_dir).is_err()
    {
        dest_dir.join("Payload")
    } else {
        dest_dir.to_path_buf()
    };
    let app_dir = crate::ota_cli::locate_app_in_extracted_dir(&search_dir)
        .with_context(|| format!("locating unpacked *.app inside {}", dest_dir.display()))?;
    if crate::ota_cli::find_app_info_plist(&app_dir).is_none() {
        bail!(
            "unpacked bundle '{}' is missing Info.plist",
            app_dir.display()
        );
    }
    Ok(app_dir)
}

/// Download a finished build's `.ipa` using a no-redirect client (safely following `302`/`307`/`303`
/// presigned redirects without forwarding `Authorization`) and streaming directly to disk; fails
/// loudly on non-2xx instead of writing an error body.
pub(crate) async fn download_artifact(
    http: &NoRedirectClient,
    base_url: &str,
    token: &str,
    build_id: &str,
    out: &Path,
) -> Result<u64> {
    use std::io::Write;

    let opened =
        open_build_artifact_download(http, base_url, token, build_id, Some("ipa"), "artifact")
            .await?;
    let tmp = out.with_extension("ipa.partial");
    let mut file = fs::File::create(&tmp)
        .with_context(|| format!("creating partial artifact '{}'", tmp.display()))?;
    let mut total = 0u64;
    let mut stream = opened.resp.bytes_stream();
    let write_res: Result<()> = async {
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.context("reading artifact download stream")?;
            file.write_all(&chunk)
                .with_context(|| format!("writing partial artifact '{}'", tmp.display()))?;
            total = total.saturating_add(chunk.len() as u64);
        }
        file.flush()
            .with_context(|| format!("flushing partial artifact '{}'", tmp.display()))?;
        Ok(())
    }
    .await;
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, out).with_context(|| {
        format!(
            "moving downloaded artifact '{}' to '{}'",
            tmp.display(),
            out.display()
        )
    })?;
    Ok(total)
}
