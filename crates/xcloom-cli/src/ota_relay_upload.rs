//! Relay HTTP OTA upload client: streaming single-PUT and chunked R2 multipart protocol.

use anyhow::{anyhow, bail, Context, Result};
use axum::http::{header, StatusCode};
use bytes::Bytes;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::Duration;
use xcloom_pack::ota::percent_encode_url_param;

use super::no_redirect_http_client;

/// IPAs larger than 64 MiB use R2 multipart upload to stay under Cloudflare's 100 MB request-body cap.
pub(crate) const OTA_MULTIPART_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const OTA_MULTIPART_PART_BYTES: u64 = 64 * 1024 * 1024;
const OTA_UPLOAD_TOKEN_HEADER: &str = "x-xcloom-upload-token";
const MAX_OTA_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;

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
