use crate::redact::{redact_query_values, redact_url, truncate_chars};
use crate::upload::{AscSleeper, RetryPolicy, UploadOperation};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use md5::Md5;
use reqwest::Client;
use sha2::Digest;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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

pub(crate) fn backoff_delay(
    policy: &RetryPolicy,
    attempt: u32,
    retry_after: Option<Duration>,
) -> Duration {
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
pub(crate) const JWT_BACKDATE_SECS: u64 = 30;

/// Parse `Retry-After` as delta-seconds or an HTTP-date (RFC 9110 section 10.2.3). A delay of
/// zero or a date in the past is `None`, so the caller's exponential backoff applies instead of
/// retrying in a tight loop.
pub(crate) fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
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

pub(crate) fn md5_hex_streaming(path: &Path) -> Result<String> {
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
pub(crate) enum ChunkSource {
    Memory(Bytes),
    File(Arc<PathBuf>),
}

impl ChunkSource {
    pub(crate) async fn read(&self, offset: u64, length: u64) -> Result<Bytes> {
        match self {
            Self::Memory(b) => Ok(b.slice(offset as usize..(offset + length) as usize)),
            Self::File(p) => {
                let p = p.clone();
                tokio::task::spawn_blocking(move || read_file_range(&p, offset, length)).await?
            }
        }
    }
}

pub(crate) fn read_file_range(path: &Path, offset: u64, length: u64) -> Result<Bytes> {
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

pub(crate) async fn upload_chunk_with_retry(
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
