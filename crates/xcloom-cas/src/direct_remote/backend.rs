//! Remote direct-CAS backend selection (HTTP control plane, S3/R2, or a local file
//! root) and the file helpers the file backend uses.

use super::*;

#[derive(Clone)]
pub(crate) enum DirectRemoteCasBackend {
    Http {
        http: Client,
    },
    S3 {
        client: Box<S3Client>,
        key_prefix: String,
    },
    File {
        root: PathBuf,
    },
}

pub(super) fn parse_s3_or_r2_uri(raw: &str) -> Result<(String, String, bool)> {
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

pub(super) fn resolve_s3_config_from_env(bucket: String, is_r2: bool) -> Result<S3Config> {
    let env_nonempty = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Ok(v) = std::env::var(k) {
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
    let endpoint = env_nonempty(&["XCLOOM_S3_ENDPOINT", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL"])
        .or_else(|| {
            (!is_r2).then(|| format!("https://s3.{region}.amazonaws.com"))
        })
        .ok_or_else(|| {
            anyhow!(
                "r2:// remote CAS requires XCLOOM_S3_ENDPOINT or AWS_ENDPOINT_URL (e.g. https://<account-id>.r2.cloudflarestorage.com)"
            )
        })?;
    let access_key =
        env_nonempty(&["XCLOOM_S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID"]).ok_or_else(|| {
            anyhow!("S3/R2 remote CAS requires AWS_ACCESS_KEY_ID (or XCLOOM_S3_ACCESS_KEY)")
        })?;
    let secret_key =
        env_nonempty(&["XCLOOM_S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY"]).ok_or_else(|| {
            anyhow!("S3/R2 remote CAS requires AWS_SECRET_ACCESS_KEY (or XCLOOM_S3_SECRET_KEY)")
        })?;
    Ok(S3Config {
        endpoint,
        region,
        bucket,
        access_key,
        secret_key,
    })
}

pub(crate) fn s3_join_key(prefix: &str, rel: &str) -> String {
    if prefix.is_empty() {
        rel.to_string()
    } else {
        format!("{prefix}/{rel}")
    }
}

pub(super) fn parse_file_remote_cas_root(raw: &str) -> Result<PathBuf> {
    let rest = raw
        .strip_prefix("file://")
        .ok_or_else(|| anyhow!("expected file:// URI, got '{raw}'"))?;
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        bail!("invalid empty file:// remote CAS path");
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        bail!("file:// remote CAS path must be absolute (got '{trimmed}')");
    }
    Ok(path)
}

pub(crate) fn write_atomic_file_bytes(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("committing {}", dest.display()));
    }
    Ok(())
}
