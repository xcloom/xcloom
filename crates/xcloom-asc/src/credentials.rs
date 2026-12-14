use crate::chunk::JWT_BACKDATE_SECS;
use crate::provision;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE_NO_PAD,
};
use base64::Engine;
use ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use serde_json::json;
use sha2::Digest;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

pub(crate) fn default_inline_asc_key_dir() -> PathBuf {
    if cfg!(test) || xcloom_core::config::is_cargo_test_process() {
        std::env::temp_dir().join(format!("xcloom-asc-inline-keys-{}", std::process::id()))
    } else {
        xcloom_core::cache_root::cache_root().join("asc-inline-keys")
    }
}

pub(crate) fn materialize_inline_asc_private_key(
    key_dir: &Path,
    key_id: &str,
    pem: &str,
) -> Result<PathBuf> {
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
