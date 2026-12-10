//! Validated `SIMCTL_CHILD_*` environment construction for instrumented simulator launches.

use anyhow::{bail, Result};
use rand::TryRng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Generate a fresh per-launch 256-bit (64 lowercase hex characters) CSPRNG bearer token for
/// authenticating loopback control planes (`XCLOOM_RUNNER_TOKEN`).
pub fn generate_runner_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG failed");
    hex::encode(bytes)
}

/// Declarative runtime instrumentation specification translated into `SIMCTL_CHILD_*`
/// environment variables for `xcrun simctl launch`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SimInstrumentedLaunchSpec {
    #[serde(default)]
    pub dylib_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feel_report_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feel_hitch_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_epoch_ms: Option<i64>,
    #[serde(default)]
    pub virtual_clock_frozen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vp_config_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chaos_proxy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
}

fn validate_env_value(field: &str, value: &str) -> Result<String> {
    if value.is_empty() {
        bail!("{field} must not be empty");
    }
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        bail!("{field} must not contain newline, carriage return, or NUL bytes");
    }
    Ok(value.to_string())
}

fn validate_env_path(field: &str, path: &Path) -> Result<String> {
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{field} path must be valid UTF-8"))?;
    validate_env_value(field, raw)
}

fn validate_insert_dylib_path(path: &Path) -> Result<String> {
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("DYLD_INSERT_LIBRARIES path must be valid UTF-8"))?;
    if raw.is_empty() {
        bail!("DYLD_INSERT_LIBRARIES path must not be empty");
    }
    if !raw.starts_with('/') {
        bail!("DYLD_INSERT_LIBRARIES path '{raw}' must be an absolute path");
    }
    if raw.contains(':') {
        bail!("DYLD_INSERT_LIBRARIES path '{raw}' must not contain ':'");
    }
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!("DYLD_INSERT_LIBRARIES path '{raw}' must not contain control characters");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("DYLD_INSERT_LIBRARIES path '{raw}' must not contain '..'");
    }
    if !raw.ends_with(".dylib") {
        bail!("DYLD_INSERT_LIBRARIES path '{raw}' must end with .dylib");
    }
    Ok(raw.to_string())
}

fn validate_env_key(key: &str) -> Result<&str> {
    if key.is_empty() {
        bail!("extra_env key must not be empty");
    }
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        bail!("invalid environment variable name '{key}'");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        bail!("invalid environment variable name '{key}'");
    }
    Ok(key)
}

/// Build the deterministic `SIMCTL_CHILD_*` environment map for `xcrun simctl launch`.
///
/// Pure and platform-independent: validates every `.dylib` path (rejecting relative paths,
/// colons, newlines, `..`, and non-`.dylib` paths) and prefixes every variable with
/// `SIMCTL_CHILD_`.
pub fn build_simctl_launch_env(
    spec: &SimInstrumentedLaunchSpec,
) -> Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();

    if !spec.dylib_paths.is_empty() {
        let mut validated = Vec::with_capacity(spec.dylib_paths.len());
        for dylib in &spec.dylib_paths {
            validated.push(validate_insert_dylib_path(dylib)?);
        }
        env.insert(
            "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES".to_string(),
            validated.join(":"),
        );
    }

    if let Some(ref report_path) = spec.feel_report_path {
        env.insert(
            "SIMCTL_CHILD_XCLOOM_FEEL_REPORT_PATH".to_string(),
            validate_env_path("feel_report_path", report_path)?,
        );
    }

    if let Some(hitch_ms) = spec.feel_hitch_ms {
        if !hitch_ms.is_finite() || hitch_ms <= 0.0 {
            bail!("feel_hitch_ms must be finite and > 0.0 (got {hitch_ms})");
        }
        let formatted = format!("{hitch_ms:.2}");
        env.insert(
            "SIMCTL_CHILD_XCLOOM_FEEL_HITCH_MS".to_string(),
            formatted.clone(),
        );
        env.insert("SIMCTL_CHILD_XCLOOM_HITCH_BUDGET_MS".to_string(), formatted);
    }

    if let Some(epoch_ms) = spec.virtual_epoch_ms {
        env.insert(
            "SIMCTL_CHILD_XCLOOM_VIRTUAL_EPOCH_MS".to_string(),
            epoch_ms.to_string(),
        );
        if spec.virtual_clock_frozen {
            env.insert(
                "SIMCTL_CHILD_XCLOOM_VIRTUAL_CLOCK_FROZEN".to_string(),
                "1".to_string(),
            );
        }
    }

    if let Some(ref replay_url) = spec.replay_url {
        env.insert(
            "SIMCTL_CHILD_XCLOOM_REPLAY_URL".to_string(),
            validate_env_value("replay_url", replay_url)?,
        );
    }

    if let Some(ref vp_config_path) = spec.vp_config_path {
        env.insert(
            "SIMCTL_CHILD_XCLOOM_VP_CONFIG_PATH".to_string(),
            validate_env_path("vp_config_path", vp_config_path)?,
        );
    }

    if let Some(ref chaos_proxy_url) = spec.chaos_proxy_url {
        env.insert(
            "SIMCTL_CHILD_XCLOOM_CHAOS_PROXY_URL".to_string(),
            validate_env_value("chaos_proxy_url", chaos_proxy_url)?,
        );
    }

    if let Some(ref api_base_url) = spec.api_base_url {
        env.insert(
            "SIMCTL_CHILD_XCLOOM_API_BASE_URL".to_string(),
            validate_env_value("api_base_url", api_base_url)?,
        );
    }

    for (raw_key, raw_val) in &spec.extra_env {
        let valid_key = validate_env_key(raw_key)?;
        let base_key = valid_key.strip_prefix("SIMCTL_CHILD_").unwrap_or(valid_key);
        if base_key == "DYLD_INSERT_LIBRARIES" {
            bail!("set dylib_paths instead of passing DYLD_INSERT_LIBRARIES in extra_env");
        }
        if base_key.starts_with("DYLD_") {
            bail!("passing loader override '{base_key}' in extra_env is forbidden; use --dylib for DYLD_INSERT_LIBRARIES");
        }
        if raw_val.contains('\n') || raw_val.contains('\r') || raw_val.contains('\0') {
            bail!("extra_env value for '{valid_key}' must not contain newline or NUL bytes");
        }
        let prefixed = if valid_key.starts_with("SIMCTL_CHILD_") {
            valid_key.to_string()
        } else {
            format!("SIMCTL_CHILD_{valid_key}")
        };
        env.insert(prefixed, raw_val.clone());
    }

    // Always provision a fresh per-launch CSPRNG `XCLOOM_RUNNER_TOKEN` unless the caller already
    // supplied a non-empty token, so injected loopback control planes never start unauthenticated.
    match env.get("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN") {
        Some(existing) if !existing.trim().is_empty() => {}
        Some(_) => bail!("XCLOOM_RUNNER_TOKEN in extra_env must not be empty"),
        None => {
            env.insert(
                "SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN".to_string(),
                generate_runner_token(),
            );
        }
    }

    Ok(env)
}

pub(crate) fn validate_bundle_id(bundle_id: &str) -> Result<&str> {
    let trimmed = bundle_id.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid bundle identifier '{trimmed}'");
    }
    Ok(trimmed)
}
