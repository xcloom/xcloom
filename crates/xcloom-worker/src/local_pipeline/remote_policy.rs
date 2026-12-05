//! Remote job build settings and App Store Connect write/auth policy.

use anyhow::{bail, Result};
use serde_json::Value;
use std::sync::Arc;
use xcloom_asc::AscCredentials;

/// Run the full XCLoom build / archive / TestFlight pipeline locally on a single Mac (zero server needed),
/// backed by an in-process LLVM CAS gRPC server (`~/.cache/xcloom/cas-l1` or `XCLOOM_LOCAL_CAS_DIR`).
pub fn parse_remote_allow_asc_writes(extra: &Value) -> bool {
    extra
        .get("allow_asc_writes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn build_remote_inc_archive_extra_settings(
    extra_settings: &[String],
    export_upload_symbols: bool,
) -> Vec<String> {
    let dwarf_fmt = if !export_upload_symbols {
        "DEBUG_INFORMATION_FORMAT=dwarf"
    } else {
        "DEBUG_INFORMATION_FORMAT=dwarf-with-dsym"
    };
    let mut inc_extra: Vec<String> = Vec::new();
    // Default Debug incremental archive builds to `ENABLE_DEBUG_DYLIB=NO` unless the repo's
    // own `extra_settings` explicitly override it (and `archive.rs` preserves any linked dylib).
    if !extra_settings
        .iter()
        .any(|s| s.starts_with("ENABLE_DEBUG_DYLIB="))
    {
        inc_extra.push("ENABLE_DEBUG_DYLIB=NO".into());
    }
    inc_extra.extend(
        extra_settings
            .iter()
            .filter(|s| {
                !s.starts_with("DEPLOYMENT_POSTPROCESSING=")
                    && !s.starts_with("STRIP_INSTALLED_PRODUCT=")
                    && !s.starts_with("COPY_PHASE_STRIP=")
                    && !s.starts_with("DEBUG_INFORMATION_FORMAT=")
            })
            .cloned(),
    );
    inc_extra.extend([
        dwarf_fmt.to_string(),
        "DEPLOYMENT_POSTPROCESSING=NO".into(),
        "STRIP_INSTALLED_PRODUCT=NO".into(),
        "COPY_PHASE_STRIP=NO".into(),
    ]);
    inc_extra
}

pub fn absorb_pack_ipa_result(
    res: Result<xcloom_pack::PackedIpaResult>,
    asc_write_log: &Arc<std::sync::Mutex<Vec<String>>>,
) -> Result<xcloom_pack::PackedIpaResult> {
    match res {
        Ok(packed) => {
            if let Ok(mut g) = asc_write_log.lock() {
                g.extend(packed.asc_write_calls.iter().cloned());
            }
            Ok(packed)
        }
        Err(e) => {
            let writes = xcloom_asc::extract_asc_write_calls(&e);
            if !writes.is_empty()
                && let Ok(mut g) = asc_write_log.lock()
            {
                g.extend(writes);
            }
            Err(e)
        }
    }
}

pub struct RemoteAscPolicy {
    pub auth_flags: Vec<String>,
}

pub fn resolve_remote_asc_policy(
    allow_asc_writes: bool,
    mode: &str,
    dry_run: bool,
    asc_creds: Option<&AscCredentials>,
) -> Result<RemoteAscPolicy> {
    if mode == "testflight" && !dry_run {
        if !allow_asc_writes {
            bail!(
                "remote testflight upload requires `--allow-asc-writes` (or `allow-asc-writes: true` in GitHub Actions; ASC writes are disabled by default)"
            );
        }
        if asc_creds.is_none() {
            bail!("testflight upload requires local App Store Connect credentials on this signing worker");
        }
    }
    let auth_flags = if mode == "archive" || mode == "testflight" {
        resolve_local_asc_auth_flags(allow_asc_writes, asc_creds)
    } else {
        Vec::new()
    };
    Ok(RemoteAscPolicy { auth_flags })
}

pub(crate) fn resolve_local_asc_auth_flags(
    allow_asc_writes: bool,
    asc_creds: Option<&AscCredentials>,
) -> Vec<String> {
    if !allow_asc_writes {
        return Vec::new();
    }
    match asc_creds {
        Some(creds) => vec![
            "-allowProvisioningUpdates".into(),
            "-authenticationKeyPath".into(),
            creds.p8_path.to_string_lossy().into_owned(),
            "-authenticationKeyID".into(),
            creds.key_id.clone(),
            "-authenticationKeyIssuerID".into(),
            creds.issuer_id.clone(),
        ],
        None => Vec::new(),
    }
}

pub fn resolve_local_allow_asc_auto_provision(
    allow_asc_writes: bool,
    use_xcode_export: bool,
) -> bool {
    allow_asc_writes && !use_xcode_export
}
