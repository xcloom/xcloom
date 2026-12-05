//! `replay-sim` options and input validation, hydration seed staging, and simulator
//! launch/shim helpers.

use super::*;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use xcloom_repro::{write_sandbox_file_nofollow, ReproCapsulePayload};
#[cfg(target_os = "macos")]
use xcloom_sim::verify_ios_simulator_dylib_file;
use xcloom_sim::{
    parse_simctl_launched_pid, validate_explicit_sim_udid as sim_validate_explicit_udid,
};

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct ReplaySimOptions {
    pub capsule: PathBuf,
    pub key_file: PathBuf,
    pub udid: String,
    pub bundle_id: String,
    pub shim_dylib: Option<PathBuf>,
    pub timeout_secs: u64,
    pub hydrate_container: bool,
    pub serve_http_mocks: bool,
    pub api_rewrite_hosts: Vec<String>,
    pub replay_breadcrumbs: bool,
    pub terminate_existing: bool,
    pub evidence_log: Option<PathBuf>,
    pub restore: bool,
}

/// Validate that `--udid` is an explicit simulator UUID and never the shared-machine-unsafe
/// `"booted"` alias (delegates to `xcloom_sim::validate_explicit_sim_udid`).
pub(crate) fn validate_explicit_sim_udid(udid: &str) -> Result<String> {
    Ok(sim_validate_explicit_udid(udid)?.to_string())
}

pub(super) fn validate_bundle_id(bundle_id: &str) -> Result<String> {
    let trimmed = bundle_id.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid bundle identifier '{trimmed}'");
    }
    Ok(trimmed.to_string())
}

pub(super) fn validate_timeout_secs(timeout_secs: u64) -> Result<Duration> {
    if timeout_secs == 0 || timeout_secs > MAX_REPLAY_TIMEOUT_SECS {
        bail!("invalid `--timeout-secs {timeout_secs}`; expected 1..={MAX_REPLAY_TIMEOUT_SECS}");
    }
    Ok(Duration::from_secs(timeout_secs))
}

/// Convert a scrubbed `serde_json::Value` into a `plist::Value` suitable for writing
/// `Library/Preferences/<bundle_id>.plist`. `Null` entries are omitted cleanly.
pub(crate) fn json_to_plist_value(v: &Value) -> Option<plist::Value> {
    match v {
        Value::Null => None,
        Value::Bool(b) => Some(plist::Value::Boolean(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(plist::Value::Integer(plist::Integer::from(i)))
            } else if let Some(u) = n.as_u64() {
                Some(plist::Value::Integer(plist::Integer::from(u)))
            } else {
                n.as_f64().map(plist::Value::Real)
            }
        }
        Value::String(s) => Some(plist::Value::String(s.clone())),
        Value::Array(items) => {
            let converted: Vec<plist::Value> =
                items.iter().filter_map(json_to_plist_value).collect();
            Some(plist::Value::Array(converted))
        }
        Value::Object(map) => {
            let mut dict = plist::Dictionary::new();
            for (k, val) in map {
                if let Some(pv) = json_to_plist_value(val) {
                    dict.insert(k.clone(), pv);
                }
            }
            Some(plist::Value::Dictionary(dict))
        }
    }
}

fn validate_safe_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        bail!("invalid capsule relative path '{raw}'");
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        bail!("capsule relative path '{raw}' must not be absolute");
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("capsule relative path '{raw}' escapes container root");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("capsule relative path '{raw}' resolved to empty path");
    }
    Ok(clean)
}

fn map_sqlite_slice_container_rel_path(slice_name: &str) -> Result<PathBuf> {
    let rel = validate_safe_relative_path(slice_name)?;
    let first = rel
        .components()
        .next()
        .and_then(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .unwrap_or("");
    if first == "Documents" || first == "Library" {
        Ok(rel)
    } else {
        Ok(Path::new("Documents").join(rel))
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) struct PreparedHydrationSeed {
    pub(super) prefs_rel: PathBuf,
    pub(super) keychain_tsv_rel: PathBuf,
    pub(super) sqlite_rels: Vec<PathBuf>,
}

pub(super) fn prepare_hydration_seed_dir(
    seed_dir: &Path,
    bundle_id: &str,
    payload: &ReproCapsulePayload,
) -> Result<PreparedHydrationSeed> {
    fs::create_dir_all(seed_dir)
        .with_context(|| format!("creating hydration seed dir {}", seed_dir.display()))?;

    let prefs_rel = PathBuf::from(format!("Library/Preferences/{bundle_id}.plist"));
    let plist_root = match json_to_plist_value(&payload.user_defaults_json) {
        Some(plist::Value::Dictionary(dict)) => plist::Value::Dictionary(dict),
        _ => plist::Value::Dictionary(plist::Dictionary::new()),
    };
    let mut plist_bytes = Vec::new();
    plist::to_writer_xml(&mut plist_bytes, &plist_root)
        .context("serializing UserDefaults plist XML")?;
    write_sandbox_file_nofollow(seed_dir, &prefs_rel, &plist_bytes)?;

    write_sandbox_file_nofollow(
        seed_dir,
        Path::new("Library/Application Support/xcloom-repro/user_defaults.json"),
        &serde_json::to_vec_pretty(&payload.user_defaults_json)?,
    )?;
    write_sandbox_file_nofollow(
        seed_dir,
        Path::new("Library/Application Support/xcloom-repro/virtual_clock.json"),
        &serde_json::to_vec_pretty(&payload.virtual_clock)?,
    )?;
    write_sandbox_file_nofollow(
        seed_dir,
        Path::new("Library/Application Support/xcloom-repro/keychain_shadow.json"),
        &serde_json::to_vec_pretty(&payload.keychain_shadow)?,
    )?;
    let keychain_tsv = payload.keychain_shadow.to_tsv()?;
    let keychain_tsv_rel =
        PathBuf::from("Library/Application Support/xcloom-repro/keychain_shadow.tsv");
    write_sandbox_file_nofollow(seed_dir, &keychain_tsv_rel, keychain_tsv.as_bytes())?;
    write_sandbox_file_nofollow(
        seed_dir,
        Path::new("Library/Application Support/xcloom-repro/breadcrumbs.json"),
        &serde_json::to_vec_pretty(&payload.ui_breadcrumbs)?,
    )?;

    let mut sqlite_rels = Vec::new();
    for (name, bytes) in &payload.sqlite_slices {
        let rel = map_sqlite_slice_container_rel_path(name)?;
        write_sandbox_file_nofollow(seed_dir, &rel, bytes)?;
        sqlite_rels.push(rel);
    }

    Ok(PreparedHydrationSeed {
        prefs_rel,
        keychain_tsv_rel,
        sqlite_rels,
    })
}

/// Parse the launched process PID from `xcrun simctl launch` stdout (`<bundle_id>: <PID>`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_simctl_launch_pid(stdout: &str, bundle_id: &str) -> Result<u32> {
    if let Some(pid) = parse_simctl_launched_pid(stdout, bundle_id) {
        return Ok(pid);
    }
    // Fallback: accept `<any_bundle_id>: <pid>` if simctl echoed canonicalized bundle casing.
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some((_, right)) = line.rsplit_once(':') {
            let pid_str = right.trim();
            if let Ok(pid) = pid_str.parse::<u32>()
                && pid > 0
            {
                return Ok(pid);
            }
        }
    }
    bail!(
        "failed to parse launched PID for '{bundle_id}' from simctl launch stdout: {:?}",
        stdout.trim()
    )
}

#[cfg(target_os = "macos")]
pub(super) fn verify_ios_simulator_shim_dylib(
    path: &Path,
) -> Result<xcloom_sim::MachOBuildVersion> {
    let sym_meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat shim dylib {}", path.display()))?;
    if sym_meta.file_type().is_symlink() {
        bail!("refusing symlink shim dylib {}", path.display());
    }
    if !sym_meta.is_file() {
        bail!("shim dylib is not a regular file: {}", path.display());
    }
    if !path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.ends_with(".dylib"))
    {
        bail!("shim path '{}' must end with `.dylib`", path.display());
    }
    verify_ios_simulator_dylib_file(path)
}
