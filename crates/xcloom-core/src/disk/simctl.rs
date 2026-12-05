use super::types::SimctlDeviceInventory;
use crate::plist_ext::read_plist_preserving_format;
#[cfg(target_os = "macos")]
use crate::simctl_runner::SimctlCommand;
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn normalize_udid(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}

/// Parse the JSON output of `xcrun simctl list devices -j` without invoking external commands.
pub fn parse_simctl_devices_json(raw: &str) -> Result<SimctlDeviceInventory> {
    let val: serde_json::Value =
        serde_json::from_str(raw).context("parsing `xcrun simctl list devices -j` JSON")?;
    let devices_obj = val
        .get("devices")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow::anyhow!("simctl devices JSON missing 'devices' object"))?;

    let mut inv = SimctlDeviceInventory::default();
    for (runtime_id, list_val) in devices_obj {
        let Some(arr) = list_val.as_array() else {
            continue;
        };
        for dev in arr {
            let Some(udid_raw) = dev.get("udid").and_then(|v| v.as_str()) else {
                continue;
            };
            let udid = normalize_udid(udid_raw);
            if udid.is_empty() {
                continue;
            }
            inv.known_udids.insert(udid.clone());
            if let Some(name) = dev.get("name").and_then(|v| v.as_str()) {
                inv.device_names.insert(udid.clone(), name.to_string());
            }
            let state = dev
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if state.eq_ignore_ascii_case("Booted")
                || state.eq_ignore_ascii_case("Booting")
                || state.eq_ignore_ascii_case("ShuttingDown")
            {
                inv.booted_udids.insert(udid.clone());
            }
            let is_available = dev
                .get("isAvailable")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if is_available {
                inv.available_runtimes.insert(runtime_id.clone());
            } else {
                inv.unavailable_udids.insert(udid);
            }
        }
    }
    Ok(inv)
}

/// Parse available runtime identifiers from `xcrun simctl list runtimes -j`.
pub fn parse_simctl_runtimes_json(raw: &str) -> Result<BTreeSet<String>> {
    let val: serde_json::Value =
        serde_json::from_str(raw).context("parsing `xcrun simctl list runtimes -j` JSON")?;
    let runtimes = val
        .get("runtimes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow::anyhow!("simctl runtimes JSON missing 'runtimes' array"))?;
    let mut available = BTreeSet::new();
    for rt in runtimes {
        let is_available = rt
            .get("isAvailable")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if !is_available {
            continue;
        }
        if let Some(id) = rt
            .get("identifier")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            available.insert(id.to_string());
        }
    }
    Ok(available)
}

#[cfg(target_os = "macos")]
fn run_simctl_json_probe(cmd: &SimctlCommand, desc: &str) -> Result<String> {
    let out = cmd.output()?;
    if !out.status.success() {
        bail!(
            "{desc} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    String::from_utf8(out.stdout).with_context(|| format!("decoding `{desc}` UTF-8"))
}

#[cfg(target_os = "macos")]
fn run_simctl_devices_probe(cmd: &SimctlCommand, desc: &str) -> Result<SimctlDeviceInventory> {
    let raw = run_simctl_json_probe(cmd, desc)?;
    parse_simctl_devices_json(&raw)
}

#[cfg(target_os = "macos")]
fn run_simctl_runtimes_probe(cmd: &SimctlCommand, desc: &str) -> Result<BTreeSet<String>> {
    let raw = run_simctl_json_probe(cmd, desc)?;
    parse_simctl_runtimes_json(&raw)
}

pub(super) fn query_live_simctl_inventory() -> Result<SimctlDeviceInventory> {
    #[cfg(not(target_os = "macos"))]
    {
        bail!("xcrun simctl is only available on macOS")
    }
    #[cfg(target_os = "macos")]
    {
        let mut inv = run_simctl_devices_probe(
            &SimctlCommand::list_devices(),
            "xcrun simctl list devices -j",
        )?;
        let previews_inv = run_simctl_devices_probe(
            &SimctlCommand::list_devices_in_set("previews"),
            "xcrun simctl --set previews list devices -j",
        )?;
        inv.known_udids.extend(previews_inv.known_udids);
        inv.booted_udids.extend(previews_inv.booted_udids);
        inv.unavailable_udids.extend(previews_inv.unavailable_udids);
        inv.available_runtimes
            .extend(previews_inv.available_runtimes);
        for (udid, name) in previews_inv.device_names {
            inv.device_names.entry(udid).or_insert(name);
        }
        // Cross-check `simctl list runtimes -j`: if it fails or returns empty (e.g.
        // CoreSimulator restarting or runtime images temporarily unmounted), clear
        // `available_runtimes` so devices are never mass-classified as unavailable.
        match run_simctl_runtimes_probe(
            &SimctlCommand::list_runtimes(),
            "xcrun simctl list runtimes -j",
        ) {
            Ok(runtimes) if !runtimes.is_empty() => {
                inv.available_runtimes.extend(runtimes);
            }
            _ => {
                inv.available_runtimes.clear();
            }
        }
        Ok(inv)
    }
}

#[derive(Debug, Default)]
pub(super) struct SimDevicePlistInfo {
    pub udid: Option<String>,
    pub runtime: Option<String>,
    pub name: Option<String>,
    pub state: Option<i64>,
    pub is_deleted: bool,
}

#[derive(Debug)]
pub(super) enum SimDevicePlistRead {
    Present(SimDevicePlistInfo),
    Missing,
    Unreadable,
}

pub(super) fn read_sim_device_plist(entry_dir: &Path) -> SimDevicePlistRead {
    let p = entry_dir.join("device.plist");
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return SimDevicePlistRead::Missing;
        }
        Err(_) => return SimDevicePlistRead::Unreadable,
    };
    if !meta.file_type().is_file() {
        return SimDevicePlistRead::Unreadable;
    }
    let Ok((dict, _)) = read_plist_preserving_format(&p) else {
        return SimDevicePlistRead::Unreadable;
    };
    let udid = dict
        .get("UDID")
        .and_then(|v| v.as_string())
        .map(normalize_udid)
        .filter(|s| !s.is_empty());
    let runtime = dict
        .get("runtime")
        .and_then(|v| v.as_string())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let name = dict
        .get("name")
        .and_then(|v| v.as_string())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let state = dict.get("state").and_then(|v| v.as_signed_integer());
    let is_deleted = dict
        .get("isDeleted")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    SimDevicePlistRead::Present(SimDevicePlistInfo {
        udid,
        runtime,
        name,
        state,
        is_deleted,
    })
}

pub(super) fn looks_like_uuid(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn preview_device_dir_is_booted(
    dir: &Path,
    dir_name: &str,
    booted_udids: &BTreeSet<String>,
) -> Option<String> {
    let norm = normalize_udid(dir_name);
    if !norm.is_empty() && booted_udids.contains(&norm) {
        return Some(norm);
    }
    if let SimDevicePlistRead::Present(info) = read_sim_device_plist(dir) {
        let udid = info.udid.clone().unwrap_or_else(|| norm.clone());
        if (!udid.is_empty() && booted_udids.contains(&udid)) || matches!(info.state, Some(2..=4)) {
            return Some(if udid.is_empty() {
                dir_name.to_string()
            } else {
                udid
            });
        }
    }
    None
}

pub(super) fn preview_entry_contains_booted_sim(
    entry_path: &Path,
    entry_name: &str,
    booted_udids: &BTreeSet<String>,
) -> Option<String> {
    if let Some(udid) = preview_device_dir_is_booted(entry_path, entry_name, booted_udids) {
        return Some(udid);
    }
    let Ok(meta) = fs::symlink_metadata(entry_path) else {
        return None;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    let Ok(rd) = fs::read_dir(entry_path) else {
        return None;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Ok(cmeta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if cmeta.file_type().is_symlink() {
            continue;
        }
        let cname = child
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Some(udid) = preview_device_dir_is_booted(&child, &cname, booted_udids) {
            return Some(udid);
        }
    }
    None
}

pub(super) fn sim_devices_roots_contain_valid_plist(roots: &[PathBuf]) -> bool {
    for root in roots {
        let Ok(root_meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if fs::symlink_metadata(&p)
                .ok()
                .is_some_and(|m| m.file_type().is_dir())
                && matches!(read_sim_device_plist(&p), SimDevicePlistRead::Present(_))
            {
                return true;
            }
        }
    }
    false
}
