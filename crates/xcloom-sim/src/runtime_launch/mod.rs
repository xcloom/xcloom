//! Real `iphonesimulator` dylib compilation, `SIMCTL_CHILD_*` environment construction,
//! APFS container hydration, bounded `simctl launch --console` orchestration, and RAII
//! `sim-boot` lifecycle management.

pub mod container;
pub mod dylib_compile;
pub mod launch;
pub mod launch_env;
pub mod live;
pub mod location_guard;
pub mod macho_verify;
pub mod signal;
pub mod simctl_ops;
pub mod user_defaults;

#[cfg(test)]
mod tests;

pub use crate::udid::validate_explicit_sim_udid;
pub use container::{
    clear_app_data_container_contents, clear_sim_app_state, get_simulator_app_data_container,
    hydrate_container_dir, hydrate_simulator_app_container, resolve_sim_app_data_container,
    validate_simulator_data_container_path, ClearAppContainerReport, HydrationCounts,
    HydrationReport, MUTABLE_APP_STATE_SUBDIRS,
};
pub use dylib_compile::{
    compile_ios_simulator_dylib, compile_ios_simulator_dylib_with_libraries,
    compile_ios_simulator_objc_dylib, ensure_cached_ios_simulator_objc_dylib, host_simulator_arch,
    CompiledSimDylib,
};
pub use launch::{
    launch_instrumented_sim_app, launch_instrumented_sim_app_cancellable,
    launch_instrumented_sim_app_with_cancel_cleanup, launch_instrumented_sim_app_with_terminate,
    parse_sim_launchctl_running_pid, SimLaunchResult,
};
pub use launch_env::{build_simctl_launch_env, generate_runner_token, SimInstrumentedLaunchSpec};
pub use live::{SimLiveLaunch, SimLiveReadyState};
pub use location_guard::{
    build_location_watchdog_spec, clear_stale_sim_location_if_dirty,
    clear_stale_sim_location_if_dirty_in_with, has_dirty_sim_location_marker,
    mark_sim_location_dirty, mark_sim_location_dirty_in_with_pid_and_start,
    mark_sim_location_dirty_with_pid, read_dirty_sim_location_marker,
    read_dirty_sim_location_marker_in, remove_dirty_sim_location_marker,
    remove_dirty_sim_location_marker_in, sim_dirty_location_marker_path,
    sim_dirty_location_marker_path_in, DirtySimLocationMarker, SimLocationGuard,
};
pub use macho_verify::{
    detect_app_crash_in_output, detect_dyld_load_error, extract_macho_text_entitlements_section,
    inspect_app_bundle_app_groups, parse_lipo_archs_contains_host, parse_otool_build_version,
    read_sim_app_group_entitlements, verify_ios_simulator_dylib_file,
    verify_otool_ios_simulator_platform, AppGroupsInspection, MachOBuildPlatform,
    MachOBuildVersion,
};
pub use signal::is_launch_signal_cancelled;
pub use simctl_ops::{
    simctl_location_clear, simctl_location_set_cancellable, simctl_privacy_cancellable,
    simctl_privacy_grant_location_cancellable, simctl_push_apns_cancellable,
};
pub use user_defaults::{
    diff_plist_files, diff_plist_values, export_all_sim_user_defaults, export_sim_user_defaults,
    export_sim_user_defaults_domain, import_or_delete_sim_user_defaults,
    import_or_delete_sim_user_defaults_domain, list_container_user_defaults_domains,
    list_preferences_dir_domains, normalize_plist_to_xml1, read_sim_user_defaults,
    read_sim_user_defaults_domain, sim_user_defaults_domain_path,
    sim_user_defaults_plist_path_for_domain, sync_all_sim_user_defaults_from_snapshot,
    sync_all_sim_user_defaults_from_snapshot_lenient, validate_user_defaults_domain_name,
    verify_sim_user_defaults_readback_matches,
};

#[cfg(unix)]
pub use xcloom_core::process_guard::is_process_alive;
pub use xcloom_core::process_guard::{
    process_start_time, unix_signal_from_name, unix_signal_name, ParentDeathWatchdogSpec,
    WatchdogAction,
};

#[cfg(all(test, target_os = "macos"))]
use launch::run_cancellable_pgid_command;
#[cfg(target_os = "macos")]
use launch_env::validate_bundle_id;
#[cfg(test)]
use location_guard::{register_in_process_location, unregister_in_process_location};
#[cfg(all(test, any(target_os = "macos", test)))]
use user_defaults::SimDeviceTmpPlistGuard;
#[cfg(test)]
use user_defaults::{
    export_all_sim_user_defaults_with_runner, export_sim_user_defaults_domain_with_runner,
    import_or_delete_sim_user_defaults_domain_with_runner,
    sync_all_sim_user_defaults_from_snapshot_with_runner, SimDefaultsRunner,
};

use crate::boot::{list_simulators, SimPlatformFamily, SimulatorDevice};
#[cfg(target_os = "macos")]
use crate::udid::validate_explicit_sim_udid as validate_udid;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(target_os = "macos")]
pub(super) const XCRUN_BIN: &str = "/usr/bin/xcrun";
#[cfg(target_os = "macos")]
pub(super) const CODESIGN_BIN: &str = "/usr/bin/codesign";
#[cfg(target_os = "macos")]
pub(super) const OTOOL_BIN: &str = "/usr/bin/otool";
#[cfg(target_os = "macos")]
pub(super) const LIPO_BIN: &str = "/usr/bin/lipo";

/// Remove stale `<log_file>.tmp.<pid>` staging files left behind if a simulator app was
/// terminated mid-flush.
pub fn cleanup_stale_probe_temp_files(log_path: &Path) {
    let Some(parent) = log_path.parent() else {
        return;
    };
    let Some(base_name) = log_path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let prefix = format!("{base_name}.tmp.");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if let Some(suffix) = name_str.strip_prefix(&prefix)
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.file_type().is_file()
            {
                let _rm = fs::remove_file(&p);
            }
        }
    }
}

/// Verify that `bundle_id` is installed on simulator `udid` and return its `.app` container path.
#[cfg(target_os = "macos")]
pub fn verify_sim_app_installed(udid: &str, bundle_id: &str) -> Result<PathBuf> {
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    let out = Command::new(XCRUN_BIN)
        .args(["simctl", "get_app_container", udid, bundle_id, "app"])
        .output()
        .context("running xcrun simctl get_app_container")?;
    if !out.status.success() {
        bail!(
            "app '{bundle_id}' is not installed on simulator {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let container_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if container_str.is_empty() {
        bail!("simctl get_app_container returned an empty path for '{bundle_id}' on {udid}");
    }
    Ok(PathBuf::from(container_str))
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn verify_sim_app_installed(_udid: &str, _bundle_id: &str) -> Result<PathBuf> {
    bail!("checking simulator app installation requires macOS with xcrun simctl")
}

/// Parse the `<bundle_id>: <pid>` header line emitted by `xcrun simctl launch --console`.
pub fn parse_simctl_launched_pid(stdout: &str, bundle_id: &str) -> Option<u32> {
    let prefix = format!("{}:", bundle_id.trim());
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix)
            && let Ok(pid) = rest.trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

/// Return `true` only for native Xcode-named stock iPhone simulators (e.g. `iPhone 15`,
/// `iPhone 16e`, `iPhone 17`, `iPhone 18 Pro Max`, `iPhone Air`, `iPhone SE`), excluding
/// `iPhone Duo` and any custom project-named simulators such as `Custom Project iPhone`.
pub fn is_native_stock_iphone_name(name: &str) -> bool {
    let trimmed = name.trim();
    let Some(rest) = trimmed.strip_prefix("iPhone ") else {
        return false;
    };
    let low = trimmed.to_ascii_lowercase();
    if low.contains("xcloom")
        || low.contains("oracle")
        || low.contains("test")
        || low.contains("duo")
    {
        return false;
    }
    let first_token = rest.split_whitespace().next().unwrap_or("");
    if first_token.is_empty() {
        return false;
    }
    first_token
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_digit())
        || matches!(first_token, "SE" | "Air" | "X" | "XR" | "XS")
}

/// Alias for [`is_native_stock_iphone_name`].
pub fn is_native_xcode_iphone_name(name: &str) -> bool {
    is_native_stock_iphone_name(name)
}

/// Return all available `Shutdown` native Xcode-named stock iPhone simulators (newest runtime first).
///
/// Never selects already-booted devices, `iPhone Duo`, or custom-named project simulators.
pub fn select_shutdown_iphone_simulators(devices: &[SimulatorDevice]) -> Vec<SimulatorDevice> {
    let mut shutdown_iphones: Vec<SimulatorDevice> = devices
        .iter()
        .filter(|d| {
            d.is_available
                && d.platform_family == SimPlatformFamily::Ios
                && d.state.eq_ignore_ascii_case("Shutdown")
                && !d.is_iphone_duo()
                && is_native_stock_iphone_name(&d.name)
        })
        .cloned()
        .collect();
    shutdown_iphones.sort_by(|a, b| b.runtime.cmp(&a.runtime).then_with(|| a.udid.cmp(&b.udid)));
    shutdown_iphones
}

/// Select an existing `Shutdown` native iPhone simulator from a device inventory without touching
/// any already-booted simulator.
pub fn select_shutdown_iphone_simulator(devices: &[SimulatorDevice]) -> Result<SimulatorDevice> {
    select_shutdown_iphone_simulators(devices)
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no available native Shutdown iPhone simulator found"))
}

/// Query CoreSimulator (`devices` + `devicetypes`) and return all available `Shutdown` native
/// stock iPhone simulators whose `device.name == devicetype.name`.
pub fn list_shutdown_iphone_simulators() -> Result<Vec<SimulatorDevice>> {
    let devices = list_simulators(false)?;
    let devicetypes = crate::boot::list_sim_devicetypes_map()?;
    Ok(crate::boot::select_shutdown_native_iphone_candidates(
        &devices,
        &devicetypes,
    ))
}

/// Query CoreSimulator (`devices` + `devicetypes`) and select an existing `Shutdown` native stock
/// iPhone simulator.
pub fn pick_shutdown_iphone_simulator() -> Result<SimulatorDevice> {
    list_shutdown_iphone_simulators()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no available native Shutdown iPhone simulator found"))
}

/// RAII guard delegating directly to the canonical [`crate::lease::SimLeaseGuard`] (3-tier
/// portable boot resolver, per-UDID `flock`, pre-boot + post-boot `SIGKILL` watchdog, and clean
/// shutdown on `Drop`).
#[derive(Debug)]
pub struct SimBootGuard {
    lease: crate::lease::SimLeaseGuard,
}

impl SimBootGuard {
    /// Boot a `Shutdown` simulator through the canonical 3-tier portable boot resolver
    /// (`XCLOOM_SIM_BOOT_BIN` / `XCLOOM_SIM_BOOT_CMD` -> `PATH` `sim-boot` -> `xcrun simctl boot`).
    pub fn boot_shutdown(udid: &str) -> Result<Self> {
        let lease = crate::lease::SimLeaseGuard::acquire(Some(udid))?;
        Ok(Self { lease })
    }

    /// Acquire an uncontested native `Shutdown` iPhone simulator via unified [`SimLeaseGuard`].
    pub fn boot_any_shutdown_iphone() -> Result<Self> {
        let lease = crate::lease::SimLeaseGuard::acquire(None)?;
        Ok(Self { lease })
    }

    /// Boot a `Shutdown` simulator through an explicit custom boot executable path (failing closed
    /// if missing or non-executable; never silently falling back).
    pub fn boot_shutdown_with_sim_boot(udid: &str, sim_boot_path: &Path) -> Result<Self> {
        let bin_str = sim_boot_path.to_str().ok_or_else(|| {
            anyhow::anyhow!("boot path '{}' is not valid UTF-8", sim_boot_path.display())
        })?;
        let backend = crate::boot::resolve_boot_backend_from_inputs(Some(bin_str), None, None)?;
        let boot_cmd = match backend {
            crate::boot::BootBackend::CustomSimBoot(argv) => Some(argv),
            _ => None,
        };
        let opts = crate::boot::BootOptions {
            slim: true,
            deterministic_status_bar: false,
            boot_cmd,
            legacy_queue_bin: None,
            lock_dir: None,
            devices_root: None,
            reject_already_booted: true,
            ..Default::default()
        };
        let lease = crate::lease::SimLeaseGuard::acquire_with_options(
            Some(udid),
            &opts,
            &crate::lease::sim_lease_lock_dir(),
        )?;
        Ok(Self { lease })
    }

    pub fn udid(&self) -> &str {
        self.lease.udid()
    }

    pub fn boot_backend(&self) -> &str {
        self.lease.boot_backend()
    }

    /// Explicitly shut down the guarded simulator via [`crate::lease::SimLeaseGuard::release`].
    pub fn shutdown(self) -> Result<()> {
        self.lease.release()
    }
}
