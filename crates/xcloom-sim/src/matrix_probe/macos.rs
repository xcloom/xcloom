//! macOS compilation cache (`OnceLock`) and simulator container discovery for `libxcloom_matrix_probe.dylib`.

use super::{
    MatrixProbeDiscovery, MatrixProbeEndpoint, MATRIX_PROBE_DISCOVERY_FILENAME,
    XCLOOM_MATRIX_PROBE_OBJC,
};
use crate::lease::is_pid_alive;
use crate::runtime_launch::{
    ensure_cached_ios_simulator_objc_dylib, get_simulator_app_data_container, CompiledSimDylib,
};
use crate::udid::SimUdid;
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use xcloom_core::config::home_dir;

const MATRIX_PROBE_FRAMEWORKS: &[&str] = &["Foundation", "UIKit", "QuartzCore", "CoreGraphics"];

static CACHED_MATRIX_PROBE: OnceLock<CompiledSimDylib> = OnceLock::new();

pub(super) fn default_matrix_probe_cache_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("sim-probes")
}

pub(super) fn ensure_matrix_probe_dylib_in_dir(cache_dir: &Path) -> Result<CompiledSimDylib> {
    ensure_cached_ios_simulator_objc_dylib(
        cache_dir,
        "xcloom_matrix_probe",
        XCLOOM_MATRIX_PROBE_OBJC,
        MATRIX_PROBE_FRAMEWORKS,
    )
}

pub(super) fn ensure_matrix_probe_dylib() -> Result<CompiledSimDylib> {
    if let Some(existing) = CACHED_MATRIX_PROBE.get()
        && existing.path.is_file()
    {
        return Ok(existing.clone());
    }
    let compiled = ensure_matrix_probe_dylib_in_dir(&default_matrix_probe_cache_dir())?;
    let _ = CACHED_MATRIX_PROBE.set(compiled.clone());
    Ok(compiled)
}

pub(super) fn discover_sim_matrix_probe_endpoint(
    raw_udid: &str,
    bundle_id: Option<&str>,
) -> Result<MatrixProbeEndpoint> {
    let udid = SimUdid::parse(raw_udid)?;
    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        let data_dir = get_simulator_app_data_container(udid.as_str(), bid)?;
        let disc_path = data_dir.join("tmp").join(MATRIX_PROBE_DISCOVERY_FILENAME);
        let disc = MatrixProbeDiscovery::from_json_file(&disc_path)?;
        if disc.pid > 0 && !is_pid_alive(disc.pid) {
            bail!(
                "matrix probe record for '{bid}' on {udid} references exited pid {}",
                disc.pid
            );
        }
        return disc.to_endpoint();
    }

    // Scan `<HOME>/Library/Developer/CoreSimulator/Devices/<UDID>/data/Containers/Data/Application/*/tmp/xcloom_matrix_probe.json`
    // for the freshest live process discovery record on `udid`.
    let apps_root = home_dir()
        .join("Library/Developer/CoreSimulator/Devices")
        .join(udid.as_str())
        .join("data/Containers/Data/Application");
    if !apps_root.is_dir() {
        bail!(
            "no simulator Application data containers found for {udid} (launch app with libxcloom_matrix_probe.dylib first)"
        );
    }
    let mut best: Option<(std::time::SystemTime, MatrixProbeDiscovery)> = None;
    for entry in fs::read_dir(&apps_root)?.flatten() {
        let candidate = entry
            .path()
            .join("tmp")
            .join(MATRIX_PROBE_DISCOVERY_FILENAME);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        let Ok(disc) = MatrixProbeDiscovery::from_json_file(&candidate) else {
            continue;
        };
        if disc.pid == 0 || !is_pid_alive(disc.pid) {
            continue;
        }
        if best.as_ref().is_none_or(|(prev_t, _)| mtime > *prev_t) {
            best = Some((mtime, disc));
        }
    }

    let Some((_, disc)) = best else {
        bail!(
            "no active xcloom_matrix_probe instance found on simulator {udid}; inject libxcloom_matrix_probe.dylib on app launch"
        );
    };
    disc.to_endpoint()
}
