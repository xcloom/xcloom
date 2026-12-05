//! RAII simulated-location lifecycle guard and stale dirty-location marker recovery.

use super::simctl_ops::{simctl_location_clear, simctl_location_set_cancellable};
use crate::udid::validate_explicit_sim_udid;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use xcloom_core::process_guard::{
    is_process_alive, process_start_time, ParentDeathWatchdog, ParentDeathWatchdogSpec,
    WatchdogAction,
};
#[cfg(not(unix))]
use xcloom_core::process_guard::{ParentDeathWatchdogSpec, WatchdogAction};

/// Resolve the host-side dirty-location state directory (`XCLOOM_SIM_STATE_DIR` or
/// `~/.cache/xcloom/sim-dirty-location`).
fn sim_dirty_location_state_dir() -> PathBuf {
    match std::env::var_os("XCLOOM_SIM_STATE_DIR") {
        Some(raw) if !raw.is_empty() => PathBuf::from(raw),
        _ => xcloom_core::cache_root::home_state_dir().join("sim-dirty-location"),
    }
}

/// Resolve the host-side dirty-location marker path inside `state_dir` for an explicit UUID.
pub fn sim_dirty_location_marker_path_in(state_dir: &Path, udid: &str) -> Result<PathBuf> {
    let udid = validate_explicit_sim_udid(udid)?;
    Ok(state_dir.join(format!("{}.dirty", udid.to_ascii_uppercase())))
}

/// Resolve the host-side dirty-location marker path for an explicit simulator UUID.
///
/// Honors `XCLOOM_SIM_STATE_DIR` when set (useful for isolated tests), otherwise stores markers
/// under `~/.cache/xcloom/sim-dirty-location/<UDID>.dirty`.
pub fn sim_dirty_location_marker_path(udid: &str) -> Result<PathBuf> {
    sim_dirty_location_marker_path_in(&sim_dirty_location_state_dir(), udid)
}

/// Parsed contents of a host-side dirty-location marker (`<UDID>.dirty`).
///
/// Stores both the owning `pid` and its OS process start time `(start_tvsec, start_tvusec)` so
/// OS PID reuse never triggers a false conflict after the original session exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtySimLocationMarker {
    pub udid: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_tvsec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_tvusec: Option<u64>,
}

/// Persist a host-side PID + start-time dirty-location marker inside `state_dir` keyed by `udid`.
pub fn mark_sim_location_dirty_in_with_pid_and_start(
    state_dir: &Path,
    udid: &str,
    pid: u32,
    start_time: Option<(u64, u64)>,
) -> Result<PathBuf> {
    let udid = validate_explicit_sim_udid(udid)?;
    let path = sim_dirty_location_marker_path_in(state_dir, udid)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "creating dirty-location state directory {}",
                parent.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _chmod = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        bail!(
            "refusing to write dirty-location marker through non-regular path '{}'",
            path.display()
        );
    }
    let payload = serde_json::to_string(&DirtySimLocationMarker {
        udid: udid.to_ascii_uppercase(),
        pid: (pid > 0).then_some(pid),
        start_tvsec: start_time.map(|(sec, _)| sec),
        start_tvusec: start_time.map(|(_, usec)| usec),
    })
    .context("serializing dirty-location marker")?;
    let body = format!("{payload}\n");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("writing dirty-location marker {}", path.display()))?;
        f.write_all(body.as_bytes())
            .with_context(|| format!("writing marker payload to {}", path.display()))?;
        xcloom_core::fs_safe::sync_to_disk(&f)
            .with_context(|| format!("syncing dirty-location marker {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, body)
            .with_context(|| format!("writing dirty-location marker {}", path.display()))?;
    }
    Ok(path)
}

/// Persist a host-side PID + start-time dirty-location marker keyed by `udid`.
pub fn mark_sim_location_dirty_with_pid(udid: &str, pid: u32) -> Result<PathBuf> {
    let start_time = process_start_time(pid);
    mark_sim_location_dirty_in_with_pid_and_start(
        &sim_dirty_location_state_dir(),
        udid,
        pid,
        start_time,
    )
}

/// Persist a host-side dirty-location marker keyed by `udid` with the current process PID and
/// OS process start timestamp.
pub fn mark_sim_location_dirty(udid: &str) -> Result<PathBuf> {
    mark_sim_location_dirty_with_pid(udid, std::process::id())
}

/// Read and parse a host-side dirty-location marker inside `state_dir` (`O_NOFOLLOW` on Unix),
/// supporting both PID+start-time JSON and legacy raw-UDID markers.
pub fn read_dirty_sim_location_marker_in(
    state_dir: &Path,
    udid: &str,
) -> Result<Option<DirtySimLocationMarker>> {
    let udid = validate_explicit_sim_udid(udid)?;
    let path = sim_dirty_location_marker_path_in(state_dir, udid)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!(
                    "refusing non-regular dirty-location marker '{}'",
                    path.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("stat dirty-location marker {}", path.display()));
        }
    }

    let raw = {
        #[cfg(unix)]
        {
            use std::io::Read as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)
                .with_context(|| format!("opening dirty-location marker {}", path.display()))?;
            let meta = f
                .metadata()
                .with_context(|| format!("fstat dirty-location marker {}", path.display()))?;
            if !meta.file_type().is_file() {
                bail!(
                    "refusing non-regular dirty-location marker '{}'",
                    path.display()
                );
            }
            let mut buf = String::new();
            f.read_to_string(&mut buf)
                .with_context(|| format!("reading dirty-location marker {}", path.display()))?;
            buf
        }
        #[cfg(not(unix))]
        {
            fs::read_to_string(&path)
                .with_context(|| format!("reading dirty-location marker {}", path.display()))?
        }
    };

    let trimmed = raw.trim();
    if let Ok(parsed) = serde_json::from_str::<DirtySimLocationMarker>(trimmed) {
        return Ok(Some(DirtySimLocationMarker {
            udid: if parsed.udid.trim().is_empty() {
                udid.to_ascii_uppercase()
            } else {
                parsed.udid.trim().to_ascii_uppercase()
            },
            pid: parsed.pid.filter(|&p| p > 0),
            start_tvsec: parsed.start_tvsec,
            start_tvusec: parsed.start_tvusec,
        }));
    }
    Ok(Some(DirtySimLocationMarker {
        udid: if trimmed.is_empty() {
            udid.to_ascii_uppercase()
        } else {
            trimmed.to_ascii_uppercase()
        },
        pid: None,
        start_tvsec: None,
        start_tvusec: None,
    }))
}

/// Read and parse a host-side dirty-location marker (`O_NOFOLLOW` on Unix).
pub fn read_dirty_sim_location_marker(udid: &str) -> Result<Option<DirtySimLocationMarker>> {
    read_dirty_sim_location_marker_in(&sim_dirty_location_state_dir(), udid)
}

/// Return `true` if a dirty-location marker exists on disk for `udid`.
pub fn has_dirty_sim_location_marker(udid: &str) -> Result<bool> {
    Ok(read_dirty_sim_location_marker(udid)?.is_some())
}

/// Remove the host-side dirty-location marker inside `state_dir` for `udid`.
pub fn remove_dirty_sim_location_marker_in(state_dir: &Path, udid: &str) -> Result<()> {
    let path = sim_dirty_location_marker_path_in(state_dir, udid)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!(
                    "refusing to remove non-regular dirty-location marker '{}'",
                    path.display()
                );
            }
            fs::remove_file(&path)
                .with_context(|| format!("removing dirty-location marker {}", path.display()))?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("stat dirty-location marker {}", path.display()))
        }
    }
}

/// Remove the host-side dirty-location marker for `udid` after `simctl location clear` succeeds.
pub fn remove_dirty_sim_location_marker(udid: &str) -> Result<()> {
    remove_dirty_sim_location_marker_in(&sim_dirty_location_state_dir(), udid)
}

static ACTIVE_IN_PROCESS_LOCATIONS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, usize>>,
> = std::sync::OnceLock::new();

fn active_in_process_locations(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, usize>> {
    ACTIVE_IN_PROCESS_LOCATIONS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub(super) fn register_in_process_location(udid: &str) {
    let key = udid.to_ascii_uppercase();
    let mut map = active_in_process_locations()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *map.entry(key).or_insert(0) += 1;
}

pub(super) fn unregister_in_process_location(udid: &str) {
    let key = udid.to_ascii_uppercase();
    let mut map = active_in_process_locations()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(count) = map.get_mut(&key) {
        if *count <= 1 {
            map.remove(&key);
        } else {
            *count -= 1;
        }
    }
}

fn has_active_in_process_location(udid: &str) -> bool {
    let key = udid.to_ascii_uppercase();
    let map = active_in_process_locations()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.get(&key).copied().unwrap_or(0) > 0
}

/// Testable core of [`clear_stale_sim_location_if_dirty`]: checks BOTH PID liveness AND OS
/// process start time `(start_tvsec, start_tvusec)` so a live sibling `run-sim` never has its
/// active GPS wiped while OS-recycled PIDs and finished in-process MCP sessions clear cleanly.
pub fn clear_stale_sim_location_if_dirty_in_with<F, S, G>(
    state_dir: &Path,
    udid: &str,
    mut is_alive: F,
    mut start_time_fn: S,
    mut clear_fn: G,
) -> Result<bool>
where
    F: FnMut(u32) -> bool,
    S: FnMut(u32) -> Option<(u64, u64)>,
    G: FnMut(&str) -> Result<()>,
{
    let udid = validate_explicit_sim_udid(udid)?;
    let Some(marker) = read_dirty_sim_location_marker_in(state_dir, udid)? else {
        return Ok(false);
    };
    if let Some(owner_pid) = marker.pid
        && is_alive(owner_pid)
    {
        let owner_matches_process = match marker.start_tvsec {
            Some(recorded_sec) => {
                let recorded_usec = marker.start_tvusec.unwrap_or(0);
                start_time_fn(owner_pid) == Some((recorded_sec, recorded_usec))
            }
            None => true,
        };
        if owner_matches_process {
            if owner_pid == std::process::id() {
                if has_active_in_process_location(udid) {
                    bail!(
                            "XCLOOM-SANDBOX-LOCATION-CONFLICT: another in-process sandbox run-sim (pid={owner_pid}) holds simulated location on {udid}; refusing to clear its active GPS coordinates"
                        );
                }
            } else {
                bail!(
                        "XCLOOM-SANDBOX-LOCATION-CONFLICT: another sandbox run-sim (pid={owner_pid}) holds simulated location on {udid}; refusing to clear its active GPS coordinates"
                    );
            }
        }
    }
    clear_fn(udid)?;
    remove_dirty_sim_location_marker_in(state_dir, udid)?;
    Ok(true)
}

/// Check for a persisted dirty-location marker left behind by a prior `SIGKILL`ed run on `udid`.
///
/// - If a live process with matching `(pid, start_tvsec, start_tvusec)` owns the marker, refuses
///   with `XCLOOM-SANDBOX-LOCATION-CONFLICT` without touching its GPS or marker.
/// - If the PID is dead (`ESRCH`), was recycled by a different process (mismatched start time),
///   or the marker is legacy raw-UDID, runs `xcrun simctl location <udid> clear`, deletes the
///   marker, and returns `Ok(true)`.
/// - Returns `Ok(false)` when no dirty marker exists.
pub fn clear_stale_sim_location_if_dirty(udid: &str) -> Result<bool> {
    clear_stale_sim_location_if_dirty_in_with(
        &sim_dirty_location_state_dir(),
        udid,
        |pid| {
            #[cfg(unix)]
            {
                is_process_alive(pid as libc::pid_t)
            }
            #[cfg(not(unix))]
            {
                let _ = pid;
                false
            }
        },
        process_start_time,
        simctl_location_clear,
    )
}

/// Build the generic [`ParentDeathWatchdogSpec`] used by [`SimLocationGuard`] to clear simulated
/// location via `/usr/bin/xcrun simctl location <udid> clear` and remove the dirty marker on
/// success if the parent process dies abruptly (`SIGKILL`).
pub fn build_location_watchdog_spec(
    udid: &str,
    dirty_marker_path: &Path,
) -> ParentDeathWatchdogSpec {
    ParentDeathWatchdogSpec {
        target_pgid: 0,
        on_death: vec![WatchdogAction::Exec {
            argv: vec![
                "/usr/bin/xcrun".to_string(),
                "simctl".to_string(),
                "location".to_string(),
                udid.to_string(),
                "clear".to_string(),
            ],
            remove_file_on_success: Some(dirty_marker_path.to_path_buf()),
            timeout_ms: None,
        }],
        ..Default::default()
    }
}

/// RAII guard that persists a PID+start-time dirty-location marker and spawns a
/// [`ParentDeathWatchdog`] before setting CoreLocation coordinates via `xcrun simctl location set`,
/// and ALWAYS clears them via `xcrun simctl location clear`, removes the dirty marker, and disarms
/// the watchdog on Drop or [`Self::clear`].
#[derive(Debug)]
pub struct SimLocationGuard {
    udid: String,
    active: bool,
    #[cfg(unix)]
    watchdog: Option<ParentDeathWatchdog>,
}

impl SimLocationGuard {
    pub fn set(
        udid: &str,
        lat: f64,
        lon: f64,
        timeout: Duration,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        let udid = validate_explicit_sim_udid(udid)?;
        let marker_path = mark_sim_location_dirty(udid)?;
        #[cfg(not(unix))]
        let _ = &marker_path;
        #[cfg(unix)]
        let mut watchdog = {
            #[cfg(test)]
            xcloom_core::process_guard::register_test_watchdog_entrypoint(
                "lease_tests::xcloom_sim_watchdog_test_entrypoint",
            );
            let wd_spec = build_location_watchdog_spec(udid, &marker_path);
            Some(ParentDeathWatchdog::spawn(&wd_spec)?)
        };
        if let Err(err) = simctl_location_set_cancellable(udid, lat, lon, timeout, cancel) {
            let _rm = remove_dirty_sim_location_marker(udid);
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            return Err(err);
        }
        register_in_process_location(udid);
        Ok(Self {
            udid: udid.to_string(),
            active: true,
            #[cfg(unix)]
            watchdog,
        })
    }

    pub fn clear(mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        unregister_in_process_location(&self.udid);
        simctl_location_clear(&self.udid)?;
        remove_dirty_sim_location_marker(&self.udid)?;
        #[cfg(unix)]
        if let Some(mut wd) = self.watchdog.take() {
            wd.disarm();
        }
        Ok(())
    }
}

impl Drop for SimLocationGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        unregister_in_process_location(&self.udid);
        if simctl_location_clear(&self.udid).is_ok() {
            let _removed = remove_dirty_sim_location_marker(&self.udid);
            #[cfg(unix)]
            if let Some(mut wd) = self.watchdog.take() {
                wd.disarm();
            }
        }
    }
}
