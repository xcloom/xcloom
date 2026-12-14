//! Exclusive per-UDID `flock` + `launchd_sim` boot-token verified RAII [`SimLeaseGuard`].

use super::admission::check_pool_admission;
use super::boot_gate::{
    create_boot_slot_locked, scan_boot_slots_inner, BootGateFileLock, BootSlotGuard,
};
use super::budget::resolve_sim_pool_budget;
use super::helper_cli::LeaseWatchdogHandle;
use super::host::{LeaseWaitClock, SimHost, SystemLeaseClock};
use super::reaper::{
    decide_boot_token_shutdown, decide_unavailable_token_record_action, finish_marked_shutdown,
    BootTokenShutdownDecision, DeviceStateProbe, UnavailableTokenRecordAction,
};
pub use super::store::sim_lease_lock_dir;
use super::store::{
    is_lease_record_filename, lease_file_path, list_leases_in_dir,
    migrate_legacy_guard_records_locked, read_lease_file, remove_lease_if_token,
    write_lease_atomic, SimLeaseFileLock, SimLeaseLockAttempt,
};
use super::{
    is_pgid_alive, is_pid_running, is_recorded_process_dead, may_use, now_epoch_secs,
    query_boot_instance_info_with_override, query_device_state_probe_with_override,
    query_device_state_with_override, run_lease_shutdown_cmd, validate_lease_udid, wait_briefly,
    write_atomic_regular_file, Caller, Decision, GuardedLease, LeaseToken, SimLease,
    SimLeaseStatePhase, LEASE_RECORD_SCHEMA,
};
use crate::boot::{
    boot_device_with, list_sim_devicetypes_map, list_simulators,
    select_shutdown_native_iphone_candidates, AppSlimPlan, BootOptions, CmdOutput, CommandRunner,
    SimulatorDevice, SlimPlanSummary,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use xcloom_core::process_guard::process_start_time;

/// Seconds a guard lease waits for room in the shared [`super::SimPoolBudget`] (same as
/// `xcloom test` / `run`), printing a progress line every 10 s.
const GUARD_POOL_WAIT_SECS: u64 = 600;

pub(crate) fn write_guard_record(path: &Path, record: &SimLease) -> Result<()> {
    let payload = serde_json::to_vec_pretty(record)?;
    write_atomic_regular_file(path, &payload)
}

/// The guard lease stored at `path` (a regular `<UDID>.json` record with guard state).
pub(crate) fn read_guard_record(path: &Path) -> Option<SimLease> {
    read_lease_file(path).filter(|l| l.guard.is_some())
}

/// Remove `path` ONLY when it is a regular non-symlink record whose token matches
/// `expected_token` (so a dying watchdog never deletes a later lease on the same device).
pub fn remove_guard_record_if_matching(path: &Path, expected_token: &str) -> bool {
    match LeaseToken::parse(expected_token) {
        Ok(t) => remove_lease_if_token(path, &t),
        Err(_) => false,
    }
}

fn guard_state(rec: &SimLease) -> &GuardedLease {
    rec.guard
        .as_ref()
        .expect("guard records are filtered by read_guard_record")
}

/// Outcome of marking a stale guard lease `shutting_down` under `.boot-gate.lock` and running
/// `simctl shutdown` outside the lock after re-verifying its live `boot_token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardMarkedShutdown {
    /// Shutdown ran and succeeded, and the matching record was unlinked.
    ShutDown,
    /// Record changed, gate was busy (non-blocking), or shutdown is already in progress; untouched.
    SkippedChanged,
    /// Live boot token no longer matched after acquiring `.boot-gate.lock`; skipped shutdown and
    /// removed the stale record.
    TokenChanged,
    /// Live boot token was unavailable after marking and the simulator was confirmed `Shutdown` or
    /// absent; skipped shutdown and removed the stale record.
    AlreadyShutdown,
    /// Live boot token was unavailable after marking while the simulator is still running or its
    /// state could not be determined; cleared `shutting_down` and preserved the record for retry.
    TokenUnavailablePreserved,
}

trait ReclaimBackend {
    fn token_probe(&mut self, udid: &str) -> Option<String>;
    fn state_probe(&mut self, udid: &str) -> DeviceStateProbe;
    fn shutdown(&mut self, udid: &str) -> Result<()>;
    fn restore_slim_plist(&mut self, udid: &str);
}

struct CliOverrideReclaimBackend<'a> {
    state_probe_bin: Option<&'a Path>,
    token_probe_bin: Option<&'a Path>,
    shutdown_override_bin: Option<&'a Path>,
}

impl ReclaimBackend for CliOverrideReclaimBackend<'_> {
    fn token_probe(&mut self, udid: &str) -> Option<String> {
        query_boot_instance_info_with_override(udid, self.token_probe_bin).map(|info| info.token)
    }

    fn state_probe(&mut self, udid: &str) -> DeviceStateProbe {
        query_device_state_probe_with_override(udid, self.state_probe_bin)
    }

    fn shutdown(&mut self, udid: &str) -> Result<()> {
        run_lease_shutdown_cmd(udid, self.shutdown_override_bin)
    }

    fn restore_slim_plist(&mut self, udid: &str) {
        if self.shutdown_override_bin.is_none() {
            let _ = crate::boot::restore_default_preboot_slim_plist(udid);
        }
    }
}

struct HostReclaimBackend<'a> {
    host: &'a mut dyn SimHost,
}

impl ReclaimBackend for HostReclaimBackend<'_> {
    fn token_probe(&mut self, udid: &str) -> Option<String> {
        self.host
            .sim_boot_instance_info(udid)
            .map(|info| info.token)
    }

    fn state_probe(&mut self, udid: &str) -> DeviceStateProbe {
        match self.host.list_devices() {
            Ok(devs) => devs
                .into_iter()
                .find(|d| d.udid.eq_ignore_ascii_case(udid))
                .map_or(DeviceStateProbe::Absent, |d| {
                    DeviceStateProbe::State(d.state)
                }),
            Err(_) => DeviceStateProbe::Unknown,
        }
    }

    fn shutdown(&mut self, udid: &str) -> Result<()> {
        self.host.shutdown(udid)
    }

    fn restore_slim_plist(&mut self, udid: &str) {
        self.host.restore_preboot_slim_plist(udid);
    }
}

fn shutdown_guard_record_marked_with(
    lock_dir: &Path,
    path: &Path,
    expected: &SimLease,
    nonblocking_gate: bool,
    backend: &mut dyn ReclaimBackend,
) -> Result<GuardMarkedShutdown> {
    let marked = {
        let _gate = if nonblocking_gate {
            let Some(gate) = BootGateFileLock::try_acquire(lock_dir)? else {
                return Ok(GuardMarkedShutdown::SkippedChanged);
            };
            gate
        } else {
            BootGateFileLock::acquire(lock_dir)?
        };
        let Some(cur) = read_guard_record(path) else {
            return Ok(GuardMarkedShutdown::SkippedChanged);
        };
        if !cur.matches_identity(expected) || cur.shutdown_in_progress() {
            return Ok(GuardMarkedShutdown::SkippedChanged);
        }
        let marked = cur.marked_shutting_down(now_epoch_secs());
        write_lease_atomic(lock_dir, &marked)?;
        marked
    };
    let live_tok = backend.token_probe(&marked.udid);
    match decide_boot_token_shutdown(
        marked.booted_by_xcloom,
        marked.boot_token.as_deref(),
        live_tok.as_deref(),
        false,
    ) {
        BootTokenShutdownDecision::Shutdown => {}
        BootTokenShutdownDecision::SkipMismatchOrForeign => {
            let _ = finish_marked_shutdown(lock_dir, path, &marked, &Ok(()));
            return Ok(GuardMarkedShutdown::TokenChanged);
        }
        BootTokenShutdownDecision::SkipTokenUnavailable => {
            let probe = backend.state_probe(&marked.udid);
            return match decide_unavailable_token_record_action(&probe) {
                UnavailableTokenRecordAction::RemoveRecord => {
                    backend.restore_slim_plist(&marked.udid);
                    let _ = finish_marked_shutdown(lock_dir, path, &marked, &Ok(()));
                    Ok(GuardMarkedShutdown::AlreadyShutdown)
                }
                UnavailableTokenRecordAction::PreserveRecord => {
                    let preserve_err = Err(anyhow::anyhow!(
                        "live boot_token unavailable while device state is {:?}",
                        probe
                    ));
                    let _ = finish_marked_shutdown(lock_dir, path, &marked, &preserve_err);
                    Ok(GuardMarkedShutdown::TokenUnavailablePreserved)
                }
            };
        }
    }
    let shut = backend.shutdown(&marked.udid);
    let removed = finish_marked_shutdown(lock_dir, path, &marked, &shut)?;
    shut?;
    Ok(if removed {
        GuardMarkedShutdown::ShutDown
    } else {
        GuardMarkedShutdown::SkippedChanged
    })
}

pub(crate) fn shutdown_guard_record_marked(
    lock_dir: &Path,
    path: &Path,
    expected: &SimLease,
    state_probe_bin: Option<&Path>,
    token_probe_bin: Option<&Path>,
    shutdown_override_bin: Option<&Path>,
) -> Result<GuardMarkedShutdown> {
    let mut backend = CliOverrideReclaimBackend {
        state_probe_bin,
        token_probe_bin,
        shutdown_override_bin,
    };
    shutdown_guard_record_marked_with(lock_dir, path, expected, false, &mut backend)
}

/// Fast read-only pre-check for `try_lease_once`: returns `true` only when `dir` currently holds
/// at least one guard record whose owner and watchdog are both dead and not already shutting down.
fn has_reclaimable_dead_guard_lease(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let Ok(leases) = list_leases_in_dir(dir) else {
        return false;
    };
    leases.iter().any(|rec| {
        rec.guard.as_ref().is_some_and(|g| {
            is_recorded_process_dead(rec.owner_pid, rec.owner_start_time)
                && !g.watchdog_alive()
                && !rec.shutdown_in_progress()
        })
    })
}

/// Non-blocking dead-guard reclaim invoked by pool lease acquisition before acquiring
/// `.boot-gate.lock` so a SIGKILLed guard + watchdog never stalls pool callers until `wait_secs`.
pub(super) fn reclaim_stale_leases_with_host(host: &mut dyn SimHost, dir: &Path) -> usize {
    if !has_reclaimable_dead_guard_lease(dir) {
        return 0;
    }
    let mut backend = HostReclaimBackend { host };
    reclaim_stale_leases_in_dir_with(dir, true, &mut backend)
}

/// Scan `lock_dir` for stale guard records left behind when BOTH the lease owner AND its
/// watchdog died abruptly (e.g. `kill -9` on both). Legacy `<UDID>.state.json` records are moved
/// into the store first.
pub fn reclaim_stale_leases_in_dir(
    lock_dir: &Path,
    state_probe_bin: Option<&Path>,
    token_probe_bin: Option<&Path>,
    shutdown_override_bin: Option<&Path>,
) -> usize {
    let mut backend = CliOverrideReclaimBackend {
        state_probe_bin,
        token_probe_bin,
        shutdown_override_bin,
    };
    reclaim_stale_leases_in_dir_with(lock_dir, false, &mut backend)
}

fn reclaim_stale_leases_in_dir_with(
    lock_dir: &Path,
    nonblocking_gate: bool,
    backend: &mut dyn ReclaimBackend,
) -> usize {
    if !lock_dir.is_dir() {
        return 0;
    }
    if nonblocking_gate {
        if let Ok(Some(_gate)) = BootGateFileLock::try_acquire(lock_dir) {
            migrate_legacy_guard_records_locked(lock_dir);
        }
    } else if let Ok(_gate) = BootGateFileLock::acquire(lock_dir) {
        migrate_legacy_guard_records_locked(lock_dir);
    }
    let Ok(canon_lock_dir) = fs::canonicalize(lock_dir) else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(lock_dir) else {
        return 0;
    };
    let mut reclaimed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_lease_record_filename(fname) {
            continue;
        }
        let stem = fname.trim_end_matches(".json");

        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            eprintln!(
                "xcloom sim-lease: skipped_invalid_lease_record path={} reason=symlink",
                path.display()
            );
            continue;
        }
        if !meta.file_type().is_file() {
            eprintln!(
                "xcloom sim-lease: skipped_invalid_lease_record path={} reason=invalid_record",
                path.display()
            );
            continue;
        }
        let parent_matches = path
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .is_some_and(|p| p == canon_lock_dir);
        if !parent_matches {
            eprintln!(
                "xcloom sim-lease: skipped_invalid_lease_record path={} reason=invalid_record",
                path.display()
            );
            continue;
        }

        // Pool leases (no guard state) are reaped by `reap_expired_leases_in_dir`.
        let Some(rec) = read_guard_record(&path) else {
            continue;
        };
        let Ok(canonical_udid) = validate_lease_udid(&rec.udid) else {
            eprintln!(
                "xcloom sim-lease: skipped_invalid_lease_record path={} record_udid={} reason=invalid_record",
                path.display(),
                rec.udid
            );
            continue;
        };
        if !stem.eq_ignore_ascii_case(&canonical_udid) {
            eprintln!(
                "xcloom sim-lease: skipped_invalid_lease_record path={} filename_udid={} record_udid={} reason=invalid_record",
                path.display(),
                stem,
                canonical_udid
            );
            continue;
        }
        let lease_id = rec.token.to_string();

        if !is_recorded_process_dead(rec.owner_pid, rec.owner_start_time) {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=owner_alive"
            );
            continue;
        }
        if guard_state(&rec).watchdog_alive() {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=watchdog_alive"
            );
            continue;
        }
        let _lock = match SimLeaseFileLock::try_acquire_in_dir(lock_dir, &canonical_udid) {
            Ok(SimLeaseLockAttempt::Acquired(lock)) => lock,
            Ok(SimLeaseLockAttempt::Busy) => {
                eprintln!(
                    "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=flock_busy"
                );
                continue;
            }
            Err(err) => {
                eprintln!(
                    "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=lock_error err={err:#}"
                );
                continue;
            }
        };

        let Some(fresh) = read_guard_record(&path) else {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=record_changed"
            );
            continue;
        };
        if fresh.token != rec.token || !fresh.udid.eq_ignore_ascii_case(&canonical_udid) {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=record_changed"
            );
            continue;
        }
        if !is_recorded_process_dead(fresh.owner_pid, fresh.owner_start_time) {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=owner_alive"
            );
            continue;
        }
        let g = guard_state(&fresh).clone();
        if g.watchdog_alive() {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=watchdog_alive"
            );
            continue;
        }
        if fresh.shutdown_in_progress() {
            eprintln!(
                "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=shutdown_in_progress"
            );
            continue;
        }

        match g.phase {
            SimLeaseStatePhase::Booted => {
                let has_expected_token = fresh
                    .boot_token
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                if !fresh.booted_by_xcloom || !has_expected_token {
                    if remove_guard_record_if_matching(&path, &lease_id) {
                        eprintln!(
                            "xcloom sim-lease: cleaned_stale_lease udid={} lease_id={} action=kept reason=no_token",
                            canonical_udid, lease_id
                        );
                    }
                    continue;
                }
                let live_tok = backend.token_probe(&canonical_udid);
                match decide_boot_token_shutdown(
                    fresh.booted_by_xcloom,
                    fresh.boot_token.as_deref(),
                    live_tok.as_deref(),
                    false,
                ) {
                    BootTokenShutdownDecision::Shutdown => {
                        match shutdown_guard_record_marked_with(
                            lock_dir,
                            &path,
                            &fresh,
                            nonblocking_gate,
                            backend,
                        ) {
                            Ok(GuardMarkedShutdown::ShutDown) => {
                                reclaimed += 1;
                                eprintln!(
                                    "xcloom sim-lease: reclaimed_stale_lease udid={} lease_id={} owner_pid={} watchdog_pid={:?} action=shutdown reason=token_match",
                                    canonical_udid, lease_id, fresh.owner_pid, g.watchdog_pid
                                );
                            }
                            Ok(GuardMarkedShutdown::TokenChanged) => {
                                eprintln!(
                                    "xcloom sim-lease: cleaned_stale_lease udid={} lease_id={} action=kept reason=token_mismatch",
                                    canonical_udid, lease_id
                                );
                            }
                            Ok(GuardMarkedShutdown::AlreadyShutdown) => {
                                eprintln!(
                                    "xcloom sim-lease: cleaned_stale_lease udid={} lease_id={} action=cleaned reason=already_shutdown",
                                    canonical_udid, lease_id
                                );
                            }
                            Ok(GuardMarkedShutdown::TokenUnavailablePreserved) => {
                                eprintln!(
                                    "xcloom sim-lease: skipped_lease udid={} lease_id={} action=kept reason=token_unavailable",
                                    canonical_udid, lease_id
                                );
                            }
                            Ok(GuardMarkedShutdown::SkippedChanged) => {
                                eprintln!(
                                    "xcloom sim-lease: skipped_lease udid={canonical_udid} lease_id={lease_id} reason=record_changed"
                                );
                            }
                            Err(err) => {
                                eprintln!(
                                    "xcloom sim-lease: stale_lease_shutdown_failed udid={} lease_id={} err={:#}",
                                    canonical_udid, lease_id, err
                                );
                            }
                        }
                    }
                    BootTokenShutdownDecision::SkipMismatchOrForeign => {
                        if remove_guard_record_if_matching(&path, &lease_id) {
                            eprintln!(
                                "xcloom sim-lease: cleaned_stale_lease udid={} lease_id={} action=kept reason=token_mismatch",
                                canonical_udid, lease_id
                            );
                        }
                    }
                    BootTokenShutdownDecision::SkipTokenUnavailable => {
                        let probe = backend.state_probe(&canonical_udid);
                        match decide_unavailable_token_record_action(&probe) {
                            UnavailableTokenRecordAction::RemoveRecord => {
                                backend.restore_slim_plist(&canonical_udid);
                                if remove_guard_record_if_matching(&path, &lease_id) {
                                    eprintln!(
                                        "xcloom sim-lease: cleaned_stale_lease udid={} lease_id={} action=cleaned reason=already_shutdown",
                                        canonical_udid, lease_id
                                    );
                                }
                            }
                            UnavailableTokenRecordAction::PreserveRecord => {
                                eprintln!(
                                    "xcloom sim-lease: skipped_lease udid={} lease_id={} action=kept reason=token_unavailable",
                                    canonical_udid, lease_id
                                );
                            }
                        }
                    }
                }
            }
            SimLeaseStatePhase::Booting => {
                if let Some(bpid) = g.boot_cmd_pid
                    && !is_recorded_process_dead(bpid, g.boot_cmd_start_time)
                {
                    eprintln!(
                            "xcloom sim-lease: skipped_lease udid={} lease_id={} boot_cmd_pid={} reason=boot_cmd_alive",
                            canonical_udid, lease_id, bpid
                        );
                    continue;
                }
                let probe = backend.state_probe(&canonical_udid);
                match decide_unavailable_token_record_action(&probe) {
                    UnavailableTokenRecordAction::RemoveRecord => {
                        backend.restore_slim_plist(&canonical_udid);
                        if remove_guard_record_if_matching(&path, &lease_id) {
                            eprintln!(
                                "xcloom sim-lease: cleaned_shutdown_booting_lease udid={} lease_id={} action=cleaned reason=already_shutdown",
                                canonical_udid, lease_id
                            );
                        }
                    }
                    UnavailableTokenRecordAction::PreserveRecord => {
                        let state_desc = match &probe {
                            DeviceStateProbe::State(s) if !s.is_empty() => s.as_str(),
                            _ => "unknown",
                        };
                        eprintln!(
                            "xcloom sim-lease: stale_booting_lease udid={} lease_id={} state={} reason=booting_phase manual_recovery=\"xcrun simctl shutdown {}\"",
                            canonical_udid, lease_id, state_desc, canonical_udid
                        );
                    }
                }
            }
            SimLeaseStatePhase::Released => {
                if remove_guard_record_if_matching(&path, &lease_id) {
                    eprintln!(
                        "xcloom sim-lease: cleaned_stale_lease udid={} lease_id={} action=cleaned reason=released",
                        canonical_udid, lease_id
                    );
                }
            }
        }
    }
    reclaimed
}

/// Configuration for the simulator-specific cleanup action executed by
/// [`xcloom_core::process_guard::ParentDeathWatchdog`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimLeaseCleanupArgs {
    pub owner_pid: u32,
    pub udid: String,
    pub lease_id: String,
    pub state_file: PathBuf,
    #[serde(default)]
    pub token_probe_bin: Option<PathBuf>,
    #[serde(default)]
    pub state_probe_bin: Option<PathBuf>,
    #[serde(default)]
    pub shutdown_override_bin: Option<PathBuf>,
    #[serde(default = "default_watchdog_poll_ms")]
    pub poll_ms: u64,
    #[serde(default = "default_boot_wait_timeout_secs")]
    pub boot_wait_timeout_secs: u64,
}

pub(crate) fn default_watchdog_poll_ms() -> u64 {
    200
}

pub(crate) fn default_boot_wait_timeout_secs() -> u64 {
    180
}

/// Execute simulator-specific post-death lease cleanup while the shared
/// [`xcloom_core::process_guard::ParentDeathWatchdog`] still holds the per-UDID `flock`.
pub fn run_sim_lease_cleanup(args: &SimLeaseCleanupArgs) -> Result<i32> {
    let canonical_udid = validate_lease_udid(&args.udid)?;
    let Some(record) = read_guard_record(&args.state_file) else {
        return Ok(0);
    };
    if record.owner_pid != args.owner_pid
        || record.token.as_str() != args.lease_id
        || !record.udid.eq_ignore_ascii_case(&canonical_udid)
    {
        return Ok(0);
    }
    let g = guard_state(&record).clone();

    let poll_interval = Duration::from_millis(args.poll_ms.clamp(10, 1000));
    let boot_deadline = Instant::now() + Duration::from_secs(args.boot_wait_timeout_secs.max(1));

    match g.phase {
        SimLeaseStatePhase::Released => {
            remove_guard_record_if_matching(&args.state_file, &args.lease_id);
        }
        SimLeaseStatePhase::Booting => {
            if let Some(cmd_pid) = g.boot_cmd_pid
                && cmd_pid > 1
                && is_pid_running(cmd_pid)
            {
                let pgid = unsafe { libc::getpgid(cmd_pid as libc::pid_t) };
                let leads_own_pgid = pgid == cmd_pid as libc::pid_t;
                if leads_own_pgid {
                    unsafe {
                        let _ = libc::kill(-pgid, libc::SIGTERM);
                    }
                    let term_deadline =
                        (Instant::now() + Duration::from_secs(2)).min(boot_deadline);
                    while Instant::now() < term_deadline && is_pid_running(cmd_pid) {
                        wait_briefly(poll_interval.min(Duration::from_millis(25)));
                    }
                    if is_pid_running(cmd_pid) || is_pgid_alive(pgid) {
                        unsafe {
                            let _ = libc::kill(-pgid, libc::SIGKILL);
                        }
                    }
                }
                while Instant::now() < boot_deadline && is_pid_running(cmd_pid) {
                    wait_briefly(poll_interval);
                }
            }

            let mut is_booted = false;
            while Instant::now() < boot_deadline {
                let state = query_device_state_with_override(
                    &canonical_udid,
                    args.state_probe_bin.as_deref(),
                )
                .unwrap_or_default()
                .to_ascii_lowercase();
                if state == "booted" {
                    is_booted = true;
                    break;
                }
                if state == "booting" || state == "creating" {
                    wait_briefly(poll_interval);
                    continue;
                }
                break;
            }

            if is_booted
                && let Some(info) = query_boot_instance_info_with_override(
                    &canonical_udid,
                    args.token_probe_bin.as_deref(),
                )
                && info
                    .start_unix_sec
                    .is_some_and(|ts| ts >= g.lease_started_at_unix_sec)
            {
                let _ =
                    run_lease_shutdown_cmd(&canonical_udid, args.shutdown_override_bin.as_deref());
                if query_device_state_with_override(
                    &canonical_udid,
                    args.state_probe_bin.as_deref(),
                )
                .is_some_and(|s| !s.eq_ignore_ascii_case("shutdown"))
                {
                    wait_briefly(poll_interval);
                    let _ = run_lease_shutdown_cmd(
                        &canonical_udid,
                        args.shutdown_override_bin.as_deref(),
                    );
                }
            }
            remove_guard_record_if_matching(&args.state_file, &args.lease_id);
        }
        SimLeaseStatePhase::Booted => {
            let has_expected_token = record
                .boot_token
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let live_tok = if has_expected_token {
                query_boot_instance_info_with_override(
                    &canonical_udid,
                    args.token_probe_bin.as_deref(),
                )
                .map(|info| info.token)
            } else {
                None
            };
            match decide_boot_token_shutdown(
                record.booted_by_xcloom,
                record.boot_token.as_deref(),
                live_tok.as_deref(),
                false,
            ) {
                BootTokenShutdownDecision::Shutdown => {
                    if let Some(lock_dir) = args
                        .state_file
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                    {
                        let _ = shutdown_guard_record_marked(
                            lock_dir,
                            &args.state_file,
                            &record,
                            args.state_probe_bin.as_deref(),
                            args.token_probe_bin.as_deref(),
                            args.shutdown_override_bin.as_deref(),
                        );
                    } else {
                        let _ = run_lease_shutdown_cmd(
                            &canonical_udid,
                            args.shutdown_override_bin.as_deref(),
                        );
                        remove_guard_record_if_matching(&args.state_file, &args.lease_id);
                    }
                }
                BootTokenShutdownDecision::SkipTokenUnavailable => {
                    let probe = query_device_state_probe_with_override(
                        &canonical_udid,
                        args.state_probe_bin.as_deref(),
                    );
                    match decide_unavailable_token_record_action(&probe) {
                        UnavailableTokenRecordAction::RemoveRecord => {
                            if args.shutdown_override_bin.is_none() {
                                let _ = crate::boot::restore_default_preboot_slim_plist(
                                    &canonical_udid,
                                );
                            }
                            remove_guard_record_if_matching(&args.state_file, &args.lease_id);
                        }
                        UnavailableTokenRecordAction::PreserveRecord => {
                            eprintln!(
                                "xcloom sim-lease: watchdog skipped cleanup udid={} lease_id={} action=kept reason=token_unavailable",
                                canonical_udid, args.lease_id
                            );
                        }
                    }
                }
                BootTokenShutdownDecision::SkipMismatchOrForeign => {
                    remove_guard_record_if_matching(&args.state_file, &args.lease_id);
                }
            }
        }
    }

    Ok(0)
}

/// [`CommandRunner`] wrapper that spawns each boot command in its own process group (`setpgid(0,
/// 0)`) and atomically records `boot_cmd_pid` in the guard record while the command executes.
pub(crate) struct TrackedBootCommandRunner<'a> {
    state_file: &'a Path,
    base_record: SimLease,
}

impl TrackedBootCommandRunner<'_> {
    fn write_with_boot_cmd(&self, pid: Option<u32>) {
        let mut rec = self.base_record.clone();
        if let Some(g) = rec.guard.as_mut() {
            g.boot_cmd_pid = pid;
            g.boot_cmd_start_time = pid.and_then(process_start_time);
        }
        let _ = write_guard_record(self.state_file, &rec);
    }
}

impl<'a> CommandRunner for TrackedBootCommandRunner<'a> {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawning tracked boot command {program}"))?;
        self.write_with_boot_cmd(Some(child.id()));
        let out = child
            .wait_with_output()
            .with_context(|| format!("waiting for tracked boot command {program}"))?;
        self.write_with_boot_cmd(None);
        Ok(CmdOutput {
            success: out.status.success(),
            code: out.status.code(),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }

    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        crate::boot::query_sim_boot_instance_info(udid)
    }
}

pub(crate) fn is_raced_boot_error_text(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("currently leased by")
        || low.contains("already booted")
        || low.contains("current state: booted")
        || low.contains("current state: booting")
        || low.contains("unable to boot device in current state")
        || low.contains("expected shutdown")
        || low.contains("is 'booted'")
        || low.contains("is 'booting'")
}

pub(crate) fn shutdown_only_if_our_boot_started(
    udid: &str,
    lease_started_at_unix_sec: u64,
    state_probe_bin: Option<&Path>,
    token_probe_bin: Option<&Path>,
    shutdown_override_bin: Option<&Path>,
) {
    let state = query_device_state_with_override(udid, state_probe_bin).unwrap_or_default();
    if !state.eq_ignore_ascii_case("booted") {
        return;
    }
    if let Some(info) = query_boot_instance_info_with_override(udid, token_probe_bin)
        && info
            .start_unix_sec
            .is_some_and(|ts| ts >= lease_started_at_unix_sec)
    {
        let _ = run_lease_shutdown_cmd(udid, shutdown_override_bin);
    }
}

pub(crate) fn shutdown_only_if_token_matches(
    udid: &str,
    expected_boot_token: Option<&str>,
    token_probe_bin: Option<&Path>,
    shutdown_override_bin: Option<&Path>,
) -> Result<bool> {
    if expected_boot_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Ok(false);
    }
    let live = query_boot_instance_info_with_override(udid, token_probe_bin);
    if decide_boot_token_shutdown(
        true,
        expected_boot_token,
        live.as_ref().map(|i| i.token.as_str()),
        false,
    ) == BootTokenShutdownDecision::Shutdown
    {
        run_lease_shutdown_cmd(udid, shutdown_override_bin)?;
        return Ok(true);
    }
    Ok(false)
}

/// Admit a guard lease on `record.udid` against the shared pool budget under `.boot-gate.lock`
/// and write its `Booting` record. Waits up to [`GUARD_POOL_WAIT_SECS`] while the pool is full
/// or the cold-boot gate is busy; fails at once when another lease holds the device.
fn reserve_guard_boot(
    dir: &Path,
    record: &SimLease,
    pool_devs: &[SimulatorDevice],
) -> Result<BootSlotGuard> {
    let budget = resolve_sim_pool_budget();
    let mut clock = SystemLeaseClock::new();
    let deadline = Duration::from_secs(GUARD_POOL_WAIT_SECS);
    let mut backoff = Duration::from_millis(50);
    let mut next_report = Duration::from_secs(10);
    let caller = Caller::Token(record.token.clone());
    loop {
        let wait_msg = {
            let _gate = BootGateFileLock::acquire(dir)?;
            migrate_legacy_guard_records_locked(dir);
            let now = now_epoch_secs();
            let slots = scan_boot_slots_inner(dir, true)?;
            let leases = list_leases_in_dir(dir)?;
            let existing = leases
                .iter()
                .find(|l| l.udid.eq_ignore_ascii_case(&record.udid));
            if let Decision::Foreign { owner } = may_use(existing, &caller, now) {
                bail!("simulator {} is currently leased by {owner}", record.udid);
            }
            if existing.is_some_and(SimLease::shutdown_in_progress) {
                bail!(
                    "simulator {} is being shut down by a lease release or the reaper; retry when it is shut down",
                    record.udid
                );
            }
            if existing.is_some_and(|l| l.guard.as_ref().is_some_and(GuardedLease::watchdog_alive))
            {
                bail!(
                    "simulator {} is currently leased by an exited XCLoom command whose watchdog is still cleaning up",
                    record.udid
                );
            }
            if slots
                .iter()
                .any(|s| s.udid.eq_ignore_ascii_case(&record.udid))
            {
                bail!(
                    "simulator {} is currently leased by another process (cold boot in progress)",
                    record.udid
                );
            }
            match check_pool_admission(&leases, pool_devs, &slots, record.slim, &budget, now) {
                Ok(()) => {
                    let slot = create_boot_slot_locked(dir, &record.udid, record.slim, now)?;
                    write_guard_record(&lease_file_path(dir, &record.udid)?, record)?;
                    return Ok(slot);
                }
                Err(msg) => msg,
            }
        };
        let elapsed = clock.elapsed();
        if elapsed >= deadline {
            bail!(
                "timed out after waiting {}s for room in the simulator pool: {wait_msg}",
                elapsed.as_secs()
            );
        }
        if elapsed >= next_report {
            clock.report_wait(&format!(
                "waiting for a simulator slot, {}s of up to {}s: {wait_msg}",
                elapsed.as_secs(),
                deadline.as_secs()
            ));
            next_report = elapsed + Duration::from_secs(10);
        }
        clock.wait(backoff.min(deadline.saturating_sub(elapsed)));
        backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
    }
}

/// Fields of a guard record written directly by tests (watchdog, reclaim, release paths).
#[cfg(test)]
pub(crate) struct GuardRecordSpec<'a> {
    pub udid: &'a str,
    pub owner_pid: u32,
    pub token: &'a LeaseToken,
    pub phase: SimLeaseStatePhase,
    pub lease_started_at_unix_sec: u64,
    pub boot_cmd_pid: Option<u32>,
    pub boot_token: Option<String>,
    pub watchdog_pid: Option<u32>,
}

#[cfg(test)]
pub(crate) fn test_guard_record(spec: GuardRecordSpec<'_>) -> SimLease {
    SimLease {
        udid: spec.udid.to_string(),
        owner_pid: spec.owner_pid,
        owner_start_time: process_start_time(spec.owner_pid),
        acquired_at_epoch_secs: spec.lease_started_at_unix_sec,
        heartbeat_at_epoch_secs: spec.lease_started_at_unix_sec,
        expires_at_epoch_secs: spec.lease_started_at_unix_sec,
        booted_by_xcloom: true,
        token: spec.token.clone(),
        boot_token: spec.boot_token,
        guard: Some(GuardedLease {
            phase: spec.phase,
            lease_started_at_unix_sec: spec.lease_started_at_unix_sec,
            boot_cmd_pid: spec.boot_cmd_pid,
            boot_cmd_start_time: spec.boot_cmd_pid.and_then(process_start_time),
            watchdog_pid: spec.watchdog_pid,
            watchdog_start_time: spec.watchdog_pid.and_then(process_start_time),
        }),
        ..SimLease::default()
    }
}

/// Returned by [`SimLeaseGuard::acquire_for_external_owner`] (`xcloom __sim-lease-helper acquire`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSimLease {
    pub udid: String,
    pub boot_backend: String,
    pub boot_token: String,
    pub lease_id: String,
    pub watchdog_pid: u32,
    pub state_file: PathBuf,
}

/// Unified simulator selection criteria for isolated `SimLeaseGuard` acquisition
/// (`xcloom matrix`, `xcloom diff-ui`, and other commands that lease a clean simulator).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimLeaseTarget {
    /// Explicit simulator UDID (or model name — non-UUID strings are resolved like `device_type`).
    pub udid: Option<String>,
    /// Device family or model query (`iphone-se`, `iphone-pro`, `iphone-duo`, `ipad`, or exact name).
    pub device_type: Option<String>,
    /// Optional runtime filter (e.g. `"27.3"`, `"iOS-27-3"`, `"latest"`).
    pub runtime: Option<String>,
    /// Optional minimum OS version floor (e.g. `"27.0"`).
    pub min_os: Option<String>,
    /// Boot full stock simulator daemons instead of slimming.
    pub stock: bool,
}

impl SimLeaseTarget {
    pub fn is_default_iphone(&self) -> bool {
        self.udid
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && self
                .device_type
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            && self
                .runtime
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            && self
                .min_os
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
    }
}

/// Canonical RAII simulator lease guard unified onto [`crate::boot`] + [`crate::lease`].
#[derive(Debug)]
pub struct SimLeaseGuard {
    udid: String,
    device_name: String,
    token: LeaseToken,
    we_booted: bool,
    detached: bool,
    boot_backend: String,
    boot_token: Option<String>,
    slim_plan: Option<SlimPlanSummary>,
    matched_by: Option<&'static str>,
    temporary_sim: Option<crate::CompactSimulator>,
    pub(crate) state_file: PathBuf,
    token_probe_bin: Option<PathBuf>,
    shutdown_override_bin: Option<PathBuf>,
    devices_root: Option<PathBuf>,
    launchd_tmp_root: Option<PathBuf>,
    watchdog: Option<LeaseWatchdogHandle>,
}

impl SimLeaseGuard {
    pub fn acquire_from_env() -> Result<Self> {
        let explicit = std::env::var("XCLOOM_SIM_UDID")
            .or_else(|_| std::env::var("XCLOOM_ORACLE_SIM_UDID"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::acquire(explicit.as_deref())
    }

    pub fn acquire(explicit_udid: Option<&str>) -> Result<Self> {
        Self::acquire_for_app(explicit_udid, None)
    }

    pub fn acquire_for_app(
        explicit_udid: Option<&str>,
        slim_plan: Option<AppSlimPlan>,
    ) -> Result<Self> {
        let mut opts = BootOptions::from_env(true, false)?;
        opts.reject_already_booted = true;
        opts.slim_plan = slim_plan;
        Self::acquire_with_options(explicit_udid, &opts, &sim_lease_lock_dir())
    }

    /// Acquire a clean simulator matching [`SimLeaseTarget`] (UDID, device family/model alias,
    /// `--runtime`, `--min-os`, `--stock`), automatically creating and cleaning up a temporary
    /// simulator when no idle `Shutdown` simulator of the requested model exists on this host.
    pub fn acquire_for_target(
        target: &SimLeaseTarget,
        slim_plan: Option<AppSlimPlan>,
    ) -> Result<Self> {
        let mut opts = BootOptions::from_env(!target.stock, false)?;
        opts.reject_already_booted = true;
        opts.slim_plan = if target.stock { None } else { slim_plan };
        let lock_dir = sim_lease_lock_dir();

        let udid_trimmed = target
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let dt_trimmed = target
            .device_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // If the caller passed an explicit UUID (in `--udid` or `--device-type`), boot that exact
        // simulator directly; if they passed a model name in `--udid` (like `xcloom test --udid
        // "iPhone 18 Pro"`), resolve it transparently as a device query.
        if let Some(u) = udid_trimmed
            && validate_lease_udid(u).is_ok()
        {
            return Self::acquire_with_options(Some(u), &opts, &lock_dir);
        }
        if let Some(dt) = dt_trimmed
            && validate_lease_udid(dt).is_ok()
        {
            return Self::acquire_with_options(Some(dt), &opts, &lock_dir);
        }

        if target.is_default_iphone() {
            return Self::acquire_with_options(None, &opts, &lock_dir);
        }

        if !cfg!(target_os = "macos") {
            bail!("SimLeaseGuard requires macOS with CoreSimulator");
        }
        let _ = reclaim_stale_leases_in_dir(&lock_dir, None, None, None);

        let query = dt_trimmed.or(udid_trimmed).unwrap_or("iPhone");
        let devices = list_simulators(false)?;
        let candidates = super::select::select_shutdown_candidates_for_query(
            &devices,
            query,
            target.runtime.as_deref(),
            target.min_os.as_deref(),
        )?;

        let owner_pid = std::process::id();
        let mut skipped = Vec::new();
        for cand in candidates {
            let Ok(udid) = validate_lease_udid(&cand.udid) else {
                continue;
            };
            match Self::try_lease_candidate(owner_pid, false, &udid, &opts, &lock_dir) {
                Ok(Some(mut guard)) => {
                    guard.matched_by = super::admission::matched_by_for_query(&cand, query);
                    return Ok(guard);
                }
                Ok(None) => skipped.push(format!("{udid} (flock busy)")),
                Err(err) if is_raced_boot_error_text(&format!("{err:#}")) => {
                    skipped.push(format!("{udid} (already active)"));
                }
                Err(err) => return Err(err),
            }
        }

        // No idle Shutdown simulator matched (either none created for this model, e.g. iPhone SE
        // or iPad, or all matching devices are currently booted/leased by other processes). Create
        // an isolated temporary simulator matching the requested device query, boot it, and delete
        // it automatically on release/drop.
        let temp = crate::CompactSimulator::create_temporary_for_query(
            query,
            target.runtime.as_deref(),
            target.min_os.as_deref(),
            None,
        )
        .with_context(|| {
            if skipped.is_empty() {
                format!("creating temporary simulator for device query '{query}'")
            } else {
                format!(
                    "all existing simulators matching '{query}' were busy ({}); creating temporary simulator failed",
                    skipped.join(", ")
                )
            }
        })?;
        let mut guard = Self::acquire_with_options(Some(temp.udid()), &opts, &lock_dir)?;
        guard.device_name = crate::format_device_type_short_name(&temp.info().device_type);
        guard.temporary_sim = Some(temp);
        Ok(guard)
    }

    pub fn acquire_with_options(
        explicit_udid: Option<&str>,
        opts: &BootOptions,
        lock_dir: &Path,
    ) -> Result<Self> {
        Self::acquire_inner(std::process::id(), false, explicit_udid, opts, lock_dir)
    }

    pub fn acquire_for_external_owner(
        owner_pid: u32,
        explicit_udid: Option<&str>,
        opts: &BootOptions,
        lock_dir: &Path,
    ) -> Result<ExternalSimLease> {
        let guard = Self::acquire_inner(owner_pid, true, explicit_udid, opts, lock_dir)?;
        guard.into_external_lease()
    }

    fn into_external_lease(mut self) -> Result<ExternalSimLease> {
        let watchdog_pid = self
            .watchdog
            .take()
            .ok_or_else(|| anyhow::anyhow!("missing sim-lease watchdog handle"))?
            .into_detached_pid();
        self.we_booted = false;
        self.detached = true;
        Ok(ExternalSimLease {
            udid: self.udid.clone(),
            boot_backend: self.boot_backend.clone(),
            boot_token: self.boot_token.clone().unwrap_or_default(),
            lease_id: self.token.to_string(),
            watchdog_pid,
            state_file: self.state_file.clone(),
        })
    }

    fn acquire_inner(
        owner_pid: u32,
        external_owner: bool,
        explicit_udid: Option<&str>,
        opts: &BootOptions,
        lock_dir: &Path,
    ) -> Result<Self> {
        if !cfg!(target_os = "macos") {
            bail!("SimLeaseGuard requires macOS with CoreSimulator");
        }
        let _ = reclaim_stale_leases_in_dir(lock_dir, None, None, None);

        let mut boot_opts = opts.clone();
        boot_opts.reject_already_booted = true;

        if let Some(raw_udid) = explicit_udid {
            let udid = validate_lease_udid(raw_udid)?;
            return match Self::try_lease_candidate(
                owner_pid,
                external_owner,
                &udid,
                &boot_opts,
                lock_dir,
            )? {
                Some(guard) => Ok(guard),
                None => bail!(
                    "simulator {udid} is currently leased by another process (flock busy on {})",
                    lock_dir.join(format!("{udid}.lock")).display()
                ),
            };
        }

        let devices = list_simulators(false)?;
        let devicetypes = list_sim_devicetypes_map()?;
        let candidates = select_shutdown_native_iphone_candidates(&devices, &devicetypes);
        if candidates.is_empty() {
            bail!("no available native Shutdown iPhone simulator found");
        }

        let mut skipped = Vec::new();
        for cand in candidates {
            let Ok(udid) = validate_lease_udid(&cand.udid) else {
                continue;
            };
            match Self::try_lease_candidate(owner_pid, external_owner, &udid, &boot_opts, lock_dir)
            {
                Ok(Some(guard)) => return Ok(guard),
                Ok(None) => skipped.push(format!("{udid} (flock busy)")),
                Err(err) if is_raced_boot_error_text(&format!("{err:#}")) => {
                    skipped.push(format!("{udid} (already active)"));
                }
                Err(err) => return Err(err),
            }
        }

        bail!(
            "failed to acquire any native Shutdown iPhone simulator (skipped: {})",
            skipped.join(", ")
        )
    }

    /// Spawn the parent-death watchdog (which takes `<UDID>.lock`) and boot `udid` for a guard
    /// lease. `Ok(None)` when another process holds the per-UDID lock.
    fn try_lease_candidate(
        owner_pid: u32,
        external_owner: bool,
        udid: &str,
        boot_opts: &BootOptions,
        lock_dir: &Path,
    ) -> Result<Option<Self>> {
        let token = LeaseToken::generate();
        let state_file = lease_file_path(lock_dir, udid)?;
        let cleanup_args = SimLeaseCleanupArgs {
            owner_pid,
            udid: udid.to_string(),
            lease_id: token.to_string(),
            state_file: state_file.clone(),
            token_probe_bin: None,
            state_probe_bin: None,
            shutdown_override_bin: None,
            poll_ms: default_watchdog_poll_ms(),
            boot_wait_timeout_secs: default_boot_wait_timeout_secs(),
        };
        let Some(watchdog) =
            LeaseWatchdogHandle::spawn_for_owner(&cleanup_args, lock_dir, external_owner)?
        else {
            return Ok(None);
        };
        Self::boot_locked_candidate(owner_pid, udid, token, state_file, watchdog, boot_opts)
            .map(Some)
    }

    fn boot_locked_candidate(
        owner_pid: u32,
        udid: &str,
        token: LeaseToken,
        state_file: PathBuf,
        mut watchdog: LeaseWatchdogHandle,
        boot_opts: &BootOptions,
    ) -> Result<Self> {
        let devices = match list_simulators(false) {
            Ok(d) => d,
            Err(err) => {
                watchdog.disarm();
                return Err(err);
            }
        };
        let Some(dev) = devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) else {
            watchdog.disarm();
            bail!("simulator {udid} not found among available CoreSimulator devices");
        };
        if !dev.state.eq_ignore_ascii_case("Shutdown") {
            watchdog.disarm();
            bail!(
                "simulator '{}' ({udid}) is '{}' (expected Shutdown); refusing to touch a simulator we did not boot",
                dev.name,
                dev.state
            );
        }

        let lease_started_at_unix_sec = now_epoch_secs();
        Self::boot_locked_candidate_with_hooks(
            owner_pid,
            dev,
            token,
            lease_started_at_unix_sec,
            state_file,
            Some(watchdog),
            None,
            boot_opts,
            &devices,
            None,
            None,
            None,
            20,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn boot_locked_candidate_with_hooks(
        owner_pid: u32,
        dev: &SimulatorDevice,
        token: LeaseToken,
        lease_started_at_unix_sec: u64,
        state_file: PathBuf,
        mut watchdog: Option<LeaseWatchdogHandle>,
        runner: Option<&mut dyn CommandRunner>,
        boot_opts: &BootOptions,
        pool_devs: &[SimulatorDevice],
        state_probe_bin: Option<&Path>,
        token_probe_bin: Option<&Path>,
        shutdown_override_bin: Option<&Path>,
        token_poll_attempts: u32,
    ) -> Result<Self> {
        let udid = dev.udid.clone();
        let disarm = |wd: &mut Option<LeaseWatchdogHandle>| {
            if let Some(mut w) = wd.take() {
                w.disarm();
            }
        };
        let Some(lock_dir) = state_file.parent().map(Path::to_path_buf) else {
            disarm(&mut watchdog);
            bail!("guard record path {} has no parent", state_file.display());
        };
        let watchdog_pid = watchdog.as_ref().map(LeaseWatchdogHandle::pid);
        let mut record = SimLease {
            udid: udid.clone(),
            device_name: dev.name.clone(),
            runtime: dev.runtime.clone(),
            platform_family: dev.platform_family,
            owner_pid,
            owner_start_time: process_start_time(owner_pid),
            acquired_at_epoch_secs: lease_started_at_unix_sec,
            heartbeat_at_epoch_secs: lease_started_at_unix_sec,
            expires_at_epoch_secs: lease_started_at_unix_sec,
            booted_by_xcloom: true,
            slim: boot_opts.slim,
            schema: LEASE_RECORD_SCHEMA,
            token: token.clone(),
            guard: Some(GuardedLease {
                phase: SimLeaseStatePhase::Booting,
                lease_started_at_unix_sec,
                boot_cmd_pid: None,
                boot_cmd_start_time: None,
                watchdog_pid,
                watchdog_start_time: watchdog_pid.and_then(process_start_time),
            }),
            ..SimLease::default()
        };

        // Admission against the shared pool budget; writes the Booting record under the gate.
        let boot_slot = match reserve_guard_boot(&lock_dir, &record, pool_devs) {
            Ok(slot) => slot,
            Err(err) => {
                disarm(&mut watchdog);
                return Err(err);
            }
        };
        let fail = |watchdog: &mut Option<LeaseWatchdogHandle>, slot: BootSlotGuard| {
            remove_lease_if_token(&state_file, &token);
            slot.release();
            disarm(watchdog);
        };

        let mut default_runner = TrackedBootCommandRunner {
            state_file: &state_file,
            base_record: record.clone(),
        };
        let active_runner: &mut dyn CommandRunner = match runner {
            Some(r) => r,
            None => &mut default_runner,
        };
        let report = match boot_device_with(active_runner, dev, boot_opts) {
            Ok(rep) => rep,
            Err(err) => {
                let msg = format!("{err:#}");
                if !is_raced_boot_error_text(&msg) {
                    shutdown_only_if_our_boot_started(
                        &udid,
                        lease_started_at_unix_sec,
                        state_probe_bin,
                        token_probe_bin,
                        shutdown_override_bin,
                    );
                    if let (Some(dr), Some(tr)) = (
                        boot_opts.devices_root.as_deref(),
                        boot_opts.launchd_tmp_root.as_deref(),
                    ) {
                        let _ = crate::boot::restore_preboot_slim_plist_at(dr, tr, &udid);
                    }
                }
                fail(&mut watchdog, boot_slot);
                return Err(err);
            }
        };

        let mut info_opt = None;
        for attempt in 0..token_poll_attempts.max(1) {
            if let Some(info) = query_boot_instance_info_with_override(&udid, token_probe_bin) {
                info_opt = Some(info);
                break;
            }
            if attempt + 1 < token_poll_attempts.max(1) {
                wait_briefly(Duration::from_millis(50));
            }
        }
        let Some(info) = info_opt else {
            fail(&mut watchdog, boot_slot);
            bail!(
                "failed to capture launchd_sim boot-instance token for simulator {udid}; leaving simulator untouched"
            );
        };
        if !info
            .start_unix_sec
            .is_some_and(|ts| ts >= lease_started_at_unix_sec)
        {
            fail(&mut watchdog, boot_slot);
            bail!(
                "live launchd_sim for {udid} ({}) predates lease start ({lease_started_at_unix_sec}); refusing to adopt or shut it down",
                info.token
            );
        }

        record.boot_token = Some(info.token.clone());
        record.slim_plan = report.slim_plan.clone();
        if let Some(g) = record.guard.as_mut() {
            g.phase = SimLeaseStatePhase::Booted;
        }
        // Booted record and boot-slot release under the gate, so pool accounting has no gap.
        let committed = BootGateFileLock::acquire(&lock_dir).and_then(|_gate| {
            write_guard_record(&state_file, &record)?;
            boot_slot.release();
            Ok(())
        });
        if let Err(err) = committed {
            let _ = shutdown_only_if_token_matches(
                &udid,
                Some(&info.token),
                token_probe_bin,
                shutdown_override_bin,
            );
            if let (Some(dr), Some(tr)) = (
                boot_opts.devices_root.as_deref(),
                boot_opts.launchd_tmp_root.as_deref(),
            ) {
                let _ = crate::boot::restore_preboot_slim_plist_at(dr, tr, &udid);
            } else if shutdown_override_bin.is_none() {
                let _ = crate::boot::restore_default_preboot_slim_plist(&udid);
            }
            remove_lease_if_token(&state_file, &token);
            disarm(&mut watchdog);
            return Err(err);
        }

        // CoreSimulator keeps appearance, text size and contrast across reboots, so a freshly
        // booted device can carry the previous user's settings: start from the clean-room
        // baseline like `sim lease` does. Not under test overrides (no real device).
        if shutdown_override_bin.is_none()
            && boot_opts.devices_root.is_none()
            && let Err(err) = crate::device_state::reset_to_clean_baseline(&udid)
        {
            eprintln!("xcloom sim-lease: could not reset {udid} to the clean baseline: {err:#}");
        }

        let boot_backend = if report.boot_backend.is_empty() {
            boot_opts.boot_backend_name().to_string()
        } else {
            report.boot_backend
        };

        Ok(Self {
            udid,
            device_name: dev.name.clone(),
            token,
            we_booted: true,
            detached: false,
            boot_backend,
            boot_token: Some(info.token),
            slim_plan: report.slim_plan,
            matched_by: None,
            temporary_sim: None,
            state_file,
            token_probe_bin: token_probe_bin.map(Path::to_path_buf),
            shutdown_override_bin: shutdown_override_bin.map(Path::to_path_buf),
            devices_root: boot_opts.devices_root.clone(),
            launchd_tmp_root: boot_opts.launchd_tmp_root.clone(),
            watchdog,
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn for_test_watchdog(
        udid: &str,
        lock_dir: &Path,
        phase: SimLeaseStatePhase,
        lease_started_at_unix_sec: u64,
        boot_cmd_pid: Option<u32>,
        boot_token: Option<String>,
        token_probe_bin: Option<PathBuf>,
        state_probe_bin: Option<PathBuf>,
        shutdown_override_bin: PathBuf,
    ) -> Result<Self> {
        let udid = validate_lease_udid(udid)?;
        let owner_pid = std::process::id();
        let token = LeaseToken::generate();
        let state_file = lease_file_path(lock_dir, &udid)?;
        let cleanup_args = SimLeaseCleanupArgs {
            owner_pid,
            udid: udid.clone(),
            lease_id: token.to_string(),
            state_file: state_file.clone(),
            token_probe_bin: token_probe_bin.clone(),
            state_probe_bin,
            shutdown_override_bin: Some(shutdown_override_bin.clone()),
            poll_ms: 15,
            boot_wait_timeout_secs: 10,
        };
        let Some(watchdog) = LeaseWatchdogHandle::spawn_for_owner(&cleanup_args, lock_dir, false)?
        else {
            bail!("test watchdog flock busy on {udid}");
        };
        let wd_pid = watchdog.pid();
        write_guard_record(
            &state_file,
            &test_guard_record(GuardRecordSpec {
                udid: &udid,
                owner_pid,
                token: &token,
                phase,
                lease_started_at_unix_sec,
                boot_cmd_pid,
                boot_token: boot_token.clone(),
                watchdog_pid: Some(wd_pid),
            }),
        )?;
        Ok(Self {
            udid,
            device_name: "Test Simulator".to_string(),
            token,
            we_booted: true,
            detached: false,
            boot_backend: "custom_sim_boot".to_string(),
            boot_token,
            slim_plan: None,
            matched_by: None,
            temporary_sim: None,
            state_file,
            token_probe_bin,
            shutdown_override_bin: Some(shutdown_override_bin),
            devices_root: None,
            launchd_tmp_root: None,
            watchdog: Some(watchdog),
        })
    }

    pub fn udid(&self) -> &str {
        &self.udid
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn created_temporary(&self) -> bool {
        self.temporary_sim.is_some()
    }

    /// Token of the guard lease record (`lease_id` in the helper protocol).
    pub fn lease_id(&self) -> &str {
        self.token.as_str()
    }

    /// `Some("substring")` when the device query matched no simulator name exactly.
    pub fn matched_by(&self) -> Option<&'static str> {
        self.matched_by
    }

    pub fn we_booted(&self) -> bool {
        self.we_booted
    }

    pub fn boot_backend(&self) -> &str {
        &self.boot_backend
    }

    pub fn boot_token(&self) -> Option<&str> {
        self.boot_token.as_deref()
    }

    pub fn slim_plan(&self) -> Option<&SlimPlanSummary> {
        self.slim_plan.as_ref()
    }

    pub fn watchdog_pid(&self) -> Option<u32> {
        self.watchdog.as_ref().map(LeaseWatchdogHandle::pid)
    }

    fn finish_cleanup(&mut self) -> Result<()> {
        if let Some(wd) = self.watchdog.as_mut()
            && !wd.check_watchdog_alive()
        {
            eprintln!(
                    "xcloom sim-lease: watchdog exited unexpectedly for {} (lease_id={}); running local cleanup before releasing shared flock",
                    self.udid, self.token
                );
        }
        let res = if self.we_booted {
            self.we_booted = false;
            let shutdown_res = shutdown_only_if_token_matches(
                &self.udid,
                self.boot_token.as_deref(),
                self.token_probe_bin.as_deref(),
                self.shutdown_override_bin.as_deref(),
            );
            // Always restore any XCLoom-owned pre-boot disabled.plist backup/marker when
            // releasing a lease we booted, even if another caller already shut the device down
            // (where `shutdown_only_if_token_matches` returns `Ok(false)`). Restore is an
            // idempotent no-op when no XCLoom backup/marker exists, never touching foreign plists.
            if let (Some(dr), Some(tr)) = (
                self.devices_root.as_deref(),
                self.launchd_tmp_root.as_deref(),
            ) {
                let _ = crate::boot::restore_preboot_slim_plist_at(dr, tr, &self.udid);
            } else if self.shutdown_override_bin.is_none() {
                let _ = crate::boot::restore_default_preboot_slim_plist(&self.udid);
            }
            shutdown_res.map(|_| ())
        } else {
            Ok(())
        };
        remove_lease_if_token(&self.state_file, &self.token);
        if let Some(mut wd) = self.watchdog.take() {
            wd.disarm();
        }
        if let Some(temp) = self.temporary_sim.take() {
            let delete_res = temp.finish();
            if res.is_ok() {
                return delete_res;
            }
        }
        res
    }

    pub fn release(mut self) -> Result<()> {
        self.finish_cleanup()
    }
}

impl Drop for SimLeaseGuard {
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        let _ = self.finish_cleanup();
    }
}

/// Release a lease previously acquired via [`SimLeaseGuard::acquire_for_external_owner`].
pub fn release_external_sim_lease(
    udid: &str,
    lease_id: &str,
    state_file: &Path,
    expected_boot_token: Option<&str>,
    watchdog_pid: u32,
) -> Result<()> {
    release_external_sim_lease_with(
        udid,
        lease_id,
        state_file,
        expected_boot_token,
        watchdog_pid,
        None,
        None,
    )
}

pub(crate) fn release_external_sim_lease_with(
    udid: &str,
    lease_id: &str,
    state_file: &Path,
    expected_boot_token: Option<&str>,
    watchdog_pid: u32,
    token_probe_bin: Option<&Path>,
    shutdown_override_bin: Option<&Path>,
) -> Result<()> {
    let canonical_udid = validate_lease_udid(udid)?;
    let recorded_wd_start = read_guard_record(state_file)
        .and_then(|r| r.guard.filter(|_| r.token.as_str() == lease_id))
        .filter(|g| g.watchdog_pid == Some(watchdog_pid))
        .and_then(|g| g.watchdog_start_time);
    let res = shutdown_only_if_token_matches(
        &canonical_udid,
        expected_boot_token,
        token_probe_bin,
        shutdown_override_bin,
    )
    .map(|_| ());
    if shutdown_override_bin.is_none() {
        let _ = crate::boot::restore_default_preboot_slim_plist(&canonical_udid);
    }
    remove_guard_record_if_matching(state_file, lease_id);
    if watchdog_pid > 1 {
        if is_recorded_process_dead(watchdog_pid, recorded_wd_start) {
            eprintln!(
                "xcloom sim-lease: watchdog (pid {watchdog_pid}) already exited before release of {canonical_udid}; skipping SIGTERM"
            );
        } else {
            unsafe {
                let _ = libc::kill(watchdog_pid as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline
                && !is_recorded_process_dead(watchdog_pid, recorded_wd_start)
            {
                wait_briefly(Duration::from_millis(15));
            }
        }
    }
    res
}
