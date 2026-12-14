//! Expired pool-lease reaping, marked-shutdown finalization, and detached watchdog spawning.

use super::boot_gate::{scan_boot_slots_inner, BootGateFileLock};
use super::record::{LeaseState, SimLease};
use super::store::{
    is_lease_record_filename, lease_dir, list_leases_in_dir, migrate_legacy_guard_records_locked,
    read_lease_file, write_lease_atomic,
};
use super::{now_epoch_secs, run_lease_shutdown_cmd};
use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// Result of verifying whether a lease is authorized to shut down its simulator's live
/// `launchd_sim` boot instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootTokenShutdownDecision {
    /// `booted_by_xcloom` is true and either the live `launchd_sim` boot token matches the
    /// lease's recorded `boot_token`, or `allow_missing_token` permits a legacy pool record
    /// written before `boot_token` capture.
    Shutdown,
    /// Do not shut down: either XCLoom did not boot the device, the live boot token belongs to
    /// a foreign or rebooted simulator instance, or a required `boot_token` is absent.
    SkipMismatchOrForeign,
    /// Do not shut down: a `boot_token` was recorded, but the live probe returned no running
    /// `launchd_sim` instance (already `Shutdown` or transient probe failure).
    SkipTokenUnavailable,
}

/// Parse a POSIX `ps lstart` timestamp (`"Fri Nov 20 04:21:30 2026"`) using the host's local
/// timezone (`mktime`), matching how pre-upgrade binaries formatted `lstart` before `TZ=UTC` was
/// pinned. Callers MUST pre-validate the date with [`crate::boot::parse_lstart_to_unix_sec`] so
/// `mktime` never silently normalizes invalid calendar dates.
fn parse_lstart_local_to_unix_sec(lstart: &str) -> Option<u64> {
    let parts: Vec<&str> = lstart.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let mon: libc::c_int = match parts[1] {
        "Jan" => 0,
        "Feb" => 1,
        "Mar" => 2,
        "Apr" => 3,
        "May" => 4,
        "Jun" => 5,
        "Jul" => 6,
        "Aug" => 7,
        "Sep" => 8,
        "Oct" => 9,
        "Nov" => 10,
        "Dec" => 11,
        _ => return None,
    };
    let mday: libc::c_int = parts[2].parse().ok()?;
    let mut hms = parts[3].split(':');
    let hour: libc::c_int = hms.next()?.parse().ok()?;
    let min: libc::c_int = hms.next()?.parse().ok()?;
    let sec: libc::c_int = hms.next()?.parse().ok()?;
    if hms.next().is_some() {
        return None;
    }
    let year: libc::c_int = parts[4].parse().ok()?;
    if year < 1970 {
        return None;
    }
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900;
    tm.tm_mon = mon;
    tm.tm_mday = mday;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;
    tm.tm_isdst = -1;
    let epoch = unsafe { libc::mktime(&mut tm) };
    u64::try_from(epoch).ok()
}

fn lstart_matches_unix_sec(lstart: &str, epoch: u64) -> bool {
    let Some(utc_epoch) = crate::boot::parse_lstart_to_unix_sec(lstart) else {
        return false;
    };
    if utc_epoch.abs_diff(epoch) <= 1 {
        return true;
    }
    parse_lstart_local_to_unix_sec(lstart)
        .is_some_and(|local_epoch| local_epoch.abs_diff(epoch) <= 1)
}

/// Compare a recorded lease `boot_token` against a live `launchd_sim` `boot_token`.
///
/// Exact string matches always succeed first. To preserve upgrade and mixed-version compatibility
/// on a shared Mac, when one token is a legacy `<pid>:<lstart>` string and the other is a
/// canonical `<pid>:<epoch>` string with the same `pid`, compare the parsed `<lstart>` timestamp
/// (UTC or host local timezone, ±1s tolerance for whole-second rounding) against the canonical
/// epoch second. Canonical-vs-canonical comparisons remain exact.
pub(crate) fn boot_tokens_match(recorded: &str, live: &str) -> bool {
    let rec = recorded.trim();
    let cur = live.trim();
    if rec.is_empty() || cur.is_empty() {
        return false;
    }
    if rec == cur {
        return true;
    }
    let Some((rec_pid_s, rec_rest)) = rec.split_once(':') else {
        return false;
    };
    let Some((cur_pid_s, cur_rest)) = cur.split_once(':') else {
        return false;
    };
    let (Ok(rec_pid), Ok(cur_pid)) = (
        rec_pid_s.trim().parse::<u32>(),
        cur_pid_s.trim().parse::<u32>(),
    ) else {
        return false;
    };
    if rec_pid != cur_pid {
        return false;
    }
    let rec_rest = rec_rest.trim();
    let cur_rest = cur_rest.trim();
    match (rec_rest.parse::<u64>().ok(), cur_rest.parse::<u64>().ok()) {
        // Both canonical `<pid>:<epoch>`: exact equality already checked above.
        (Some(_), Some(_)) => false,
        // Legacy `<pid>:<lstart>` vs canonical `<pid>:<epoch>` (upgrade / mixed-version).
        (None, Some(epoch)) => lstart_matches_unix_sec(rec_rest, epoch),
        // Symmetric fallback when a live probe emitted `<pid>:<lstart>`.
        (Some(epoch), None) => lstart_matches_unix_sec(cur_rest, epoch),
        // Both non-numeric (synthetic tokens or unrelated strings).
        (None, None) => false,
    }
}

/// Canonical pure decision for whether a lease may invoke `simctl shutdown` on its simulator.
///
/// Shared across pool reaping (`reaper.rs`), pool release & takeover (`pool.rs`, `select.rs`),
/// and guard cleanup (`guard.rs`) so no expired or stale lease ever shuts down a foreign or
/// rebooted simulator instance.
pub(crate) fn decide_boot_token_shutdown(
    booted_by_xcloom: bool,
    recorded_boot_token: Option<&str>,
    live_boot_token: Option<&str>,
    allow_missing_token: bool,
) -> BootTokenShutdownDecision {
    if !booted_by_xcloom {
        return BootTokenShutdownDecision::SkipMismatchOrForeign;
    }
    let expected = recorded_boot_token.map(str::trim).filter(|s| !s.is_empty());
    let live = live_boot_token.map(str::trim).filter(|s| !s.is_empty());
    match expected {
        None => {
            if allow_missing_token {
                BootTokenShutdownDecision::Shutdown
            } else {
                BootTokenShutdownDecision::SkipMismatchOrForeign
            }
        }
        Some(exp) => match live {
            Some(cur) if boot_tokens_match(exp, cur) => BootTokenShutdownDecision::Shutdown,
            Some(_) => BootTokenShutdownDecision::SkipMismatchOrForeign,
            None => BootTokenShutdownDecision::SkipTokenUnavailable,
        },
    }
}

/// Result of querying CoreSimulator for a device's current state when the live `launchd_sim`
/// boot-instance token probe returned `None` (`BootTokenShutdownDecision::SkipTokenUnavailable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceStateProbe {
    /// Device inventory succeeded and listed the device in this state (e.g. `"Shutdown"`, `"Booted"`).
    State(String),
    /// Device inventory succeeded and the device is no longer present (deleted).
    Absent,
    /// Device inventory failed or was unavailable (state unknown; must fail closed).
    Unknown,
}

/// Canonical pure decision for what to do with a lease record when
/// [`decide_boot_token_shutdown`] returns [`BootTokenShutdownDecision::SkipTokenUnavailable`]
/// (or when recovering a `provisional_boot` record whose booter died before capturing a token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnavailableTokenRecordAction {
    /// Device is confirmed `Shutdown` or absent from the device list: safe to unlink the lease
    /// record (and restore any pre-boot slim plist).
    RemoveRecord,
    /// Device is still `Booted`/`Booting` or its state could not be determined: preserve the
    /// lease record (clearing any `shutting_down` mark) so the next cycle retries instead of
    /// orphaning a booted simulator on a transient `ps` probe error.
    PreserveRecord,
}

/// Canonical pure decision shared across `reaper.rs`, `pool.rs`, and `guard.rs` for
/// [`BootTokenShutdownDecision::SkipTokenUnavailable`].
pub(crate) fn decide_unavailable_token_record_action(
    probe: &DeviceStateProbe,
) -> UnavailableTokenRecordAction {
    match probe {
        DeviceStateProbe::Absent => UnavailableTokenRecordAction::RemoveRecord,
        DeviceStateProbe::State(state) if state.trim().eq_ignore_ascii_case("shutdown") => {
            UnavailableTokenRecordAction::RemoveRecord
        }
        DeviceStateProbe::State(_) | DeviceStateProbe::Unknown => {
            UnavailableTokenRecordAction::PreserveRecord
        }
    }
}

/// Only legacy pre-v3 committed pool records may bypass `boot_token` verification. Any
/// `schema >= 3` record or in-flight `provisional_boot` record MUST fail closed when `boot_token`
/// is absent.
pub(crate) fn allow_missing_boot_token(lease: &SimLease) -> bool {
    lease.schema < 3 && !lease.provisional_boot
}

/// Query CoreSimulator device state for `udid` on macOS, distinguishing `State`, `Absent`, and
/// `Unknown` (inventory error or non-macOS).
pub(crate) fn query_sim_device_state_probe(udid: &str) -> DeviceStateProbe {
    if !cfg!(target_os = "macos") {
        return DeviceStateProbe::Unknown;
    }
    match crate::boot::list_simulators(false) {
        Ok(devs) => devs
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(udid))
            .map_or(DeviceStateProbe::Absent, |d| {
                DeviceStateProbe::State(d.state)
            }),
        Err(_) => DeviceStateProbe::Unknown,
    }
}

/// Explicit reaper sweep over `dir`. Per lease file, under `.boot-gate.lock`, it re-reads the
/// record and decides; the `simctl shutdown` of a device XCLoom booted (`booted_by_xcloom`) runs
/// outside the lock with the record marked [`SimLease::shutting_down`], after verifying the live
/// `launchd_sim` boot token. The record is unlinked only when cleanup succeeded (or the device is
/// confirmed `Shutdown`/absent, or a token mismatch proves reboot) and the on-disk record still
/// matches; a failed shutdown or transient probe failure on a still-running simulator keeps it for
/// the next sweep. A device with a live cold-boot slot is skipped: its booter's provisional lease
/// may lapse while `simctl boot` is still running.
pub fn reap_expired_leases_in_dir<F>(
    dir: &Path,
    now_secs: u64,
    shutdown_fn: F,
) -> Result<Vec<String>>
where
    F: FnMut(&str) -> Result<()>,
{
    reap_expired_leases_in_dir_with_probes(
        dir,
        now_secs,
        |udid| crate::boot::query_sim_boot_instance_info(udid).map(|info| info.token),
        query_sim_device_state_probe,
        shutdown_fn,
    )
}

/// [`reap_expired_leases_in_dir`] with an injectable live `launchd_sim` boot-token probe (used by
/// tests to verify stale boot-token safety without touching real simulators).
pub fn reap_expired_leases_in_dir_with_token_probe<P, F>(
    dir: &Path,
    now_secs: u64,
    token_probe: P,
    shutdown_fn: F,
) -> Result<Vec<String>>
where
    P: FnMut(&str) -> Option<String>,
    F: FnMut(&str) -> Result<()>,
{
    reap_expired_leases_in_dir_with_probes(
        dir,
        now_secs,
        token_probe,
        query_sim_device_state_probe,
        shutdown_fn,
    )
}

/// [`reap_expired_leases_in_dir`] with both an injectable live `launchd_sim` boot-token probe and
/// an injectable device-state probe (used by unit tests so `SkipTokenUnavailable` and
/// `provisional_boot` recovery are verified deterministically without touching real simulators).
pub fn reap_expired_leases_in_dir_with_probes<P, S, F>(
    dir: &Path,
    now_secs: u64,
    mut token_probe: P,
    mut state_probe: S,
    mut shutdown_fn: F,
) -> Result<Vec<String>>
where
    P: FnMut(&str) -> Option<String>,
    S: FnMut(&str) -> DeviceStateProbe,
    F: FnMut(&str) -> Result<()>,
{
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_lease_record_filename(fname) {
            continue;
        }
        candidates.push(p);
    }
    candidates.sort();

    let mut reaped = Vec::new();
    {
        let _gate = BootGateFileLock::acquire(dir)?;
        migrate_legacy_guard_records_locked(dir);
    }
    for p in candidates {
        let marked = {
            let _gate = BootGateFileLock::acquire(dir)?;
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Ok(raw) = fs::read(&p) else {
                continue;
            };
            let Ok(lease) = serde_json::from_slice::<SimLease>(&raw) else {
                let _ = fs::remove_file(&p);
                continue;
            };

            // Guard leases are cleaned up by their watchdog, or by `reclaim_stale_leases_in_dir`
            // with a boot-token check once owner and watchdog are both gone.
            if lease.state_at(now_secs) == LeaseState::Active
                || lease.guard.is_some()
                || lease.shutdown_in_progress()
                || has_live_boot_slot(dir, &lease.udid)?
            {
                continue;
            }
            if !lease.booted_by_xcloom {
                let _ = fs::remove_file(&p);
                reaped.push(lease.udid);
                continue;
            }
            let marked = lease.marked_shutting_down(now_secs);
            write_lease_atomic(dir, &marked)?;
            marked
        };
        let shut = if marked.provisional_boot {
            // Mirror guard `SimLeaseStatePhase::Booting` recovery: a booter killed mid-boot never
            // captured a `boot_token`, so never blindly shut down a running simulator; remove the
            // stale record only once CoreSimulator confirms the device is `Shutdown` or absent.
            let probe = state_probe(&marked.udid);
            match decide_unavailable_token_record_action(&probe) {
                UnavailableTokenRecordAction::RemoveRecord => {
                    eprintln!(
                        "xcloom: reaper cleaned stale provisional boot lease for {} (device already shut down or absent)",
                        marked.udid
                    );
                    Ok(())
                }
                UnavailableTokenRecordAction::PreserveRecord => {
                    eprintln!(
                        "xcloom: reaper skipped shutdown for {}: stale provisional boot lease has no captured boot_token while device state is {:?}; manual_recovery=\"xcrun simctl shutdown {}\"",
                        marked.udid, probe, marked.udid
                    );
                    Err(anyhow::anyhow!(
                        "provisional boot lease has no captured boot_token while device is not confirmed Shutdown"
                    ))
                }
            }
        } else {
            let allow_missing = allow_missing_boot_token(&marked);
            let has_recorded_token = marked
                .boot_token
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let live_tok = if has_recorded_token {
                token_probe(&marked.udid)
            } else {
                None
            };
            match decide_boot_token_shutdown(
                marked.booted_by_xcloom,
                marked.boot_token.as_deref(),
                live_tok.as_deref(),
                allow_missing,
            ) {
                BootTokenShutdownDecision::Shutdown => shutdown_fn(&marked.udid),
                BootTokenShutdownDecision::SkipMismatchOrForeign => {
                    if !has_recorded_token && !allow_missing {
                        eprintln!(
                            "xcloom: reaper skipped shutdown for {}: schema v{} lease record has no captured boot_token (fail-closed); removing stale lease record",
                            marked.udid, marked.schema
                        );
                    } else {
                        eprintln!(
                            "xcloom: reaper skipped shutdown for {}: live launchd_sim boot token does not match lease record (simulator was rebooted); removing stale lease record",
                            marked.udid
                        );
                    }
                    Ok(())
                }
                BootTokenShutdownDecision::SkipTokenUnavailable => {
                    let probe = state_probe(&marked.udid);
                    match decide_unavailable_token_record_action(&probe) {
                        UnavailableTokenRecordAction::RemoveRecord => {
                            eprintln!(
                                "xcloom: reaper skipped shutdown for {}: simulator confirmed shut down or absent; removing stale lease record",
                                marked.udid
                            );
                            Ok(())
                        }
                        UnavailableTokenRecordAction::PreserveRecord => {
                            eprintln!(
                                "xcloom: reaper skipped shutdown for {}: live launchd_sim boot token unavailable while device state is {:?}; preserving lease record for next sweep",
                                marked.udid, probe
                            );
                            Err(anyhow::anyhow!(
                                "live launchd_sim boot token unavailable while simulator is not confirmed Shutdown"
                            ))
                        }
                    }
                }
            }
        };
        if finish_marked_shutdown(dir, &p, &marked, &shut)? {
            reaped.push(marked.udid);
        } else if let Err(err) = shut {
            eprintln!(
                "xcloom: reaper could not shut down {}: {err:#}; its lease record is kept for the next sweep",
                marked.udid
            );
        }
    }
    reaped.sort();
    Ok(reaped)
}

/// `true` when a live cold-boot slot (see [`ActiveBootSlot`]) covers `udid`. Call with
/// `.boot-gate.lock` held.
fn has_live_boot_slot(dir: &Path, udid: &str) -> Result<bool> {
    Ok(scan_boot_slots_inner(dir, false)?
        .iter()
        .any(|s| s.udid.eq_ignore_ascii_case(udid)))
}

/// After a shutdown of `marked`'s device ran outside the lock: on success unlink the record, on
/// failure clear the mark so the lapsed record stays for the reaper. Returns `true` when the
/// record was unlinked. A record that changed meanwhile (a new lease) is left alone.
pub(super) fn finish_marked_shutdown(
    dir: &Path,
    path: &Path,
    marked: &SimLease,
    shut: &Result<()>,
) -> Result<bool> {
    let _gate = BootGateFileLock::acquire(dir)?;
    let Some(current) = read_lease_file(path) else {
        return Ok(false);
    };
    if !current.matches_identity(marked) || current.shutting_down != marked.shutting_down {
        return Ok(false);
    }
    if shut.is_ok() {
        fs::remove_file(path)
            .with_context(|| format!("removing lease record {}", path.display()))?;
        return Ok(true);
    }
    let kept = SimLease {
        shutting_down: None,
        ..current
    };
    write_lease_atomic(dir, &kept)?;
    Ok(false)
}

/// Mark `lease` (read under the lock) as being shut down, then shut its device down outside the
/// lock with `shutdown`, and finish the record (see [`finish_marked_shutdown`]). Call with
/// `.boot-gate.lock` held for the marking; the guard is dropped before `shutdown` runs.
pub(super) fn shutdown_outside_gate(
    gate: BootGateFileLock,
    dir: &Path,
    path: &Path,
    lease: &SimLease,
    now_secs: u64,
    shutdown: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let marked = lease.marked_shutting_down(now_secs);
    write_lease_atomic(dir, &marked)?;
    drop(gate);
    let shut = shutdown(&marked.udid);
    finish_marked_shutdown(dir, path, &marked, &shut)?;
    shut.with_context(|| {
        format!(
            "shutting down {}; the lease record is kept as lapsed, so `xcloom sim lease --reap-once` or the reaper retries it",
            marked.udid
        )
    })
}

/// Explicit single reaper sweep on `~/.cache/xcloom/sim-leases`.
pub fn reap_expired_leases_once() -> Result<Vec<String>> {
    let dir = lease_dir();
    let _ = super::reclaim_stale_leases_in_dir(&dir, None, None, None);
    reap_expired_leases_in_dir(&dir, now_epoch_secs(), |udid| {
        run_lease_shutdown_cmd(udid, None)
    })
}

/// Returns `true` when at least one lease record in `remaining` still requires background
/// monitoring by `reap-daemon`.
///
/// Lapsed `provisional_boot` records whose cold-boot slot is already gone are preserved
/// fail-closed while the simulator remains `Booted` (manual `xcrun simctl shutdown <udid>`
/// required). Excluding those non-reapable records prevents `reap-daemon` from spinning at 1 Hz
/// indefinitely after a mid-boot `SIGKILL`.
pub(crate) fn has_daemon_monitored_leases(
    dir: &Path,
    remaining: &[SimLease],
    now_secs: u64,
) -> Result<bool> {
    if remaining.is_empty() {
        return Ok(false);
    }
    if remaining
        .iter()
        .any(|l| !l.provisional_boot || l.state_at(now_secs) == LeaseState::Active)
    {
        return Ok(true);
    }
    let _gate = BootGateFileLock::acquire(dir)?;
    let live_slots = scan_boot_slots_inner(dir, false)?;
    Ok(remaining.iter().any(|l| {
        live_slots
            .iter()
            .any(|slot| slot.udid.eq_ignore_ascii_case(&l.udid))
    }))
}

/// Testable core of [`run_reap_daemon`] with injectable sweep, clock, and sleep hooks.
pub(crate) fn run_reap_daemon_in_dir_with<R, N, S>(
    dir: &Path,
    mut reap_once: R,
    mut now_fn: N,
    mut sleep_fn: S,
) -> Result<usize>
where
    R: FnMut() -> Result<Vec<String>>,
    N: FnMut() -> u64,
    S: FnMut(),
{
    fs::create_dir_all(dir)?;
    let lock_path = dir.join(".reaper.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)?;
    let Some(_reaper_lock) = xcloom_core::fs_safe::LockedFile::try_lock_exclusive(lock_file)
        .with_context(|| format!("locking {}", lock_path.display()))?
    else {
        return Ok(0);
    };

    let mut total_reaped = 0usize;
    let mut idle_streak = 0u32;

    loop {
        let reaped = reap_once()?;
        total_reaped += reaped.len();
        let remaining = list_leases_in_dir(dir)?;
        if !has_daemon_monitored_leases(dir, &remaining, now_fn())? {
            idle_streak += 1;
            if idle_streak >= 2 {
                break;
            }
        } else {
            idle_streak = 0;
        }
        sleep_fn();
    }

    Ok(total_reaped)
}

/// Self-terminating background reaper loop (`xcloom sim reap-daemon`).
/// Holds an exclusive non-blocking flock so at most one daemon runs per user,
/// monitors `kill(owner_pid, 0)` + `expires_at_epoch_secs`, shuts down only simulators XCLoom
/// booted, and exits automatically once no daemon-monitored leases remain.
pub fn run_reap_daemon(poll_interval_ms: u64) -> Result<usize> {
    let dir = lease_dir();
    let step = Duration::from_millis(poll_interval_ms.clamp(200, 5000));
    run_reap_daemon_in_dir_with(&dir, reap_expired_leases_once, now_epoch_secs, || {
        thread::sleep(step);
    })
}

/// Portable self-terminating POSIX watchdog script loaded from standalone runtime file.
pub(crate) const WATCHDOG_SH: &str = include_str!("../../runtime/lease_watchdog.sh");

pub(crate) fn build_shell_watchdog_command(
    lease_path: &Path,
    lease: &SimLease,
    current_exe: Option<&Path>,
) -> Command {
    let acq_s = lease.acquired_at_epoch_secs.to_string();
    let owner_s = lease.owner_pid.to_string();
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        WATCHDOG_SH,
        "xcloom-sim-lease-watchdog",
        &lease_path.to_string_lossy(),
        &lease.udid,
        &acq_s,
        &owner_s,
    ]);
    if let Some(exe) = current_exe
        && exe.file_name().and_then(|s| s.to_str()) == Some("xcloom")
    {
        cmd.env("XCLOOM_BIN", exe);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    cmd
}

pub(crate) fn spawn_detached_lease_watchdog(lease_path: &Path, lease: &SimLease) -> Option<u32> {
    let current_exe = std::env::current_exe().ok();
    if let Some(ref exe) = current_exe
        && exe.file_name().and_then(|s| s.to_str()) == Some("xcloom")
        && let Ok(child) = Command::new(exe)
            .args(["sim", "reap-daemon"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
    {
        return Some(child.id());
    }

    build_shell_watchdog_command(lease_path, lease, current_exe.as_deref())
        .spawn()
        .ok()
        .map(|c| c.id())
}
