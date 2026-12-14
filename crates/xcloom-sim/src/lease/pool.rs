//! Simulator pool lease acquisition, renewal, release, ownership transfer, and RAII [`HeldLease`].

use super::admission::{
    check_pool_admission, format_lease_wait_diagnostics, is_raced_already_booted_error,
    matched_by_for_query, new_lease_record, PendingBootReservation, ReservedLeaseStep,
};
use super::boot_gate::{
    create_boot_slot_locked, scan_boot_slots_inner, BootGateFileLock, LeaseAttemptError,
    LEASE_RESTORE_TIMEOUT, WAIT_BACKOFF_INITIAL_MS, WAIT_BACKOFF_MAX_MS, WAIT_PROGRESS_EVERY,
};
use super::budget::{
    resolve_sim_pool_budget, SimPoolBudget, SimPoolBudgetSource, DEFAULT_MAX_CONCURRENT_BOOTS,
};
use super::guard::reclaim_stale_leases_with_host;
use super::host::{AnchoredLeaseClock, LeaseWaitClock, SimHost, SystemLeaseClock, SystemSimHost};
use super::reaper::{
    allow_missing_boot_token, decide_boot_token_shutdown, decide_unavailable_token_record_action,
    shutdown_outside_gate, BootTokenShutdownDecision, DeviceStateProbe,
    UnavailableTokenRecordAction,
};
use super::record::{owner_start_time_for_pid, LeaseState, SimLease};
use super::select::{select_device_for_lease_with_slots, Claim, LeaseRequest, SelectError};
use super::store::{
    lease_dir, lease_file_path, list_leases_in_dir, migrate_legacy_guard_records_locked,
    read_lease_file, remove_corrupt_lease_files_in_dir, write_lease_atomic, SimLeaseFileLock,
    SimLeaseLockAttempt,
};
use super::{may_use, now_epoch_secs, restore_device_state_bounded, Caller, Decision, LeaseToken};
use crate::device_state::ResetReport;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PROVISIONAL_BOOT_TTL_MIN_SECS: u64 = 30;
const PROVISIONAL_BOOT_TTL_MAX_SECS: u64 = 180;
const POOL_BOOT_TOKEN_POLL_ATTEMPTS: u32 = 20;
const POOL_BOOT_TOKEN_POLL_INTERVAL: Duration = Duration::from_millis(50);

fn probe_device_state_from_host(host: &mut dyn SimHost, udid: &str) -> DeviceStateProbe {
    match host.list_devices() {
        Ok(devs) => devs
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(udid))
            .map_or(DeviceStateProbe::Absent, |d| {
                DeviceStateProbe::State(d.state)
            }),
        Err(_) => DeviceStateProbe::Unknown,
    }
}

/// Probe live `launchd_sim` boot tokens (outside `.boot-gate.lock`) ONLY for `Booted` devices
/// that have an on-disk `booted_by_xcloom` pool lease with a recorded `boot_token`. Prevents
/// `TakeOverXcloomBooted` from taking over a simulator rebooted by another process.
fn probe_booted_lease_tokens(
    host: &mut dyn SimHost,
    dir: &Path,
    devs: &[crate::boot::SimulatorDevice],
) -> BTreeMap<String, String> {
    let mut live = BTreeMap::new();
    let Ok(leases) = list_leases_in_dir(dir) else {
        return live;
    };
    for l in leases {
        if !l.booted_by_xcloom || l.guard.is_some() {
            continue;
        }
        let has_tok = l
            .boot_token
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_tok {
            continue;
        }
        let is_booted = devs.iter().any(|d| {
            d.udid.eq_ignore_ascii_case(&l.udid) && d.state.eq_ignore_ascii_case("Booted")
        });
        if !is_booted {
            continue;
        }
        if let Some(info) = host.sim_boot_instance_info(&l.udid) {
            let tok = info.token.trim().to_string();
            if !tok.is_empty() {
                live.insert(l.udid.to_ascii_uppercase(), tok);
            }
        }
    }
    live
}

/// Execute a reserved cold boot strictly outside `.boot-gate.lock`, capture its live
/// `launchd_sim` `boot_token` post-boot, and commit the final lease record atomically under
/// `.boot-gate.lock`.
fn execute_pending_cold_boot(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    pending: PendingBootReservation,
    ttl: u64,
    deadline: Duration,
    clock: &mut dyn LeaseWaitClock,
) -> std::result::Result<(SimLease, PathBuf), LeaseAttemptError> {
    let PendingBootReservation {
        chosen,
        boot_guard,
        boot_lock,
        provisional_lease,
        provisional_path,
        matched_by,
    } = pending;
    // Execute the cold boot strictly OUTSIDE `.boot-gate.lock` so concurrent boots up to
    // `max_concurrent_boots` proceed in parallel. On any boot error/timeout we issue
    // best-effort shutdown (unless another process already owned the boot) and clean up or
    // expire the provisional lease so no untracked simulator leaks.
    let pre_boot_instance = host.sim_boot_instance_info(&chosen.udid);
    let boot_result = if pre_boot_instance.is_some() {
        Err(anyhow::anyhow!(
            "simulator '{}' ({}) was already booted by another process (launchd_sim already running); refusing to adopt or shut it down",
            chosen.name,
            chosen.udid
        ))
    } else {
        host.boot_with_plan_applied(&chosen, req.slim, req.slim_plan.as_ref())
    };
    let applied_slim_plan = match boot_result {
        Ok(plan) => plan,
        Err(boot_err) => {
            let raced_foreign =
                pre_boot_instance.is_some() || is_raced_already_booted_error(&boot_err);
            let shutdown_ok = if raced_foreign {
                true
            } else {
                host.shutdown(&chosen.udid).is_ok()
            };
            if let Ok(_gate) = BootGateFileLock::acquire(dir) {
                if shutdown_ok {
                    if let Some(cur) = read_lease_file(&provisional_path)
                        && cur.matches_identity(&provisional_lease)
                    {
                        let _ = fs::remove_file(&provisional_path);
                    }
                } else {
                    let mut expired_prov = provisional_lease;
                    expired_prov.expires_at_epoch_secs = expired_prov.acquired_at_epoch_secs;
                    if let Some(tok) = host
                        .sim_boot_instance_info(&chosen.udid)
                        .map(|info| info.token.trim().to_string())
                        .filter(|t| !t.is_empty())
                    {
                        expired_prov.boot_token = Some(tok);
                        expired_prov.provisional_boot = false;
                    }
                    let _ = write_lease_atomic(dir, &expired_prov);
                }
                boot_guard.release();
            } else {
                boot_guard.release();
            }
            drop(boot_lock);
            return Err(LeaseAttemptError::Fatal(boot_err));
        }
    };
    // Capture the live `launchd_sim` boot-instance token outside `.boot-gate.lock` with bounded
    // polling (matching `SimLeaseGuard`) so subsequent reaping or release never shuts down a
    // different boot instance if another user reboots it, and fail closed if capture never succeeds.
    let mut boot_token = None;
    for attempt in 0..POOL_BOOT_TOKEN_POLL_ATTEMPTS {
        if let Some(tok) = host
            .sim_boot_instance_info(&chosen.udid)
            .map(|info| info.token.trim().to_string())
            .filter(|t| !t.is_empty())
        {
            boot_token = Some(tok);
            break;
        }
        if attempt + 1 < POOL_BOOT_TOKEN_POLL_ATTEMPTS {
            clock.wait(POOL_BOOT_TOKEN_POLL_INTERVAL);
        }
    }
    let Some(boot_token) = boot_token else {
        let shutdown_ok = host.shutdown(&chosen.udid).is_ok();
        if let Ok(_gate) = BootGateFileLock::acquire(dir) {
            if shutdown_ok {
                if let Some(cur) = read_lease_file(&provisional_path)
                    && cur.matches_identity(&provisional_lease)
                {
                    let _ = fs::remove_file(&provisional_path);
                }
            } else {
                let mut expired_prov = provisional_lease;
                expired_prov.expires_at_epoch_secs = expired_prov.acquired_at_epoch_secs;
                let _ = write_lease_atomic(dir, &expired_prov);
            }
            boot_guard.release();
        } else {
            boot_guard.release();
        }
        drop(boot_lock);
        return Err(LeaseAttemptError::Fatal(anyhow::anyhow!(
            "failed to capture launchd_sim boot-instance token for simulator '{}' ({}) after {} attempts; {}",
            chosen.name,
            chosen.udid,
            POOL_BOOT_TOKEN_POLL_ATTEMPTS,
            if shutdown_ok {
                "shut down simulator and aborted lease"
            } else {
                "shutdown also failed; left provisional lease record for recovery"
            }
        )));
    };
    let commit_now = clock.now_epoch_secs();
    let mut lease = new_lease_record(
        &chosen,
        req.owner_pid.unwrap_or(0),
        commit_now,
        ttl,
        provisional_lease.token.clone(),
    );
    lease.booted_by_xcloom = true;
    lease.boot_token = Some(boot_token);
    lease.provisional_boot = false;
    let (slim, slim_plan) = crate::boot::lease_slim_from_boot(req.slim, applied_slim_plan);
    lease.slim = slim;
    lease.slim_plan = slim_plan;
    lease.matched_by = matched_by.map(str::to_string);
    // Transition atomically from boot-slot + provisional lease -> final committed lease
    // under `.boot-gate.lock` so steady-state accounting never observes a gap.
    let lease_path = {
        let commit_deadline = deadline.max(Duration::from_secs(30));
        let _gate = BootGateFileLock::acquire_with_deadline(dir, commit_deadline, clock)?;
        let path = write_lease_atomic(dir, &lease).map_err(LeaseAttemptError::Fatal)?;
        boot_guard.release();
        drop(boot_lock);
        path
    };
    Ok((lease, lease_path))
}

fn try_lease_once(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    budget: SimPoolBudget,
    clock: &mut dyn LeaseWaitClock,
) -> std::result::Result<(SimLease, bool), LeaseAttemptError> {
    let ttl = req.ttl_secs.max(5);
    let deadline = Duration::from_secs(req.wait_secs);

    // Reclaim any guard leases whose owner AND watchdog are both dead strictly outside
    // `.boot-gate.lock` (non-blocking) so a SIGKILLed guard + watchdog never stalls pool callers
    // until `wait_secs`.
    let _ = reclaim_stale_leases_with_host(host, dir);

    // Snapshot CoreSimulator device inventory OUTSIDE `.boot-gate.lock` so a slow/wedged
    // `xcrun simctl list` can never stall other lease/reap/renew callers indefinitely. Its time
    // bounds which leases it can prove stale (see `lease_outlived_its_simulator`).
    let inventory_at_secs = clock.now_epoch_secs();
    let devs = host.list_devices().map_err(LeaseAttemptError::Fatal)?;
    let live_boot_tokens = probe_booted_lease_tokens(host, dir, &devs);

    // Set when the caller renews its own lease in place (no clean-baseline reset then).
    let renewed;
    let step = {
        let _gate = BootGateFileLock::acquire_with_deadline(dir, deadline, clock)?;
        let now_secs = clock.now_epoch_secs();
        remove_corrupt_lease_files_in_dir(dir).map_err(LeaseAttemptError::Fatal)?;
        migrate_legacy_guard_records_locked(dir);
        let active_boot_slots =
            scan_boot_slots_inner(dir, true).map_err(LeaseAttemptError::Fatal)?;
        let leases = list_leases_in_dir(dir).map_err(LeaseAttemptError::Fatal)?;
        let (chosen, claim) = select_device_for_lease_with_slots(
            &devs,
            &leases,
            &active_boot_slots,
            req,
            inventory_at_secs,
            now_secs,
            &live_boot_tokens,
        )
        .map_err(|e| match e {
            SelectError::AllBusy {
                message: msg,
                matching_udids,
            } => {
                let wait_reason = if !active_boot_slots.is_empty() {
                    "boot gate / matching devices busy"
                } else {
                    "pool capacity / matching devices busy"
                };
                let diag = format_lease_wait_diagnostics(
                    &leases,
                    &active_boot_slots,
                    &budget,
                    now_secs,
                    wait_reason,
                    Some(&matching_udids),
                );
                LeaseAttemptError::Retryable(format!("{msg} [{diag}]"))
            }
            SelectError::Fatal(err) => LeaseAttemptError::Fatal(err),
        })?;

        let req_owner_pid = req.owner_pid.unwrap_or(0);
        let matched_by = matched_by_for_query(&chosen, &req.device_query);
        let existing = leases
            .iter()
            .find(|l| l.udid.eq_ignore_ascii_case(&chosen.udid));
        let existing_slim_plan = existing.and_then(|l| l.slim_plan.clone());

        let committed =
            |mut lease: SimLease| -> std::result::Result<ReservedLeaseStep, LeaseAttemptError> {
                lease.matched_by = matched_by.map(str::to_string);
                let lease_path =
                    write_lease_atomic(dir, &lease).map_err(LeaseAttemptError::Fatal)?;
                Ok(ReservedLeaseStep::Committed {
                    lease: Box::new(lease),
                    lease_path,
                })
            };

        renewed = matches!(claim, Claim::Renew { .. });
        match claim {
            Claim::Renew {
                booted_by_xcloom,
                slim,
            } => {
                // Renewing keeps the holder's token so `--lease-token` stays valid.
                let token = existing
                    .map(|l| l.token.clone())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(LeaseToken::generate);
                let mut lease = new_lease_record(&chosen, req_owner_pid, now_secs, ttl, token);
                lease.booted_by_xcloom = booted_by_xcloom;
                lease.adopted = !booted_by_xcloom;
                lease.slim = slim;
                lease.slim_plan = existing_slim_plan;
                lease.boot_token = existing.and_then(|l| l.boot_token.clone());
                if lease.booted_by_xcloom
                    && lease.boot_token.is_none()
                    && let Some(old) = existing.filter(|o| o.schema < 3)
                {
                    lease.schema = old.schema;
                }
                committed(lease)?
            }
            Claim::TakeOverXcloomBooted { slim } => {
                let mut lease = new_lease_record(
                    &chosen,
                    req_owner_pid,
                    now_secs,
                    ttl,
                    LeaseToken::generate(),
                );
                lease.booted_by_xcloom = true;
                lease.slim = slim;
                lease.slim_plan = existing_slim_plan;
                lease.boot_token = existing.and_then(|l| l.boot_token.clone());
                if lease.boot_token.is_none()
                    && let Some(old) = existing.filter(|o| o.schema < 3)
                {
                    lease.schema = old.schema;
                }
                committed(lease)?
            }
            Claim::Adopt => {
                if !req.slim {
                    // Someone else booted it; `--stock` holds only if no Apple daemon is off.
                    let disabled = host.disabled_slim_categories(&chosen.udid);
                    if !disabled.is_empty() {
                        return Err(LeaseAttemptError::Fatal(anyhow::anyhow!(
                            "cannot adopt {} ({}) for a --stock lease: it was booted slim, with the {} categories' Apple daemons disabled. \
                             A booted simulator cannot switch to stock: shut it down and lease again, or lease without --stock",
                            chosen.name,
                            chosen.udid,
                            disabled.join(", ")
                        )));
                    }
                }
                let mut lease = new_lease_record(
                    &chosen,
                    req_owner_pid,
                    now_secs,
                    ttl,
                    LeaseToken::generate(),
                );
                lease.adopted = true;
                lease.slim = req.slim;
                committed(lease)?
            }
            Claim::Boot | Claim::BootOverStaleLease => {
                // Taking over a lease whose holder's simulator was shut down: say so, and do not
                // count that lease against the pool.
                let reclaimed = existing.filter(|_| claim == Claim::BootOverStaleLease);
                if let Some(old) = reclaimed {
                    eprintln!(
                        "xcloom: took over the lease on {} ({}): its simulator is shut down, so the TTL-only lease (expires in {} s) held nothing",
                        chosen.name,
                        chosen.udid,
                        old.expires_at_epoch_secs.saturating_sub(now_secs)
                    );
                }
                let admission_leases: Vec<SimLease> = leases
                    .iter()
                    .filter(|l| reclaimed.is_none_or(|old| !old.udid.eq_ignore_ascii_case(&l.udid)))
                    .cloned()
                    .collect();
                check_pool_admission(
                    &admission_leases,
                    &devs,
                    &active_boot_slots,
                    req.slim,
                    &budget,
                    now_secs,
                )
                .map_err(LeaseAttemptError::Retryable)?;
                // The per-UDID flock is the boot mutex shared with guard leases.
                let boot_lock = match SimLeaseFileLock::try_acquire_key(dir, &chosen.udid)
                    .map_err(LeaseAttemptError::Fatal)?
                {
                    SimLeaseLockAttempt::Acquired(lock) => lock,
                    SimLeaseLockAttempt::Busy => {
                        return Err(LeaseAttemptError::Retryable(format!(
                            "simulator {} is being booted by another XCLoom process (boot lock busy)",
                            chosen.udid
                        )));
                    }
                };
                let boot_guard = create_boot_slot_locked(dir, &chosen.udid, req.slim, now_secs)
                    .map_err(LeaseAttemptError::Fatal)?;
                // Record a provisional XCLoom-booted lease BEFORE invoking `simctl boot` so even a
                // mid-boot `SIGKILL` leaves a tracked `provisional_boot: true` record (never
                // adopted or treated as an untracked foreign simulator). Because no `boot_token`
                // was captured before death, the reaper fails closed while the device is `Booted`
                // (preserving the record and logging the manual `xcrun simctl shutdown` command)
                // and unlinks it once CoreSimulator confirms the device is `Shutdown` or absent.
                let booter_pid = std::process::id();
                let prov_ttl =
                    ttl.clamp(PROVISIONAL_BOOT_TTL_MIN_SECS, PROVISIONAL_BOOT_TTL_MAX_SECS);
                let mut provisional_lease = new_lease_record(
                    &chosen,
                    booter_pid,
                    now_secs,
                    prov_ttl,
                    LeaseToken::generate(),
                );
                provisional_lease.booted_by_xcloom = true;
                provisional_lease.slim = req.slim;
                provisional_lease.provisional_boot = true;
                let provisional_path = write_lease_atomic(dir, &provisional_lease)
                    .map_err(LeaseAttemptError::Fatal)?;
                ReservedLeaseStep::NeedBoot(Box::new(PendingBootReservation {
                    chosen,
                    boot_guard,
                    boot_lock,
                    provisional_lease,
                    provisional_path,
                    matched_by,
                }))
            }
        }
    };

    let (mut lease, lease_path) = match step {
        ReservedLeaseStep::Committed { lease, lease_path } => (*lease, lease_path),
        ReservedLeaseStep::NeedBoot(pending) => {
            execute_pending_cold_boot(host, dir, req, *pending, ttl, deadline, clock)?
        }
    };

    if let Some(rpid) = host.spawn_watchdog(&lease_path, &lease) {
        lease.reaper_pid = Some(rpid);
        if let Ok(_gate) = BootGateFileLock::acquire(dir)
            && read_lease_file(&lease_path).is_some_and(|cur| cur.matches_identity(&lease))
        {
            write_lease_atomic(dir, &lease).map_err(LeaseAttemptError::Fatal)?;
        }
    }
    Ok((lease, renewed))
}

/// Lease a simulator through `host`, enforcing steady-state weighted `budget.max_slim_slots`,
/// the `flock`-coordinated cold-boot storm gate (`budget.max_concurrent_boots`), and bounded
/// exponential backoff queuing when `req.wait_secs > 0`. The leased device is reset to the
/// clean-room baseline; fields that could not be reset are reported on stderr.
pub fn lease_simulator_with_budget_and_clock(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    budget: SimPoolBudget,
    clock: &mut dyn LeaseWaitClock,
) -> Result<SimLease> {
    let (lease, reset) = lease_and_reset_with(host, dir, req, budget, clock)?;
    for err in &reset.errors {
        eprintln!(
            "xcloom: warning: {}: could not reset to the clean baseline: {err}",
            lease.udid
        );
    }
    Ok(lease)
}

/// The one acquisition path every pool lease takes: lease, then reset the device to the
/// clean-room baseline through `host` (which records the changes, so release puts them back).
pub(crate) fn lease_and_reset_with(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    budget: SimPoolBudget,
    clock: &mut dyn LeaseWaitClock,
) -> Result<(SimLease, ResetReport)> {
    let deadline = Duration::from_secs(req.wait_secs);
    let mut backoff = Duration::from_millis(WAIT_BACKOFF_INITIAL_MS);
    let max_backoff = Duration::from_millis(WAIT_BACKOFF_MAX_MS);
    let mut next_report = WAIT_PROGRESS_EVERY;

    loop {
        match try_lease_once(host, dir, req, budget, clock) {
            Ok((lease, renewed)) => {
                // A holder renewing its own lease keeps the state it set (an accessibility text
                // size, dark mode); only a device the caller did not hold is reset.
                let reset = if renewed {
                    ResetReport {
                        skipped: vec![
                            "all fields: renewal of your own lease; the state is left as you set it"
                                .into(),
                        ],
                        ..ResetReport::default()
                    }
                } else {
                    host.reset_to_clean_baseline(&lease.udid)
                };
                return Ok((lease, reset));
            }
            Err(LeaseAttemptError::Fatal(err)) => return Err(err),
            Err(LeaseAttemptError::Retryable(msg)) => {
                if req.wait_secs == 0 {
                    bail!("{msg}");
                }
                let elapsed = clock.elapsed();
                if elapsed >= deadline {
                    bail!(
                        "timed out after waiting {}s for a simulator lease: {msg}",
                        elapsed.as_secs()
                    );
                }
                if elapsed >= next_report {
                    clock.report_wait(&format!(
                        "waiting for a simulator, {}s of up to {}s: {msg}",
                        elapsed.as_secs(),
                        req.wait_secs
                    ));
                    next_report = elapsed + WAIT_PROGRESS_EVERY;
                }
                let step = backoff.min(deadline.saturating_sub(elapsed));
                clock.wait(step);
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
        }
    }
}

/// Lease a simulator through `host` under an explicit [`SimPoolBudget`] anchored at `now_secs`.
pub fn lease_simulator_with_budget(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    now_secs: u64,
    budget: SimPoolBudget,
) -> Result<SimLease> {
    let mut clock = AnchoredLeaseClock::new(now_secs);
    lease_simulator_with_budget_and_clock(host, dir, req, budget, &mut clock)
}

/// Lease a simulator through `host`, recording `<dir>/<udid>.json`, enforcing `max_concurrent_sims`
/// slim-slot units whenever a new `Shutdown` simulator would be booted.
pub fn lease_simulator_with_cap(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    now_secs: u64,
    max_concurrent_sims: usize,
) -> Result<SimLease> {
    let budget = SimPoolBudget {
        max_slim_slots: max_concurrent_sims.max(1),
        max_concurrent_boots: DEFAULT_MAX_CONCURRENT_BOOTS,
        host_ram_gb: None,
        source: SimPoolBudgetSource::Env,
    };
    lease_simulator_with_budget(host, dir, req, now_secs, budget)
}

/// Lease a simulator through `host`, recording `<dir>/<udid>.json`, respecting the hardware-adaptive
/// [`SimPoolBudget`] and `XCLOOM_MAX_CONCURRENT_SIMS` / `XCLOOM_MAX_CONCURRENT_BOOTS`.
pub fn lease_simulator_with(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    now_secs: u64,
) -> Result<SimLease> {
    lease_simulator_with_budget(host, dir, req, now_secs, resolve_sim_pool_budget())
}

/// Lease a simulator on this Mac (`~/.cache/xcloom/sim-leases`), reset to the clean-room
/// baseline. See [`lease_simulator_with_budget_and_clock`].
pub fn lease_simulator_request(req: &LeaseRequest) -> Result<SimLease> {
    let mut clock = SystemLeaseClock::new();
    lease_simulator_with_budget_and_clock(
        &mut SystemSimHost,
        &lease_dir(),
        req,
        resolve_sim_pool_budget(),
        &mut clock,
    )
}

/// [`lease_simulator_request`] that returns the baseline reset report instead of printing it.
pub(crate) fn lease_simulator_request_with_reset(
    req: &LeaseRequest,
) -> Result<(SimLease, ResetReport)> {
    let mut clock = SystemLeaseClock::new();
    lease_and_reset_with(
        &mut SystemSimHost,
        &lease_dir(),
        req,
        resolve_sim_pool_budget(),
        &mut clock,
    )
}

/// Lease a simulator for `owner_pid` (`0` = the current process) with `ttl_secs` TTL.
pub fn lease_simulator(device_type: &str, owner_pid: u32, ttl_secs: u64) -> Result<SimLease> {
    let owner = if owner_pid == 0 {
        std::process::id()
    } else {
        owner_pid
    };
    lease_simulator_request(&LeaseRequest::new(device_type, Some(owner), ttl_secs))
}

/// Load `udid`'s record under `.boot-gate.lock` and require that `caller` owns the active lease.
fn owned_active_lease_locked(
    dir: &Path,
    udid: &str,
    caller: &Caller,
    action: &str,
    now_secs: u64,
) -> Result<(SimLease, PathBuf)> {
    let p = lease_file_path(dir, udid)?;
    let Some(lease) = read_lease_file(&p) else {
        bail!("no active lease found for {udid}");
    };
    match lease.state_at(now_secs) {
        LeaseState::Active => {}
        LeaseState::Expired => bail!(
            "cannot {action} lease for {udid}: lease already expired at epoch {} (now={now_secs}); acquire a new lease instead",
            lease.expires_at_epoch_secs
        ),
        LeaseState::OwnerExited => bail!(
            "cannot {action} lease for {udid}: lease owner pid {} has exited; acquire a new lease instead",
            lease.owner_pid
        ),
    }
    if let Decision::Foreign { owner } = may_use(Some(&lease), caller, now_secs) {
        return Err(super::ForeignLeaseError {
            udid: udid.to_string(),
            owner,
            action: action.to_string(),
        }
        .into());
    }
    Ok((lease, p))
}

/// Renew `udid`'s active lease for `caller` under `.boot-gate.lock`. An omitted `ttl_secs` keeps
/// the lease's TTL. TTL-only leases renew only with their token.
pub fn renew_lease_in_dir(
    dir: &Path,
    udid: &str,
    ttl_secs: Option<u64>,
    caller: &Caller,
    now_secs: u64,
) -> Result<SimLease> {
    let _gate = BootGateFileLock::acquire(dir)?;
    migrate_legacy_guard_records_locked(dir);
    let (mut lease, _) = owned_active_lease_locked(dir, udid, caller, "renew", now_secs)?;
    if lease.guard.is_some() {
        bail!("cannot renew lease for {udid}: it is held by a running XCLoom command (matrix, diff-ui, smoke, or the simulator daemon) and lives as long as that command");
    }
    let ttl = ttl_secs.unwrap_or(lease.ttl_secs).max(5);
    lease.ttl_secs = ttl;
    lease.heartbeat_at_epoch_secs = now_secs;
    lease.expires_at_epoch_secs = now_secs.saturating_add(ttl);
    write_lease_atomic(dir, &lease)?;
    Ok(lease)
}

/// Renew `udid`'s lease in the default store. See [`renew_lease_in_dir`].
pub fn renew_lease(udid: &str, ttl_secs: Option<u64>, caller: &Caller) -> Result<SimLease> {
    renew_lease_in_dir(&lease_dir(), udid, ttl_secs, caller, now_epoch_secs())
}

/// Result of releasing a lease.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseOutcome {
    pub udid: String,
    pub released: bool,
    pub shut_down: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_running_reason: Option<String>,
    /// Set when an active lease held by someone else was removed because its simulator is shut
    /// down (see [`release_lease_forced_with`]): who held it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimed_from: Option<String>,
}

/// Whether an active lease the caller does not hold may still be removed: its simulator is shut
/// down (or deleted), so the lease guards nothing, and either the record has no token and no
/// owner process (a TTL-only lease written before tokens existed, which nobody can ever prove to
/// hold) or the caller passed `--force`. Leases of a running XCLoom command never qualify.
pub(crate) fn ghost_lease_reclaimable(
    lease: &SimLease,
    device_state: Option<&str>,
    force: bool,
) -> bool {
    let shut_down = device_state.is_none_or(|s| s.eq_ignore_ascii_case("Shutdown"));
    let unprovable = lease.token.is_empty() && lease.owner_pid == 0;
    lease.guard.is_none() && shut_down && (unprovable || force)
}

/// Release `udid`'s lease for `caller` under `.boot-gate.lock`; with `shutdown`, shut the device
/// down only if XCLoom booted it. An active lease someone else holds is refused with an error;
/// a lapsed record (expired, owner exited) is cleared for anyone.
pub fn release_lease_with(
    host: &mut dyn SimHost,
    dir: &Path,
    udid: &str,
    shutdown: bool,
    caller: &Caller,
    now_secs: u64,
) -> Result<ReleaseOutcome> {
    release_lease_forced_with(host, dir, udid, shutdown, caller, now_secs, false)
}

/// [`release_lease_with`] that also removes an active lease held by someone else when its
/// simulator is shut down and [`ghost_lease_reclaimable`] allows it (`force`: `--force`).
pub fn release_lease_forced_with(
    host: &mut dyn SimHost,
    dir: &Path,
    udid: &str,
    shutdown: bool,
    caller: &Caller,
    now_secs: u64,
    force: bool,
) -> Result<ReleaseOutcome> {
    let mut out = ReleaseOutcome {
        udid: udid.to_string(),
        ..ReleaseOutcome::default()
    };
    let no_record = |mut out: ReleaseOutcome| {
        out.kept_running_reason =
            Some("no XCLoom lease record for this device; XCLoom leaves it running".into());
        Ok(out)
    };
    if !dir.exists() {
        return no_record(out);
    }
    let p = lease_file_path(dir, udid)?;
    let gate = BootGateFileLock::acquire(dir)?;
    migrate_legacy_guard_records_locked(dir);
    let Some(lease) = read_lease_file(&p) else {
        return no_record(out);
    };
    if let Some(mark) = lease
        .shutting_down
        .as_ref()
        .filter(|_| lease.shutdown_in_progress())
    {
        out.kept_running_reason = Some(format!(
            "pid {} is already shutting this simulator down and releases its lease when done",
            mark.pid
        ));
        return Ok(out);
    }
    match may_use(Some(&lease), caller, now_secs) {
        Decision::Foreign { owner } => {
            // Ask CoreSimulator outside the lock, then remove the record only if it is unchanged.
            drop(gate);
            let state = host
                .list_devices()
                .ok()
                .and_then(|d| d.into_iter().find(|d| d.udid == udid).map(|d| d.state));
            if !ghost_lease_reclaimable(&lease, state.as_deref(), force) {
                let shut_down = state
                    .as_deref()
                    .is_none_or(|s| s.eq_ignore_ascii_case("Shutdown"));
                let owner = if shut_down && lease.guard.is_none() {
                    format!("{owner}, but the simulator is shut down: `--force` removes the lease")
                } else {
                    owner
                };
                return Err(super::ForeignLeaseError {
                    udid: udid.to_string(),
                    owner,
                    action: "release".to_string(),
                }
                .into());
            }
            let _gate = BootGateFileLock::acquire(dir)?;
            if !read_lease_file(&p).is_some_and(|cur| cur == lease) {
                bail!("the lease on {udid} changed while XCLoom checked its simulator; run the release again");
            }
            fs::remove_file(&p)
                .with_context(|| format!("removing lease record {}", p.display()))?;
            out.released = true;
            out.reclaimed_from = Some(owner);
            out.kept_running_reason = Some("the simulator was already shut down".into());
            return Ok(out);
        }
        Decision::Free if lease.guard.is_some() => {
            out.kept_running_reason = Some(
                "lease belongs to an XCLoom command that exited; its watchdog or `xcloom sim lease --reap-once` cleans it up".into(),
            );
            return Ok(out);
        }
        Decision::Owner if lease.guard.is_some() => {
            bail!("cannot release {udid}: it is held by a running XCLoom command (matrix, diff-ui, smoke, or the simulator daemon), which releases it when it finishes")
        }
        Decision::Owner | Decision::Free => {}
    }
    if shutdown && lease.booted_by_xcloom {
        let allow_missing = allow_missing_boot_token(&lease);
        let has_recorded_token = lease
            .boot_token
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let mut shut_down = false;
        let mut kept_reason: Option<String> = None;
        shutdown_outside_gate(gate, dir, &p, &lease, now_secs, |u| {
            let live_tok = if has_recorded_token {
                host.sim_boot_instance_info(u).map(|info| info.token)
            } else {
                None
            };
            match decide_boot_token_shutdown(
                lease.booted_by_xcloom,
                lease.boot_token.as_deref(),
                live_tok.as_deref(),
                allow_missing,
            ) {
                BootTokenShutdownDecision::Shutdown => {
                    host.shutdown(u)?;
                    shut_down = true;
                    Ok(())
                }
                BootTokenShutdownDecision::SkipMismatchOrForeign => {
                    kept_reason = Some(if !has_recorded_token && !allow_missing {
                        format!(
                            "lease record (schema v{}) has no captured boot_token (fail-closed); XCLoom leaves it running",
                            lease.schema
                        )
                    } else {
                        "simulator boot instance changed (rebooted by another process); XCLoom leaves it running"
                            .into()
                    });
                    Ok(())
                }
                BootTokenShutdownDecision::SkipTokenUnavailable => {
                    let probe = probe_device_state_from_host(host, u);
                    match decide_unavailable_token_record_action(&probe) {
                        UnavailableTokenRecordAction::RemoveRecord => {
                            host.restore_preboot_slim_plist(u);
                            kept_reason = Some(
                                "simulator is already shut down or absent; removed lease record"
                                    .into(),
                            );
                            Ok(())
                        }
                        UnavailableTokenRecordAction::PreserveRecord => Err(anyhow::anyhow!(
                            "simulator boot instance could not be verified while device state is {:?}; preserving lease record for retry",
                            probe
                        )),
                    }
                }
            }
        })?;
        out.released = true;
        out.shut_down = shut_down;
        out.kept_running_reason = kept_reason;
        return Ok(out);
    }
    fs::remove_file(&p).with_context(|| format!("removing lease record {}", p.display()))?;
    out.released = true;
    out.kept_running_reason = Some(if shutdown {
        "device was already booted when leased (adopted); XCLoom leaves it running".into()
    } else {
        "shutdown not requested".into()
    });
    Ok(out)
}

/// What [`shutdown_leased_with`] did besides shutting the simulator down.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeasedShutdown {
    pub udid: String,
    /// The caller's own lease (or a lapsed record) on the device was removed.
    pub lease_released: bool,
}

/// `sim shutdown` for a device that may be leased: refuses a device someone else holds an active
/// lease on (`simulator_leased`), and for the caller's own lease (or a lapsed record) shuts the
/// device down outside `.boot-gate.lock` and then removes the record. Without a record the device
/// is shut down as asked. Device state XCLoom changed is put back first (by `host.shutdown`).
pub fn shutdown_leased_with(
    host: &mut dyn SimHost,
    dir: &Path,
    udid: &str,
    caller: &Caller,
    now_secs: u64,
) -> Result<LeasedShutdown> {
    let mut out = LeasedShutdown {
        udid: udid.to_string(),
        lease_released: false,
    };
    if !dir.exists() {
        host.shutdown(udid)?;
        return Ok(out);
    }
    let p = lease_file_path(dir, udid)?;
    let gate = BootGateFileLock::acquire(dir)?;
    migrate_legacy_guard_records_locked(dir);
    let Some(lease) = read_lease_file(&p) else {
        drop(gate);
        host.shutdown(udid)?;
        return Ok(out);
    };
    if let Some(mark) = lease
        .shutting_down
        .as_ref()
        .filter(|_| lease.shutdown_in_progress())
    {
        bail!(
            "simulator {udid} is already being shut down by pid {} (a lease release or the reaper)",
            mark.pid
        );
    }
    match may_use(Some(&lease), caller, now_secs) {
        Decision::Foreign { owner } => {
            return Err(super::ForeignLeaseError {
                udid: udid.to_string(),
                owner,
                action: "stop".to_string(),
            }
            .into());
        }
        Decision::Owner if lease.guard.is_some() => {
            bail!("cannot shut down {udid}: it is held by a running XCLoom command (matrix, diff-ui, smoke, or the simulator daemon), which shuts it down when it finishes")
        }
        Decision::Free if lease.guard.is_some() => {
            // An exited command's guard record: its watchdog or the reclaimer owns cleanup.
            drop(gate);
            host.shutdown(udid)?;
            return Ok(out);
        }
        Decision::Owner | Decision::Free => {}
    }
    shutdown_outside_gate(gate, dir, &p, &lease, now_secs, |u| host.shutdown(u))?;
    out.lease_released = true;
    Ok(out)
}

/// [`shutdown_leased_with`] on this Mac's simulators and lease store.
pub fn shutdown_leased(udid: &str, caller: &Caller) -> Result<LeasedShutdown> {
    shutdown_leased_with(
        &mut SystemSimHost,
        &lease_dir(),
        udid,
        caller,
        now_epoch_secs(),
    )
}

/// Release `udid`'s lease in the default store. See [`release_lease_with`].
pub fn release_lease_report(udid: &str, shutdown: bool, caller: &Caller) -> Result<ReleaseOutcome> {
    release_lease_report_forced(udid, shutdown, caller, false)
}

/// [`release_lease_report`] with `--force` (see [`release_lease_forced_with`]).
pub fn release_lease_report_forced(
    udid: &str,
    shutdown: bool,
    caller: &Caller,
    force: bool,
) -> Result<ReleaseOutcome> {
    // Put back what XCLoom changed on the device before the lease ends, but only for a caller
    // that may release it: CoreSimulator keeps appearance and text size across a reboot.
    let lease = read_lease_file(&lease_file_path(&lease_dir(), udid)?);
    if lease.is_some()
        && !matches!(
            may_use(lease.as_ref(), caller, now_epoch_secs()),
            Decision::Foreign { .. }
        )
    {
        restore_device_state_bounded(udid, LEASE_RESTORE_TIMEOUT);
    }
    release_lease_forced_with(
        &mut SystemSimHost,
        &lease_dir(),
        udid,
        shutdown,
        caller,
        now_epoch_secs(),
        force,
    )
}

/// Validate that `pid` is a live, non-init, non-zombie owner PID whose process start time can be
/// observed (preventing zombies, PID 0/1, `> i32::MAX`, and cross-user `EPERM` PIDs from holding
/// or blocking a simulator lease).
pub fn validate_live_lease_owner_pid(pid: u32) -> Result<Option<(u64, u64)>> {
    if pid <= 1 || pid > i32::MAX as u32 {
        bail!(
            "invalid --owner-pid {pid}: must be > 1 and <= {} (omit to detach the lease without shutting down)",
            i32::MAX
        );
    }
    if !super::is_pid_running(pid) {
        bail!("--owner-pid {pid} is not a running process");
    }
    let start_time = owner_start_time_for_pid(pid);
    if cfg!(target_os = "macos") && start_time.is_none() {
        bail!(
            "cannot verify start time for --owner-pid {pid} (process may be a zombie, exited, or owned by another user)"
        );
    }
    Ok(start_time)
}

/// Transfer `udid`'s active lease held by `caller` to a live `new_owner_pid` (e.g. `xcloom run
/// --keep-sim --owner-pid`, `xcloom test --keep-sim`), refreshing its TTL under `.boot-gate.lock`
/// and making sure a lease watchdog tracks the new owner. The token does not change.
pub fn transfer_lease_owner_with(
    host: &mut dyn SimHost,
    dir: &Path,
    udid: &str,
    caller: &Caller,
    new_owner_pid: u32,
    ttl_secs: Option<u64>,
    now_secs: u64,
) -> Result<SimLease> {
    if new_owner_pid <= 1 || new_owner_pid > i32::MAX as u32 {
        bail!(
            "new owner_pid {new_owner_pid} must be > 1 and <= {}",
            i32::MAX
        );
    }
    rebind_lease_with(
        host,
        dir,
        udid,
        caller,
        Some(new_owner_pid),
        ttl_secs,
        now_secs,
    )
}

/// Rebind `udid`'s active lease held by `caller` to its TTL alone (no owner process): it stays
/// active until `ttl_secs` pass without a renewal, then the reaper shuts the device down if
/// XCLoom booted it. `xcloom run` keeps its simulator for `xcloom hot --reload` this way, and
/// each reload renews the lease. Makes sure a lease watchdog runs; the token does not change.
pub fn detach_lease_to_ttl_with(
    host: &mut dyn SimHost,
    dir: &Path,
    udid: &str,
    caller: &Caller,
    ttl_secs: u64,
    now_secs: u64,
) -> Result<SimLease> {
    rebind_lease_with(host, dir, udid, caller, None, Some(ttl_secs), now_secs)
}

/// [`detach_lease_to_ttl_with`] in the default store.
pub fn detach_lease_to_ttl(udid: &str, caller: &Caller, ttl_secs: u64) -> Result<SimLease> {
    detach_lease_to_ttl_with(
        &mut SystemSimHost,
        &lease_dir(),
        udid,
        caller,
        ttl_secs,
        now_epoch_secs(),
    )
}

/// Set the owner (`None`: TTL only) and TTL of `udid`'s active lease held by `caller`, then make
/// sure a lease watchdog tracks it.
fn rebind_lease_with(
    host: &mut dyn SimHost,
    dir: &Path,
    udid: &str,
    caller: &Caller,
    new_owner_pid: Option<u32>,
    ttl_secs: Option<u64>,
    now_secs: u64,
) -> Result<SimLease> {
    let (mut lease, lease_path) = {
        let _gate = BootGateFileLock::acquire(dir)?;
        let owner_start = match new_owner_pid {
            Some(pid) => validate_live_lease_owner_pid(pid)?,
            None => None,
        };
        let (mut lease, _) = owned_active_lease_locked(dir, udid, caller, "transfer", now_secs)?;
        let ttl = ttl_secs.unwrap_or(lease.ttl_secs).max(5);
        lease.owner_pid = new_owner_pid.unwrap_or(0);
        lease.owner_start_time = owner_start;
        lease.ttl_secs = ttl;
        lease.heartbeat_at_epoch_secs = now_secs;
        lease.expires_at_epoch_secs = now_secs.saturating_add(ttl);
        let path = write_lease_atomic(dir, &lease)?;
        (lease, path)
    };

    if let Some(rpid) = host.spawn_watchdog(&lease_path, &lease) {
        lease.reaper_pid = Some(rpid);
        if let Ok(_gate) = BootGateFileLock::acquire(dir)
            && read_lease_file(&lease_path).is_some_and(|cur| cur.matches_identity(&lease))
        {
            let _ = write_lease_atomic(dir, &lease);
        }
    }
    Ok(lease)
}

/// Transfer in the default store. See [`transfer_lease_owner_with`].
pub fn transfer_lease_owner(
    udid: &str,
    caller: &Caller,
    new_owner_pid: u32,
    ttl_secs: Option<u64>,
) -> Result<SimLease> {
    transfer_lease_owner_with(
        &mut SystemSimHost,
        &lease_dir(),
        udid,
        caller,
        new_owner_pid,
        ttl_secs,
        now_epoch_secs(),
    )
}

/// A pool lease this process acquired, released (and shut down if XCLoom booted it) on drop.
/// Used by `xcloom run` / `dev`, `sim capture`, and the UX explorer.
#[derive(Debug)]
pub struct HeldLease {
    udid: String,
    caller: Option<Caller>,
}

impl HeldLease {
    pub fn new(lease: &SimLease) -> Self {
        Self {
            udid: lease.udid.clone(),
            caller: Some(Caller::Token(lease.token.clone())),
        }
    }

    pub fn udid(&self) -> &str {
        &self.udid
    }

    /// Release now, shutting the device down when `shutdown` is set and XCLoom booted it.
    pub fn release(mut self, shutdown: bool) -> Result<ReleaseOutcome> {
        let caller = self.caller.take();
        match caller {
            Some(c) => release_lease_report(&self.udid, shutdown, &c),
            None => Ok(ReleaseOutcome {
                udid: self.udid.clone(),
                ..ReleaseOutcome::default()
            }),
        }
    }

    /// Keep the simulator running after this process exits under a lease that ends after
    /// `ttl_secs` without a renewal, and also when `owner_pid` exits if one is given. The
    /// reaper then shuts the device down if XCLoom booted it, so a kept simulator never outlives
    /// its lease.
    pub fn keep_running(mut self, owner_pid: Option<u32>, ttl_secs: u64) -> Result<KeptLease> {
        let udid = self.udid.clone();
        let Some(caller) = self.caller.clone() else {
            bail!("the lease on simulator {udid} was already released");
        };
        let lease = match owner_pid {
            Some(pid) => transfer_lease_owner(&udid, &caller, pid, Some(ttl_secs))?,
            None => detach_lease_to_ttl(&udid, &caller, ttl_secs)?,
        };
        self.caller = None;
        Ok(KeptLease {
            udid,
            owner_pid,
            ttl_secs: lease.ttl_secs,
            token: lease.token,
        })
    }
}

/// A simulator lease [`HeldLease::keep_running`] left in place after the command exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptLease {
    pub udid: String,
    /// Process whose exit also ends the lease, when one was given.
    pub owner_pid: Option<u32>,
    /// Seconds without a renewal before the lease ends.
    pub ttl_secs: u64,
    /// Token to renew, use or release the lease with (`--lease-token`).
    pub token: LeaseToken,
}

impl Drop for HeldLease {
    fn drop(&mut self) {
        if let Some(c) = self.caller.take() {
            let _ = release_lease_report(&self.udid, true, &c);
        }
    }
}
