//! Pool slot accounting, capacity admission checks, and provisional boot-reservation records.

use super::boot_gate::{check_boot_storm_capacity, BootSlotGuard};
use super::budget::{sim_slot_weight_thirds, SimPoolBudget, ENV_MAX_CONCURRENT_SIMS};
use super::record::{owner_start_time_for_pid, ActiveBootSlot, LeaseState, SimLease};
use super::select::is_generic_family_query;
use super::store::SimLeaseFileLock;
use super::{LeaseToken, LEASE_RECORD_SCHEMA};
use crate::boot::SimulatorDevice;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn is_lease_consuming_slot(l: &SimLease, devs: &[SimulatorDevice], now_secs: u64) -> bool {
    if !l.booted_by_xcloom {
        return false;
    }
    if l.state_at(now_secs) == LeaseState::Active {
        return true;
    }
    devs.iter().any(|d| {
        d.udid.eq_ignore_ascii_case(&l.udid)
            && (d.state.eq_ignore_ascii_case("Booted") || d.state.eq_ignore_ascii_case("Booting"))
    })
}

/// Return the sorted UDIDs of simulators currently consuming an XCLoom-booted concurrency slot:
/// any XCLoom-booted lease that is either active at `now_secs` or whose device is still `Booted`
/// / `Booting` in `devs`.
pub fn count_active_xcloom_booted_sims(
    leases: &[SimLease],
    devs: &[SimulatorDevice],
    now_secs: u64,
) -> Vec<String> {
    let mut udids: Vec<String> = leases
        .iter()
        .filter(|l| is_lease_consuming_slot(l, devs, now_secs))
        .map(|l| l.udid.clone())
        .collect();
    udids.sort();
    udids.dedup();
    udids
}

/// Compute total weighted slim-slot units (`slim = 1`, `stock = 3`) consumed by all
/// XCLoom-booted leases that are active at `now_secs` or whose device is still `Booted`/`Booting`.
pub fn weighted_active_xcloom_slots_thirds(
    leases: &[SimLease],
    devs: &[SimulatorDevice],
    now_secs: u64,
) -> usize {
    let mut by_udid: BTreeMap<String, usize> = BTreeMap::new();
    for l in leases {
        if is_lease_consuming_slot(l, devs, now_secs) {
            let key = l.udid.to_ascii_uppercase();
            let w = sim_slot_weight_thirds(l.slim);
            by_udid
                .entry(key)
                .and_modify(|cur| *cur = (*cur).max(w))
                .or_insert(w);
        }
    }
    by_udid.values().sum()
}

fn weighted_active_slots_and_udids_with_boots(
    leases: &[SimLease],
    devs: &[SimulatorDevice],
    active_boot_slots: &[ActiveBootSlot],
    now_secs: u64,
) -> (usize, Vec<String>) {
    let mut by_udid: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for l in leases {
        if is_lease_consuming_slot(l, devs, now_secs) {
            let key = l.udid.to_ascii_uppercase();
            let w = sim_slot_weight_thirds(l.slim);
            by_udid
                .entry(key)
                .and_modify(|cur| cur.1 = cur.1.max(w))
                .or_insert_with(|| (l.udid.clone(), w));
        }
    }
    for slot in active_boot_slots {
        let key = slot.udid.to_ascii_uppercase();
        let w = sim_slot_weight_thirds(slot.slim);
        by_udid
            .entry(key)
            .and_modify(|cur| cur.1 = cur.1.max(w))
            .or_insert_with(|| (slot.udid.clone(), w));
    }
    let total: usize = by_udid.values().map(|(_, w)| *w).sum();
    let mut udids: Vec<String> = by_udid.into_values().map(|(u, _)| u).collect();
    udids.sort();
    (total, udids)
}

/// Compute total weighted slim-slot units (`slim = 1`, `stock = 3`) consumed by all
/// XCLoom-booted leases (active or still `Booted`/`Booting`) plus live in-flight cold-boot slots,
/// matching the exact admission check enforced by [`try_lease_once`].
pub fn weighted_active_xcloom_slots_with_boots_thirds(
    leases: &[SimLease],
    devs: &[SimulatorDevice],
    active_boot_slots: &[ActiveBootSlot],
    now_secs: u64,
) -> usize {
    weighted_active_slots_and_udids_with_boots(leases, devs, active_boot_slots, now_secs).0
}

/// Admission check for one more XCLoom cold boot against the shared [`SimPoolBudget`]: the
/// steady-state slot units (`slim = 1`, `stock = 3`) and the concurrent cold-boot gate. Pool
/// leases and guard leases both go through it while holding `.boot-gate.lock`.
pub(crate) fn check_pool_admission(
    leases: &[SimLease],
    devs: &[SimulatorDevice],
    active_boot_slots: &[ActiveBootSlot],
    slim: bool,
    budget: &SimPoolBudget,
    now_secs: u64,
) -> std::result::Result<(), String> {
    let cap = budget.max_slim_slots.max(1);
    let req_weight = sim_slot_weight_thirds(slim);
    let (used_thirds, active_udids) =
        weighted_active_slots_and_udids_with_boots(leases, devs, active_boot_slots, now_secs);
    if used_thirds > 0 && used_thirds.saturating_add(req_weight) > cap {
        let req_mode = if slim { "slim" } else { "stock" };
        let diag = format_lease_wait_diagnostics(
            leases,
            active_boot_slots,
            budget,
            now_secs,
            "pool capacity",
            None,
        );
        return Err(format!(
            "concurrent XCLoom-booted simulator budget exhausted ({used_thirds}/{cap} active slot units, \
             requested {req_mode} needs {req_weight}; active UDIDs: {}). \
             Release an existing lease (`xcloom sim lease --release <UDID> --shutdown`), wait with `--wait-secs <N>`, \
             or set {ENV_MAX_CONCURRENT_SIMS} to a higher cap [{diag}]",
            active_udids.join(", ")
        ));
    }
    if let Err(msg) =
        check_boot_storm_capacity(active_boot_slots, slim, budget.max_concurrent_boots)
    {
        let diag = format_lease_wait_diagnostics(
            leases,
            active_boot_slots,
            budget,
            now_secs,
            "boot gate",
            None,
        );
        return Err(format!("{msg} [{diag}]"));
    }
    Ok(())
}

pub(super) fn is_raced_already_booted_error(err: &anyhow::Error) -> bool {
    let low = format!("{err:#}").to_ascii_lowercase();
    low.contains("was already booted")
        || low.contains("already booted")
        || low.contains("refusing to adopt or shut it down")
        || low.contains("current state: booted")
}

pub(super) enum ReservedLeaseStep {
    Committed {
        lease: Box<SimLease>,
        lease_path: PathBuf,
    },
    NeedBoot(Box<PendingBootReservation>),
}

pub(super) struct PendingBootReservation {
    pub(super) chosen: SimulatorDevice,
    pub(super) boot_guard: BootSlotGuard,
    pub(super) boot_lock: SimLeaseFileLock,
    pub(super) provisional_lease: SimLease,
    pub(super) provisional_path: PathBuf,
    pub(super) matched_by: Option<&'static str>,
}

/// A fresh lease record for `dev` owned by `owner_pid` (`0` = TTL-only) for `ttl` seconds.
pub(super) fn new_lease_record(
    dev: &SimulatorDevice,
    owner_pid: u32,
    now_secs: u64,
    ttl: u64,
    token: LeaseToken,
) -> SimLease {
    SimLease {
        udid: dev.udid.clone(),
        device_name: dev.name.clone(),
        runtime: dev.runtime.clone(),
        platform_family: dev.platform_family,
        owner_pid,
        owner_start_time: owner_start_time_for_pid(owner_pid),
        acquired_at_epoch_secs: now_secs,
        heartbeat_at_epoch_secs: now_secs,
        expires_at_epoch_secs: now_secs.saturating_add(ttl),
        ttl_secs: ttl,
        schema: LEASE_RECORD_SCHEMA,
        token,
        ..SimLease::default()
    }
}

/// `Some("substring")` when `dev` was picked for a specific device query without an exact UDID or
/// name match (only possible when no simulator matched the query exactly; see [`query_tiers`]).
pub(crate) fn matched_by_for_query(dev: &SimulatorDevice, query: &str) -> Option<&'static str> {
    let q = query.trim();
    if q.is_empty()
        || is_generic_family_query(q)
        || dev.udid.eq_ignore_ascii_case(q)
        || dev.name.eq_ignore_ascii_case(q)
    {
        None
    } else {
        Some("substring")
    }
}

pub(super) fn format_lease_wait_diagnostics(
    leases: &[SimLease],
    active_boot_slots: &[ActiveBootSlot],
    budget: &SimPoolBudget,
    now_secs: u64,
    wait_reason: &str,
    matching_udids: Option<&[String]>,
) -> String {
    let relevant_leases: Vec<&SimLease> = if let Some(udids) = matching_udids {
        let matched: Vec<&SimLease> = leases
            .iter()
            .filter(|l| {
                l.state_at(now_secs) == LeaseState::Active
                    && udids.iter().any(|u| u.eq_ignore_ascii_case(&l.udid))
            })
            .collect();
        if !matched.is_empty() {
            matched
        } else {
            leases
                .iter()
                .filter(|l| l.state_at(now_secs) == LeaseState::Active && l.booted_by_xcloom)
                .collect()
        }
    } else {
        // Pool capacity / boot-gate wait: only count slot-consuming (`booted_by_xcloom`) active
        // leases, never unrelated adopted leases that consume zero pool slots.
        leases
            .iter()
            .filter(|l| l.state_at(now_secs) == LeaseState::Active && l.booted_by_xcloom)
            .collect()
    };
    let active_count = relevant_leases.len();
    let nearest_ttl = relevant_leases
        .iter()
        .map(|l| l.expires_at_epoch_secs.saturating_sub(now_secs))
        .min();
    let ttl_desc = match nearest_ttl {
        Some(secs) => format!("{secs}s"),
        None => "none".to_string(),
    };
    let used_boot_permits: usize = active_boot_slots.iter().map(|s| s.boot_permits).sum();
    format!(
        "waiting on {wait_reason}; active_leases={active_count}, nearest_lease_ttl={ttl_desc}, active_boot_permits={used_boot_permits}/{}, max_slim_slots={}",
        budget.max_concurrent_boots.max(1),
        budget.max_slim_slots.max(1)
    )
}
