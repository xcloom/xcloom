//! On-disk simulator lease records, guard phases, liveness states, and active cold-boot slots.

use super::{is_recorded_process_dead, LeaseToken, LEASE_RECORD_SCHEMA};
use crate::boot::{SimPlatformFamily, SlimPlanSummary};
use serde::{Deserialize, Serialize};
use xcloom_core::process_guard::process_start_time;

fn default_lease_slim_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimLease {
    pub udid: String,
    pub device_name: String,
    pub runtime: String,
    pub platform_family: SimPlatformFamily,
    /// Process whose exit ends the lease; `0` means the lease is governed by its TTL only.
    pub owner_pid: u32,
    /// Kernel start time `(sec, usec)` of `owner_pid` at acquisition so PID reuse and unreaped
    /// zombies cannot keep a lapsed lease alive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_start_time: Option<(u64, u64)>,
    pub acquired_at_epoch_secs: u64,
    pub heartbeat_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reaper_pid: Option<u32>,
    /// `true` only when XCLoom booted this device for a lease. Only such devices are ever shut
    /// down by XCLoom. Records written before this field existed default to `false` (never shut down).
    #[serde(default)]
    pub booted_by_xcloom: bool,
    /// `true` when the lease adopted a device someone else had already booted (`--adopt`).
    #[serde(default)]
    pub adopted: bool,
    /// `true` when booted in slim mode (`1` slot unit); `false` for stock (`3` slot units).
    /// Defaults to `true` for backward compatibility with older lease files.
    #[serde(default = "default_lease_slim_true")]
    pub slim: bool,
    /// Optional app-aware / policy-customized slim plan summary applied when XCLoom booted this lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_plan: Option<SlimPlanSummary>,
    /// Record layout version ([`LEASE_RECORD_SCHEMA`]); `0` for records written before tokens.
    #[serde(default)]
    pub schema: u32,
    /// Proof of ownership handed to whoever acquired the lease (`sim lease --json` -> `token`).
    /// Empty on records written before tokens existed.
    #[serde(default, skip_serializing_if = "LeaseToken::is_empty")]
    pub token: LeaseToken,
    /// `launchd_sim` boot-instance token captured after XCLoom booted the device; cleanup shuts
    /// the device down only while the live token still matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_token: Option<String>,
    /// Present on leases held by a [`super::SimLeaseGuard`]: bound to the owner process (no TTL)
    /// and cleaned up by its parent-death watchdog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardedLease>,
    /// `"substring"` when no simulator name matched the device query exactly and the lease fell
    /// back to a name/device-type substring match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<String>,
    /// Set while a release, `sim shutdown`, or the reaper shuts the device down outside
    /// `.boot-gate.lock`. The record stays until the shutdown succeeds; a failed shutdown clears
    /// this mark and leaves the lapsed record for the reaper to retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shutting_down: Option<ShutdownMark>,
    /// `true` while a pool cold boot is still in flight (written before `simctl boot` starts and
    /// cleared once the committed lease with a captured `boot_token` is written). If the booter
    /// is killed mid-boot, recovery handles this like a guard `Booting` phase rather than treating
    /// it as a legacy tokenless committed lease.
    #[serde(default, skip_serializing_if = "is_false")]
    pub provisional_boot: bool,
}

/// Who is shutting a leased device down, and since when (see [`SimLease::shutting_down`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownMark {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_start_time: Option<(u64, u64)>,
    pub since_epoch_secs: u64,
}

impl Default for SimLease {
    fn default() -> Self {
        Self {
            udid: String::new(),
            device_name: String::new(),
            runtime: String::new(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: 0,
            owner_start_time: None,
            acquired_at_epoch_secs: 0,
            heartbeat_at_epoch_secs: 0,
            expires_at_epoch_secs: 0,
            ttl_secs: 0,
            reaper_pid: None,
            booted_by_xcloom: false,
            adopted: false,
            slim: true,
            slim_plan: None,
            schema: LEASE_RECORD_SCHEMA,
            token: LeaseToken::default(),
            boot_token: None,
            guard: None,
            matched_by: None,
            shutting_down: None,
            provisional_boot: false,
        }
    }
}

/// Boot phase of a guard lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimLeaseStatePhase {
    Booting,
    Booted,
    Released,
}

/// Guard-lease state shared between [`super::SimLeaseGuard`] and its parent-death watchdog so a
/// `SIGKILL` during or after boot is cleaned up without touching a foreign or rebooted simulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardedLease {
    pub phase: SimLeaseStatePhase,
    pub lease_started_at_unix_sec: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_cmd_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_cmd_start_time: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog_start_time: Option<(u64, u64)>,
}

impl GuardedLease {
    /// `true` while the guard's watchdog process is still running (it owns cleanup).
    pub fn watchdog_alive(&self) -> bool {
        self.watchdog_pid
            .is_some_and(|pid| !is_recorded_process_dead(pid, self.watchdog_start_time))
    }
}

pub(super) fn owner_start_time_for_pid(owner_pid: u32) -> Option<(u64, u64)> {
    (owner_pid != 0)
        .then(|| process_start_time(owner_pid))
        .flatten()
}

/// Liveness of a lease record at a given instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeaseState {
    Active,
    Expired,
    OwnerExited,
}

impl SimLease {
    pub fn state_at(&self, now_secs: u64) -> LeaseState {
        if self.owner_pid != 0 && is_recorded_process_dead(self.owner_pid, self.owner_start_time) {
            LeaseState::OwnerExited
        } else if self.guard.is_some() && self.owner_pid != 0 {
            // Guard leases live exactly as long as their owner process.
            LeaseState::Active
        } else if now_secs >= self.expires_at_epoch_secs {
            LeaseState::Expired
        } else {
            LeaseState::Active
        }
    }

    /// `true` while a live process is shutting this lease's device down.
    pub fn shutdown_in_progress(&self) -> bool {
        self.shutting_down
            .as_ref()
            .is_some_and(|m| !is_recorded_process_dead(m.pid, m.pid_start_time))
    }

    /// This record marked as being shut down by the current process. It is lapsed from now on
    /// (`expires_at = now`), so a shutdown that fails leaves a record the reaper picks up.
    pub(crate) fn marked_shutting_down(&self, now_secs: u64) -> Self {
        let pid = std::process::id();
        Self {
            expires_at_epoch_secs: now_secs.min(self.expires_at_epoch_secs),
            shutting_down: Some(ShutdownMark {
                pid,
                pid_start_time: process_start_time(pid),
                since_epoch_secs: now_secs,
            }),
            ..self.clone()
        }
    }

    pub(crate) fn matches_identity(&self, other: &Self) -> bool {
        self.udid.eq_ignore_ascii_case(&other.udid)
            && self.token == other.token
            && self.acquired_at_epoch_secs == other.acquired_at_epoch_secs
            && self.owner_pid == other.owner_pid
            && self.owner_start_time == other.owner_start_time
    }
}

/// A lease record plus its computed state, for read-only listings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimLeaseView {
    #[serde(flatten)]
    pub lease: SimLease,
    pub state: LeaseState,
}

/// Active in-flight cold-boot slot tracked under `<lease_dir>/.boot-slot.<id>.json` so crashed
/// booters are auto-reaped via owner PID and never deadlock the cold-boot storm gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBootSlot {
    pub slot_id: String,
    pub udid: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_start_time: Option<(u64, u64)>,
    #[serde(default = "default_lease_slim_true")]
    pub slim: bool,
    pub boot_permits: usize,
    pub started_at_epoch_secs: u64,
}
