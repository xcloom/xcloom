//! TTL + owner-PID pool leases (`~/.cache/xcloom/sim-leases`), hardware-adaptive weighted
//! concurrency pool, cold-boot storm gate, and bounded `--wait-secs` queuing.

use super::store::{
    is_lease_record_filename, lease_dir, lease_file_path, list_leases_in_dir,
    migrate_legacy_guard_records_locked, read_lease_file, remove_corrupt_lease_files_in_dir,
    write_lease_atomic, SimLeaseFileLock, SimLeaseLockAttempt,
};
use super::{
    ensure_secure_lease_dir, generate_lease_id, is_pid_alive, is_recorded_process_dead, may_use,
    now_epoch_secs, query_host_memory_bytes, restore_device_state_bounded, run_lease_shutdown_cmd,
    wait_briefly, write_atomic_regular_file, Caller, Decision, LeaseToken, LEASE_RECORD_SCHEMA,
};
use crate::boot::{
    boot_device_with, list_simulators, normalize_simctl_runtime_key, runtime_sort_version,
    AppSlimPlan, BootOptions, SimPlatformFamily, SimulatorDevice, SlimPlanSummary,
    SystemCommandRunner,
};
use crate::device_state::ResetReport;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::process_guard::process_start_time;

/// Default conservative fallback maximum concurrent slim simulator slots when host RAM cannot be
/// determined and `XCLOOM_MAX_CONCURRENT_SIMS` is unset.
pub const DEFAULT_MAX_CONCURRENT_SIMS: usize = 2;

/// Environment variable overriding steady-state simulator slot capacity (`max_slim_slots`).
pub const ENV_MAX_CONCURRENT_SIMS: &str = "XCLOOM_MAX_CONCURRENT_SIMS";

/// Default maximum concurrent cold-boot permits through `<lease_dir>/.boot-gate.lock`
/// (`2` slim boots or `1` stock boot at once).
pub const DEFAULT_MAX_CONCURRENT_BOOTS: usize = 2;

/// Environment variable overriding concurrent cold-boot permits (`max_concurrent_boots`).
pub const ENV_MAX_CONCURRENT_BOOTS: &str = "XCLOOM_MAX_CONCURRENT_BOOTS";

/// Slot weight in integer thirds for a slim simulator (`1` unit = 1/3 of a stock simulator).
pub const SLIM_SLOT_WEIGHT_THIRDS: usize = 1;

/// Slot weight in integer thirds for a stock simulator (`3` units = 3 slim slots).
pub const STOCK_SLOT_WEIGHT_THIRDS: usize = 3;

/// Cold-boot gate permit weight for a slim boot (`1` permit; 2 slim boots run concurrently under
/// the default boot cap of 2).
pub const SLIM_BOOT_WEIGHT: usize = 1;

/// Cold-boot gate permit weight for a stock boot (`2` permits; only 1 stock boot runs at once
/// under the default boot cap of 2).
pub const STOCK_BOOT_WEIGHT: usize = 2;

const BOOT_GATE_LOCK_FILE: &str = ".boot-gate.lock";
const BOOT_SLOT_PREFIX: &str = ".boot-slot.";
const BOOT_SLOT_SUFFIX: &str = ".json";
const WAIT_BACKOFF_INITIAL_MS: u64 = 50;
const WAIT_BACKOFF_MAX_MS: u64 = 1000;
/// Shortest wait for `.boot-gate.lock`. The lock only guards lease bookkeeping, but a holder can
/// keep it for a `simctl shutdown` on a loaded host, so a caller waits for it even with
/// `wait_secs = 0` instead of failing on the first try.
pub const BOOT_GATE_LOCK_MIN_WAIT_SECS: u64 = 120;
/// How often a caller waiting for the boot gate or a simulator prints a progress line.
const WAIT_PROGRESS_EVERY: Duration = Duration::from_secs(10);
const PROVISIONAL_BOOT_TTL_MIN_SECS: u64 = 30;
const PROVISIONAL_BOOT_TTL_MAX_SECS: u64 = 180;

/// Weight of one simulator in steady-state slim-slot units (`1` for slim, `3` for stock).
pub const fn sim_slot_weight_thirds(slim: bool) -> usize {
    if slim {
        SLIM_SLOT_WEIGHT_THIRDS
    } else {
        STOCK_SLOT_WEIGHT_THIRDS
    }
}

/// Permit cost of one simulator cold boot against `max_concurrent_boots` (`1` slim, `2` stock).
pub const fn sim_boot_weight(slim: bool) -> usize {
    if slim {
        SLIM_BOOT_WEIGHT
    } else {
        STOCK_BOOT_WEIGHT
    }
}

/// Pure hardware-adaptive slim simulator capacity curve indexed by host physical RAM in GiB:
/// `<=16 -> 2`, `17..=24 -> 3`, `25..=36 -> 4`, `37..=48 -> 6`, `49..=64 -> 8`,
/// `65..=96 -> 10`, `>=97 -> 12`.
pub const fn hardware_adaptive_slim_cap_for_ram_gb(ram_gb: u64) -> usize {
    match ram_gb {
        0..=16 => 2,
        17..=24 => 3,
        25..=36 => 4,
        37..=48 => 6,
        49..=64 => 8,
        65..=96 => 10,
        _ => 12,
    }
}

/// Convert total physical host memory bytes into rounded GiB (at least 1 GiB for non-zero inputs).
pub(crate) fn bytes_to_ram_gb(bytes: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    const HALF_GIB: u64 = GIB / 2;
    if bytes == 0 {
        return 0;
    }
    bytes.saturating_add(HALF_GIB).saturating_div(GIB).max(1)
}

/// Provenance of [`SimPoolBudget::max_slim_slots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimPoolBudgetSource {
    /// Explicitly overridden via `XCLOOM_MAX_CONCURRENT_SIMS`.
    Env,
    /// Derived from host physical memory via [`hardware_adaptive_slim_cap_for_ram_gb`].
    HardwareAdaptive,
    /// Conservative baseline (`DEFAULT_MAX_CONCURRENT_SIMS`) when host memory is unavailable.
    DefaultFallback,
}

impl SimPoolBudgetSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::HardwareAdaptive => "hardware-adaptive",
            Self::DefaultFallback => "default",
        }
    }
}

impl fmt::Display for SimPoolBudgetSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical steady-state simulator pool capacity and concurrent cold-boot throttling budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPoolBudget {
    /// Steady-state capacity in slim-slot units (`1` per slim sim, `3` per stock sim).
    pub max_slim_slots: usize,
    /// Concurrent cold-boot permit ceiling (`1` per slim boot, `2` per stock boot).
    pub max_concurrent_boots: usize,
    /// Physical host memory in GiB when detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ram_gb: Option<u64>,
    /// Where `max_slim_slots` came from (`env`, `hardware-adaptive`, or `default`).
    pub source: SimPoolBudgetSource,
}

fn parse_positive_usize(raw: Option<&str>) -> Option<usize> {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
}

#[cfg(test)]
pub(crate) fn parse_max_concurrent_sims(raw: Option<&str>) -> usize {
    parse_positive_usize(raw).unwrap_or(DEFAULT_MAX_CONCURRENT_SIMS)
}

/// Pure resolver for [`SimPoolBudget`] from explicit host memory bytes and env override strings.
pub fn resolve_sim_pool_budget_from_inputs(
    host_mem_bytes: Option<u64>,
    env_max_sims: Option<&str>,
    env_max_boots: Option<&str>,
) -> SimPoolBudget {
    let host_ram_gb = host_mem_bytes.filter(|&b| b > 0).map(bytes_to_ram_gb);
    let (max_slim_slots, source) = match (parse_positive_usize(env_max_sims), host_ram_gb) {
        (Some(n), _) => (n, SimPoolBudgetSource::Env),
        (None, Some(gb)) => (
            hardware_adaptive_slim_cap_for_ram_gb(gb),
            SimPoolBudgetSource::HardwareAdaptive,
        ),
        (None, None) => (
            DEFAULT_MAX_CONCURRENT_SIMS,
            SimPoolBudgetSource::DefaultFallback,
        ),
    };
    let max_concurrent_boots =
        parse_positive_usize(env_max_boots).unwrap_or(DEFAULT_MAX_CONCURRENT_BOOTS);
    SimPoolBudget {
        max_slim_slots,
        max_concurrent_boots,
        host_ram_gb,
        source,
    }
}

/// Resolve the canonical machine simulator pool budget from physical host RAM and optional
/// `XCLOOM_MAX_CONCURRENT_SIMS` / `XCLOOM_MAX_CONCURRENT_BOOTS` overrides.
pub fn resolve_sim_pool_budget() -> SimPoolBudget {
    let mem_bytes = query_host_memory_bytes();
    let env_sims = std::env::var(ENV_MAX_CONCURRENT_SIMS).ok();
    let env_boots = std::env::var(ENV_MAX_CONCURRENT_BOOTS).ok();
    resolve_sim_pool_budget_from_inputs(mem_bytes, env_sims.as_deref(), env_boots.as_deref())
}

/// Resolve the steady-state concurrent slim-slot cap (delegating to [`resolve_sim_pool_budget`]).
pub fn max_concurrent_sims_from_env() -> usize {
    resolve_sim_pool_budget().max_slim_slots
}

fn default_lease_slim_true() -> bool {
    true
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

fn owner_start_time_for_pid(owner_pid: u32) -> Option<(u64, u64)> {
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

#[cfg(test)]
thread_local! {
    /// Shorter boot-gate wait for tests on this thread (a busy lock fails in milliseconds).
    pub(crate) static TEST_BOOT_GATE_MIN_WAIT: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

fn boot_gate_min_wait() -> Duration {
    #[cfg(test)]
    if let Some(d) = TEST_BOOT_GATE_MIN_WAIT.with(std::cell::Cell::get) {
        return d;
    }
    Duration::from_secs(BOOT_GATE_LOCK_MIN_WAIT_SECS)
}

/// Longest a lease shutdown (`simctl shutdown`) may take before XCLoom gives up on it, kills the
/// `simctl` client, and leaves the lapsed lease record for the reaper.
pub const LEASE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(90);

/// Longest XCLoom waits for the device state it changed to be put back before a shutdown.
pub(crate) const LEASE_RESTORE_TIMEOUT: Duration = Duration::from_secs(30);

/// Short-held exclusive file lock (`std::fs::File::try_lock`) over `<lease_dir>/.boot-gate.lock`
/// coordinating pool capacity checks, boot-slot reservations, and dead-PID slot reaping across
/// processes.
pub(crate) struct BootGateFileLock {
    file: fs::File,
}

impl BootGateFileLock {
    fn open_lock_file(dir: &Path) -> Result<(fs::File, PathBuf)> {
        ensure_secure_lease_dir(dir)?;
        let lock_path = dir.join(BOOT_GATE_LOCK_FILE);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .with_context(|| format!("opening boot-gate lockfile {}", lock_path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("fstat boot-gate lockfile {}", lock_path.display()))?;
        if !meta.file_type().is_file() {
            bail!(
                "boot-gate lockfile '{}' is not a regular file",
                lock_path.display()
            );
        }
        Ok((file, lock_path))
    }

    fn try_lock_nonblocking(file: &fs::File, lock_path: &Path) -> Result<bool> {
        xcloom_core::fs_safe::try_lock_file_exclusive(file).with_context(|| {
            format!(
                "acquiring non-blocking exclusive lock on {}",
                lock_path.display()
            )
        })
    }

    /// Waits for the lock up to [`BOOT_GATE_LOCK_MIN_WAIT_SECS`], then fails with who holds it.
    /// Nothing holds the lock across a `simctl` call, so a wait that long means a holder is stuck.
    pub(crate) fn acquire(dir: &Path) -> Result<Self> {
        Self::acquire_with_deadline(dir, Duration::ZERO, &mut SystemLeaseClock::new()).map_err(
            |e| match e {
                LeaseAttemptError::Retryable(msg) => anyhow::anyhow!(msg),
                LeaseAttemptError::Fatal(err) => err,
            },
        )
    }

    /// Waits for the lock up to `deadline`, or [`BOOT_GATE_LOCK_MIN_WAIT_SECS`] when that is
    /// longer, reporting who holds it every [`WAIT_PROGRESS_EVERY`].
    fn acquire_with_deadline(
        dir: &Path,
        deadline: Duration,
        clock: &mut dyn LeaseWaitClock,
    ) -> std::result::Result<Self, LeaseAttemptError> {
        let (file, lock_path) = Self::open_lock_file(dir).map_err(LeaseAttemptError::Fatal)?;
        let deadline = deadline.max(boot_gate_min_wait());
        let started = clock.elapsed();
        let mut next_report = WAIT_PROGRESS_EVERY;
        let mut backoff = Duration::from_millis(WAIT_BACKOFF_INITIAL_MS);
        let max_backoff = Duration::from_millis(WAIT_BACKOFF_MAX_MS);
        loop {
            if Self::try_lock_nonblocking(&file, &lock_path).map_err(LeaseAttemptError::Fatal)? {
                return Ok(Self::locked(file));
            }
            let waited = clock.elapsed().saturating_sub(started);
            if waited >= deadline {
                return Err(LeaseAttemptError::Retryable(format!(
                    "simulator boot-gate lock '{}' stayed busy for {}s ({}); check `xcloom sim status` and retry",
                    lock_path.display(),
                    waited.as_secs(),
                    describe_boot_gate_holder(&lock_path)
                )));
            }
            if waited >= next_report {
                clock.report_wait(&format!(
                    "waiting for the simulator boot-gate lock ({}), {}s of up to {}s",
                    describe_boot_gate_holder(&lock_path),
                    waited.as_secs(),
                    deadline.as_secs()
                ));
                next_report += WAIT_PROGRESS_EVERY;
            }
            clock.wait(backoff.min(deadline.saturating_sub(waited)));
            backoff = backoff.saturating_mul(2).min(max_backoff);
        }
    }

    /// Records this process as the holder so waiting callers can name it.
    fn locked(mut file: fs::File) -> Self {
        let pid = std::process::id();
        let cmd: String = std::env::args().collect::<Vec<_>>().join(" ");
        let cmd: String = cmd.chars().take(160).collect();
        if file.set_len(0).is_ok() {
            let _ = std::io::Write::write_all(&mut file, format!("{pid} {cmd}\n").as_bytes());
        }
        Self { file }
    }
}

impl Drop for BootGateFileLock {
    fn drop(&mut self) {
        let _ = self.file.set_len(0);
        xcloom_core::fs_safe::unlock_file(&self.file);
    }
}

/// Who holds `.boot-gate.lock`, from the `<pid> <command>` record its holder writes. Lease
/// watchdog scripts lock it without writing a record.
fn describe_boot_gate_holder(lock_path: &Path) -> String {
    let raw = fs::read_to_string(lock_path).unwrap_or_default();
    describe_boot_gate_record(&raw, is_pid_alive)
}

pub(crate) fn describe_boot_gate_record(raw: &str, pid_alive: impl Fn(u32) -> bool) -> String {
    let line = raw.lines().next().unwrap_or("").trim();
    let (pid, cmd) = line.split_once(' ').unwrap_or((line, ""));
    match pid.parse::<u32>() {
        Ok(pid) if pid_alive(pid) => format!("held by pid {pid}: {}", cmd.trim()),
        _ => "held by a process that left no record, such as a lease watchdog".to_string(),
    }
}

/// RAII handle for an active `<lease_dir>/.boot-slot.<id>.json` reservation. Removes its slot file
/// automatically on `Drop` so failed or early-returned boots release their permit immediately.
#[derive(Debug)]
pub struct BootSlotGuard {
    slot: ActiveBootSlot,
    path: Option<PathBuf>,
}

impl BootSlotGuard {
    pub fn slot(&self) -> &ActiveBootSlot {
        &self.slot
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Release and unlink the boot-slot file immediately.
    pub fn release(mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(&p);
        }
    }
}

impl Drop for BootSlotGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(&p);
        }
    }
}

fn boot_slot_path(dir: &Path, slot_id: &str) -> PathBuf {
    dir.join(format!("{BOOT_SLOT_PREFIX}{slot_id}{BOOT_SLOT_SUFFIX}"))
}

fn is_boot_slot_filename(fname: &str) -> bool {
    fname.starts_with(BOOT_SLOT_PREFIX) && fname.ends_with(BOOT_SLOT_SUFFIX)
}

fn read_boot_slot_regular(path: &Path) -> Option<ActiveBootSlot> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let raw = fs::read(path).ok()?;
    serde_json::from_slice::<ActiveBootSlot>(&raw).ok()
}

pub(crate) fn scan_boot_slots_inner(dir: &Path, reap_dead: bool) -> Result<Vec<ActiveBootSlot>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut live = Vec::new();
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_boot_slot_filename(fname) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        match read_boot_slot_regular(&p) {
            Some(slot) if !is_recorded_process_dead(slot.pid, slot.pid_start_time) => {
                live.push(slot);
            }
            _ => {
                if reap_dead {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    live.sort_by(|a, b| a.slot_id.cmp(&b.slot_id));
    Ok(live)
}

/// Read-only listing of currently live in-flight cold-boot slots in `dir`.
pub fn list_active_boot_slots_in_dir(dir: &Path) -> Result<Vec<ActiveBootSlot>> {
    scan_boot_slots_inner(dir, false)
}

/// Reap dead-PID and corrupt `.boot-slot.*.json` files under `<dir>/.boot-gate.lock` and return
/// the remaining live in-flight boot slots.
pub fn reap_dead_boot_slots_in_dir(dir: &Path) -> Result<Vec<ActiveBootSlot>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let _gate = BootGateFileLock::acquire(dir)?;
    scan_boot_slots_inner(dir, true)
}

fn check_boot_storm_capacity(
    active_slots: &[ActiveBootSlot],
    slim: bool,
    max_concurrent_boots: usize,
) -> std::result::Result<(), String> {
    let boot_cap = max_concurrent_boots.max(1);
    let used_permits: usize = active_slots.iter().map(|s| s.boot_permits).sum();
    let req_permits = sim_boot_weight(slim);
    if used_permits > 0 && used_permits.saturating_add(req_permits) > boot_cap {
        let req_mode = if slim { "slim" } else { "stock" };
        let holders: Vec<String> = active_slots
            .iter()
            .map(|s| {
                let m = if s.slim { "slim" } else { "stock" };
                format!("{}(pid={}, {m})", s.udid, s.pid)
            })
            .collect();
        return Err(format!(
            "concurrent cold-boot storm gate busy ({used_permits}/{boot_cap} boot permits in use, \
             requested {req_mode} boot needs {req_permits}; active boots: {}). \
             Retry with `--wait-secs <N>` or raise {ENV_MAX_CONCURRENT_BOOTS}",
            holders.join(", ")
        ));
    }
    Ok(())
}

pub(crate) fn create_boot_slot_locked(
    dir: &Path,
    udid: &str,
    slim: bool,
    now_secs: u64,
) -> Result<BootSlotGuard> {
    let slot_id = generate_lease_id();
    let pid = std::process::id();
    let slot = ActiveBootSlot {
        slot_id: slot_id.clone(),
        udid: udid.to_string(),
        pid,
        pid_start_time: process_start_time(pid),
        slim,
        boot_permits: sim_boot_weight(slim),
        started_at_epoch_secs: now_secs,
    };
    let path = boot_slot_path(dir, &slot_id);
    let payload = serde_json::to_vec(&slot)?;
    write_atomic_regular_file(&path, &payload)?;
    Ok(BootSlotGuard {
        slot,
        path: Some(path),
    })
}

/// Acquire an `flock`-coordinated cold-boot permit under `<dir>/.boot-gate.lock`, auto-reaping
/// any dead-PID or corrupt boot-slot files first.
pub fn try_acquire_boot_slot_in_dir(
    dir: &Path,
    udid: &str,
    slim: bool,
    max_concurrent_boots: usize,
    now_secs: u64,
) -> Result<BootSlotGuard> {
    let _gate = BootGateFileLock::acquire(dir)?;
    let active_slots = scan_boot_slots_inner(dir, true)?;
    if let Err(msg) = check_boot_storm_capacity(&active_slots, slim, max_concurrent_boots) {
        bail!("{msg}");
    }
    create_boot_slot_locked(dir, udid, slim, now_secs)
}

/// Explicit reaper sweep over `dir`. Per lease file, under `.boot-gate.lock`, it re-reads the
/// record and decides; the `simctl shutdown` of a device XCLoom booted (`booted_by_xcloom`) runs
/// outside the lock with the record marked [`SimLease::shutting_down`]. The record is unlinked
/// only when that shutdown succeeded and the on-disk record still matches; a failed shutdown
/// keeps it for the next sweep. A device with a live cold-boot slot is skipped: its booter's
/// provisional lease may lapse while `simctl boot` is still running.
pub fn reap_expired_leases_in_dir<F>(
    dir: &Path,
    now_secs: u64,
    mut shutdown_fn: F,
) -> Result<Vec<String>>
where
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
        let shut = shutdown_fn(&marked.udid);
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
fn finish_marked_shutdown(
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
fn shutdown_outside_gate(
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

/// Self-terminating background reaper loop (`xcloom sim reap-daemon`).
/// Holds an exclusive non-blocking flock so at most one daemon runs per user,
/// monitors `kill(owner_pid, 0)` + `expires_at_epoch_secs`, shuts down only simulators XCLoom
/// booted, and exits automatically as soon as zero leases remain.
pub fn run_reap_daemon(poll_interval_ms: u64) -> Result<usize> {
    let dir = lease_dir();
    fs::create_dir_all(&dir)?;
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

    let step = Duration::from_millis(poll_interval_ms.clamp(200, 5000));
    let mut total_reaped = 0usize;
    let mut empty_streak = 0u32;

    loop {
        let reaped = reap_expired_leases_once()?;
        total_reaped += reaped.len();
        let remaining = list_leases_in_dir(&dir)?;
        if remaining.is_empty() {
            empty_streak += 1;
            if empty_streak >= 2 {
                break;
            }
        } else {
            empty_streak = 0;
        }
        thread::sleep(step);
    }

    Ok(total_reaped)
}

/// Portable self-terminating POSIX watchdog script loaded from standalone runtime file.
pub(crate) const WATCHDOG_SH: &str = include_str!("../../runtime/lease_watchdog.sh");

pub(crate) fn spawn_detached_lease_watchdog(lease_path: &Path, lease: &SimLease) -> Option<u32> {
    if let Ok(exe) = std::env::current_exe()
        && exe.file_name().and_then(|s| s.to_str()) == Some("xcloom")
        && let Ok(child) = Command::new(&exe)
            .args(["sim", "reap-daemon"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
    {
        return Some(child.id());
    }

    let acq_s = lease.acquired_at_epoch_secs.to_string();
    let owner_s = lease.owner_pid.to_string();
    Command::new("/bin/sh")
        .args([
            "-c",
            WATCHDOG_SH,
            "xcloom-sim-lease-watchdog",
            &lease_path.to_string_lossy(),
            &lease.udid,
            &acq_s,
            &owner_s,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()
        .map(|c| c.id())
}

/// Host operations a lease needs; injectable so tests never touch real simulators.
pub trait SimHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>>;
    fn boot(&mut self, dev: &SimulatorDevice, slim: bool) -> Result<()>;
    fn boot_with_plan(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        _slim_plan: Option<&AppSlimPlan>,
    ) -> Result<()> {
        self.boot(dev, slim)
    }
    /// Boot `dev` with an optional [`AppSlimPlan`] and return the [`SlimPlanSummary`] actually
    /// applied by the boot backend (`None` on stock, external hook, or `sim-boot` paths).
    fn boot_with_plan_applied(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        slim_plan: Option<&AppSlimPlan>,
    ) -> Result<Option<SlimPlanSummary>> {
        self.boot_with_plan(dev, slim, slim_plan)?;
        Ok(if slim {
            slim_plan.map(AppSlimPlan::summary)
        } else {
            None
        })
    }
    fn shutdown(&mut self, udid: &str) -> Result<()>;
    fn spawn_watchdog(&mut self, lease_path: &Path, lease: &SimLease) -> Option<u32>;
    /// Slim categories whose Apple daemons are disabled on the booted device `udid`, as observed
    /// on the device (see [`crate::boot::sim_disabled_slim_categories`]).
    fn disabled_slim_categories(&mut self, udid: &str) -> Vec<String>;
    /// Bring the newly leased device `udid` to the clean-room baseline (see
    /// [`crate::device_state::reset_to_clean_baseline`]). Every lease goes through it.
    fn reset_to_clean_baseline(&mut self, udid: &str) -> ResetReport;
    /// Snapshot live `launchd_sim` instance info for `udid` before starting a cold boot so an
    /// already-running foreign simulator is never adopted or shut down on race.
    fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        None
    }
}

/// Convert a completed boot report's slim plan into the summary passed to [`lease_slim_from_boot`].
/// When the effective boot ran stock (`!opts_slim`, including `XCLOOM_SIM_NO_SLIM=1` overriding a
/// slim lease request), return an empty observed summary so the committed lease records
/// `slim = false` and `slim_plan = None`.
pub(crate) fn applied_plan_for_boot_report(
    opts_slim: bool,
    report_slim_plan: Option<SlimPlanSummary>,
) -> Option<SlimPlanSummary> {
    if !opts_slim {
        return Some(crate::boot::observed_slim_summary(
            &std::collections::BTreeSet::new(),
        ));
    }
    report_slim_plan
}

/// [`SimHost`] backed by `xcrun simctl` (and `XCLOOM_SIM_BOOT_CMD` when set).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSimHost;

impl SimHost for SystemSimHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        list_simulators(false)
    }

    fn boot(&mut self, dev: &SimulatorDevice, slim: bool) -> Result<()> {
        self.boot_with_plan(dev, slim, None)
    }

    fn boot_with_plan(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        slim_plan: Option<&AppSlimPlan>,
    ) -> Result<()> {
        self.boot_with_plan_applied(dev, slim, slim_plan)
            .map(|_| ())
    }

    fn boot_with_plan_applied(
        &mut self,
        dev: &SimulatorDevice,
        slim: bool,
        slim_plan: Option<&AppSlimPlan>,
    ) -> Result<Option<SlimPlanSummary>> {
        // No status bar override: a lease starts from the clean-room baseline.
        let mut opts = BootOptions::from_env(slim, false)?;
        opts.reject_already_booted = true;
        opts.slim_plan = slim_plan.cloned();
        let report = boot_device_with(&mut SystemCommandRunner, dev, &opts)?;
        Ok(applied_plan_for_boot_report(opts.slim, report.slim_plan))
    }

    fn shutdown(&mut self, udid: &str) -> Result<()> {
        run_lease_shutdown_cmd(udid, None)
    }

    fn spawn_watchdog(&mut self, lease_path: &Path, lease: &SimLease) -> Option<u32> {
        spawn_detached_lease_watchdog(lease_path, lease)
    }

    fn disabled_slim_categories(&mut self, udid: &str) -> Vec<String> {
        crate::boot::sim_disabled_slim_categories(udid)
    }

    fn reset_to_clean_baseline(&mut self, udid: &str) -> ResetReport {
        crate::device_state::reset_to_clean_baseline(udid).unwrap_or_else(|err| ResetReport {
            errors: vec![format!("{err:#}")],
            ..ResetReport::default()
        })
    }

    fn sim_boot_instance_info(&mut self, udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        crate::boot::query_sim_boot_instance_info(udid)
    }
}

/// Time source and retry wait hook for bounded `--wait-secs` lease queuing.
pub trait LeaseWaitClock {
    fn now_epoch_secs(&mut self) -> u64;
    fn elapsed(&mut self) -> Duration;
    fn wait(&mut self, dur: Duration);
    /// A progress line while waiting for the boot gate or a free simulator.
    fn report_wait(&mut self, _line: &str) {}
}

/// Production [`LeaseWaitClock`] using wall-clock epoch time, monotonic elapsed duration, and
/// `Condvar::wait_timeout` sleeps.
pub struct SystemLeaseClock {
    started: Instant,
}

impl Default for SystemLeaseClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemLeaseClock {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl LeaseWaitClock for SystemLeaseClock {
    fn now_epoch_secs(&mut self) -> u64 {
        now_epoch_secs()
    }

    fn elapsed(&mut self) -> Duration {
        self.started.elapsed()
    }

    fn wait(&mut self, dur: Duration) {
        if !dur.is_zero() {
            wait_briefly(dur);
        }
    }

    fn report_wait(&mut self, line: &str) {
        eprintln!("xcloom: {line}");
    }
}

struct AnchoredLeaseClock {
    base_epoch_secs: u64,
    started: Instant,
}

impl AnchoredLeaseClock {
    fn new(base_epoch_secs: u64) -> Self {
        Self {
            base_epoch_secs,
            started: Instant::now(),
        }
    }
}

impl LeaseWaitClock for AnchoredLeaseClock {
    fn now_epoch_secs(&mut self) -> u64 {
        self.base_epoch_secs
            .saturating_add(self.started.elapsed().as_secs())
    }

    fn elapsed(&mut self) -> Duration {
        self.started.elapsed()
    }

    fn wait(&mut self, dur: Duration) {
        if !dur.is_zero() {
            wait_briefly(dur);
        }
    }

    fn report_wait(&mut self, line: &str) {
        eprintln!("xcloom: {line}");
    }
}

/// What to lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRequest {
    /// `any` / `iphone` / `iphone-pro` / `iphone-duo` / `ipad` / empty, an exact UDID or name,
    /// or a name / device-type / platform substring.
    pub device_query: String,
    /// Optional runtime filter (e.g. `"27.3"`, `"iOS.27.3"`, `"iOS-27-3"`, `"27"`, or `"latest"`).
    pub runtime_filter: Option<String>,
    /// Optional minimum OS version floor (e.g. `"27.0"`, `"27.3"`).
    pub min_os: Option<String>,
    /// Process whose exit ends the lease; `None` = TTL-only lease.
    pub owner_pid: Option<u32>,
    pub ttl_secs: u64,
    /// Allow leasing a device someone else already booted. XCLoom never shuts an adopted device down.
    pub adopt_booted: bool,
    /// Slim background daemons when XCLoom boots the device.
    pub slim: bool,
    /// Optional app-aware / policy-customized slimming plan used when XCLoom boots the device.
    pub slim_plan: Option<AppSlimPlan>,
    /// Seconds to wait with bounded backoff when the pool or cold-boot storm gate is busy
    /// (`0` = fail immediately without waiting).
    pub wait_secs: u64,
    /// Token of a lease the caller already holds (`--lease-token`): an active lease with this
    /// token is renewed in place instead of being treated as busy.
    pub token: Option<LeaseToken>,
}

impl LeaseRequest {
    pub fn new(device_query: &str, owner_pid: Option<u32>, ttl_secs: u64) -> Self {
        Self {
            device_query: device_query.to_string(),
            runtime_filter: None,
            min_os: None,
            owner_pid,
            ttl_secs,
            adopt_booted: false,
            slim: true,
            slim_plan: None,
            wait_secs: 0,
            token: None,
        }
    }

    /// The [`Caller`] that may renew an existing lease through this request: its token, else the
    /// requesting owner process.
    fn caller(&self) -> Option<Caller> {
        match (&self.token, self.owner_pid) {
            (Some(t), _) => Some(Caller::Token(t.clone())),
            (None, Some(pid)) if pid != 0 => Some(Caller::Pid(pid)),
            _ => None,
        }
    }
}

/// How a candidate device can be leased (lower rank = preferred).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// The caller already holds a live lease on it.
    Renew { booted_by_xcloom: bool, slim: bool },
    /// XCLoom booted it for an earlier lease that has since lapsed; still running.
    TakeOverXcloomBooted { slim: bool },
    /// Shut down: XCLoom boots it.
    Boot,
    /// Shut down under someone else's lease that [`lease_outlived_its_simulator`]: XCLoom takes
    /// the lease over and boots it. Ranked after a free device, so a request any of several
    /// devices can serve leaves another project's kept simulator alone.
    BootOverStaleLease,
    /// Booted by someone else; only with `adopt_booted`.
    Adopt,
}

impl Claim {
    fn rank(self) -> u8 {
        match self {
            Claim::Renew { .. } => 0,
            Claim::TakeOverXcloomBooted { .. } => 1,
            Claim::Boot => 2,
            Claim::BootOverStaleLease => 3,
            Claim::Adopt => 4,
        }
    }
}

pub(crate) enum Verdict {
    Ok(Claim),
    Busy,
    Foreign,
    Transitioning,
    /// Booted slim by XCLoom (the caller's own lease or a lapsed one) while the request asks
    /// for `--stock`: a booted device cannot switch to stock, so it waits for a shutdown.
    SlimOnly,
}

/// Whether an active lease someone else holds guards nothing any more, so a new lease may take
/// the device over at once instead of waiting out the TTL: a TTL-only pool lease (no owner
/// process, no guard; what `xcloom run --keep-sim` and `sim lease --ttl-only` leave behind)
/// whose simulator is `Shutdown` in a device inventory taken after the lease was last written
/// (for example shut down with `simctl` or by a reboot). A lease bound to a live process, a guard
/// lease, a device in any other state, and a lease written at or after the inventory (a boot
/// that may have finished since) are never taken.
pub(crate) fn lease_outlived_its_simulator(
    lease: &SimLease,
    device_state: &str,
    inventory_at_secs: u64,
) -> bool {
    lease.guard.is_none()
        && lease.owner_pid == 0
        && device_state.eq_ignore_ascii_case("Shutdown")
        && lease
            .heartbeat_at_epoch_secs
            .max(lease.acquired_at_epoch_secs)
            < inventory_at_secs
}

/// `inventory_at_secs`: when the device list `d` comes from was taken (before `now_secs`).
pub(crate) fn classify_device(
    d: &SimulatorDevice,
    leases: &[SimLease],
    active_boot_slots: &[ActiveBootSlot],
    req: &LeaseRequest,
    inventory_at_secs: u64,
    now_secs: u64,
) -> Verdict {
    if active_boot_slots
        .iter()
        .any(|s| s.udid.eq_ignore_ascii_case(&d.udid))
    {
        return Verdict::Transitioning;
    }
    let lease = leases.iter().find(|l| l.udid.eq_ignore_ascii_case(&d.udid));
    if lease.is_some_and(SimLease::shutdown_in_progress) {
        return Verdict::Transitioning;
    }
    // A stock request is never met by a device that runs slim.
    let slim_mismatch = |l: &SimLease| !req.slim && l.slim;
    if let Some(l) = lease
        && l.state_at(now_secs) == LeaseState::Active
    {
        // A pool request renews only its own lease: by token, or (without a token) when it
        // names the exact owner process of a record that has no token. A record with a
        // token is renewed only with that token: several agents can share one owner process
        // (one `xcloom mcp`, one agent shell), and a second agent must not get the first
        // one's device and token. An ancestor's lease is not renewed here either, because
        // renewing rewrites the owner and the caller would then release it on exit.
        let same_owner = req.caller().is_some_and(|caller| {
            let exact = match &caller {
                Caller::Token(_) => true,
                Caller::Pid(pid) => *pid == l.owner_pid && l.token.is_empty(),
            };
            exact && may_use(Some(l), &caller, now_secs) == Decision::Owner
        });
        return if same_owner && slim_mismatch(l) {
            Verdict::SlimOnly
        } else if same_owner {
            Verdict::Ok(Claim::Renew {
                booted_by_xcloom: l.booted_by_xcloom,
                slim: l.slim,
            })
        } else if lease_outlived_its_simulator(l, &d.state, inventory_at_secs) {
            Verdict::Ok(Claim::BootOverStaleLease)
        } else {
            Verdict::Busy
        };
    }
    if d.state.eq_ignore_ascii_case("Booted") {
        if let Some(l) = lease.filter(|l| l.booted_by_xcloom) {
            if slim_mismatch(l) {
                return Verdict::SlimOnly;
            }
            return Verdict::Ok(Claim::TakeOverXcloomBooted { slim: l.slim });
        }
        return if req.adopt_booted {
            Verdict::Ok(Claim::Adopt)
        } else {
            Verdict::Foreign
        };
    }
    if d.state.eq_ignore_ascii_case("Shutdown") {
        return Verdict::Ok(Claim::Boot);
    }
    Verdict::Transitioning
}

/// Returns `true` when `name` matches Apple's standard default simulator naming (`iPhone ...`,
/// `iPad ...`, `Apple Watch ...`, `Apple TV ...`, `Apple Vision ...`) rather than a custom-created
/// or project-specific simulator (e.g. `"Halves Verify 17 Pro"`, `"xcloom-matrix-sim 18 Pro"`).
pub(crate) fn is_standard_apple_sim_name(name: &str) -> bool {
    let t = name.trim();
    t.starts_with("iPhone")
        || t.starts_with("iPad")
        || t.starts_with("Apple Watch")
        || t.starts_with("Apple TV")
        || t.starts_with("Apple Vision")
}

/// Returns a preference score for generic iPhone queries (`"iPhone"`, `"any"`, `"iphone-pro"`)
/// among standard Apple iPhones on the same iOS runtime: newer model generation first, then
/// flagship Pro > Pro Max > standard/Air > `e`/SE/mini.
fn generic_iphone_model_priority(name: &str) -> (u32, u8) {
    let low = name.trim().to_ascii_lowercase();
    let gen_num = low
        .split(|c: char| !c.is_ascii_digit())
        .find_map(|tok| tok.parse::<u32>().ok())
        .unwrap_or(0);
    let tier = if low.contains("pro") && !low.contains("max") {
        4
    } else if low.contains("pro max") {
        3
    } else if low.contains("air") {
        2
    } else if low.contains("se") || low.contains("mini") || low.ends_with('e') {
        0
    } else {
        1
    };
    (gen_num, tier)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenericFamilyQuery {
    Iphone,
    IphonePro,
    IphoneProMax,
    IphoneAir,
    IphoneSe,
    IphoneDuo,
    Ipad,
    IpadMini,
    IpadPro,
    IpadAir,
}

fn parse_generic_family_query(query: &str) -> Option<GenericFamilyQuery> {
    match query.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "" | "any" | "iphone" => Some(GenericFamilyQuery::Iphone),
        "iphone-pro" | "iphone pro" | "pro" => Some(GenericFamilyQuery::IphonePro),
        "iphone-pro-max" | "iphone pro max" | "pro-max" | "promax" => {
            Some(GenericFamilyQuery::IphoneProMax)
        }
        "iphone-air" | "iphone air" | "air" => Some(GenericFamilyQuery::IphoneAir),
        "iphone-se" | "iphone se" | "se" | "compact" | "compact-se" => {
            Some(GenericFamilyQuery::IphoneSe)
        }
        "iphone-duo" | "iphone duo" | "duo" => Some(GenericFamilyQuery::IphoneDuo),
        "ipad" => Some(GenericFamilyQuery::Ipad),
        "ipad-mini" | "ipad mini" => Some(GenericFamilyQuery::IpadMini),
        "ipad-pro" | "ipad pro" => Some(GenericFamilyQuery::IpadPro),
        "ipad-air" | "ipad air" => Some(GenericFamilyQuery::IpadAir),
        _ => None,
    }
}

fn is_generic_family_query(query: &str) -> bool {
    parse_generic_family_query(query).is_some()
}

fn runtime_matches_filter(
    device_runtime: &str,
    filter_raw: &str,
    latest_ver: Option<xcloom_core::toolchain::SemanticVersion>,
) -> bool {
    let trimmed = filter_raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.eq_ignore_ascii_case("latest") {
        return latest_ver.is_none_or(|max_v| runtime_sort_version(device_runtime) == max_v);
    }
    let norm_dev = normalize_simctl_runtime_key(device_runtime).to_ascii_lowercase();
    let norm_flt = normalize_simctl_runtime_key(trimmed).to_ascii_lowercase();
    if norm_dev == norm_flt || norm_dev.starts_with(&format!("{norm_flt}.")) {
        return true;
    }
    // Match version-only filter such as `"27.3"` or `"27"` against `"ios.27.3"` or `"ios.27.2.iphone19.4"`.
    if let Some(idx) = norm_dev.find(|c: char| c.is_ascii_digit()) {
        let ver_tail = &norm_dev[idx..];
        if ver_tail == norm_flt || ver_tail.starts_with(&format!("{norm_flt}.")) {
            return true;
        }
    }
    false
}

fn has_word_boundary_match(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let hay_low = haystack.to_ascii_lowercase();
    let bytes = hay_low.as_bytes();
    let nlen = needle_lower.len();
    let mut start = 0usize;
    while let Some(pos) = hay_low[start..].find(needle_lower) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_idx = abs + nlen;
        let right_ok = right_idx == bytes.len() || !bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

pub(crate) fn query_tiers<'a>(
    devs: &'a [SimulatorDevice],
    query: &str,
) -> Vec<Vec<&'a SimulatorDevice>> {
    let q = query.trim();
    let q_low = q.to_ascii_lowercase();
    let generic_family = parse_generic_family_query(q);
    let mut tiers = Vec::new();

    // Always evaluate exact case-insensitive UDID/name matches FIRST (ahead of generic family
    // expansion for `"iPad"` / `"iPhone Duo"` too). For non-generic device queries like
    // `"iPhone 18 Pro"`, if any exact match exists never fall back to longer sibling models.
    let exact: Vec<&SimulatorDevice> = if q.is_empty() {
        Vec::new()
    } else {
        devs.iter()
            .filter(|d| d.udid.eq_ignore_ascii_case(q) || d.name.eq_ignore_ascii_case(q))
            .collect()
    };
    if !exact.is_empty() {
        if generic_family.is_none() {
            return vec![exact];
        }
        tiers.push(exact);
    }

    match generic_family {
        Some(GenericFamilyQuery::Iphone) => {
            // Prefer non-foldable standard iPhones first so generic queries never pick a foldable
            // iPhone Duo unless explicitly asked or no standard iPhone is available.
            tiers.push(
                devs.iter()
                    .filter(|d| d.name.starts_with("iPhone") && !d.is_iphone_duo())
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPhone")
                            || d.device_type_id.to_ascii_lowercase().contains("iphone")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphonePro) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let low = d.name.to_ascii_lowercase();
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && low.contains("pro")
                            && !low.contains("max")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && d.name.to_ascii_lowercase().contains("pro")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("iphone") && dt.contains("pro")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneProMax) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let low = d.name.to_ascii_lowercase();
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && low.contains("pro max")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("iphone") && dt.contains("pro-max")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneAir) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPhone")
                            && !d.is_iphone_duo()
                            && d.name.to_ascii_lowercase().contains("air")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("iphone") && dt.contains("air")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneSe) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        crate::is_compact_device_type(&d.device_type_id)
                            || d.name.to_ascii_lowercase().contains("iphone se")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IphoneDuo) => {
            tiers.push(devs.iter().filter(|d| d.is_iphone_duo()).collect());
        }
        Some(GenericFamilyQuery::Ipad) => {
            tiers.push(devs.iter().filter(|d| d.name.starts_with("iPad")).collect());
            tiers.push(
                devs.iter()
                    .filter(|d| d.device_type_id.to_ascii_lowercase().contains("ipad"))
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IpadMini) => {
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        d.name.starts_with("iPad") && d.name.to_ascii_lowercase().contains("mini")
                    })
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| {
                        let dt = d.device_type_id.to_ascii_lowercase();
                        dt.contains("ipad") && dt.contains("mini")
                    })
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IpadPro) => {
            tiers.push(
                devs.iter()
                    .filter(|d| d.name.to_ascii_lowercase().starts_with("ipad pro"))
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| d.device_type_id.to_ascii_lowercase().contains("ipad-pro"))
                    .collect(),
            );
        }
        Some(GenericFamilyQuery::IpadAir) => {
            tiers.push(
                devs.iter()
                    .filter(|d| d.name.to_ascii_lowercase().starts_with("ipad air"))
                    .collect(),
            );
            tiers.push(
                devs.iter()
                    .filter(|d| d.device_type_id.to_ascii_lowercase().contains("ipad-air"))
                    .collect(),
            );
        }
        None => {}
    }

    if !q_low.is_empty() {
        if generic_family.is_none() {
            let boundary: Vec<&SimulatorDevice> = devs
                .iter()
                .filter(|d| {
                    let name_low = d.name.to_ascii_lowercase();
                    name_low.starts_with(&q_low) || has_word_boundary_match(&d.name, &q_low)
                })
                .collect();
            if !boundary.is_empty() {
                tiers.push(boundary);
            }
        }
        tiers.push(
            devs.iter()
                .filter(|d| {
                    d.name.to_ascii_lowercase().contains(&q_low)
                        || d.device_type_id.to_ascii_lowercase().contains(&q_low)
                        || d.platform_family.to_string().to_ascii_lowercase() == q_low
                })
                .collect(),
        );
    }
    tiers
}

/// Rank available `Shutdown` simulators matching `device_query` (family alias such as `iphone-se`,
/// `iphone-pro`, `iphone-duo`, `ipad`, exact name, exact UDID, or substring), filtered by optional
/// `--runtime` and `--min-os` constraints. Reuses the exact same matching & priority rules as
/// `xcloom sim lease`.
pub fn select_shutdown_candidates_for_query(
    devs: &[SimulatorDevice],
    device_query: &str,
    runtime_filter: Option<&str>,
    min_os: Option<&str>,
) -> Result<Vec<SimulatorDevice>> {
    let min_os_ver = match min_os.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            xcloom_core::toolchain::SemanticVersion::parse(raw).map_err(|_| {
                anyhow::anyhow!("invalid --min-os version '{raw}' (expected e.g. 27.0 or 27.3)")
            })?,
        ),
        None => None,
    };
    let rt_filter = runtime_filter.map(str::trim).filter(|s| !s.is_empty());
    let query = device_query.trim();
    let generic_query = is_generic_family_query(query);

    let exact_in_all: Vec<SimulatorDevice> = if !generic_query && !query.is_empty() {
        devs.iter()
            .filter(|d| d.udid.eq_ignore_ascii_case(query) || d.name.eq_ignore_ascii_case(query))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let candidate_pool: &[SimulatorDevice] = if !exact_in_all.is_empty() {
        &exact_in_all
    } else {
        devs
    };

    let pre_filtered: Vec<SimulatorDevice> = if rt_filter.is_some() || min_os_ver.is_some() {
        let min_filtered: Vec<&SimulatorDevice> = candidate_pool
            .iter()
            .filter(|d| min_os_ver.is_none_or(|min_v| runtime_sort_version(&d.runtime) >= min_v))
            .collect();
        let latest_ver = rt_filter
            .filter(|f| f.eq_ignore_ascii_case("latest"))
            .and_then(|_| {
                let owned: Vec<SimulatorDevice> = min_filtered.iter().copied().cloned().collect();
                query_tiers(&owned, query)
                    .into_iter()
                    .flatten()
                    .map(|d| runtime_sort_version(&d.runtime))
                    .max()
            });
        min_filtered
            .into_iter()
            .filter(|d| rt_filter.is_none_or(|f| runtime_matches_filter(&d.runtime, f, latest_ver)))
            .cloned()
            .collect()
    } else {
        candidate_pool.to_vec()
    };

    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for tier in query_tiers(&pre_filtered, query) {
        let mut shutdown_tier: Vec<&SimulatorDevice> = tier
            .into_iter()
            .filter(|d| {
                d.state.eq_ignore_ascii_case("Shutdown")
                    && !d.name.to_ascii_lowercase().contains("(temporary)")
                    && (!generic_query || is_standard_apple_sim_name(&d.name))
            })
            .collect();
        shutdown_tier.sort_by_key(|d| {
            (
                !is_standard_apple_sim_name(&d.name),
                std::cmp::Reverse(runtime_sort_version(&d.runtime)),
                if generic_query { 0usize } else { d.name.len() },
                std::cmp::Reverse(if generic_query {
                    generic_iphone_model_priority(&d.name)
                } else {
                    (0, 0)
                }),
                d.name.clone(),
                d.udid.clone(),
            )
        });
        for d in shutdown_tier {
            if seen.insert(d.udid.to_ascii_uppercase()) {
                out.push(d.clone());
            }
        }
    }
    Ok(out)
}

enum SelectError {
    AllBusy {
        message: String,
        matching_udids: Vec<String>,
    },
    Fatal(anyhow::Error),
}

fn select_device_for_lease_with_slots(
    devs: &[SimulatorDevice],
    leases: &[SimLease],
    active_boot_slots: &[ActiveBootSlot],
    req: &LeaseRequest,
    inventory_at_secs: u64,
    now_secs: u64,
) -> std::result::Result<(SimulatorDevice, Claim), SelectError> {
    let min_os_ver = match req
        .min_os
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match xcloom_core::toolchain::SemanticVersion::parse(raw) {
            Ok(v) => Some(v),
            Err(_) => {
                return Err(SelectError::Fatal(anyhow::anyhow!(
                    "invalid --min-os version '{raw}' (expected e.g. 27.0 or 27.3)"
                )));
            }
        },
        None => None,
    };

    let rt_filter = req
        .runtime_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let generic_query = is_generic_family_query(&req.device_query);
    let q_trimmed = req.device_query.trim();

    // Check exact UDID/name match against the UNFILTERED device list FIRST for specific model
    // queries (e.g. `"iPhone 18 Pro"`): if that exact model exists on iOS 26.2 while the caller
    // asked for `--runtime 27.3`, fail clearly rather than silently leasing `"iPhone 18 Pro Max"`.
    let exact_in_all: Vec<SimulatorDevice> = if !generic_query && !q_trimmed.is_empty() {
        devs.iter()
            .filter(|d| {
                d.udid.eq_ignore_ascii_case(q_trimmed) || d.name.eq_ignore_ascii_case(q_trimmed)
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let candidate_pool: &[SimulatorDevice] = if !exact_in_all.is_empty() {
        &exact_in_all
    } else {
        devs
    };

    // Pre-filter by `--min-os` and `--runtime` when requested.
    let pre_filtered: Vec<SimulatorDevice> = if rt_filter.is_some() || min_os_ver.is_some() {
        let min_filtered: Vec<&SimulatorDevice> = candidate_pool
            .iter()
            .filter(|d| min_os_ver.is_none_or(|min_v| runtime_sort_version(&d.runtime) >= min_v))
            .collect();
        let latest_ver = rt_filter
            .filter(|f| f.eq_ignore_ascii_case("latest"))
            .and_then(|_| {
                let owned: Vec<SimulatorDevice> = min_filtered.iter().copied().cloned().collect();
                query_tiers(&owned, &req.device_query)
                    .into_iter()
                    .flatten()
                    .map(|d| runtime_sort_version(&d.runtime))
                    .max()
            });
        let matched: Vec<SimulatorDevice> = min_filtered
            .into_iter()
            .filter(|d| rt_filter.is_none_or(|f| runtime_matches_filter(&d.runtime, f, latest_ver)))
            .cloned()
            .collect();
        if matched.is_empty() {
            let mut runtimes: Vec<String> =
                candidate_pool.iter().map(|d| d.runtime.clone()).collect();
            runtimes.sort();
            runtimes.dedup();
            let constraint = match (rt_filter, req.min_os.as_deref()) {
                (Some(r), Some(m)) => format!("--runtime {r} and --min-os {m}"),
                (Some(r), None) => format!("--runtime {r}"),
                (None, Some(m)) => format!("--min-os {m}"),
                (None, None) => String::new(),
            };
            if !exact_in_all.is_empty() {
                return Err(SelectError::Fatal(anyhow::anyhow!(
                    "simulator '{}' is not available for {} (installed runtimes for '{}': {})",
                    req.device_query,
                    constraint,
                    req.device_query,
                    runtimes.join(", ")
                )));
            }
            return Err(SelectError::Fatal(anyhow::anyhow!(
                "no simulator matching '{}' satisfies {} (installed runtimes: {})",
                req.device_query,
                constraint,
                if runtimes.is_empty() {
                    "none".to_string()
                } else {
                    runtimes.join(", ")
                }
            )));
        }
        matched
    } else {
        candidate_pool.to_vec()
    };

    let mut foreign = Vec::new();
    let mut busy = 0usize;
    let mut busy_udids: Vec<String> = Vec::new();
    let mut slim_only: Vec<String> = Vec::new();
    for tier in query_tiers(&pre_filtered, &req.device_query) {
        let mut best: Option<(&SimulatorDevice, Claim)> = None;
        for d in tier {
            match classify_device(
                d,
                leases,
                active_boot_slots,
                req,
                inventory_at_secs,
                now_secs,
            ) {
                Verdict::Ok(c) => {
                    let cand_key = (
                        c.rank(),
                        !is_standard_apple_sim_name(&d.name),
                        std::cmp::Reverse(runtime_sort_version(&d.runtime)),
                        if generic_query { 0usize } else { d.name.len() },
                        std::cmp::Reverse(if generic_query {
                            generic_iphone_model_priority(&d.name)
                        } else {
                            (0, 0)
                        }),
                    );
                    let replace = match best {
                        None => true,
                        Some((bd, bc)) => {
                            let best_key = (
                                bc.rank(),
                                !is_standard_apple_sim_name(&bd.name),
                                std::cmp::Reverse(runtime_sort_version(&bd.runtime)),
                                if generic_query { 0usize } else { bd.name.len() },
                                std::cmp::Reverse(if generic_query {
                                    generic_iphone_model_priority(&bd.name)
                                } else {
                                    (0, 0)
                                }),
                            );
                            cand_key < best_key
                        }
                    };
                    if replace {
                        best = Some((d, c));
                    }
                }
                Verdict::Foreign => foreign.push(format!("{} ({})", d.name, d.udid)),
                Verdict::SlimOnly => {
                    slim_only.push(d.udid.clone());
                    busy += 1;
                    if !busy_udids.iter().any(|u| u.eq_ignore_ascii_case(&d.udid)) {
                        busy_udids.push(d.udid.clone());
                    }
                }
                Verdict::Busy | Verdict::Transitioning => {
                    busy += 1;
                    if !busy_udids.iter().any(|u| u.eq_ignore_ascii_case(&d.udid)) {
                        busy_udids.push(d.udid.clone());
                    }
                }
            }
        }
        if let Some((d, c)) = best {
            return Ok((d.clone(), c));
        }
    }
    foreign.sort();
    foreign.dedup();
    if !foreign.is_empty() && busy == 0 {
        return Err(SelectError::Fatal(anyhow::anyhow!(
            "no simulator matching '{}' is free: {} already booted outside XCLoom leases (another project may be using it). \
             Pass `--adopt` to share a booted device (XCLoom will never shut an adopted device down), or create/choose a shut-down simulator",
            req.device_query,
            foreign.join(", ")
        )));
    }
    let mut msg = format!(
        "no unleased simulator matching '{}' available ({busy} matching device(s) leased or booting; check `xcloom sim lease --list`)",
        req.device_query
    );
    if !slim_only.is_empty() {
        msg.push_str(&format!(
            "; {} booted slim and cannot serve a --stock lease until shut down (`xcloom sim lease --release <udid>`)",
            slim_only.join(", ")
        ));
    }
    if busy > 0 {
        Err(SelectError::AllBusy {
            message: msg,
            matching_udids: busy_udids,
        })
    } else {
        Err(SelectError::Fatal(anyhow::anyhow!(msg)))
    }
}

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

fn is_raced_already_booted_error(err: &anyhow::Error) -> bool {
    let low = format!("{err:#}").to_ascii_lowercase();
    low.contains("was already booted")
        || low.contains("already booted")
        || low.contains("refusing to adopt or shut it down")
        || low.contains("current state: booted")
}

enum LeaseAttemptError {
    Retryable(String),
    Fatal(anyhow::Error),
}

enum ReservedLeaseStep {
    Committed {
        lease: Box<SimLease>,
        lease_path: PathBuf,
    },
    NeedBoot(Box<PendingBootReservation>),
}

struct PendingBootReservation {
    chosen: SimulatorDevice,
    boot_guard: BootSlotGuard,
    boot_lock: SimLeaseFileLock,
    provisional_lease: SimLease,
    provisional_path: PathBuf,
    matched_by: Option<&'static str>,
}

/// A fresh lease record for `dev` owned by `owner_pid` (`0` = TTL-only) for `ttl` seconds.
fn new_lease_record(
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

fn format_lease_wait_diagnostics(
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

fn try_lease_once(
    host: &mut dyn SimHost,
    dir: &Path,
    req: &LeaseRequest,
    budget: SimPoolBudget,
    clock: &mut dyn LeaseWaitClock,
) -> std::result::Result<(SimLease, bool), LeaseAttemptError> {
    let ttl = req.ttl_secs.max(5);
    let deadline = Duration::from_secs(req.wait_secs);

    // Snapshot CoreSimulator device inventory OUTSIDE `.boot-gate.lock` so a slow/wedged
    // `xcrun simctl list` can never stall other lease/reap/renew callers indefinitely. Its time
    // bounds which leases it can prove stale (see `lease_outlived_its_simulator`).
    let inventory_at_secs = clock.now_epoch_secs();
    let devs = host.list_devices().map_err(LeaseAttemptError::Fatal)?;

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
                // mid-boot `SIGKILL` leaves a tracked `booted_by_xcloom: true` record that the
                // reaper can shut down instead of leaking an untracked foreign simulator.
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
            let PendingBootReservation {
                chosen,
                boot_guard,
                boot_lock,
                provisional_lease,
                provisional_path,
                matched_by,
            } = *pending;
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
                            expired_prov.expires_at_epoch_secs =
                                expired_prov.acquired_at_epoch_secs;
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
            let commit_now = clock.now_epoch_secs();
            let mut lease = new_lease_record(
                &chosen,
                req.owner_pid.unwrap_or(0),
                commit_now,
                ttl,
                provisional_lease.token.clone(),
            );
            lease.booted_by_xcloom = true;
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
            (lease, lease_path)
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
        shutdown_outside_gate(gate, dir, &p, &lease, now_secs, |u| host.shutdown(u))?;
        out.released = true;
        out.shut_down = true;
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
