//! Cross-process `.boot-gate.lock` coordination and `.boot-slot.<id>.json` cold-boot storm gate.

use super::budget::{sim_boot_weight, ENV_MAX_CONCURRENT_BOOTS};
use super::host::{LeaseWaitClock, SystemLeaseClock};
use super::record::ActiveBootSlot;
use super::{
    ensure_secure_lease_dir, generate_lease_id, is_pid_alive, is_recorded_process_dead,
    write_atomic_regular_file,
};
use anyhow::{bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_core::process_guard::process_start_time;

pub(super) enum LeaseAttemptError {
    Retryable(String),
    Fatal(anyhow::Error),
}

const BOOT_GATE_LOCK_FILE: &str = ".boot-gate.lock";
const BOOT_SLOT_PREFIX: &str = ".boot-slot.";
const BOOT_SLOT_SUFFIX: &str = ".json";
pub(super) const WAIT_BACKOFF_INITIAL_MS: u64 = 50;
pub(super) const WAIT_BACKOFF_MAX_MS: u64 = 1000;
/// Shortest wait for `.boot-gate.lock`. The lock only guards lease bookkeeping, but a holder can
/// keep it for a `simctl shutdown` on a loaded host, so a caller waits for it even with
/// `wait_secs = 0` instead of failing on the first try.
pub const BOOT_GATE_LOCK_MIN_WAIT_SECS: u64 = 120;
/// How often a caller waiting for the boot gate or a simulator prints a progress line.
pub(super) const WAIT_PROGRESS_EVERY: Duration = Duration::from_secs(10);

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

    /// Non-blocking single attempt to acquire `.boot-gate.lock` (returns `Ok(None)` if busy).
    pub(crate) fn try_acquire(dir: &Path) -> Result<Option<Self>> {
        let (file, lock_path) = Self::open_lock_file(dir)?;
        if Self::try_lock_nonblocking(&file, &lock_path)? {
            Ok(Some(Self::locked(file)))
        } else {
            Ok(None)
        }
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
    pub(super) fn acquire_with_deadline(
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

pub(super) fn check_boot_storm_capacity(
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
