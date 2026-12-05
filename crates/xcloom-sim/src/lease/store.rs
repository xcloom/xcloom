//! The one simulator lease store: `~/.cache/xcloom/sim-leases` (or `XCLOOM_SIM_LEASE_DIR`).
//!
//! Layout:
//! - `<UDID>.json`: the lease record ([`SimLease`]) for every kind of lease (`sim lease`,
//!   `xcloom test`, `run`, `capture`, and the RAII [`super::SimLeaseGuard`] used by `matrix`,
//!   `diff-ui`, `smoke` and the daemon's `EnsureLease`).
//! - `<UDID>.lock`: per-UDID `flock`, held only while a simulator is being booted for a lease
//!   (and, for guard leases, by the parent-death watchdog that shuts the device down).
//! - `.boot-gate.lock` and `.boot-slot.<id>.json`: pool admission and the cold-boot gate.
//!
//! Older releases kept guard leases in a second directory (`~/.cache/xcloom/sim-lease`, files
//! `<UDID>.state.json`). Readers merge those records in so an existing lease is never mistaken
//! for a free device; mutating entry points move them into this store under `.boot-gate.lock`.

use super::{
    ensure_secure_lease_dir, resolve_cache_lease_dir, validate_lease_udid,
    write_atomic_regular_file, GuardedLease, LeaseToken, SimLease, SimLeaseStatePhase,
    SimLeaseView, LEASE_RECORD_SCHEMA,
};
use crate::boot::SimPlatformFamily;
use crate::udid::sanitize_lease_filename as sanitize_udid_filename;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

const LEGACY_GUARD_SUBDIR: &str = "sim-lease";
const LEGACY_GUARD_SUFFIX: &str = ".state.json";

/// Directory of the lease store (`~/.cache/xcloom/sim-leases`, or `XCLOOM_SIM_LEASE_DIR`).
pub fn lease_dir() -> PathBuf {
    resolve_cache_lease_dir("sim-leases")
}

/// Same directory as [`lease_dir`]; kept for callers that hold a guard lease and pass the
/// directory explicitly. Per-UDID boot locks live next to the lease records.
pub fn sim_lease_lock_dir() -> PathBuf {
    lease_dir()
}

/// Directories that may still hold `<UDID>.state.json` guard records written by older releases:
/// the store itself (tests and `XCLOOM_SIM_LEASE_DIR` pointed both stores at one directory), plus
/// `~/.cache/xcloom/sim-lease` when `dir` is the default store.
pub(crate) fn legacy_guard_dirs_for(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    if dir == lease_dir() {
        let legacy = resolve_cache_lease_dir(LEGACY_GUARD_SUBDIR);
        if legacy != dir {
            out.push(legacy);
        }
    }
    out
}

/// `<UDID>.json` lease record names; skips dotfiles, boot slots and legacy `.state.json` files.
pub(crate) fn is_lease_record_filename(fname: &str) -> bool {
    !fname.starts_with('.') && fname.ends_with(".json") && !fname.ends_with(LEGACY_GUARD_SUFFIX)
}

pub(crate) fn lease_file_path(dir: &Path, udid: &str) -> Result<PathBuf> {
    Ok(dir.join(sanitize_udid_filename(udid)?))
}

pub fn write_lease_atomic(dir: &Path, lease: &SimLease) -> Result<PathBuf> {
    let dst = lease_file_path(dir, &lease.udid)?;
    let payload = serde_json::to_vec_pretty(lease)?;
    write_atomic_regular_file(&dst, &payload)?;
    Ok(dst)
}

pub(crate) fn read_lease_file(path: &Path) -> Option<SimLease> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<SimLease>(&raw).ok())
}

/// Remove `path` only if it still holds the lease identified by `token`.
pub(crate) fn remove_lease_if_token(path: &Path, token: &LeaseToken) -> bool {
    match read_lease_file(path) {
        Some(cur) if !token.is_empty() && cur.token == *token => fs::remove_file(path).is_ok(),
        _ => false,
    }
}

/// Remove corrupt/truncated regular lease records in `dir` without ever issuing shutdowns.
/// Called only during mutating lease acquisition under `.boot-gate.lock`.
pub(crate) fn remove_corrupt_lease_files_in_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_lease_record_filename(fname) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if let Ok(raw) = fs::read(&p)
            && serde_json::from_slice::<SimLease>(&raw).is_err()
        {
            let _ = fs::remove_file(&p);
        }
    }
    Ok(())
}

fn read_store_records(dir: &Path) -> Result<Vec<SimLease>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_lease_record_filename(fname) {
            continue;
        }
        if let Some(lease) = read_lease_file(&p) {
            out.push(lease);
        }
    }
    Ok(out)
}

/// Read every valid lease record in `dir`, including guard records an older release left in the
/// legacy directory (read-only: never reaps, migrates, deletes, or shuts anything down).
pub fn list_leases_in_dir(dir: &Path) -> Result<Vec<SimLease>> {
    let mut out = read_store_records(dir)?;
    for legacy_dir in legacy_guard_dirs_for(dir) {
        for (_, lease) in read_legacy_guard_records(&legacy_dir) {
            if !out.iter().any(|l| l.udid.eq_ignore_ascii_case(&lease.udid)) {
                out.push(lease);
            }
        }
    }
    out.sort_by(|a, b| a.udid.cmp(&b.udid));
    Ok(out)
}

/// Read-only listing of lease records with their computed state. Tokens are left out: a listing
/// must never hand out the proof of ownership.
pub fn list_lease_views_in_dir(dir: &Path, now_secs: u64) -> Result<Vec<SimLeaseView>> {
    Ok(list_leases_in_dir(dir)?
        .into_iter()
        .map(|mut lease| {
            let state = lease.state_at(now_secs);
            lease.token = LeaseToken::default();
            SimLeaseView { lease, state }
        })
        .collect())
}

/// Read-only listing of the lease store (no reaping, no `simctl shutdown`).
pub fn list_active_leases() -> Result<Vec<SimLease>> {
    list_leases_in_dir(&lease_dir())
}

/// Read-only listing with computed lease state (`active` / `expired` / `owner-exited`).
pub fn list_lease_views() -> Result<Vec<SimLeaseView>> {
    list_lease_views_in_dir(&lease_dir(), super::now_epoch_secs())
}

/// Read the current lease record for `udid` in `dir` without mutating or acquiring locks.
pub fn read_lease_for_udid_in_dir(dir: &Path, udid: &str) -> Result<Option<SimLease>> {
    if dir.exists()
        && let Some(lease) = read_lease_file(&lease_file_path(dir, udid)?)
    {
        return Ok(Some(lease));
    }
    for legacy_dir in legacy_guard_dirs_for(dir) {
        if let Some((_, lease)) = read_legacy_guard_records(&legacy_dir)
            .into_iter()
            .find(|(_, l)| l.udid.eq_ignore_ascii_case(udid.trim()))
        {
            return Ok(Some(lease));
        }
    }
    Ok(None)
}

/// Read the current lease record for `udid` from the default lease store.
pub fn read_lease_for_udid(udid: &str) -> Result<Option<SimLease>> {
    read_lease_for_udid_in_dir(&lease_dir(), udid)
}

/// Guard record layout written by releases before the stores were merged.
#[derive(Debug, Deserialize)]
struct LegacyGuardState {
    pid: u32,
    lease_id: String,
    udid: String,
    phase: SimLeaseStatePhase,
    lease_started_at_unix_sec: u64,
    #[serde(default)]
    boot_cmd_pid: Option<u32>,
    #[serde(default)]
    boot_cmd_start_time: Option<(u64, u64)>,
    #[serde(default)]
    boot_token: Option<String>,
    #[serde(default)]
    owner_start_time: Option<(u64, u64)>,
    #[serde(default)]
    watchdog_pid: Option<u32>,
    #[serde(default)]
    watchdog_start_time: Option<(u64, u64)>,
}

impl LegacyGuardState {
    fn into_lease(self, udid: String) -> SimLease {
        SimLease {
            udid,
            platform_family: SimPlatformFamily::Ios,
            owner_pid: self.pid,
            owner_start_time: self.owner_start_time,
            acquired_at_epoch_secs: self.lease_started_at_unix_sec,
            heartbeat_at_epoch_secs: self.lease_started_at_unix_sec,
            expires_at_epoch_secs: self.lease_started_at_unix_sec,
            booted_by_xcloom: true,
            slim: true,
            schema: LEASE_RECORD_SCHEMA,
            token: LeaseToken::parse(&self.lease_id).unwrap_or_default(),
            boot_token: self.boot_token,
            guard: Some(GuardedLease {
                phase: self.phase,
                lease_started_at_unix_sec: self.lease_started_at_unix_sec,
                boot_cmd_pid: self.boot_cmd_pid,
                boot_cmd_start_time: self.boot_cmd_start_time,
                watchdog_pid: self.watchdog_pid,
                watchdog_start_time: self.watchdog_start_time,
            }),
            ..SimLease::default()
        }
    }
}

/// Valid `<UDID>.state.json` guard records in `legacy_dir` (regular files only, file name and
/// record UDID must agree), converted to [`SimLease`] records.
fn read_legacy_guard_records(legacy_dir: &Path) -> Vec<(PathBuf, SimLease)> {
    let Ok(entries) = fs::read_dir(legacy_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(stem) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|f| f.strip_suffix(LEGACY_GUARD_SUFFIX))
        else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(rec) = fs::read(&path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<LegacyGuardState>(&raw).ok())
        else {
            continue;
        };
        let Ok(udid) = validate_lease_udid(&rec.udid) else {
            continue;
        };
        if !stem.eq_ignore_ascii_case(&udid) || rec.phase == SimLeaseStatePhase::Released {
            continue;
        }
        out.push((path, rec.into_lease(udid)));
    }
    out
}

/// Move legacy guard records into `dir`. The caller must hold `dir`'s `.boot-gate.lock`.
/// A legacy record whose UDID already has a record in the store is left where it is (and stays
/// visible to readers through [`list_leases_in_dir`]).
pub(crate) fn migrate_legacy_guard_records_locked(dir: &Path) -> usize {
    let mut moved = 0usize;
    for legacy_dir in legacy_guard_dirs_for(dir) {
        for (path, lease) in read_legacy_guard_records(&legacy_dir) {
            let Ok(dst) = lease_file_path(dir, &lease.udid) else {
                continue;
            };
            if read_lease_file(&dst).is_some() {
                eprintln!(
                    "xcloom sim-lease: legacy_record_kept path={} reason=store_has_record udid={}",
                    path.display(),
                    lease.udid
                );
                continue;
            }
            if write_lease_atomic(dir, &lease).is_ok() && fs::remove_file(&path).is_ok() {
                moved += 1;
            }
        }
    }
    moved
}

/// Exclusive non-blocking per-UDID `flock(LOCK_EX | LOCK_NB)` on `<dir>/<UDID>.lock` (`0600`,
/// `O_NOFOLLOW | O_CLOEXEC`): the boot mutex for one simulator.
#[derive(Debug)]
pub struct SimLeaseFileLock {
    file: fs::File,
    path: PathBuf,
}

#[derive(Debug)]
pub enum SimLeaseLockAttempt {
    Acquired(SimLeaseFileLock),
    Busy,
}

impl SimLeaseFileLock {
    pub fn try_acquire_in_dir(dir: &Path, udid: &str) -> Result<SimLeaseLockAttempt> {
        let canonical_udid = validate_lease_udid(udid)?;
        Self::try_acquire_named(dir, &canonical_udid)
    }

    /// Like [`Self::try_acquire_in_dir`] for pool device keys, which may be synthetic in tests:
    /// canonical UDIDs lock `<UDID>.lock`, anything else its sanitized file stem.
    pub(crate) fn try_acquire_key(dir: &Path, key: &str) -> Result<SimLeaseLockAttempt> {
        let name = match validate_lease_udid(key) {
            Ok(udid) => udid,
            Err(_) => sanitize_udid_filename(key)?
                .trim_end_matches(".json")
                .to_string(),
        };
        Self::try_acquire_named(dir, &name)
    }

    fn try_acquire_named(dir: &Path, name: &str) -> Result<SimLeaseLockAttempt> {
        ensure_secure_lease_dir(dir)?;
        let lock_path = dir.join(format!("{name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .with_context(|| format!("opening sim-lease lockfile {}", lock_path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("fstat sim-lease lockfile {}", lock_path.display()))?;
        if !meta.file_type().is_file() {
            bail!(
                "sim-lease lockfile '{}' is not a regular file",
                lock_path.display()
            );
        }
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Ok(SimLeaseLockAttempt::Busy);
            }
            return Err(err)
                .with_context(|| format!("flock(LOCK_EX|LOCK_NB) on {}", lock_path.display()));
        }
        Ok(SimLeaseLockAttempt::Acquired(Self {
            file,
            path: lock_path,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SimLeaseFileLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
