//! Where XCLoom keeps its local files, and a low free-space check for that volume.
//!
//! Two locations, resolved in one place:
//!
//! - [`cache_root`]: bulky, disposable build caches (derived data, direct-engine CAS, LLVM CAS
//!   L1, CI checkouts, SDK extracts, dependency snapshots). `XCLOOM_LOCAL_CACHE_DIR` (a hermetic
//!   override used by tests and harnesses) wins, then `XCLOOM_CACHE_DIR`, then `~/.cache/xcloom`.
//! - [`home_state_dir`]: `~/.cache/xcloom`, always on the home volume. Holds machine-wide
//!   coordination state that every xcloom process must agree on (simulator leases and boot
//!   locks), signing material, and small helper executables that the simulator or host loads.
//!   `XCLOOM_CACHE_DIR` never moves it.
//!
//! [`shared_cache_root`] and [`local_state_dir`] cover the two cases in between: the cross-project
//! global CAS follows `XCLOOM_CACHE_DIR` only, and build-number sequences and cached helper dylibs
//! follow the hermetic override only.

#[cfg(test)]
mod tests;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::config::home_dir;

/// Moves XCLoom's bulky build caches to another directory (for example a larger external volume).
pub const CACHE_DIR_ENV: &str = "XCLOOM_CACHE_DIR";
/// Hermetic override for every XCLoom cache directory (tests, benchmarks, isolated harnesses).
/// Takes precedence over [`CACHE_DIR_ENV`].
pub const LOCAL_CACHE_DIR_ENV: &str = "XCLOOM_LOCAL_CACHE_DIR";
/// Free-space threshold in GiB for the low-disk warning on the cache volume (`0` disables it).
pub const MIN_FREE_GIB_ENV: &str = "XCLOOM_MIN_FREE_GIB";
/// Default low-disk warning threshold in GiB.
pub const DEFAULT_MIN_FREE_GIB: u64 = 10;

const GIB: u64 = 1024 * 1024 * 1024;

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn absolutize(raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        std::path::absolute(&p).unwrap_or(p)
    }
}

/// `~/.cache/xcloom`: per-user state that stays on the home volume.
pub fn home_state_dir() -> PathBuf {
    home_state_dir_in(&home_dir())
}

/// [`home_state_dir`] for an explicit home directory.
pub fn home_state_dir_in(home: &Path) -> PathBuf {
    home.join(".cache").join("xcloom")
}

/// `XCLOOM_LOCAL_CACHE_DIR` when set and non-empty.
pub fn local_cache_override() -> Option<PathBuf> {
    non_empty_env(LOCAL_CACHE_DIR_ENV).map(|v| absolutize(&v))
}

/// `XCLOOM_LOCAL_CACHE_DIR`, else `XCLOOM_CACHE_DIR`, when either is set: the build-cache root
/// was moved away from `~/.cache/xcloom`.
pub fn cache_root_override() -> Option<PathBuf> {
    local_cache_override().or_else(|| non_empty_env(CACHE_DIR_ENV).map(|v| absolutize(&v)))
}

/// Pure resolver behind [`cache_root`].
pub fn cache_root_from_inputs(
    local_override: Option<&str>,
    cache_dir: Option<&str>,
    home: &Path,
) -> PathBuf {
    let pick = |v: Option<&str>| v.map(str::trim).filter(|s| !s.is_empty()).map(absolutize);
    pick(local_override)
        .or_else(|| pick(cache_dir))
        .unwrap_or_else(|| home_state_dir_in(home))
}

/// Root of XCLoom's bulky build caches: `XCLOOM_LOCAL_CACHE_DIR`, else `XCLOOM_CACHE_DIR`, else
/// `~/.cache/xcloom`.
pub fn cache_root() -> PathBuf {
    cache_root_from_inputs(
        non_empty_env(LOCAL_CACHE_DIR_ENV).as_deref(),
        non_empty_env(CACHE_DIR_ENV).as_deref(),
        &home_dir(),
    )
}

/// Root for caches shared across projects on purpose (the global direct-engine CAS):
/// `XCLOOM_CACHE_DIR`, else `~/.cache/xcloom`. Ignores the hermetic `XCLOOM_LOCAL_CACHE_DIR`,
/// whose callers disable or relocate the shared cache explicitly.
pub fn shared_cache_root() -> PathBuf {
    cache_root_from_inputs(None, non_empty_env(CACHE_DIR_ENV).as_deref(), &home_dir())
}

/// Per-user state that honors the hermetic `XCLOOM_LOCAL_CACHE_DIR` override but never follows
/// `XCLOOM_CACHE_DIR` (build-number sequences, cached helper dylibs).
pub fn local_state_dir() -> PathBuf {
    local_cache_override().unwrap_or_else(home_state_dir)
}

/// Size of the volume holding a path and the bytes an unprivileged user can still write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// `statvfs` on `path` (or its nearest existing ancestor). `None` when no ancestor exists or
/// the call fails.
pub fn volume_stats_for_path(path: &Path) -> Option<VolumeStats> {
    let probe = path.ancestors().find(|p| p.exists())?;
    let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let frsize = st.f_frsize as u64;
    #[allow(clippy::unnecessary_cast)]
    let stats = VolumeStats {
        total_bytes: (st.f_blocks as u64).saturating_mul(frsize),
        free_bytes: (st.f_bavail as u64).saturating_mul(frsize),
    };
    Some(stats)
}

/// Free bytes available to an unprivileged user on the volume holding `path` (or its nearest
/// existing ancestor). `None` when no ancestor exists or `statvfs` fails.
pub fn free_bytes_for_path(path: &Path) -> Option<u64> {
    volume_stats_for_path(path).map(|s| s.free_bytes)
}

/// Parse the warning threshold from `XCLOOM_MIN_FREE_GIB` (`None`/invalid -> default).
pub fn min_free_bytes_from_input(raw: Option<&str>) -> u64 {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|gib| (gib * GIB as f64) as u64)
        .unwrap_or(DEFAULT_MIN_FREE_GIB * GIB)
}

/// The one-line warning for `free_bytes` left on the volume holding `cache_root`, or `None` when
/// at least `min_free_bytes` are free (or the check is disabled with a zero threshold).
pub fn low_disk_space_message(
    cache_root: &Path,
    free_bytes: u64,
    min_free_bytes: u64,
) -> Option<String> {
    if min_free_bytes == 0 || free_bytes >= min_free_bytes {
        return None;
    }
    Some(format!(
        "xcloom: warning: {:.1} GiB free on the volume holding the XCLoom cache ({}), below {:.0} GiB; reclaim space with `xcloom disk prune --safe` or move caches with {CACHE_DIR_ENV}=<dir on a larger volume> ({MIN_FREE_GIB_ENV}=0 silences this)",
        free_bytes as f64 / GIB as f64,
        cache_root.display(),
        min_free_bytes as f64 / GIB as f64,
    ))
}

/// Check the volume holding [`cache_root`] once per process and print the low-disk warning to
/// stderr. Returns the message when one was printed. Called before local builds and tests write
/// derived data.
pub fn warn_if_cache_volume_low() -> Option<String> {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if WARNED.swap(true, Ordering::SeqCst) {
        return None;
    }
    let root = cache_root();
    let min_free = min_free_bytes_from_input(non_empty_env(MIN_FREE_GIB_ENV).as_deref());
    let msg = low_disk_space_message(&root, free_bytes_for_path(&root)?, min_free)?;
    eprintln!("{msg}");
    Some(msg)
}

fn collect_warm_slot_lock_paths(pool_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(pool_dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("slot-") {
            continue;
        }
        let slot_path = ent.path();
        let Ok(sm) = std::fs::symlink_metadata(&slot_path) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.file_type().is_dir() {
            continue;
        }
        let lock_path = slot_path.join("slot.lock");
        match std::fs::symlink_metadata(&lock_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            // Include regular files as well as symlinks / unexpected entries / unreadable metadata
            // so `open_warm_slot_lock_readonly` fails closed instead of silently skipping them.
            Ok(_) | Err(_) => paths.push(lock_path),
        }
    }
    paths.sort();
    paths
}

/// RAII guard holding non-blocking exclusive locks on every `slot-*/slot.lock` in a warm build
/// slot pool. Every element is a [`crate::fs_safe::LockedFile`] that explicitly unlocks on drop
/// so a concurrently `fork()`ed child cannot retain any lock across its pre-`exec()` window.
#[derive(Debug)]
pub(crate) struct WarmSlotPoolLockGuard {
    held: Vec<crate::fs_safe::LockedFile>,
}

fn open_warm_slot_lock_readonly(lock_path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NONBLOCK` prevents blocking indefinitely if an attacker or stale tool swaps a FIFO
        // into `slot.lock`; it has no effect on regular-file `flock(2)`.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = opts.open(lock_path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "warm slot lock path is not a regular file",
        ));
    }
    Ok(file)
}

/// Returns `true` if any `slot-*/slot.lock` inside a warm build slot pool directory is currently
/// held by an active build (`std::fs::File::try_lock` fails) or cannot be safely opened (e.g.
/// symlink swap / permission error).
///
/// Probes one slot lock at a time and explicitly unlocks it before dropping so read-only
/// `disk audit` never holds every slot lock in the pool simultaneously against concurrent builds.
pub(crate) fn warm_slot_pool_is_locked(pool_dir: &Path) -> bool {
    for lock_path in collect_warm_slot_lock_paths(pool_dir) {
        let f = match open_warm_slot_lock_readonly(&lock_path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        match crate::fs_safe::LockedFile::try_lock_exclusive(f) {
            Ok(Some(lock)) => drop(lock),
            Ok(None) | Err(_) => return true,
        }
    }
    false
}

/// Acquire non-blocking exclusive locks (`std::fs::File::try_lock`) on every `slot-*/slot.lock`
/// in `pool_dir` right before deleting the pool (`disk prune`). Returns `None` (explicitly
/// unlocking any already-acquired locks) if any slot became actively locked concurrently or
/// failed safety checks (e.g. symlink swap / permission error).
pub(crate) fn try_lock_warm_slot_pool(pool_dir: &Path) -> Option<WarmSlotPoolLockGuard> {
    let mut guard = WarmSlotPoolLockGuard { held: Vec::new() };
    for lock_path in collect_warm_slot_lock_paths(pool_dir) {
        let f = match open_warm_slot_lock_readonly(&lock_path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                drop(guard);
                return None;
            }
        };
        match crate::fs_safe::LockedFile::try_lock_exclusive(f) {
            Ok(Some(lock)) => guard.held.push(lock),
            Ok(None) | Err(_) => {
                drop(guard);
                return None;
            }
        }
    }
    Some(guard)
}
