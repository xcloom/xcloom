#[cfg(unix)]
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::{Condvar, Mutex};
use std::time::Duration;

/// Generic OS filesystem or subprocess action executed by [`super::ParentDeathWatchdog`] on parent death.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchdogAction {
    /// Execute an external command (`argv[0]` with `argv[1..]`) inside its own process group,
    /// bounded by `timeout_ms` (defaults to [`DEFAULT_WATCHDOG_EXEC_TIMEOUT_MS`]). If the command
    /// exits with status 0 and `remove_file_on_success` is set, remove that regular non-symlink
    /// file. On timeout, `SIGTERM` then `SIGKILL` is sent to `-child_pgid` and remaining actions
    /// continue executing.
    Exec {
        argv: Vec<String>,
        remove_file_on_success: Option<PathBuf>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    /// Write exact bytes to `path` (atomically via a sibling temp file, refusing symlinks).
    /// Callers serialize structured data (e.g. JSON) in Rust so shell escaping is never needed.
    WriteFile { path: PathBuf, content: Vec<u8> },
    /// Remove a single regular non-symlink file if it exists.
    RemoveFile { path: PathBuf },
    /// Remove all regular non-symlink files inside `dir` whose filename starts with `prefix`.
    RemoveGlob { dir: PathBuf, prefix: String },
}

/// Default per-command execution timeout for [`WatchdogAction::Exec`] (`60 s`).
pub const DEFAULT_WATCHDOG_EXEC_TIMEOUT_MS: u64 = 60_000;

/// Wire protocol version negotiated between [`super::ParentDeathWatchdog`] and the watchdog helper
/// (`--protocol 1` + `XCLOOM_WATCHDOG_PROTOCOL=1`).
pub const WATCHDOG_PROTOCOL_VERSION: u32 = 1;

/// Domain-agnostic OS process-lifecycle specification for [`super::ParentDeathWatchdog`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentDeathWatchdogSpec {
    /// Target process group ID (and PID) to signal on parent death; `0` skips process-group
    /// signaling and executes `on_death` actions only.
    pub target_pgid: u32,
    /// Ordered sequence of `(posix_signal_number, grace_duration)` steps sent to `-target_pgid`
    /// and `target_pgid` until the group exits (e.g. `[(SIGINT, 750ms), (SIGINT, 750ms),
    /// (SIGTERM, 1s), (SIGKILL, 0)]` or `[(SIGTERM, 1s), (SIGKILL, 0)]`).
    pub signal_steps: Vec<(i32, Duration)>,
    /// Optional `(marker_file, max_wait)` waited on before delivering the first signal. If the
    /// marker never appears while `target_pgid` remains alive past `max_wait`, teardown is marked
    /// unclean so `on_unclean_stop` runs.
    pub wait_for_file_before_signal: Option<(PathBuf, Duration)>,
    /// Actions ALWAYS executed sequentially after parent death and process-group teardown.
    pub on_death: Vec<WatchdogAction>,
    /// Actions executed ONLY when `wait_for_file_before_signal` timed out while `target_pgid`
    /// remained alive OR signaling escalated to `SIGTERM` (15) / `SIGKILL` (9).
    pub on_unclean_stop: Vec<WatchdogAction>,
}

/// Typed error returned when [`super::ParentDeathWatchdog::spawn_locked`] or
/// [`super::ParentDeathWatchdog::spawn_detached_for_owner`] cannot acquire its non-blocking `flock`
/// because another live process holds the lockfile.
#[derive(Debug, Clone)]
pub struct WatchdogLockBusy {
    pub path: PathBuf,
}

impl std::fmt::Display for WatchdogLockBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "watchdog lockfile {} is currently held by another process (flock busy)",
            self.path.display()
        )
    }
}

impl std::error::Error for WatchdogLockBusy {}

#[cfg(unix)]
pub(super) const WATCHDOG_SPEC_ENV: &str = "XCLOOM_PROCESS_WATCHDOG_SPEC_JSON";
#[cfg(unix)]
pub(super) const WATCHDOG_PROTOCOL_ENV: &str = "XCLOOM_WATCHDOG_PROTOCOL";
#[cfg(unix)]
pub(super) const WATCHDOG_READY_FD_ENV: &str = "XCLOOM_WATCHDOG_READY_FD";
#[cfg(unix)]
pub(super) const WATCHDOG_LOCK_FD_ENV: &str = "XCLOOM_WATCHDOG_LOCK_FD";
#[cfg(all(unix, test))]
pub(super) const WATCHDOG_POLL_MS_ENV: &str = "XCLOOM_WATCHDOG_POLL_MS";

#[cfg(unix)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WatchdogEnvelope {
    pub protocol: u32,
    pub spec: ParentDeathWatchdogSpec,
    pub watch_pid: u32,
    pub attached_pipe: bool,
    #[serde(default = "default_poll_timeout_ms")]
    pub poll_timeout_ms: u64,
}

#[cfg(unix)]
pub(super) fn default_poll_timeout_ms() -> u64 {
    250
}

#[cfg(unix)]
pub(super) fn resolve_poll_timeout_ms_from_env() -> u64 {
    #[cfg(test)]
    if let Some(ms) = std::env::var(WATCHDOG_POLL_MS_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return ms.clamp(50, 120_000);
    }
    default_poll_timeout_ms()
}

#[cfg(unix)]
pub(super) fn wait_briefly(dur: Duration) {
    let mu = Mutex::new(());
    let cv = Condvar::new();
    let g = mu.lock().unwrap_or_else(|e| e.into_inner());
    let _ = cv.wait_timeout(g, dur);
}

#[cfg(unix)]
pub(super) fn validate_remove_glob(dir: &Path, prefix: &str) -> Result<()> {
    if prefix.is_empty()
        || prefix.contains('/')
        || prefix.contains('\\')
        || prefix.contains('\0')
        || prefix.contains("..")
    {
        bail!(
            "invalid watchdog RemoveGlob prefix '{prefix}': must be a non-empty filename prefix without '/', '\\', NUL, or '..'"
        );
    }
    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing watchdog RemoveGlob on symlinked directory '{}'",
            dir.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn validate_watchdog_actions(actions: &[WatchdogAction]) -> Result<()> {
    for action in actions {
        match action {
            WatchdogAction::Exec {
                remove_file_on_success,
                ..
            } => {
                if let Some(p) = remove_file_on_success
                    && p.to_str().is_none()
                {
                    bail!("non-UTF-8 watchdog remove path");
                }
            }
            WatchdogAction::WriteFile { path, .. } => {
                if path.to_str().is_none() {
                    bail!("non-UTF-8 watchdog write path");
                }
            }
            WatchdogAction::RemoveFile { path } => {
                if path.to_str().is_none() {
                    bail!("non-UTF-8 watchdog remove file path");
                }
            }
            WatchdogAction::RemoveGlob { dir, prefix } => {
                validate_remove_glob(dir, prefix)?;
                if dir.to_str().is_none() {
                    bail!("non-UTF-8 watchdog remove glob dir");
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn validate_watchdog_spec(spec: &ParentDeathWatchdogSpec) -> Result<()> {
    if let Some((ref p, _)) = spec.wait_for_file_before_signal
        && p.to_str().is_none()
    {
        bail!("non-UTF-8 wait_for_file_before_signal path");
    }
    for &(sig, _) in &spec.signal_steps {
        if sig <= 0 || sig > 64 {
            bail!("invalid POSIX signal number {sig} in ParentDeathWatchdogSpec");
        }
    }
    validate_watchdog_actions(&spec.on_unclean_stop)?;
    validate_watchdog_actions(&spec.on_death)?;
    Ok(())
}

#[cfg(unix)]
fn ensure_secure_lock_parent_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating parent dir {}", parent.display()))?;
        }
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        if let Err(err) = b.create(dir)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err).with_context(|| format!("creating lock dir {}", dir.display()));
        }
    }
    let meta =
        fs::symlink_metadata(dir).with_context(|| format!("stat lock dir {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        bail!(
            "watchdog lock directory '{}' must be a real directory, not a symlink or file",
            dir.display()
        );
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        bail!(
            "watchdog lock directory '{}' is owned by uid {} (expected {})",
            dir.display(),
            meta.uid(),
            uid
        );
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

/// Acquire a non-blocking exclusive advisory lock on `lock_path` and return the raw locked
/// `fs::File` (or `Ok(None)` when another holder already owns the lock).
///
/// Intentional exception to [`crate::fs_safe::LockedFile`]: the returned handle is intentionally
/// kept locked across parent `Drop` / `into_detached_pid` because the same open file description
/// is inherited by the parent-death watchdog process; calling `unlock_file` from the parent would
/// prematurely release the watchdog's lock.
#[cfg(unix)]
pub(super) fn acquire_watchdog_flock(lock_path: &Path) -> Result<Option<fs::File>> {
    if let Some(dir) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_secure_lock_parent_dir(dir)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .with_context(|| format!("opening watchdog lockfile {}", lock_path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("fstat watchdog lockfile {}", lock_path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "watchdog lockfile '{}' is not a regular file",
            lock_path.display()
        );
    }
    if !crate::fs_safe::try_lock_file_exclusive(&file).with_context(|| {
        format!(
            "acquiring non-blocking exclusive lock on {}",
            lock_path.display()
        )
    })? {
        return Ok(None);
    }
    Ok(Some(file))
}
