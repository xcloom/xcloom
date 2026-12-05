use super::platform_unix::{create_cloexec_pipe, read_handshake_line_bounded, HandshakeReadResult};
use super::signals::signal_process_group_and_pid;
use super::spec::{
    acquire_watchdog_flock, resolve_poll_timeout_ms_from_env, validate_watchdog_spec,
    ParentDeathWatchdogSpec, WatchdogEnvelope, WatchdogLockBusy, WATCHDOG_LOCK_FD_ENV,
    WATCHDOG_PROTOCOL_ENV, WATCHDOG_PROTOCOL_VERSION, WATCHDOG_READY_FD_ENV, WATCHDOG_SPEC_ENV,
};
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

fn is_executable_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

static TEST_WATCHDOG_ENTRYPOINT: OnceLock<&'static str> = OnceLock::new();

/// Register a crate-local `#[test]` entrypoint that invokes [`super::run_process_watchdog_from_env`]
/// when `XCLOOM_PROCESS_WATCHDOG_SPEC_JSON` is present, allowing standalone
/// `cargo test -p <crate> --lib` runs in a brand-new empty `CARGO_TARGET_DIR` (before `xcloom` or
/// `xcloom-process-watchdog` binaries are built) to spawn watchdogs cleanly without `PATH` lookup.
/// Production binaries never call this function.
#[doc(hidden)]
pub fn register_test_watchdog_entrypoint(exact_test_name: &'static str) {
    let _ = TEST_WATCHDOG_ENTRYPOINT.set(exact_test_name);
}

#[derive(Debug, Clone)]
pub(super) enum WatchdogBinary {
    Cli {
        program: PathBuf,
        prefix_args: Vec<String>,
    },
    SelfTestEntrypoint {
        exe: PathBuf,
        exact_test_name: &'static str,
    },
}

/// Strict 4-step watchdog binary resolver (ZERO `PATH` lookups, ZERO reverse crate references,
/// fail-closed on missing `XCLOOM_PROCESS_WATCHDOG_BIN` or unresolvable binary):
/// 1. `XCLOOM_PROCESS_WATCHDOG_BIN` (strict fail-closed if set)
/// 2. `current_exe()` if basename is `xcloom` (passes `__process-watchdog`) or `xcloom-process-watchdog`
/// 3. Sibling/parent dir `xcloom-process-watchdog` or `xcloom` (plus `CARGO_BIN_EXE_*` in tests)
/// 4. `#[cfg(test)]` `current_exe()` with `--exact ...process_watchdog_test_entrypoint`
pub(super) fn resolve_process_watchdog_binary() -> Result<WatchdogBinary> {
    if let Ok(raw) = std::env::var("XCLOOM_PROCESS_WATCHDOG_BIN") {
        let trimmed = raw.trim();
        let p = PathBuf::from(trimmed);
        if trimmed.is_empty() || !is_executable_regular_file(&p) {
            bail!(
                "XCLOOM_PROCESS_WATCHDOG_BIN='{raw}' is not an executable file; refusing to fall back"
            );
        }
        let prefix_args = if p.file_stem().and_then(|s| s.to_str()) == Some("xcloom") {
            vec!["__process-watchdog".to_string()]
        } else {
            Vec::new()
        };
        return Ok(WatchdogBinary::Cli {
            program: p,
            prefix_args,
        });
    }

    // In unit tests that explicitly register an in-binary watchdog entrypoint (or inside
    // `xcloom-core`'s own unit test binary), prefer re-execing `current_exe()` (already resident
    // in the kernel vnode/amfid cache) over cold-faulting a freshly linked 170 MB `target/debug/xcloom`.
    let test_ep: Option<&'static str> = TEST_WATCHDOG_ENTRYPOINT.get().copied();
    #[cfg(test)]
    let test_ep = test_ep.or(Some(
        "process_guard::tests::process_watchdog_test_entrypoint",
    ));
    if let Some(exact_test_name) = test_ep
        && let Ok(exe) = std::env::current_exe()
    {
        return Ok(WatchdogBinary::SelfTestEntrypoint {
            exe,
            exact_test_name,
        });
    }

    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "xcloom" && is_executable_regular_file(&exe) {
            return Ok(WatchdogBinary::Cli {
                program: exe,
                prefix_args: vec!["__process-watchdog".to_string()],
            });
        }
        if stem == "xcloom-process-watchdog" && is_executable_regular_file(&exe) {
            return Ok(WatchdogBinary::Cli {
                program: exe,
                prefix_args: Vec::new(),
            });
        }
        if let Some(dir) = exe.parent() {
            for d in [Some(dir), dir.parent()].into_iter().flatten() {
                let core_bin = d.join("xcloom-process-watchdog");
                if is_executable_regular_file(&core_bin) {
                    return Ok(WatchdogBinary::Cli {
                        program: core_bin,
                        prefix_args: Vec::new(),
                    });
                }
                let xcloom_bin = d.join("xcloom");
                if is_executable_regular_file(&xcloom_bin) {
                    return Ok(WatchdogBinary::Cli {
                        program: xcloom_bin,
                        prefix_args: vec!["__process-watchdog".to_string()],
                    });
                }
            }
        }
    }

    for env_key in [
        "CARGO_BIN_EXE_xcloom-process-watchdog",
        "CARGO_BIN_EXE_xcloom",
    ] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if is_executable_regular_file(&p) {
                    let prefix_args = if p.file_stem().and_then(|s| s.to_str()) == Some("xcloom") {
                        vec!["__process-watchdog".to_string()]
                    } else {
                        Vec::new()
                    };
                    return Ok(WatchdogBinary::Cli {
                        program: p,
                        prefix_args,
                    });
                }
            }
        }
    }

    let registered_test_entrypoint: Option<&'static str> = TEST_WATCHDOG_ENTRYPOINT.get().copied();
    #[cfg(test)]
    let registered_test_entrypoint = registered_test_entrypoint.or(Some(
        "process_guard::tests::process_watchdog_test_entrypoint",
    ));
    if let Some(exact_test_name) = registered_test_entrypoint
        && let Ok(exe) = std::env::current_exe()
    {
        return Ok(WatchdogBinary::SelfTestEntrypoint {
            exe,
            exact_test_name,
        });
    }

    bail!(
        "could not locate pure-Rust xcloom process watchdog binary (build `xcloom-process-watchdog` or `xcloom`, or set XCLOOM_PROCESS_WATCHDOG_BIN)"
    )
}

/// Parent-death watchdog guarding an isolated-pgid child or exclusive resource lock against abrupt
/// parent death (`SIGKILL` or `kill -9 -<parent_pgid>`).
///
/// - **macOS**: runs a pure-Rust `kqueue(EVFILT_PROC, NOTE_EXIT)` watchdog process (`xcloom
///   __process-watchdog --protocol 1` / `xcloom-process-watchdog --protocol 1`) that wakes
///   **instantly** on parent `SIGKILL` even if a concurrent thread or child process inherited any
///   file descriptor, while also watching an `EVFILT_READ` control pipe for clean [`Self::disarm`]
///   (`"OK\n"`) or undisarmed [`Drop`] / [`Self::close_keepalive`].
/// - **Linux**: uses atomic `pipe2(..., O_CLOEXEC)` with the same pure-Rust watchdog executor.
/// - **Shared open-file-description `flock` (`spawn_locked`)**: the parent opens and acquires
///   `flock(LOCK_EX | LOCK_NB)` BEFORE spawning, retains its `File` handle, AND passes that exact
///   open file description to the watchdog (`XCLOOM_WATCHDOG_LOCK_FD`). Because POSIX/BSD `flock`
///   tracks the open file description:
///   - Killing the **parent** leaves the lock held by the watchdog until all `on_death` actions
///     finish and the watchdog exits (zero lock gap).
///   - Killing the **watchdog** while the parent stays alive does NOT release the lock; the parent
///     retains the lock, detects the dead watchdog via [`Self::check_watchdog_alive`] /
///     [`Self::disarm`] (emitting a diagnostic to `stderr`), and runs full local cleanup before
///     dropping its lock handle. (Note: if the watchdog is killed and the parent is *subsequently*
///     killed with `SIGKILL` before normal drop, no watchdog remains to run `on_death`.)
#[derive(Debug)]
pub struct ParentDeathWatchdog {
    child: Option<Child>,
    child_pid: u32,
    pub(super) keepalive_write: Option<fs::File>,
    parent_lock_file: Option<fs::File>,
    disarmed: bool,
    watchdog_died_unexpectedly: bool,
}

impl ParentDeathWatchdog {
    /// Spawn a parent-death watchdog executing `spec` on abrupt parent death or undisarmed drop.
    pub fn spawn(spec: &ParentDeathWatchdogSpec) -> Result<Self> {
        Self::spawn_internal(spec, std::process::id(), true, None)
    }

    /// Spawn a parent-death watchdog using a shared open-file-description `flock(LOCK_EX | LOCK_NB)`
    /// on `hold_lock_file`: the parent acquires and retains the lock BEFORE spawning and shares the
    /// exact open file description with the watchdog so neither killing the parent nor killing the
    /// watchdog alone prematurely releases the lock. Returns [`WatchdogLockBusy`] if busy.
    pub fn spawn_locked(spec: &ParentDeathWatchdogSpec, hold_lock_file: &Path) -> Result<Self> {
        Self::spawn_internal(spec, std::process::id(), true, Some(hold_lock_file))
    }

    /// Spawn a detached parent-death watchdog monitoring an external `owner_pid` (such as a shell
    /// caller PID), optionally holding `hold_lock_file` through cleanup. Returns the watchdog PID;
    /// callers disarm it cleanly via `SIGTERM`.
    pub fn spawn_detached_for_owner(
        spec: &ParentDeathWatchdogSpec,
        owner_pid: u32,
        hold_lock_file: Option<&Path>,
    ) -> Result<u32> {
        let wd = Self::spawn_internal(spec, owner_pid, false, hold_lock_file)?;
        Ok(wd.into_detached_pid())
    }

    /// Spawn a parent-death watchdog using an explicit program path (useful for error-path tests).
    pub fn spawn_with_program(program: &str, spec: &ParentDeathWatchdogSpec) -> Result<Self> {
        validate_watchdog_spec(spec)?;
        Self::spawn_pure_rust_helper(
            &WatchdogBinary::Cli {
                program: PathBuf::from(program),
                prefix_args: Vec::new(),
            },
            spec,
            std::process::id(),
            true,
            None,
        )
    }

    #[cfg(test)]
    pub(super) fn spawn_locked_with_program_and_timeout(
        program: &Path,
        prefix_args: &[String],
        spec: &ParentDeathWatchdogSpec,
        hold_lock_file: &Path,
        handshake_timeout: Duration,
    ) -> Result<Self> {
        validate_watchdog_spec(spec)?;
        let parent_lock_file = match acquire_watchdog_flock(hold_lock_file)? {
            Some(f) => Some(f),
            None => {
                return Err(anyhow::Error::new(WatchdogLockBusy {
                    path: hold_lock_file.to_path_buf(),
                }));
            }
        };
        Self::spawn_pure_rust_helper_with_timeout(
            &WatchdogBinary::Cli {
                program: program.to_path_buf(),
                prefix_args: prefix_args.to_vec(),
            },
            spec,
            std::process::id(),
            true,
            parent_lock_file,
            handshake_timeout,
        )
    }

    fn spawn_internal(
        spec: &ParentDeathWatchdogSpec,
        watch_pid: u32,
        attached_pipe: bool,
        hold_lock_file: Option<&Path>,
    ) -> Result<Self> {
        validate_watchdog_spec(spec)?;
        let parent_lock_file = if let Some(lock_path) = hold_lock_file {
            match acquire_watchdog_flock(lock_path)? {
                Some(f) => Some(f),
                None => {
                    return Err(anyhow::Error::new(WatchdogLockBusy {
                        path: lock_path.to_path_buf(),
                    }));
                }
            }
        } else {
            None
        };

        let bin = resolve_process_watchdog_binary()?;
        Self::spawn_pure_rust_helper(&bin, spec, watch_pid, attached_pipe, parent_lock_file)
    }

    fn spawn_pure_rust_helper(
        bin: &WatchdogBinary,
        spec: &ParentDeathWatchdogSpec,
        watch_pid: u32,
        attached_pipe: bool,
        parent_lock_file: Option<fs::File>,
    ) -> Result<Self> {
        Self::spawn_pure_rust_helper_with_timeout(
            bin,
            spec,
            watch_pid,
            attached_pipe,
            parent_lock_file,
            Duration::from_secs(5),
        )
    }

    fn spawn_pure_rust_helper_with_timeout(
        bin: &WatchdogBinary,
        spec: &ParentDeathWatchdogSpec,
        watch_pid: u32,
        attached_pipe: bool,
        parent_lock_file: Option<fs::File>,
        handshake_timeout: Duration,
    ) -> Result<Self> {
        let envelope = WatchdogEnvelope {
            protocol: WATCHDOG_PROTOCOL_VERSION,
            spec: spec.clone(),
            watch_pid,
            attached_pipe,
            poll_timeout_ms: resolve_poll_timeout_ms_from_env(),
        };
        let env_json = serde_json::to_string(&envelope)?;

        let (ctrl_r, ctrl_w) = if attached_pipe {
            let (r, w) = create_cloexec_pipe()?;
            (Some(r), Some(w))
        } else {
            (None, None)
        };
        let (ready_r, ready_w) = create_cloexec_pipe()?;

        let ctrl_w_raw = ctrl_w.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
        let ready_r_raw = ready_r.as_raw_fd();
        let ready_w_raw = ready_w.as_raw_fd();
        let lock_fd_raw = parent_lock_file
            .as_ref()
            .map(|f| f.as_raw_fd())
            .unwrap_or(-1);

        let (program_path, mut cmd) = match bin {
            WatchdogBinary::Cli {
                program,
                prefix_args,
            } => {
                let mut c = Command::new(program);
                c.args(prefix_args)
                    .arg("--protocol")
                    .arg(WATCHDOG_PROTOCOL_VERSION.to_string())
                    // Keep `xcloom-parent-watchdog <target_pgid>` visible in `ps`.
                    .arg("--tag")
                    .arg("xcloom-parent-watchdog")
                    .arg(spec.target_pgid.to_string());
                (program.clone(), c)
            }
            WatchdogBinary::SelfTestEntrypoint {
                exe,
                exact_test_name,
            } => {
                let mut c = Command::new(exe);
                c.args([
                    "--exact",
                    exact_test_name,
                    "--nocapture",
                    "--skip",
                    &format!("xcloom-parent-watchdog {}", spec.target_pgid),
                ]);
                (exe.clone(), c)
            }
        };

        cmd.env(WATCHDOG_SPEC_ENV, env_json)
            .env(WATCHDOG_PROTOCOL_ENV, WATCHDOG_PROTOCOL_VERSION.to_string())
            .env(WATCHDOG_READY_FD_ENV, ready_w_raw.to_string())
            .current_dir("/")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if lock_fd_raw >= 0 {
            cmd.env(WATCHDOG_LOCK_FD_ENV, lock_fd_raw.to_string());
        } else {
            cmd.env_remove(WATCHDOG_LOCK_FD_ENV);
        }
        if let Some(r_fd) = ctrl_r {
            cmd.stdin(Stdio::from(r_fd));
        } else {
            cmd.stdin(Stdio::null());
        }

        unsafe {
            cmd.pre_exec(move || {
                // Close parent-only ends and clear FD_CLOEXEC on inherited ready pipe + shared lock fd.
                let _ = libc::close(ready_r_raw);
                if ctrl_w_raw >= 0 {
                    let _ = libc::close(ctrl_w_raw);
                }
                if libc::fcntl(ready_w_raw, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if lock_fd_raw >= 0 && libc::fcntl(lock_fd_raw, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "spawning pure-Rust process watchdog '{}'",
                program_path.display()
            )
        })?;
        let child_pid = child.id();

        // Drop parent's copy of ready pipe write end immediately so child exit produces EOF!
        drop(ready_w);

        let handshake = read_handshake_line_bounded(&ready_r, handshake_timeout)?;
        drop(ready_r);

        match handshake {
            HandshakeReadResult::Line(ref status) if status == "READY" => Ok(Self {
                child: Some(child),
                child_pid,
                keepalive_write: ctrl_w.map(fs::File::from),
                parent_lock_file,
                disarmed: false,
                watchdog_died_unexpectedly: false,
            }),
            other => {
                // CRITICAL: drop `ctrl_w` FIRST, then unconditionally SIGKILL the entire
                // `-child_pid` process group (reaping any forked grandchildren holding the lock
                // fd!) before waiting on `child`.
                drop(ctrl_w);
                signal_process_group_and_pid(child_pid as libc::pid_t, libc::SIGKILL);
                let exit_st = child.wait().ok();
                drop(parent_lock_file);
                match other {
                    HandshakeReadResult::Timeout => bail!(
                        "timed out waiting {}ms for pure-Rust process watchdog READY handshake (status={exit_st:?})",
                        handshake_timeout.as_millis()
                    ),
                    HandshakeReadResult::Line(status) => {
                        if let Some(msg) = status.strip_prefix("ERR:") {
                            bail!("parent-death watchdog failed during startup: {msg}");
                        }
                        bail!(
                            "parent-death watchdog exited before READY handshake (status={exit_st:?}, reply={status:?})"
                        );
                    }
                }
            }
        }
    }

    /// Return the OS PID of the watchdog process.
    pub fn pid(&self) -> u32 {
        self.child_pid
    }

    /// Check whether the watchdog process is still alive. If it died unexpectedly while armed
    /// (for example killed externally via `SIGKILL`), emits a clear diagnostic to `stderr` and
    /// returns `false` so the caller knows to rely on local cleanup while the parent's shared
    /// `flock` handle remains intact.
    pub fn check_watchdog_alive(&mut self) -> bool {
        if self.disarmed {
            return !self.watchdog_died_unexpectedly;
        }
        if let Some(ref mut c) = self.child {
            match c.try_wait() {
                Ok(Some(status)) => {
                    self.watchdog_died_unexpectedly = true;
                    self.child = None;
                    eprintln!(
                        "xcloom: parent-death watchdog (pid {}) exited unexpectedly ({status}) while armed; parent still holds lock and will perform local cleanup",
                        self.child_pid
                    );
                    return false;
                }
                Ok(None) => return true,
                Err(_) => return false,
            }
        }
        !self.watchdog_died_unexpectedly
    }

    /// Detach the watchdog handle without disarming or reaping it (used for external-owner
    /// watches where the watchdog holds the shared `flock` open file description on behalf of an
    /// external PID).
    pub fn into_detached_pid(mut self) -> u32 {
        let pid = self.child_pid;
        self.disarmed = true;
        drop(self.keepalive_write.take());
        // Drop parent's duplicate fd; the detached watchdog retains the exact same open file
        // description so `flock` stays continuously held until the watchdog exits.
        drop(self.parent_lock_file.take());
        self.child = None;
        pid
    }

    /// Close the keepalive pipe without writing `"OK\n"`, triggering emergency watchdog teardown
    /// asynchronously while allowing the caller to reap any child process before awaiting watchdog
    /// completion on [`Drop`].
    pub fn close_keepalive(&mut self) {
        drop(self.keepalive_write.take());
    }

    fn wait_watchdog_exit(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }

    /// Signal clean completion (`OK\n`), close the keepalive pipe, reap the watchdog process, and
    /// release the parent's shared `flock` handle only after teardown is finished.
    pub fn disarm(&mut self) {
        if self.disarmed {
            return;
        }
        let _ = self.check_watchdog_alive();
        self.disarmed = true;
        if let Some(mut w) = self.keepalive_write.take() {
            let _wr = w.write_all(b"OK\n");
            let _fl = w.flush();
            drop(w);
        } else if self.child.is_some() && self.child_pid > 1 {
            unsafe {
                let _ = libc::kill(self.child_pid as libc::pid_t, libc::SIGTERM);
            }
        }
        self.wait_watchdog_exit();
        drop(self.parent_lock_file.take());
    }
}

impl Drop for ParentDeathWatchdog {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let _ = self.check_watchdog_alive();
        self.disarmed = true;
        // Close the pipe without writing "OK\n" so the watchdog performs emergency cleanup if the
        // parent unwinds before normal shutdown completes.
        drop(self.keepalive_write.take());
        self.wait_watchdog_exit();
        drop(self.parent_lock_file.take());
    }
}
