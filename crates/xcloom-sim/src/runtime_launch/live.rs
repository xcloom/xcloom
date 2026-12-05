//! Long-lived, cancellable simulator app launch handle (`SimLiveLaunch`).

#[cfg(target_os = "macos")]
use super::launch::terminate_sim_app_best_effort;
use super::launch::SimLaunchResult;
use super::launch_env::SimInstrumentedLaunchSpec;
#[cfg(target_os = "macos")]
use super::launch_env::{build_simctl_launch_env, validate_bundle_id};
#[cfg(target_os = "macos")]
use super::macho_verify::detect_dyld_load_error;
#[cfg(target_os = "macos")]
use super::parse_simctl_launched_pid;
#[cfg(target_os = "macos")]
use super::signal::{LaunchSignalGuard, LAUNCH_SIGNAL_CANCELLED, LAUNCH_SIGNAL_NUM};
#[cfg(target_os = "macos")]
use super::XCRUN_BIN;
#[cfg(target_os = "macos")]
use crate::udid::validate_explicit_sim_udid;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "macos")]
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "macos")]
use std::sync::atomic::Ordering;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::{Condvar, Mutex};
#[cfg(target_os = "macos")]
use std::thread;
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;
#[cfg(target_os = "macos")]
use xcloom_core::process_guard::{
    signal_process_group_and_pid, ParentDeathWatchdog, ParentDeathWatchdogSpec, WatchdogAction,
};

/// Snapshot captured when a [`SimLiveLaunch`] reaches its live readiness condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLiveReadyState {
    pub launched_pid: u32,
    pub elapsed_ms: u128,
}

/// Live, cancellable `xcrun simctl launch --console` session isolated in its own process group.
///
/// Unlike [`launch_instrumented_sim_app_cancellable`], this keeps the launched simulator app alive
/// after readiness confirmation so callers can deliver live APNs pushes (`simctl push`) or exercise
/// a local `ChaosProxyServer` against the running session. Dropping [`SimLiveLaunch`] ALWAYS
/// terminates the simulator app and reaps the `simctl` process group cleanly.
#[cfg(target_os = "macos")]
pub struct SimLiveLaunch {
    udid: String,
    bundle_id: String,
    child_pid: u32,
    watchdog: Option<ParentDeathWatchdog>,
    stdout_buf: Arc<Mutex<Vec<u8>>>,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    exit_pair: Arc<(Mutex<Option<std::io::Result<ExitStatus>>>, Condvar)>,
    stdout_handle: Option<thread::JoinHandle<()>>,
    stderr_handle: Option<thread::JoinHandle<()>>,
    waiter_handle: Option<thread::JoinHandle<()>>,
    cancel: Option<Arc<AtomicBool>>,
    sig_guard: Option<LaunchSignalGuard>,
    injected_env_keys: Vec<String>,
    runner_token: Option<String>,
    started_at: Instant,
    stopped: bool,
}

#[cfg(target_os = "macos")]
impl SimLiveLaunch {
    /// Spawn `xcrun simctl launch --console` in an isolated process group (`setpgid(0, 0)`).
    pub fn spawn(
        udid: &str,
        bundle_id: &str,
        spec: &SimInstrumentedLaunchSpec,
        args: &[&str],
        terminate_existing: bool,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        let udid = validate_explicit_sim_udid(udid)?;
        let bundle_id = validate_bundle_id(bundle_id)?;
        let simctl_env = build_simctl_launch_env(spec)?;
        let runner_token = simctl_env.get("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN").cloned();
        let injected_env_keys: Vec<String> = simctl_env.keys().cloned().collect();

        let sig_guard = LaunchSignalGuard::install();
        if LAUNCH_SIGNAL_CANCELLED.load(Ordering::Acquire) {
            let sig = LAUNCH_SIGNAL_NUM.load(Ordering::Acquire);
            bail!("simulator launch cancelled before spawn (signal {sig})");
        }
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("simulator launch cancelled before spawn");
        }

        if terminate_existing {
            terminate_sim_app_best_effort(udid, bundle_id);
        }

        let mut cmd = Command::new(XCRUN_BIN);
        cmd.args(["simctl", "launch", "--console", udid, bundle_id])
            .args(args)
            .envs(&simctl_env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let started_at = Instant::now();
        let mut child = cmd
            .spawn()
            .context("spawning xcrun simctl launch --console in isolated process group")?;
        let child_pid = child.id();

        let watchdog_spec = ParentDeathWatchdogSpec {
            target_pgid: child_pid,
            signal_steps: vec![
                (libc::SIGTERM, Duration::from_millis(250)),
                (libc::SIGKILL, Duration::ZERO),
            ],
            on_death: vec![WatchdogAction::Exec {
                argv: vec![
                    XCRUN_BIN.to_string(),
                    "simctl".to_string(),
                    "terminate".to_string(),
                    udid.to_string(),
                    bundle_id.to_string(),
                ],
                remove_file_on_success: None,
                timeout_ms: None,
            }],
            ..Default::default()
        };
        #[cfg(test)]
        xcloom_core::process_guard::register_test_watchdog_entrypoint(
            "lease_tests::xcloom_sim_watchdog_test_entrypoint",
        );
        let watchdog = ParentDeathWatchdog::spawn(&watchdog_spec)?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let exit_pair: Arc<(Mutex<Option<std::io::Result<ExitStatus>>>, Condvar)> =
            Arc::new((Mutex::new(None), Condvar::new()));

        let out_buf_clone = Arc::clone(&stdout_buf);
        let out_notify = Arc::clone(&exit_pair);
        let stdout_handle = thread::spawn(move || {
            if let Some(mut pipe) = stdout_pipe {
                let mut chunk = [0u8; 4096];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = out_buf_clone.lock() {
                                guard.extend_from_slice(&chunk[..n]);
                            }
                            out_notify.1.notify_all();
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
        });

        let err_buf_clone = Arc::clone(&stderr_buf);
        let err_notify = Arc::clone(&exit_pair);
        let stderr_handle = thread::spawn(move || {
            if let Some(mut pipe) = stderr_pipe {
                let mut chunk = [0u8; 4096];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = err_buf_clone.lock() {
                                guard.extend_from_slice(&chunk[..n]);
                            }
                            err_notify.1.notify_all();
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
        });

        let waiter_pair = Arc::clone(&exit_pair);
        let waiter_handle = thread::spawn(move || {
            let res = child.wait();
            let (lock, cvar) = &*waiter_pair;
            if let Ok(mut slot) = lock.lock() {
                *slot = Some(res);
                cvar.notify_all();
            }
        });

        Ok(Self {
            udid: udid.to_string(),
            bundle_id: bundle_id.to_string(),
            child_pid,
            watchdog: Some(watchdog),
            stdout_buf,
            stderr_buf,
            exit_pair,
            stdout_handle: Some(stdout_handle),
            stderr_handle: Some(stderr_handle),
            waiter_handle: Some(waiter_handle),
            cancel,
            sig_guard: Some(sig_guard),
            injected_env_keys,
            runner_token,
            started_at,
            stopped: false,
        })
    }

    /// Return the per-launch CSPRNG `XCLOOM_RUNNER_TOKEN` injected into the launched simulator app.
    pub fn runner_token(&self) -> Option<&str> {
        self.runner_token.as_deref()
    }

    /// Return a cancellation reason if `SIGINT`/`SIGTERM` or cooperative cancel has fired.
    pub fn cancellation_reason(&self) -> Option<String> {
        if LAUNCH_SIGNAL_CANCELLED.load(Ordering::Acquire) {
            let sig = LAUNCH_SIGNAL_NUM.load(Ordering::Acquire);
            return Some(format!("signal {sig}"));
        }
        if self
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Acquire))
        {
            return Some("request cancelled".to_string());
        }
        None
    }

    fn snapshot_streams(&self) -> (String, String) {
        let stdout = self
            .stdout_buf
            .lock()
            .map(|g| String::from_utf8_lossy(&g).into_owned())
            .unwrap_or_default();
        let stderr = self
            .stderr_buf
            .lock()
            .map(|g| String::from_utf8_lossy(&g).into_owned())
            .unwrap_or_default();
        (stdout, stderr)
    }

    /// Wait via `Condvar::wait_timeout` (no sleep) until `is_ready(stdout_pid)` confirms live
    /// initialization and returns `Ok(Some(confirmed_pid))`.
    ///
    /// Note: `xcrun simctl launch --console` block-buffers stdout when piped, so `<bundle_id>: <pid>`
    /// may not flush until the app exits. Passing `Option<u32>` allows callers to confirm readiness
    /// immediately from an injected dylib's atomic `vp_init` log (carrying the app's live `getpid()`)
    /// and cross-check against `simctl`'s flushed stdout PID after [`Self::stop`].
    pub fn wait_until_ready<F>(
        &self,
        timeout: Duration,
        mut is_ready: F,
    ) -> Result<SimLiveReadyState>
    where
        F: FnMut(Option<u32>) -> Result<Option<u32>>,
    {
        if timeout.is_zero() {
            bail!("launch timeout must be greater than zero");
        }
        let deadline = self.started_at + timeout;
        let (lock, cvar) = &*self.exit_pair;

        loop {
            if let Some(reason) = self.cancellation_reason() {
                bail!(
                    "live simulator session interrupted ({reason}) for '{}' on {}; terminating cleanly",
                    self.bundle_id,
                    self.udid
                );
            }

            let (stdout, stderr) = self.snapshot_streams();
            if let Some(dyld_err) = detect_dyld_load_error(&stdout, &stderr) {
                bail!(
                    "injected iphonesimulator dylib failed to load in '{}' on {}: {dyld_err}",
                    self.bundle_id,
                    self.udid
                );
            }

            let launched_pid = parse_simctl_launched_pid(&stdout, &self.bundle_id);
            if let Some(confirmed_pid) = is_ready(launched_pid)? {
                return Ok(SimLiveReadyState {
                    launched_pid: confirmed_pid,
                    elapsed_ms: self.started_at.elapsed().as_millis(),
                });
            }

            let guard = lock
                .lock()
                .map_err(|_| anyhow::anyhow!("live simulator waiter mutex poisoned"))?;
            if guard.is_some() {
                let exit_summary = match guard.as_ref() {
                    Some(Ok(st)) => Ok(st.code()),
                    Some(Err(e)) => Err(e.to_string()),
                    None => Ok(None),
                };
                drop(guard);
                let (final_out, final_err) = self.snapshot_streams();
                if let Some(dyld_err) = detect_dyld_load_error(&final_out, &final_err) {
                    bail!(
                        "injected iphonesimulator dylib failed to load in '{}' on {}: {dyld_err}",
                        self.bundle_id,
                        self.udid
                    );
                }
                let final_pid = parse_simctl_launched_pid(&final_out, &self.bundle_id);
                if let Some(confirmed_pid) = is_ready(final_pid)? {
                    return Ok(SimLiveReadyState {
                        launched_pid: confirmed_pid,
                        elapsed_ms: self.started_at.elapsed().as_millis(),
                    });
                }
                let code = match exit_summary {
                    Ok(c) => c,
                    Err(e) => bail!("waiting for simctl launch failed: {e}"),
                };
                bail!(
                    "simulator app '{}' on {} exited (code={code:?}) before live initialization completed: {} {}",
                    self.bundle_id,
                    self.udid,
                    final_err.trim(),
                    final_out.trim()
                );
            }

            let now = Instant::now();
            if now >= deadline {
                drop(guard);
                let (final_out, final_err) = self.snapshot_streams();
                bail!(
                    "timed out after {}s waiting for '{}' on {} to confirm dylib initialization (pid={launched_pid:?}): {} {}",
                    timeout.as_secs(),
                    self.bundle_id,
                    self.udid,
                    final_err.trim(),
                    final_out.trim()
                );
            }

            let remaining = deadline.saturating_duration_since(now);
            let slice = remaining.min(Duration::from_millis(25));
            let (_new_guard, _) = cvar
                .wait_timeout(guard, slice)
                .map_err(|_| anyhow::anyhow!("live simulator condvar wait poisoned"))?;
        }
    }

    /// Wait via `Condvar::wait_timeout` (no sleep) until `predicate()` returns `true`, the child
    /// app exits, `max_wait` elapses, or `SIGINT`/`SIGTERM`/cooperative cancellation fires.
    ///
    /// Returns `Ok(true)` if `predicate()` became true or child exited cleanly before timeout,
    /// `Ok(false)` if `max_wait` elapsed, or `Err` immediately on cancellation or dyld error.
    pub fn wait_while_running<F>(&self, max_wait: Duration, mut predicate: F) -> Result<bool>
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + max_wait;
        let (lock, cvar) = &*self.exit_pair;
        loop {
            if let Some(reason) = self.cancellation_reason() {
                bail!(
                    "live simulator session interrupted ({reason}) for '{}' on {}; terminating cleanly",
                    self.bundle_id,
                    self.udid
                );
            }
            let (stdout, stderr) = self.snapshot_streams();
            if let Some(dyld_err) = detect_dyld_load_error(&stdout, &stderr) {
                bail!(
                    "injected iphonesimulator dylib failed to load in '{}' on {}: {dyld_err}",
                    self.bundle_id,
                    self.udid
                );
            }
            if predicate() {
                return Ok(true);
            }
            let guard = lock
                .lock()
                .map_err(|_| anyhow::anyhow!("live simulator waiter mutex poisoned"))?;
            if guard.is_some() {
                return Ok(true);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            let (_new_guard, _) = cvar
                .wait_timeout(guard, slice)
                .map_err(|_| anyhow::anyhow!("live simulator condvar wait poisoned"))?;
        }
    }

    fn teardown(&mut self) -> Option<i32> {
        if self.stopped {
            return None;
        }
        self.stopped = true;
        terminate_sim_app_best_effort(&self.udid, &self.bundle_id);

        let raw_pid = self.child_pid as libc::pid_t;
        signal_process_group_and_pid(raw_pid, libc::SIGTERM);
        let (lock, cvar) = &*self.exit_pair;
        let grace_deadline = Instant::now() + Duration::from_secs(2);
        if let Ok(mut guard) = lock.lock() {
            let mut still_running = guard.is_none();
            while still_running {
                let now = Instant::now();
                if now >= grace_deadline {
                    break;
                }
                match cvar.wait_timeout(guard, grace_deadline.saturating_duration_since(now)) {
                    Ok((new_guard, _)) => {
                        guard = new_guard;
                        still_running = guard.is_none();
                    }
                    Err(_) => {
                        still_running = true;
                        break;
                    }
                }
            }
            if still_running {
                signal_process_group_and_pid(raw_pid, libc::SIGKILL);
            }
        }

        if let Some(h) = self.waiter_handle.take() {
            let _joined = h.join();
        }
        if let Some(h) = self.stdout_handle.take() {
            let _joined = h.join();
        }
        if let Some(h) = self.stderr_handle.take() {
            let _joined = h.join();
        }
        if let Some(mut wd) = self.watchdog.take() {
            wd.disarm();
        }
        let _guard_dropped = self.sig_guard.take();

        lock.lock()
            .ok()
            .and_then(|mut g| g.take())
            .and_then(|r| r.ok())
            .and_then(|st| st.code())
    }

    /// Terminate the simulator app and `simctl` process group cleanly and collect full output.
    pub fn stop(mut self) -> Result<SimLaunchResult> {
        let exit_code = self.teardown();
        let (stdout, stderr) = self.snapshot_streams();
        let launched_pid = parse_simctl_launched_pid(&stdout, &self.bundle_id);
        Ok(SimLaunchResult {
            udid: self.udid.clone(),
            bundle_id: self.bundle_id.clone(),
            exit_code,
            exit_signal: None,
            timed_out: false,
            launched_pid,
            app_alive_at_end: None,
            app_died_before_timeout: false,
            stdout,
            stderr,
            elapsed_ms: self.started_at.elapsed().as_millis(),
            injected_env_keys: self.injected_env_keys.clone(),
        })
    }
}

#[cfg(target_os = "macos")]
impl Drop for SimLiveLaunch {
    fn drop(&mut self) {
        let _code = self.teardown();
    }
}

/// Non-macOS stub for [`SimLiveLaunch`].
#[cfg(not(target_os = "macos"))]
pub struct SimLiveLaunch;

#[cfg(not(target_os = "macos"))]
impl SimLiveLaunch {
    pub fn spawn(
        _udid: &str,
        _bundle_id: &str,
        _spec: &SimInstrumentedLaunchSpec,
        _args: &[&str],
        _terminate_existing: bool,
        _cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        bail!("live iOS Simulator launch requires macOS with xcrun simctl")
    }

    pub fn cancellation_reason(&self) -> Option<String> {
        None
    }

    pub fn runner_token(&self) -> Option<&str> {
        None
    }

    pub fn wait_until_ready<F>(&self, _timeout: Duration, _is_ready: F) -> Result<SimLiveReadyState>
    where
        F: FnMut(Option<u32>) -> Result<Option<u32>>,
    {
        bail!("live iOS Simulator launch requires macOS with xcrun simctl")
    }

    pub fn wait_while_running<F>(&self, _max_wait: Duration, _predicate: F) -> Result<bool>
    where
        F: FnMut() -> bool,
    {
        bail!("live iOS Simulator launch requires macOS with xcrun simctl")
    }

    pub fn stop(self) -> Result<SimLaunchResult> {
        bail!("live iOS Simulator launch requires macOS with xcrun simctl")
    }
}
