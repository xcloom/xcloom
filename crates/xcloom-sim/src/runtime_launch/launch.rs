//! Bounded, cancellable `xcrun simctl launch --console` orchestration in isolated process groups.

use super::launch_env::SimInstrumentedLaunchSpec;
#[cfg(target_os = "macos")]
use super::launch_env::{build_simctl_launch_env, validate_bundle_id};
#[cfg(target_os = "macos")]
use super::parse_simctl_launched_pid;
#[cfg(target_os = "macos")]
use super::XCRUN_BIN;
#[cfg(target_os = "macos")]
use crate::udid::validate_explicit_sim_udid as validate_udid;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(target_os = "macos")]
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicU32, Ordering};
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
    is_process_alive, signal_process_group_and_pid, unix_signal_name, ParentDeathWatchdog,
    ParentDeathWatchdogSpec, TerminationSignalGuard, WatchdogAction,
};

/// Output captured from an instrumented `xcrun simctl launch --console` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLaunchResult {
    pub udid: String,
    pub bundle_id: String,
    /// Exit code of the `xcrun simctl launch --console` wrapper process (not the simulator app's
    /// own exit code, which `simctl launch --console` does not expose).
    pub exit_code: Option<i32>,
    /// Terminating signal of the `xcrun simctl launch --console` wrapper process (e.g. `SIGKILL`
    /// during timeout teardown), distinct from the simulator app's own crash signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_signal: Option<i32>,
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_alive_at_end: Option<bool>,
    #[serde(default)]
    pub app_died_before_timeout: bool,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u128,
    pub injected_env_keys: Vec<String>,
}

/// Parse `xcrun simctl spawn <udid> launchctl list` output for a currently running (`pid > 0`)
/// instance of `bundle_id`.
///
/// CoreSimulator reaps exited `UIKitApplication:*` jobs from `launchctl list` immediately, so
/// this helper is used solely to discover the live app PID while `simctl launch --console`
/// block-buffers stdout on a pipe.
pub fn parse_sim_launchctl_running_pid(launchctl_stdout: &str, bundle_id: &str) -> Option<u32> {
    let target = bundle_id.trim();
    if target.is_empty() {
        return None;
    }
    for line in launchctl_stdout.lines() {
        let mut cols = line.split_whitespace();
        let Some(pid_col) = cols.next() else { continue };
        let Some(_status_col) = cols.next() else {
            continue;
        };
        let Some(label) = cols.next() else { continue };

        let is_match = if let Some(rest) = label.strip_prefix("UIKitApplication:") {
            let bid = rest.split('[').next().unwrap_or(rest).trim();
            bid.eq_ignore_ascii_case(target)
        } else if let Some(rest) = label.strip_prefix("application.") {
            let parts: Vec<&str> = rest.split('.').collect();
            let end = parts
                .iter()
                .rposition(|seg| !seg.chars().all(|c| c.is_ascii_digit()))
                .map(|i| i + 1)
                .unwrap_or(parts.len());
            end >= 2 && parts[..end].join(".").eq_ignore_ascii_case(target)
        } else {
            false
        };

        if !is_match {
            continue;
        }
        if let Some(pid) = pid_col.parse::<u32>().ok().filter(|&p| p > 0) {
            return Some(pid);
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub(super) fn query_sim_app_running_pid(udid: &str, bundle_id: &str) -> Option<u32> {
    let out = Command::new(XCRUN_BIN)
        .args(["simctl", "spawn", udid, "launchctl", "list"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_sim_launchctl_running_pid(&String::from_utf8_lossy(&out.stdout), bundle_id)
}

#[cfg(target_os = "macos")]
pub(super) fn terminate_sim_app_best_effort(udid: &str, bundle_id: &str) {
    let _out = Command::new(XCRUN_BIN)
        .args(["simctl", "terminate", udid, bundle_id])
        .output();
}

/// Launch an installed iOS Simulator app via `xcrun simctl launch --console` with validated
/// `SIMCTL_CHILD_*` environment variables, terminating any existing instance first, enforcing a
/// bounded timeout via `Condvar::wait_timeout`, and terminating the simulator app cleanly when done.
pub fn launch_instrumented_sim_app(
    udid: &str,
    bundle_id: &str,
    spec: &SimInstrumentedLaunchSpec,
    args: &[&str],
    timeout: Duration,
) -> Result<SimLaunchResult> {
    launch_instrumented_sim_app_with_terminate(udid, bundle_id, spec, args, timeout, true)
}

/// Launch an installed iOS Simulator app via `xcrun simctl launch --console` with validated
/// `SIMCTL_CHILD_*` environment variables and optional pre-launch termination, enforcing a bounded
/// timeout via `Condvar::wait_timeout` and terminating the simulator app cleanly when done.
pub fn launch_instrumented_sim_app_with_terminate(
    udid: &str,
    bundle_id: &str,
    spec: &SimInstrumentedLaunchSpec,
    args: &[&str],
    timeout: Duration,
    terminate_existing: bool,
) -> Result<SimLaunchResult> {
    launch_instrumented_sim_app_cancellable(
        udid,
        bundle_id,
        spec,
        args,
        timeout,
        terminate_existing,
        None,
    )
}

#[cfg(target_os = "macos")]
pub(super) struct CancellableCommandOutput {
    pub(super) exit_code: Option<i32>,
    pub(super) exit_signal: Option<i32>,
    pub(super) timed_out: bool,
    pub(super) cancelled_reason: Option<String>,
    pub(super) observed_app_pid: Option<u32>,
    pub(super) app_alive_at_end: Option<bool>,
    pub(super) app_died_before_timeout: bool,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
    pub(super) elapsed_ms: u128,
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(super) fn run_cancellable_pgid_command<F, C>(
    mut cmd: Command,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
    watch_bundle_id: Option<&str>,
    terminate_target: Option<(&str, &str)>,
    mut on_stop: F,
    mut on_cancel_cleanup: C,
) -> Result<CancellableCommandOutput>
where
    F: FnMut(),
    C: FnMut(),
{
    // Only install process-wide SIGINT/SIGTERM/SIGHUP handlers in CLI mode (`cancel.is_none()`).
    // In MCP / cooperative-cancel mode (`cancel.is_some()`), cancellation arrives via the
    // `CancelOnDrop` `AtomicBool`, so we must NEVER overwrite global `tokio::signal` handlers
    // shared with the MCP server or sibling ota/tunnel tasks.
    let sig_guard = if cancel.is_none() {
        Some(TerminationSignalGuard::install())
    } else {
        None
    };

    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
        on_cancel_cleanup();
        return Ok(CancellableCommandOutput {
            exit_code: None,
            exit_signal: None,
            timed_out: false,
            cancelled_reason: Some("request cancelled before spawn".to_string()),
            observed_app_pid: None,
            app_alive_at_end: None,
            app_died_before_timeout: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            elapsed_ms: 0,
        });
    }

    let start = Instant::now();
    cmd.stdin(Stdio::null())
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

    let mut child = cmd
        .spawn()
        .context("spawning child command in isolated process group")?;
    let child_pid = child.id();

    // Spawn the parent-death watchdog immediately after `child` is created so `child` never
    // inherits the watchdog pipe, and if this parent process receives SIGKILL (or its entire
    // process group receives `kill -9 -<pgid>`), the watchdog kills `-child_pid` and terminates
    // the simulator app cleanly.
    let mut on_death = Vec::new();
    if let Some((u, b)) = terminate_target {
        on_death.push(WatchdogAction::Exec {
            argv: vec![
                XCRUN_BIN.to_string(),
                "simctl".to_string(),
                "terminate".to_string(),
                u.to_string(),
                b.to_string(),
            ],
            remove_file_on_success: None,
            timeout_ms: None,
        });
    }
    let watchdog_spec = ParentDeathWatchdogSpec {
        target_pgid: child_pid,
        signal_steps: vec![
            (libc::SIGTERM, Duration::from_secs(1)),
            (libc::SIGKILL, Duration::ZERO),
        ],
        on_death,
        ..Default::default()
    };
    #[cfg(test)]
    xcloom_core::process_guard::register_test_watchdog_entrypoint(
        "lease_tests::xcloom_sim_watchdog_test_entrypoint",
    );
    let mut watchdog = ParentDeathWatchdog::spawn(&watchdog_spec)?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let observed_app_pid = Arc::new(AtomicU32::new(0));
    let stdout_observed_pid = Arc::clone(&observed_app_pid);
    let stdout_watch_bundle = watch_bundle_id.map(String::from);
    let stdout_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(ref bid) = stdout_watch_bundle
                            && stdout_observed_pid.load(Ordering::Relaxed) == 0
                            && let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n')
                        {
                            let complete = String::from_utf8_lossy(&buf[..=last_nl]);
                            if let Some(pid) = parse_simctl_launched_pid(&complete, bid) {
                                stdout_observed_pid.store(pid, Ordering::Release);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if let Some(ref bid) = stdout_watch_bundle
                && stdout_observed_pid.load(Ordering::Relaxed) == 0
            {
                let text = String::from_utf8_lossy(&buf);
                if let Some(pid) = parse_simctl_launched_pid(&text, bid) {
                    stdout_observed_pid.store(pid, Ordering::Release);
                }
            }
        }
        buf
    });
    let stderr_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _read = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let wait_pair: Arc<(Mutex<Option<std::io::Result<ExitStatus>>>, Condvar)> =
        Arc::new((Mutex::new(None), Condvar::new()));
    let waiter_pair = Arc::clone(&wait_pair);
    let waiter_handle = thread::spawn(move || {
        let res = child.wait();
        let (lock, cvar) = &*waiter_pair;
        if let Ok(mut slot) = lock.lock() {
            *slot = Some(res);
            cvar.notify_all();
        }
    });

    let deadline = start + timeout;
    let (lock, cvar) = &*wait_pair;
    let mut timed_out = false;
    let mut cancelled_reason: Option<String> = None;
    let mut received_signal: Option<libc::c_int> = None;
    let mut exit_result: Option<std::io::Result<ExitStatus>> = None;
    let mut app_alive_at_end: Option<bool> = None;
    let mut app_died_before_timeout = false;
    let mut next_launchctl_probe = start + Duration::from_millis(250);

    {
        let mut guard = lock
            .lock()
            .map_err(|_| anyhow::anyhow!("child waiter mutex poisoned"))?;
        while guard.is_none() {
            if let Some(sig) = sig_guard.as_ref().and_then(|g| g.caught_signal()) {
                received_signal = Some(sig);
                cancelled_reason = Some(format!("signal {sig} ({})", unix_signal_name(sig)));
                break;
            }
            if cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
                cancelled_reason = Some("request cancelled".to_string());
                break;
            }
            let mut app_pid = observed_app_pid.load(Ordering::Acquire);
            let now = Instant::now();

            // `xcrun simctl launch --console` block-buffers its stdout when attached to a pipe, so
            // `<bundle_id>: <pid>` may not flush until exit. Probe `launchctl list` periodically
            // until the running app PID is observed (once discovered, we check liveness via
            // `kill(pid, 0)` with zero extra subprocesses).
            if app_pid == 0 && now >= next_launchctl_probe {
                if let Some((u, b)) = terminate_target {
                    drop(guard);
                    let pid_opt = query_sim_app_running_pid(u, b);
                    guard = lock
                        .lock()
                        .map_err(|_| anyhow::anyhow!("child waiter mutex poisoned"))?;
                    if guard.is_some() {
                        break;
                    }
                    if let Some(pid) = pid_opt {
                        observed_app_pid.store(pid, Ordering::Release);
                        app_pid = pid;
                    }
                }
                next_launchctl_probe = Instant::now() + Duration::from_millis(400);
            }

            if app_pid > 0 && !is_process_alive(app_pid as libc::pid_t) {
                app_died_before_timeout = true;
                app_alive_at_end = Some(false);
                // Give `simctl launch --console` a brief grace window to exit on its own and flush
                // final diagnostics before terminating it.
                #[cfg(test)]
                const DEAD_APP_DRAIN_MS: u64 = 50;
                #[cfg(not(test))]
                const DEAD_APP_DRAIN_MS: u64 = 500;
                let drain_deadline = Instant::now() + Duration::from_millis(DEAD_APP_DRAIN_MS);
                while guard.is_none() {
                    let now = Instant::now();
                    if now >= drain_deadline {
                        break;
                    }
                    let (new_guard, _) = cvar
                        .wait_timeout(guard, drain_deadline.saturating_duration_since(now))
                        .map_err(|_| anyhow::anyhow!("child condvar wait poisoned"))?;
                    guard = new_guard;
                }
                exit_result = guard.take();
                break;
            }

            let now = Instant::now();
            if now >= deadline {
                if app_pid > 0 {
                    let alive = is_process_alive(app_pid as libc::pid_t);
                    app_alive_at_end = Some(alive);
                    if !alive {
                        app_died_before_timeout = true;
                    }
                } else if let Some((u, b)) = terminate_target {
                    drop(guard);
                    let pid_opt = query_sim_app_running_pid(u, b);
                    guard = lock
                        .lock()
                        .map_err(|_| anyhow::anyhow!("child waiter mutex poisoned"))?;
                    match pid_opt {
                        Some(pid) => {
                            observed_app_pid.store(pid, Ordering::Release);
                            let alive = is_process_alive(pid as libc::pid_t);
                            app_alive_at_end = Some(alive);
                            if !alive {
                                app_died_before_timeout = true;
                            }
                        }
                        None => {
                            app_alive_at_end = Some(false);
                        }
                    }
                }
                timed_out = true;
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let slice = remaining.min(Duration::from_millis(10));
            let (new_guard, _) = cvar
                .wait_timeout(guard, slice)
                .map_err(|_| anyhow::anyhow!("child condvar wait poisoned"))?;
            guard = new_guard;
        }
        if !timed_out && cancelled_reason.is_none() && !app_died_before_timeout {
            exit_result = guard.take();
            let app_pid = observed_app_pid.load(Ordering::Acquire);
            if app_pid > 0 {
                let alive = is_process_alive(app_pid as libc::pid_t);
                app_alive_at_end = Some(alive);
                if !alive {
                    app_died_before_timeout = true;
                }
            } else if let Some((u, b)) = terminate_target {
                drop(guard);
                if query_sim_app_running_pid(u, b).is_none() {
                    app_alive_at_end = Some(false);
                    app_died_before_timeout = true;
                }
            }
        }
    }

    let needs_kill = timed_out
        || cancelled_reason.is_some()
        || (app_died_before_timeout && exit_result.is_none());
    if needs_kill {
        on_stop();
        let raw_pid = child_pid as libc::pid_t;
        signal_process_group_and_pid(raw_pid, libc::SIGTERM);
        let grace_deadline = Instant::now() + Duration::from_secs(2);
        let mut guard = lock
            .lock()
            .map_err(|_| anyhow::anyhow!("child waiter mutex poisoned"))?;
        while guard.is_none() {
            let now = Instant::now();
            if now >= grace_deadline {
                break;
            }
            let (new_guard, _) = cvar
                .wait_timeout(guard, grace_deadline.saturating_duration_since(now))
                .map_err(|_| anyhow::anyhow!("child condvar wait poisoned"))?;
            guard = new_guard;
        }
        if guard.is_none() {
            signal_process_group_and_pid(raw_pid, libc::SIGKILL);
        }
        drop(guard);
    } else {
        on_stop();
    }

    let _waiter_join = waiter_handle.join();
    watchdog.disarm();

    if exit_result.is_none()
        && let Ok(mut guard) = lock.lock()
    {
        exit_result = guard.take();
    }

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    let (exit_code, exit_signal) = match exit_result {
        Some(Ok(status)) => (status.code(), status.signal()),
        Some(Err(err)) => return Err(err).context("waiting for child command"),
        None => (None, None),
    };

    let final_observed_pid = {
        let p = observed_app_pid.load(Ordering::Acquire);
        if p > 0 {
            Some(p)
        } else {
            watch_bundle_id.and_then(|bid| {
                let text = String::from_utf8_lossy(&stdout);
                parse_simctl_launched_pid(&text, bid)
            })
        }
    };

    if cancelled_reason.is_some() {
        on_cancel_cleanup();
    }

    // Restore previous signal handlers before re-raising the received signal in CLI mode so we
    // never swallow SIGINT/SIGTERM/SIGHUP.
    if let Some(sig) = received_signal {
        if let Some(guard) = sig_guard {
            guard.restore_and_reraise(sig);
        }
    } else {
        drop(sig_guard);
    }

    Ok(CancellableCommandOutput {
        exit_code,
        exit_signal,
        timed_out,
        cancelled_reason,
        observed_app_pid: final_observed_pid,
        app_alive_at_end,
        app_died_before_timeout,
        stdout,
        stderr,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Launch an installed iOS Simulator app via `xcrun simctl launch --console` with validated
/// `SIMCTL_CHILD_*` environment variables, optional pre-launch termination, `SIGINT`/`SIGTERM`/
/// `SIGHUP` signal propagation (CLI mode), parent-death `SIGKILL` watchdog, cooperative `cancel`
/// flag (MCP mode), and an extra cancellation cleanup callback executed before signal re-raise.
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub fn launch_instrumented_sim_app_with_cancel_cleanup<C>(
    udid: &str,
    bundle_id: &str,
    spec: &SimInstrumentedLaunchSpec,
    args: &[&str],
    timeout: Duration,
    terminate_existing: bool,
    cancel: Option<Arc<AtomicBool>>,
    on_cancel_cleanup: C,
) -> Result<SimLaunchResult>
where
    C: FnMut(),
{
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    if timeout.is_zero() {
        bail!("launch timeout must be greater than zero");
    }

    let simctl_env = build_simctl_launch_env(spec)?;
    let injected_env_keys: Vec<String> = simctl_env.keys().cloned().collect();

    if terminate_existing {
        terminate_sim_app_best_effort(udid, bundle_id);
    }

    let mut cmd = Command::new(XCRUN_BIN);
    cmd.args(["simctl", "launch", "--console", udid, bundle_id])
        .args(args)
        .envs(&simctl_env);

    let out = run_cancellable_pgid_command(
        cmd,
        timeout,
        cancel,
        Some(bundle_id),
        Some((udid, bundle_id)),
        || {
            terminate_sim_app_best_effort(udid, bundle_id);
        },
        on_cancel_cleanup,
    )?;

    if let Some(reason) = out.cancelled_reason {
        bail!(
            "instrumented simulator launch interrupted ({reason}) for '{bundle_id}' on {udid}; child simctl and simulator app terminated cleanly"
        );
    }

    Ok(SimLaunchResult {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        exit_code: out.exit_code,
        exit_signal: out.exit_signal,
        timed_out: out.timed_out,
        launched_pid: out.observed_app_pid,
        app_alive_at_end: out.app_alive_at_end,
        app_died_before_timeout: out.app_died_before_timeout,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        elapsed_ms: out.elapsed_ms,
        injected_env_keys,
    })
}

/// Non-macOS stub returning an explicit error when `xcrun simctl` is unavailable.
#[cfg(not(target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
pub fn launch_instrumented_sim_app_with_cancel_cleanup<C>(
    _udid: &str,
    _bundle_id: &str,
    _spec: &SimInstrumentedLaunchSpec,
    _args: &[&str],
    _timeout: Duration,
    _terminate_existing: bool,
    _cancel: Option<Arc<AtomicBool>>,
    _on_cancel_cleanup: C,
) -> Result<SimLaunchResult>
where
    C: FnMut(),
{
    bail!("instrumented iOS Simulator launch requires macOS with xcrun simctl")
}

/// Launch an installed iOS Simulator app via `xcrun simctl launch --console` with validated
/// `SIMCTL_CHILD_*` environment variables, optional pre-launch termination, `SIGINT`/`SIGTERM`/
/// `SIGHUP` signal propagation (CLI mode), and optional cooperative `cancel` flag (used by MCP
/// request cancellation).
///
/// Spawns `simctl` in its own process group (`setpgid(0, 0)`) guarded by a parent-death watchdog
/// so timeout, `SIGINT`/`SIGTERM`/`SIGHUP`, `SIGKILL`, or MCP cancellation terminates both the
/// child `simctl` process group and the launched simulator app cleanly with zero orphan processes.
pub fn launch_instrumented_sim_app_cancellable(
    udid: &str,
    bundle_id: &str,
    spec: &SimInstrumentedLaunchSpec,
    args: &[&str],
    timeout: Duration,
    terminate_existing: bool,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<SimLaunchResult> {
    launch_instrumented_sim_app_with_cancel_cleanup(
        udid,
        bundle_id,
        spec,
        args,
        timeout,
        terminate_existing,
        cancel,
        || {},
    )
}
