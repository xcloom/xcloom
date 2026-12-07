//! Bounded physical-device console log capture for `xcloom run --device physical --logs`.
//!
//! Launches the app through `xcrun devicectl device process launch --console` for a bounded
//! duration and collects stdout/stderr lines. Failures (missing `devicectl`, non-macOS host, or
//! non-zero launch exit) always return an explicit error instead of silently succeeding with
//! `logs: []`.

use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_CAPTURED_LOG_LINES: usize = 500;
const DEFAULT_LAUNCH_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

fn is_devicectl_launch_confirmed_line(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    (low.contains("launched") && low.contains("pid"))
        || low.contains("waiting for ")
        || low.contains("attached to ")
}

fn is_devicectl_prelaunch_noise(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.starts_with("acquiring ")
        || low.starts_with("acquired tunnel ")
        || low.starts_with("connecting to ")
        || low.starts_with("waiting for device")
}

/// Gracefully signal `child` (`SIGINT`, then `SIGTERM`) with a bounded drain window before
/// escalating to `SIGKILL` so buffered console log lines flush before process termination.
fn terminate_console_child_with_drain(child: &mut Child, drain_timeout: Duration) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 1 {
            let half = (drain_timeout / 2).max(Duration::from_millis(25));
            for sig in [libc::SIGINT, libc::SIGTERM] {
                let _ = unsafe { libc::kill(pid, sig) };
                let phase_start = Instant::now();
                while phase_start.elapsed() < half {
                    match child.try_wait() {
                        Ok(Some(_)) => return,
                        Ok(None) => {
                            let rem = half.saturating_sub(phase_start.elapsed());
                            std::thread::sleep(rem.min(Duration::from_millis(15)));
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = drain_timeout;

    let _ = child.kill();
    let _ = child.wait();
}

/// Build `xcrun devicectl device process launch --terminate-existing --activate --console ...`.
pub(crate) fn build_devicectl_console_launch_command(dev_id: &str, bundle_id: &str) -> Command {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args([
        "devicectl",
        "device",
        "process",
        "launch",
        "--terminate-existing",
        "--activate",
        "--console",
        "--device",
        dev_id,
        bundle_id,
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Launch `bundle_id` on a physical device and capture console logs for `duration_secs` (clamped
/// to `1..=10` seconds). Returns `(resolved_device_id, log_lines)`.
pub(crate) fn launch_physical_device_with_console_logs(
    device: &str,
    bundle_id: &str,
    duration_secs: u64,
) -> Result<(String, Vec<String>)> {
    if std::env::consts::OS != "macos" {
        bail!("xcloom run --device physical --logs requires macOS with `xcrun devicectl`");
    }
    if !Path::new("/usr/bin/xcrun").is_file() {
        bail!("xcloom run --device physical --logs failed: /usr/bin/xcrun not found");
    }
    let dev_id = xcloom_sim::resolve_physical_device_id(device).with_context(|| {
        format!("xcloom run --device physical --logs: resolving physical device '{device}'")
    })?;
    // Both ends of the capture kill the app, and both go to the device kill ledger so its next
    // launch does not report them: `--terminate-existing` ends a running instance first (recorded
    // every time, as `xcloom_sim::device_launch_app` does), and stopping `devicectl --console`
    // ends the app too, because devicectl forwards catchable signals to it.
    let ledger = xcloom_core::device_kill_ledger::default_path_if_enabled();
    let record_kill = || {
        if let Some(ref path) = ledger {
            xcloom_core::device_kill_ledger::record_or_warn(
                path,
                &dev_id,
                bundle_id,
                xcloom_core::device_kill_ledger::now_ms(),
            );
        }
    };
    let started = Instant::now();
    record_kill();
    let mut on_launch_confirmed = || {
        // CoreDevice tunnel setup can take several seconds before `--terminate-existing` fires;
        // record the post-tunnel launch confirmation time too so it stays inside the window.
        if started.elapsed() >= Duration::from_secs(2) {
            record_kill();
        }
    };
    let mut on_stop = || record_kill();
    let mut cmd = build_devicectl_console_launch_command(&dev_id, bundle_id);
    let duration = Duration::from_secs(duration_secs.clamp(1, 10));
    let lines = capture_bounded_console_command_with(
        &mut cmd,
        duration,
        DEFAULT_LAUNCH_WAIT_TIMEOUT,
        DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        &mut on_launch_confirmed,
        &mut on_stop,
    )
    .with_context(|| {
        format!("xcloom run --device physical --logs: devicectl --console failed for '{bundle_id}' on {dev_id}")
    })?;
    Ok((dev_id, lines))
}

/// Spawn `cmd`, collect stdout/stderr lines up to `duration`, and fail explicitly if spawning
/// fails or the command exits with a non-zero status before the capture window completes.
#[cfg(test)]
pub(crate) fn capture_bounded_console_command(
    cmd: &mut Command,
    duration: Duration,
) -> Result<Vec<String>> {
    capture_bounded_console_command_with(
        cmd,
        duration,
        duration,
        DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        &mut || {},
        &mut || {},
    )
}

/// Spawn `cmd`, wait up to `launch_wait_timeout` for launch confirmation (or the first non-status
/// output line) before counting the `duration` capture window, then send `SIGINT` -> `SIGTERM`
/// with a bounded `drain_timeout` before escalating to `SIGKILL`. `on_launch_confirmed` runs once
/// when launch confirmation arrives; `on_stop` runs just before the first signal, and only when
/// the command is still running.
pub(crate) fn capture_bounded_console_command_with(
    cmd: &mut Command,
    duration: Duration,
    launch_wait_timeout: Duration,
    drain_timeout: Duration,
    on_launch_confirmed: &mut dyn FnMut(),
    on_stop: &mut dyn FnMut(),
) -> Result<Vec<String>> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .context("spawning `xcrun devicectl device process launch --console`")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let out_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let err_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let launch_confirmed_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));

    let out_buf = out_lines.clone();
    let out_launch = launch_confirmed_at.clone();
    let out_thread = std::thread::spawn(move || {
        if let Some(pipe) = stdout {
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if (is_devicectl_launch_confirmed_line(trimmed)
                    || !is_devicectl_prelaunch_noise(trimmed))
                    && let Ok(mut ts) = out_launch.lock()
                {
                    ts.get_or_insert_with(Instant::now);
                }
                if let Ok(mut guard) = out_buf.lock()
                    && guard.len() < MAX_CAPTURED_LOG_LINES
                {
                    guard.push(trimmed.to_string());
                }
            }
        }
    });

    let err_buf = err_lines.clone();
    let err_launch = launch_confirmed_at.clone();
    let err_thread = std::thread::spawn(move || {
        if let Some(pipe) = stderr {
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if is_devicectl_launch_confirmed_line(trimmed)
                    && let Ok(mut ts) = err_launch.lock()
                {
                    ts.get_or_insert_with(Instant::now);
                }
                if let Ok(mut guard) = err_buf.lock()
                    && guard.len() < MAX_CAPTURED_LOG_LINES
                {
                    guard.push(trimmed.to_string());
                }
            }
        }
    });

    let spawned_at = Instant::now();
    let hard_deadline = spawned_at + launch_wait_timeout.saturating_add(duration);
    let mut early_status = None;
    let mut launch_notified = false;
    loop {
        if let Some(status) = child
            .try_wait()
            .context("polling devicectl console child")?
        {
            early_status = Some(status);
            break;
        }
        let now = Instant::now();
        let confirmed = launch_confirmed_at.lock().ok().and_then(|g| *g);
        if confirmed.is_some() && !launch_notified {
            launch_notified = true;
            on_launch_confirmed();
        }
        let done = match confirmed {
            Some(c_at) => now.saturating_duration_since(c_at) >= duration,
            None => now.saturating_duration_since(spawned_at) >= launch_wait_timeout,
        };
        if done || now >= hard_deadline {
            break;
        }
        let target_deadline = match confirmed {
            Some(c_at) => (c_at + duration).min(hard_deadline),
            None => (spawned_at + launch_wait_timeout).min(hard_deadline),
        };
        let rem = target_deadline.saturating_duration_since(now);
        std::thread::sleep(rem.min(Duration::from_millis(20)));
    }

    if early_status.is_none() {
        on_stop();
        terminate_console_child_with_drain(&mut child, drain_timeout);
    }

    let _ = out_thread.join();
    let _ = err_thread.join();

    let mut captured = out_lines.lock().map(|g| g.clone()).unwrap_or_default();
    let captured_err = err_lines.lock().map(|g| g.clone()).unwrap_or_default();

    if let Some(status) = early_status
        && !status.success()
    {
        let detail = if !captured_err.is_empty() {
            captured_err.join(" | ")
        } else if !captured.is_empty() {
            captured.join(" | ")
        } else {
            format!("exited with status {status}")
        };
        bail!("console process launch failed ({status}): {detail}");
    }

    for line in captured_err {
        if captured.len() < MAX_CAPTURED_LOG_LINES {
            captured.push(line);
        }
    }
    Ok(captured)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_capture_waits_for_launch_confirmation_and_drains_on_sigint() {
        // Simulates `devicectl`: prints pre-launch tunnel status, waits briefly, prints launch
        // confirmation, then handles SIGINT by flushing a buffered final log line before exiting.
        #[cfg(target_os = "macos")]
        let sh = "/bin/dash";
        #[cfg(not(target_os = "macos"))]
        let sh = "/bin/sh";
        let mut cmd = Command::new(sh);
        cmd.args([
            "-c",
            "trap 'echo flushed-on-sigint; kill \"$spid\" 2>/dev/null; exit 0' INT TERM; \
             echo 'Acquired tunnel connection to device.'; \
             sleep 0.02; \
             echo 'Launched application com.example.App with pid 4242'; \
             echo 'runtime-line-1'; \
             sleep 10 & spid=$!; wait \"$spid\"",
        ]);
        let mut launches = 0;
        let mut stops = 0;
        let lines = capture_bounded_console_command_with(
            &mut cmd,
            Duration::from_millis(50),
            Duration::from_secs(2),
            Duration::from_millis(600),
            &mut || launches += 1,
            &mut || stops += 1,
        )
        .unwrap();
        assert_eq!(launches, 1, "launch confirmation is reported once");
        assert_eq!(stops, 1, "stopping the console is reported once");
        assert!(
            lines.iter().any(|l| l.contains("runtime-line-1")),
            "expected post-launch line, got: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("flushed-on-sigint")),
            "expected graceful SIGINT/SIGTERM drain before SIGKILL, got: {lines:?}"
        );
    }
}
