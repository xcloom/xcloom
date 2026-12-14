//! Simulator motion clip capture orchestration, `SIGINT`-first process-group teardown, and watchdog supervision.

use super::mp4::{validate_mp4_bytes, validate_recorded_clip_completeness};
use super::store::{
    cleanup_stale_dead_pid_record_files, read_regular_file_nofollow_bounded,
    remove_regular_file_nofollow, write_file_atomically_nofollow, write_started_marker_nofollow,
    TempFileGuard,
};
use super::{
    read_node_record_lock_warning, MotionRecordCancel, MotionVideoError, NodeMotionVideo,
    RecordLockWarning, MAX_MOTION_VIDEO_BYTES, MAX_RECORD_DURATION_SECS, MIN_RECORD_DURATION_SECS,
    RECORD_LOCK_WARNING_FILENAME,
};
use crate::dag::{validate_node_id, CanvasWorkspace};
use anyhow::{bail, Context, Result};
#[cfg(unix)]
use chrono::Utc;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
#[cfg(unix)]
use xcloom_core::process_guard::{
    signal_process_group_and_pid, ParentDeathWatchdog, ParentDeathWatchdogSpec, WatchdogAction,
};

/// Strictly validate an explicit iOS Simulator UUID (rejecting empty, `"booted"`, or non-UUID strings).
///
/// Delegates to [`xcloom_sim::validate_strict_sim_udid`] as the workspace's single source of truth.
pub fn validate_explicit_simulator_udid(
    raw: &str,
) -> std::result::Result<String, MotionVideoError> {
    xcloom_sim::validate_strict_sim_udid(raw)
        .map(xcloom_sim::SimUdid::into_inner)
        .map_err(|err| MotionVideoError::BadRequest(err.to_string()))
}

/// Validate recording duration bounds (`1..=15` seconds).
pub fn validate_record_duration_secs(
    duration_secs: u64,
) -> std::result::Result<u64, MotionVideoError> {
    if !(MIN_RECORD_DURATION_SECS..=MAX_RECORD_DURATION_SECS).contains(&duration_secs) {
        return Err(MotionVideoError::BadRequest(format!(
            "duration_secs must be between {MIN_RECORD_DURATION_SECS} and {MAX_RECORD_DURATION_SECS} (got {duration_secs})"
        )));
    }
    Ok(duration_secs)
}

/// Confirm via `xcrun simctl list devices -j` that `udid` exists and is currently `Booted`.
pub fn ensure_simulator_is_booted(udid: &str) -> Result<()> {
    let canonical = validate_explicit_simulator_udid(udid).map_err(anyhow::Error::new)?;
    let out = xcloom_core::simctl_runner::SimctlCommand::list_devices()
        .output()
        .context("running `xcrun simctl list devices -j`")?;
    if !out.status.success() {
        bail!(
            "`xcrun simctl list devices -j` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
        .context("parsing JSON from `xcrun simctl list devices -j`")?;
    let devices_map = parsed
        .get("devices")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            anyhow::anyhow!("unexpected `simctl list devices -j` output: missing `devices`")
        })?;

    for list in devices_map.values() {
        if let Some(arr) = list.as_array() {
            for dev in arr {
                let dev_udid = dev
                    .get("udid")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if dev_udid.eq_ignore_ascii_case(&canonical) {
                    let state = dev
                        .get("state")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("Unknown");
                    if state == "Booted" {
                        return Ok(());
                    }
                    bail!(
                        "unavailable: simulator {canonical} is in state '{state}' (must be Booted; boot it explicitly with `xcloom sim boot {canonical}` or `xcrun simctl boot {canonical}` first)"
                    );
                }
            }
        }
    }
    bail!("unavailable: simulator {canonical} was not found in `xcrun simctl list devices -j`")
}

/// Format the portable simulator recovery command for `sim_udid`.
pub fn format_portable_recovery_cmd(sim_udid: Option<&str>) -> String {
    match sim_udid {
        Some(u) if !u.trim().is_empty() => {
            format!("xcrun simctl shutdown {u} && xcloom sim boot {u}")
        }
        _ => "xcrun simctl shutdown <udid> && xcloom sim boot <udid>".to_string(),
    }
}

/// Format the explicit simulator recording lock warning and portable recovery command for `sim_udid`.
pub fn format_lock_recovery_hint(sim_udid: Option<&str>) -> String {
    let rec = format_portable_recovery_cmd(sim_udid);
    match sim_udid {
        Some(u) if !u.trim().is_empty() => format!(
            "simulator {u} recording lock may not have been released; retry recording first, or recover with: {rec}"
        ),
        _ => format!(
            "simulator recording lock may not have been released; retry recording first, or recover with: {rec}"
        ),
    }
}

/// RAII guard for a child spawned in its own process group (`setpgid(0, 0)`), guaranteeing clean
/// **`SIGINT`-first** signal teardown (so `simctl io recordVideo` always flushes and releases the
/// simulator host recording lock) before escalating to `SIGTERM` -> `SIGKILL` + `wait()`.
struct ChildProcessGroupGuard {
    child: Option<Child>,
    pid: u32,
    sigint_grace: Duration,
    term_grace: Duration,
}

impl ChildProcessGroupGuard {
    fn new(child: Child, sigint_grace: Duration, term_grace: Duration) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
            sigint_grace,
            term_grace,
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    #[cfg(unix)]
    fn signal_group(&self, sig: libc::c_int) {
        if self.pid > 0 {
            signal_process_group_and_pid(self.pid as libc::pid_t, sig);
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => {
                let status = c.try_wait()?;
                if status.is_some() {
                    self.child = None;
                }
                Ok(status)
            }
            None => Ok(None),
        }
    }

    fn wait_bounded_with_condvar(
        &mut self,
        gate: &(Mutex<bool>, Condvar),
        timeout: Duration,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(Some(status));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let step = (deadline - now).min(Duration::from_millis(10));
            let (lock, cv) = gate;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (_guard, _) = cv
                .wait_timeout(guard, step)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Gracefully stop and reap the child process group by ALWAYS sending `SIGINT` first,
    /// re-sending `SIGINT` once midway through `int_grace` if still alive (in case an early
    /// `SIGINT` was swallowed during `simctl` init), and only escalating to `SIGTERM` -> `SIGKILL`
    /// after `int_grace` expires.
    ///
    /// Returns `(exited_on_sigint, exit_status)`.
    fn graceful_stop_and_reap(
        &mut self,
        int_grace: Duration,
    ) -> (bool, Option<std::process::ExitStatus>) {
        if self.child.is_none() {
            return (true, None);
        }
        let gate = (Mutex::new(false), Condvar::new());
        #[cfg(unix)]
        {
            let first_wait = (int_grace / 2)
                .max(Duration::from_millis(40))
                .min(int_grace);
            let second_wait = int_grace.saturating_sub(first_wait);
            self.signal_group(libc::SIGINT);
            if let Ok(Some(st)) = self.wait_bounded_with_condvar(&gate, first_wait) {
                return (true, Some(st));
            }
            if !second_wait.is_zero() {
                // Re-send SIGINT once before escalating to SIGTERM/SIGKILL.
                self.signal_group(libc::SIGINT);
                if let Ok(Some(st)) = self.wait_bounded_with_condvar(&gate, second_wait) {
                    return (true, Some(st));
                }
            }
            self.signal_group(libc::SIGTERM);
            if let Ok(Some(st)) = self.wait_bounded_with_condvar(&gate, self.term_grace) {
                return (false, Some(st));
            }
            self.signal_group(libc::SIGKILL);
        }
        if let Some(mut c) = self.child.take() {
            #[cfg(not(unix))]
            {
                let kill_res = c.kill();
                drop(kill_res);
            }
            let st = c.wait().ok();
            return (false, st);
        }
        (false, None)
    }
}

impl Drop for ChildProcessGroupGuard {
    fn drop(&mut self) {
        let grace = self.sigint_grace;
        self.graceful_stop_and_reap(grace);
    }
}

#[derive(Debug)]
pub(super) struct PgidRecordingOutcome {
    #[allow(dead_code)]
    pub(super) pid: u32,
    pub(super) stderr_text: String,
    pub(super) escalated_after_sigint: bool,
    pub(super) exit_status: Option<std::process::ExitStatus>,
}

fn exit_status_signal(status: Option<std::process::ExitStatus>) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.and_then(|s| s.signal())
    }
    #[cfg(not(unix))]
    {
        drop(status);
        None
    }
}

/// Configuration for building/spawning a parent-death watchdog around a motion clip recorder.
#[cfg(unix)]
pub(super) struct MotionWatchdogConfig<'a> {
    pub(super) target_pgid: u32,
    pub(super) start_wait: Duration,
    pub(super) sigint_grace: Duration,
    pub(super) term_grace: Duration,
    pub(super) started_marker_path: Option<PathBuf>,
    pub(super) cleanup_target: Option<&'a Path>,
    pub(super) warning_state_path: Option<PathBuf>,
    pub(super) sim_udid_for_hint: Option<&'a str>,
}

#[cfg(unix)]
pub(super) fn build_motion_recording_watchdog_spec(
    cfg: &MotionWatchdogConfig<'_>,
) -> ParentDeathWatchdogSpec {
    let half_int = (cfg.sigint_grace / 2).max(Duration::from_millis(50));
    let mut on_death = Vec::new();
    if let Some(ref mk) = cfg.started_marker_path {
        on_death.push(WatchdogAction::RemoveFile { path: mk.clone() });
    }
    if let Some(target) = cfg.cleanup_target {
        on_death.push(WatchdogAction::RemoveFile {
            path: target.to_path_buf(),
        });
        if let (Some(dir), Some(fname)) =
            (target.parent(), target.file_name().and_then(|s| s.to_str()))
        {
            on_death.push(WatchdogAction::RemoveGlob {
                dir: dir.to_path_buf(),
                prefix: format!("{fname}."),
            });
        }
    }
    let mut on_unclean_stop = Vec::new();
    if let Some(ref warn_path) = cfg.warning_state_path {
        let payload = RecordLockWarning {
            udid: cfg.sim_udid_for_hint.unwrap_or("").to_string(),
            recorded_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            warning: format_lock_recovery_hint(cfg.sim_udid_for_hint),
            recovery_cmd: format_portable_recovery_cmd(cfg.sim_udid_for_hint),
        };
        if let Ok(mut bytes) = serde_json::to_vec(&payload) {
            bytes.push(b'\n');
            on_unclean_stop.push(WatchdogAction::WriteFile {
                path: warn_path.clone(),
                content: bytes,
            });
        }
    }
    ParentDeathWatchdogSpec {
        target_pgid: cfg.target_pgid,
        signal_steps: vec![
            (libc::SIGINT, half_int),
            (libc::SIGINT, half_int),
            (libc::SIGTERM, cfg.term_grace),
            (libc::SIGKILL, Duration::ZERO),
        ],
        wait_for_file_before_signal: cfg.started_marker_path.clone().map(|p| (p, cfg.start_wait)),
        on_death,
        on_unclean_stop,
    }
}

#[cfg(unix)]
fn spawn_motion_recording_watchdog(cfg: &MotionWatchdogConfig<'_>) -> Option<ParentDeathWatchdog> {
    let wd_spec = build_motion_recording_watchdog_spec(cfg);
    #[cfg(test)]
    xcloom_core::process_guard::register_test_watchdog_entrypoint(
        "motion_video::tests::xcloom_canvas_watchdog_test_entrypoint",
    );
    match ParentDeathWatchdog::spawn(&wd_spec) {
        Ok(wd) => Some(wd),
        Err(err) => {
            eprintln!(
                "xcloom-canvas: warning: parent-death watchdog unavailable for recorder pid {}: {err:#}",
                cfg.target_pgid
            );
            None
        }
    }
}

/// Format a stderr notice for a persisted [`RecordLockWarning`] without duplicating the recovery
/// command, and report whether a successful recording on `target_udid` may remove that warning.
pub(super) fn format_prior_lock_warning_notice(
    node_id: &str,
    target_udid: &str,
    prev_warn: &RecordLockWarning,
) -> (String, bool) {
    let other_device =
        !prev_warn.udid.is_empty() && !prev_warn.udid.eq_ignore_ascii_case(target_udid);
    let body = if !prev_warn.recovery_cmd.is_empty()
        && prev_warn.warning.contains(&prev_warn.recovery_cmd)
    {
        prev_warn.warning.clone()
    } else if !prev_warn.recovery_cmd.is_empty() {
        format!(
            "{} (recover with: {})",
            prev_warn.warning, prev_warn.recovery_cmd
        )
    } else {
        prev_warn.warning.clone()
    };
    let msg = if other_device {
        format!(
            "xcloom-canvas: warning: previous recording on node '{node_id}' recorded a possible simulator lock wedge on another device '{}' (not target '{}'; preserving that warning; recorded_at={}): {}",
            prev_warn.udid, target_udid, prev_warn.recorded_at, body
        )
    } else {
        format!(
            "xcloom-canvas: warning: previous recording on node '{node_id}' recorded a possible simulator lock wedge ({}): {}",
            prev_warn.recorded_at, body
        )
    };
    (msg, !other_device)
}

/// Timing and cleanup budgets for [`run_pgid_recording_command`].
pub(super) struct PgidRecordingConfig<'a> {
    pub(super) duration: Duration,
    pub(super) start_timeout: Duration,
    pub(super) sigint_grace: Duration,
    pub(super) cancel_sigint_grace: Duration,
    pub(super) term_grace: Duration,
    pub(super) cleanup_target: Option<&'a Path>,
    pub(super) sim_udid_for_hint: Option<&'a str>,
}

fn spawn_recording_pipe_watcher<R: Read + Send + 'static>(
    pipe: R,
    started_gate: Arc<(Mutex<bool>, Condvar)>,
    started_marker_path: Option<PathBuf>,
    capture_buf: Option<Arc<Mutex<String>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if line.to_ascii_lowercase().contains("recording started") {
                if let Some(ref mp) = started_marker_path {
                    write_started_marker_nofollow(mp);
                }
                let (lock, cv) = &*started_gate;
                let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
                *started = true;
                cv.notify_all();
            }
            if let Some(ref buf) = capture_buf {
                let mut b = buf.lock().unwrap_or_else(|e| e.into_inner());
                if b.len() < 8192 {
                    b.push_str(&line);
                }
            }
            line.clear();
        }
    })
}

pub(super) fn run_pgid_recording_command(
    mut cmd: Command,
    cfg: &PgidRecordingConfig<'_>,
    cancel: &MotionRecordCancel,
) -> Result<PgidRecordingOutcome> {
    if cancel.is_cancelled() {
        bail!("motion clip recording cancelled before launch");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setpgid(0, 0) is async-signal-safe and isolates child + grandchildren in one group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let child = cmd.spawn().context("spawning motion clip recorder")?;
    let pid = child.id();
    let mut guard = ChildProcessGroupGuard::new(child, cfg.cancel_sigint_grace, cfg.term_grace);

    let started_marker_path = cfg
        .cleanup_target
        .and_then(Path::parent)
        .map(|dir| dir.join(format!(".xcloom-record-started-{pid}.flag")));
    let _marker_guard = started_marker_path.clone().map(TempFileGuard::new);
    let warning_state_path = cfg
        .cleanup_target
        .and_then(Path::parent)
        .map(|dir| dir.join(RECORD_LOCK_WARNING_FILENAME));

    #[cfg(unix)]
    let mut watchdog = spawn_motion_recording_watchdog(&MotionWatchdogConfig {
        target_pgid: pid,
        start_wait: cfg.start_timeout,
        sigint_grace: cfg.cancel_sigint_grace,
        term_grace: cfg.term_grace,
        started_marker_path: started_marker_path.clone(),
        cleanup_target: cfg.cleanup_target,
        warning_state_path,
        sim_udid_for_hint: cfg.sim_udid_for_hint,
    });
    #[cfg(not(unix))]
    let _ = warning_state_path;

    let started_gate = Arc::new((Mutex::new(false), Condvar::new()));
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let marker_for_stderr = started_marker_path.clone();
    let marker_for_stdout = started_marker_path;

    let stderr_handle = guard
        .child_mut()
        .and_then(|c| c.stderr.take())
        .map(|stderr| {
            spawn_recording_pipe_watcher(
                stderr,
                Arc::clone(&started_gate),
                marker_for_stderr,
                Some(Arc::clone(&stderr_buf)),
            )
        });

    let stdout_handle = guard
        .child_mut()
        .and_then(|c| c.stdout.take())
        .map(|stdout| {
            spawn_recording_pipe_watcher(stdout, Arc::clone(&started_gate), marker_for_stdout, None)
        });

    let join_pipes = |sh: Option<std::thread::JoinHandle<()>>,
                      oh: Option<std::thread::JoinHandle<()>>| {
        if let Some(h) = sh {
            drop(h.join());
        }
        if let Some(h) = oh {
            drop(h.join());
        }
    };

    // Wait boundedly for "Recording started". CRITICAL: if cancellation arrives BEFORE
    // "Recording started", keep waiting up to `start_timeout` so `simctl io recordVideo` installs
    // its SIGINT handler first; sending SIGINT before handler setup kills it with default signal 2
    // and leaves the simulator stuck with "Host recording is already in progress".
    let start_deadline = Instant::now() + cfg.start_timeout;
    let mut saw_recording_started = false;
    loop {
        if let Some(early) = guard.try_wait()? {
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let stderr_text = stderr_buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .trim()
                .to_string();
            if let Some(sig) = exit_status_signal(Some(early)) {
                bail!(
                    "recorder killed by signal {sig} before recording started ({stderr_text}); {}",
                    format_lock_recovery_hint(cfg.sim_udid_for_hint)
                );
            }
            bail!("recorder exited before recording started ({early}): {stderr_text}");
        }
        {
            let (lock, cv) = &*started_gate;
            let started = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *started {
                saw_recording_started = true;
                break;
            }
            let now = Instant::now();
            if now >= start_deadline {
                break;
            }
            let step = (start_deadline - now).min(Duration::from_millis(25));
            let (_g, _) = cv
                .wait_timeout(started, step)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    // If cancellation arrived during startup, stop now (after "Recording started" if observed, or
    // with an explicit lock-recovery warning if start_timeout expired before "Recording started").
    if cancel.is_cancelled() {
        let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cfg.cancel_sigint_grace);
        #[cfg(unix)]
        if let Some(mut wd) = watchdog.take() {
            wd.disarm();
        }
        join_pipes(stderr_handle, stdout_handle);
        let killed_sig = exit_status_signal(exit_status);
        if !saw_recording_started || !clean_sigint || killed_sig.is_some() {
            bail!(
                "motion clip recording cancelled during startup (started={saw_recording_started}, clean_sigint={clean_sigint}, signal={killed_sig:?}); {}",
                format_lock_recovery_hint(cfg.sim_udid_for_hint)
            );
        }
        bail!("motion clip recording cancelled");
    }

    // Bounded Condvar wait for `duration`, waking immediately on cancel or premature exit.
    let record_deadline = Instant::now() + cfg.duration;
    loop {
        if cancel.is_cancelled() {
            let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cfg.cancel_sigint_grace);
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let killed_sig = exit_status_signal(exit_status);
            if !clean_sigint || killed_sig.is_some() {
                bail!(
                    "motion clip recording cancelled (clean_sigint={clean_sigint}, signal={killed_sig:?}); {}",
                    format_lock_recovery_hint(cfg.sim_udid_for_hint)
                );
            }
            bail!("motion clip recording cancelled");
        }
        if let Some(early) = guard.try_wait()? {
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let stderr_text = stderr_buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .trim()
                .to_string();
            if let Some(sig) = exit_status_signal(Some(early)) {
                bail!(
                    "recorder killed prematurely by signal {sig} ({stderr_text}); {}",
                    format_lock_recovery_hint(cfg.sim_udid_for_hint)
                );
            }
            bail!("recorder exited prematurely ({early}): {stderr_text}");
        }
        let now = Instant::now();
        if now >= record_deadline {
            break;
        }
        let step = (record_deadline - now).min(Duration::from_millis(50));
        if cancel.wait_step(step) {
            let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cfg.cancel_sigint_grace);
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let killed_sig = exit_status_signal(exit_status);
            if !clean_sigint || killed_sig.is_some() {
                bail!(
                    "motion clip recording cancelled (clean_sigint={clean_sigint}, signal={killed_sig:?}); {}",
                    format_lock_recovery_hint(cfg.sim_udid_for_hint)
                );
            }
            bail!("motion clip recording cancelled");
        }
    }

    // Normal finish: ALWAYS send SIGINT first so `simctl io recordVideo` flushes `moov` cleanly.
    let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cfg.sigint_grace);
    let escalated_after_sigint = !clean_sigint;

    #[cfg(unix)]
    if let Some(mut wd) = watchdog.take() {
        wd.disarm();
    }

    join_pipes(stderr_handle, stdout_handle);
    let stderr_text = stderr_buf
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .trim()
        .to_string();

    Ok(PgidRecordingOutcome {
        pid: guard.pid().max(pid),
        stderr_text,
        escalated_after_sigint,
        exit_status,
    })
}

/// Record a real H.264 MP4 clip from a booted iOS Simulator (`xcrun simctl io <udid> recordVideo
/// --codec=h264 --force`), cleanly flush the `moov` atom via `SIGINT`, validate the MP4, and
/// attach it to `node_id` in `ws`.
pub fn record_sim_motion_clip(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    udid: &str,
    duration_secs: u64,
    out_path: Option<&Path>,
) -> Result<NodeMotionVideo> {
    let cancel = MotionRecordCancel::new();
    record_sim_motion_clip_with_cancel(ws, node_id, udid, duration_secs, out_path, &cancel)
}

pub(super) struct RecordClipRuntime<'a> {
    pub(super) check_booted: &'a mut dyn FnMut(&str) -> Result<()>,
    pub(super) build_recorder_cmd: &'a mut dyn FnMut(&str, &Path) -> Command,
    pub(super) duration: Duration,
    pub(super) start_timeout: Duration,
    pub(super) sigint_grace: Duration,
    pub(super) cancel_sigint_grace: Duration,
    pub(super) term_grace: Duration,
}

pub(super) fn record_sim_motion_clip_orchestrated(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    udid: &str,
    duration_secs: u64,
    out_path: Option<&Path>,
    cancel: &MotionRecordCancel,
    runtime: &mut RecordClipRuntime<'_>,
) -> Result<NodeMotionVideo> {
    validate_node_id(node_id)?;
    let canonical_udid = validate_explicit_simulator_udid(udid).map_err(anyhow::Error::new)?;
    let duration_secs = validate_record_duration_secs(duration_secs).map_err(anyhow::Error::new)?;

    if ws.get_node(node_id).is_none() {
        bail!("node '{node_id}' not found");
    }

    (runtime.check_booted)(&canonical_udid)?;

    let node_dir = ws.node_dir_confined(node_id)?;
    if let Ok(meta) = fs::symlink_metadata(&node_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "refusing symlink or non-directory node folder '{}'",
                node_dir.display()
            );
        }
    } else {
        fs::create_dir_all(&node_dir)?;
    }

    cleanup_stale_dead_pid_record_files(&node_dir);

    let lock_warning_path = node_dir.join(RECORD_LOCK_WARNING_FILENAME);
    let mut should_clear_lock_warning = true;
    if let Some(prev_warn) = read_node_record_lock_warning(ws, node_id) {
        let (notice, may_clear) =
            format_prior_lock_warning_notice(node_id, &canonical_udid, &prev_warn);
        eprintln!("{notice}");
        should_clear_lock_warning = may_clear;
    }

    // `simctl` writes the clip itself; stage it off `/Volumes/*` (TCC 513), then XCLoom copies it.
    let staging_dir = xcloom_sim::sim_capture_staging_dir()?;
    cleanup_stale_dead_pid_record_files(&staging_dir);
    let tmp_record_path = staging_dir.join(format!(
        ".simctl-record-{}-{}.mp4",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let _tmp_guard = TempFileGuard::with_sidecars(tmp_record_path.clone());

    let cmd = (runtime.build_recorder_cmd)(&canonical_udid, &tmp_record_path);

    let outcome = run_pgid_recording_command(
        cmd,
        &PgidRecordingConfig {
            duration: runtime.duration,
            start_timeout: runtime.start_timeout,
            sigint_grace: runtime.sigint_grace,
            cancel_sigint_grace: runtime.cancel_sigint_grace,
            term_grace: runtime.term_grace,
            cleanup_target: Some(&tmp_record_path),
            sim_udid_for_hint: Some(&canonical_udid),
        },
        cancel,
    )
    .with_context(|| format!("recording clip from simulator {canonical_udid}"))?;

    if outcome.escalated_after_sigint {
        bail!(
            "`xcrun simctl io {canonical_udid} recordVideo` did not flush within {}s after SIGINT (terminated; stderr: {}); {}",
            runtime.sigint_grace.as_secs(),
            outcome.stderr_text,
            format_lock_recovery_hint(Some(&canonical_udid))
        );
    }

    if let Some(sig) = exit_status_signal(outcome.exit_status) {
        bail!(
            "`xcrun simctl io {canonical_udid} recordVideo` terminated by signal {sig} instead of flushing cleanly (stderr: {}); {}",
            outcome.stderr_text,
            format_lock_recovery_hint(Some(&canonical_udid))
        );
    }

    // Re-verify the simulator is STILL Booted after recording (catches mid-recording shutdowns
    // before touching or overwriting any existing clip on the node!).
    (runtime.check_booted)(&canonical_udid).with_context(|| {
        format!(
            "simulator {canonical_udid} did not remain Booted throughout recording (exit={:?}); existing clip preserved",
            outcome.exit_status
        )
    })?;

    let mp4_bytes = read_regular_file_nofollow_bounded(&tmp_record_path, MAX_MOTION_VIDEO_BYTES)
        .map_err(|e| {
            anyhow::anyhow!(
                "failed reading recorded simulator clip: {e} (stderr: {})",
                outcome.stderr_text
            )
        })?;

    let parsed = validate_mp4_bytes(&mp4_bytes).map_err(anyhow::Error::new)?;
    validate_recorded_clip_completeness(&parsed, duration_secs)?;

    if let Some(dst) = out_path {
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = dst
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid --out filename '{}'", dst.display()))?;
        write_file_atomically_nofollow(parent, file_name, &mp4_bytes)
            .map_err(anyhow::Error::new)?;
    }

    let attached = ws.attach_motion_video_bytes(node_id, &mp4_bytes, "simctl_record")?;
    if should_clear_lock_warning && let Err(err) = remove_regular_file_nofollow(&lock_warning_path)
    {
        eprintln!(
            "xcloom-canvas: warning clearing lock warning '{}': {err}",
            lock_warning_path.display()
        );
    }
    Ok(attached)
}

/// Like [`record_sim_motion_clip`], with cooperative cancellation (`SIGINT`/`SIGTERM`/`SIGHUP` or MCP `MotionCancelGuard`).
pub fn record_sim_motion_clip_with_cancel(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    udid: &str,
    duration_secs: u64,
    out_path: Option<&Path>,
    cancel: &MotionRecordCancel,
) -> Result<NodeMotionVideo> {
    let mut check_booted = |u: &str| ensure_simulator_is_booted(u);
    let mut build_cmd = |u: &str, tmp: &Path| {
        xcloom_core::simctl_runner::SimctlCommand::io_record_video(u, "h264", true, tmp)
            .to_command()
    };
    let mut runtime = RecordClipRuntime {
        check_booted: &mut check_booted,
        build_recorder_cmd: &mut build_cmd,
        duration: Duration::from_secs(duration_secs),
        start_timeout: Duration::from_secs(5),
        sigint_grace: Duration::from_secs(12),
        cancel_sigint_grace: Duration::from_secs(3),
        term_grace: Duration::from_secs(2),
    };
    record_sim_motion_clip_orchestrated(
        ws,
        node_id,
        udid,
        duration_secs,
        out_path,
        cancel,
        &mut runtime,
    )
}
