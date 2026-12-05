use super::platform_unix::arm_and_wait_for_trigger;
use super::signals::{is_process_alive, signal_process_group_and_pid};
use super::spec::{
    validate_remove_glob, wait_briefly, ParentDeathWatchdogSpec, WatchdogAction, WatchdogEnvelope,
    DEFAULT_WATCHDOG_EXEC_TIMEOUT_MS, WATCHDOG_LOCK_FD_ENV, WATCHDOG_PROTOCOL_ENV,
    WATCHDOG_PROTOCOL_VERSION, WATCHDOG_READY_FD_ENV, WATCHDOG_SPEC_ENV,
};
use anyhow::{bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn is_pid_zombie(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
            return false;
        }
        const SZOMB: u32 = 5;
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let rc = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            )
        };
        rc <= 0 || (rc == size && info.pbi_status == SZOMB)
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(after_comm) = stat.rsplit_once(')')
        {
            return after_comm.1.trim_start().starts_with('Z');
        }
        false
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        false
    }
}

pub(super) fn is_pgid_or_pid_running(target_pgid: u32) -> bool {
    if target_pgid == 0 {
        return false;
    }
    let pid = target_pgid as libc::pid_t;
    if is_process_alive(pid) {
        return !is_pid_zombie(target_pgid);
    }
    let pg_rc = unsafe { libc::kill(-pid, 0) };
    if pg_rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn remove_regular_non_symlink(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
    {
        let _ = fs::remove_file(path);
    }
}

static WRITE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn run_bounded_exec_action(argv: &[String], timeout: Duration) -> bool {
    let Some(prog) = argv.first() else {
        return true;
    };
    let mut cmd = Command::new(prog);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return false,
    };
    let child_pid = child.id() as libc::pid_t;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                // Always sweep the isolated process group so any TERM-ignoring or backgrounded
                // child spawned by the Exec leader can never outlive it.
                signal_process_group_and_pid(child_pid, libc::SIGKILL);
                return st.success();
            }
            Ok(None) => {}
            Err(_) => {
                signal_process_group_and_pid(child_pid, libc::SIGKILL);
                return false;
            }
        }
        if Instant::now() >= deadline {
            // Exec exceeded timeout: terminate its isolated process group (SIGTERM -> grace ->
            // unconditional SIGKILL of `-child_pid` even if leader exited within 500ms), reap,
            // and let subsequent on_death actions proceed.
            signal_process_group_and_pid(child_pid, libc::SIGTERM);
            let term_deadline = Instant::now() + Duration::from_millis(500);
            let mut exited = false;
            while Instant::now() < term_deadline {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    exited = true;
                    break;
                }
                wait_briefly(Duration::from_millis(15));
            }
            signal_process_group_and_pid(child_pid, libc::SIGKILL);
            if !exited {
                let _ = child.wait();
            }
            eprintln!(
                "xcloom: watchdog Exec '{}' timed out after {}ms; terminated pgid {} and continuing",
                prog,
                timeout.as_millis(),
                child_pid
            );
            return false;
        }
        wait_briefly(Duration::from_millis(15));
    }
}

fn execute_watchdog_actions(actions: &[WatchdogAction]) {
    for action in actions {
        match action {
            WatchdogAction::Exec {
                argv,
                remove_file_on_success,
                timeout_ms,
            } => {
                if argv.is_empty() {
                    continue;
                }
                let timeout = Duration::from_millis(
                    timeout_ms
                        .unwrap_or(DEFAULT_WATCHDOG_EXEC_TIMEOUT_MS)
                        .max(1),
                );
                if run_bounded_exec_action(argv, timeout)
                    && let Some(rm_path) = remove_file_on_success
                {
                    remove_regular_non_symlink(rm_path);
                }
            }
            WatchdogAction::WriteFile { path, content } => {
                if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                    continue;
                }
                let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
                    continue;
                };
                let parent_ok = fs::symlink_metadata(parent)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir());
                if !parent_ok {
                    continue;
                }
                let seq = WRITE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let tmp = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
                let write_ok = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&tmp)
                    .and_then(|mut f| {
                        f.write_all(content)?;
                        f.flush()
                    })
                    .is_ok();
                if write_ok {
                    if fs::rename(&tmp, path).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                } else {
                    let _ = fs::remove_file(&tmp);
                }
            }
            WatchdogAction::RemoveFile { path } => {
                remove_regular_non_symlink(path);
            }
            WatchdogAction::RemoveGlob { dir, prefix } => {
                if validate_remove_glob(dir, prefix).is_err() {
                    continue;
                }
                let dir_ok = fs::symlink_metadata(dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir());
                if !dir_ok {
                    continue;
                }
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let Some(name_str) = name.to_str() else {
                            continue;
                        };
                        if !name_str.starts_with(prefix.as_str()) {
                            continue;
                        }
                        remove_regular_non_symlink(&entry.path());
                    }
                }
            }
        }
    }
}

fn execute_watchdog_spec(spec: &ParentDeathWatchdogSpec) {
    let mut unclean = false;
    let target = spec.target_pgid;
    if target > 0 && is_pgid_or_pid_running(target) {
        if let Some((ref wait_file, max_wait)) = spec.wait_for_file_before_signal {
            let deadline = Instant::now() + max_wait;
            let mut seen = false;
            loop {
                if fs::symlink_metadata(wait_file)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    seen = true;
                    break;
                }
                if !is_pgid_or_pid_running(target) || Instant::now() >= deadline {
                    break;
                }
                wait_briefly(Duration::from_millis(15));
            }
            if !seen && is_pgid_or_pid_running(target) {
                unclean = true;
            }
        }

        if is_pgid_or_pid_running(target) {
            for &(sig, grace) in &spec.signal_steps {
                if !is_pgid_or_pid_running(target) {
                    break;
                }
                if sig == libc::SIGTERM || sig == libc::SIGKILL {
                    unclean = true;
                }
                signal_process_group_and_pid(target as libc::pid_t, sig);
                if !grace.is_zero() {
                    let deadline = Instant::now() + grace;
                    while Instant::now() < deadline && is_pgid_or_pid_running(target) {
                        wait_briefly(Duration::from_millis(15));
                    }
                    if !is_pgid_or_pid_running(target) {
                        break;
                    }
                }
            }
        }
    }

    if unclean && !spec.on_unclean_stop.is_empty() {
        execute_watchdog_actions(&spec.on_unclean_stop);
    }
    if !spec.on_death.is_empty() {
        execute_watchdog_actions(&spec.on_death);
    }
}

pub(super) static DETACHED_WATCHDOG_DISARMED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_detached_watchdog_sigterm(_sig: libc::c_int) {
    DETACHED_WATCHDOG_DISARMED.store(true, Ordering::SeqCst);
}

fn install_watchdog_signal_policy(attached_pipe: bool) {
    DETACHED_WATCHDOG_DISARMED.store(false, Ordering::SeqCst);
    unsafe {
        let mut ign: libc::sigaction = std::mem::zeroed();
        ign.sa_sigaction = libc::SIG_IGN;
        libc::sigemptyset(&mut ign.sa_mask);
        ign.sa_flags = 0;
        let _ = libc::sigaction(libc::SIGHUP, &ign, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGINT, &ign, std::ptr::null_mut());
        if attached_pipe {
            let _ = libc::sigaction(libc::SIGTERM, &ign, std::ptr::null_mut());
        } else {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_detached_watchdog_sigterm as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            // Leave SA_RESTART unset so blocking kevent() wakes immediately on SIGTERM disarm.
            sa.sa_flags = 0;
            let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        }
    }
}

pub(super) struct ReadyPipeWriter(Option<OwnedFd>);

impl ReadyPipeWriter {
    fn from_env() -> Self {
        let fd = std::env::var(WATCHDOG_READY_FD_ENV)
            .ok()
            .and_then(|s| s.trim().parse::<libc::c_int>().ok())
            .filter(|&raw| raw >= 3)
            .map(|raw| unsafe {
                let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                OwnedFd::from_raw_fd(raw)
            });
        Self(fd)
    }

    pub(super) fn send_and_close(&mut self, msg: &[u8]) {
        if let Some(fd) = self.0.take() {
            let mut f = fs::File::from(fd);
            let _ = f.write_all(msg);
            let _ = f.flush();
            drop(f);
        }
    }
}

fn adopt_inherited_lock_fd_from_env() -> Option<fs::File> {
    let raw = std::env::var(WATCHDOG_LOCK_FD_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<libc::c_int>().ok())
        .filter(|&fd| fd >= 3)?;
    unsafe {
        // Set FD_CLOEXEC inside the watchdog so cleanup Exec children do not accidentally hold the
        // lock open after the watchdog itself exits, while the watchdog keeps the shared open file
        // description alive for the entire duration of cleanup.
        let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
        Some(fs::File::from_raw_fd(raw))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WatchWaitOutcome {
    TriggerCleanup,
    Disarmed,
}

pub(super) fn parse_required_protocol_flag(args: &[String]) -> Result<u32> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--protocol" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| anyhow::anyhow!("missing value for --protocol"))?;
            let ver = val
                .trim()
                .parse::<u32>()
                .with_context(|| format!("invalid --protocol value '{val}'"))?;
            return Ok(ver);
        }
        if let Some(rest) = args[i].strip_prefix("--protocol=") {
            let ver = rest
                .trim()
                .parse::<u32>()
                .with_context(|| format!("invalid --protocol value '{rest}'"))?;
            return Ok(ver);
        }
        i += 1;
    }
    bail!("missing required --protocol {WATCHDOG_PROTOCOL_VERSION} flag")
}

/// CLI entry point for `xcloom __process-watchdog` and `xcloom-process-watchdog`: validates
/// `--protocol 1` before executing [`run_process_watchdog_from_env`].
pub fn run_process_watchdog_cli(args: &[String]) -> i32 {
    let mut ready = ReadyPipeWriter::from_env();
    match parse_required_protocol_flag(args) {
        Ok(ver) if ver == WATCHDOG_PROTOCOL_VERSION => {}
        Ok(ver) => {
            let msg = format!(
                "ERR:unsupported watchdog protocol {ver} (expected {WATCHDOG_PROTOCOL_VERSION})\n"
            );
            ready.send_and_close(msg.as_bytes());
            eprintln!("xcloom __process-watchdog: {msg}");
            return 2;
        }
        Err(err) => {
            let msg = format!("ERR:{err:#}\n");
            ready.send_and_close(msg.as_bytes());
            eprintln!("xcloom __process-watchdog: {err:#}");
            return 2;
        }
    }
    run_process_watchdog_with_ready(ready)
}

/// Entry point reading the [`WatchdogEnvelope`] from `XCLOOM_PROCESS_WATCHDOG_SPEC_JSON` and
/// validating `XCLOOM_WATCHDOG_PROTOCOL == 1` (used by both CLI and `#[cfg(test)]` self-entrypoint).
pub fn run_process_watchdog_from_env() -> i32 {
    let ready = ReadyPipeWriter::from_env();
    run_process_watchdog_with_ready(ready)
}

fn run_process_watchdog_with_ready(mut ready: ReadyPipeWriter) -> i32 {
    let env_proto = std::env::var(WATCHDOG_PROTOCOL_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    if env_proto != Some(WATCHDOG_PROTOCOL_VERSION) {
        ready.send_and_close(
            format!(
                "ERR:unsupported {WATCHDOG_PROTOCOL_ENV}={env_proto:?} (expected {WATCHDOG_PROTOCOL_VERSION})\n"
            )
            .as_bytes(),
        );
        return 2;
    }

    let raw = match std::env::var(WATCHDOG_SPEC_ENV) {
        Ok(s) if !s.trim().is_empty() => s,
        _ => {
            ready.send_and_close(b"ERR:missing watchdog spec env\n");
            return 2;
        }
    };
    let envelope: WatchdogEnvelope = match serde_json::from_str(&raw) {
        Ok(e) => e,
        Err(err) => {
            ready.send_and_close(format!("ERR:invalid watchdog spec: {err}\n").as_bytes());
            return 2;
        }
    };
    if envelope.protocol != WATCHDOG_PROTOCOL_VERSION {
        ready.send_and_close(
            format!(
                "ERR:unsupported envelope protocol {} (expected {WATCHDOG_PROTOCOL_VERSION})\n",
                envelope.protocol
            )
            .as_bytes(),
        );
        return 2;
    }

    // Adopt shared open-file-description flock fd inherited from parent (kept alive through
    // the very end of `execute_watchdog_spec` so killing the parent never drops the lock!).
    let _held_lock = adopt_inherited_lock_fd_from_env();

    install_watchdog_signal_policy(envelope.attached_pipe);
    match arm_and_wait_for_trigger(
        envelope.watch_pid,
        envelope.attached_pipe,
        envelope.poll_timeout_ms,
        &mut ready,
    ) {
        Ok(WatchWaitOutcome::Disarmed) => 0,
        Ok(WatchWaitOutcome::TriggerCleanup) => {
            execute_watchdog_spec(&envelope.spec);
            0
        }
        Err(err) => {
            ready.send_and_close(format!("ERR:{err:#}\n").as_bytes());
            1
        }
    }
}
