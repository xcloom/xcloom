#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
#[cfg(unix)]
use std::sync::Mutex;

/// Human-readable POSIX signal name for common Unix termination signals.
pub fn unix_signal_name(sig: i32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGBUS",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => "UNKNOWN_SIGNAL",
    }
}

/// Map a standard POSIX signal name (e.g. `"SIGABRT"`, `"SIGSEGV"`) to its signal number.
pub fn unix_signal_from_name(name: &str) -> Option<i32> {
    match name.trim() {
        "SIGHUP" => Some(1),
        "SIGINT" => Some(2),
        "SIGQUIT" => Some(3),
        "SIGILL" => Some(4),
        "SIGTRAP" => Some(5),
        "SIGABRT" => Some(6),
        "SIGFPE" => Some(8),
        "SIGKILL" => Some(9),
        "SIGBUS" => Some(10),
        "SIGSEGV" => Some(11),
        "SIGPIPE" => Some(13),
        "SIGTERM" => Some(15),
        _ => None,
    }
}

/// Check whether a Unix process PID is currently alive (`kill(pid, 0)`).
#[cfg(unix)]
pub fn is_process_alive(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Query the OS process start timestamp `(start_tvsec, start_tvusec)` for `pid` to distinguish
/// a live original process from an OS-recycled PID.
///
/// - On macOS: uses `proc_pidinfo(PROC_PIDTBSDINFO)` (`pbi_start_tvsec`, `pbi_start_tvusec`).
/// - On Linux: reads field 22 (`starttime` ticks since boot) from `/proc/<pid>/stat` as `(ticks, 0)`.
/// - Returns `None` if the process does not exist or cannot be inspected.
pub fn process_start_time(pid: u32) -> Option<(u64, u64)> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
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
        if rc != size {
            return None;
        }
        Some((info.pbi_start_tvsec, info.pbi_start_tvusec))
    }
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = raw.rfind(')')?;
        let starttime = raw[rparen + 1..]
            .split_whitespace()
            .nth(19)?
            .parse::<u64>()
            .ok()?;
        Some((starttime, 0))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// Deliver `sig` to both the isolated process group `-pid` and `pid` directly.
#[cfg(unix)]
pub fn signal_process_group_and_pid(pid: libc::pid_t, sig: libc::c_int) {
    if pid > 0 {
        unsafe {
            let _pg = libc::kill(-pid, sig);
            let _p = libc::kill(pid, sig);
        }
    }
}

/// Re-raise `sig` to the current process after previous signal handlers have been restored.
#[cfg(unix)]
pub fn reraise_signal(sig: libc::c_int) {
    unsafe {
        let _rc = libc::raise(sig);
    }
}

#[cfg(unix)]
static SIGNAL_GUARD_CAUGHT: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static SIGNAL_GUARD_NUM: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
pub(super) fn signal_guard_caught_raw() -> bool {
    SIGNAL_GUARD_CAUGHT.load(Ordering::Acquire)
}
#[cfg(unix)]
static SIGNAL_GUARD_STATE: Mutex<SignalGuardState> = Mutex::new(SignalGuardState {
    active_count: 0,
    prev_sigint: None,
    prev_sigterm: None,
    prev_sighup: None,
});

#[cfg(unix)]
struct SignalGuardState {
    active_count: usize,
    prev_sigint: Option<libc::sigaction>,
    prev_sigterm: Option<libc::sigaction>,
    prev_sighup: Option<libc::sigaction>,
}

#[cfg(unix)]
extern "C" fn handle_termination_signal(sig: libc::c_int) {
    SIGNAL_GUARD_NUM.store(sig, Ordering::SeqCst);
    SIGNAL_GUARD_CAUGHT.store(true, Ordering::SeqCst);
}

/// Reference-counted process-wide signal guard for `SIGINT`, `SIGTERM`, and `SIGHUP`.
///
/// Intended strictly for CLI entry points (never long-lived servers such as MCP where cooperative
/// `AtomicBool` cancellation avoids stealing global `tokio::signal` handlers). Restores previous
/// signal dispositions on `Drop`; callers should re-raise any caught signal via
/// [`Self::restore_and_reraise`] or [`reraise_signal`] after cleanup finishes so signals are never
/// swallowed.
#[cfg(unix)]
pub struct TerminationSignalGuard {
    reraised: bool,
}

#[cfg(unix)]
impl TerminationSignalGuard {
    /// Install process-wide handlers for `SIGINT`, `SIGTERM`, and `SIGHUP` (saving previous
    /// dispositions to restore when the outermost guard drops).
    ///
    /// Any signal whose current disposition is `SIG_IGN` (for example `SIGHUP` under `nohup`) is
    /// deliberately left untouched so ignored signals are never un-ignored or converted into a
    /// cancellation/crash.
    pub fn install() -> Self {
        if let Ok(mut st) = SIGNAL_GUARD_STATE.lock() {
            if st.active_count == 0 {
                SIGNAL_GUARD_CAUGHT.store(false, Ordering::SeqCst);
                SIGNAL_GUARD_NUM.store(0, Ordering::SeqCst);
                unsafe {
                    let mut sa: libc::sigaction = std::mem::zeroed();
                    sa.sa_sigaction = handle_termination_signal as *const () as usize;
                    libc::sigemptyset(&mut sa.sa_mask);
                    // `SA_RESETHAND` guarantees a second Ctrl-C/SIGTERM immediately takes the OS
                    // default disposition even if work is blocked inside an uninterruptible step.
                    sa.sa_flags = libc::SA_RESTART | libc::SA_RESETHAND;

                    let install_if_not_ignored =
                        |sig: libc::c_int, slot: &mut Option<libc::sigaction>| {
                            let mut cur: libc::sigaction = std::mem::zeroed();
                            if libc::sigaction(sig, std::ptr::null(), &mut cur) != 0 {
                                return;
                            }
                            if cur.sa_sigaction == libc::SIG_IGN {
                                *slot = None;
                                return;
                            }
                            let mut old: libc::sigaction = std::mem::zeroed();
                            if libc::sigaction(sig, &sa, &mut old) == 0 {
                                *slot = Some(old);
                            }
                        };

                    install_if_not_ignored(libc::SIGINT, &mut st.prev_sigint);
                    install_if_not_ignored(libc::SIGTERM, &mut st.prev_sigterm);
                    install_if_not_ignored(libc::SIGHUP, &mut st.prev_sighup);
                }
            }
            st.active_count += 1;
        }
        Self { reraised: false }
    }

    /// Return an explicit [`super::CancelToken`] that becomes canceled when this guard catches
    /// `SIGINT`, `SIGTERM`, or `SIGHUP`. Pass it only to interruptible build subprocesses — never
    /// to cleanup commands such as `simctl terminate` — so post-signal cleanup is never rejected.
    pub fn cancel_token(&self) -> super::CancelToken {
        super::CancelToken::from_termination_signal_guard()
    }

    /// Return the signal number if `SIGINT`, `SIGTERM`, or `SIGHUP` has been delivered while active.
    pub fn caught_signal(&self) -> Option<libc::c_int> {
        if SIGNAL_GUARD_CAUGHT.load(Ordering::Acquire) {
            let sig = SIGNAL_GUARD_NUM.load(Ordering::Acquire);
            if sig != 0 {
                return Some(sig);
            }
        }
        None
    }

    /// Restore previous signal handlers and re-raise `sig` to the current process, preserving
    /// `SIG_IGN` untouched if the restored disposition is `SIG_IGN`.
    pub fn restore_and_reraise(mut self, sig: libc::c_int) {
        self.reraised = true;
        drop(self);
        let is_ignored = unsafe {
            let mut cur: libc::sigaction = std::mem::zeroed();
            libc::sigaction(sig, std::ptr::null(), &mut cur) == 0
                && cur.sa_sigaction == libc::SIG_IGN
        };
        if !is_ignored {
            reraise_signal(sig);
        }
    }
}

#[cfg(unix)]
impl Drop for TerminationSignalGuard {
    fn drop(&mut self) {
        let mut pending_sig: Option<libc::c_int> = None;
        if let Ok(mut st) = SIGNAL_GUARD_STATE.lock() {
            st.active_count = st.active_count.saturating_sub(1);
            if st.active_count == 0 {
                // Restore previous dispositions FIRST so no signal arriving in the teardown
                // window can be swallowed after flags are cleared.
                unsafe {
                    if let Some(old_int) = st.prev_sigint.take() {
                        let _rc = libc::sigaction(libc::SIGINT, &old_int, std::ptr::null_mut());
                    }
                    if let Some(old_term) = st.prev_sigterm.take() {
                        let _rc = libc::sigaction(libc::SIGTERM, &old_term, std::ptr::null_mut());
                    }
                    if let Some(old_hup) = st.prev_sighup.take() {
                        let _rc = libc::sigaction(libc::SIGHUP, &old_hup, std::ptr::null_mut());
                    }
                }
                let caught = SIGNAL_GUARD_CAUGHT.swap(false, Ordering::AcqRel);
                let sig = SIGNAL_GUARD_NUM.swap(0, Ordering::AcqRel);
                if caught && sig != 0 && !self.reraised {
                    pending_sig = Some(sig);
                }
            }
        }
        if let Some(sig) = pending_sig {
            let is_ignored = unsafe {
                let mut cur: libc::sigaction = std::mem::zeroed();
                libc::sigaction(sig, std::ptr::null(), &mut cur) == 0
                    && cur.sa_sigaction == libc::SIG_IGN
            };
            if !is_ignored {
                reraise_signal(sig);
            }
        }
    }
}

/// Human-readable result of a finished child process for error messages: `exit 1`, or
/// `killed by signal 9` when it did not exit normally.
pub fn exit_label(status: &std::process::ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exit {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return format!("killed by signal {sig}");
        }
    }
    "no exit code".to_string()
}
