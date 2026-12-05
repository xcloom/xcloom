//! Run a child process until it exits, a wall-clock limit passes, or a [`CancelToken`] fires.
//!
//! One rule keeps the kill safe: only the thread inside [`wait_limited`] ever reaps the child.
//! A helper thread learns about the exit with `waitid(WNOWAIT)`, which leaves the child
//! unreaped, so when the waiting thread decides to kill, the child's pid (and process group id)
//! still belong to it and cannot have been reused by an unrelated process.

use super::cancel::{CancelToken, Canceled};
use super::spec::ParentDeathWatchdogSpec;
use super::watchdog::ParentDeathWatchdog;
use anyhow::{Context, Result};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How often the waiting thread looks at the cancel flag while the child runs.
const CANCEL_POLL: Duration = Duration::from_millis(10);

/// The error [`output_within`] and [`wait_limited`] return when the child ran past its limit and
/// was killed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandTimedOut {
    pub label: String,
    pub timeout: Duration,
    pub pid: u32,
}

impl std::fmt::Display for CommandTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} timed out after {}s (killed process {})",
            self.label,
            self.timeout.as_secs(),
            self.pid
        )
    }
}

impl std::error::Error for CommandTimedOut {}

impl CommandTimedOut {
    /// The timeout in `err`'s chain, if any.
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

/// Limits for [`spawn_limited`] and [`wait_limited`]. The default waits for exit with no limit,
/// in the caller's process group, at normal priority.
#[derive(Debug, Clone, Default)]
pub struct WaitLimits {
    /// Kill the child once it has run this long ([`CommandTimedOut`]).
    pub timeout: Option<Duration>,
    /// Kill the child once this token is canceled ([`Canceled`]). Also checked before spawning.
    pub cancel: Option<CancelToken>,
    /// Start the child as the leader of a new process group, and kill the whole group. Covers
    /// helpers the child starts, such as `swift-frontend` -> `swift-plugin-server` and
    /// `clang` -> `ld`. A new group no longer receives the terminal's Ctrl-C, so the owner must
    /// cancel on its own shutdown signal.
    pub own_process_group: bool,
    /// Lower the child's scheduling priority by this much relative to ours. Applied with
    /// `setpriority(2)` on the child right after it is spawned, so std can keep using
    /// `posix_spawn`; helpers the child starts later inherit it.
    pub nice: i32,
    /// Once the child has run this long, arm a [`ParentDeathWatchdog`] that kills its process
    /// group if this process dies without cleaning up (for example `SIGKILL`). Short children
    /// finish before the deadline and pay nothing. Needs `own_process_group`.
    pub parent_death_guard_after: Option<Duration>,
}

impl WaitLimits {
    fn needs_watch(&self) -> bool {
        self.timeout.is_some() || self.cancel.is_some() || self.parent_death_guard_after.is_some()
    }
}

/// Spawn `cmd` under `limits`: fail with [`Canceled`] instead of spawning when the token is
/// already canceled, start a new process group when asked, and apply `nice`.
pub fn spawn_limited(cmd: &mut Command, limits: &WaitLimits, label: &str) -> Result<Child> {
    if let Some(cancel) = &limits.cancel {
        cancel.check(label)?;
    }
    if limits.own_process_group {
        cmd.process_group(0);
    }
    let child = cmd.spawn().with_context(|| format!("spawning {label}"))?;
    if limits.nice > 0 {
        // SAFETY: plain getpriority/setpriority calls; the child is ours and not yet reaped, so
        // its pid cannot belong to anyone else. A failure leaves the child at our priority.
        unsafe {
            let ours = libc::getpriority(libc::PRIO_PROCESS, 0);
            libc::setpriority(
                libc::PRIO_PROCESS,
                child.id() as libc::id_t,
                ours.saturating_add(limits.nice).min(20),
            );
        }
    }
    Ok(child)
}

/// Wait for `child` (spawned by [`spawn_limited`] with the same `limits`) to exit. When the
/// timeout passes or the cancel token fires first, this thread sends `SIGKILL` to the child
/// (its whole group with `own_process_group`) while the child is still unreaped, reaps it, and
/// returns [`CommandTimedOut`] or [`Canceled`].
pub fn wait_limited(child: &mut Child, limits: &WaitLimits, label: &str) -> Result<ExitStatus> {
    if !limits.needs_watch() {
        return child.wait().with_context(|| format!("waiting for {label}"));
    }
    let pid = child.id() as libc::pid_t;
    let started = Instant::now();
    let (exited_tx, exited_rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        wait_exit_without_reaping(pid);
        let _ = exited_tx.send(());
    });

    let deadline = limits.timeout.map(|t| started + t);
    let guard_at = limits
        .parent_death_guard_after
        .filter(|_| limits.own_process_group)
        .map(|d| started + d);
    let mut guard: Option<ParentDeathWatchdog> = None;
    let mut guard_tried = false;
    loop {
        let now = Instant::now();
        let mut slice = if limits.cancel.is_some() {
            CANCEL_POLL
        } else {
            Duration::from_secs(3600)
        };
        for at in [deadline, guard_at.filter(|_| !guard_tried)]
            .into_iter()
            .flatten()
        {
            slice = slice.min(at.saturating_duration_since(now));
        }
        match exited_rx.recv_timeout(slice) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        let stop: Option<anyhow::Error> = if limits.cancel.as_ref().is_some_and(|c| c.is_canceled())
        {
            Some(anyhow::Error::new(Canceled {
                label: label.to_string(),
            }))
        } else if deadline.is_some_and(|d| now >= d) {
            Some(anyhow::Error::new(CommandTimedOut {
                label: label.to_string(),
                timeout: limits.timeout.unwrap_or_default(),
                pid: pid as u32,
            }))
        } else {
            None
        };
        if let Some(err) = stop {
            kill_unreaped(pid, limits.own_process_group);
            if let Some(mut g) = guard.take() {
                g.disarm();
            }
            let _ = child.wait();
            return Err(err);
        }
        if !guard_tried && guard_at.is_some_and(|at| now >= at) {
            guard_tried = true;
            // Best effort: when no watchdog helper can be started the child still has the cancel
            // and timeout paths; only an abrupt death of this process would leave it running.
            guard = ParentDeathWatchdog::spawn(&ParentDeathWatchdogSpec {
                target_pgid: pid as u32,
                signal_steps: vec![(libc::SIGKILL, Duration::ZERO)],
                ..Default::default()
            })
            .ok();
        }
    }
    // The child has exited but is not reaped yet: stand the watchdog down first, so it can never
    // signal a reused process group id.
    if let Some(mut g) = guard.take() {
        g.disarm();
    }
    child.wait().with_context(|| format!("waiting for {label}"))
}

/// [`spawn_limited`] then [`wait_limited`], with stdio as the caller set it on `cmd`.
pub fn status_within(mut cmd: Command, limits: &WaitLimits, label: &str) -> Result<ExitStatus> {
    let mut child = spawn_limited(&mut cmd, limits, label)?;
    wait_limited(&mut child, limits, label)
}

/// [`Command::output`] with a limit: stdin is null and stdout and stderr are captured (drained on
/// reader threads, so a chatty child cannot fill its pipe). When the child is still running after
/// `timeout` it gets `SIGKILL` (its whole process group when `own_process_group`, which starts
/// the child in a new group) and the result is a [`CommandTimedOut`] error.
pub fn output_within(
    cmd: Command,
    timeout: Duration,
    own_process_group: bool,
    label: &str,
) -> Result<Output> {
    let limits = WaitLimits {
        timeout: Some(timeout),
        own_process_group,
        ..Default::default()
    };
    output_limited(cmd, &limits, label)
}

/// [`Command::output`] under `limits` (see [`output_within`] for how output is captured).
pub fn output_limited(mut cmd: Command, limits: &WaitLimits, label: &str) -> Result<Output> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_limited(&mut cmd, limits, label)?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    // On a timeout or cancel the reader threads are left to finish on their own: a descendant
    // that left the process group may still hold the pipes open, and joining would wait for it.
    let status = wait_limited(&mut child, limits, label)?;
    Ok(Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

/// Block until `pid` has exited, leaving it a zombie for its owner to reap (`WNOWAIT`).
fn wait_exit_without_reaping(pid: libc::pid_t) {
    loop {
        // SAFETY: `info` is a valid out-pointer for waitid(2); WNOWAIT leaves the child unreaped.
        let rc = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return;
        }
    }
}

fn kill_unreaped(pid: libc::pid_t, own_process_group: bool) {
    if own_process_group {
        super::signal_process_group_and_pid(pid, libc::SIGKILL);
    } else {
        // SAFETY: plain kill(2) on our own child, which only the calling thread reaps and which
        // it has not reaped yet.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

#[cfg(test)]
#[path = "deadline_tests.rs"]
mod tests;
