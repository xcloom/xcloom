//! Process-group shutdown for the runner supervisor and the local port it forwards.

use anyhow::{bail, Result};
use std::time::{Duration, Instant};
use xcloom_core::process_guard::signal_process_group_and_pid;

const POLL: Duration = Duration::from_millis(50);
const KILL_GRACE: Duration = Duration::from_secs(5);

/// Whether any process is left in process group `pgid` (a zombie member counts).
pub(crate) fn group_alive(pgid: u32) -> bool {
    let pgid = pgid as libc::pid_t;
    if pgid <= 1 {
        return false;
    }
    // SAFETY: kill(2) with signal 0 only checks for existence and permission.
    let rc = unsafe { libc::kill(-pgid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Reaps every exited member of `pgid` that is a child of this process.
fn reap_children_in_group(pgid: u32) {
    loop {
        let mut status = 0;
        // SAFETY: waitpid(2) on our own children in group `pgid`, without blocking.
        let rc = unsafe { libc::waitpid(-(pgid as libc::pid_t), &mut status, libc::WNOHANG) };
        if rc <= 0 {
            return;
        }
    }
}

fn wait_group_gone(pgid: u32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        reap_children_in_group(pgid);
        if !group_alive(pgid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL);
    }
}

/// Sends `SIGTERM` to process group `pgid`, then `SIGKILL` after `grace`, and returns once no
/// member is left. Members that are children of this process are reaped, so none stays a zombie.
pub(crate) fn kill_group_and_wait(pgid: u32, grace: Duration) -> Result<()> {
    if pgid <= 1 {
        bail!("refusing to signal process group {pgid}");
    }
    signal_process_group_and_pid(pgid as libc::pid_t, libc::SIGTERM);
    if wait_group_gone(pgid, grace) {
        return Ok(());
    }
    signal_process_group_and_pid(pgid as libc::pid_t, libc::SIGKILL);
    if wait_group_gone(pgid, KILL_GRACE) {
        return Ok(());
    }
    bail!("process group {pgid} is still running after SIGKILL")
}

/// A loopback port nothing listens on right now.
pub(crate) fn pick_free_loopback_port() -> Result<u16> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(l.local_addr()?.port())
}
