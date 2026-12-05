//! Non-macOS process liveness, polling exit wait, `/proc/meminfo` RAM probing, and simulator
//! shutdown stubs.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{parse_proc_meminfo_total_bytes, wait_briefly};

/// Query total physical host memory in bytes from Linux `/proc/meminfo` (`MemTotal`), or `None`
/// on platforms without `/proc/meminfo`.
pub fn query_host_memory_bytes() -> Option<u64> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    parse_proc_meminfo_total_bytes(&raw)
}

pub(crate) fn is_pid_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let kill_rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if kill_rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(after_comm) = stat.rsplit_once(')')
        && after_comm.1.trim_start().starts_with('Z')
    {
        return false;
    }
    true
}

pub(crate) fn parent_pid_of(pid: u32) -> Option<u32> {
    if pid <= 1 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    let ppid = after_comm.split_whitespace().nth(1)?.parse::<u32>().ok()?;
    (ppid > 0).then_some(ppid)
}

pub(crate) fn wait_for_pid_exit(owner_pid: u32, stop_flag: &AtomicBool) {
    if owner_pid <= 1 {
        return;
    }
    while !stop_flag.load(Ordering::Acquire) && is_pid_running(owner_pid) {
        wait_briefly(Duration::from_millis(25));
    }
}

pub(crate) fn run_platform_simctl_shutdown(
    udid: &str,
    shutdown_override_bin: Option<&Path>,
    timeout: Duration,
) -> Result<()> {
    let Some(bin) = shutdown_override_bin else {
        bail!("simulator shutdown requires macOS with xcrun simctl");
    };
    let mut cmd = Command::new(bin);
    cmd.arg(udid);
    let out = crate::boot::output_with_timeout(cmd, timeout)
        .with_context(|| format!("running shutdown override {}", bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr
            .to_ascii_lowercase()
            .contains("current state: shutdown")
        {
            bail!("simulator shutdown failed for {udid}: {}", stderr.trim());
        }
    }
    Ok(())
}
