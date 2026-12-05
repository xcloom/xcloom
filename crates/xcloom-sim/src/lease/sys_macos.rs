//! macOS-specific process zombie probing (`proc_pidinfo`), `kqueue` exit waiting,
//! physical RAM sizing (`sysctlbyname("hw.memsize")`), and `simctl` shutdown.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::wait_briefly;

/// Query total physical host memory in bytes via `sysctlbyname("hw.memsize")`.
pub fn query_host_memory_bytes() -> Option<u64> {
    let mut mem_bytes: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    let name = b"hw.memsize\0";
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            (&mut mem_bytes as *mut u64).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && size == std::mem::size_of::<u64>() && mem_bytes > 0).then_some(mem_bytes)
}

/// Like `is_pid_alive`, but treats unreaped zombie (`SZOMB == 5`) processes as already exited so
/// waiting for a boot child process to finish never stalls on a zombie.
pub(crate) fn is_pid_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let kill_rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if kill_rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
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
    if rc <= 0 || (rc == size && info.pbi_status == SZOMB) {
        return false;
    }
    true
}

/// Query parent PID of `pid` on macOS via `proc_pidinfo(PROC_PIDTBSDINFO)`.
pub(crate) fn parent_pid_of(pid: u32) -> Option<u32> {
    if pid <= 1 || pid > i32::MAX as u32 {
        return None;
    }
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
    if rc == size && info.pbi_ppid > 0 {
        Some(info.pbi_ppid)
    } else {
        None
    }
}

/// Wait until `owner_pid` exits using `kqueue(EVFILT_PROC, NOTE_EXIT)` on macOS for instant wakeup
/// with zero FD-inheritance sensitivity.
pub(crate) fn wait_for_pid_exit(owner_pid: u32, stop_flag: &AtomicBool) {
    if owner_pid <= 1 {
        return;
    }
    let kq = unsafe { libc::kqueue() };
    if kq >= 0 {
        let _ = unsafe { libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC) };
        let ev = libc::kevent {
            ident: owner_pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let rc = unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            unsafe {
                let _ = libc::close(kq);
            }
            if err == Some(libc::ESRCH) {
                return;
            }
        } else {
            let mut out_ev: libc::kevent = unsafe { std::mem::zeroed() };
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 250_000_000,
            };
            loop {
                if stop_flag.load(Ordering::Acquire) || !is_pid_running(owner_pid) {
                    break;
                }
                let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut out_ev, 1, &ts) };
                if n > 0 && out_ev.filter == libc::EVFILT_PROC {
                    break;
                }
            }
            unsafe {
                let _ = libc::close(kq);
            }
            return;
        }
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
    let mut cmd = match shutdown_override_bin {
        Some(bin) => Command::new(bin),
        None => Command::new(crate::boot::XCRUN),
    };
    if shutdown_override_bin.is_none() {
        cmd.args(["simctl", "shutdown"]);
    }
    cmd.arg(udid);
    let out = crate::boot::output_with_timeout(cmd, timeout)
        .with_context(|| format!("shutting down simulator {udid}"))?;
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
