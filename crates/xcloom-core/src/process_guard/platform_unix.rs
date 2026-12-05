use super::reaper::{ReadyPipeWriter, WatchWaitOutcome, DETACHED_WATCHDOG_DISARMED};
use super::signals::is_process_alive;
#[cfg(all(unix, not(target_os = "macos")))]
use super::spec::wait_briefly;
use anyhow::{bail, Context, Result};
#[cfg(all(unix, not(target_os = "macos")))]
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
pub(super) fn arm_and_wait_for_trigger(
    watch_pid: u32,
    attached_pipe: bool,
    poll_timeout_ms: u64,
    ready: &mut ReadyPipeWriter,
) -> Result<WatchWaitOutcome> {
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return Err(std::io::Error::last_os_error())
            .context("creating kqueue for process watchdog");
    }
    unsafe {
        let _ = libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC);
    }

    let proc_ev = libc::kevent {
        ident: watch_pid as usize,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let reg_proc =
        unsafe { libc::kevent(kq, &proc_ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
    if reg_proc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::close(kq);
        }
        if err.raw_os_error() == Some(libc::ESRCH) {
            // Owner process already exited and was reaped before EVFILT_PROC registration:
            // signal READY and immediately execute cleanup!
            ready.send_and_close(b"READY\n");
            return Ok(WatchWaitOutcome::TriggerCleanup);
        }
        return Err(err).context("registering kqueue EVFILT_PROC/NOTE_EXIT");
    }

    if attached_pipe {
        let read_ev = libc::kevent {
            ident: libc::STDIN_FILENO as usize,
            filter: libc::EVFILT_READ,
            flags: libc::EV_ADD | libc::EV_ENABLE,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let reg_rd =
            unsafe { libc::kevent(kq, &read_ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        if reg_rd < 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = libc::close(kq);
            }
            return Err(err).context("registering kqueue EVFILT_READ on control pipe");
        }
    }

    // Kernel `EVFILT_PROC/NOTE_EXIT` is now armed (and shared lock fd is held): notify caller!
    ready.send_and_close(b"READY\n");

    let mut out_ev: libc::kevent = unsafe { std::mem::zeroed() };
    let poll_ms = poll_timeout_ms.clamp(50, 120_000);
    let timeout = libc::timespec {
        tv_sec: (poll_ms / 1000) as libc::time_t,
        tv_nsec: ((poll_ms % 1000) * 1_000_000) as libc::c_long,
    };
    let mut pipe_buf = Vec::new();
    let outcome = loop {
        if !attached_pipe && DETACHED_WATCHDOG_DISARMED.load(Ordering::SeqCst) {
            break WatchWaitOutcome::Disarmed;
        }
        if !is_process_alive(watch_pid as libc::pid_t) {
            break WatchWaitOutcome::TriggerCleanup;
        }
        let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut out_ev, 1, &timeout) };
        if n > 0 {
            if out_ev.filter == libc::EVFILT_PROC {
                // Parent process exited (e.g. SIGKILL) — fires immediately even if a sibling or
                // grandchild process inherited any file descriptor!
                break WatchWaitOutcome::TriggerCleanup;
            }
            if attached_pipe && out_ev.filter == libc::EVFILT_READ {
                let mut chunk = [0u8; 64];
                let rd = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        chunk.as_mut_ptr().cast::<libc::c_void>(),
                        chunk.len(),
                    )
                };
                if rd > 0 {
                    pipe_buf.extend_from_slice(&chunk[..rd as usize]);
                    if pipe_buf.starts_with(b"OK") {
                        break WatchWaitOutcome::Disarmed;
                    }
                } else if rd == 0 {
                    // Control pipe closed without "OK\n" (close_keepalive() or undisarmed Drop).
                    break WatchWaitOutcome::TriggerCleanup;
                }
            }
        } else if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if !is_process_alive(watch_pid as libc::pid_t) {
                break WatchWaitOutcome::TriggerCleanup;
            }
        }
    };

    unsafe {
        let _ = libc::close(kq);
    }
    Ok(outcome)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn arm_and_wait_for_trigger(
    watch_pid: u32,
    attached_pipe: bool,
    _poll_timeout_ms: u64,
    ready: &mut ReadyPipeWriter,
) -> Result<WatchWaitOutcome> {
    ready.send_and_close(b"READY\n");
    if attached_pipe {
        // Control pipe was created with atomic `pipe2(..., O_CLOEXEC)` on Linux.
        let mut buf = Vec::new();
        let mut stdin = std::io::stdin().lock();
        let mut chunk = [0u8; 64];
        loop {
            match stdin.read(&mut chunk) {
                Ok(0) => {
                    return Ok(if buf.starts_with(b"OK") {
                        WatchWaitOutcome::Disarmed
                    } else {
                        WatchWaitOutcome::TriggerCleanup
                    });
                }
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.starts_with(b"OK") {
                        return Ok(WatchWaitOutcome::Disarmed);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Ok(WatchWaitOutcome::TriggerCleanup),
            }
        }
    }
    loop {
        if DETACHED_WATCHDOG_DISARMED.load(Ordering::SeqCst) {
            return Ok(WatchWaitOutcome::Disarmed);
        }
        if !is_process_alive(watch_pid as libc::pid_t) {
            return Ok(WatchWaitOutcome::TriggerCleanup);
        }
        wait_briefly(Duration::from_millis(25));
    }
}

static WATCHDOG_PIPE_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn create_cloexec_pipe() -> Result<(OwnedFd, OwnedFd)> {
    let _pipe_guard = WATCHDOG_PIPE_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("watchdog pipe mutex poisoned"))?;
    let mut fds = [0 as libc::c_int; 2];
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("creating parent-death watchdog pipe via pipe2(O_CLOEXEC)");
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("creating parent-death watchdog pipe");
        }
        for raw in fds {
            if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                unsafe {
                    let _c0 = libc::close(fds[0]);
                    let _c1 = libc::close(fds[1]);
                }
                return Err(std::io::Error::last_os_error())
                    .context("setting FD_CLOEXEC on parent-death watchdog pipe");
            }
        }
    }
    let r_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for raw in fds {
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if flags < 0 || (flags & libc::FD_CLOEXEC) == 0 {
            bail!("parent-death watchdog pipe fd {raw} missing FD_CLOEXEC after setup (flags={flags})");
        }
    }
    Ok((r_fd, w_fd))
}

#[derive(Debug)]
pub(super) enum HandshakeReadResult {
    Line(String),
    Timeout,
}

/// Read one handshake line (`\n`-terminated or EOF) from `ready_r` using `poll(2)` with a hard
/// total timeout so a broken or hanging helper can NEVER deadlock [`super::ParentDeathWatchdog::spawn`].
pub(super) fn read_handshake_line_bounded(
    ready_r: &OwnedFd,
    timeout: Duration,
) -> Result<HandshakeReadResult> {
    let raw_fd = ready_r.as_raw_fd();
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            return Ok(HandshakeReadResult::Line(
                String::from_utf8_lossy(&buf[..pos]).trim().to_string(),
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(HandshakeReadResult::Timeout);
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, 5000) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err).context("poll(2) on watchdog ready pipe");
        }
        if prc == 0 {
            return Ok(HandshakeReadResult::Timeout);
        }
        let rd = unsafe { libc::read(raw_fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if rd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err).context("read(2) on watchdog ready pipe");
        }
        if rd == 0 {
            return Ok(HandshakeReadResult::Line(
                String::from_utf8_lossy(&buf).trim().to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..rd as usize]);
        if buf.len() > 4096 {
            return Ok(HandshakeReadResult::Line(
                String::from_utf8_lossy(&buf).trim().to_string(),
            ));
        }
    }
}
