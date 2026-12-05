//! Process-level SIGINT/SIGTERM signal state for cancellable simulator launches.

#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
#[cfg(target_os = "macos")]
use std::sync::Mutex;

#[cfg(target_os = "macos")]
pub(super) static LAUNCH_SIGNAL_CANCELLED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "macos")]
pub(super) static LAUNCH_SIGNAL_NUM: AtomicI32 = AtomicI32::new(0);
#[cfg(target_os = "macos")]
static LAUNCH_SIGNAL_STATE: Mutex<LaunchSignalState> = Mutex::new(LaunchSignalState {
    active_count: 0,
    prev_sigint: None,
    prev_sigterm: None,
});

#[cfg(target_os = "macos")]
struct LaunchSignalState {
    active_count: usize,
    prev_sigint: Option<libc::sigaction>,
    prev_sigterm: Option<libc::sigaction>,
}

#[cfg(target_os = "macos")]
extern "C" fn handle_launch_cancel_signal(sig: libc::c_int) {
    LAUNCH_SIGNAL_NUM.store(sig, Ordering::SeqCst);
    LAUNCH_SIGNAL_CANCELLED.store(true, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
pub(super) struct LaunchSignalGuard;

#[cfg(target_os = "macos")]
impl LaunchSignalGuard {
    pub(super) fn install() -> Self {
        if let Ok(mut st) = LAUNCH_SIGNAL_STATE.lock() {
            if st.active_count == 0 {
                LAUNCH_SIGNAL_CANCELLED.store(false, Ordering::SeqCst);
                LAUNCH_SIGNAL_NUM.store(0, Ordering::SeqCst);
                unsafe {
                    let mut sa: libc::sigaction = std::mem::zeroed();
                    sa.sa_sigaction = handle_launch_cancel_signal as *const () as usize;
                    libc::sigemptyset(&mut sa.sa_mask);
                    sa.sa_flags = 0;

                    let mut old_int: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(libc::SIGINT, &sa, &mut old_int) == 0 {
                        st.prev_sigint = Some(old_int);
                    }
                    let mut old_term: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(libc::SIGTERM, &sa, &mut old_term) == 0 {
                        st.prev_sigterm = Some(old_term);
                    }
                }
            }
            st.active_count += 1;
        }
        Self
    }
}

#[cfg(target_os = "macos")]
impl Drop for LaunchSignalGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = LAUNCH_SIGNAL_STATE.lock() {
            st.active_count = st.active_count.saturating_sub(1);
            if st.active_count == 0 {
                unsafe {
                    if let Some(old_int) = st.prev_sigint.take() {
                        let _rc = libc::sigaction(libc::SIGINT, &old_int, std::ptr::null_mut());
                    }
                    if let Some(old_term) = st.prev_sigterm.take() {
                        let _rc = libc::sigaction(libc::SIGTERM, &old_term, std::ptr::null_mut());
                    }
                }
            }
        }
    }
}

/// Return `Some(sig)` if the active [`LaunchSignalGuard`] observed `SIGINT` or `SIGTERM`.
pub fn is_launch_signal_cancelled() -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        if LAUNCH_SIGNAL_CANCELLED.load(Ordering::Acquire) {
            return Some(LAUNCH_SIGNAL_NUM.load(Ordering::Acquire));
        }
    }
    None
}
