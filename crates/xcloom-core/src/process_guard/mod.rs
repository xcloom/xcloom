//! Shared Unix process-group signal guard (`SIGINT`/`SIGTERM`/`SIGHUP`) and parent-death watchdog
//! (`SIGKILL` protection) for long-lived child process trees.
//!
//! - On macOS: uses a pure-Rust `kqueue(EVFILT_PROC, NOTE_EXIT)` watchdog process (with zero
//!   FD-inheritance delay on parent `SIGKILL`, plus an `EVFILT_READ` control pipe for instant
//!   `disarm()` / undisarmed `Drop`).
//! - On Linux: uses atomic `pipe2(..., O_CLOEXEC)` with the same pure-Rust watchdog executor.

mod cancel;
#[cfg(unix)]
mod deadline;
#[cfg(unix)]
mod platform_unix;
#[cfg(unix)]
mod reaper;
mod signals;
mod spec;
#[cfg(unix)]
mod watchdog;

pub use cancel::{CancelOnDrop, CancelToken, Canceled};
#[cfg(unix)]
pub use deadline::{
    output_limited, output_within, spawn_limited, status_within, wait_limited, CommandTimedOut,
    WaitLimits,
};
#[cfg(unix)]
pub use reaper::{run_process_watchdog_cli, run_process_watchdog_from_env};
pub use signals::{exit_label, process_start_time, unix_signal_from_name, unix_signal_name};
#[cfg(unix)]
pub use signals::{
    is_process_alive, reraise_signal, signal_process_group_and_pid, TerminationSignalGuard,
};
pub use spec::{
    ParentDeathWatchdogSpec, WatchdogAction, WatchdogLockBusy, DEFAULT_WATCHDOG_EXEC_TIMEOUT_MS,
    WATCHDOG_PROTOCOL_VERSION,
};
#[cfg(unix)]
pub use watchdog::{register_test_watchdog_entrypoint, ParentDeathWatchdog};

#[cfg(all(unix, test))]
use platform_unix::{create_cloexec_pipe, read_handshake_line_bounded, HandshakeReadResult};
#[cfg(all(unix, test))]
use reaper::{is_pgid_or_pid_running, parse_required_protocol_flag};
#[cfg(all(target_os = "macos", test))]
use spec::WATCHDOG_POLL_MS_ENV;
#[cfg(all(unix, test))]
use spec::{
    acquire_watchdog_flock, wait_briefly, WatchdogEnvelope, WATCHDOG_PROTOCOL_ENV,
    WATCHDOG_READY_FD_ENV, WATCHDOG_SPEC_ENV,
};
#[cfg(all(unix, test))]
use watchdog::resolve_process_watchdog_binary;

#[cfg(test)]
mod tests;
