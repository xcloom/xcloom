//! What ended a `.dev` app's previous process, decided on the host from the facts the app
//! recorded ([`SessionFacts`]) and what this host did itself.
//!
//! A recorded signal or exception is a crash. A process that simply vanished is reported only
//! when it was active in the foreground, not being debugged, and nothing else explains its end:
//! a clean exit, the background, a resigned-active app swiped away in the app switcher, a
//! reinstall (new build, new bundle container), an OS update, a reboot, a launch in the
//! background, or a kill this host asked for. What is left is a foreground termination, with a
//! suspicion (hang, memory) only when the evidence supports one; it is never called an OOM.
//!
//! Pure: no I/O, no clock.

use serde::{Deserialize, Serialize};
use xcloom_core::edge_tunnel::crash_report::{Lifecycle, SessionFacts, Termination};

/// A main-thread heartbeat this far behind the process's last sign of life means the main
/// thread had stopped (the system watchdog kills after roughly 10 s or more without progress).
pub const HANG_GAP_MS: u64 = 5_000;
/// Below this much memory left at the last sample, a vanished foreground process is suspected
/// of a memory kill.
pub const LOW_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// How far the host's and the device's clocks may disagree when a host kill is matched to the
/// moment a process stopped.
pub const KILL_SKEW_MS: u64 = 5_000;
/// The sentinel's heartbeat period while active: a process killed just before its next tick was
/// last seen up to this long before the kill.
pub const HEARTBEAT_MS: u64 = 1_000;

/// A kill this host caused (`devicectl` terminate, a `--terminate-existing` launch, or a
/// device-runner launch), with when it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKill {
    pub at_ms: u64,
}

/// What the host knows that the device does not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostContext {
    pub kills: Vec<HostKill>,
}

/// Why a vanished process is not reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotReported {
    CleanExit,
    DebuggerAttached,
    Reinstalled,
    OsUpdated,
    Rebooted,
    HostKilled,
    LaunchedInBackground,
    Background,
    /// Resigned active without reaching the background (app switcher, control center, a call).
    Inactive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Suspected {
    Hang,
    Memory,
    Unknown,
}

/// The verdict on the previous process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum PreviousSession {
    /// A signal or exception was recorded.
    Crashed,
    /// It vanished while active in the foreground and nothing else explains it.
    ForegroundTermination {
        suspected: Suspected,
        /// It never became active (killed during launch).
        during_launch: bool,
        /// How far the main thread's heartbeat trailed the last sign of life.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        main_thread_gap_ms: Option<u64>,
    },
    NotReported {
        reason: NotReported,
    },
}

impl PreviousSession {
    /// Whether this verdict becomes a `device_crash` event.
    pub fn is_reported(&self) -> bool {
        !matches!(self, Self::NotReported { .. })
    }
}

fn not(reason: NotReported) -> PreviousSession {
    PreviousSession::NotReported { reason }
}

fn last_seen_ms(prev: &SessionFacts) -> Option<u64> {
    prev.last_alive_ms
        .into_iter()
        .chain(prev.last_main_heartbeat_ms)
        .max()
}

/// Earliest host-kill timestamp that [`classify_previous_session`] can match to `prev`.
pub fn kill_lookup_since_ms(prev: &SessionFacts) -> u64 {
    last_seen_ms(prev)
        .unwrap_or(prev.launched_at_ms)
        .saturating_sub(KILL_SKEW_MS)
}

/// The verdict on `prev`, as seen from `curr` (the process reporting it) and `host`.
pub fn classify_previous_session(
    prev: &SessionFacts,
    curr: &SessionFacts,
    termination: Option<&Termination>,
    host: &HostContext,
) -> PreviousSession {
    // A recorded signal or exception is a crash whatever happened afterwards.
    if termination.is_some() {
        return PreviousSession::Crashed;
    }
    if prev.clean_exit || prev.lifecycle == Lifecycle::Terminating {
        return not(NotReported::CleanExit);
    }
    if prev.debugger_attached {
        return not(NotReported::DebuggerAttached);
    }
    if prev.baseline_uuid != curr.baseline_uuid
        || prev.bundle_build_id != curr.bundle_build_id
        || prev.bundle_container != curr.bundle_container
    {
        return not(NotReported::Reinstalled);
    }
    if prev.os_version != curr.os_version {
        return not(NotReported::OsUpdated);
    }
    if prev.boottime_sec != curr.boottime_sec {
        return not(NotReported::Rebooted);
    }
    // A host kill explains the end only when it lands where the process was last seen alive:
    // a process that had already vanished (its heartbeats stopped long before) and was then
    // relaunched with `--terminate-existing` is still reported. Without heartbeats (killed
    // while launching) the whole launch window counts, with clock-skew slack on both ends.
    let min_at_ms = kill_lookup_since_ms(prev);
    let max_at_ms = match last_seen_ms(prev) {
        Some(seen) => seen.saturating_add(HEARTBEAT_MS + KILL_SKEW_MS),
        None => curr.launched_at_ms.saturating_add(KILL_SKEW_MS),
    };
    if host
        .kills
        .iter()
        .any(|k| k.at_ms >= min_at_ms && k.at_ms <= max_at_ms)
    {
        return not(NotReported::HostKilled);
    }
    match prev.lifecycle {
        Lifecycle::Background => return not(NotReported::Background),
        Lifecycle::Inactive => return not(NotReported::Inactive),
        Lifecycle::Launching if prev.launched_in_background => {
            return not(NotReported::LaunchedInBackground);
        }
        Lifecycle::Launching | Lifecycle::Active => {}
        Lifecycle::Terminating => return not(NotReported::CleanExit),
    }
    let gap = match (prev.last_alive_ms, prev.last_main_heartbeat_ms) {
        (Some(alive), Some(main)) => Some(alive.saturating_sub(main)),
        _ => None,
    };
    let suspected = if gap.is_some_and(|g| g >= HANG_GAP_MS) {
        Suspected::Hang
    } else if prev
        .available_memory_bytes
        .is_some_and(|b| b < LOW_MEMORY_BYTES)
    {
        Suspected::Memory
    } else {
        Suspected::Unknown
    };
    PreviousSession::ForegroundTermination {
        suspected,
        during_launch: prev.lifecycle == Lifecycle::Launching,
        main_thread_gap_ms: gap,
    }
}

#[cfg(test)]
#[path = "crash_classify_tests.rs"]
mod tests;
