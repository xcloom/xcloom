//! Stateful interactive APFS CoW exploration sessions (`xcloom ux session`, Automatic UX Testing
//! System Pass 4).
//!
//! Gives coding agents step-by-step interactive control (`start`, `step`, `checkpoint`,
//! `backtrack`, `status`, `stop`) over an iOS Simulator app while maintaining:
//! - Exclusive (`File::try_lock`) and shared (`File::try_lock_shared`) per-session file locks
//! - Identity-pinned simulator lease renewal and ownership-verified release on shared Macs
//! - Atomic `O_NOFOLLOW` persistence of `<session_dir>/session.json` and `<session_dir>/ux-graph.json`
//! - Named APFS `clonefile(2)` + `cfprefsd` container checkpoints under `<session_dir>/snapshots/`
//! - Continuous per-step AX tree diff, PNG visual diff, dead-tap, crash, OSLog, and layout audits
//! - 100% compatibility with Pass 3 (`xcloom ux report` and `xcloom ux verify-pack`).

mod lifecycle;
mod live_runner;
mod step;
mod storage;
mod types;

pub use lifecycle::{
    ux_session_backtrack, ux_session_checkpoint, ux_session_start, ux_session_status,
    ux_session_stop,
};
pub use live_runner::{
    run_ux_session_backtrack, run_ux_session_checkpoint, run_ux_session_start,
    run_ux_session_status, run_ux_session_step, run_ux_session_stop,
};
pub use step::ux_session_step;
pub use storage::{validate_ux_checkpoint_name, validate_ux_session_dir};
pub use types::{
    UxSessionBacktrackEvent, UxSessionBacktrackResult, UxSessionCheckpointMeta,
    UxSessionCheckpointResult, UxSessionElementBrief, UxSessionRecord, UxSessionStartOptions,
    UxSessionState, UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult,
    UxSessionStopResult, UxSessionTreeSummary, UX_SESSION_ROOT_SNAPSHOT, UX_SESSION_SCHEMA_VERSION,
};

#[cfg(test)]
use lifecycle::{ux_session_start_with_owned_lease, ux_session_stop_with_lease_releaser};
#[cfg(test)]
use storage::{
    cleanup_relocated_session_snapshot_store_with_cow_root, load_session_graph,
    load_session_record, persist_session_and_graph, release_owned_lease_for_record_with,
    resolve_session_owner_pid, resolve_session_snapshot_store_with_cow_root, selector_for_element,
    verify_and_renew_owned_lease_in_dir, SessionFileLock,
};

#[cfg(test)]
#[path = "../session_tests.rs"]
mod tests;
