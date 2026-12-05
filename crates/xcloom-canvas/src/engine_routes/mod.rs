mod audit;
mod board;
mod edits;
mod http;
mod nodes;
mod repro;
#[cfg(test)]
mod tests;

use crate::server::CanvasServerState;
use axum::extract::DefaultBodyLimit;
use axum::routing::post;
use axum::Router;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::Mutex as TokioMutex;

pub use audit::{FeelAuditHttpResponse, FeelAuditRequest};
pub use board::{BoardCompositeSummary, SandboxBoardRequest, SandboxBoardResponse};
pub use edits::{
    SandboxBranchRequest, SandboxBranchResponse, SandboxInitRequest, SandboxInitResponse,
};
pub use nodes::{ClassifyBranchRequest, ClassifyBranchResponse};
pub use repro::{
    ReproBreadcrumbMeta, ReproInspectRequest, ReproInspectResponse, ReproNetworkExchangeMeta,
    ReproSqliteSliceMeta, ReproSqliteWalMeta,
};

/// Maximum number of PNG frames accepted by `POST /api/engines/feel/audit`.
pub const MAX_FEEL_AUDIT_FRAMES: usize = 240;

/// Maximum width or height (in pixels) of a single PNG frame in `feel/audit` or `sandbox/board`.
pub const MAX_FEEL_FRAME_DIMENSION: u32 = 4096;

/// Maximum pixel count per frame (`4 Mi` pixels = `16 MiB` RGBA) accepted by `feel/audit`.
pub const MAX_FEEL_FRAME_PIXELS: u64 = 4_194_304;

/// Maximum compressed size of a single PNG frame file (`16 MiB`).
pub const MAX_FEEL_FRAME_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum cumulative compressed bytes across all frames in one `feel/audit` call (`64 MiB`).
pub const MAX_FEEL_TOTAL_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum probe JSONL payload size accepted by `feel/audit` (`16 MiB`).
pub const MAX_FEEL_PROBE_JSONL_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum `XCLR` capsule size accepted by `repro/inspect` (`16 MiB`).
pub const MAX_XCLR_CAPSULE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of file diffs accepted by `branches/classify`.
pub const MAX_CLASSIFY_DIFFS: usize = 256;

/// Maximum total source bytes across all diffs in `branches/classify` (`4 MiB`).
pub const MAX_CLASSIFY_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Maximum directory recursion depth when staging a branch sandbox seed.
const MAX_SEED_COPY_DEPTH: usize = 64;

/// Maximum board padding in pixels.
const MAX_BOARD_PADDING: u32 = 256;

static STAGE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Per-canvas async mutex registry serializing `sandbox/{init,switch,reset}` across concurrent requests.
static CANVAS_SANDBOX_LOCKS: OnceLock<StdMutex<HashMap<PathBuf, Arc<TokioMutex<()>>>>> =
    OnceLock::new();

fn sandbox_lock_for_canvas(canvas_dir: &Path) -> Arc<TokioMutex<()>> {
    let key = fs::canonicalize(canvas_dir).unwrap_or_else(|_| canvas_dir.to_path_buf());
    let map = CANVAS_SANDBOX_LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(TokioMutex::new(())))
        .clone()
}

/// HTTP request body limit for `/api/engines/repro/inspect` (24 MiB: accommodates a
/// 16 MiB `XCLR` capsule encoded as base64 plus JSON envelope).
pub const MAX_XCLR_INSPECT_HTTP_BODY_BYTES: usize = 24 * 1024 * 1024;

/// HTTP request body limit for `/api/engines/feel/audit` (18 MiB: accommodates 16 MiB inline JSONL).
const MAX_FEEL_AUDIT_HTTP_BODY_BYTES: usize = 18 * 1024 * 1024;

/// HTTP request body limit for `/api/engines/branches/classify` (6 MiB: accommodates 4 MiB diffs).
const MAX_CLASSIFY_HTTP_BODY_BYTES: usize = 6 * 1024 * 1024;

/// Build the `/api/engines` sub-router. Callers must wrap it with `session_token_guard`,
/// `csrf_and_rebind_guard`, and `host_rebind_guard`.
pub(crate) fn build_engines_router() -> Router<CanvasServerState> {
    Router::new()
        .route(
            "/branches/classify",
            post(nodes::handle_branches_classify)
                .layer(DefaultBodyLimit::max(MAX_CLASSIFY_HTTP_BODY_BYTES)),
        )
        .route("/branches/sandbox/init", post(edits::handle_sandbox_init))
        .route(
            "/branches/sandbox/switch",
            post(edits::handle_sandbox_switch),
        )
        .route("/branches/sandbox/reset", post(edits::handle_sandbox_reset))
        .route(
            "/feel/audit",
            post(audit::handle_feel_audit)
                .layer(DefaultBodyLimit::max(MAX_FEEL_AUDIT_HTTP_BODY_BYTES)),
        )
        .route("/sandbox/board", post(board::handle_sandbox_board))
        .route(
            "/repro/inspect",
            post(repro::handle_repro_inspect)
                .layer(DefaultBodyLimit::max(MAX_XCLR_INSPECT_HTTP_BODY_BYTES)),
        )
}

#[cfg(test)]
mod test_hooks {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Condvar;
    use std::time::Duration;

    pub(super) struct SandboxSyncGate {
        init_entered: (StdMutex<bool>, Condvar),
        release_init: (StdMutex<bool>, Condvar),
        pub(super) switch_entered: AtomicBool,
    }

    impl SandboxSyncGate {
        pub(super) fn new() -> Arc<Self> {
            Arc::new(Self {
                init_entered: (StdMutex::new(false), Condvar::new()),
                release_init: (StdMutex::new(false), Condvar::new()),
                switch_entered: AtomicBool::new(false),
            })
        }

        pub(super) fn wait_init_entered(&self) {
            let (lock, cv) = &self.init_entered;
            let mut entered = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, timeout) = cv
                .wait_timeout_while(entered, Duration::from_secs(5), |flag| !*flag)
                .unwrap_or_else(|e| e.into_inner());
            entered = guard;
            assert!(
                *entered && !timeout.timed_out(),
                "timed out waiting for sandbox init to enter critical section"
            );
        }

        pub(super) fn release(&self) {
            let (lock, cv) = &self.release_init;
            let mut released = lock.lock().unwrap_or_else(|e| e.into_inner());
            *released = true;
            cv.notify_all();
        }
    }

    type BeforeOpenFn = Box<dyn Fn(&Path) + Send + Sync>;

    static SANDBOX_GATES: OnceLock<StdMutex<HashMap<PathBuf, Arc<SandboxSyncGate>>>> =
        OnceLock::new();
    static BEFORE_OPEN_HOOKS: OnceLock<StdMutex<HashMap<PathBuf, BeforeOpenFn>>> = OnceLock::new();

    pub(super) fn register_sandbox_gate(canvas_dir: &Path, gate: Arc<SandboxSyncGate>) {
        let key = fs::canonicalize(canvas_dir).unwrap_or_else(|_| canvas_dir.to_path_buf());
        let map = SANDBOX_GATES.get_or_init(|| StdMutex::new(HashMap::new()));
        map.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, gate);
    }

    pub(super) fn clear_sandbox_gate(canvas_dir: &Path) {
        let key = fs::canonicalize(canvas_dir).unwrap_or_else(|_| canvas_dir.to_path_buf());
        if let Some(map) = SANDBOX_GATES.get() {
            map.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        }
    }

    pub(super) fn on_sandbox_init_in_flight(canvas_dir: &Path) {
        let key = fs::canonicalize(canvas_dir).unwrap_or_else(|_| canvas_dir.to_path_buf());
        let maybe_gate = SANDBOX_GATES.get().and_then(|m| {
            m.lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .cloned()
        });
        if let Some(gate) = maybe_gate {
            {
                let (lock, cv) = &gate.init_entered;
                let mut entered = lock.lock().unwrap_or_else(|e| e.into_inner());
                *entered = true;
                cv.notify_all();
            }
            let (lock, cv) = &gate.release_init;
            let released = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = cv.wait_timeout_while(released, Duration::from_secs(5), |flag| !*flag);
        }
    }

    pub(super) fn on_sandbox_switch_entered(canvas_dir: &Path) {
        let key = fs::canonicalize(canvas_dir).unwrap_or_else(|_| canvas_dir.to_path_buf());
        let maybe_gate = SANDBOX_GATES.get().and_then(|m| {
            m.lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .cloned()
        });
        if let Some(gate) = maybe_gate {
            gate.switch_entered.store(true, Ordering::SeqCst);
        }
    }

    pub(super) fn register_before_open(path: &Path, f: impl Fn(&Path) + Send + Sync + 'static) {
        let map = BEFORE_OPEN_HOOKS.get_or_init(|| StdMutex::new(HashMap::new()));
        map.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.to_path_buf(), Box::new(f));
    }

    pub(super) fn run_before_open(path: &Path) {
        let maybe_fn = BEFORE_OPEN_HOOKS
            .get()
            .and_then(|m| m.lock().unwrap_or_else(|e| e.into_inner()).remove(path));
        if let Some(f) = maybe_fn {
            f(path);
        }
    }
}
