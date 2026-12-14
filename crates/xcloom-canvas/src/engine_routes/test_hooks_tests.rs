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

static SANDBOX_GATES: OnceLock<StdMutex<HashMap<PathBuf, Arc<SandboxSyncGate>>>> = OnceLock::new();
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
