//! The live preview session: the imperative shell around [`super::scheduler`],
//! [`super::sync`] and [`super::full_ota`].
//!
//! The session owns the source watcher, the backend, the patch chain on disk, and the session
//! directory other processes read ([`super::session_ipc`]). [`LivePreviewSession::pump`] waits
//! for file changes or a finished job, feeds them to the scheduler with the current time and
//! host load, carries out the actions it returns, and reconciles the device against the chain.
//! Compiles, deliveries and full rebuilds run on a worker thread that holds the backend for the
//! duration of the job and hands it back with the result, so the session keeps watching files
//! (and can cancel a compile) while one runs.
//!
//! What it reports is the [`LiveEvent`] stream. A patch is `applied` only when the device says
//! it loaded it; a full rebuild is done only when the device reports the new build.

use super::chain_store::{sha256_hex, ChainStore};
use super::events::{ErrorPhase, LiveEvent, LiveEventKind, LiveSummary, PatchSegments};
use super::full_ota::{
    self, FullOtaEffect, FullOtaEvent, FullOtaState, OtaFailPhase, DEFAULT_INSTALL_TIMEOUT_MS,
};
use super::scheduler::{
    self, CompileResult, Phase, SchedAction, SchedEvent, SchedulerPolicy, SchedulerState,
};
use super::session_ipc::{
    self, EventLog, LastCrash, LiveSessionPaths, LiveSessionState, SessionLock,
    LIVE_SESSION_STATE_SCHEMA_VERSION,
};
use super::sync::{reconcile, DeliveryAttempts, DesiredChain, SyncAction, SyncPolicy};
use super::{
    ChangedFileEntry, ChangedFilesBatch, FileChangeKind, FsNotifyLiveWatcher, LivePreviewConfig,
    LiveWaker, SourceTreeWatcher,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState, PatchChainMeta};
use xcloom_core::process_guard::CancelToken;

/// How often the scheduler gets a tick while a debounce, load deferral, cancel, quiet period,
/// retry, or install wait is running.
const TICK: Duration = Duration::from_millis(25);

/// A compiled, signed patch (either a Swift hot-patch `.dylib` or a C-1 `XCLRP1` resource bundle).
pub trait ChainPatch: Send + 'static {
    /// The signed dylib (or `XCLRP1` resource patch wire bundle when [`Self::is_resource_patch`] is true).
    fn bytes(&self) -> &[u8];
    /// What [`LiveReloadBackend::on_applied`] needs once the device has loaded it; stored with
    /// the patch so a resend after a host restart still has it.
    fn sidecar(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    /// `true` when this patch is an incremental C-1 resource patch (`XCLRP1`) delivered
    /// independently of the Swift code patch chain (`applied_gen`).
    fn is_resource_patch(&self) -> bool {
        false
    }
}

/// Compiles and signs hot patches, delivers chain links, and rebuilds the `.dev` app for a
/// [`LivePreviewSession`]. Each call runs on a worker thread that owns the backend until it
/// returns, except [`Self::baseline`] and [`Self::poll_device`], which the session calls while it
/// holds the backend.
pub trait LiveReloadBackend: Send + 'static {
    type Patch: ChainPatch;

    /// `LC_UUID` of the build hot patches are compiled against (the installed `.dev`).
    fn baseline(&mut self) -> Result<BaselineUuid>;

    /// Compile and sign a patch for the Swift changes in `batch` as `generation`. Check `cancel`
    /// before each child process and before signing, and return
    /// [`LiveCompileOutcome::Canceled`] once it fires. Must not deliver anything.
    fn compile(
        &mut self,
        generation: u64,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<Self::Patch>;

    /// Send `links`, in order, each with its signed bytes, and wait for the device's answer. A
    /// link counts as applied only through the [`DeviceState`] the device reports.
    fn deliver(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport;

    /// The device loaded `generation`: do what its [`ChainPatch::sidecar`] says (record new
    /// files in the hot index). Called once per generation per session; must be idempotent.
    fn on_applied(&mut self, _generation: u64, _sidecar: &serde_json::Value) -> Result<()> {
        Ok(())
    }

    /// Whether [`Self::full_rebuild`] can rebuild and reinstall the `.dev` app.
    fn supports_full_rebuild(&self) -> bool {
        false
    }

    /// Whether this backend can build and deliver incremental C-1 resource patches
    /// (`.xcassets`, `.lproj/*.strings[dict]`, `.xcstrings`) without a full rebuild.
    fn supports_resource_hot_routing(&self) -> bool {
        false
    }

    /// Deliver a standalone C-1 resource patch (`XCLRP1`) without mutating the Swift code patch
    /// chain (`applied_gen`).
    fn deliver_resource_patch(&mut self, _generation: u64, _bytes: &[u8]) -> DeliveryReport {
        DeliveryReport {
            failure: Some((
                ErrorPhase::Delivery,
                "resource hot-routing delivery is not implemented by this backend".into(),
            )),
            ..DeliveryReport::default()
        }
    }

    /// Rebuild the whole `.dev` app and offer it to the device.
    fn full_rebuild(&mut self, reasons: &[String]) -> FullRebuildOutcome {
        FullRebuildOutcome::Failed {
            phase: OtaFailPhase::Build,
            reason: format!(
                "full .dev rebuild is unavailable here; run `xcloom preview` to rebuild and reinstall ({})",
                reasons.join(", ")
            ),
        }
    }

    /// States the device reported on its own (hello, heartbeat) since the last call.
    fn poll_device(&mut self) -> Vec<DeviceState> {
        Vec::new()
    }
}

/// Maximum transient delivery retries for a pure-resource or mixed-batch C-1 resource push.
pub const MAX_RESOURCE_DELIVERY_RETRIES: u32 = 3;

/// True when a resource delivery failure is transient (network/timeout blip) and safe to retry,
/// as opposed to a permanent protocol, contract, UUID, or full-rebuild error.
pub fn is_transient_resource_delivery_error(
    phase: ErrorPhase,
    msg: &str,
    needs_full_rebuild: bool,
) -> bool {
    if needs_full_rebuild || !matches!(phase, ErrorPhase::Delivery | ErrorPhase::Timeout) {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    !(lower.contains("unexpected device receipt kind")
        || lower.contains("invalid_baseline_code_uuid")
        || lower.contains("full rebuild")
        || lower.contains("resource_stack_full")
        || lower.contains("rejected")
        || lower.contains("predates")
        || lower.contains("does not start with")
        || lower.contains("missing the")
        || lower.contains("not implemented"))
}

/// Result of [`LiveReloadBackend::compile`].
#[derive(Debug)]
pub enum LiveCompileOutcome<P> {
    Ready {
        compile_ms: u64,
        patch: P,
    },
    Failed {
        compile_ms: u64,
        phase: ErrorPhase,
        error: String,
        diagnostics: Vec<CompilerDiagnostic>,
    },
    /// Resource packaging failed on a pure-resource or mixed Swift+Resource batch before Swift
    /// compilation ran; preserves uncompiled Swift edits while flagging the resource for fallback.
    ResourceFailed {
        compile_ms: u64,
        phase: ErrorPhase,
        error: String,
        diagnostics: Vec<CompilerDiagnostic>,
    },
    /// The hot path cannot apply these changes (a stored-property layout change, a deleted file).
    NeedsFullRebuild {
        compile_ms: u64,
        reason: String,
    },
    Canceled,
}

/// The device's answer to one link.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkAck {
    pub generation: u64,
    pub rebound_swift: usize,
    pub rebound_objc: usize,
    /// Delivery segments of this link ([`PatchSegments::for_delivery`]); `compile_ms` is filled
    /// in by the session.
    pub segments: PatchSegments,
}

/// A link the device tried and refused to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRejection {
    pub generation: u64,
    pub phase: ErrorPhase,
    pub error: String,
}

/// What [`LiveReloadBackend::deliver`] learned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeliveryReport {
    /// The newest state the device reported during the delivery.
    pub device: Option<DeviceState>,
    /// Links the device acknowledged as loaded, with its rebind counts.
    pub acks: Vec<LinkAck>,
    pub rejected: Option<LinkRejection>,
    /// Why the delivery stopped early (no pairing, relay error, no answer in time).
    pub failure: Option<(ErrorPhase, String)>,
    /// Failure delivering an accompanying C-1 resource patch (kept separate from `rejected` so a
    /// resource error never evicts an already-loaded Swift code link from `DesiredChain`).
    pub resource_failure: Option<(ErrorPhase, String)>,
    /// Set when C-1 resource delivery or `resource_stack_full` recovery requires a full `.dev`
    /// rebuild (fed to `SchedEvent::FullRebuildNeeded`).
    pub resource_needs_full_rebuild: Option<String>,
    /// Set when a mixed Swift+Resource delivery kept unapplied resource edits that should be
    /// requeued into `dirty` via `SchedEvent::PushFinishedRetryResources` (transient resource
    /// delivery failure or non-timeout Swift link rejection).
    pub retry_mixed_resources: bool,
    /// Absolute paths of unapplied resource files to requeue into `dirty` when
    /// `retry_mixed_resources` is set so retries triggered during a resync or a Swift-only
    /// multi-link delivery never drop earlier pending resources.
    pub retry_resource_files: Vec<PathBuf>,
    pub roundtrip_ms: u64,
}

/// Result of [`LiveReloadBackend::full_rebuild`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullRebuildOutcome {
    /// The new build is published; `prompt` says whether the device took the install prompt.
    Published {
        new_baseline_uuid: BaselineUuid,
        new_bundle_build_id: Option<String>,
        manifest_url: String,
        prompt: Result<(), String>,
    },
    Failed {
        phase: OtaFailPhase,
        reason: String,
    },
}

/// Rolling statistics of a session.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LivePreviewStats {
    pub applied: u64,
    pub failed: u64,
    pub full_installs: u64,
    pub consecutive_failures: usize,
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied_gen: Option<u64>,
    pub avg_compile_ms: f64,
    pub avg_roundtrip_ms: f64,
    /// Compiles stopped because a newer edit arrived.
    pub total_cancels: u64,
    /// Times a compile waited for host load to drop.
    pub total_deferrals: u64,
}

impl LivePreviewStats {
    fn success(&mut self) {
        self.consecutive_failures = 0;
        self.degraded = false;
    }

    fn applied(&mut self, generation: u64, compile_ms: Option<u64>, roundtrip_ms: u64) {
        self.success();
        self.applied += 1;
        self.last_applied_gen = Some(generation);
        let n = self.applied as f64;
        if let Some(c) = compile_ms {
            self.avg_compile_ms += (c as f64 - self.avg_compile_ms) / n;
        }
        self.avg_roundtrip_ms += (roundtrip_ms as f64 - self.avg_roundtrip_ms) / n;
    }

    fn failure(&mut self, max_consecutive_failures: usize) {
        self.failed += 1;
        self.consecutive_failures += 1;
        if self.consecutive_failures >= max_consecutive_failures {
            self.degraded = true;
        }
    }
}

/// Events one [`LivePreviewSession::pump`] produced, in order.
#[derive(Debug, Default)]
pub struct LivePump {
    pub events: Vec<LiveEvent>,
}

enum JobDone<B: LiveReloadBackend> {
    Compiled {
        epoch: u64,
        backend: B,
        outcome: LiveCompileOutcome<B::Patch>,
    },
    Delivered {
        epoch: u64,
        backend: B,
        report: DeliveryReport,
    },
    DeliveredResource {
        epoch: u64,
        backend: B,
        compile_ms: u64,
        sidecar: serde_json::Value,
        report: DeliveryReport,
    },
    Rebuilt {
        epoch: u64,
        backend: B,
        outcome: FullRebuildOutcome,
    },
}

struct RunningJob {
    epoch: u64,
    cancel: CancelToken,
    thread: JoinHandle<()>,
}

#[derive(Debug)]
enum LiveWatcherMode {
    Polling(SourceTreeWatcher),
    FsNotify(FsNotifyLiveWatcher),
}

/// A compile that ended in an error, waiting for the scheduler's `Report`.
struct CompileFailure {
    epoch: u64,
    phase: ErrorPhase,
    error: String,
    diagnostics: Vec<CompilerDiagnostic>,
}

/// The chain, the device's last report, and what is still owed an answer.
struct SyncBook {
    store: ChainStore,
    /// `None` until the session knows the installed build (`unanchored` says why not).
    desired: Option<DesiredChain>,
    unanchored: Option<String>,
    /// Newest generation used on this work dir, persisted before each use.
    last_gen: u64,
    policy: SyncPolicy,
    reported: Option<DeviceState>,
    attempts: Option<DeliveryAttempts>,
    retry_at: Option<u64>,
    /// Highest generation whose load this session has handled ([`LiveReloadBackend::on_applied`]).
    handled_through: u64,
    /// Generations compiled by this session that have no terminal event yet, with their compile
    /// time.
    awaiting: BTreeMap<u64, Awaiting>,
    /// Rebind counts acknowledged per generation (until announced).
    acks: BTreeMap<u64, LinkAck>,
    last_failure: Option<(ErrorPhase, String)>,
    /// The reason last handed to the scheduler for a device hot patches cannot reach.
    flagged_need: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct Awaiting {
    compile_ms: u64,
}

/// A `xcloom preview --live` session: watching, scheduling, delivery, events.
pub struct LivePreviewSession<B: LiveReloadBackend> {
    config: LivePreviewConfig,
    watcher: LiveWatcherMode,
    /// `None` while a worker thread holds it.
    backend: Option<B>,
    policy: SchedulerPolicy,
    sched: SchedulerState,
    job: Option<RunningJob>,
    /// `(epoch, compile_ms, patch)` between a finished compile and the scheduler's `StartPush`.
    ready: Option<(u64, u64, B::Patch)>,
    failure: Option<CompileFailure>,
    done_tx: mpsc::Sender<JobDone<B>>,
    done_rx: mpsc::Receiver<JobDone<B>>,
    clock: Box<dyn Fn() -> u64 + Send>,
    load_1m: fn() -> Option<f64>,
    stats: LivePreviewStats,
    sync: SyncBook,
    ota: FullOtaState,
    install_timeout_ms: u64,
    ipc: LiveSessionPaths,
    log: EventLog,
    session_start_offset: u64,
    settled_gen: u64,
    _lock: SessionLock,
    session_id: String,
    /// The last crash the device reported, kept in `state.json`.
    last_crash: Option<LastCrash>,
    /// Consecutive transient delivery retries for pure-resource batches (capped at
    /// [`MAX_RESOURCE_DELIVERY_RETRIES`]).
    resource_delivery_retries: u32,
    out: Vec<LiveEvent>,
    state_dirty: bool,
}

impl<B: LiveReloadBackend> std::fmt::Debug for LivePreviewSession<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LivePreviewSession")
            .field("config", &self.config)
            .field("watcher", &self.watcher)
            .field("phase", &self.sched.phase)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl<B: LiveReloadBackend> LivePreviewSession<B> {
    /// Start a session over a polling [`SourceTreeWatcher`], owning the session directory
    /// `ipc`.
    pub fn new(config: LivePreviewConfig, backend: B, ipc: LiveSessionPaths) -> Result<Self> {
        config.validate()?;
        let watcher =
            SourceTreeWatcher::with_extensions(&config.repo_root, &config.watch_extensions)?;
        Self::build(
            config,
            LiveWatcherMode::Polling(watcher),
            backend,
            ipc,
            None,
        )
    }

    /// Start a session over a caller-constructed [`FsNotifyLiveWatcher`].
    pub fn with_fs_notify_watcher(
        config: LivePreviewConfig,
        watcher: FsNotifyLiveWatcher,
        backend: B,
        ipc: LiveSessionPaths,
    ) -> Result<Self> {
        config.validate()?;
        Self::build(
            config,
            LiveWatcherMode::FsNotify(watcher),
            backend,
            ipc,
            None,
        )
    }

    /// [`Self::with_fs_notify_watcher`] in a session directory whose lock the caller already holds.
    pub fn with_fs_notify_watcher_holding(
        config: LivePreviewConfig,
        watcher: FsNotifyLiveWatcher,
        backend: B,
        ipc: LiveSessionPaths,
        lock: SessionLock,
    ) -> Result<Self> {
        config.validate()?;
        Self::build(
            config,
            LiveWatcherMode::FsNotify(watcher),
            backend,
            ipc,
            Some(lock),
        )
    }

    /// Start a session over the native OS watcher ([`FsNotifyLiveWatcher`]).
    pub fn with_fs_notify(
        config: LivePreviewConfig,
        backend: B,
        ipc: LiveSessionPaths,
    ) -> Result<Self> {
        config.validate()?;
        let watcher =
            FsNotifyLiveWatcher::with_extensions(&config.repo_root, &config.watch_extensions)?;
        Self::with_fs_notify_watcher(config, watcher, backend, ipc)
    }

    /// [`Self::with_fs_notify`] in a session directory whose lock the caller already holds (it
    /// checked for a running session before answering, and keeps the directory from then on).
    pub fn with_fs_notify_holding(
        config: LivePreviewConfig,
        backend: B,
        ipc: LiveSessionPaths,
        lock: SessionLock,
    ) -> Result<Self> {
        config.validate()?;
        let watcher =
            FsNotifyLiveWatcher::with_extensions(&config.repo_root, &config.watch_extensions)?;
        Self::with_fs_notify_watcher_holding(config, watcher, backend, ipc, lock)
    }

    fn build(
        mut config: LivePreviewConfig,
        watcher: LiveWatcherMode,
        mut backend: B,
        ipc: LiveSessionPaths,
        lock: Option<SessionLock>,
    ) -> Result<Self> {
        ipc.create()?;
        let lock = match lock {
            Some(held) => held,
            None => SessionLock::acquire(&ipc)?,
        };
        let log = EventLog::open(&ipc)?;
        let session_start_offset = log.len();
        // Without a build to anchor to (no direct-engine hot index), the session still runs:
        // device feedback flows, and every hot patch reports why it cannot be made.
        let store = ChainStore::new(&ipc.chain_dir);
        let (desired, last_gen, unanchored) = match backend.baseline() {
            Ok(baseline) => {
                let (chain, last) = store.load(&baseline)?;
                (Some(chain), last, None)
            }
            Err(err) => (None, store.last_gen(), Some(format!("{err:#}"))),
        };
        store.save(desired.as_ref(), last_gen)?;
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let mut policy =
            SchedulerPolicy::for_host(config.debounce_ms, cores, backend.supports_full_rebuild());
        policy.manual_apply = config.manual_apply;
        policy.resource_hot_routing = backend.supports_resource_hot_routing();
        let (done_tx, done_rx) = mpsc::channel();
        let started = Instant::now();
        let mut session = Self {
            config: config.clone(),
            watcher,
            backend: Some(backend),
            policy,
            sched: SchedulerState::starting_after(last_gen),
            job: None,
            ready: None,
            failure: None,
            done_tx,
            done_rx,
            clock: Box::new(move || started.elapsed().as_millis() as u64),
            load_1m: xcloom_core::host_load::load_average_1m,
            stats: LivePreviewStats::default(),
            sync: SyncBook {
                store,
                handled_through: 0,
                desired,
                unanchored,
                last_gen,
                policy: SyncPolicy::default(),
                reported: None,
                attempts: None,
                retry_at: None,
                awaiting: BTreeMap::new(),
                acks: BTreeMap::new(),
                last_failure: None,
                flagged_need: None,
            },
            ota: FullOtaState::Idle,
            install_timeout_ms: DEFAULT_INSTALL_TIMEOUT_MS,
            ipc,
            log,
            session_start_offset,
            settled_gen: last_gen,
            _lock: lock,
            session_id: uuid::Uuid::new_v4().to_string(),
            last_crash: None,
            resource_delivery_retries: 0,
            out: Vec::new(),
            state_dirty: true,
        };
        config.watched_file_count = Some(session.watcher().watched_file_count());
        session.config = config;
        session.emit(LiveEventKind::SessionReady {
            session_id: session.session_id.clone(),
            bundle_id: session.config.bundle_id.clone(),
            device_label: session.config.device_label.clone(),
            watched_files: session.config.watched_file_count.unwrap_or(0),
            manual_apply: session.config.manual_apply,
            baseline_uuid: session
                .sync
                .desired
                .as_ref()
                .map(|d| d.baseline_uuid.clone()),
            latest_gen: last_gen,
        })?;
        session.write_state()?;
        Ok(session)
    }

    /// Replace the monotonic millisecond clock (tests).
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// Replace the 1-minute load probe (tests).
    pub fn with_load_probe(mut self, probe: fn() -> Option<f64>) -> Self {
        self.load_1m = probe;
        self
    }

    /// Replace the delivery bounds (tests).
    pub fn with_sync_policy(mut self, policy: SyncPolicy) -> Self {
        self.sync.policy = policy;
        self
    }

    /// Replace how long a published build may wait to be installed (tests).
    pub fn with_install_timeout_ms(mut self, ms: u64) -> Self {
        self.install_timeout_ms = ms;
        self
    }

    pub fn scheduler_policy_mut(&mut self) -> &mut SchedulerPolicy {
        &mut self.policy
    }

    pub fn scheduler_state(&self) -> &SchedulerState {
        &self.sched
    }

    pub fn config(&self) -> &LivePreviewConfig {
        &self.config
    }

    pub fn stats(&self) -> &LivePreviewStats {
        &self.stats
    }

    pub fn session_paths(&self) -> &LiveSessionPaths {
        &self.ipc
    }

    /// The chain hot patches join, once the installed build is known.
    pub fn desired_chain(&self) -> Option<&DesiredChain> {
        self.sync.desired.as_ref()
    }

    pub fn ota_state(&self) -> &FullOtaState {
        &self.ota
    }

    pub fn uses_native_fs_notify(&self) -> bool {
        matches!(self.watcher, LiveWatcherMode::FsNotify(_))
    }

    pub fn watcher(&self) -> &SourceTreeWatcher {
        match &self.watcher {
            LiveWatcherMode::Polling(w) => w,
            LiveWatcherMode::FsNotify(w) => w.watcher(),
        }
    }

    pub fn watcher_mut(&mut self) -> &mut SourceTreeWatcher {
        match &mut self.watcher {
            LiveWatcherMode::Polling(w) => w,
            LiveWatcherMode::FsNotify(w) => w.watcher_mut(),
        }
    }

    /// The backend, unless a worker thread holds it for a job.
    pub fn backend(&self) -> Option<&B> {
        self.backend.as_ref()
    }

    pub fn backend_mut(&mut self) -> Option<&mut B> {
        self.backend.as_mut()
    }

    pub fn has_reached_failure_limit(&self) -> bool {
        self.stats.consecutive_failures >= self.config.max_consecutive_failures
    }

    /// Whether a pending full rebuild will still start on its own (or one is running).
    pub fn full_rebuild_will_start(&self) -> bool {
        self.sched.full_rebuild_will_start(&self.policy)
    }

    /// Wait up to `wait` for file changes, an apply request, a device report, or a finished
    /// job; run the scheduler and the reconciler; start, cancel, or settle jobs as they say.
    /// Fails when the scheduler gives up (a canceled compile that never came back) or a worker
    /// thread died.
    pub fn pump(&mut self, wait: Duration) -> Result<LivePump> {
        let mut done: Vec<JobDone<B>> = self.done_rx.try_iter().collect();
        // A result that is already waiting must not sit behind a blocking wait.
        let slice = if !done.is_empty() {
            Duration::ZERO
        } else if self.needs_ticks() {
            wait.min(TICK)
        } else {
            wait
        };
        let batch = match &mut self.watcher {
            LiveWatcherMode::FsNotify(w) => w.wait_for_batch(slice, 0)?,
            LiveWatcherMode::Polling(w) => {
                let batch = w.poll_changes((self.clock)(), 0)?;
                if batch.is_none()
                    && self.job.is_some()
                    && let Ok(d) = self.done_rx.recv_timeout(slice)
                {
                    done.push(d);
                }
                batch
            }
        };
        done.extend(self.done_rx.try_iter());

        for d in done {
            self.on_job_done(d)?;
        }
        if let Some(batch) = batch {
            self.emit(LiveEventKind::ChangeDetected {
                files: batch.rel_paths(),
            })?;
            self.feed(SchedEvent::FsBatch { files: batch.files })?;
        }
        let apply_reqs = session_ipc::take_apply_requests(&self.ipc)?;
        if !apply_reqs.is_empty() {
            // Synchronous tree scan BEFORE processing an explicit `xcloom hot apply` request so
            // edits written right before `hot apply` never race OS FSEvents delivery latency and
            // falsely return `ApplyNoop`.
            let sync_batch = match &mut self.watcher {
                LiveWatcherMode::FsNotify(w) => w.poll_now()?,
                LiveWatcherMode::Polling(w) => w.poll_changes((self.clock)(), 0)?,
            };
            if let Some(sb) = sync_batch {
                self.resource_delivery_retries = 0;
                self.emit(LiveEventKind::ChangeDetected {
                    files: sb.rel_paths(),
                })?;
                self.feed(SchedEvent::FsBatch { files: sb.files })?;
            }
            for req in apply_reqs {
                self.feed(SchedEvent::ApplyRequested {
                    request_id: req.request_id,
                })?;
            }
        }
        self.check_worker()?;
        let polled = self
            .backend
            .as_mut()
            .map(|b| b.poll_device())
            .unwrap_or_default();
        for state in polled {
            self.on_device_state(state)?;
        }
        self.ota_step(FullOtaEvent::Tick)?;
        self.sync_step()?;
        let load_1m = (self.load_1m)();
        self.feed(SchedEvent::Tick { load_1m })?;
        self.config.watched_file_count = Some(self.watcher().watched_file_count());
        if self.state_dirty {
            self.write_state()?;
        }
        Ok(LivePump {
            events: std::mem::take(&mut self.out),
        })
    }

    /// Stop the session: cancel a compile in flight and wait up to `timeout` for its worker to
    /// kill and reap its children and hand the backend back. A delivery or full rebuild in
    /// flight is waited for too (the caller stops it through its own shutdown signal), and what
    /// it learned is still reported, since the device may already run the patch.
    pub fn shutdown(&mut self, timeout: Duration) -> Result<LivePump> {
        self.feed(SchedEvent::Shutdown)?;
        if let Some(job) = self.job.as_ref() {
            let epoch = job.epoch;
            let done = self.done_rx.recv_timeout(timeout).map_err(|_| {
                anyhow::anyhow!(
                    "live preview job #{epoch} did not stop within {} ms of shutdown",
                    timeout.as_millis()
                )
            })?;
            self.job = None;
            match done {
                JobDone::Compiled { backend, .. } => self.backend = Some(backend),
                JobDone::Delivered {
                    backend, report, ..
                } => {
                    self.backend = Some(backend);
                    let _ = self.on_delivered(report)?;
                }
                JobDone::DeliveredResource {
                    epoch,
                    backend,
                    compile_ms,
                    sidecar,
                    report,
                } => {
                    self.backend = Some(backend);
                    let _ = self.on_delivered_resource(epoch, compile_ms, &sidecar, report)?;
                }
                JobDone::Rebuilt {
                    epoch,
                    backend,
                    outcome,
                } => {
                    self.backend = Some(backend);
                    // The scheduler has stopped; a failed rebuild's reasons end with the session.
                    let _ = self.on_rebuilt(epoch, outcome)?;
                }
            }
        }
        self.write_state()?;
        Ok(LivePump {
            events: std::mem::take(&mut self.out),
        })
    }

    /// Add an event that happened outside the session (a device artifact the caller saved) to
    /// the stream and `events.ndjson`.
    pub fn record(&mut self, kind: LiveEventKind) -> Result<LiveEvent> {
        self.emit(kind)?;
        Ok(self.out.pop().expect("emit pushed the event"))
    }

    /// Add a crash report the caller saved as a `device_crash` event, and keep it as
    /// `last_crash` in `state.json`.
    pub fn record_crash(&mut self, crash: LastCrash) -> Result<LiveEvent> {
        self.emit(LiveEventKind::DeviceCrash {
            crash_id: crash.crash_id.clone(),
            verdict: crash.verdict.clone(),
            top_frame: crash.top_frame.clone(),
            top_frame_patch_gen: crash.top_frame_patch_gen,
            applied_gen: crash.applied_gen,
            json_path: crash.json_path.clone(),
            summary: crash.summary.clone(),
        })?;
        self.last_crash = Some(crash);
        self.write_state()?;
        Ok(self.out.pop().expect("emit pushed the event"))
    }

    /// The closing `summary` event (also appended to `events.ndjson`).
    pub fn finish(&mut self, interrupted: bool, error: Option<String>) -> Result<LiveEvent> {
        let s = &self.stats;
        let summary = LiveSummary {
            applied: s.applied,
            failed: s.failed,
            consecutive_failures: s.consecutive_failures,
            degraded: s.degraded,
            last_applied_gen: s.last_applied_gen,
            avg_compile_ms: s.avg_compile_ms,
            avg_roundtrip_ms: s.avg_roundtrip_ms,
            total_cancels: s.total_cancels,
            total_deferrals: s.total_deferrals,
            interrupted,
            error,
        };
        self.emit(LiveEventKind::Summary(summary))?;
        self.write_state()?;
        Ok(self.out.pop().expect("emit pushed the summary"))
    }

    fn needs_ticks(&self) -> bool {
        let sched = match self.sched.phase {
            Phase::Debouncing | Phase::Cooldown | Phase::Canceling { .. } => true,
            Phase::Idle => self.sched.full_rebuild_will_start(&self.policy),
            _ => false,
        };
        sched
            || self.sync.retry_at.is_some()
            || self.ota.pending_install().is_some()
            || self.sched.apply.is_some()
    }

    fn emit(&mut self, kind: LiveEventKind) -> Result<()> {
        if let Some((g, _)) = super::events::terminal_outcome(&kind) {
            self.settled_gen = self.settled_gen.max(g);
        }
        let ev = LiveEvent::new(unix_ms(), kind);
        self.log.append(&ev)?;
        self.out.push(ev);
        self.state_dirty = true;
        Ok(())
    }

    fn write_state(&mut self) -> Result<()> {
        let ota_state = match &self.ota {
            FullOtaState::Idle => None,
            other => Some(other),
        }
        .map(ota_state_summary);
        session_ipc::write_state(
            &self.ipc,
            &LiveSessionState {
                schema_version: LIVE_SESSION_STATE_SCHEMA_VERSION,
                session_id: self.session_id.clone(),
                pid: std::process::id(),
                baseline_uuid: self.sync.desired.as_ref().map(|d| d.baseline_uuid.clone()),
                latest_gen: self.sync.last_gen,
                settled_gen: self.settled_gen,
                reported_device_state: self.sync.reported.clone(),
                ota_state,
                manual_apply: self.config.manual_apply,
                session_start_offset: self.session_start_offset,
                events_offset: self.log.len(),
                updated_at_ms: unix_ms(),
                last_crash: self.last_crash.clone(),
            },
        )?;
        self.state_dirty = false;
        Ok(())
    }

    /// Record `generation` as used before anything is built under it.
    fn claim_generation(&mut self, generation: u64) -> Result<()> {
        self.sync.last_gen = self.sync.last_gen.max(generation);
        self.sync
            .store
            .save(self.sync.desired.as_ref(), self.sync.last_gen)
    }

    fn feed(&mut self, event: SchedEvent) -> Result<()> {
        let now_ms = (self.clock)();
        let state = std::mem::take(&mut self.sched);
        let (state, actions) = scheduler::step(state, event, &self.policy, now_ms);
        self.sched = state;
        for action in actions {
            self.act(action, now_ms)?;
        }
        Ok(())
    }

    fn act(&mut self, action: SchedAction, now_ms: u64) -> Result<()> {
        match action {
            SchedAction::StartCompile {
                epoch,
                batch,
                request_id,
                ..
            } => {
                self.claim_generation(epoch)?;
                self.emit(LiveEventKind::Compiling {
                    generation: epoch,
                    files: batch.rel_paths(),
                    request_id,
                })?;
                let cancel = CancelToken::new();
                let token = cancel.clone();
                self.spawn_job(epoch, cancel, move |mut backend| {
                    let outcome = backend.compile(epoch, &batch, &token);
                    JobDone::Compiled {
                        epoch,
                        backend,
                        outcome,
                    }
                })?;
            }
            SchedAction::CancelCompile { epoch } => {
                if let Some(job) = self.job.as_ref().filter(|j| j.epoch == epoch) {
                    job.cancel.cancel();
                    if self.sched.phase != Phase::Stopped {
                        self.stats.total_cancels += 1;
                    }
                }
            }
            SchedAction::StartPush { epoch } => {
                let Some((ready_epoch, compile_ms, patch)) = self.ready.take() else {
                    bail!("scheduler asked to push #{epoch} but no patch is ready");
                };
                if ready_epoch != epoch {
                    bail!("scheduler asked to push #{epoch} but the ready patch is #{ready_epoch}");
                }
                if patch.is_resource_patch() {
                    let bytes = patch.bytes().to_vec();
                    let sidecar = patch.sidecar();
                    self.spawn_job(epoch, CancelToken::new(), move |mut backend| {
                        let report = backend.deliver_resource_patch(epoch, &bytes);
                        JobDone::DeliveredResource {
                            epoch,
                            backend,
                            compile_ms,
                            sidecar,
                            report,
                        }
                    })?;
                } else {
                    let links = self.join_chain(epoch, compile_ms, &patch, now_ms)?;
                    self.spawn_delivery(epoch, links, now_ms)?;
                }
            }
            SchedAction::StartResync { epoch } => {
                let Some(desired) = self.sync.desired.as_ref() else {
                    return self.spawn_delivery(epoch, Vec::new(), now_ms);
                };
                let links = match reconcile(
                    desired,
                    self.sync.reported.as_ref(),
                    self.sync.attempts.as_ref(),
                    &self.sync.policy,
                    now_ms,
                ) {
                    SyncAction::Send { links } => self.with_bytes(links)?,
                    _ => Vec::new(),
                };
                self.spawn_delivery(epoch, links, now_ms)?;
            }
            SchedAction::StartFullRebuild { epoch, reasons, .. } => {
                self.claim_generation(epoch)?;
                self.ota_step(FullOtaEvent::BuildStarted { epoch })?;
                self.spawn_job(epoch, CancelToken::new(), move |mut backend| {
                    let outcome = backend.full_rebuild(&reasons);
                    JobDone::Rebuilt {
                        epoch,
                        backend,
                        outcome,
                    }
                })?;
            }
            SchedAction::Report {
                epoch, deferred, ..
            } => {
                self.stats.total_deferrals += u64::from(deferred);
                if let Some(f) = self.failure.take() {
                    if f.epoch != epoch {
                        bail!(
                            "scheduler reported #{epoch} but the recorded failure is #{}",
                            f.epoch
                        );
                    }
                    self.stats.failure(self.config.max_consecutive_failures);
                    self.emit(LiveEventKind::CompileFailed {
                        generation: epoch,
                        phase: f.phase,
                        error: f.error,
                        diagnostics: f.diagnostics,
                    })?;
                }
            }
            SchedAction::FullRebuildPending {
                reasons,
                auto,
                generation,
            } => {
                self.emit(LiveEventKind::NeedsFullOta {
                    generation,
                    reasons,
                    auto_rebuilding: auto,
                })?;
            }
            SchedAction::ApplyNoop { request_id } => {
                self.emit(LiveEventKind::ApplyNoop { request_id })?;
            }
            SchedAction::Fatal { reason } => bail!("xcloom preview --live: {reason}"),
        }
        Ok(())
    }

    /// Store a compiled patch, add it to the chain, and return the links to send: everything
    /// the device is missing when it is known to be on this chain, else just the new link.
    fn join_chain(
        &mut self,
        epoch: u64,
        compile_ms: u64,
        patch: &B::Patch,
        now_ms: u64,
    ) -> Result<Vec<(PatchChainMeta, Vec<u8>)>> {
        let bytes = patch.bytes();
        let desired = self
            .sync
            .desired
            .as_mut()
            .context("a patch was ready before the installed build was known")?;
        let meta = desired
            .plan_append(
                epoch,
                &sha256_hex(bytes),
                bytes.len() as u64,
                &self.sync.policy,
            )
            .map_err(|r| anyhow::anyhow!("patch #{epoch} cannot join the chain: {}", r.reason()))?;
        self.sync.store.put(&meta, bytes, &patch.sidecar())?;
        desired.append(&meta, bytes.len() as u64);
        let desired = desired.clone();
        self.sync
            .store
            .save(self.sync.desired.as_ref(), self.sync.last_gen)?;
        self.sync.awaiting.insert(epoch, Awaiting { compile_ms });
        match reconcile(
            &desired,
            self.sync.reported.as_ref(),
            None,
            &self.sync.policy,
            now_ms,
        ) {
            SyncAction::Send { links } => self.with_bytes(links),
            // If no device has reported yet, push the fresh link so a newly paired app gets it
            // immediately; if the device is backgrounded or already known to need a full OTA,
            // leave the link in the chain without spawning a doomed push.
            SyncAction::WaitForDevice => Ok(vec![(meta, bytes.to_vec())]),
            SyncAction::WaitForForeground
            | SyncAction::NeedsFullOta(_)
            | SyncAction::InSync
            | SyncAction::RetryAt { .. }
            | SyncAction::DeliveryFailed { .. } => Ok(Vec::new()),
        }
    }

    fn with_bytes(&self, links: Vec<PatchChainMeta>) -> Result<Vec<(PatchChainMeta, Vec<u8>)>> {
        links
            .into_iter()
            .map(|m| {
                let b = self.sync.store.patch(&m)?;
                Ok((m, b))
            })
            .collect()
    }

    fn spawn_delivery(
        &mut self,
        epoch: u64,
        links: Vec<(PatchChainMeta, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<()> {
        if !links.is_empty()
            && let (Some(device), Some(desired)) =
                (self.sync.reported.as_ref(), self.sync.desired.as_ref())
        {
            self.sync.attempts = Some(DeliveryAttempts::record(
                self.sync.attempts.as_ref(),
                device,
                desired,
                now_ms,
            ));
        }
        self.sync.retry_at = None;
        self.spawn_job(epoch, CancelToken::new(), move |mut backend| {
            let report = if links.is_empty() {
                DeliveryReport::default()
            } else {
                backend.deliver(&links)
            };
            JobDone::Delivered {
                epoch,
                backend,
                report,
            }
        })
    }

    fn spawn_job(
        &mut self,
        epoch: u64,
        cancel: CancelToken,
        work: impl FnOnce(B) -> JobDone<B> + Send + 'static,
    ) -> Result<()> {
        let backend = self
            .backend
            .take()
            .context("live preview backend is already running a job")?;
        let tx = self.done_tx.clone();
        let waker = match &self.watcher {
            LiveWatcherMode::FsNotify(w) => w.waker(),
            LiveWatcherMode::Polling(_) => LiveWaker::default(),
        };
        let thread = std::thread::Builder::new()
            .name(format!("xcloom-live-{epoch}"))
            .spawn(move || {
                let _ = tx.send(work(backend));
                waker.wake();
            })
            .context("starting live preview worker thread")?;
        self.job = Some(RunningJob {
            epoch,
            cancel,
            thread,
        });
        Ok(())
    }

    fn on_job_done(&mut self, done: JobDone<B>) -> Result<()> {
        match done {
            JobDone::Compiled {
                epoch,
                backend,
                outcome,
            } => {
                self.backend = Some(backend);
                self.job = None;
                let result = match outcome {
                    LiveCompileOutcome::Ready { compile_ms, patch } => {
                        if patch.is_resource_patch() {
                            match self.anchor()? {
                                Some(_) => {
                                    self.ready = Some((epoch, compile_ms, patch));
                                    CompileResult::Ready
                                }
                                None => {
                                    self.failure = Some(CompileFailure {
                                        epoch,
                                        phase: ErrorPhase::Compile,
                                        error: format!(
                                            "hot reload is unavailable for this build: {}",
                                            self.sync
                                                .unanchored
                                                .as_deref()
                                                .unwrap_or("no installed build is known")
                                        ),
                                        diagnostics: Vec::new(),
                                    });
                                    CompileResult::Failed
                                }
                            }
                        } else {
                            let bytes = patch.bytes().len() as u64;
                            let policy = self.sync.policy.clone();
                            match self.anchor()?.map(|d| {
                                d.plan_append(epoch, &sha256_hex(patch.bytes()), bytes, &policy)
                            }) {
                                Some(Ok(_)) => {
                                    self.ready = Some((epoch, compile_ms, patch));
                                    CompileResult::Ready
                                }
                                Some(Err(refusal)) => CompileResult::NeedsFullRebuild {
                                    reason: refusal.reason(),
                                },
                                None => {
                                    self.failure = Some(CompileFailure {
                                        epoch,
                                        phase: ErrorPhase::Compile,
                                        error: format!(
                                            "hot reload is unavailable for this build: {}",
                                            self.sync
                                                .unanchored
                                                .as_deref()
                                                .unwrap_or("no installed build is known")
                                        ),
                                        diagnostics: Vec::new(),
                                    });
                                    CompileResult::Failed
                                }
                            }
                        }
                    }
                    LiveCompileOutcome::Failed {
                        phase,
                        error,
                        diagnostics,
                        ..
                    } => {
                        self.failure = Some(CompileFailure {
                            epoch,
                            phase,
                            error,
                            diagnostics,
                        });
                        CompileResult::Failed
                    }
                    LiveCompileOutcome::ResourceFailed {
                        phase,
                        error,
                        diagnostics,
                        ..
                    } => {
                        self.failure = Some(CompileFailure {
                            epoch,
                            phase,
                            error,
                            diagnostics,
                        });
                        CompileResult::ResourceFailed
                    }
                    LiveCompileOutcome::NeedsFullRebuild { reason, .. } => {
                        CompileResult::NeedsFullRebuild { reason }
                    }
                    LiveCompileOutcome::Canceled => CompileResult::Canceled,
                };
                self.feed(SchedEvent::CompileFinished { epoch, result })?;
                // A patch the scheduler did not push (its compile was canceled) is dropped here,
                // and a failure it did not report is dropped too.
                self.ready = None;
                self.failure = None;
            }
            JobDone::Delivered {
                epoch,
                backend,
                report,
            } => {
                self.backend = Some(backend);
                self.job = None;
                if let Some(extra_files) = self.on_delivered(report)? {
                    self.feed(SchedEvent::PushFinishedRetryResources { epoch, extra_files })?;
                } else {
                    self.feed(SchedEvent::PushFinished { epoch })?;
                }
            }
            JobDone::DeliveredResource {
                epoch,
                backend,
                compile_ms,
                sidecar,
                report,
            } => {
                self.backend = Some(backend);
                self.job = None;
                if let Some(extra_files) =
                    self.on_delivered_resource(epoch, compile_ms, &sidecar, report)?
                {
                    self.feed(SchedEvent::PushFinishedRetryResources { epoch, extra_files })?;
                } else {
                    self.feed(SchedEvent::PushFinished { epoch })?;
                }
            }
            JobDone::Rebuilt {
                epoch,
                backend,
                outcome,
            } => {
                self.backend = Some(backend);
                self.job = None;
                self.resource_delivery_retries = 0;
                let result = self.on_rebuilt(epoch, outcome)?;
                self.feed(SchedEvent::FullRebuildFinished { epoch, result })?;
            }
        }
        Ok(())
    }

    fn retry_resource_entries(&self, paths: Vec<PathBuf>) -> Vec<ChangedFileEntry> {
        let canonical_root = std::fs::canonicalize(&self.config.repo_root).ok();
        paths
            .into_iter()
            .map(|abs_path| {
                let rel_path = abs_path
                    .strip_prefix(&self.config.repo_root)
                    .ok()
                    .or_else(|| {
                        canonical_root
                            .as_deref()
                            .and_then(|root| abs_path.strip_prefix(root).ok())
                    })
                    .unwrap_or(&abs_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let kind = if abs_path.exists() {
                    FileChangeKind::Modified
                } else {
                    FileChangeKind::Deleted
                };
                ChangedFileEntry {
                    rel_path,
                    abs_path,
                    kind,
                }
            })
            .collect()
    }

    fn on_delivered(&mut self, report: DeliveryReport) -> Result<Option<Vec<ChangedFileEntry>>> {
        let max_acked_gen = report.acks.iter().map(|a| a.generation).max();
        let retry_mixed_resources = report.retry_mixed_resources;
        let retry_resource_files = report.retry_resource_files;
        for ack in report.acks {
            if ack.generation > self.sync.handled_through {
                self.sync.acks.insert(ack.generation, ack);
            }
        }
        if let Some(device) = report.device {
            self.record_device_state(device)?;
        }
        self.sync.last_failure = report.failure.or_else(|| {
            report
                .rejected
                .as_ref()
                .filter(|r| r.phase == ErrorPhase::Timeout)
                .map(|r| (r.phase, r.error.clone()))
        });
        let mixed_res_fail_gen = report.resource_failure.as_ref().map(|_| {
            max_acked_gen
                .or_else(|| self.sync.reported.as_ref().map(|d| d.applied_gen))
                .unwrap_or(self.sync.last_gen)
        });
        self.handle_applied(report.roundtrip_ms, mixed_res_fail_gen)?;
        if let Some(rej) = report.rejected
            && rej.phase != ErrorPhase::Timeout
            && self
                .sync
                .desired
                .as_ref()
                .is_some_and(|d| d.links.iter().any(|l| l.generation == rej.generation))
        {
            if let Some(d) = self.sync.desired.as_mut() {
                d.drop_from(rej.generation);
            }
            self.sync
                .store
                .save(self.sync.desired.as_ref(), self.sync.last_gen)?;
            if let Some(d) = self.sync.desired.as_ref() {
                self.sync.store.prune(d)?;
            }
            let dropped: Vec<u64> = self
                .sync
                .awaiting
                .range(rej.generation..)
                .map(|(g, _)| *g)
                .collect();
            for g in dropped {
                self.sync.awaiting.remove(&g);
                self.stats.failure(self.config.max_consecutive_failures);
                let error = if g == rej.generation {
                    rej.error.clone()
                } else {
                    format!(
                        "built on patch #{}, which the device refused: {}",
                        rej.generation, rej.error
                    )
                };
                self.emit(LiveEventKind::ApplyFailed {
                    generation: g,
                    phase: rej.phase,
                    error,
                })?;
            }
        }
        let needs_rebuild = report.resource_needs_full_rebuild.is_some();
        if let Some(reason) = report.resource_needs_full_rebuild {
            self.feed(SchedEvent::FullRebuildNeeded { reason })?;
        }
        if let Some((phase, error)) = report.resource_failure {
            self.stats.failure(self.config.max_consecutive_failures);
            let generation = mixed_res_fail_gen.unwrap_or(self.sync.last_gen);
            self.emit(LiveEventKind::ApplyFailed {
                generation,
                phase,
                error,
            })?;
        }
        let requeue = if retry_mixed_resources
            && !needs_rebuild
            && self.resource_delivery_retries < MAX_RESOURCE_DELIVERY_RETRIES
        {
            self.resource_delivery_retries = self.resource_delivery_retries.saturating_add(1);
            Some(self.retry_resource_entries(retry_resource_files))
        } else {
            if !retry_mixed_resources {
                self.resource_delivery_retries = 0;
            }
            None
        };
        Ok(requeue)
    }

    fn on_delivered_resource(
        &mut self,
        epoch: u64,
        compile_ms: u64,
        sidecar: &serde_json::Value,
        report: DeliveryReport,
    ) -> Result<Option<Vec<ChangedFileEntry>>> {
        let retry_resource_files = report.retry_resource_files;
        if let Some(device) = report.device {
            self.record_device_state(device)?;
        }
        if let Some(ack) = report.acks.into_iter().find(|a| a.generation == epoch) {
            self.resource_delivery_retries = 0;
            if let Some(backend) = self.backend.as_mut()
                && let Err(err) = backend.on_applied(epoch, sidecar)
            {
                eprintln!(
                    "xcloom preview --live: warning: after resource patch #{epoch} loaded: {err:#}"
                );
            }
            let baseline_uuid = self
                .sync
                .reported
                .as_ref()
                .map(|d| d.baseline_uuid.clone())
                .or_else(|| self.sync.desired.as_ref().map(|d| d.baseline_uuid.clone()))
                .context("resource patch applied without anchored baseline UUID")?;
            let mut segments = ack.segments;
            segments.compile_ms = Some(compile_ms);
            self.stats
                .applied(epoch, Some(compile_ms), report.roundtrip_ms);
            self.emit(LiveEventKind::Applied {
                generation: epoch,
                baseline_uuid,
                rebound_swift: ack.rebound_swift,
                rebound_objc: ack.rebound_objc,
                compile_ms,
                roundtrip_ms: report.roundtrip_ms,
                segments,
            })?;
            return Ok(None);
        }
        self.stats.failure(self.config.max_consecutive_failures);
        let (phase, error) = if let Some((phase, err)) = report.resource_failure {
            (phase, err)
        } else if let Some(rej) = report.rejected {
            (rej.phase, rej.error)
        } else if let Some((phase, err)) = report.failure {
            (phase, err)
        } else {
            (
                ErrorPhase::Delivery,
                "device did not acknowledge resource patch".into(),
            )
        };
        let needs_rebuild_reason = report.resource_needs_full_rebuild.or_else(|| {
            error
                .contains("invalid_baseline_code_uuid")
                .then(|| format!("resource patch baseline mismatch: {error}"))
        });
        let requeue = if let Some(reason) = needs_rebuild_reason {
            self.resource_delivery_retries = 0;
            let _ = self.feed(SchedEvent::FullRebuildNeeded { reason });
            None
        } else if is_transient_resource_delivery_error(phase, &error, false)
            && self.resource_delivery_retries < MAX_RESOURCE_DELIVERY_RETRIES
        {
            self.resource_delivery_retries = self.resource_delivery_retries.saturating_add(1);
            Some(self.retry_resource_entries(retry_resource_files))
        } else {
            self.resource_delivery_retries = 0;
            None
        };
        self.emit(LiveEventKind::ApplyFailed {
            generation: epoch,
            phase,
            error,
        })?;
        Ok(requeue)
    }

    /// Announce every link the device now reports loaded that this session has not handled.
    /// When `suppress_applied_gen` is `Some(g)` (mixed batch whose resources failed after Swift
    /// code loaded), `g`'s code sidecar and `handled_through` are still committed so `DesiredChain`
    /// stays accurate, while omitting `LiveEventKind::Applied` so `on_delivered` emits only
    /// `LiveEventKind::ApplyFailed`.
    fn handle_applied(
        &mut self,
        roundtrip_ms: u64,
        suppress_applied_gen: Option<u64>,
    ) -> Result<()> {
        let Some(device) = self.sync.reported.clone() else {
            return Ok(());
        };
        let Some(desired) = self.sync.desired.as_ref() else {
            return Ok(());
        };
        if device.baseline_uuid != desired.baseline_uuid {
            return Ok(());
        }
        let newly: Vec<u64> = desired
            .links
            .iter()
            .map(|l| l.generation)
            .filter(|g| *g > self.sync.handled_through && *g <= device.applied_gen)
            .collect();
        for g in newly {
            self.sync.handled_through = g;
            let awaiting = self.sync.awaiting.remove(&g);
            let ack = self.sync.acks.remove(&g);
            let (swift, objc) = ack
                .as_ref()
                .map_or((0, 0), |a| (a.rebound_swift, a.rebound_objc));
            let mut segments = ack.as_ref().map(|a| a.segments).unwrap_or_default();
            segments.compile_ms = awaiting.as_ref().map(|a| a.compile_ms);
            if ack.is_some() && swift + objc == 0 {
                self.stats.failure(self.config.max_consecutive_failures);
                self.emit(LiveEventKind::ApplyFailed {
                    generation: g,
                    phase: ErrorPhase::Rebind,
                    error: "the device loaded the patch but rebound 0 symbols: the installed build lacks dynamic replacement slots (-enable-implicit-dynamic / -Wl,-interposable); rebuild with `xcloom preview --live --repo <path>`".into(),
                })?;
                continue;
            }
            let sidecar = self
                .sync
                .store
                .sidecar(g)
                .unwrap_or(serde_json::Value::Null);
            if let Some(backend) = self.backend.as_mut()
                && let Err(err) = backend.on_applied(g, &sidecar)
            {
                eprintln!("xcloom preview --live: warning: after patch #{g} loaded: {err:#}");
            }
            if suppress_applied_gen == Some(g) {
                continue;
            }
            self.stats
                .applied(g, awaiting.map(|a| a.compile_ms), roundtrip_ms);
            self.emit(LiveEventKind::Applied {
                generation: g,
                baseline_uuid: device.baseline_uuid.clone(),
                rebound_swift: swift,
                rebound_objc: objc,
                compile_ms: awaiting.map_or(0, |a| a.compile_ms),
                roundtrip_ms,
                segments,
            })?;
        }
        self.sync.acks.retain(|&g, _| g > self.sync.handled_through);
        Ok(())
    }

    fn on_rebuilt(
        &mut self,
        epoch: u64,
        outcome: FullRebuildOutcome,
    ) -> Result<Result<(), OtaFailPhase>> {
        match outcome {
            FullRebuildOutcome::Published {
                new_baseline_uuid,
                new_bundle_build_id,
                manifest_url,
                prompt,
            } => {
                self.start_chain(new_baseline_uuid.clone())?;
                self.ota_step(FullOtaEvent::Published {
                    epoch,
                    new_baseline_uuid,
                    new_bundle_build_id,
                    manifest_url,
                })?;
                self.ota_step(FullOtaEvent::PromptResult { result: prompt })?;
                Ok(Ok(()))
            }
            FullRebuildOutcome::Failed { phase, reason } => {
                self.stats.failure(self.config.max_consecutive_failures);
                self.ota_step(FullOtaEvent::BuildFailed {
                    epoch,
                    phase,
                    reason,
                })?;
                Ok(Err(phase))
            }
        }
    }

    /// A new build was published: hot patches from now on are compiled against it, so the chain
    /// starts over. Patches still owed an answer were built for the old build.
    fn start_chain(&mut self, baseline: BaselineUuid) -> Result<()> {
        let owed: Vec<u64> = self.sync.awaiting.keys().copied().collect();
        for g in owed {
            self.emit(LiveEventKind::NeedsFullOta {
                generation: Some(g),
                reasons: vec![format!(
                    "superseded: a full .dev rebuild ({baseline}) now carries this change"
                )],
                auto_rebuilding: false,
            })?;
        }
        self.sync.awaiting.clear();
        self.sync.acks.clear();
        self.sync.desired = Some(DesiredChain::new(baseline));
        self.sync.unanchored = None;
        self.sync.attempts = None;
        self.sync.retry_at = None;
        self.sync.handled_through = 0;
        self.sync.flagged_need = None;
        self.sync
            .store
            .save(self.sync.desired.as_ref(), self.sync.last_gen)?;
        let chain = self.sync.desired.as_ref().expect("set above");
        self.sync.store.prune(chain)
    }

    /// A state the device reported on its own (hello, heartbeat). Loads learned this way have no
    /// round trip of their own to report.
    fn on_device_state(&mut self, state: DeviceState) -> Result<()> {
        self.record_device_state(state)?;
        self.handle_applied(0, None)
    }

    fn record_device_state(&mut self, state: DeviceState) -> Result<()> {
        if self.sync.reported.as_ref() != Some(&state) {
            self.emit(LiveEventKind::DeviceState {
                state: state.clone(),
            })?;
        }
        self.sync.reported = Some(state.clone());
        self.ota_step(FullOtaEvent::DeviceReported(state))
    }

    fn ota_step(&mut self, event: FullOtaEvent) -> Result<()> {
        let now_ms = (self.clock)();
        let state = std::mem::take(&mut self.ota);
        let (next, effects) = full_ota::step(state, event, self.install_timeout_ms, now_ms);
        self.ota = next;
        for e in effects {
            match e {
                FullOtaEffect::Emit(update) => self.emit(LiveEventKind::OtaState(update))?,
                FullOtaEffect::Installed { .. } => {
                    self.stats.full_installs += 1;
                    self.stats.success();
                }
            }
        }
        Ok(())
    }

    /// The chain, loading it now if the installed build became known since the session started
    /// (a direct-engine build wrote the hot index). `None` when it still is not.
    fn anchor(&mut self) -> Result<Option<&DesiredChain>> {
        if self.sync.desired.is_none()
            && let Some(Ok(baseline)) = self.backend.as_mut().map(|b| b.baseline())
        {
            let (chain, last) = self.sync.store.load(&baseline)?;
            self.sync.last_gen = self.sync.last_gen.max(last);
            self.sync.desired = Some(chain);
            self.sync.unanchored = None;
        }
        Ok(self.sync.desired.as_ref())
    }

    /// Compare the device with the chain and act on the answer.
    fn sync_step(&mut self) -> Result<()> {
        let now_ms = (self.clock)();
        let Some(desired) = self.sync.desired.as_ref() else {
            return Ok(());
        };
        let action = reconcile(
            desired,
            self.sync.reported.as_ref(),
            self.sync.attempts.as_ref(),
            &self.sync.policy,
            now_ms,
        );
        match action {
            SyncAction::InSync | SyncAction::WaitForDevice | SyncAction::WaitForForeground => {
                self.sync.retry_at = None;
            }
            SyncAction::RetryAt { at_ms } => self.sync.retry_at = Some(at_ms),
            SyncAction::Send { .. } => {
                self.sync.retry_at = None;
                self.feed(SchedEvent::DeviceBehind)?;
            }
            SyncAction::DeliveryFailed {
                generation,
                attempts,
            } => {
                self.sync.retry_at = None;
                let owed: Vec<u64> = self
                    .sync
                    .awaiting
                    .range(generation..)
                    .map(|(g, _)| *g)
                    .collect();
                let applied = self.sync.reported.as_ref().map_or(0, |d| d.applied_gen);
                let (phase, last) = self
                    .sync
                    .last_failure
                    .clone()
                    .unwrap_or((ErrorPhase::Delivery, "no error reported".to_string()));
                for g in owed {
                    self.sync.awaiting.remove(&g);
                    self.stats.failure(self.config.max_consecutive_failures);
                    self.emit(LiveEventKind::ApplyFailed {
                        generation: g,
                        phase,
                        error: format!(
                            "sent {attempts} times; the device stays at patch {applied} (last error: {last}); keep the .dev app open and connected, the next change sends it again"
                        ),
                    })?;
                }
            }
            SyncAction::NeedsFullOta(need) => {
                self.sync.retry_at = None;
                let awaiting_install = self.ota.pending_install().is_some_and(|p| {
                    self.sync
                        .desired
                        .as_ref()
                        .is_some_and(|d| p.new_baseline_uuid == d.baseline_uuid)
                });
                let reason = need.reason();
                // A build is already published for this: installing it is the answer.
                if !awaiting_install && self.sync.flagged_need.as_deref() != Some(reason.as_str()) {
                    self.sync.flagged_need = Some(reason.clone());
                    self.feed(SchedEvent::FullRebuildNeeded {
                        reason: reason.clone(),
                    })?;
                }
                let auto_rebuilding = !awaiting_install && self.full_rebuild_will_start();
                let owed: Vec<u64> = self.sync.awaiting.keys().copied().collect();
                for g in owed {
                    self.sync.awaiting.remove(&g);
                    self.emit(LiveEventKind::NeedsFullOta {
                        generation: Some(g),
                        reasons: vec![reason.clone()],
                        auto_rebuilding,
                    })?;
                }
            }
        }
        Ok(())
    }

    /// A worker thread that ended without sending its result panicked and took the backend.
    fn check_worker(&mut self) -> Result<()> {
        let Some(job) = self.job.as_ref() else {
            return Ok(());
        };
        if !job.thread.is_finished() {
            return Ok(());
        }
        let epoch = job.epoch;
        match self.done_rx.try_recv() {
            Ok(d) => self.on_job_done(d),
            Err(_) => bail!("live preview worker for job #{epoch} stopped without a result"),
        }
    }
}

fn ota_state_summary(state: &FullOtaState) -> super::full_ota::OtaStateUpdate {
    use super::full_ota::{OtaStateName, OtaStateUpdate};
    let pending = state.pending_install();
    let (name, phase, reason) = match state {
        FullOtaState::Idle | FullOtaState::Building { .. } => (OtaStateName::Building, None, None),
        FullOtaState::Published { .. } => (OtaStateName::Published, None, None),
        FullOtaState::Prompted { .. } => (OtaStateName::Prompted, None, None),
        FullOtaState::Installed { .. } => (OtaStateName::Installed, None, None),
        FullOtaState::Failed { phase, reason, .. } => {
            (OtaStateName::Failed, Some(*phase), Some(reason.clone()))
        }
    };
    OtaStateUpdate {
        state: name,
        new_baseline_uuid: match state {
            FullOtaState::Installed { baseline_uuid, .. } => Some(baseline_uuid.clone()),
            _ => pending.map(|p| p.new_baseline_uuid.clone()),
        },
        new_bundle_build_id: match state {
            FullOtaState::Installed {
                bundle_build_id, ..
            } => bundle_build_id.clone(),
            _ => pending.and_then(|p| p.new_bundle_build_id.clone()),
        },
        manifest_url: pending.map(|p| p.manifest_url.clone()),
        phase,
        reason,
    }
}

impl<B: LiveReloadBackend> Drop for LivePreviewSession<B> {
    /// A session dropped with a compile in flight (an error path, a panic) still stops it: the
    /// worker kills the compile's process group once it sees the token. Wait briefly so the
    /// children are reaped before the process can exit.
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            job.cancel.cancel();
            let _ = self.done_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
