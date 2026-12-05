//! The live preview session: the imperative shell around [`super::scheduler`].
//!
//! The session owns the source watcher and the backend. [`LivePreviewSession::pump`] waits for
//! file changes or a finished job, feeds them to the scheduler with the current time and host
//! load, and carries out the actions it returns. Compiles, pushes and full rebuilds run on a
//! worker thread that holds the backend for the duration of the job and hands it back with the
//! result, so the session keeps watching files (and can cancel a compile) while one runs.

use super::scheduler::{
    self, CompileResult, Phase, SchedAction, SchedEvent, SchedulerPolicy, SchedulerState,
};
use super::{
    ChangedFilesBatch, FsNotifyLiveWatcher, LivePreviewConfig, LivePreviewStats, LiveReloadError,
    LiveReloadErrorPhase, LiveReloadReceipt, LiveReloadStepOutcome, LiveWaker, SourceTreeWatcher,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use xcloom_core::process_guard::CancelToken;

/// How often the scheduler gets a tick while a debounce, load deferral, cancel, or quiet period
/// for a full rebuild is running.
const TICK: Duration = Duration::from_millis(25);

/// Compiles, signs, and pushes hot patches for a [`LivePreviewSession`]. Each call runs on a
/// worker thread that owns the backend until it returns.
pub trait LiveReloadBackend: Send + 'static {
    /// A compiled, signed patch waiting to be pushed.
    type Patch: Send + 'static;

    /// Compile and sign a patch for the Swift changes in `batch`. Check `cancel` before each
    /// child process and before signing, and return [`LiveCompileOutcome::Canceled`] once it
    /// fires. Must not push anything.
    fn compile(
        &mut self,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<Self::Patch>;

    /// Push `patch` to the device and wait for its acknowledgement. The scheduler never cancels
    /// a push; only shutdown may stop it.
    fn push(&mut self, patch: Self::Patch) -> LiveReloadStepOutcome;

    /// Whether [`Self::full_rebuild`] can rebuild and reinstall the `.dev` app.
    fn supports_full_rebuild(&self) -> bool {
        false
    }

    /// Rebuild the whole `.dev` app and offer it to the device.
    fn full_rebuild(&mut self, reasons: &[String]) -> LiveReloadStepOutcome {
        LiveReloadStepOutcome::Failed {
            compile_ms: 0,
            push_ms: 0,
            error: LiveReloadError {
                phase: LiveReloadErrorPhase::Compile,
                message: format!("full .dev rebuild is unavailable: {}", reasons.join(", ")),
                diagnostics_hint: Some("run `xcloom preview` to rebuild and reinstall".into()),
            },
        }
    }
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
        error: LiveReloadError,
    },
    /// The hot path cannot apply these changes (a stored-property layout change, a deleted file).
    NeedsFullRebuild {
        compile_ms: u64,
        reason: String,
    },
    Canceled,
}

/// Session events other than receipts, for the status line and `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LiveSessionNotice {
    /// Changes the hot path cannot apply wait for a full `.dev` rebuild. The session starts it
    /// after `starts_after_ms` without edits; `None` means it will not (no preview hub, or the
    /// session's automatic rebuilds are used up) and `xcloom preview` must do it.
    FullRebuildPending {
        reasons: Vec<String>,
        starts_after_ms: Option<u64>,
    },
}

/// What one [`LivePreviewSession::pump`] produced.
#[derive(Debug, Default)]
pub struct LivePump {
    pub receipts: Vec<LiveReloadReceipt>,
    pub notices: Vec<LiveSessionNotice>,
}

enum JobDone<B: LiveReloadBackend> {
    Compiled {
        epoch: u64,
        backend: B,
        outcome: LiveCompileOutcome<B::Patch>,
    },
    Pushed {
        epoch: u64,
        backend: B,
        outcome: LiveReloadStepOutcome,
    },
    Rebuilt {
        epoch: u64,
        backend: B,
        outcome: LiveReloadStepOutcome,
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

/// Receipt numbering and rolling statistics.
#[derive(Debug, Default)]
pub(crate) struct ReceiptBook {
    seq: u64,
    sum_compile_ms: u128,
    sum_push_ms: u128,
    pub(crate) stats: LivePreviewStats,
    pub(crate) last_receipt: Option<LiveReloadReceipt>,
}

impl ReceiptBook {
    /// Turn one finished job into a receipt. Never reports `ok` without a device acknowledgement,
    /// and keeps `last_good_seq` across failures.
    pub(crate) fn record(
        &mut self,
        changed_files: Vec<String>,
        outcome: LiveReloadStepOutcome,
        now_ms: u64,
        max_consecutive_failures: usize,
        cancels: u32,
        deferrals: u32,
    ) -> LiveReloadReceipt {
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        self.stats.total_reloads = self.stats.total_reloads.saturating_add(1);
        self.stats.total_deferrals = self
            .stats
            .total_deferrals
            .saturating_add(u64::from(deferrals));
        let mut receipt = LiveReloadReceipt {
            seq,
            timestamp_ms: now_ms,
            changed_files,
            ok: false,
            compile_ms: 0,
            push_ms: 0,
            total_ms: 0,
            rebound_classes: Vec::new(),
            patch_bytes: 0,
            device_ack_ok: false,
            last_good_seq: None,
            error: None,
            cancels,
            deferrals,
        };
        match outcome {
            LiveReloadStepOutcome::Applied(step) if step.device_ack_ok => {
                self.stats.succeeded = self.stats.succeeded.saturating_add(1);
                self.stats.consecutive_failures = 0;
                self.stats.degraded = false;
                self.stats.last_good_seq = Some(seq);
                self.stats.last_good_at_ms = Some(now_ms);
                self.sum_compile_ms += u128::from(step.compile_ms);
                self.sum_push_ms += u128::from(step.push_ms);
                let n = self.stats.succeeded as f64;
                self.stats.avg_compile_ms = self.sum_compile_ms as f64 / n;
                self.stats.avg_push_ms = self.sum_push_ms as f64 / n;
                receipt.ok = true;
                receipt.compile_ms = step.compile_ms;
                receipt.push_ms = step.push_ms;
                receipt.rebound_classes = step.rebound_classes;
                receipt.patch_bytes = step.patch_bytes;
                receipt.device_ack_ok = true;
            }
            LiveReloadStepOutcome::Applied(step) => {
                self.record_failure(max_consecutive_failures);
                receipt.compile_ms = step.compile_ms;
                receipt.push_ms = step.push_ms;
                receipt.patch_bytes = step.patch_bytes;
                receipt.error = Some(LiveReloadError {
                    phase: LiveReloadErrorPhase::DeviceAck,
                    message: "device did not acknowledge hot-patch load".to_string(),
                    diagnostics_hint: Some(
                        "verify the .dev app is in the foreground and paired with this tunnel"
                            .to_string(),
                    ),
                });
            }
            LiveReloadStepOutcome::Failed {
                compile_ms,
                push_ms,
                error,
            } => {
                self.record_failure(max_consecutive_failures);
                receipt.compile_ms = compile_ms;
                receipt.push_ms = push_ms;
                receipt.error = Some(error);
            }
        }
        receipt.total_ms = receipt.compile_ms.saturating_add(receipt.push_ms);
        receipt.last_good_seq = self.stats.last_good_seq;
        self.last_receipt = Some(receipt.clone());
        receipt
    }

    fn record_failure(&mut self, max_consecutive_failures: usize) {
        self.stats.failed = self.stats.failed.saturating_add(1);
        self.stats.consecutive_failures = self.stats.consecutive_failures.saturating_add(1);
        if self.stats.consecutive_failures >= max_consecutive_failures {
            self.stats.degraded = true;
        }
    }
}

/// A `xcloom preview --live` session: source watching, scheduling, backend jobs, receipts.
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
    /// `compile_ms` of the patch being pushed, for its receipt.
    pushing_compile_ms: u64,
    /// The outcome of a finished job, waiting for the scheduler's `Report`.
    finished: Option<(u64, LiveReloadStepOutcome)>,
    done_tx: mpsc::Sender<JobDone<B>>,
    done_rx: mpsc::Receiver<JobDone<B>>,
    clock: Box<dyn Fn() -> u64 + Send>,
    load_1m: fn() -> Option<f64>,
    book: ReceiptBook,
}

impl<B: LiveReloadBackend> std::fmt::Debug for LivePreviewSession<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LivePreviewSession")
            .field("config", &self.config)
            .field("watcher", &self.watcher)
            .field("phase", &self.sched.phase)
            .field("stats", &self.book.stats)
            .finish_non_exhaustive()
    }
}

impl<B: LiveReloadBackend> LivePreviewSession<B> {
    /// Start a session over a polling [`SourceTreeWatcher`].
    pub fn new(config: LivePreviewConfig, backend: B) -> Result<Self> {
        config.validate()?;
        let watcher =
            SourceTreeWatcher::with_extensions(&config.repo_root, &config.watch_extensions)?;
        Self::build(config, LiveWatcherMode::Polling(watcher), backend)
    }

    /// Start a session over the native OS watcher ([`FsNotifyLiveWatcher`]).
    pub fn with_fs_notify(config: LivePreviewConfig, backend: B) -> Result<Self> {
        config.validate()?;
        let watcher =
            FsNotifyLiveWatcher::with_extensions(&config.repo_root, &config.watch_extensions)?;
        Self::build(config, LiveWatcherMode::FsNotify(watcher), backend)
    }

    fn build(mut config: LivePreviewConfig, watcher: LiveWatcherMode, backend: B) -> Result<Self> {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let policy =
            SchedulerPolicy::for_host(config.debounce_ms, cores, backend.supports_full_rebuild());
        let (done_tx, done_rx) = mpsc::channel();
        let started = Instant::now();
        let mut session = Self {
            config: config.clone(),
            watcher,
            backend: Some(backend),
            policy,
            sched: SchedulerState::default(),
            job: None,
            ready: None,
            pushing_compile_ms: 0,
            finished: None,
            done_tx,
            done_rx,
            clock: Box::new(move || started.elapsed().as_millis() as u64),
            load_1m: xcloom_core::host_load::load_average_1m,
            book: ReceiptBook::default(),
        };
        config.watched_file_count = Some(session.watcher().watched_file_count());
        session.config = config;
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
        &self.book.stats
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

    pub fn last_receipt(&self) -> Option<&LiveReloadReceipt> {
        self.book.last_receipt.as_ref()
    }

    pub fn has_reached_failure_limit(&self) -> bool {
        self.book.stats.consecutive_failures >= self.config.max_consecutive_failures
    }

    /// Wait up to `wait` for file changes or a finished job, run the scheduler, and start, cancel,
    /// or report jobs as it says. `on_receipt` sees each receipt together with the backend, which
    /// is home at that moment, so per-reload telemetry can be read from it. Fails when the
    /// scheduler gives up (a canceled compile that never came back) or a worker thread died.
    pub fn pump(
        &mut self,
        wait: Duration,
        on_receipt: &mut dyn FnMut(&LiveReloadReceipt, &mut B),
    ) -> Result<LivePump> {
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

        let mut out = LivePump::default();
        for d in done {
            self.on_job_done(d, &mut out, on_receipt)?;
        }
        if let Some(batch) = batch {
            self.feed(
                SchedEvent::FsBatch { files: batch.files },
                &mut out,
                on_receipt,
            )?;
        }
        self.check_worker(&mut out, on_receipt)?;
        let load_1m = (self.load_1m)();
        self.feed(SchedEvent::Tick { load_1m }, &mut out, on_receipt)?;
        self.config.watched_file_count = Some(self.watcher().watched_file_count());
        Ok(out)
    }

    /// Stop the session: cancel a compile in flight and wait up to `timeout` for its worker to
    /// kill and reap its children and hand the backend back. A push or full rebuild in flight is
    /// waited for too (the caller stops it through its own shutdown signal); if it finished, its
    /// receipt is returned, since the device may already run the patch.
    pub fn shutdown(
        &mut self,
        timeout: Duration,
        on_receipt: &mut dyn FnMut(&LiveReloadReceipt, &mut B),
    ) -> Result<LivePump> {
        let in_flight = match &self.sched.phase {
            Phase::Compiling(job) | Phase::Pushing(job) => Some(job.clone()),
            _ => None,
        };
        let mut out = LivePump::default();
        self.feed(SchedEvent::Shutdown, &mut out, &mut |_, _| {})?;
        let Some(job) = self.job.as_ref() else {
            return Ok(out);
        };
        let epoch = job.epoch;
        let done = self.done_rx.recv_timeout(timeout).map_err(|_| {
            anyhow::anyhow!(
                "live preview job #{epoch} did not stop within {} ms of shutdown",
                timeout.as_millis()
            )
        })?;
        self.job = None;
        let (backend, outcome) = match done {
            JobDone::Compiled { backend, .. } => (backend, None),
            JobDone::Pushed {
                backend, outcome, ..
            } => (
                backend,
                Some(with_compile_ms(outcome, self.pushing_compile_ms)),
            ),
            JobDone::Rebuilt {
                backend, outcome, ..
            } => (backend, Some(outcome)),
        };
        let backend = self.backend.insert(backend);
        if let (Some(outcome), Some(job)) = (outcome, in_flight.filter(|j| j.epoch == epoch)) {
            let receipt = self.book.record(
                job.changed_files(),
                outcome,
                (self.clock)(),
                self.config.max_consecutive_failures,
                job.canceled,
                job.deferred,
            );
            on_receipt(&receipt, backend);
            out.receipts.push(receipt);
        }
        Ok(out)
    }

    /// Whether a pending full rebuild will still start on its own (or one is running).
    pub fn full_rebuild_will_start(&self) -> bool {
        self.sched.full_rebuild_will_start(&self.policy)
    }

    fn needs_ticks(&self) -> bool {
        match self.sched.phase {
            Phase::Debouncing | Phase::Cooldown | Phase::Canceling { .. } => true,
            Phase::Idle => self.sched.full_rebuild_will_start(&self.policy),
            _ => false,
        }
    }

    fn feed(
        &mut self,
        event: SchedEvent,
        out: &mut LivePump,
        on_receipt: &mut dyn FnMut(&LiveReloadReceipt, &mut B),
    ) -> Result<()> {
        let now_ms = (self.clock)();
        let state = std::mem::take(&mut self.sched);
        let (state, actions) = scheduler::step(state, event, &self.policy, now_ms);
        self.sched = state;
        for action in actions {
            self.act(action, now_ms, out, on_receipt)?;
        }
        Ok(())
    }

    fn act(
        &mut self,
        action: SchedAction,
        now_ms: u64,
        out: &mut LivePump,
        on_receipt: &mut dyn FnMut(&LiveReloadReceipt, &mut B),
    ) -> Result<()> {
        match action {
            SchedAction::StartCompile { epoch, batch, .. } => {
                let cancel = CancelToken::new();
                let token = cancel.clone();
                self.spawn_job(epoch, cancel, move |mut backend| {
                    let outcome = backend.compile(&batch, &token);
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
                        self.book.stats.total_cancels =
                            self.book.stats.total_cancels.saturating_add(1);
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
                self.pushing_compile_ms = compile_ms;
                self.spawn_job(epoch, CancelToken::new(), move |mut backend| {
                    let outcome = backend.push(patch);
                    JobDone::Pushed {
                        epoch,
                        backend,
                        outcome,
                    }
                })?;
            }
            SchedAction::StartFullRebuild { epoch, reasons } => {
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
                epoch,
                changed_files,
                canceled,
                deferred,
            } => {
                let Some((done_epoch, outcome)) = self.finished.take() else {
                    bail!("scheduler reported #{epoch} but no outcome is recorded");
                };
                if done_epoch != epoch {
                    bail!("scheduler reported #{epoch} but the recorded outcome is #{done_epoch}");
                }
                let receipt = self.book.record(
                    changed_files,
                    outcome,
                    now_ms,
                    self.config.max_consecutive_failures,
                    canceled,
                    deferred,
                );
                if let Some(backend) = self.backend.as_mut() {
                    on_receipt(&receipt, backend);
                }
                out.receipts.push(receipt);
            }
            SchedAction::FullRebuildPending { reasons, auto } => {
                out.notices.push(LiveSessionNotice::FullRebuildPending {
                    reasons,
                    starts_after_ms: auto.then_some(self.policy.full_rebuild_quiet_ms),
                });
            }
            SchedAction::Fatal { reason } => bail!("xcloom preview --live: {reason}"),
        }
        Ok(())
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

    fn on_job_done(
        &mut self,
        done: JobDone<B>,
        out: &mut LivePump,
        on_receipt: &mut dyn FnMut(&LiveReloadReceipt, &mut B),
    ) -> Result<()> {
        let event = match done {
            JobDone::Compiled {
                epoch,
                backend,
                outcome,
            } => {
                self.backend = Some(backend);
                self.job = None;
                let result = match outcome {
                    LiveCompileOutcome::Ready { compile_ms, patch } => {
                        self.ready = Some((epoch, compile_ms, patch));
                        CompileResult::Ready
                    }
                    LiveCompileOutcome::Failed { compile_ms, error } => {
                        self.finished = Some((
                            epoch,
                            LiveReloadStepOutcome::Failed {
                                compile_ms,
                                push_ms: 0,
                                error,
                            },
                        ));
                        CompileResult::Failed
                    }
                    LiveCompileOutcome::NeedsFullRebuild { reason, .. } => {
                        CompileResult::NeedsFullRebuild { reason }
                    }
                    LiveCompileOutcome::Canceled => CompileResult::Canceled,
                };
                SchedEvent::CompileFinished { epoch, result }
            }
            JobDone::Pushed {
                epoch,
                backend,
                outcome,
            } => {
                self.backend = Some(backend);
                self.job = None;
                self.finished = Some((epoch, with_compile_ms(outcome, self.pushing_compile_ms)));
                SchedEvent::PushFinished { epoch }
            }
            JobDone::Rebuilt {
                epoch,
                backend,
                outcome,
            } => {
                self.backend = Some(backend);
                self.job = None;
                self.finished = Some((epoch, outcome));
                SchedEvent::FullRebuildFinished { epoch }
            }
        };
        self.feed(event, out, on_receipt)?;
        // A patch the scheduler did not push (its compile was canceled) is dropped here, and
        // a failure it did not report is dropped too: neither may leak into a later epoch.
        self.ready = None;
        self.finished = None;
        Ok(())
    }

    /// A worker thread that ended without sending its result panicked and took the backend.
    fn check_worker(
        &mut self,
        out: &mut LivePump,
        on_receipt: &mut dyn FnMut(&LiveReloadReceipt, &mut B),
    ) -> Result<()> {
        let Some(job) = self.job.as_ref() else {
            return Ok(());
        };
        if !job.thread.is_finished() {
            return Ok(());
        }
        let epoch = job.epoch;
        match self.done_rx.try_recv() {
            Ok(d) => self.on_job_done(d, out, on_receipt),
            Err(_) => bail!("live preview worker for job #{epoch} stopped without a result"),
        }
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

fn with_compile_ms(outcome: LiveReloadStepOutcome, compile_ms: u64) -> LiveReloadStepOutcome {
    match outcome {
        LiveReloadStepOutcome::Applied(mut step) => {
            step.compile_ms = compile_ms;
            LiveReloadStepOutcome::Applied(step)
        }
        LiveReloadStepOutcome::Failed { push_ms, error, .. } => LiveReloadStepOutcome::Failed {
            compile_ms,
            push_ms,
            error,
        },
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
