//! Pure scheduler for `xcloom preview --live`: when to compile, cancel, push, defer, and run a
//! full `.dev` rebuild.
//!
//! [`step`] is a total function of `(state, event, policy, now_ms)` with no I/O and no clock of
//! its own; the session feeds it filesystem batches, ticks (with the host load), and job results,
//! and carries out the [`SchedAction`]s it returns. Every compile gets a new epoch, so a result
//! that arrives late for an epoch the scheduler has moved past is ignored.
//!
//! Guard rails:
//! - Adaptive debounce: `min(base * 2^cancels, max_debounce)` of quiet before a compile, where
//!   `cancels` counts compiles preempted in a row.
//! - Starvation bound: once the oldest unapplied change is `max_defer` old, the next compile runs
//!   to the end (`no_preempt`), so edits every few hundred milliseconds still reach the device.
//! - Load backoff: a 1-minute load above `max_load_1m` defers a compile (`Cooldown`), within the
//!   same `max_defer` bound. Load lags and our own compiles raise it, so it never vetoes.
//! - Full rebuilds: a non-Swift change (or a Swift change the hot path cannot patch) only marks a
//!   sticky `full_rebuild_pending`. The rebuild starts on its own only after `full_rebuild_quiet`
//!   of quiet, with nothing else in flight, at most `max_auto_full_rebuilds` times per session;
//!   high load defers it by at most `max_defer` more. A rebuild that fails puts its reasons
//!   back, so a change that needs one is never forgotten.
//! - Manual apply (`manual_apply`): changes only accumulate; nothing compiles or rebuilds until
//!   an [`SchedEvent::ApplyRequested`], which runs everything pending at once and to the end (a
//!   hot patch first, then at most one full rebuild). An agent that edits several files then
//!   asks once never sees a compile of a half-edited tree.
//! - Resync: when the device is behind the host's patch chain ([`super::sync`]), an idle
//!   scheduler lends the backend to a resend ([`JobKind::Resync`]).

use super::full_ota::OtaFailPhase;
use super::{merge_change_kind, ChangedFileEntry, ChangedFilesBatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_DEBOUNCE_MS: u64 = 2_000;
pub const DEFAULT_MAX_DEFER_MS: u64 = 5_000;
pub const DEFAULT_CANCEL_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_FULL_REBUILD_QUIET_MS: u64 = 3_000;
pub const DEFAULT_MAX_AUTO_FULL_REBUILDS: u32 = 3;
/// Defer compiles while the 1-minute load is above this many runnable threads per core.
pub const DEFAULT_LOAD_PER_CORE: f64 = 1.5;

/// Tunables for [`step`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchedulerPolicy {
    pub base_debounce_ms: u64,
    pub max_debounce_ms: u64,
    pub max_defer_ms: u64,
    pub max_load_1m: f64,
    pub cancel_timeout_ms: u64,
    pub full_rebuild_quiet_ms: u64,
    /// `0` turns automatic full rebuilds off; pending ones are only reported.
    pub max_auto_full_rebuilds: u32,
    /// Compile and rebuild only on [`SchedEvent::ApplyRequested`].
    pub manual_apply: bool,
    /// Route C-1 resource candidates (`.xcassets`, `.lproj/*.strings[dict]`, `.xcstrings`) through
    /// the hot backend so eligible changes push incremental resource patches while blocked ones
    /// return typed `NeedsFullRebuild` reasons.
    #[serde(default)]
    pub resource_hot_routing: bool,
}

impl SchedulerPolicy {
    /// Defaults for a host with `cores` cores and the given base debounce.
    pub fn for_host(base_debounce_ms: u64, cores: usize, auto_full_rebuild: bool) -> Self {
        Self {
            base_debounce_ms,
            max_debounce_ms: DEFAULT_MAX_DEBOUNCE_MS.max(base_debounce_ms),
            max_defer_ms: DEFAULT_MAX_DEFER_MS,
            max_load_1m: cores.max(1) as f64 * DEFAULT_LOAD_PER_CORE,
            cancel_timeout_ms: DEFAULT_CANCEL_TIMEOUT_MS,
            full_rebuild_quiet_ms: DEFAULT_FULL_REBUILD_QUIET_MS,
            max_auto_full_rebuilds: if auto_full_rebuild {
                DEFAULT_MAX_AUTO_FULL_REBUILDS
            } else {
                0
            },
            manual_apply: false,
            resource_hot_routing: false,
        }
    }
}

/// Quiet time required before a compile after `cancels` preempted compiles in a row.
pub fn debounce_ms(policy: &SchedulerPolicy, cancels: u32) -> u64 {
    let factor = 1u64.checked_shl(cancels.min(63)).unwrap_or(u64::MAX);
    policy
        .base_debounce_ms
        .saturating_mul(factor)
        .min(policy.max_debounce_ms)
}

/// What a job does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobKind {
    /// Compile a Swift hot patch; `no_preempt` runs it to the end even when files change.
    Hot { no_preempt: bool },
    /// Full `.dev` rebuild and OTA. Never preempted.
    Full,
    /// Resend patches the device is missing; no compile. Never preempted.
    Resync,
}

/// The single job in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub epoch: u64,
    pub kind: JobKind,
    /// Swift changes this hot patch applies (empty for a full rebuild).
    pub files: BTreeMap<String, ChangedFileEntry>,
    /// Why a full rebuild runs (empty for a hot patch).
    pub reasons: BTreeSet<String>,
    /// When the oldest change in `files` arrived.
    pub first_dirty_ms: u64,
    /// Times these changes were preempted, and deferred for load, before this job started.
    pub canceled: u32,
    pub deferred: u32,
}

impl Job {
    /// The paths (hot patch) or reasons (full rebuild) a receipt for this job lists.
    pub fn changed_files(&self) -> Vec<String> {
        match self.kind {
            JobKind::Hot { .. } => self.files.keys().cloned().collect(),
            JobKind::Full => self.reasons.iter().cloned().collect(),
            JobKind::Resync => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Idle,
    /// Swift changes are waiting for the debounce window to pass.
    Debouncing,
    /// The debounce window passed but the host is busy.
    Cooldown,
    Compiling(Job),
    /// The compile was asked to stop; waiting for the session to get the backend back.
    Canceling {
        job: Job,
        since_ms: u64,
    },
    /// The patch is being pushed; this is never canceled.
    Pushing(Job),
    Stopped,
    /// The session must end: a canceled compile did not come back in time.
    Fatal(String),
}

/// One or more coalesced [`SchedEvent::ApplyRequested`] calls still being carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    pub request_ids: Vec<String>,
    /// A job was started for this batch (otherwise finishing it reports [`SchedAction::ApplyNoop`]
    /// for every coalesced `request_id`).
    pub started: bool,
    /// This batch already started its one full rebuild.
    pub full_started: bool,
}

/// Everything [`step`] knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerState {
    pub phase: Phase,
    /// Swift changes not yet in a job (union of batches, net change per path).
    pub dirty: BTreeMap<String, ChangedFileEntry>,
    /// When the oldest change in `dirty` arrived.
    pub first_dirty_ms: Option<u64>,
    /// When the last change of any kind arrived.
    pub last_change_ms: u64,
    /// Compiles preempted in a row; reset once a job finishes with nothing left to do.
    pub cancels: u32,
    /// Preemptions and load deferrals suffered by the changes in `dirty`.
    pub canceled: u32,
    pub deferred: u32,
    /// Sticky reasons for a full `.dev` rebuild (non-Swift paths or hot-path refusals).
    pub full_rebuild_pending: BTreeSet<String>,
    /// Set after a full rebuild fails so automatic mode pauses until a new edit (or explicit
    /// `ApplyRequested`) arrives rather than burning all `max_auto_full_rebuilds` back-to-back.
    pub full_rebuild_wait_for_change: bool,
    pub auto_full_rebuilds: u32,
    pub next_epoch: u64,
    pub apply: Option<ApplyRequest>,
}

impl Default for SchedulerState {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            dirty: BTreeMap::new(),
            first_dirty_ms: None,
            last_change_ms: 0,
            cancels: 0,
            canceled: 0,
            deferred: 0,
            full_rebuild_pending: BTreeSet::new(),
            full_rebuild_wait_for_change: false,
            auto_full_rebuilds: 0,
            next_epoch: 1,
            apply: None,
        }
    }
}

impl SchedulerState {
    /// A fresh state whose first epoch follows `last_epoch` (epochs are patch generations, which
    /// only grow, across sessions too).
    pub fn starting_after(last_epoch: u64) -> Self {
        Self {
            next_epoch: last_epoch.saturating_add(1),
            ..Self::default()
        }
    }

    /// Whether a pending full rebuild will still start on its own under `policy`, or one runs.
    pub fn full_rebuild_will_start(&self, policy: &SchedulerPolicy) -> bool {
        let running = matches!(
            &self.phase,
            Phase::Compiling(Job {
                kind: JobKind::Full,
                ..
            })
        );
        let apply_will_run_full = self.apply.as_ref().is_some_and(|r| !r.full_started)
            && !self.full_rebuild_pending.is_empty();
        running
            || apply_will_run_full
            || (!policy.manual_apply
                && !self.full_rebuild_pending.is_empty()
                && !self.full_rebuild_wait_for_change
                && self.auto_full_rebuilds < policy.max_auto_full_rebuilds)
    }

    /// The epoch of the job in flight, if any.
    pub fn job_epoch(&self) -> Option<u64> {
        match &self.phase {
            Phase::Compiling(job) | Phase::Pushing(job) | Phase::Canceling { job, .. } => {
                Some(job.epoch)
            }
            _ => None,
        }
    }
}

/// How a hot compile ended, as the session saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileResult {
    /// A signed patch is ready to push.
    Ready,
    /// The compile failed; the session reports it.
    Failed,
    /// Resource packaging failed on a pure-resource or mixed Swift+Resource batch before Swift
    /// compilation ran; preserves any Swift edits in `dirty` while flagging the resource for
    /// fallback rebuild without spin-looping.
    ResourceFailed,
    /// The hot path cannot apply these changes (layout change, deleted file).
    NeedsFullRebuild { reason: String },
    /// The compile stopped on its cancel token.
    Canceled,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SchedEvent {
    FsBatch {
        files: Vec<ChangedFileEntry>,
    },
    Tick {
        load_1m: Option<f64>,
    },
    CompileFinished {
        epoch: u64,
        result: CompileResult,
    },
    /// The push (or resync) of `epoch` ended, however it went.
    PushFinished {
        epoch: u64,
    },
    /// A resource or mixed-batch push retained unapplied resource changes; requeue resource
    /// candidates from the job plus any `extra_files` (for resync or Swift-only deliveries that
    /// carried earlier pending resources) into `dirty` with a fresh debounce timestamp.
    PushFinishedRetryResources {
        epoch: u64,
        extra_files: Vec<ChangedFileEntry>,
    },
    /// The full rebuild of `epoch` published a build (`Ok`) or stopped at `Err(phase)`.
    FullRebuildFinished {
        epoch: u64,
        result: Result<(), OtaFailPhase>,
    },
    /// Run everything pending now (manual apply, or an agent forcing it in automatic mode).
    ApplyRequested {
        request_id: String,
    },
    /// The device is missing patches of the chain; resend them when the backend is free.
    DeviceBehind,
    /// Hot patches cannot bring the device up to date (it runs another build, or a patch this
    /// host does not have); the reason joins the pending full-rebuild reasons.
    FullRebuildNeeded {
        reason: String,
    },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedAction {
    StartCompile {
        epoch: u64,
        batch: ChangedFilesBatch,
        no_preempt: bool,
        /// The apply request this compile carries out, if any.
        request_id: Option<String>,
    },
    /// Cancel the compile of `epoch`; its result must still be handed back.
    CancelCompile {
        epoch: u64,
    },
    StartPush {
        epoch: u64,
    },
    StartFullRebuild {
        epoch: u64,
        reasons: Vec<String>,
        request_id: Option<String>,
    },
    StartResync {
        epoch: u64,
    },
    /// An apply request found nothing to do.
    ApplyNoop {
        request_id: String,
    },
    /// Emit the receipt for the job of `epoch` (compile failure, push, or full rebuild).
    Report {
        epoch: u64,
        changed_files: Vec<String>,
        canceled: u32,
        deferred: u32,
    },
    /// The set of pending full-rebuild reasons grew; `auto` says whether it will start on its own.
    /// `generation` is the hot-reload attempt that ended here, if one did.
    FullRebuildPending {
        reasons: Vec<String>,
        auto: bool,
        generation: Option<u64>,
    },
    /// End the session with this error.
    Fatal {
        reason: String,
    },
}

/// Advance the scheduler by one event.
pub fn step(
    mut st: SchedulerState,
    event: SchedEvent,
    policy: &SchedulerPolicy,
    now_ms: u64,
) -> (SchedulerState, Vec<SchedAction>) {
    let mut out = Vec::new();
    if matches!(st.phase, Phase::Stopped | Phase::Fatal(_)) {
        return (st, out);
    }
    match event {
        SchedEvent::FsBatch { files } => on_fs_batch(&mut st, files, policy, now_ms, &mut out),
        SchedEvent::Tick { load_1m } => {
            let load_high = load_1m.is_some_and(|l| l > policy.max_load_1m);
            on_tick(&mut st, load_high, policy, now_ms, &mut out);
        }
        SchedEvent::CompileFinished { epoch, result } => {
            on_compile_finished(&mut st, epoch, result, policy, now_ms, &mut out)
        }
        SchedEvent::PushFinished { epoch } => {
            if let Phase::Pushing(job) = &st.phase
                && job.epoch == epoch
            {
                let job = job.clone();
                if job.kind != JobKind::Resync {
                    report(&job, &mut out);
                }
                finish_job(&mut st);
                drive_apply(&mut st, now_ms, &mut out);
            }
        }
        SchedEvent::PushFinishedRetryResources { epoch, extra_files } => {
            if let Phase::Pushing(job) = &st.phase
                && job.epoch == epoch
            {
                let job = job.clone();
                if job.kind != JobKind::Resync {
                    report(&job, &mut out);
                }
                let mut resource_entries: Vec<ChangedFileEntry> = job
                    .files
                    .values()
                    .filter(|e| policy.resource_hot_routing && e.is_hot_resource_candidate())
                    .cloned()
                    .collect();
                if policy.resource_hot_routing {
                    for entry in extra_files {
                        if entry.is_hot_resource_candidate()
                            && !resource_entries
                                .iter()
                                .any(|e| e.rel_path == entry.rel_path)
                        {
                            resource_entries.push(entry);
                        }
                    }
                }
                if !resource_entries.is_empty() {
                    if st.first_dirty_ms.is_none() {
                        st.first_dirty_ms = Some(job.first_dirty_ms);
                    }
                    for entry in resource_entries {
                        merge_entry(&mut st.dirty, entry);
                    }
                    st.last_change_ms = now_ms;
                }
                finish_job(&mut st);
                drive_apply(&mut st, now_ms, &mut out);
            }
        }
        SchedEvent::FullRebuildFinished { epoch, result } => {
            if let Phase::Compiling(job) = &st.phase
                && job.epoch == epoch
                && job.kind == JobKind::Full
            {
                let job = job.clone();
                report(&job, &mut out);
                finish_job(&mut st);
                if result.is_err() {
                    // The changes are still not on the device: they wait for a new edit or an
                    // explicit `ApplyRequested` rather than burning automatic retries immediately.
                    st.full_rebuild_pending.extend(job.reasons.iter().cloned());
                    st.full_rebuild_wait_for_change = true;
                    announce_full_rebuild(&st, policy, None, &mut out);
                } else {
                    st.full_rebuild_wait_for_change = false;
                }
                drive_apply(&mut st, now_ms, &mut out);
            }
        }
        SchedEvent::ApplyRequested { request_id } => {
            if let Some(req) = st.apply.as_mut() {
                if !req.request_ids.iter().any(|id| id == &request_id) {
                    req.request_ids.push(request_id);
                }
            } else {
                st.apply = Some(ApplyRequest {
                    request_ids: vec![request_id],
                    started: false,
                    full_started: false,
                });
            }
            drive_apply(&mut st, now_ms, &mut out);
        }
        SchedEvent::FullRebuildNeeded { reason } => {
            if st.full_rebuild_pending.insert(reason) {
                announce_full_rebuild(&st, policy, None, &mut out);
            }
        }
        SchedEvent::DeviceBehind => {
            if matches!(st.phase, Phase::Idle | Phase::Debouncing | Phase::Cooldown) {
                // A resend is not a new attempt, so it does not use up a generation: it borrows
                // the next epoch, which is free again once it ends (a resync is never canceled,
                // and nothing else starts until it has).
                let epoch = st.next_epoch;
                out.push(SchedAction::StartResync { epoch });
                st.phase = Phase::Pushing(Job {
                    epoch,
                    kind: JobKind::Resync,
                    files: BTreeMap::new(),
                    reasons: BTreeSet::new(),
                    first_dirty_ms: now_ms,
                    canceled: 0,
                    deferred: 0,
                });
            }
        }
        SchedEvent::Shutdown => {
            if let Phase::Compiling(job) = &st.phase {
                out.push(SchedAction::CancelCompile { epoch: job.epoch });
            }
            st.phase = Phase::Stopped;
        }
    }
    (st, out)
}

fn on_fs_batch(
    st: &mut SchedulerState,
    files: Vec<ChangedFileEntry>,
    policy: &SchedulerPolicy,
    now_ms: u64,
    out: &mut Vec<SchedAction>,
) {
    if files.is_empty() {
        return;
    }
    st.last_change_ms = now_ms;
    st.full_rebuild_wait_for_change = false;
    let mut swift_changed = false;
    let mut full_grew = false;
    for entry in files {
        if entry.is_hot_swift()
            || (policy.resource_hot_routing && entry.is_hot_resource_candidate())
        {
            swift_changed = true;
            merge_entry(&mut st.dirty, entry);
        } else {
            full_grew |= st.full_rebuild_pending.insert(entry.rel_path);
        }
    }
    if full_grew {
        announce_full_rebuild(st, policy, None, out);
    }
    if st.dirty.is_empty() {
        st.first_dirty_ms = None;
    } else if st.first_dirty_ms.is_none() {
        st.first_dirty_ms = Some(now_ms);
    }

    match &st.phase {
        Phase::Idle | Phase::Cooldown | Phase::Debouncing => {
            st.phase = if st.dirty.is_empty() {
                Phase::Idle
            } else {
                Phase::Debouncing
            };
        }
        Phase::Compiling(job)
            if swift_changed && job.kind == (JobKind::Hot { no_preempt: false }) =>
        {
            let job = job.clone();
            out.push(SchedAction::CancelCompile { epoch: job.epoch });
            st.cancels = st.cancels.saturating_add(1);
            // The canceled changes are unapplied again; they come first, newer edits on top.
            let newer = std::mem::replace(&mut st.dirty, job.files.clone());
            for entry in newer.into_values() {
                merge_entry(&mut st.dirty, entry);
            }
            st.first_dirty_ms = Some(job.first_dirty_ms);
            st.canceled = st.canceled.saturating_add(job.canceled).saturating_add(1);
            st.deferred = st.deferred.saturating_add(job.deferred);
            st.phase = Phase::Canceling {
                job,
                since_ms: now_ms,
            };
        }
        // A no-preempt or full job, a push, or a cancel in progress: the changes wait.
        Phase::Compiling(_) | Phase::Canceling { .. } | Phase::Pushing(_) => {}
        Phase::Stopped | Phase::Fatal(_) => {}
    }
}

fn on_tick(
    st: &mut SchedulerState,
    load_high: bool,
    policy: &SchedulerPolicy,
    now_ms: u64,
    out: &mut Vec<SchedAction>,
) {
    match &st.phase {
        // An apply request runs everything pending now, in either mode.
        Phase::Idle | Phase::Debouncing | Phase::Cooldown if st.apply.is_some() => {
            drive_apply(st, now_ms, out)
        }
        // Manual apply: changes wait for the request.
        Phase::Idle | Phase::Debouncing | Phase::Cooldown if policy.manual_apply => {}
        Phase::Idle => maybe_start_full_rebuild(st, load_high, policy, now_ms, out),
        Phase::Debouncing | Phase::Cooldown => {
            if st.dirty.is_empty() {
                st.phase = Phase::Idle;
                st.first_dirty_ms = None;
                return;
            }
            let first = st.first_dirty_ms.unwrap_or(now_ms);
            if now_ms.saturating_sub(first) >= policy.max_defer_ms {
                start_hot(st, true, None, now_ms, out);
                return;
            }
            let quiet = now_ms.saturating_sub(st.last_change_ms) >= debounce_ms(policy, st.cancels);
            if st.phase == Phase::Debouncing && !quiet {
                return;
            }
            if load_high {
                if st.phase == Phase::Debouncing {
                    st.deferred = st.deferred.saturating_add(1);
                    st.phase = Phase::Cooldown;
                }
                return;
            }
            start_hot(st, false, None, now_ms, out);
        }
        Phase::Canceling { job, since_ms } => {
            if now_ms.saturating_sub(*since_ms) >= policy.cancel_timeout_ms {
                let reason = format!(
                    "compile #{} did not stop within {} ms of being canceled",
                    job.epoch, policy.cancel_timeout_ms
                );
                out.push(SchedAction::Fatal {
                    reason: reason.clone(),
                });
                st.phase = Phase::Fatal(reason);
            }
        }
        Phase::Compiling(_) | Phase::Pushing(_) | Phase::Stopped | Phase::Fatal(_) => {}
    }
}

fn on_compile_finished(
    st: &mut SchedulerState,
    epoch: u64,
    result: CompileResult,
    policy: &SchedulerPolicy,
    now_ms: u64,
    out: &mut Vec<SchedAction>,
) {
    match &st.phase {
        Phase::Compiling(job) if job.epoch == epoch && matches!(job.kind, JobKind::Hot { .. }) => {
            let job = job.clone();
            match result {
                CompileResult::Ready => {
                    out.push(SchedAction::StartPush { epoch });
                    st.phase = Phase::Pushing(job);
                }
                CompileResult::Failed => {
                    report(&job, out);
                    let has_swift = job.files.values().any(ChangedFileEntry::is_hot_swift);
                    let resource_entries: Vec<ChangedFileEntry> = job
                        .files
                        .values()
                        .filter(|e| policy.resource_hot_routing && e.is_hot_resource_candidate())
                        .cloned()
                        .collect();
                    if !resource_entries.is_empty() {
                        if has_swift {
                            // Keep unapplied resource changes from a failed mixed Swift+Resource
                            // batch so fixing the Swift compile error never drops resource edits.
                            if st.first_dirty_ms.is_none() {
                                st.first_dirty_ms = Some(job.first_dirty_ms);
                            }
                            for entry in resource_entries {
                                merge_entry(&mut st.dirty, entry);
                            }
                        } else {
                            // A resource-only compile failure surfaces fallback rebuild state
                            // without spinning in an auto-rebuild loop.
                            for entry in &resource_entries {
                                st.full_rebuild_pending.insert(entry.rel_path.clone());
                            }
                            st.full_rebuild_wait_for_change = true;
                            announce_full_rebuild(st, policy, Some(epoch), out);
                        }
                    }
                    finish_job(st);
                    drive_apply(st, now_ms, out);
                }
                CompileResult::ResourceFailed => {
                    report(&job, out);
                    let swift_entries: Vec<ChangedFileEntry> = job
                        .files
                        .values()
                        .filter(|e| e.is_hot_swift())
                        .cloned()
                        .collect();
                    let resource_entries: Vec<ChangedFileEntry> = job
                        .files
                        .values()
                        .filter(|e| policy.resource_hot_routing && e.is_hot_resource_candidate())
                        .cloned()
                        .collect();
                    if !swift_entries.is_empty() {
                        if st.first_dirty_ms.is_none() {
                            st.first_dirty_ms = Some(job.first_dirty_ms);
                        }
                        for entry in swift_entries {
                            merge_entry(&mut st.dirty, entry);
                        }
                    }
                    if !resource_entries.is_empty() {
                        for entry in &resource_entries {
                            st.full_rebuild_pending.insert(entry.rel_path.clone());
                        }
                        st.full_rebuild_wait_for_change = true;
                        announce_full_rebuild(st, policy, Some(epoch), out);
                    }
                    finish_job(st);
                    drive_apply(st, now_ms, out);
                }
                CompileResult::NeedsFullRebuild { reason } => {
                    // Announce every time: this compile answered an edit, and the reason repeats
                    // until the full rebuild happens.
                    st.full_rebuild_pending.insert(reason);
                    announce_full_rebuild(st, policy, Some(epoch), out);
                    finish_job(st);
                    drive_apply(st, now_ms, out);
                }
                CompileResult::Canceled => {
                    // Only the scheduler cancels; treat a stray stop like a preemption without
                    // counting it, so the changes are compiled again.
                    let newer = std::mem::replace(&mut st.dirty, job.files.clone());
                    for entry in newer.into_values() {
                        merge_entry(&mut st.dirty, entry);
                    }
                    st.first_dirty_ms = Some(job.first_dirty_ms);
                    finish_job(st);
                }
            }
        }
        Phase::Canceling { job, .. } if job.epoch == epoch => {
            // Whatever it produced is discarded: the changes were merged back at cancel time.
            finish_job(st);
        }
        _ => {}
    }
}

fn start_hot(
    st: &mut SchedulerState,
    no_preempt: bool,
    request_id: Option<String>,
    now_ms: u64,
    out: &mut Vec<SchedAction>,
) {
    let epoch = st.next_epoch;
    st.next_epoch += 1;
    let files = std::mem::take(&mut st.dirty);
    let job = Job {
        epoch,
        kind: JobKind::Hot { no_preempt },
        files,
        reasons: BTreeSet::new(),
        first_dirty_ms: st.first_dirty_ms.take().unwrap_or(now_ms),
        canceled: std::mem::take(&mut st.canceled),
        deferred: std::mem::take(&mut st.deferred),
    };
    out.push(SchedAction::StartCompile {
        epoch,
        batch: ChangedFilesBatch {
            flushed_at_ms: now_ms,
            files: job.files.values().cloned().collect(),
        },
        no_preempt,
        request_id,
    });
    st.phase = Phase::Compiling(job);
}

/// Carry an apply request forward when the backend is free: compile pending Swift changes,
/// then run one full rebuild if one is pending, then finish the request.
fn drive_apply(st: &mut SchedulerState, now_ms: u64, out: &mut Vec<SchedAction>) {
    if !matches!(st.phase, Phase::Idle | Phase::Debouncing | Phase::Cooldown) {
        return;
    }
    let Some(req) = st.apply.as_mut() else {
        return;
    };
    let request_id = req.request_ids.first().cloned();
    if !st.dirty.is_empty() {
        req.started = true;
        start_hot(st, true, request_id, now_ms, out);
    } else if !st.full_rebuild_pending.is_empty() && !req.full_started {
        req.started = true;
        req.full_started = true;
        st.full_rebuild_wait_for_change = false;
        start_full_rebuild(st, request_id, now_ms, out);
    } else {
        let req = st.apply.take().expect("checked above");
        if !req.started {
            for request_id in req.request_ids {
                out.push(SchedAction::ApplyNoop { request_id });
            }
        }
    }
}

fn maybe_start_full_rebuild(
    st: &mut SchedulerState,
    load_high: bool,
    policy: &SchedulerPolicy,
    now_ms: u64,
    out: &mut Vec<SchedAction>,
) {
    let since_change = now_ms.saturating_sub(st.last_change_ms);
    let quiet = since_change >= policy.full_rebuild_quiet_ms;
    // Load only defers, never vetoes: max_defer past the quiet period the rebuild starts anyway.
    let overdue = since_change
        >= policy
            .full_rebuild_quiet_ms
            .saturating_add(policy.max_defer_ms);
    if st.full_rebuild_pending.is_empty()
        || st.full_rebuild_wait_for_change
        || !quiet
        || (load_high && !overdue)
        || st.auto_full_rebuilds >= policy.max_auto_full_rebuilds
    {
        return;
    }
    st.auto_full_rebuilds += 1;
    start_full_rebuild(st, None, now_ms, out);
}

fn start_full_rebuild(
    st: &mut SchedulerState,
    request_id: Option<String>,
    now_ms: u64,
    out: &mut Vec<SchedAction>,
) {
    let epoch = st.next_epoch;
    st.next_epoch += 1;
    let reasons = std::mem::take(&mut st.full_rebuild_pending);
    out.push(SchedAction::StartFullRebuild {
        epoch,
        reasons: reasons.iter().cloned().collect(),
        request_id,
    });
    st.phase = Phase::Compiling(Job {
        epoch,
        kind: JobKind::Full,
        files: BTreeMap::new(),
        reasons,
        first_dirty_ms: now_ms,
        canceled: 0,
        deferred: 0,
    });
}

/// The job in flight ended: go back to waiting for changes, or to idle when none are left.
fn finish_job(st: &mut SchedulerState) {
    if st.dirty.is_empty() {
        st.cancels = 0;
        st.first_dirty_ms = None;
        st.phase = Phase::Idle;
    } else {
        st.phase = Phase::Debouncing;
    }
}

fn report(job: &Job, out: &mut Vec<SchedAction>) {
    out.push(SchedAction::Report {
        epoch: job.epoch,
        changed_files: job.changed_files(),
        canceled: job.canceled,
        deferred: job.deferred,
    });
}

fn announce_full_rebuild(
    st: &SchedulerState,
    policy: &SchedulerPolicy,
    generation: Option<u64>,
    out: &mut Vec<SchedAction>,
) {
    out.push(SchedAction::FullRebuildPending {
        generation,
        reasons: st.full_rebuild_pending.iter().cloned().collect(),
        auto: !policy.manual_apply && st.auto_full_rebuilds < policy.max_auto_full_rebuilds,
    });
}

fn merge_entry(dirty: &mut BTreeMap<String, ChangedFileEntry>, entry: ChangedFileEntry) {
    match merge_change_kind(dirty.get(&entry.rel_path).map(|e| e.kind), entry.kind) {
        Some(kind) => {
            dirty.insert(entry.rel_path.clone(), ChangedFileEntry { kind, ..entry });
        }
        None => {
            dirty.remove(&entry.rel_path);
        }
    }
}

#[cfg(test)]
#[path = "scheduler_tests.rs"]
mod tests;
