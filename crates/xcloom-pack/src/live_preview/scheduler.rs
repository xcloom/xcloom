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
//!   high load defers it by at most `max_defer` more.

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
    pub auto_full_rebuilds: u32,
    pub next_epoch: u64,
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
            auto_full_rebuilds: 0,
            next_epoch: 1,
        }
    }
}

impl SchedulerState {
    /// Whether a pending full rebuild will still start on its own under `policy`, or one runs.
    pub fn full_rebuild_will_start(&self, policy: &SchedulerPolicy) -> bool {
        let running = matches!(
            &self.phase,
            Phase::Compiling(Job {
                kind: JobKind::Full,
                ..
            })
        );
        running
            || (!self.full_rebuild_pending.is_empty()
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
    /// The hot path cannot apply these changes (layout change, deleted file).
    NeedsFullRebuild { reason: String },
    /// The compile stopped on its cancel token.
    Canceled,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SchedEvent {
    FsBatch { files: Vec<ChangedFileEntry> },
    Tick { load_1m: Option<f64> },
    CompileFinished { epoch: u64, result: CompileResult },
    PushFinished { epoch: u64 },
    FullRebuildFinished { epoch: u64 },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedAction {
    StartCompile {
        epoch: u64,
        batch: ChangedFilesBatch,
        no_preempt: bool,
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
    },
    /// Emit the receipt for the job of `epoch` (compile failure, push, or full rebuild).
    Report {
        epoch: u64,
        changed_files: Vec<String>,
        canceled: u32,
        deferred: u32,
    },
    /// The set of pending full-rebuild reasons grew; `auto` says whether it will start on its own.
    FullRebuildPending {
        reasons: Vec<String>,
        auto: bool,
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
            on_compile_finished(&mut st, epoch, result, policy, &mut out)
        }
        SchedEvent::PushFinished { epoch } => {
            if let Phase::Pushing(job) = &st.phase
                && job.epoch == epoch
            {
                let job = job.clone();
                report(&job, &mut out);
                finish_job(&mut st);
            }
        }
        SchedEvent::FullRebuildFinished { epoch } => {
            if let Phase::Compiling(job) = &st.phase
                && job.epoch == epoch
                && job.kind == JobKind::Full
            {
                let job = job.clone();
                report(&job, &mut out);
                finish_job(&mut st);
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
    let mut swift_changed = false;
    let mut full_grew = false;
    for entry in files {
        if entry.is_swift() {
            swift_changed = true;
            merge_entry(&mut st.dirty, entry);
        } else {
            full_grew |= st.full_rebuild_pending.insert(entry.rel_path);
        }
    }
    if full_grew {
        announce_full_rebuild(st, policy, out);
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
        Phase::Idle => maybe_start_full_rebuild(st, load_high, policy, now_ms, out),
        Phase::Debouncing | Phase::Cooldown => {
            if st.dirty.is_empty() {
                st.phase = Phase::Idle;
                st.first_dirty_ms = None;
                return;
            }
            let first = st.first_dirty_ms.unwrap_or(now_ms);
            if now_ms.saturating_sub(first) >= policy.max_defer_ms {
                start_hot(st, true, now_ms, out);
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
            start_hot(st, false, now_ms, out);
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
                    finish_job(st);
                }
                CompileResult::NeedsFullRebuild { reason } => {
                    // Announce every time: this compile answered an edit, and the reason repeats
                    // until the full rebuild happens.
                    st.full_rebuild_pending.insert(reason);
                    announce_full_rebuild(st, policy, out);
                    finish_job(st);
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

fn start_hot(st: &mut SchedulerState, no_preempt: bool, now_ms: u64, out: &mut Vec<SchedAction>) {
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
    });
    st.phase = Phase::Compiling(job);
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
        || !quiet
        || (load_high && !overdue)
        || st.auto_full_rebuilds >= policy.max_auto_full_rebuilds
    {
        return;
    }
    let epoch = st.next_epoch;
    st.next_epoch += 1;
    st.auto_full_rebuilds += 1;
    let reasons = std::mem::take(&mut st.full_rebuild_pending);
    out.push(SchedAction::StartFullRebuild {
        epoch,
        reasons: reasons.iter().cloned().collect(),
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
    out: &mut Vec<SchedAction>,
) {
    out.push(SchedAction::FullRebuildPending {
        reasons: st.full_rebuild_pending.iter().cloned().collect(),
        auto: st.auto_full_rebuilds < policy.max_auto_full_rebuilds,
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
