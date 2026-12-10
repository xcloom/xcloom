use super::*;
use crate::live_preview::FileChangeKind;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::PathBuf;

const TICK_MS: u64 = 25;

fn policy() -> SchedulerPolicy {
    SchedulerPolicy {
        base_debounce_ms: 120,
        max_debounce_ms: 2_000,
        max_defer_ms: 5_000,
        max_load_1m: 10.0,
        cancel_timeout_ms: 10_000,
        full_rebuild_quiet_ms: 3_000,
        max_auto_full_rebuilds: 2,
        manual_apply: false,
        resource_hot_routing: false,
    }
}

fn entry(rel: &str, kind: FileChangeKind) -> ChangedFileEntry {
    ChangedFileEntry {
        rel_path: rel.to_string(),
        abs_path: PathBuf::from("/repo").join(rel),
        kind,
    }
}

fn swift(i: u8) -> ChangedFileEntry {
    entry(&format!("Sources/V{i}.swift"), FileChangeKind::Modified)
}

/// A scripted session: applies events, carries out actions the way the real session does, and
/// checks the invariants after every step.
struct Sim {
    st: SchedulerState,
    p: SchedulerPolicy,
    now: u64,
    /// The job the "session" is running: epoch, and whether it is a push.
    running: Option<(u64, Running)>,
    canceled: Vec<u64>,
    started_at: BTreeMap<u64, (u64, Vec<String>)>,
    /// Epochs whose changes were reported (receipt) or handed to a full rebuild.
    settled: Vec<u64>,
    /// `(epoch, canceled, deferred)` of every report.
    reports: Vec<(u64, u32, u32)>,
    /// Time of the last edit of each Swift file.
    last_swift_edit: BTreeMap<String, u64>,
    max_wait_seen: u64,
    /// Every full-rebuild reason ever raised, those a running rebuild carries, and those a
    /// rebuild published: together they must always cover the first (conservation).
    reasons_raised: BTreeSet<String>,
    full_running: BTreeSet<String>,
    reasons_published: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Running {
    Compile,
    Push,
    Full,
    Resync,
}

impl Sim {
    fn new(p: SchedulerPolicy) -> Self {
        Self {
            st: SchedulerState::default(),
            p,
            now: 1_000,
            running: None,
            canceled: Vec::new(),
            started_at: BTreeMap::new(),
            settled: Vec::new(),
            reports: Vec::new(),
            last_swift_edit: BTreeMap::new(),
            max_wait_seen: 0,
            reasons_raised: BTreeSet::new(),
            full_running: BTreeSet::new(),
            reasons_published: BTreeSet::new(),
        }
    }

    fn apply(&mut self, ev: SchedEvent) {
        let before = self.st.clone();
        let is_tick = matches!(ev, SchedEvent::Tick { .. });
        let (st, actions) = step(before.clone(), ev, &self.p, self.now);
        self.st = st;

        // Starvation bound: a tick that finds changes waiting past max_defer starts a compile
        // that cannot be preempted.
        if is_tick
            && matches!(before.phase, Phase::Debouncing | Phase::Cooldown)
            && !before.dirty.is_empty()
        {
            let waited = self.now - before.first_dirty_ms.unwrap();
            if waited >= self.p.max_defer_ms {
                assert!(
                    actions.iter().any(|a| matches!(
                        a,
                        SchedAction::StartCompile {
                            no_preempt: true,
                            ..
                        }
                    )),
                    "waited {waited} ms without a no-preempt compile: {actions:?}"
                );
            }
        }
        if let Some(first) = self.st.first_dirty_ms
            && matches!(self.st.phase, Phase::Debouncing | Phase::Cooldown)
            && self.running.is_none()
        {
            self.max_wait_seen = self.max_wait_seen.max(self.now - first);
        }

        for a in actions {
            match a {
                SchedAction::StartCompile { epoch, batch, .. } => {
                    assert!(self.running.is_none(), "two jobs in flight");
                    self.running = Some((epoch, Running::Compile));
                    self.started_at.insert(epoch, (self.now, batch.rel_paths()));
                }
                SchedAction::StartFullRebuild { epoch, reasons, .. } => {
                    assert!(self.running.is_none(), "two jobs in flight");
                    assert!(!reasons.is_empty(), "a rebuild without a reason");
                    self.running = Some((epoch, Running::Full));
                    self.full_running = reasons.into_iter().collect();
                }
                SchedAction::StartResync { epoch } => {
                    assert!(self.running.is_none(), "two jobs in flight");
                    self.running = Some((epoch, Running::Resync));
                }
                SchedAction::ApplyNoop { .. } => {}
                SchedAction::CancelCompile { epoch } => {
                    assert_eq!(self.running.map(|r| r.0), Some(epoch));
                    self.canceled.push(epoch);
                }
                SchedAction::StartPush { epoch } => {
                    assert!(!self.canceled.contains(&epoch), "pushed canceled #{epoch}");
                    // Only right after the session handed back this epoch's compile.
                    assert!(self.running.is_none(), "two jobs in flight");
                    assert_eq!(self.started_at.keys().next_back(), Some(&epoch));
                    self.running = Some((epoch, Running::Push));
                }
                SchedAction::Report {
                    epoch,
                    canceled,
                    deferred,
                    ..
                } => {
                    self.settled.push(epoch);
                    self.reports.push((epoch, canceled, deferred));
                }
                SchedAction::FullRebuildPending { .. } => {}
                SchedAction::Fatal { reason } => panic!("unexpected fatal: {reason}"),
            }
        }
        for r in &self.reasons_raised {
            assert!(
                self.st.full_rebuild_pending.contains(r)
                    || self.full_running.contains(r)
                    || self.reasons_published.contains(r),
                "full-rebuild reason {r:?} was lost"
            );
        }
    }

    fn edit(&mut self, files: Vec<ChangedFileEntry>) {
        for f in &files {
            if f.is_hot_swift() {
                self.last_swift_edit.insert(f.rel_path.clone(), self.now);
            } else {
                self.reasons_raised.insert(f.rel_path.clone());
            }
        }
        self.apply(SchedEvent::FsBatch { files });
    }

    fn tick(&mut self, ms: u64, load: f64) {
        self.now += ms;
        self.apply(SchedEvent::Tick {
            load_1m: Some(load),
        });
    }

    /// Finish the running job. `outcome` picks the compile result.
    fn finish(&mut self, outcome: u8) {
        let Some((epoch, kind)) = self.running.take() else {
            return;
        };
        let ev = match kind {
            Running::Compile => {
                let result = if self.canceled.contains(&epoch) {
                    // A canceled compile may still come back with any result.
                    [CompileResult::Ready, CompileResult::Canceled][usize::from(outcome % 2)]
                        .clone()
                } else {
                    match outcome % 3 {
                        0 => CompileResult::Ready,
                        1 => CompileResult::Failed,
                        _ => {
                            self.settled.push(epoch);
                            self.reasons_raised.insert("layout change".into());
                            CompileResult::NeedsFullRebuild {
                                reason: "layout change".into(),
                            }
                        }
                    }
                };
                SchedEvent::CompileFinished { epoch, result }
            }
            Running::Push | Running::Resync => SchedEvent::PushFinished { epoch },
            Running::Full => {
                // On failure the scheduler must put the reasons back in this same step.
                let carried = std::mem::take(&mut self.full_running);
                let result = if outcome % 2 == 1 {
                    Err(OtaFailPhase::Build)
                } else {
                    self.reasons_published.extend(carried);
                    Ok(())
                };
                SchedEvent::FullRebuildFinished { epoch, result }
            }
        };
        self.apply(ev);
    }

    /// Stop editing and run the session until it settles.
    fn drain(&mut self) {
        for _ in 0..2_000 {
            if self.running.is_some() {
                self.finish(0);
            } else if self.st.phase == Phase::Idle && !self.st.full_rebuild_will_start(&self.p) {
                return;
            } else {
                self.tick(TICK_MS, 0.5);
            }
        }
        panic!("did not settle: {:?}", self.st.phase);
    }
}

#[derive(Debug, Clone)]
enum Op {
    EditSwift(u8),
    DeleteSwift(u8),
    EditHeader(u8),
    Tick { ms: u64, high_load: bool },
    Finish(u8),
    Apply,
    DeviceBehind,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0u8..4).prop_map(Op::EditSwift),
        1 => (0u8..4).prop_map(Op::DeleteSwift),
        1 => (0u8..2).prop_map(Op::EditHeader),
        6 => (1u64..=TICK_MS, any::<bool>()).prop_map(|(ms, high_load)| Op::Tick { ms, high_load }),
        2 => any::<u8>().prop_map(Op::Finish),
        1 => Just(Op::Apply),
        1 => Just(Op::DeviceBehind),
    ]
}

fn run_ops(ops: &[Op]) -> Sim {
    let mut sim = Sim::new(policy());
    for op in ops {
        match op {
            Op::EditSwift(i) => sim.edit(vec![swift(*i)]),
            Op::DeleteSwift(i) => sim.edit(vec![entry(
                &format!("Sources/V{i}.swift"),
                FileChangeKind::Deleted,
            )]),
            Op::EditHeader(i) => sim.edit(vec![entry(
                &format!("Sources/H{i}.h"),
                FileChangeKind::Modified,
            )]),
            Op::Tick { ms, high_load } => sim.tick(*ms, if *high_load { 99.0 } else { 0.5 }),
            Op::Finish(o) => sim.finish(*o),
            Op::Apply => sim.apply(SchedEvent::ApplyRequested {
                request_id: "r".into(),
            }),
            Op::DeviceBehind => sim.apply(SchedEvent::DeviceBehind),
        }
    }
    sim
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// At most one job in flight, canceled epochs never pushed, and every tick that finds
    /// changes older than max_defer starts a no-preempt compile (checked inside `Sim::apply`).
    /// Once edits stop, the session settles in Idle with nothing dirty, and the last edit of
    /// every Swift file went out in a compile that started after it and was reported.
    #[test]
    fn scheduler_invariants_hold_for_any_edit_and_result_sequence(
        ops in proptest::collection::vec(op(), 1..400)
    ) {
        let mut sim = run_ops(&ops);
        sim.drain();
        prop_assert_eq!(&sim.st.phase, &Phase::Idle);
        prop_assert!(sim.st.dirty.is_empty());
        prop_assert_eq!(sim.st.first_dirty_ms, None);
        // Time spent waiting with no job in flight never passes max_defer by more than a tick.
        prop_assert!(sim.max_wait_seen < sim.p.max_defer_ms + TICK_MS, "{}", sim.max_wait_seen);
        for (rel, edited_at) in &sim.last_swift_edit {
            let covered = sim.started_at.iter().any(|(epoch, (started, files))| {
                started >= edited_at
                    && files.contains(rel)
                    && sim.settled.contains(epoch)
                    && !sim.canceled.contains(epoch)
            });
            prop_assert!(covered, "last edit of {} at {} never applied", rel, edited_at);
        }
    }

    /// Saving every `every_ms` (often inside the debounce window), with or without load, never
    /// keeps the device waiting longer than max_defer plus one tick for the first compile.
    #[test]
    fn steady_editing_never_starves_the_device(
        every_ms in 10u64..400,
        high_load in any::<bool>(),
        files in 1u8..4,
    ) {
        let mut sim = Sim::new(policy());
        let first_edit = sim.now;
        let mut next_edit = sim.now;
        let mut n = 0u8;
        while sim.running.is_none() {
            if sim.now >= next_edit {
                sim.edit(vec![swift(n % files)]);
                n = n.wrapping_add(1);
                next_edit += every_ms;
            }
            sim.tick(TICK_MS, if high_load { 99.0 } else { 0.5 });
            prop_assert!(sim.now - first_edit <= sim.p.max_defer_ms + TICK_MS);
        }
    }

    /// With a full rebuild pending, automatic rebuilds left, and nothing in flight, the rebuild
    /// starts within `full_rebuild_quiet + max_defer` (plus one tick) of the last change, whatever
    /// the host load does: load defers it, never vetoes it.
    #[test]
    fn a_pending_full_rebuild_starts_within_quiet_plus_max_defer_under_any_load(
        loads in proptest::collection::vec(prop_oneof![Just(None), Just(Some(0.5)), Just(Some(99.0))], 1..64),
        steps in proptest::collection::vec(1u64..=TICK_MS, 1..64),
    ) {
        let p = policy();
        let (mut st, _) = step(
            SchedulerState::default(),
            SchedEvent::FsBatch { files: vec![entry("App/Bridge.h", FileChangeKind::Modified)] },
            &p,
            0,
        );
        prop_assert_eq!(&st.phase, &Phase::Idle);
        let bound = p.full_rebuild_quiet_ms + p.max_defer_ms + TICK_MS;
        let mut now = 0;
        let mut i = 0usize;
        loop {
            now += steps[i % steps.len()];
            let load_1m = loads[i % loads.len()];
            i += 1;
            let (s, a) = step(st, SchedEvent::Tick { load_1m }, &p, now);
            st = s;
            if a.iter().any(|a| matches!(a, SchedAction::StartFullRebuild { .. })) {
                prop_assert!(now >= p.full_rebuild_quiet_ms, "started before the quiet period: {}", now);
                break;
            }
            prop_assert!(now <= bound, "no full rebuild {} ms after the last change", now);
        }
    }

    #[test]
    fn debounce_grows_with_cancels_and_stays_within_bounds(
        base in 1u64..1_000,
        max in 1u64..5_000,
        cancels in 0u32..200,
    ) {
        let p = SchedulerPolicy { base_debounce_ms: base, max_debounce_ms: max, ..policy() };
        let d = debounce_ms(&p, cancels);
        prop_assert!(d <= max);
        prop_assert!(d >= base.min(max));
        prop_assert!(debounce_ms(&p, cancels + 1) >= d);
        if cancels < 20 && base << cancels <= max {
            prop_assert_eq!(d, base << cancels);
        }
    }
}

/// An agent saving every 100 ms (inside the 120 ms debounce) under high load still gets a compile
/// within max_defer plus one tick of its first edit.
#[test]
fn steady_edits_under_load_compile_within_max_defer_plus_one_tick() {
    let mut sim = Sim::new(policy());
    let first_edit = sim.now;
    let mut started = None;
    for n in 0.. {
        if n % 4 == 0 {
            sim.edit(vec![swift((n % 3) as u8)]);
        }
        sim.tick(TICK_MS, 99.0);
        if let Some((epoch, _)) = sim.running {
            started = Some((epoch, sim.now));
            break;
        }
        assert!(sim.now - first_edit < 60_000, "never compiled");
    }
    let (epoch, at) = started.unwrap();
    assert!(at - first_edit <= sim.p.max_defer_ms + TICK_MS);
    assert!(matches!(
        &sim.st.phase,
        Phase::Compiling(Job { epoch: e, kind: JobKind::Hot { no_preempt: true }, .. }) if *e == epoch
    ));
    // Edits during a no-preempt compile wait instead of canceling it.
    sim.edit(vec![swift(9)]);
    assert!(sim.canceled.is_empty());
}

#[test]
fn an_edit_during_a_compile_cancels_it_and_backs_off_the_debounce() {
    let mut sim = Sim::new(policy());
    sim.edit(vec![swift(0)]);
    sim.tick(120, 0.5);
    let (first, _) = sim.running.unwrap();
    sim.edit(vec![swift(1)]);
    assert_eq!(sim.canceled, vec![first]);
    assert!(matches!(sim.st.phase, Phase::Canceling { .. }));
    // The canceled compile hands back a finished patch: it is dropped, not pushed.
    sim.running = None;
    sim.apply(SchedEvent::CompileFinished {
        epoch: first,
        result: CompileResult::Ready,
    });
    assert_eq!(sim.st.phase, Phase::Debouncing);
    assert_eq!(sim.st.cancels, 1);
    assert_eq!(
        sim.st.dirty.keys().cloned().collect::<Vec<_>>(),
        ["Sources/V0.swift", "Sources/V1.swift"]
    );
    // Debounce doubled to 240 ms: 120 ms of quiet is not enough any more.
    sim.tick(120, 0.5);
    assert!(sim.running.is_none());
    sim.tick(120, 0.5);
    let (second, _) = sim.running.unwrap();
    assert!(second > first);
    sim.finish(0); // compiled
    sim.finish(0); // pushed
    assert_eq!(sim.st.phase, Phase::Idle);
    assert_eq!(sim.st.cancels, 0);
}

#[test]
fn receipts_count_cancels_and_load_deferrals() {
    let mut sim = Sim::new(policy());
    sim.edit(vec![swift(0)]);
    sim.tick(200, 99.0);
    assert_eq!(sim.st.phase, Phase::Cooldown);
    sim.tick(TICK_MS, 0.5);
    let (first, _) = sim.running.unwrap();
    sim.edit(vec![swift(1)]);
    assert_eq!(sim.canceled, vec![first]);
    sim.finish(1); // the canceled compile stops on its token
    sim.tick(1_000, 0.5);
    let (second, _) = sim.running.unwrap();
    sim.finish(1); // compile error
    assert_eq!(sim.reports, vec![(second, 1, 1)]);
    assert_eq!(sim.st.phase, Phase::Idle);
}

#[test]
fn non_swift_changes_wait_for_quiet_and_respect_the_session_cap() {
    let mut sim = Sim::new(policy());
    sim.edit(vec![entry("App/Bridge.h", FileChangeKind::Modified)]);
    assert_eq!(sim.st.phase, Phase::Idle);
    assert_eq!(sim.st.full_rebuild_pending.len(), 1);
    // Not before 3 s of quiet, not under load.
    sim.tick(2_000, 0.5);
    assert!(sim.running.is_none());
    sim.tick(1_000, 99.0);
    assert!(sim.running.is_none());
    sim.tick(TICK_MS, 0.5);
    assert!(matches!(sim.running, Some((_, Running::Full))));
    // Edits during the full rebuild do not preempt it.
    sim.edit(vec![swift(0)]);
    assert!(sim.canceled.is_empty());
    sim.finish(0);
    assert_eq!(sim.st.phase, Phase::Debouncing);

    // Cap of 2 automatic rebuilds per session: later reasons accumulate and stay pending.
    for i in 0..3u8 {
        sim.drain();
        sim.edit(vec![entry(
            &format!("App/S{i}.xcstrings"),
            FileChangeKind::Modified,
        )]);
        sim.drain();
    }
    assert_eq!(sim.st.auto_full_rebuilds, 2);
    assert_eq!(
        sim.st.full_rebuild_pending.iter().collect::<Vec<_>>(),
        ["App/S1.xcstrings", "App/S2.xcstrings"]
    );
    assert_eq!(sim.st.phase, Phase::Idle);
}

#[test]
fn late_results_shutdown_and_cancel_timeout() {
    let p = policy();
    let (st, _) = step(
        SchedulerState::default(),
        SchedEvent::FsBatch {
            files: vec![swift(0)],
        },
        &p,
        0,
    );
    let (st, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, 200);
    let SchedAction::StartCompile { epoch, .. } = a[0] else {
        panic!()
    };
    // A result for an epoch that is not in flight is a no-op.
    for ev in [
        SchedEvent::CompileFinished {
            epoch: epoch + 5,
            result: CompileResult::Ready,
        },
        SchedEvent::PushFinished { epoch },
        SchedEvent::FullRebuildFinished {
            epoch,
            result: Ok(()),
        },
    ] {
        let (next, a) = step(st.clone(), ev, &p, 200);
        assert_eq!(next, st);
        assert!(a.is_empty());
    }
    // Shutdown cancels the compile in flight and stops for good.
    let (stopped, a) = step(st.clone(), SchedEvent::Shutdown, &p, 200);
    assert_eq!(a, vec![SchedAction::CancelCompile { epoch }]);
    assert_eq!(stopped.phase, Phase::Stopped);
    let (still, a) = step(
        stopped.clone(),
        SchedEvent::FsBatch {
            files: vec![swift(1)],
        },
        &p,
        300,
    );
    assert_eq!(still, stopped);
    assert!(a.is_empty());

    // A canceled compile that never comes back ends the session.
    let (canceling, _) = step(
        st,
        SchedEvent::FsBatch {
            files: vec![swift(1)],
        },
        &p,
        300,
    );
    let (s, a) = step(
        canceling.clone(),
        SchedEvent::Tick { load_1m: None },
        &p,
        300 + 9_999,
    );
    assert!(a.is_empty());
    assert!(matches!(s.phase, Phase::Canceling { .. }));
    let (s, a) = step(
        canceling,
        SchedEvent::Tick { load_1m: None },
        &p,
        300 + 10_000,
    );
    assert!(matches!(a.as_slice(), [SchedAction::Fatal { .. }]));
    assert!(matches!(s.phase, Phase::Fatal(_)));
}

/// Every hot-path refusal is announced, even when its reason is already pending, so a user
/// without automatic rebuilds sees each edit answered.
#[test]
fn every_hot_path_refusal_is_announced() {
    let p = SchedulerPolicy {
        max_auto_full_rebuilds: 0,
        ..policy()
    };
    let mut st = SchedulerState::default();
    let mut now = 0;
    for round in 0..2 {
        (st, _) = step(
            st,
            SchedEvent::FsBatch {
                files: vec![swift(0)],
            },
            &p,
            now,
        );
        now += 200;
        let (s, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, now);
        let SchedAction::StartCompile { epoch, .. } = a[0] else {
            panic!("{a:?}")
        };
        let (s, a) = step(
            s,
            SchedEvent::CompileFinished {
                epoch,
                result: CompileResult::NeedsFullRebuild {
                    reason: "layout changed in V0.swift".into(),
                },
            },
            &p,
            now,
        );
        assert_eq!(
            a,
            vec![SchedAction::FullRebuildPending {
                reasons: vec!["layout changed in V0.swift".into()],
                auto: false,
                generation: Some(epoch),
            }],
            "round {round}"
        );
        assert!(!s.full_rebuild_will_start(&p));
        assert_eq!(s.phase, Phase::Idle);
        st = s;
    }
    assert!(st.full_rebuild_will_start(&policy()));
}

/// Manual apply: edits only accumulate; one request compiles them to the end, then runs the one
/// pending full rebuild; a failed rebuild keeps its reasons; a request with nothing to do says so.
#[test]
fn manual_apply_runs_everything_pending_once_per_request() {
    let p = SchedulerPolicy {
        manual_apply: true,
        ..policy()
    };
    let mut st = SchedulerState::starting_after(41);
    let edits = vec![
        swift(0),
        swift(1),
        entry("App/Info.plist", FileChangeKind::Modified),
    ];
    let (s, a) = step(st, SchedEvent::FsBatch { files: edits }, &p, 0);
    assert!(
        matches!(
            a.as_slice(),
            [SchedAction::FullRebuildPending { auto: false, .. }]
        ),
        "{a:?}"
    );
    st = s;
    for now in [1_000, 10_000, 60_000] {
        let (s, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, now);
        assert!(a.is_empty(), "nothing starts without a request: {a:?}");
        st = s;
    }
    let (s, a) = step(
        st,
        SchedEvent::ApplyRequested {
            request_id: "r1".into(),
        },
        &p,
        60_000,
    );
    let [SchedAction::StartCompile {
        epoch: 42,
        batch,
        no_preempt: true,
        request_id: Some(r),
    }] = a.as_slice()
    else {
        panic!("{a:?}")
    };
    assert_eq!(r, "r1");
    assert_eq!(batch.files.len(), 2);
    // A further edit during the compile does not preempt it.
    let (s, a) = step(
        s,
        SchedEvent::FsBatch {
            files: vec![swift(2)],
        },
        &p,
        60_100,
    );
    assert!(a.is_empty(), "{a:?}");
    let (s, a) = step(
        s,
        SchedEvent::CompileFinished {
            epoch: 42,
            result: CompileResult::Ready,
        },
        &p,
        60_200,
    );
    assert_eq!(a, vec![SchedAction::StartPush { epoch: 42 }]);
    // The push ends; the request goes on: the edit that came in meanwhile, then the rebuild.
    let (s, a) = step(s, SchedEvent::PushFinished { epoch: 42 }, &p, 60_300);
    assert!(
        matches!(
            a.as_slice(),
            [
                SchedAction::Report { epoch: 42, .. },
                SchedAction::StartCompile { epoch: 43, .. }
            ]
        ),
        "{a:?}"
    );
    let (s, _) = step(
        s,
        SchedEvent::CompileFinished {
            epoch: 43,
            result: CompileResult::Ready,
        },
        &p,
        60_400,
    );
    let (s, a) = step(s, SchedEvent::PushFinished { epoch: 43 }, &p, 60_500);
    let Some(SchedAction::StartFullRebuild {
        epoch: 44,
        reasons,
        request_id: Some(_),
    }) = a.last()
    else {
        panic!("{a:?}")
    };
    assert_eq!(reasons, &vec!["App/Info.plist".to_string()]);
    // The rebuild fails: its reason is pending again, and the same request does not loop.
    let (s, a) = step(
        s,
        SchedEvent::FullRebuildFinished {
            epoch: 44,
            result: Err(OtaFailPhase::Build),
        },
        &p,
        61_000,
    );
    assert!(
        a.iter().any(|a| matches!(a, SchedAction::FullRebuildPending { reasons, auto: false, .. } if reasons == &vec!["App/Info.plist".to_string()])),
        "{a:?}"
    );
    assert!(!a
        .iter()
        .any(|a| matches!(a, SchedAction::StartFullRebuild { .. })));
    assert_eq!(s.apply, None);
    assert_eq!(s.phase, Phase::Idle);
    // A new request retries it; a request after that, with nothing pending, is a no-op.
    let (s, a) = step(
        s,
        SchedEvent::ApplyRequested {
            request_id: "r2".into(),
        },
        &p,
        62_000,
    );
    assert!(
        matches!(
            a.as_slice(),
            [SchedAction::StartFullRebuild { epoch: 45, .. }]
        ),
        "{a:?}"
    );
    let (s, _) = step(
        s,
        SchedEvent::FullRebuildFinished {
            epoch: 45,
            result: Ok(()),
        },
        &p,
        63_000,
    );
    let (_, a) = step(
        s,
        SchedEvent::ApplyRequested {
            request_id: "r3".into(),
        },
        &p,
        64_000,
    );
    assert_eq!(
        a,
        vec![SchedAction::ApplyNoop {
            request_id: "r3".into()
        }]
    );
}

/// A device that is behind gets a resync only while the backend is free.
#[test]
fn resync_waits_for_a_free_backend() {
    let p = policy();
    let (st, a) = step(SchedulerState::default(), SchedEvent::DeviceBehind, &p, 0);
    assert_eq!(a, vec![SchedAction::StartResync { epoch: 1 }]);
    // Busy: ignored (the delivery in flight carries the missing links anyway).
    let (st2, a) = step(st.clone(), SchedEvent::DeviceBehind, &p, 1);
    assert!(a.is_empty());
    assert_eq!(st2, st);
    // Its end reports nothing (no receipt for a resend) and frees the backend; it used no
    // generation, so the next compile gets epoch 1.
    let (st, a) = step(st, SchedEvent::PushFinished { epoch: 1 }, &p, 2);
    assert!(a.is_empty(), "{a:?}");
    assert_eq!(st.phase, Phase::Idle);
    assert_eq!(st.next_epoch, 1);
}

#[test]
fn concurrent_apply_requests_coalesce_without_dropping_ids_or_duplicating_failed_rebuilds() {
    let mut p = policy();
    p.manual_apply = true;

    // 1. Two concurrent `ApplyRequested` arriving during a `Resync` both receive `ApplyNoop`.
    let (st, _) = step(SchedulerState::default(), SchedEvent::DeviceBehind, &p, 0);
    let (st, a1) = step(
        st,
        SchedEvent::ApplyRequested {
            request_id: "req-a".into(),
        },
        &p,
        10,
    );
    assert!(a1.is_empty());
    let (st, a2) = step(
        st,
        SchedEvent::ApplyRequested {
            request_id: "req-b".into(),
        },
        &p,
        20,
    );
    assert!(a2.is_empty());
    let (st, done) = step(st, SchedEvent::PushFinished { epoch: 1 }, &p, 30);
    assert_eq!(
        done,
        vec![
            SchedAction::ApplyNoop {
                request_id: "req-a".into()
            },
            SchedAction::ApplyNoop {
                request_id: "req-b".into()
            },
        ]
    );
    assert_eq!(st.apply, None);

    // 2. A second `ApplyRequested` arriving mid-full-rebuild must NOT reset `full_started`
    //    and trigger a redundant immediate retry when the build fails.
    let (st, _) = step(
        st,
        SchedEvent::FsBatch {
            files: vec![entry("App/Info.plist", FileChangeKind::Modified)],
        },
        &p,
        100,
    );
    let (st, start) = step(
        st,
        SchedEvent::ApplyRequested {
            request_id: "full-a".into(),
        },
        &p,
        110,
    );
    assert!(matches!(
        start.as_slice(),
        [SchedAction::StartFullRebuild { epoch: 1, .. }]
    ));
    let (st, mid) = step(
        st,
        SchedEvent::ApplyRequested {
            request_id: "full-b".into(),
        },
        &p,
        120,
    );
    assert!(mid.is_empty());
    let (st, failed) = step(
        st,
        SchedEvent::FullRebuildFinished {
            epoch: 1,
            result: Err(OtaFailPhase::Build),
        },
        &p,
        130,
    );
    assert!(
        !failed
            .iter()
            .any(|a| matches!(a, SchedAction::StartFullRebuild { .. })),
        "concurrent ApplyRequested must not trigger redundant back-to-back rebuild: {failed:?}"
    );
    assert_eq!(st.phase, Phase::Idle);
    assert_eq!(st.apply, None);
}

#[test]
fn auto_mode_pauses_full_rebuild_retries_after_failure_until_next_edit() {
    let mut p = policy();
    p.manual_apply = false;
    p.max_auto_full_rebuilds = 3;
    p.full_rebuild_quiet_ms = 1_000;

    let (st, _) = step(
        SchedulerState::default(),
        SchedEvent::FsBatch {
            files: vec![entry("App/Info.plist", FileChangeKind::Modified)],
        },
        &p,
        0,
    );
    let (st, a) = step(st, SchedEvent::Tick { load_1m: Some(0.5) }, &p, 1_000);
    assert!(matches!(
        a.as_slice(),
        [SchedAction::StartFullRebuild { epoch: 1, .. }]
    ));
    assert_eq!(st.auto_full_rebuilds, 1);

    // Full rebuild fails -> reasons stay pending, but automatic mode must NOT immediately fire
    // retry #2 on the next 25ms tick while the broken tree is unchanged.
    let (st, _) = step(
        st,
        SchedEvent::FullRebuildFinished {
            epoch: 1,
            result: Err(OtaFailPhase::Build),
        },
        &p,
        1_100,
    );
    assert!(st.full_rebuild_wait_for_change);
    assert!(!st.full_rebuild_will_start(&p));
    let (st, tick_actions) = step(st, SchedEvent::Tick { load_1m: Some(0.5) }, &p, 5_000);
    assert!(
        tick_actions.is_empty(),
        "auto mode must not retry failed full rebuild without a new edit: {tick_actions:?}"
    );
    assert_eq!(st.auto_full_rebuilds, 1);

    // Once a new edit arrives and goes quiet, automatic full rebuild resumes.
    let (st, _) = step(
        st,
        SchedEvent::FsBatch {
            files: vec![entry("App/Info.plist", FileChangeKind::Modified)],
        },
        &p,
        6_000,
    );
    assert!(!st.full_rebuild_wait_for_change);
    let (st, retry) = step(st, SchedEvent::Tick { load_1m: Some(0.5) }, &p, 7_000);
    assert!(matches!(
        retry.as_slice(),
        [SchedAction::StartFullRebuild { epoch: 2, .. }]
    ));
    assert_eq!(st.auto_full_rebuilds, 2);
}

#[test]
fn compile_failure_retains_mixed_resource_and_surfaces_fallback_on_resource_only_failure() {
    let p = SchedulerPolicy {
        resource_hot_routing: true,
        ..policy()
    };
    let st = SchedulerState::default();
    let (st, _) = step(
        st,
        SchedEvent::FsBatch {
            files: vec![
                swift(0),
                entry("App/en.lproj/Localizable.strings", FileChangeKind::Modified),
            ],
        },
        &p,
        0,
    );
    let (st, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, 200);
    let SchedAction::StartCompile { epoch: ep1, .. } = a[0] else {
        panic!("expected StartCompile: {a:?}");
    };
    // Mixed batch fails compile -> resource file is retained in `dirty` (not silently dropped).
    let (st, _) = step(
        st,
        SchedEvent::CompileFinished {
            epoch: ep1,
            result: CompileResult::Failed,
        },
        &p,
        250,
    );
    assert!(
        st.dirty.contains_key("App/en.lproj/Localizable.strings"),
        "mixed-batch compile failure must preserve pending resource edit"
    );
    assert_eq!(st.phase, Phase::Debouncing);

    // Next debounce compiles the retained resource-only batch.
    let (st, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, 500);
    let SchedAction::StartCompile {
        epoch: ep2,
        ref batch,
        ..
    } = a[0]
    else {
        panic!("expected StartCompile for retained resource: {a:?}");
    };
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.files[0].rel_path, "App/en.lproj/Localizable.strings");

    // If the resource-only compile fails, fallback rebuild state is surfaced cleanly without
    // spinning an auto-rebuild loop.
    let (st, a) = step(
        st,
        SchedEvent::CompileFinished {
            epoch: ep2,
            result: CompileResult::Failed,
        },
        &p,
        550,
    );
    assert!(
        a.iter().any(|act| matches!(
            act,
            SchedAction::FullRebuildPending { reasons, .. }
                if reasons.iter().any(|r| r == "App/en.lproj/Localizable.strings")
        )),
        "resource-only compile failure must announce FullRebuildPending: {a:?}"
    );
    assert!(st.full_rebuild_wait_for_change);
    assert_eq!(st.phase, Phase::Idle);
}

#[test]
fn mixed_batch_resource_staging_failure_preserves_swift_edits_without_spin() {
    let p = SchedulerPolicy {
        resource_hot_routing: true,
        ..policy()
    };
    let st = SchedulerState::default();
    let (st, _) = step(
        st,
        SchedEvent::FsBatch {
            files: vec![
                swift(0),
                entry("App/en.lproj/Localizable.strings", FileChangeKind::Modified),
            ],
        },
        &p,
        0,
    );
    let (st, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, 200);
    let SchedAction::StartCompile { epoch: ep1, .. } = a[0] else {
        panic!("expected StartCompile: {a:?}");
    };
    // Mixed batch fails during resource staging BEFORE Swift compiled: Swift edit MUST stay in
    // `dirty` while the broken resource moves to `full_rebuild_pending` with wait_for_change.
    let (st, a) = step(
        st,
        SchedEvent::CompileFinished {
            epoch: ep1,
            result: CompileResult::ResourceFailed,
        },
        &p,
        250,
    );
    assert!(
        st.dirty.contains_key("Sources/V0.swift"),
        "resource staging failure in mixed batch must preserve Swift edits"
    );
    assert!(
        !st.dirty.contains_key("App/en.lproj/Localizable.strings"),
        "broken resource must not stay in dirty to spin-loop"
    );
    assert!(st
        .full_rebuild_pending
        .contains("App/en.lproj/Localizable.strings"));
    assert!(st.full_rebuild_wait_for_change);
    assert!(a
        .iter()
        .any(|act| matches!(act, SchedAction::FullRebuildPending { .. })));

    // Next debounce compiles ONLY the preserved Swift edit.
    let (_st, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, 500);
    let SchedAction::StartCompile { ref batch, .. } = a[0] else {
        panic!("expected StartCompile for preserved Swift edit: {a:?}");
    };
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.files[0].rel_path, "Sources/V0.swift");
}

#[test]
fn push_finished_retry_resources_requeues_resource_entries_for_debounce() {
    let p = SchedulerPolicy {
        resource_hot_routing: true,
        ..policy()
    };
    let st = SchedulerState::default();
    let (st, _) = step(
        st,
        SchedEvent::FsBatch {
            files: vec![entry(
                "App/en.lproj/Localizable.strings",
                FileChangeKind::Modified,
            )],
        },
        &p,
        0,
    );
    let (st, a) = step(st, SchedEvent::Tick { load_1m: None }, &p, 200);
    let SchedAction::StartCompile { epoch: ep1, .. } = a[0] else {
        panic!("expected StartCompile: {a:?}");
    };
    let (st, _) = step(
        st,
        SchedEvent::CompileFinished {
            epoch: ep1,
            result: CompileResult::Ready,
        },
        &p,
        210,
    );
    let (st, _) = step(
        st,
        SchedEvent::PushFinishedRetryResources {
            epoch: ep1,
            extra_files: Vec::new(),
        },
        &p,
        300,
    );
    assert!(st.dirty.contains_key("App/en.lproj/Localizable.strings"));
    assert_eq!(st.phase, Phase::Debouncing);
    // Debounce waits from 300ms (does not fire immediately at 350ms, fires at 500ms).
    let (st, early) = step(st, SchedEvent::Tick { load_1m: None }, &p, 350);
    assert!(
        early.is_empty(),
        "retry must respect debounce window: {early:?}"
    );
    let (_st, retry) = step(st, SchedEvent::Tick { load_1m: None }, &p, 500);
    assert!(matches!(
        retry.first(),
        Some(SchedAction::StartCompile { .. })
    ));
}
