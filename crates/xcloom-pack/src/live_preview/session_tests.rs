use super::*;
use crate::live_preview::events::{first_outcome_after, HotWaitOutcome};
use crate::live_preview::full_ota::OtaStateName;
use crate::live_preview::session_ipc::{
    read_events_from, read_state, request_apply, ApplyRequestFile,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const WAIT: Duration = Duration::from_secs(10);

fn uuid(n: u8) -> BaselineUuid {
    BaselineUuid::from_bytes([n; 16])
}

/// A manual millisecond clock shared between the test and the session.
#[derive(Clone, Default)]
struct Clock(Arc<AtomicU64>);

impl Clock {
    fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
    fn reader(&self) -> impl Fn() -> u64 + Send + 'static {
        let c = self.0.clone();
        move || c.load(Ordering::SeqCst)
    }
}

/// A `.dev` app as the host sees it: it loads a link only when it extends exactly what it has
/// and was built for its build, the way the device runtime does.
#[derive(Debug, Clone)]
struct Phone {
    baseline: BaselineUuid,
    applied: u64,
    epoch: u32,
    foreground: bool,
    loaded: Vec<u64>,
}

impl Phone {
    fn state(&self) -> DeviceState {
        DeviceState {
            schema_version: 1,
            install_id: "install-1".into(),
            process_epoch: format!("epoch-{}", self.epoch),
            baseline_uuid: self.baseline.clone(),
            applied_gen: self.applied,
            foreground: self.foreground,
            foreign_patches: false,
            bundle_build_id: None,
        }
    }
}

/// What the test scripts and observes.
#[derive(Default)]
struct World {
    phone: Option<Phone>,
    compiles: Vec<(u64, Vec<String>)>,
    /// Generations of every delivery, in send order.
    deliveries: Vec<Vec<u64>>,
    /// Deliveries to lose before they reach the phone.
    drop_next: u32,
    /// A generation the phone refuses to load.
    reject: Option<u64>,
    zero_rebind: bool,
    compile_error: bool,
    hold_until_canceled: bool,
    entered: Option<mpsc::Sender<()>>,
    rebuild: Option<FullRebuildOutcome>,
    applied_hooks: Vec<u64>,
    /// States to hand out from `poll_device` (hello, heartbeat).
    inbox: Vec<DeviceState>,
}

struct TestBackend {
    world: Arc<Mutex<World>>,
    baseline: BaselineUuid,
}

struct TestPatch(Vec<u8>, u64);

impl ChainPatch for TestPatch {
    fn bytes(&self) -> &[u8] {
        &self.0
    }
    fn sidecar(&self) -> serde_json::Value {
        serde_json::json!({ "gen": self.1 })
    }
}

impl LiveReloadBackend for TestBackend {
    type Patch = TestPatch;

    fn baseline(&mut self) -> Result<BaselineUuid> {
        Ok(self.baseline.clone())
    }

    fn compile(
        &mut self,
        generation: u64,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<TestPatch> {
        let (hold, entered, fail) = {
            let mut w = self.world.lock().unwrap();
            w.compiles.push((generation, batch.rel_paths()));
            (
                std::mem::take(&mut w.hold_until_canceled),
                w.entered.clone(),
                w.compile_error,
            )
        };
        if hold {
            if let Some(tx) = entered {
                let _ = tx.send(());
            }
            while !cancel.is_canceled() {
                std::thread::yield_now();
            }
        }
        if fail {
            return LiveCompileOutcome::Failed {
                compile_ms: 30,
                phase: ErrorPhase::Compile,
                error: "V.swift:1:5: error: cannot find 'x' in scope".into(),
                diagnostics: vec![CompilerDiagnostic {
                    severity: "error".into(),
                    file: Some("V.swift".into()),
                    line: Some(1),
                    column: Some(5),
                    message: "cannot find 'x' in scope".into(),
                    snippet: None,
                }],
            };
        }
        LiveCompileOutcome::Ready {
            compile_ms: 40,
            patch: TestPatch(format!("patch {generation}").into_bytes(), generation),
        }
    }

    fn deliver(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
        let mut w = self.world.lock().unwrap();
        w.deliveries
            .push(links.iter().map(|(m, _)| m.generation).collect());
        if w.drop_next > 0 {
            w.drop_next -= 1;
            return DeliveryReport {
                failure: Some((ErrorPhase::Timeout, "no answer from the device".into())),
                ..DeliveryReport::default()
            };
        }
        let reject = w.reject;
        let zero = w.zero_rebind;
        let Some(phone) = w.phone.as_mut() else {
            return DeliveryReport {
                failure: Some((ErrorPhase::Delivery, "no device paired".into())),
                ..DeliveryReport::default()
            };
        };
        let mut report = DeliveryReport {
            roundtrip_ms: 300,
            ..DeliveryReport::default()
        };
        for (meta, bytes) in links {
            assert_eq!(bytes, format!("patch {}", meta.generation).as_bytes());
            if meta.baseline_uuid != phone.baseline || meta.parent_gen != phone.applied {
                continue;
            }
            if reject == Some(meta.generation) {
                report.rejected = Some(LinkRejection {
                    generation: meta.generation,
                    phase: ErrorPhase::Dlopen,
                    error: "code signature invalid".into(),
                });
                break;
            }
            phone.applied = meta.generation;
            phone.loaded.push(meta.generation);
            report.acks.push(LinkAck {
                generation: meta.generation,
                rebound_swift: if zero { 0 } else { 2 },
                rebound_objc: 0,
            });
        }
        report.device = Some(phone.state());
        report
    }

    fn on_applied(&mut self, generation: u64, sidecar: &serde_json::Value) -> Result<()> {
        assert_eq!(sidecar["gen"], generation);
        self.world.lock().unwrap().applied_hooks.push(generation);
        Ok(())
    }

    fn supports_full_rebuild(&self) -> bool {
        self.world.lock().unwrap().rebuild.is_some()
    }

    fn full_rebuild(&mut self, _reasons: &[String]) -> FullRebuildOutcome {
        self.world
            .lock()
            .unwrap()
            .rebuild
            .clone()
            .expect("supports_full_rebuild")
    }

    fn poll_device(&mut self) -> Vec<DeviceState> {
        std::mem::take(&mut self.world.lock().unwrap().inbox)
    }
}

struct Harness {
    _tmp: TempDir,
    repo: PathBuf,
    session_dir: PathBuf,
    world: Arc<Mutex<World>>,
    clock: Clock,
    session: LivePreviewSession<TestBackend>,
    events: Vec<LiveEvent>,
}

fn phone(baseline: u8) -> Phone {
    Phone {
        baseline: uuid(baseline),
        applied: 0,
        epoch: 1,
        foreground: true,
        loaded: Vec::new(),
    }
}

fn config(repo: &Path) -> LivePreviewConfig {
    LivePreviewConfig::new(
        repo,
        "iPhone 16",
        "wss://relay.xcloom.dev/room/42",
        "com.acme.app.dev",
    )
}

fn start(world: World, manual: bool, tmp: TempDir) -> Harness {
    let repo = tmp.path().join("repo");
    let session_dir = tmp.path().join("work").join("live-session");
    let world = Arc::new(Mutex::new(world));
    let clock = Clock::default();
    let mut cfg = config(&repo);
    cfg.manual_apply = manual;
    let session = LivePreviewSession::new(
        cfg,
        TestBackend {
            world: world.clone(),
            baseline: uuid(1),
        },
        LiveSessionPaths::in_dir(session_dir.clone()),
    )
    .unwrap()
    .with_clock(clock.reader())
    .with_load_probe(|| Some(0.0))
    .with_sync_policy(SyncPolicy {
        max_delivery_attempts: 3,
        retry_base_ms: 100,
        retry_max_ms: 400,
        ..SyncPolicy::default()
    })
    .with_install_timeout_ms(60_000);
    Harness {
        _tmp: tmp,
        repo,
        session_dir,
        world,
        clock,
        session,
        events: Vec::new(),
    }
}

fn harness(world: World) -> Harness {
    harness_with(world, false, &[("V.swift", "struct V { let a = 0 }\n")])
}

fn harness_with(world: World, manual: bool, files: &[(&str, &str)]) -> Harness {
    let tmp = TempDir::new().unwrap();
    for (rel, body) in files {
        let p = tmp.path().join("repo").join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    start(world, manual, tmp)
}

impl Harness {
    fn write(&self, rel: &str, body: &str) {
        fs::write(self.repo.join(rel), body).unwrap();
    }

    fn pump_at(&mut self, now: u64) {
        self.clock.set(now);
        let out = self.session.pump(WAIT).unwrap();
        self.events.extend(out.events);
    }

    /// Pump at `now` until `pred` holds over the events so far.
    fn pump_until(&mut self, now: u64, pred: impl Fn(&[LiveEvent]) -> bool) {
        for _ in 0..60 {
            self.pump_at(now);
            if pred(&self.events) {
                return;
            }
        }
        panic!(
            "condition never held; phase {:?}; events {:#?}; deliveries {:?}; chain {:?}",
            self.session.scheduler_state().phase,
            self.names(),
            self.world.lock().unwrap().deliveries,
            self.session.desired_chain().unwrap().links,
        );
    }

    fn names(&self) -> Vec<String> {
        self.events
            .iter()
            .map(|e| {
                serde_json::to_value(&e.kind).unwrap()["event"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    fn outcome_after(&self, generation: u64) -> Option<(u64, HotWaitOutcome)> {
        first_outcome_after(&self.events, generation)
    }
}

fn has_outcome(generation: u64, want: HotWaitOutcome) -> impl Fn(&[LiveEvent]) -> bool {
    move |evs| {
        evs.iter()
            .filter_map(|e| crate::live_preview::terminal_outcome(&e.kind))
            .any(|o| o == (generation, want))
    }
}

#[test]
fn an_edit_is_applied_only_when_the_device_reports_it_and_everything_is_logged() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_until(200, has_outcome(1, HotWaitOutcome::Applied));
    assert_eq!(
        &h.names()[..4],
        [
            "session_ready",
            "change_detected",
            "compiling",
            "device_state"
        ]
    );
    let applied = h.events.iter().find_map(|e| match &e.kind {
        LiveEventKind::Applied {
            generation,
            rebound_swift,
            compile_ms,
            baseline_uuid,
            ..
        } => Some((
            *generation,
            *rebound_swift,
            *compile_ms,
            baseline_uuid.clone(),
        )),
        _ => None,
    });
    assert_eq!(applied, Some((1, 2, 40, uuid(1))));
    assert!(h.events.iter().any(|e| matches!(
        e.kind,
        LiveEventKind::Applied {
            roundtrip_ms: 300,
            ..
        }
    )));
    assert_eq!(h.world.lock().unwrap().applied_hooks, vec![1]);
    assert_eq!(h.session.stats().applied, 1);

    // The same lines are in events.ndjson, and state.json points past them.
    let paths = LiveSessionPaths::in_dir(h.session_dir.clone());
    let (logged, end) = read_events_from(&paths.events, 0).unwrap();
    assert_eq!(logged, h.events);
    let st = read_state(&paths).unwrap();
    assert_eq!(st.latest_gen, 1);
    assert_eq!(st.events_offset, end);
    assert_eq!(st.reported_device_state.unwrap().applied_gen, 1);
}

#[test]
fn a_compile_error_is_reported_with_diagnostics_and_nothing_is_sent() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        compile_error: true,
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = x }\n");
    h.pump_at(0);
    h.pump_until(200, has_outcome(1, HotWaitOutcome::CompileFailed));
    let diags = h.events.iter().find_map(|e| match &e.kind {
        LiveEventKind::CompileFailed { diagnostics, .. } => Some(diagnostics.clone()),
        _ => None,
    });
    assert_eq!(diags.unwrap()[0].line, Some(1));
    assert!(h.world.lock().unwrap().deliveries.is_empty());
    assert!(h.session.desired_chain().unwrap().links.is_empty());
    assert_eq!(h.session.stats().consecutive_failures, 1);
}

/// A lost envelope leaves the device behind; the host notices from the device's own report and
/// resends, backing off, and reports a delivery failure after the bounded number of tries.
#[test]
fn lost_deliveries_are_resent_until_the_bound_then_reported() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        drop_next: 1,
        ..World::default()
    });
    // The phone says hello at gen 0.
    h.world.lock().unwrap().inbox.push(phone(1).state());
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_at(200);
    // The first send was dropped; the retry after the back-off (100 ms) brings it.
    let mut now = 200;
    while !has_outcome(1, HotWaitOutcome::Applied)(&h.events) {
        now += 50;
        h.pump_at(now);
        assert!(now < 2_000, "{:?}", h.names());
    }
    assert_eq!(h.world.lock().unwrap().deliveries, vec![vec![1], vec![1]]);

    // Now every send is lost: three tries, then one apply_failed(timeout) for the patch.
    h.world.lock().unwrap().drop_next = 99;
    h.write("V.swift", "struct V { let a = 2 }\n");
    h.pump_at(2_000);
    now = 2_200;
    while h.outcome_after(1).is_none() {
        h.pump_at(now);
        now += 50;
        assert!(now < 10_000, "{:?}", h.names());
    }
    assert!(matches!(
        h.events.iter().rev().find_map(|e| match &e.kind {
            LiveEventKind::ApplyFailed {
                generation, phase, ..
            } => Some((*generation, *phase)),
            _ => None,
        }),
        Some((2, ErrorPhase::Timeout))
    ));
    assert_eq!(h.world.lock().unwrap().deliveries.len(), 2 + 3);
    // Bounded: no more sends while nothing changes.
    for t in 0..20 {
        h.pump_at(now + t * 500);
    }
    assert_eq!(h.world.lock().unwrap().deliveries.len(), 5);
}

/// The app was killed and relaunched without its patches: the host sees `applied_gen` 0 in its
/// hello and resends the whole chain, in order.
#[test]
fn a_device_that_lost_its_chain_gets_every_link_again_in_order() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        ..World::default()
    });
    for (i, t) in [(1u64, 0u64), (2, 1_000), (3, 2_000)] {
        h.write("V.swift", &format!("struct V {{ let a = {i} }}\n"));
        h.pump_at(t);
        h.pump_until(t + 200, has_outcome(i, HotWaitOutcome::Applied));
    }
    {
        let mut w = h.world.lock().unwrap();
        let p = w.phone.as_mut().unwrap();
        p.applied = 0;
        p.epoch += 1;
        let hello = p.state();
        w.inbox.push(hello);
    }
    for t in 0..10 {
        h.pump_at(5_000 + t * 10);
    }
    let w = h.world.lock().unwrap();
    assert_eq!(w.deliveries.last().unwrap(), &vec![1, 2, 3]);
    assert_eq!(w.phone.as_ref().unwrap().applied, 3);
    // Already handled: the hooks ran once per generation.
    assert_eq!(w.applied_hooks, vec![1, 2, 3]);
}

/// A patch the phone refuses leaves the chain with everything built on it; the next patch
/// extends what the phone has.
#[test]
fn a_refused_patch_is_reported_and_the_next_one_extends_the_device() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_until(200, has_outcome(1, HotWaitOutcome::Applied));
    h.world.lock().unwrap().reject = Some(2);
    h.write("V.swift", "struct V { let a = 2 }\n");
    h.pump_at(1_000);
    h.pump_until(1_200, has_outcome(2, HotWaitOutcome::Error));
    assert_eq!(h.session.desired_chain().unwrap().latest_gen(), 1);
    h.write("V.swift", "struct V { let a = 3 }\n");
    h.pump_at(2_000);
    h.pump_until(2_200, has_outcome(3, HotWaitOutcome::Applied));
    let chain = h.session.desired_chain().unwrap();
    assert_eq!(
        chain
            .links
            .iter()
            .map(|l| (l.generation, l.parent_gen))
            .collect::<Vec<_>>(),
        vec![(1, 0), (3, 1)]
    );
}

#[test]
fn zero_rebound_symbols_is_a_failure_not_a_success() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        zero_rebind: true,
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_until(200, has_outcome(1, HotWaitOutcome::Error));
    assert!(h.events.iter().any(|e| matches!(
        e.kind,
        LiveEventKind::ApplyFailed {
            phase: ErrorPhase::Rebind,
            ..
        }
    )));
    assert_eq!(h.session.stats().applied, 0);
}

/// A full rebuild is a success only once the phone reports the new build; patches after the
/// publish start a new chain that reaches the phone when it installs.
#[test]
fn a_full_rebuild_is_done_when_the_phone_runs_the_new_build() {
    let mut h = harness_with(
        World {
            phone: Some(phone(1)),
            rebuild: Some(FullRebuildOutcome::Published {
                new_baseline_uuid: uuid(2),
                new_bundle_build_id: None,
                manifest_url: "https://example.invalid/m.plist".into(),
                prompt: Ok(()),
            }),
            ..World::default()
        },
        false,
        &[("V.swift", "struct V {}\n"), ("Info.plist", "<plist/>\n")],
    );
    h.world.lock().unwrap().inbox.push(phone(1).state());
    h.write("Info.plist", "<plist>2</plist>\n");
    h.pump_at(0);
    assert!(h.names().contains(&"needs_full_ota".to_string()));
    // Quiet period, then the rebuild runs and is published and prompted, not installed.
    h.pump_until(3_100, |evs| {
        evs.iter().any(
            |e| matches!(&e.kind, LiveEventKind::OtaState(u) if u.state == OtaStateName::Prompted),
        )
    });
    assert!(!h.names().contains(&"applied".to_string()));
    assert_eq!(h.session.stats().full_installs, 0);
    assert_eq!(h.session.desired_chain().unwrap().baseline_uuid, uuid(2));

    // An edit now is built for the new build: the old one cannot load it.
    h.write("V.swift", "struct V { let b = 1 }\n");
    h.pump_at(4_000);
    let edit_gen = h.session.desired_chain().unwrap().latest_gen().max(1);
    h.pump_until(4_200, |evs| {
        evs.iter().any(|e| {
            matches!(
                &e.kind,
                LiveEventKind::NeedsFullOta {
                    generation: Some(_),
                    ..
                }
            )
        })
    });

    // The phone installs and reconnects on the new build: installed, then the chain follows.
    {
        let mut w = h.world.lock().unwrap();
        *w.phone.as_mut().unwrap() = phone(2);
        w.inbox.push(phone(2).state());
    }
    h.pump_until(5_000, |evs| {
        evs.iter().any(
            |e| matches!(&e.kind, LiveEventKind::OtaState(u) if u.state == OtaStateName::Installed),
        )
    });
    assert_eq!(h.session.stats().full_installs, 1);
    for t in 0..10 {
        h.pump_at(5_100 + t * 10);
    }
    let w = h.world.lock().unwrap();
    assert!(
        w.phone.as_ref().unwrap().applied >= edit_gen,
        "{:?}",
        w.deliveries
    );
}

#[test]
fn a_rebuild_that_fails_is_reported_and_its_reason_stays_pending() {
    let mut h = harness_with(
        World {
            phone: Some(phone(1)),
            rebuild: Some(FullRebuildOutcome::Failed {
                phase: OtaFailPhase::Build,
                reason: "xcodebuild failed".into(),
            }),
            ..World::default()
        },
        false,
        &[("V.swift", "struct V {}\n"), ("Info.plist", "<plist/>\n")],
    );
    h.write("Info.plist", "<plist>2</plist>\n");
    h.pump_at(0);
    // A failed automatic rebuild pauses until the next edit rather than burning all automatic
    // retries immediately on the same broken source tree.
    for t in 0..10 {
        h.pump_at(3_100 + t * 100);
    }
    let count_failed = |evs: &[LiveEvent]| {
        evs.iter()
            .filter(
                |e| matches!(&e.kind, LiveEventKind::OtaState(u) if u.state == OtaStateName::Failed),
            )
            .count()
    };
    assert_eq!(count_failed(&h.events), 1, "{:?}", h.names());
    assert!(h
        .session
        .scheduler_state()
        .full_rebuild_pending
        .contains("Info.plist"));
    assert!(!h.session.full_rebuild_will_start());

    // Subsequent edits resume automatic retries up to `max_auto_full_rebuilds` (3), after which
    // further edits stop auto-rebuilding while keeping the reason pending.
    for (idx, base_ms) in [(3, 5_000u64), (4, 10_000), (5, 15_000)] {
        h.write("Info.plist", &format!("<plist>{idx}</plist>\n"));
        h.pump_at(base_ms);
        for t in 0..10 {
            h.pump_at(base_ms + 3_100 + t * 100);
        }
    }
    assert_eq!(count_failed(&h.events), 3, "{:?}", h.names());
    assert!(h
        .session
        .scheduler_state()
        .full_rebuild_pending
        .contains("Info.plist"));
    assert!(matches!(
        h.events.iter().rev().find_map(|e| match &e.kind {
            LiveEventKind::NeedsFullOta {
                auto_rebuilding, ..
            } => Some(*auto_rebuilding),
            _ => None,
        }),
        Some(false)
    ));
    assert!(!h.session.full_rebuild_will_start());
}

#[test]
fn manual_apply_waits_for_the_trigger_file() {
    let mut h = harness_with(
        World {
            phone: Some(phone(1)),
            ..World::default()
        },
        true,
        &[("A.swift", "struct A {}\n"), ("B.swift", "struct B {}\n")],
    );
    h.write("A.swift", "struct A { let x = 1 }\n");
    h.write("B.swift", "struct B { let y = 1 }\n");
    for t in [0, 500, 5_000, 30_000] {
        h.pump_at(t);
    }
    assert!(h.world.lock().unwrap().compiles.is_empty());
    let paths = LiveSessionPaths::in_dir(h.session_dir.clone());
    request_apply(
        &paths,
        &ApplyRequestFile {
            request_id: "r1".into(),
            requested_at_ms: 0,
        },
    )
    .unwrap();
    h.pump_until(30_100, has_outcome(1, HotWaitOutcome::Applied));
    let compiles = h.world.lock().unwrap().compiles.clone();
    assert_eq!(compiles.len(), 1);
    assert_eq!(compiles[0].1.len(), 2, "both files in one patch");
    assert!(h.events.iter().any(|e| matches!(
        &e.kind,
        LiveEventKind::Compiling { request_id: Some(r), .. } if r == "r1"
    )));
    // Nothing left: the next request says so.
    request_apply(
        &paths,
        &ApplyRequestFile {
            request_id: "r2".into(),
            requested_at_ms: 0,
        },
    )
    .unwrap();
    h.pump_until(30_200, |evs| {
        evs.iter().any(
            |e| matches!(&e.kind, LiveEventKind::ApplyNoop { request_id } if request_id == "r2"),
        )
    });
}

/// Generations and the chain survive the session: a new session on the same work dir resumes
/// the chain and never reuses a generation; a second session on the same dir is refused.
#[test]
fn the_chain_and_generations_outlive_a_session_and_one_session_owns_the_dir() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_until(200, has_outcome(1, HotWaitOutcome::Applied));
    let paths = LiveSessionPaths::in_dir(h.session_dir.clone());
    let second = LivePreviewSession::new(
        config(&h.repo),
        TestBackend {
            world: h.world.clone(),
            baseline: uuid(1),
        },
        paths.clone(),
    );
    assert!(second.unwrap_err().to_string().contains("another"));
    h.session.shutdown(WAIT).unwrap();
    h.session.finish(false, None).unwrap();
    let Harness {
        _tmp,
        repo,
        world,
        session,
        clock,
        ..
    } = h;
    drop(session);
    let mut again = LivePreviewSession::new(
        config(&repo),
        TestBackend {
            world: world.clone(),
            baseline: uuid(1),
        },
        paths.clone(),
    )
    .unwrap()
    .with_clock(clock.reader())
    .with_load_probe(|| Some(0.0));
    assert_eq!(again.desired_chain().unwrap().latest_gen(), 1);
    fs::write(repo.join("V.swift"), "struct V { let a = 2 }\n").unwrap();
    let mut events = Vec::new();
    for t in 0..200 {
        clock.set(10_000 + t * 50);
        events.extend(again.pump(WAIT).unwrap().events);
        if first_outcome_after(&events, 1).is_some() {
            break;
        }
    }
    assert_eq!(
        first_outcome_after(&events, 1),
        Some((2, HotWaitOutcome::Applied))
    );
    drop(again);
    let (logged, _) = read_events_from(&paths.events, 0).unwrap();
    assert!(logged
        .iter()
        .any(|e| matches!(e.kind, LiveEventKind::Summary(_))));
}

#[test]
fn an_edit_during_a_compile_cancels_it_and_only_the_newer_patch_is_sent() {
    let (tx, rx) = mpsc::channel();
    let mut h = harness(World {
        phone: Some(phone(1)),
        hold_until_canceled: true,
        entered: Some(tx),
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_at(200);
    rx.recv_timeout(WAIT).expect("first compile started");
    h.write("V.swift", "struct V { let a = 2 }\n");
    h.pump_at(250);
    h.pump_until(260, |_| true);
    h.pump_at(600);
    h.pump_until(700, has_outcome(2, HotWaitOutcome::Applied));
    let w = h.world.lock().unwrap();
    assert_eq!(
        w.deliveries,
        vec![vec![2]],
        "the canceled #1 was never sent"
    );
    assert_eq!(h.session.stats().total_cancels, 1);
    // #2 extends what the phone has (nothing): #1 never joined the chain.
    assert_eq!(h.session.desired_chain().unwrap().links[0].parent_gen, 0);
}

#[test]
fn shutdown_cancels_a_running_compile_and_gets_the_backend_back() {
    let (tx, rx) = mpsc::channel();
    let mut h = harness(World {
        hold_until_canceled: true,
        entered: Some(tx),
        ..World::default()
    });
    h.write("V.swift", "struct V { let a = 1 }\n");
    h.pump_at(0);
    h.pump_at(500);
    rx.recv_timeout(WAIT).unwrap();
    assert!(h.session.shutdown(WAIT).unwrap().events.is_empty());
    assert!(h.session.backend().is_some());
    assert_eq!(h.session.scheduler_state().phase, Phase::Stopped);
    h.write("V.swift", "struct V { let a = 2 }\n");
    h.pump_at(5_000);
    assert_eq!(h.world.lock().unwrap().compiles.len(), 1);
}

/// Twenty saves 40 ms apart (inside the 120 ms debounce) compile once, after the last save.
#[test]
fn twenty_rapid_saves_compile_once() {
    let mut h = harness(World {
        phone: Some(phone(1)),
        ..World::default()
    });
    for i in 0..20u64 {
        h.write("V.swift", &format!("struct V {{ let a = {i} }}\n"));
        h.pump_at(i * 40);
    }
    h.pump_until(19 * 40 + 200, |evs| first_outcome_after(evs, 0).is_some());
    assert_eq!(h.world.lock().unwrap().compiles.len(), 1);
}

/// SwiftPM manifests, plists and asset catalogs never reach the Swift compiler: they wait for a
/// full rebuild, and without one the session says how to get it.
#[test]
fn manifests_and_resources_need_a_rebuild_instead_of_a_compile() {
    let mut h = harness_with(
        World::default(),
        false,
        &[
            ("V.swift", "struct V {}\n"),
            ("Package.swift", "// swift-tools-version:5.9\n"),
            ("App/Assets.xcassets/Logo.imageset/Contents.json", "{}\n"),
        ],
    );
    h.write("Package.swift", "// swift-tools-version:6.0\n");
    h.write(
        "App/Assets.xcassets/Logo.imageset/Contents.json",
        "{\"a\":1}\n",
    );
    h.pump_at(0);
    for t in [200, 4_000, 20_000] {
        h.pump_at(t);
    }
    assert!(h.world.lock().unwrap().compiles.is_empty());
    let reasons = h.events.iter().rev().find_map(|e| match &e.kind {
        LiveEventKind::NeedsFullOta {
            reasons,
            auto_rebuilding: false,
            generation: None,
        } => Some(reasons.clone()),
        _ => None,
    });
    assert_eq!(
        reasons.unwrap(),
        vec![
            "App/Assets.xcassets/Logo.imageset/Contents.json".to_string(),
            "Package.swift".to_string()
        ]
    );
}

/// No direct-engine hot index (an `xcodebuild` build): the session still runs and says, for each
/// edit, why it cannot hot-patch, instead of refusing to start.
#[test]
fn a_session_without_a_known_build_runs_and_reports_why_it_cannot_patch() {
    struct NoBuild(TestBackend);
    impl LiveReloadBackend for NoBuild {
        type Patch = TestPatch;
        fn baseline(&mut self) -> Result<BaselineUuid> {
            anyhow::bail!("no hot-index.json in the work dir")
        }
        fn compile(
            &mut self,
            generation: u64,
            batch: &ChangedFilesBatch,
            cancel: &CancelToken,
        ) -> LiveCompileOutcome<TestPatch> {
            self.0.compile(generation, batch, cancel)
        }
        fn deliver(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
            self.0.deliver(links)
        }
    }
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("V.swift"), "struct V {}\n").unwrap();
    let world = Arc::new(Mutex::new(World {
        phone: Some(phone(1)),
        ..World::default()
    }));
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(
        config(&repo),
        NoBuild(TestBackend {
            world: world.clone(),
            baseline: uuid(1),
        }),
        LiveSessionPaths::in_dir(tmp.path().join("live-session")),
    )
    .unwrap()
    .with_clock(clock.reader())
    .with_load_probe(|| Some(0.0));
    assert!(session.desired_chain().is_none());
    fs::write(repo.join("V.swift"), "struct V { let a = 1 }\n").unwrap();
    let mut events = Vec::new();
    for t in [0, 200, 250, 300] {
        clock.set(t);
        events.extend(session.pump(WAIT).unwrap().events);
    }
    let failed = events.iter().find_map(|e| match &e.kind {
        LiveEventKind::CompileFailed { error, .. } => Some(error.clone()),
        _ => None,
    });
    assert!(
        failed
            .as_deref()
            .is_some_and(|e| e.contains("no hot-index.json")),
        "{failed:?}"
    );
    assert!(world.lock().unwrap().deliveries.is_empty());
}

/// Main-thread timeout rejections keep the link in the desired chain for retry and surface
/// `ErrorPhase::Timeout` + the timeout reason when attempts exhaust.
#[test]
fn timeout_rejections_retain_chain_link_and_report_timeout_phase_on_exhaustion() {
    struct AlwaysTimeout(TestBackend);
    impl LiveReloadBackend for AlwaysTimeout {
        type Patch = TestPatch;
        fn baseline(&mut self) -> Result<BaselineUuid> {
            self.0.baseline()
        }
        fn compile(
            &mut self,
            generation: u64,
            batch: &ChangedFilesBatch,
            cancel: &CancelToken,
        ) -> LiveCompileOutcome<TestPatch> {
            self.0.compile(generation, batch, cancel)
        }
        fn deliver(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
            let mut w = self.0.world.lock().unwrap();
            w.deliveries
                .push(links.iter().map(|(m, _)| m.generation).collect());
            let device = w.phone.as_ref().map(Phone::state);
            let generation = links.first().map(|(m, _)| m.generation).unwrap_or(1);
            DeliveryReport {
                acks: Vec::new(),
                device,
                rejected: Some(LinkRejection {
                    generation,
                    phase: ErrorPhase::Timeout,
                    error: "main_thread_rebind_timeout".into(),
                }),
                failure: None,
                roundtrip_ms: 5_000,
            }
        }
        fn poll_device(&mut self) -> Vec<DeviceState> {
            self.0.poll_device()
        }
    }

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("V.swift"), "struct V {}\n").unwrap();
    let world = Arc::new(Mutex::new(World {
        phone: Some(phone(1)),
        inbox: vec![phone(1).state()],
        ..World::default()
    }));
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(
        config(&repo),
        AlwaysTimeout(TestBackend {
            world: world.clone(),
            baseline: uuid(1),
        }),
        LiveSessionPaths::in_dir(tmp.path().join("live-session")),
    )
    .unwrap()
    .with_clock(clock.reader())
    .with_load_probe(|| Some(0.0))
    .with_sync_policy(SyncPolicy {
        max_delivery_attempts: 3,
        retry_base_ms: 100,
        retry_max_ms: 400,
        ..SyncPolicy::default()
    });

    fs::write(repo.join("V.swift"), "struct V { let a = 1 }\n").unwrap();
    let mut events = Vec::new();
    clock.set(0);
    events.extend(session.pump(WAIT).unwrap().events);
    let mut now = 200u64;
    while !events
        .iter()
        .any(|e| matches!(e.kind, LiveEventKind::ApplyFailed { generation: 1, .. }))
    {
        clock.set(now);
        events.extend(session.pump(WAIT).unwrap().events);
        now += 100;
        assert!(now < 20_000, "timeout retries never exhausted: {events:?}");
    }
    assert_eq!(
        world.lock().unwrap().deliveries.len(),
        3,
        "timeout must retain chain link for full retry budget"
    );
    let failed = events.iter().find_map(|e| match &e.kind {
        LiveEventKind::ApplyFailed {
            generation: 1,
            phase,
            error,
        } => Some((*phase, error.clone())),
        _ => None,
    });
    let (phase, error) = failed.expect("expected ApplyFailed after retry exhaustion");
    assert_eq!(phase, ErrorPhase::Timeout);
    assert!(
        error.contains("main_thread_rebind_timeout"),
        "expected timeout detail, got: {error}"
    );
}

/// A crash the caller saved reaches `events.ndjson` as `device_crash` and stays in `state.json`
/// as `last_crash`.
#[test]
fn a_recorded_crash_is_logged_and_kept_in_the_session_state() {
    let mut h = harness(World::default());
    let crash = session_ipc::LastCrash {
        crash_id: "E-1".into(),
        verdict: "crashed".into(),
        top_frame: Some("V.body.getter (V.swift:3)".into()),
        top_frame_patch_gen: Some(2),
        applied_gen: 2,
        json_path: "/a/crashes/E-1.json".into(),
        summary: "crash: SIGSEGV in patch 2".into(),
        at_ms: 7,
    };
    let ev = h.session.record_crash(crash.clone()).unwrap();
    assert!(matches!(
        &ev.kind,
        LiveEventKind::DeviceCrash { crash_id, top_frame_patch_gen: Some(2), .. } if crash_id == "E-1"
    ));
    let paths = LiveSessionPaths::in_dir(h.session_dir.clone());
    let (logged, _) = session_ipc::read_events_from(&paths.events, 0).unwrap();
    assert_eq!(logged.last(), Some(&ev));
    assert_eq!(
        session_ipc::read_state(&paths).unwrap().last_crash,
        Some(crash)
    );
}
