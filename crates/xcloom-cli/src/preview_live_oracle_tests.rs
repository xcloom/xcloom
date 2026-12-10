//! T1: a `preview --live` session compiling real hot patches with `swift-frontend`.

use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use xcloom_core::config::ApplePlatform;
use xcloom_core::edge_tunnel::patch_chain::DeviceState;
use xcloom_direct::{build_macos_direct, MacosDirectBuildOptions};

/// What the test observes: compiles, cancels, and the source of each compiled generation.
#[derive(Default)]
struct Observed {
    compiles: AtomicUsize,
    canceled: AtomicUsize,
    /// Source text each generation was compiled from.
    sources: Mutex<BTreeMap<u64, String>>,
    /// Generations the phone loaded, in order.
    loaded: Mutex<Vec<u64>>,
}

/// Real `build_direct_hot_dylib` compiles; a phone that loads every link extending what it has.
struct RealCompileBackend {
    work_dir: PathBuf,
    baseline: BaselineUuid,
    applied_gen: u64,
    seen: Arc<Observed>,
}

struct RealPatch(Vec<u8>);

impl ChainPatch for RealPatch {
    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl LiveReloadBackend for RealCompileBackend {
    type Patch = RealPatch;

    fn baseline(&mut self) -> Result<BaselineUuid> {
        Ok(self.baseline.clone())
    }

    fn compile(
        &mut self,
        generation: u64,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<RealPatch> {
        self.seen.compiles.fetch_add(1, Ordering::SeqCst);
        let source = fs::read_to_string(&batch.files[0].abs_path).unwrap_or_default();
        let t0 = Instant::now();
        let res = build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                cancel: Some(cancel.clone()),
                nice: LIVE_COMPILE_NICE,
                defer_index_additions: false,
                keep_objects: false,
            },
            work_dir: self.work_dir.clone(),
            file_path: batch.files[0].abs_path.clone(),
            scheme_or_target: None,
            platform: Some("ios-simulator".into()),
            out_dylib: None,
            developer_dir: None,
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
        });
        let compile_ms = t0.elapsed().as_millis() as u64;
        match res {
            Ok(r) => {
                let bytes = fs::read(&r.dylib_path).expect("reading the compiled patch");
                self.seen.sources.lock().unwrap().insert(generation, source);
                LiveCompileOutcome::Ready {
                    compile_ms,
                    patch: RealPatch(bytes),
                }
            }
            Err(err) if Canceled::find(&err).is_some() => {
                self.seen.canceled.fetch_add(1, Ordering::SeqCst);
                LiveCompileOutcome::Canceled
            }
            Err(err) => LiveCompileOutcome::Failed {
                compile_ms,
                phase: ErrorPhase::Compile,
                error: format!("{err:#}"),
                diagnostics: Vec::new(),
            },
        }
    }

    fn deliver(&mut self, links: &[(PatchChainMeta, Vec<u8>)]) -> DeliveryReport {
        let mut report = DeliveryReport {
            roundtrip_ms: 1,
            ..DeliveryReport::default()
        };
        for (meta, _) in links {
            if meta.baseline_uuid != self.baseline || meta.parent_gen != self.applied_gen {
                continue;
            }
            self.applied_gen = meta.generation;
            self.seen.loaded.lock().unwrap().push(meta.generation);
            report.acks.push(LinkAck {
                generation: meta.generation,
                rebound_swift: 1,
                rebound_objc: 0,
                ..LinkAck::default()
            });
        }
        report.device = Some(DeviceState {
            schema_version: 1,
            install_id: "install-t1".into(),
            process_epoch: "epoch-t1".into(),
            baseline_uuid: self.baseline.clone(),
            applied_gen: self.applied_gen,
            foreground: true,
            foreign_patches: false,
            bundle_build_id: None,
        });
        report
    }
}

fn pids_mentioning(needle: &Path) -> Vec<String> {
    let out = std::process::Command::new("/usr/bin/pgrep")
        .arg("-f")
        .arg(needle)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

/// Pump until `until`, collecting events (the session returns early on each file event).
fn pump_for(
    session: &mut LivePreviewSession<RealCompileBackend>,
    until: Instant,
    events: &mut Vec<LiveEvent>,
) {
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        events.extend(session.pump(left).unwrap().events);
    }
}

fn applied_gens(events: &[LiveEvent]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|e| match e.kind {
            LiveEventKind::Applied { generation, .. } => Some(generation),
            _ => None,
        })
        .collect()
}

/// Twenty saves 150 ms apart while real hot patches compile: a compile that is overtaken is
/// killed with its process group, the debounce backs off, and the device gets the patch built
/// from the last save; nothing that mentions the test dir keeps running.
#[test]
fn twenty_saves_during_real_compiles_cancel_back_off_and_apply_the_last_one() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("LiveT1App");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    let src = |n: usize| {
        format!(
            "import Darwin\n\npublic func liveValue() -> Int32 {{\n    Int32(getpid() & 0x7f) + {n}\n}}\n\n@main\nstruct LiveT1Main {{\n    static func main() {{ _ = liveValue() }}\n}}\n"
        )
    };
    fs::write(repo.join("Sources/App.swift"), src(0)).unwrap();
    fs::write(
        repo.join("project.yml"),
        "name: LiveT1App\ntargets:\n  LiveT1App:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources:\n      - Sources\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.livet1\n        SWIFT_VERSION: \"5.0\"\n",
    )
    .unwrap();
    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    build_macos_direct(&opts).expect("initial direct build");

    // The installed build the phone runs, as a direct build's hot index names it.
    let baseline_dir = td.path().join("baseline");
    let baseline =
        hot_index_baseline_uuid(&super::tests::fake_hot_work_dir(&baseline_dir, [0x71; 16]))
            .unwrap();
    let seen = Arc::new(Observed::default());
    let backend = RealCompileBackend {
        work_dir,
        baseline,
        applied_gen: 0,
        seen: seen.clone(),
    };
    let cfg = LivePreviewConfig::new(
        &repo,
        "T1",
        "https://preview.example.com",
        "io.xcloom.livet1",
    );
    // The polling watcher sees each save on the next pump. FSEvents delivery on a busy host
    // lagged the saves by more than 14 s, so this test would not exercise preemption at all.
    let mut session = LivePreviewSession::new(
        cfg,
        backend,
        LiveSessionPaths::in_dir(td.path().join("live-session")),
    )
    .unwrap()
    .with_load_probe(|| Some(0.0));

    let started = Instant::now();
    let mut events = Vec::new();
    for n in 1..=20 {
        fs::write(repo.join("Sources/App.swift"), src(n)).unwrap();
        pump_for(
            &mut session,
            Instant::now() + Duration::from_millis(150),
            &mut events,
        );
    }
    let last_save = Instant::now();
    let settled = |events: &[LiveEvent], session: &LivePreviewSession<RealCompileBackend>| {
        let newest = events
            .iter()
            .filter_map(|e| xcloom_pack::live_preview::terminal_outcome(&e.kind))
            .map(|(g, _)| g)
            .max();
        let compiling = events
            .iter()
            .filter_map(|e| match e.kind {
                LiveEventKind::Compiling { generation, .. } => Some(generation),
                _ => None,
            })
            .max();
        newest.is_some()
            && newest >= compiling
            && session.scheduler_state().phase == xcloom_pack::live_preview::scheduler::Phase::Idle
            && session.scheduler_state().dirty.is_empty()
    };
    while !settled(&events, &session) {
        assert!(
            last_save.elapsed() < Duration::from_secs(90),
            "never settled: {:#?}",
            events.iter().map(|e| &e.kind).collect::<Vec<_>>()
        );
        pump_for(
            &mut session,
            Instant::now() + Duration::from_millis(100),
            &mut events,
        );
    }
    let total = started.elapsed();
    events.extend(session.shutdown(Duration::from_secs(10)).unwrap().events);

    let compiles = seen.compiles.load(Ordering::SeqCst);
    let canceled = seen.canceled.load(Ordering::SeqCst);
    let outcomes: Vec<_> = events
        .iter()
        .filter_map(|e| xcloom_pack::live_preview::terminal_outcome(&e.kind))
        .collect();
    eprintln!(
        "T1 live: 20 saves, {compiles} compiles, {canceled} canceled, {} outcomes {outcomes:?}, total cancels {} deferrals {}, {total:?} from first save to idle",
        outcomes.len(),
        session.stats().total_cancels,
        session.stats().total_deferrals,
    );
    let t0 = events.first().map_or(0, |e| e.ts_ms);
    for e in &events {
        let v = serde_json::to_value(&e.kind).unwrap();
        eprintln!(
            "T1 live: +{:>5} ms {} {}",
            e.ts_ms - t0,
            v["event"],
            v.get("gen").cloned().unwrap_or_default()
        );
    }
    assert!(compiles <= 4, "20 saves started {compiles} compiles");
    // Saves arrived while a compile ran: at least one was preempted (otherwise this test checked
    // nothing about cancellation).
    assert!(canceled >= 1, "no compile was canceled by a newer save");
    // The last attempt was applied, and the phone runs the patch built from the 20th save.
    let (last_gen, last_outcome) = *outcomes.last().expect("an outcome");
    assert_eq!(
        last_outcome,
        xcloom_pack::live_preview::HotWaitOutcome::Applied
    );
    assert_eq!(applied_gens(&events).last(), Some(&last_gen));
    assert_eq!(seen.loaded.lock().unwrap().last(), Some(&last_gen));
    assert_eq!(
        seen.sources
            .lock()
            .unwrap()
            .get(&last_gen)
            .map(String::as_str),
        Some(src(20).as_str())
    );
    // Every compile was either settled by an outcome or canceled by a newer save.
    assert_eq!(compiles, outcomes.len() + canceled);
    assert_eq!(pids_mentioning(td.path()), Vec::<String>::new());
}
