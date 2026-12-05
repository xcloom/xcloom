//! T1: a `preview --live` session compiling real hot patches with `swift-frontend`.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::{build_macos_direct, MacosDirectBuildOptions};

/// Real `build_direct_hot_dylib` compiles; pushes succeed without a device.
struct RealCompileBackend {
    work_dir: PathBuf,
    compiles: Arc<AtomicUsize>,
    canceled: Arc<AtomicUsize>,
    /// Source text each compile started from, and the one whose patch was pushed last.
    compiled_sources: Vec<String>,
    pushed_source: Arc<std::sync::Mutex<Option<String>>>,
}

impl RebindTelemetrySource for RealCompileBackend {}

impl LiveReloadBackend for RealCompileBackend {
    type Patch = (u64, String);

    fn compile(
        &mut self,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<(u64, String)> {
        self.compiles.fetch_add(1, Ordering::SeqCst);
        let source = fs::read_to_string(&batch.files[0].abs_path).unwrap_or_default();
        self.compiled_sources.push(source.clone());
        let t0 = Instant::now();
        let res = build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                cancel: Some(cancel.clone()),
                nice: LIVE_COMPILE_NICE,
                defer_index_additions: false,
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
            Ok(r) => LiveCompileOutcome::Ready {
                compile_ms,
                patch: (r.dylib_bytes, source),
            },
            Err(err) if Canceled::find(&err).is_some() => {
                self.canceled.fetch_add(1, Ordering::SeqCst);
                LiveCompileOutcome::Canceled
            }
            Err(err) => LiveCompileOutcome::Failed {
                compile_ms,
                error: LiveReloadError {
                    phase: LiveReloadErrorPhase::Compile,
                    message: format!("{err:#}"),
                    diagnostics_hint: None,
                },
            },
        }
    }

    fn push(&mut self, (bytes, source): (u64, String)) -> LiveReloadStepOutcome {
        *self.pushed_source.lock().unwrap() = Some(source);
        LiveReloadStepOutcome::Applied(LiveReloadStepSuccess {
            compile_ms: 0,
            push_ms: 0,
            rebound_classes: vec!["App".into()],
            patch_bytes: bytes as usize,
            device_ack_ok: true,
        })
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

/// Pump until `until`, collecting receipts (the session returns early on each file event).
fn pump_for(
    session: &mut LivePreviewSession<RealCompileBackend>,
    until: Instant,
    receipts: &mut Vec<LiveReloadReceipt>,
) {
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let out = session.pump(left, &mut |_, _| {}).unwrap();
        receipts.extend(out.receipts);
    }
}

/// Twenty saves 150 ms apart while real hot patches compile: a compile that is overtaken is
/// killed with its process group, the debounce backs off, and the device gets one patch with the
/// last save; nothing that mentions the test dir keeps running.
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

    let compiles = Arc::new(AtomicUsize::new(0));
    let canceled = Arc::new(AtomicUsize::new(0));
    let pushed_source = Arc::new(std::sync::Mutex::new(None));
    let backend = RealCompileBackend {
        work_dir,
        compiles: compiles.clone(),
        canceled: canceled.clone(),
        compiled_sources: Vec::new(),
        pushed_source: pushed_source.clone(),
    };
    let cfg = LivePreviewConfig::new(
        &repo,
        "T1",
        "https://preview.example.com",
        "io.xcloom.livet1",
    );
    let mut session = LivePreviewSession::with_fs_notify(cfg, backend)
        .unwrap()
        .with_load_probe(|| Some(0.0));

    let started = Instant::now();
    let mut receipts = Vec::new();
    for n in 1..=20 {
        fs::write(repo.join("Sources/App.swift"), src(n)).unwrap();
        pump_for(
            &mut session,
            Instant::now() + Duration::from_millis(150),
            &mut receipts,
        );
    }
    let last_save = Instant::now();
    while receipts.is_empty()
        || session.scheduler_state().phase != xcloom_pack::live_preview::scheduler::Phase::Idle
    {
        assert!(
            last_save.elapsed() < Duration::from_secs(60),
            "never settled"
        );
        pump_for(
            &mut session,
            Instant::now() + Duration::from_millis(100),
            &mut receipts,
        );
    }
    let total = started.elapsed();
    session
        .shutdown(Duration::from_secs(10), &mut |_, _| {})
        .unwrap();

    let (compiles, canceled) = (
        compiles.load(Ordering::SeqCst),
        canceled.load(Ordering::SeqCst),
    );
    eprintln!(
        "T1 live: 20 saves, {compiles} compiles, {canceled} canceled, {} receipts, total cancels {} deferrals {}, {:?} from first save to idle",
        receipts.len(),
        session.stats().total_cancels,
        session.stats().total_deferrals,
        total
    );
    assert!(compiles <= 4, "20 saves started {compiles} compiles");
    let last = receipts.last().unwrap();
    assert!(last.ok, "{last:?}");
    // The patch the device got was compiled from the 20th save, and nothing is left waiting.
    assert!(session.scheduler_state().dirty.is_empty());
    assert_eq!(
        pushed_source.lock().unwrap().as_deref(),
        Some(src(20).as_str())
    );
    // Every compile ended in a receipt or was canceled by a newer save.
    assert_eq!(
        compiles as u64,
        receipts.len() as u64 + session.stats().total_cancels
    );
    assert_eq!(pids_mentioning(td.path()), Vec::<String>::new());
}
