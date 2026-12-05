use super::*;
use crate::live_preview::{
    render_live_preview_banner, render_live_receipt_ndjson, render_live_status_line,
    LiveReloadStepSuccess,
};
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const WAIT: Duration = Duration::from_secs(10);

fn applied(compile_ms: u64, push_ms: u64, classes: &[&str], ack: bool) -> LiveReloadStepOutcome {
    LiveReloadStepOutcome::Applied(LiveReloadStepSuccess {
        compile_ms,
        push_ms,
        rebound_classes: classes.iter().map(|c| c.to_string()).collect(),
        patch_bytes: 16_384,
        device_ack_ok: ack,
    })
}

fn failed(phase: LiveReloadErrorPhase, message: &str) -> LiveReloadStepOutcome {
    LiveReloadStepOutcome::Failed {
        compile_ms: 0,
        push_ms: 0,
        error: LiveReloadError {
            phase,
            message: message.to_string(),
            diagnostics_hint: None,
        },
    }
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

/// Shared record of what a test backend was asked to do.
#[derive(Default)]
struct Log {
    compiles: Mutex<Vec<Vec<String>>>,
    pushes: Mutex<Vec<usize>>,
}

/// Compiles hand back their sequence number as the patch; pushes return scripted outcomes.
/// With `hold_until_canceled`, the first compile blocks until it is canceled, then (worst case)
/// still returns a finished patch.
struct TestBackend {
    log: Arc<Log>,
    push_outcomes: VecDeque<LiveReloadStepOutcome>,
    hold_until_canceled: bool,
    entered: Option<mpsc::Sender<()>>,
}

impl TestBackend {
    fn new(log: &Arc<Log>, push_outcomes: Vec<LiveReloadStepOutcome>) -> Self {
        Self {
            log: log.clone(),
            push_outcomes: push_outcomes.into(),
            hold_until_canceled: false,
            entered: None,
        }
    }
}

impl LiveReloadBackend for TestBackend {
    type Patch = usize;

    fn compile(
        &mut self,
        batch: &ChangedFilesBatch,
        cancel: &CancelToken,
    ) -> LiveCompileOutcome<usize> {
        let n = {
            let mut c = self.log.compiles.lock().unwrap();
            c.push(batch.rel_paths());
            c.len()
        };
        if std::mem::take(&mut self.hold_until_canceled) {
            if let Some(tx) = &self.entered {
                let _ = tx.send(());
            }
            while !cancel.is_canceled() {
                std::thread::yield_now();
            }
        }
        LiveCompileOutcome::Ready {
            compile_ms: 40,
            patch: n,
        }
    }

    fn push(&mut self, patch: usize) -> LiveReloadStepOutcome {
        self.log.pushes.lock().unwrap().push(patch);
        self.push_outcomes
            .pop_front()
            .unwrap_or_else(|| applied(0, 10, &["View"], true))
    }
}

fn repo_with(files: &[(&str, &str)]) -> (TempDir, std::path::PathBuf) {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    for (rel, body) in files {
        let p = repo.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    (tmp, repo)
}

fn config(repo: &Path) -> LivePreviewConfig {
    LivePreviewConfig::new(
        repo,
        "iPhone 16",
        "wss://relay.xcloom.dev/room/42",
        "com.acme.app.dev",
    )
}

/// Pump at `now` until `pred` holds (each pump may block up to `WAIT` on a running job).
fn pump_until<B: LiveReloadBackend>(
    session: &mut LivePreviewSession<B>,
    clock: &Clock,
    now: u64,
    receipts: &mut Vec<LiveReloadReceipt>,
    pred: impl Fn(&LivePreviewSession<B>, &[LiveReloadReceipt]) -> bool,
) {
    clock.set(now);
    for _ in 0..50 {
        let out = session.pump(WAIT, &mut |_, _| {}).unwrap();
        receipts.extend(out.receipts);
        if pred(session, receipts) {
            return;
        }
    }
    panic!(
        "condition never held; phase {:?}",
        session.scheduler_state().phase
    );
}

#[test]
fn receipt_book_keeps_last_good_counts_failures_and_never_reports_unacked_pushes() {
    let mut book = ReceiptBook::default();
    let files = || vec!["Sources/ContentView.swift".to_string()];

    let r1 = book.record(
        files(),
        applied(140, 40, &["ContentView", "HeaderView"], true),
        1_000,
        2,
        0,
        0,
    );
    assert!(r1.ok);
    assert_eq!((r1.seq, r1.total_ms, r1.last_good_seq), (1, 180, Some(1)));
    assert_eq!(
        render_live_status_line(&r1, &book.stats),
        "[#1] ContentView.swift | compile 140ms | push 40ms | rebound 2 classes | total 180ms"
    );
    let parsed: LiveReloadReceipt =
        serde_json::from_str(&render_live_receipt_ndjson(&r1).unwrap()).unwrap();
    assert_eq!(parsed, r1);

    let r2 = book.record(
        files(),
        failed(
            LiveReloadErrorPhase::Compile,
            "ContentView.swift:12: error: cannot find 'foo'\n",
        ),
        2_000,
        2,
        2,
        1,
    );
    assert!(!r2.ok);
    assert_eq!(r2.last_good_seq, Some(1));
    assert!(!book.stats.degraded);
    let s2 = render_live_status_line(&r2, &book.stats);
    assert!(s2.starts_with("[#2] ContentView.swift | FAILED (compile): ContentView.swift:12"));
    assert!(s2.ends_with("last good #1 | 2 canceled by newer edits, waited 1x for host load"));
    assert_eq!((r2.cancels, r2.deferrals), (2, 1));
    assert_eq!(book.stats.total_deferrals, 1);

    // An Applied outcome without a device ack is a DeviceAck failure, and the second failure
    // in a row degrades the session.
    let r3 = book.record(
        files(),
        applied(110, 35, &["ContentView"], false),
        3_000,
        2,
        0,
        0,
    );
    assert!(!r3.ok && !r3.device_ack_ok);
    assert_eq!(
        r3.error.as_ref().unwrap().phase,
        LiveReloadErrorPhase::DeviceAck
    );
    assert!(book.stats.degraded);
    assert!(render_live_status_line(&r3, &book.stats).contains("[DEGRADED]"));

    let r4 = book.record(
        files(),
        applied(100, 20, &["ContentView"], true),
        4_000,
        2,
        0,
        0,
    );
    assert!(r4.ok);
    assert_eq!(book.stats.last_good_seq, Some(4));
    assert!(!book.stats.degraded);
    assert_eq!(book.stats.avg_compile_ms, 120.0);
    assert_eq!(book.stats.avg_push_ms, 30.0);
}

#[test]
fn pump_debounces_compiles_pushes_and_reports_a_push_failure() {
    let (_tmp, repo) = repo_with(&[("Home.swift", "struct Home { let v = 1 }\n")]);
    assert!(
        LivePreviewConfig::new(&repo, "Phone", "ftp://bad", "com.acme.dev")
            .validate()
            .is_err()
    );
    let log = Arc::new(Log::default());
    let backend = TestBackend::new(
        &log,
        vec![LiveReloadStepOutcome::Failed {
            compile_ms: 0,
            push_ms: 15,
            error: LiveReloadError {
                phase: LiveReloadErrorPhase::Push,
                message: "tunnel peer disconnected\nduring chunk upload".to_string(),
                diagnostics_hint: Some("reconnect device".to_string()),
            },
        }],
    );
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(config(&repo), backend)
        .unwrap()
        .with_clock(clock.reader())
        .with_load_probe(|| Some(0.0));
    assert!(render_live_preview_banner(session.config())
        .contains("watching  : 1 files (debounce 120 ms)"));

    let mut receipts = Vec::new();
    clock.set(100);
    assert!(session
        .pump(WAIT, &mut |_, _| {})
        .unwrap()
        .receipts
        .is_empty());
    fs::write(repo.join("Home.swift"), "struct Home { let v = 2 }\n").unwrap();
    clock.set(200);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    clock.set(300); // 100 ms of quiet: still debouncing
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    assert!(log.compiles.lock().unwrap().is_empty());
    pump_until(&mut session, &clock, 320, &mut receipts, |_, r| {
        !r.is_empty()
    });

    let receipt = &receipts[0];
    assert!(!receipt.ok);
    assert_eq!(receipt.changed_files, vec!["Home.swift".to_string()]);
    assert_eq!((receipt.compile_ms, receipt.push_ms), (40, 15));
    assert_eq!(
        render_live_status_line(receipt, session.stats()),
        "[#1] Home.swift | FAILED (push): tunnel peer disconnected during chunk upload | no good build yet"
    );
    assert_eq!(*log.pushes.lock().unwrap(), vec![1]);
    assert_eq!(session.scheduler_state().phase, Phase::Idle);
    assert!(session.backend().is_some());
}

#[test]
fn an_edit_during_a_compile_cancels_it_and_its_patch_is_never_pushed() {
    let (_tmp, repo) = repo_with(&[("V.swift", "struct V { let a = 0 }\n")]);
    let log = Arc::new(Log::default());
    let (entered_tx, entered_rx) = mpsc::channel();
    let mut backend = TestBackend::new(&log, vec![]);
    backend.hold_until_canceled = true;
    backend.entered = Some(entered_tx);
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(config(&repo), backend)
        .unwrap()
        .with_clock(clock.reader())
        .with_load_probe(|| Some(0.0));

    let mut receipts = Vec::new();
    fs::write(repo.join("V.swift"), "struct V { let a = 1 }\n").unwrap();
    clock.set(0);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    clock.set(200);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    entered_rx
        .recv_timeout(WAIT)
        .expect("first compile started");
    assert!(session.backend().is_none(), "the worker holds the backend");

    fs::write(repo.join("V.swift"), "struct V { let a = 2 }\n").unwrap();
    clock.set(250);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    assert!(matches!(
        session.scheduler_state().phase,
        Phase::Canceling { .. } | Phase::Debouncing
    ));
    // The canceled compile returns a finished patch anyway; it is dropped. The doubled debounce
    // (240 ms) then compiles both edits together.
    pump_until(&mut session, &clock, 260, &mut receipts, |s, _| {
        s.scheduler_state().phase == Phase::Debouncing
    });
    clock.set(400);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    assert_eq!(log.compiles.lock().unwrap().len(), 1, "debounce backed off");
    pump_until(&mut session, &clock, 500, &mut receipts, |_, r| {
        !r.is_empty()
    });

    assert_eq!(
        *log.pushes.lock().unwrap(),
        vec![2],
        "patch #1 was canceled"
    );
    assert!(receipts[0].ok);
    assert_eq!(receipts[0].cancels, 1);
    assert_eq!(session.stats().total_cancels, 1);
}

#[test]
fn shutdown_cancels_a_running_compile_and_gets_the_backend_back() {
    let (_tmp, repo) = repo_with(&[("V.swift", "struct V {}\n")]);
    let log = Arc::new(Log::default());
    let (entered_tx, entered_rx) = mpsc::channel();
    let mut backend = TestBackend::new(&log, vec![]);
    backend.hold_until_canceled = true;
    backend.entered = Some(entered_tx);
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(config(&repo), backend)
        .unwrap()
        .with_clock(clock.reader())
        .with_load_probe(|| None);
    fs::write(repo.join("V.swift"), "struct V { let a = 1 }\n").unwrap();
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    clock.set(500);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    entered_rx.recv_timeout(WAIT).unwrap();

    assert!(session
        .shutdown(WAIT, &mut |_, _| {})
        .unwrap()
        .receipts
        .is_empty());
    assert!(session.backend().is_some());
    assert_eq!(session.scheduler_state().phase, Phase::Stopped);
    assert!(log.pushes.lock().unwrap().is_empty());
    // A stopped session ignores further edits.
    fs::write(repo.join("V.swift"), "struct V { let a = 2 }\n").unwrap();
    clock.set(5_000);
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    assert_eq!(log.compiles.lock().unwrap().len(), 1);
}

/// Twenty saves 40 ms apart (inside the 120 ms debounce) compile once, after the last save.
#[test]
fn twenty_rapid_saves_compile_once() {
    let (_tmp, repo) = repo_with(&[("V.swift", "struct V {}\n")]);
    let log = Arc::new(Log::default());
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(config(&repo), TestBackend::new(&log, vec![]))
        .unwrap()
        .with_clock(clock.reader())
        .with_load_probe(|| Some(0.0));
    let mut receipts = Vec::new();
    for i in 0..20u64 {
        fs::write(
            repo.join("V.swift"),
            format!("struct V {{ let a = {i} }}\n"),
        )
        .unwrap();
        clock.set(i * 40);
        session.pump(WAIT, &mut |_, _| {}).unwrap();
    }
    pump_until(
        &mut session,
        &clock,
        19 * 40 + 200,
        &mut receipts,
        |_, r| !r.is_empty(),
    );
    assert_eq!(log.compiles.lock().unwrap().len(), 1);
    assert!(receipts[0].ok);
}

/// Non-Swift edits only mark a full rebuild pending; without backend support it is reported
/// once and never compiled.
#[test]
fn a_header_edit_reports_a_pending_full_rebuild_instead_of_compiling() {
    let (_tmp, repo) = repo_with(&[("V.swift", "struct V {}\n"), ("Bridge.h", "// v1\n")]);
    let log = Arc::new(Log::default());
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(config(&repo), TestBackend::new(&log, vec![]))
        .unwrap()
        .with_clock(clock.reader())
        .with_load_probe(|| Some(0.0));
    fs::write(repo.join("Bridge.h"), "// v2\n").unwrap();
    let out = session.pump(WAIT, &mut |_, _| {}).unwrap();
    assert_eq!(
        out.notices,
        vec![LiveSessionNotice::FullRebuildPending {
            reasons: vec!["Bridge.h".into()],
            starts_after_ms: None
        }]
    );
    assert_eq!(
        crate::live_preview::render_live_notice_line(&out.notices[0]),
        "full .dev rebuild pending (Bridge.h); hot reload cannot apply it, run `xcloom preview` to rebuild and reinstall"
    );
    let layout = LiveSessionNotice::FullRebuildPending {
        reasons: vec![
            "stored property layout of Foo/Bar changed\nin Model.swift".into(),
            "Bridge.h".into(),
        ],
        starts_after_ms: Some(3_000),
    };
    assert_eq!(
        crate::live_preview::render_live_notice_line(&layout),
        "full .dev rebuild pending (stored property layout of Foo/Bar changed in Model.swift (+1 more)); starts after 3000 ms without edits"
    );
    assert_eq!(
        crate::live_preview::render_live_notice_ndjson(&layout).unwrap(),
        r#"{"event":"full_rebuild_pending","reasons":["stored property layout of Foo/Bar changed\nin Model.swift","Bridge.h"],"starts_after_ms":3000}"#
    );
    clock.set(60_000);
    let out = session.pump(WAIT, &mut |_, _| {}).unwrap();
    assert!(out.notices.is_empty() && out.receipts.is_empty());
    assert!(log.compiles.lock().unwrap().is_empty());
}

/// A push that finishes while the session shuts down still gets its receipt: the device may
/// already run the patch.
#[test]
fn shutdown_during_a_push_returns_the_push_receipt() {
    struct SlowPush {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }
    impl LiveReloadBackend for SlowPush {
        type Patch = ();
        fn compile(&mut self, _: &ChangedFilesBatch, _: &CancelToken) -> LiveCompileOutcome<()> {
            LiveCompileOutcome::Ready {
                compile_ms: 30,
                patch: (),
            }
        }
        fn push(&mut self, _: ()) -> LiveReloadStepOutcome {
            let _ = self.entered.send(());
            let _ = self.release.recv();
            applied(0, 20, &["V"], true)
        }
    }
    let (_tmp, repo) = repo_with(&[("V.swift", "struct V {}\n")]);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let clock = Clock::default();
    let mut session = LivePreviewSession::new(
        config(&repo),
        SlowPush {
            entered: entered_tx,
            release: release_rx,
        },
    )
    .unwrap()
    .with_clock(clock.reader())
    .with_load_probe(|| None);
    fs::write(repo.join("V.swift"), "struct V { let a = 1 }\n").unwrap();
    session.pump(WAIT, &mut |_, _| {}).unwrap();
    clock.set(500);
    while entered_rx.try_recv().is_err() {
        session
            .pump(Duration::from_millis(50), &mut |_, _| {})
            .unwrap();
    }
    release_tx.send(()).unwrap();
    let mut seen = Vec::new();
    let out = session
        .shutdown(WAIT, &mut |r, _| seen.push(r.seq))
        .unwrap();
    assert_eq!(out.receipts.len(), 1);
    assert!(out.receipts[0].ok);
    assert_eq!(out.receipts[0].changed_files, vec!["V.swift".to_string()]);
    assert_eq!(
        (out.receipts[0].compile_ms, out.receipts[0].push_ms),
        (30, 20)
    );
    assert_eq!(seen, vec![1]);
    assert!(session.backend().is_some());
}
