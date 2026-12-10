use super::*;
use crate::boot::SimPlatformFamily;
use tempfile::TempDir;

fn device(state: &str) -> SimulatorDevice {
    SimulatorDevice {
        udid: "11111111-2222-4333-8444-555555555555".to_string(),
        name: "iPhone 18 Pro".to_string(),
        state: state.to_string(),
        is_available: true,
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-1".to_string(),
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".to_string(),
    }
}

fn report_for(req: &SimScreenshotRequest) -> SimScreenshotReport {
    SimScreenshotReport {
        udid: device("Booted").udid,
        path: req.out.clone(),
        bytes: 3,
        display: None,
        duo_both: req.duo_both,
        auto_unfold: false,
        settle_ms: 0,
        inner_path: req.inner_out.clone(),
        inner_bytes: None,
        installed: None,
        launched: None,
        status_bar_overridden: false,
        status_bar_restored: false,
        ui: None,
        ui_restored: None,
        warnings: Vec::new(),
        ui_ready_ms: None,
        settled_ms: 0,
        settled: true,
        content_drawn: true,
        settle_mode: None,
        inner_settle_mode: None,
    }
}

#[test]
fn shut_down_target_fails_with_code_udid_and_state() {
    let err = ensure_booted(device("Shutdown")).unwrap_err();
    let typed = SimScreenshotError::from_error(&err).expect("typed screenshot error");
    assert_eq!(typed.code, SIMULATOR_NOT_BOOTED);
    assert_eq!(typed.udid, device("Shutdown").udid);
    assert_eq!(typed.state.as_deref(), Some("Shutdown"));
    let text = format!("{err:#}");
    assert!(
        text.starts_with("simulator_not_booted: ") && text.contains(&typed.udid),
        "{text}"
    );
    assert!(ensure_booted(device("Booted")).is_ok());

    // The daemon sends the error back as text; the code survives that trip.
    let over_wire = anyhow::anyhow!("{text}").context("simulator daemon screenshot failed");
    let parsed = SimScreenshotError::from_error(&over_wire).expect("parsed from text");
    assert_eq!(parsed.code, SIMULATOR_NOT_BOOTED);
    assert!(SimScreenshotError::from_error(&anyhow::anyhow!("other failure")).is_none());
}

#[test]
fn capture_that_never_finishes_times_out_without_writing_a_file() {
    let td = TempDir::new().unwrap();
    let out = td.path().join("shot.png");
    let req = SimScreenshotRequest {
        out: out.clone(),
        ..Default::default()
    };
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let err = run_bounded(
        &req,
        "11111111-2222-4333-8444-555555555555",
        Duration::from_millis(50),
        move |_staged| {
            let _ = release_rx.recv();
            anyhow::bail!("released after the test")
        },
        || Some(device("Booted")),
    )
    .unwrap_err();
    let typed = SimScreenshotError::from_error(&err).expect("typed timeout");
    assert_eq!(typed.code, SCREENSHOT_TIMEOUT, "{err:#}");
    assert!(!out.exists(), "a timed-out capture must not leave a file");
    assert_eq!(
        std::fs::read_dir(td.path()).unwrap().count(),
        0,
        "no staged temp file may remain"
    );
    drop(release_tx);
}

#[test]
fn simulator_shut_down_during_capture_reports_not_booted() {
    let td = TempDir::new().unwrap();
    let req = SimScreenshotRequest {
        out: td.path().join("shot.png"),
        ..Default::default()
    };
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let err = run_bounded(
        &req,
        "11111111-2222-4333-8444-555555555555",
        Duration::from_millis(50),
        move |_staged| {
            let _ = release_rx.recv();
            anyhow::bail!("released after the test")
        },
        || Some(device("Shutdown")),
    )
    .unwrap_err();
    assert_eq!(
        SimScreenshotError::from_error(&err).map(|e| e.code),
        Some(SIMULATOR_NOT_BOOTED),
        "{err:#}"
    );
    drop(release_tx);
}

#[test]
fn simulator_leaving_booted_mid_capture_ends_it_before_the_deadline() {
    let td = TempDir::new().unwrap();
    let req = SimScreenshotRequest {
        out: td.path().join("shot.png"),
        ..Default::default()
    };
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let probes = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counted = Arc::clone(&probes);
    // The deadline path probes once more and also reports "not booted", so the error alone
    // cannot tell polling from waiting: the third probe must be the one that ended the capture,
    // and the guard fails the test long before the 600 s deadline.
    let err = xcloom_test_support::hang_guard(
        Duration::from_secs(60),
        "capture of a simulator that left Booted",
        move || {
            run_bounded_polling(
                &req,
                "11111111-2222-4333-8444-555555555555",
                Duration::from_secs(600),
                Duration::from_millis(5),
                move |_staged| {
                    let _ = release_rx.recv();
                    anyhow::bail!("released after the test")
                },
                || {
                    let n = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    Some(device(if n < 3 { "Booted" } else { "Shutting Down" }))
                },
            )
            .unwrap_err()
        },
    );
    assert_eq!(
        SimScreenshotError::from_error(&err).map(|e| e.code),
        Some(SIMULATOR_NOT_BOOTED),
        "{err:#}"
    );
    assert_eq!(probes.load(std::sync::atomic::Ordering::SeqCst), 3);
    drop(release_tx);
}

#[test]
fn finished_capture_moves_staged_files_into_place() {
    let td = TempDir::new().unwrap();
    let out = td.path().join("cover.png");
    let req = SimScreenshotRequest {
        out: out.clone(),
        duo_both: true,
        ..Default::default()
    };
    let final_out = out.clone();
    let report = run_bounded(
        &req,
        "11111111-2222-4333-8444-555555555555",
        Duration::from_secs(30),
        move |staged| {
            assert_ne!(staged.out, final_out, "capture must write a staged file");
            std::fs::write(&staged.out, b"png").unwrap();
            std::fs::write(staged.inner_out.as_ref().unwrap(), b"inn").unwrap();
            Ok(report_for(staged))
        },
        || None,
    )
    .unwrap();
    let inner = td.path().join("cover.inner.png");
    assert_eq!(std::fs::read(&out).unwrap(), b"png");
    assert_eq!(std::fs::read(&inner).unwrap(), b"inn");
    assert_eq!(report.path, std::path::absolute(&out).unwrap());
    assert_eq!(
        report.inner_path,
        Some(std::path::absolute(&inner).unwrap())
    );
    assert_eq!(std::fs::read_dir(td.path()).unwrap().count(), 2);
}

#[test]
fn deadline_prefers_request_then_env_then_settle_budget() {
    let mut req = SimScreenshotRequest {
        settle_ms: Some(1_000),
        ..Default::default()
    };
    assert_eq!(
        screenshot_deadline_with(&req, None),
        Duration::from_secs(47),
        "45 s plus two 1 s settle budgets"
    );
    assert_eq!(
        screenshot_deadline_with(&req, Some("2500")),
        Duration::from_millis(2_500)
    );
    req.timeout_ms = Some(700);
    assert_eq!(
        screenshot_deadline_with(&req, Some("2500")),
        Duration::from_millis(700)
    );
}
