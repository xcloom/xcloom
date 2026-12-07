use super::*;
use crate::live_preview::full_ota::{OtaFailPhase, OtaStateName};

fn uuid() -> BaselineUuid {
    BaselineUuid::from_bytes([7; 16])
}

fn all_kinds() -> Vec<LiveEventKind> {
    let diag = CompilerDiagnostic {
        severity: "error".into(),
        file: Some("Sources/A.swift".into()),
        line: Some(3),
        column: Some(9),
        message: "cannot find 'x' in scope".into(),
        snippet: None,
    };
    vec![
        LiveEventKind::SessionReady {
            session_id: "s1".into(),
            bundle_id: "com.example.app.dev".into(),
            device_label: "iPhone".into(),
            watched_files: 12,
            manual_apply: true,
            baseline_uuid: Some(uuid()),
            latest_gen: 4,
        },
        LiveEventKind::DeviceState {
            state: DeviceState {
                schema_version: 1,
                install_id: "i".into(),
                process_epoch: "p".into(),
                baseline_uuid: uuid(),
                applied_gen: 4,
                foreground: true,
                foreign_patches: false,
                bundle_build_id: None,
            },
        },
        LiveEventKind::ChangeDetected {
            files: vec!["Sources/A.swift".into()],
        },
        LiveEventKind::Compiling {
            generation: 5,
            files: vec!["Sources/A.swift".into()],
            request_id: Some("r1".into()),
        },
        LiveEventKind::CompileFailed {
            generation: 5,
            phase: ErrorPhase::Compile,
            error: "swift-frontend failed\nwith two lines".into(),
            diagnostics: vec![diag],
        },
        LiveEventKind::NeedsFullOta {
            generation: Some(6),
            reasons: vec!["Info.plist".into()],
            auto_rebuilding: false,
        },
        LiveEventKind::OtaState(OtaStateUpdate {
            state: OtaStateName::Failed,
            new_baseline_uuid: Some(uuid()),
            new_bundle_build_id: None,
            manifest_url: Some("https://example.invalid/m.plist".into()),
            phase: Some(OtaFailPhase::InstallTimeout),
            reason: Some("not installed".into()),
        }),
        LiveEventKind::Applied {
            generation: 7,
            baseline_uuid: uuid(),
            rebound_swift: 3,
            rebound_objc: 0,
            compile_ms: 900,
            roundtrip_ms: 400,
        },
        LiveEventKind::ApplyFailed {
            generation: 8,
            phase: ErrorPhase::Dlopen,
            error: "code signature invalid".into(),
        },
        LiveEventKind::ApplyNoop {
            request_id: "r2".into(),
        },
        LiveEventKind::DeviceArtifact {
            saved: Some(serde_json::json!({"kind": "voice_pin"})),
            rejected: None,
        },
        LiveEventKind::DeviceCrash {
            crash_id: "4B1D3D1A-1F57-4C3B-9D6B-111111111111-1".into(),
            verdict: "crashed".into(),
            top_frame: Some("Demo.Card.body.getter (Card.swift:42)".into()),
            top_frame_patch_gen: Some(3),
            applied_gen: 3,
            json_path: "/tmp/a/crashes/x.json".into(),
            summary: "crash: SIGSEGV in patch 3".into(),
        },
        LiveEventKind::Summary(LiveSummary {
            applied: 1,
            ..LiveSummary::default()
        }),
    ]
}

#[test]
fn every_event_is_one_line_with_schema_version_and_name_and_round_trips() {
    let names = [
        "session_ready",
        "device_state",
        "change_detected",
        "compiling",
        "compile_failed",
        "needs_full_ota",
        "ota_state",
        "applied",
        "apply_failed",
        "apply_noop",
        "device_artifact",
        "device_crash",
        "summary",
    ];
    assert_eq!(all_kinds().len(), names.len());
    for (kind, name) in all_kinds().into_iter().zip(names) {
        let ev = LiveEvent::new(1_700_000_000_000, kind);
        let line = ev.to_line().unwrap();
        assert!(!line.contains('\n'), "{name}: {line}");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["schema_version"], 1, "{name}");
        assert_eq!(v["event"], name);
        assert_eq!(
            LiveEvent::parse_line(&line).unwrap(),
            ev,
            "{name} round trip"
        );
    }
    // Wire names: generations are `gen`.
    let v = serde_json::to_value(LiveEvent::new(0, all_kinds()[7].clone())).unwrap();
    assert_eq!(v["gen"], 7);
    let mut future = v;
    future["schema_version"] = serde_json::json!(2);
    assert!(LiveEvent::parse_line(&future.to_string()).is_err());
}

#[test]
fn exit_codes_follow_the_contract() {
    let table = [
        (HotWaitOutcome::Applied, 0, "applied"),
        (HotWaitOutcome::Error, 1, "error"),
        (HotWaitOutcome::Usage, 2, "usage"),
        (HotWaitOutcome::CompileFailed, 10, "compile_failed"),
        (HotWaitOutcome::NeedsFullOta, 11, "needs_full_ota"),
        (HotWaitOutcome::Timeout, 12, "timeout"),
    ];
    for (o, code, name) in table {
        assert_eq!(o.exit_code(), code);
        assert_eq!(o.as_str(), name);
        assert_eq!(serde_json::to_value(o).unwrap(), name);
    }
}

#[test]
fn wait_answers_with_the_first_settled_attempt_after_the_given_generation() {
    let evs: Vec<LiveEvent> = all_kinds()
        .into_iter()
        .map(|k| LiveEvent::new(0, k))
        .collect();
    assert_eq!(
        first_outcome_after(&evs, 0),
        Some((5, HotWaitOutcome::CompileFailed))
    );
    assert_eq!(
        first_outcome_after(&evs, 5),
        Some((6, HotWaitOutcome::NeedsFullOta))
    );
    assert_eq!(
        first_outcome_after(&evs, 6),
        Some((7, HotWaitOutcome::Applied))
    );
    assert_eq!(
        first_outcome_after(&evs, 7),
        Some((8, HotWaitOutcome::Error))
    );
    assert_eq!(first_outcome_after(&evs, 8), None);
    // `needs_full_ota` without a generation (a non-Swift edit) settles no attempt.
    let pending = LiveEvent::new(
        0,
        LiveEventKind::NeedsFullOta {
            generation: None,
            reasons: vec![],
            auto_rebuilding: true,
        },
    );
    assert_eq!(first_outcome_after([&pending], 0), None);
}

#[test]
fn terminal_lines_say_the_old_code_keeps_running_on_failures() {
    let kinds = all_kinds();
    let failed = render_event_line(&kinds[4]).unwrap();
    assert!(
        failed.contains("Sources/A.swift:3: cannot find 'x' in scope"),
        "{failed}"
    );
    assert!(failed.contains("last good patch"));
    assert!(render_event_line(&kinds[5])
        .unwrap()
        .contains("xcloom hot apply"));
    assert!(render_event_line(&kinds[6])
        .unwrap()
        .starts_with("[ota] failed"));
    assert!(render_event_line(&kinds[0]).is_none());
    let crash = render_event_line(&kinds[11]).unwrap();
    assert_eq!(
        crash,
        "[device] crash: SIGSEGV in patch 3 | /tmp/a/crashes/x.json"
    );
}
