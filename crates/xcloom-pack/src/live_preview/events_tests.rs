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
            segments: Default::default(),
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

#[test]
fn patch_segments_split_the_receipt_wait_and_serialize_only_what_was_measured() {
    // The host waited 900 ms for the receipt; the device spent 600 fetching and 40 rebinding.
    let seg = PatchSegments::for_delivery(150, 900, Some(600), Some(40));
    assert_eq!(seg.ack_ms, Some(260));
    assert_eq!(seg.upload_ms, Some(150));
    // An older runtime reports no device segments: the wait is not split.
    let old = PatchSegments::for_delivery(150, 900, None, Some(40));
    assert_eq!((old.device_fetch_ms, old.ack_ms), (None, None));
    // Device time longer than the host's wait (coarse device clock) never underflows.
    assert_eq!(
        PatchSegments::for_delivery(1, 10, Some(9), Some(9)).ack_ms,
        Some(0)
    );

    let full = PatchSegments {
        compile_ms: Some(820),
        ..seg
    };
    let applied = LiveEventKind::Applied {
        generation: 3,
        baseline_uuid: uuid(),
        rebound_swift: 1,
        rebound_objc: 0,
        compile_ms: 820,
        roundtrip_ms: 1050,
        segments: full,
    };
    let line = serde_json::to_value(LiveEvent::new(1, applied.clone())).unwrap();
    assert_eq!(
        line["segments"],
        serde_json::json!({
            "compile_ms": 820, "upload_ms": 150, "device_fetch_ms": 600,
            "rebind_ms": 40, "ack_ms": 260
        })
    );
    let back: LiveEvent = serde_json::from_value(line).unwrap();
    assert_eq!(back.kind, applied);
    assert_eq!(
        full.summary(),
        "compile 820ms | upload 150ms | device fetch 600ms | rebind 40ms | ack 260ms"
    );

    // Nothing measured: no `segments` key, and a line without one reads back as empty.
    let bare = LiveEventKind::Applied {
        generation: 4,
        baseline_uuid: uuid(),
        rebound_swift: 1,
        rebound_objc: 0,
        compile_ms: 10,
        roundtrip_ms: 20,
        segments: PatchSegments::default(),
    };
    let line = serde_json::to_value(LiveEvent::new(2, bare.clone())).unwrap();
    assert!(line.get("segments").is_none(), "{line}");
    assert_eq!(
        serde_json::from_value::<LiveEvent>(line).unwrap().kind,
        bare
    );
}

/// The terminal line never drops the wait for the device: when the receipt carries no device
/// segments (a `.dev` runtime older than the split), the whole delivery time stays on the line.
#[test]
fn applied_line_keeps_the_device_wait_when_the_runtime_sends_no_segments() {
    let applied = |segments: PatchSegments| LiveEventKind::Applied {
        generation: 7,
        baseline_uuid: uuid(),
        rebound_swift: 2,
        rebound_objc: 0,
        compile_ms: 820,
        roundtrip_ms: 1400,
        segments,
    };
    let split = PatchSegments {
        compile_ms: Some(820),
        ..PatchSegments::for_delivery(150, 900, Some(600), Some(40))
    };
    let old_runtime = PatchSegments {
        compile_ms: Some(820),
        ..PatchSegments::for_delivery(150, 900, None, None)
    };
    for (segments, timing) in [
        (
            split,
            "compile 820ms | upload 150ms | device fetch 600ms | rebind 40ms | ack 260ms",
        ),
        (old_runtime, "compile 820ms | upload 150ms | device 1400ms"),
        (PatchSegments::default(), "compile 820ms | device 1400ms"),
    ] {
        assert_eq!(
            render_event_line(&applied(segments)).unwrap(),
            format!("[#7] applied | {timing} | rebound swift=2 objc=0")
        );
    }
}
