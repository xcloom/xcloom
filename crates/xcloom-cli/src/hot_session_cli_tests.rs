use super::*;
use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;
use xcloom_pack::live_preview::events::ErrorPhase;
use xcloom_pack::live_preview::session_ipc::{write_state, EventLog, SessionLock};

fn make_state(session_id: &str, latest_gen: u64, events_offset: u64) -> LiveSessionState {
    LiveSessionState {
        schema_version: xcloom_pack::live_preview::session_ipc::LIVE_SESSION_STATE_SCHEMA_VERSION,
        session_id: session_id.to_string(),
        pid: std::process::id(),
        baseline_uuid: Some(BaselineUuid::parse("11111111-2222-3333-4444-555555555555").unwrap()),
        latest_gen,
        settled_gen: latest_gen,
        reported_device_state: None,
        ota_state: None,
        manual_apply: true,
        session_start_offset: 0,
        events_offset,
        updated_at_ms: 1_700_000_000_000,
        last_crash: None,
    }
}

#[tokio::test]
async fn hot_wait_returns_exact_exit_codes_for_applied_compile_failed_needs_ota_and_timeout() {
    let td = tempfile::tempdir().unwrap();
    let paths = LiveSessionPaths::for_work_dir(td.path());
    paths.create().unwrap();
    let _lock = SessionLock::acquire(&paths).unwrap();
    assert!(is_session_running(&paths));

    let mut log = EventLog::open(&paths).unwrap();
    write_state(&paths, &make_state("sess-test-1", 0, log.len())).unwrap();

    // 1. Pre-existing settled Applied event for gen 1 is caught immediately via --after-gen 0.
    log.append(&LiveEvent::new(
        1,
        LiveEventKind::Applied {
            generation: 1,
            baseline_uuid: BaselineUuid::parse("11111111-2222-3333-4444-555555555555").unwrap(),
            rebound_swift: 3,
            rebound_objc: 1,
            compile_ms: 210,
            roundtrip_ms: 480,
            segments: Default::default(),
        },
    ))
    .unwrap();
    write_state(&paths, &make_state("sess-test-1", 1, log.len())).unwrap();
    let applied = execute_hot_wait(&paths, Some(0), None, 2_000)
        .await
        .unwrap();
    assert!(applied.ok);
    assert_eq!(applied.outcome, HotWaitOutcome::Applied);
    assert_eq!(applied.exit_code, 0);
    assert_eq!(applied.generation, Some(1));

    // 2. CompileFailed -> exit code 10.
    log.append(&LiveEvent::new(
        2,
        LiveEventKind::CompileFailed {
            generation: 2,
            phase: ErrorPhase::Compile,
            error: "cannot find 'x' in scope".into(),
            diagnostics: Vec::new(),
        },
    ))
    .unwrap();
    write_state(&paths, &make_state("sess-test-1", 2, log.len())).unwrap();
    let cf = execute_hot_wait(&paths, Some(1), None, 2_000)
        .await
        .unwrap();
    assert!(!cf.ok);
    assert_eq!(cf.outcome, HotWaitOutcome::CompileFailed);
    assert_eq!(cf.exit_code, 10);

    // 3. NeedsFullOta -> exit code 11.
    log.append(&LiveEvent::new(
        3,
        LiveEventKind::NeedsFullOta {
            generation: Some(3),
            reasons: vec!["stored property added".into()],
            auto_rebuilding: true,
        },
    ))
    .unwrap();
    write_state(&paths, &make_state("sess-test-1", 3, log.len())).unwrap();
    let ota = execute_hot_wait(&paths, Some(2), None, 2_000)
        .await
        .unwrap();
    assert!(!ota.ok);
    assert_eq!(ota.outcome, HotWaitOutcome::NeedsFullOta);
    assert_eq!(ota.exit_code, 11);

    // 4. Timeout -> exit code 12.
    let to = execute_hot_wait(&paths, Some(3), None, 80).await.unwrap();
    assert!(!to.ok);
    assert_eq!(to.outcome, HotWaitOutcome::Timeout);
    assert_eq!(to.exit_code, 12);
}

#[tokio::test]
async fn hot_apply_wait_writes_trigger_and_handles_apply_noop() {
    let td = tempfile::tempdir().unwrap();
    let paths = LiveSessionPaths::for_work_dir(td.path());
    paths.create().unwrap();
    let _lock = SessionLock::acquire(&paths).unwrap();
    let log = EventLog::open(&paths).unwrap();
    write_state(&paths, &make_state("sess-apply-1", 4, log.len())).unwrap();

    let paths_bg = paths.clone();
    let producer = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(req)) =
                xcloom_pack::live_preview::session_ipc::take_apply_request(&paths_bg)
            {
                let mut bg_log = EventLog::open(&paths_bg).unwrap();
                bg_log
                    .append(&LiveEvent::new(
                        10,
                        LiveEventKind::ApplyNoop {
                            request_id: req.request_id,
                        },
                    ))
                    .unwrap();
                return;
            }
            tokio::task::yield_now().await;
        }
    });

    let req = ApplyRequestFile {
        request_id: "req-noop-1".into(),
        requested_at_ms: 100,
    };
    let rep = execute_hot_wait(&paths, None, Some(req), 2_000)
        .await
        .unwrap();
    producer.await.unwrap();
    assert!(rep.ok);
    assert!(rep.noop);
    assert_eq!(rep.exit_code, 0);
    assert_eq!(rep.request_id.as_deref(), Some("req-noop-1"));
}

#[tokio::test]
async fn mcp_hot_session_status_and_stopped_session_fail_closed() {
    let td = tempfile::tempdir().unwrap();
    let paths = LiveSessionPaths::for_work_dir(td.path());
    paths.create().unwrap();
    let log = EventLog::open(&paths).unwrap();
    write_state(&paths, &make_state("sess-stopped", 2, log.len())).unwrap();

    // Stopped session reports running=false on status and rejects apply immediately.
    let status_json =
        run_mcp_hot_session("status", &json!({ "session": paths.dir.to_string_lossy() }))
            .await
            .unwrap();
    let status_doc: Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(status_doc["ok"], json!(true));
    assert_eq!(status_doc["running"], json!(false));
    assert_eq!(status_doc["latest_gen"], json!(2));

    let apply_err =
        run_mcp_hot_session("apply", &json!({ "session": paths.dir.to_string_lossy() }))
            .await
            .unwrap_err();
    assert_eq!(
        HotWaitExitError::find(&apply_err).map(|e| e.outcome),
        Some(HotWaitOutcome::Error)
    );
}

#[tokio::test]
async fn hot_apply_wait_settles_on_full_ota_published_and_wait_catches_inflight_gen_with_session_scoping(
) {
    use xcloom_pack::live_preview::full_ota::OtaStateUpdate;

    let td = tempfile::tempdir().unwrap();
    let paths = LiveSessionPaths::for_work_dir(td.path());
    paths.create().unwrap();
    let _lock = SessionLock::acquire(&paths).unwrap();
    let mut log = EventLog::open(&paths).unwrap();

    // Write a stale Applied(gen=1) from a previous session BEFORE session_start_offset.
    log.append(&LiveEvent::new(
        1,
        LiveEventKind::Applied {
            generation: 1,
            baseline_uuid: BaselineUuid::parse("11111111-2222-3333-4444-555555555555").unwrap(),
            rebound_swift: 1,
            rebound_objc: 0,
            compile_ms: 50,
            roundtrip_ms: 100,
            segments: Default::default(),
        },
    ))
    .unwrap();
    let session_start_offset = log.len();

    // In-flight gen 2: latest_gen=2, settled_gen=1.
    let mut st = make_state("sess-new", 2, log.len());
    st.settled_gen = 1;
    st.session_start_offset = session_start_offset;
    write_state(&paths, &st).unwrap();

    // 1. `--after-gen 0` must NOT match the stale gen=1 before session_start_offset -> timeout.
    let stale = execute_hot_wait(&paths, Some(0), None, 60).await.unwrap();
    assert_eq!(stale.outcome, HotWaitOutcome::Timeout);

    // 2. Omitted `--after-gen` uses `settled_gen` (1), so in-flight gen 2 settling is caught!
    let paths_bg = paths.clone();
    let emit_gen2 = tokio::spawn(async move {
        tokio::task::yield_now().await;
        let mut l = EventLog::open(&paths_bg).unwrap();
        l.append(&LiveEvent::new(
            2,
            LiveEventKind::Applied {
                generation: 2,
                baseline_uuid: BaselineUuid::parse("11111111-2222-3333-4444-555555555555").unwrap(),
                rebound_swift: 2,
                rebound_objc: 0,
                compile_ms: 80,
                roundtrip_ms: 150,
                segments: Default::default(),
            },
        ))
        .unwrap();
    });
    let inflight = execute_hot_wait(&paths, None, None, 2_000).await.unwrap();
    emit_gen2.await.unwrap();
    assert!(inflight.ok);
    assert_eq!(inflight.generation, Some(2));

    // 3. `hot apply --wait` on a pending full rebuild settles on OtaState::Published (exit 11).
    let log_now = EventLog::open(&paths).unwrap();
    let mut st2 = make_state("sess-new", 2, log_now.len());
    st2.session_start_offset = session_start_offset;
    write_state(&paths, &st2).unwrap();

    let paths_ota = paths.clone();
    let emit_ota = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let reqs =
                xcloom_pack::live_preview::session_ipc::take_apply_requests(&paths_ota).unwrap();
            if !reqs.is_empty() {
                let mut l = EventLog::open(&paths_ota).unwrap();
                // Simulate `poll_now()` catching a non-Swift edit (`NeedsFullOta` with
                // `generation: None, auto_rebuilding: false`) immediately before
                // `ApplyRequested` starts the full rebuild (`OtaState::Building` -> `Published`).
                // `hot apply --wait` MUST NOT abort prematurely on that `NeedsFullOta` without
                // waiting for `OtaState::Published` (carrying `manifest_url`).
                l.append(&LiveEvent::new(
                    3,
                    LiveEventKind::NeedsFullOta {
                        generation: None,
                        reasons: vec!["App/Info.plist".into()],
                        auto_rebuilding: false,
                    },
                ))
                .unwrap();
                l.append(&LiveEvent::new(
                    4,
                    LiveEventKind::OtaState(OtaStateUpdate {
                        state: OtaStateName::Building,
                        new_baseline_uuid: None,
                        new_bundle_build_id: None,
                        manifest_url: None,
                        phase: None,
                        reason: None,
                    }),
                ))
                .unwrap();
                l.append(&LiveEvent::new(
                    5,
                    LiveEventKind::OtaState(OtaStateUpdate {
                        state: OtaStateName::Published,
                        new_baseline_uuid: Some(
                            BaselineUuid::parse("22222222-2222-3333-4444-555555555555").unwrap(),
                        ),
                        new_bundle_build_id: Some("nonce-2".into()),
                        manifest_url: Some("https://relay.example.com/m.plist".into()),
                        phase: None,
                        reason: None,
                    }),
                ))
                .unwrap();
                return;
            }
            tokio::task::yield_now().await;
        }
    });
    let req = ApplyRequestFile {
        request_id: "req-full-ota".into(),
        requested_at_ms: 200,
    };
    let ota_rep = execute_hot_wait(&paths, None, Some(req), 2_000)
        .await
        .unwrap();
    emit_ota.await.unwrap();
    assert!(!ota_rep.ok);
    assert_eq!(ota_rep.outcome, HotWaitOutcome::NeedsFullOta);
    assert_eq!(ota_rep.exit_code, 11);
    assert!(
        matches!(
            ota_rep.event.as_ref().map(|e| &e.kind),
            Some(LiveEventKind::OtaState(u))
                if u.state == OtaStateName::Published
                    && u.manifest_url.as_deref() == Some("https://relay.example.com/m.plist")
        ),
        "hot apply --wait must wait through Building and settle on OtaState::Published with manifest_url, got: {:?}",
        ota_rep.event
    );

    // 4. Non-blocking MCP `apply` returns `after_gen == state.settled_gen` (not `latest_gen`).
    let mut st_inflight = make_state("sess-new", 5, EventLog::open(&paths).unwrap().len());
    st_inflight.settled_gen = 3;
    st_inflight.session_start_offset = session_start_offset;
    write_state(&paths, &st_inflight).unwrap();
    let mcp_apply = run_mcp_hot_session(
        "apply",
        &json!({ "session": paths.dir.to_string_lossy(), "wait": false }),
    )
    .await
    .unwrap();
    let mcp_doc: Value = serde_json::from_str(&mcp_apply).unwrap();
    assert_eq!(mcp_doc["after_gen"], json!(3));
}
