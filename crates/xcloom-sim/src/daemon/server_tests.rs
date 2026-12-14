use super::*;
use crate::daemon::HidGestureError;

#[test]
fn native_hid_partial_delivery_error_never_falls_back_to_axe() {
    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let invalidated = AtomicUsize::new(0);
    let fallback_calls = AtomicUsize::new(0);

    let err = dispatch_native_or_fallback(
        &udid,
        Some(Err(HidGestureError::partial_delivery(
            "touch_up",
            "native HID XPC delivery barrier timed out after 500ms",
        )
        .into())),
        || {
            invalidated.fetch_add(1, Ordering::SeqCst);
        },
        || {
            fallback_calls.fetch_add(1, Ordering::SeqCst);
            Ok(SimGestureReceipt {
                udid: udid.clone(),
                driver: "simulator_session_axe".into(),
                command_summary: "axe tap".into(),
            })
        },
    )
    .expect_err("partial delivery after touch_down must propagate error without axe fallback");

    assert_eq!(invalidated.load(Ordering::SeqCst), 1);
    assert_eq!(
        fallback_calls.load(Ordering::SeqCst),
        0,
        "must NOT replay tap via axe after touch_down succeeded"
    );
    assert!(format!("{err:#}").contains("partial delivery"));
}

#[test]
fn a_busy_simulator_is_reported_not_retried_through_axe() {
    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let fallback_calls = AtomicUsize::new(0);
    let err = dispatch_native_or_fallback(
        &udid,
        Some(Err(crate::error::SimError::err("device_busy", "stuck"))),
        || {},
        || {
            fallback_calls.fetch_add(1, Ordering::SeqCst);
            bail!("axe must not run")
        },
    )
    .unwrap_err();
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        crate::error::SimError::find(&err).map(|e| e.code.as_str()),
        Some("device_busy")
    );
}

#[test]
fn a_delivered_gesture_drops_the_cached_orientation() {
    let udid = SimUdid::parse("6F1B2C3D-0000-4000-8000-0000000000A1").unwrap();
    crate::display::live::seed_live_cache_for_test(udid.as_str());
    dispatch_native_or_fallback(&udid, Some(Ok("tap".into())), || {}, || bail!("no axe")).unwrap();
    assert!(!crate::display::live::live_cache_holds_for_test(
        udid.as_str()
    ));
}

#[test]
fn native_hid_pre_delivery_error_falls_back_cleanly_to_axe() {
    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let invalidated = AtomicUsize::new(0);
    let fallback_calls = AtomicUsize::new(0);

    let receipt = dispatch_native_or_fallback(
        &udid,
        Some(Err(HidGestureError::pre_delivery(
            "framework_load",
            "SimulatorKit unavailable",
        )
        .into())),
        || {
            invalidated.fetch_add(1, Ordering::SeqCst);
        },
        || {
            fallback_calls.fetch_add(1, Ordering::SeqCst);
            Ok(SimGestureReceipt {
                udid: udid.clone(),
                driver: "simulator_session_axe".into(),
                command_summary: "axe tap".into(),
            })
        },
    )
    .expect("pre-delivery error should fall back to axe");

    assert_eq!(invalidated.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    assert_eq!(receipt.driver, "simulator_session_axe");
}

#[test]
fn duo_swipe_viewport_uses_inner_display_dimensions() {
    let duo = BootedSimInfo {
        udid: SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap(),
        device_name: "iPhone Duo".into(),
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo".into(),
        viewport_width_pt: 466,
        viewport_height_pt: 678,
        is_iphone_duo: true,
    };
    assert_eq!(viewport_for_display(&duo, None, None), (466.0, 678.0));
    assert_eq!(
        viewport_for_display(&duo, Some(SimDisplayTarget::Primary1), None),
        (951.0, 669.0)
    );
    // A live transform wins: the inner display rotated to portrait reports 669x951.
    let caps = crate::display::DeviceDisplaySpecs {
        device_type_id: duo.device_type_id.clone(),
        displays: vec![crate::display::DisplaySpec {
            device_name: "primary-1".into(),
            screen_id: 3,
            native_px: (2007, 2853),
            scale: 3.0,
            native_rotation: crate::display::QuarterTurn::R270,
            has_digitizer: true,
        }],
    };
    let facts = crate::display::live::DeviceFacts {
        device_type_id: duo.device_type_id.clone(),
        runtime: "iOS.27.3".into(),
        runtime_build: None,
    };
    let enumerated = crate::display::parse_enumerate(
        "    (3) LCD-1:\n        Screen ID: 3\n        Device Name: primary-1\n        UI Orientation: Portrait\n",
    );
    let live = crate::display::live::build_live_transform(
        &caps,
        &facts,
        &enumerated,
        Some(SimDisplayTarget::Primary1),
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(
        viewport_for_display(&duo, Some(SimDisplayTarget::Primary1), Some(&live)),
        (669.0, 951.0)
    );
}

#[test]
fn axe_fallback_backend_refuses_non_primary_display_instead_of_dropping_it() {
    let backend = SystemSimSessionBackend::default();
    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let tap = SimSessionGesture::Tap {
        x_pt: 800.0,
        y_pt: 300.0,
    };
    for disp in [
        "inner",
        "unfolded",
        "primary-1",
        "unfolded_portrait",
        "unfolded-portrait",
        "tent",
    ] {
        let err = backend
            .execute_gesture_on_display(&udid, &tap, Some(disp.parse().unwrap()))
            .expect_err("display-unaware axe backend must reject non-primary display");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("non-primary display") && msg.contains("primary-1"),
            "display={disp}: {msg}"
        );
    }
}

#[tokio::test]
async fn daemon_ref_resolution_rejects_expired_and_cross_display_refs() {
    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440099").unwrap();
    crate::display::live::seed_unknown_device_facts_for_test(udid.as_str());
    invalidate_tree_cache(udid.as_str());
    let (tx, _rx) = watch::channel(false);
    let native_hid = Arc::new(NativeHidPool::new());
    let sessions = Arc::new(SimSessionManager::new(Duration::from_secs(30)));
    let state = SimDaemonState::new(
        PathBuf::from("/tmp/unused-ref-test.sock"),
        Duration::from_secs(30),
        sessions,
        native_hid,
        tx,
    );
    state.disable_live_ax_check_for_test();

    let cover_snap = crate::tree::parse_ax_json_to_snapshot(
        udid.as_str(),
        r#"[{"type":"Button","AXLabel":"CoverBtn","frame":{"x":20,"y":40,"width":80,"height":40}}]"#,
    )
    .unwrap();

    // Insert an already-expired cover snapshot -> `@e1` MUST error instead of recapturing.
    state.snapshots.lock().await.insert(
        SimDaemonState::snapshot_cache_key(&udid, Some(SimDisplayTarget::Primary)),
        CachedSnapshot {
            snapshot: cover_snap.clone(),
            expires_at: Instant::now() - Duration::from_secs(1),
        },
    );
    let expired_err = state
        .resolve_target_coords(
            &TargetQuery {
                udid: &udid,
                display: Some(SimDisplayTarget::Primary),
                include_private_views: false,
                inspect_bundle_id: None,
                expected_boot_token: None,
                opts: crate::selector::SelectOptions::default(),
            },
            "@e1",
        )
        .await
        .expect_err("expired @e1 ref must fail closed");
    assert!(format!("{expired_err:#}").contains("ref '@e1' expired (>30s) or missing"));

    // Insert a fresh cover snapshot -> cover `@e1` resolves, but inner `@e1` MUST fail closed.
    state.snapshots.lock().await.insert(
        SimDaemonState::snapshot_cache_key(&udid, Some(SimDisplayTarget::Primary)),
        CachedSnapshot {
            snapshot: cover_snap,
            expires_at: Instant::now() + DEFAULT_TREE_CACHE_TTL,
        },
    );
    let TargetCoords { x: cx, y: cy, .. } = state
        .resolve_target_coords(
            &TargetQuery {
                udid: &udid,
                display: Some(SimDisplayTarget::Primary),
                include_private_views: false,
                inspect_bundle_id: None,
                expected_boot_token: None,
                opts: crate::selector::SelectOptions::default(),
            },
            "@e1",
        )
        .await
        .expect("fresh cover @e1 should resolve");
    assert_eq!((cx, cy), (60.0, 60.0));

    let cross_disp_err = state
        .resolve_target_coords(
            &TargetQuery {
                udid: &udid,
                display: Some(SimDisplayTarget::Primary1),
                include_private_views: false,
                inspect_bundle_id: None,
                expected_boot_token: None,
                opts: crate::selector::SelectOptions::default(),
            },
            "@e1",
        )
        .await
        .expect_err("outer cover @e1 cache must NOT satisfy inner display @e1");
    assert!(
        format!("{cross_disp_err:#}").contains("display=primary-1"),
        "{cross_disp_err:#}"
    );
}

#[tokio::test]
async fn daemon_evicts_stale_snapshots_and_reconnects_session_on_simulator_reboot() {
    struct MockRebootDaemonBackend {
        booted: AtomicBool,
        boot_gen: AtomicU64,
        verify_calls: AtomicUsize,
        stale_invalidations: AtomicUsize,
        normal_teardowns: AtomicUsize,
        taps_by_gen: std::sync::Mutex<Vec<(u64, f64, f64)>>,
    }

    impl SimSessionBackend for MockRebootDaemonBackend {
        fn boot_generation(&self, udid: &SimUdid) -> Result<Option<String>> {
            if !self.booted.load(Ordering::SeqCst) {
                bail!("simulator {udid} is Shutdown (not Booted)");
            }
            Ok(Some(format!(
                "lb=179547000000000{}",
                self.boot_gen.load(Ordering::SeqCst)
            )))
        }

        fn on_session_invalidated(&self, _udid: &SimUdid, reason: SessionInvalidationReason) {
            match reason {
                SessionInvalidationReason::StaleOrRebooted => {
                    self.stale_invalidations.fetch_add(1, Ordering::SeqCst);
                }
                SessionInvalidationReason::NormalTeardown => {
                    self.normal_teardowns.fetch_add(1, Ordering::SeqCst);
                }
            }
        }

        fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
            if !self.booted.load(Ordering::SeqCst) {
                bail!("simulator {udid} is Shutdown (not Booted)");
            }
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(BootedSimInfo {
                udid: udid.clone(),
                device_name: "Mock iPhone".into(),
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
                viewport_width_pt: 402,
                viewport_height_pt: 874,
                is_iphone_duo: false,
            })
        }

        fn execute_gesture(
            &self,
            udid: &SimUdid,
            gesture: &SimSessionGesture,
        ) -> Result<SimGestureReceipt> {
            let boot_gen = self.boot_gen.load(Ordering::SeqCst);
            if let SimSessionGesture::Tap { x_pt, y_pt } = gesture {
                self.taps_by_gen
                    .lock()
                    .unwrap()
                    .push((boot_gen, *x_pt, *y_pt));
            }
            Ok(SimGestureReceipt {
                udid: udid.clone(),
                driver: format!("mock_gen_{boot_gen}"),
                command_summary: format!("gen={boot_gen}"),
            })
        }

        fn capture_png_frame(
            &self,
            _udid: &SimUdid,
            _seq: u64,
            _display: Option<SimDisplayTarget>,
        ) -> Result<SimSessionFrame> {
            bail!("unused in tap test")
        }
    }

    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440088").unwrap();
    crate::display::live::seed_unknown_device_facts_for_test(udid.as_str());
    invalidate_tree_cache(udid.as_str());
    let backend = Arc::new(MockRebootDaemonBackend {
        booted: AtomicBool::new(true),
        boot_gen: AtomicU64::new(1),
        verify_calls: AtomicUsize::new(0),
        stale_invalidations: AtomicUsize::new(0),
        normal_teardowns: AtomicUsize::new(0),
        taps_by_gen: std::sync::Mutex::new(Vec::new()),
    });
    let sessions = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let native_hid = Arc::new(NativeHidPool::new());
    let (tx, _rx) = watch::channel(false);
    let state = SimDaemonState::new(
        PathBuf::from("/tmp/unused-reboot-test.sock"),
        Duration::from_secs(60),
        sessions,
        native_hid,
        tx,
    );
    state.disable_live_ax_check_for_test();

    // Boot 1: coordinate tap succeeds and warms session on gen 1.
    let r1 = state
        .handle_request(DaemonRequest::Tap {
            udid: udid.to_string(),
            target: "100,200".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })
        .await;
    assert!(r1.ok, "boot 1 tap failed: {:?}", r1.error);
    assert_eq!(r1.action.unwrap().driver, "mock_gen_1");
    assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 1);

    // Cache a fresh Boot 1 snapshot `@e1` tagged with Boot 1's `lb=...` token + inspector bundle.
    let boot1_snap = crate::tree::parse_ax_json_to_snapshot(
        udid.as_str(),
        r#"[{"type":"Button","AXLabel":"General","frame":{"x":10,"y":20,"width":80,"height":40}}]"#,
    )
    .unwrap();
    save_tree_cache_for_display_with_boot_token(&boot1_snap, None, Some("lb=1795470000000001"))
        .unwrap();
    state.snapshots.lock().await.insert(
        SimDaemonState::snapshot_cache_key(&udid, None),
        CachedSnapshot {
            snapshot: boot1_snap.clone(),
            expires_at: Instant::now() + DEFAULT_TREE_CACHE_TTL,
        },
    );
    state
        .active_inspect_bundle
        .lock()
        .await
        .insert(udid.clone(), "com.example.Boot1".into());

    // Simulate simulator shutdown + reboot to Boot 2 without stopping the daemon.
    backend.boot_gen.store(2, Ordering::SeqCst);

    // Tapping Boot 1's `@e1` after reboot MUST evict the stale snapshot & fail closed
    // (never silently tap Boot 1 coordinates on Boot 2's screen!).
    let stale_ref_resp = state
        .handle_request(DaemonRequest::Tap {
            udid: udid.to_string(),
            target: "@e1".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })
        .await;
    assert!(
        !stale_ref_resp.ok,
        "Boot 1 @e1 ref must be evicted and rejected after simulator reboot"
    );
    assert!(stale_ref_resp
        .error
        .as_deref()
        .unwrap_or("")
        .contains("expired"));
    assert!(state.snapshots.lock().await.is_empty());
    assert!(state.active_inspect_bundle.lock().await.is_empty());

    // Cold daemon restart within 30s of Boot 1's disk cache MUST ALSO reject a Boot 1 disk
    // `@e1` cache when the simulator is now running Boot 2!
    save_tree_cache_for_display_with_boot_token(&boot1_snap, None, Some("lb=1795470000000001"))
        .unwrap();
    let cold_sessions = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let (tx2, _rx2) = watch::channel(false);
    let cold_state = SimDaemonState::new(
        PathBuf::from("/tmp/unused-cold-reboot-test.sock"),
        Duration::from_secs(60),
        cold_sessions,
        Arc::new(NativeHidPool::new()),
        tx2,
    );
    cold_state.disable_live_ax_check_for_test();
    let cold_stale_resp = cold_state
        .handle_request(DaemonRequest::Tap {
            udid: udid.to_string(),
            target: "@e1".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })
        .await;
    assert!(
        !cold_stale_resp.ok,
        "cold daemon must reject pre-reboot disk @e1 cache with mismatched boot token"
    );
    assert!(cold_stale_resp
        .error
        .as_deref()
        .unwrap_or("")
        .contains("invalidated by simulator reboot"));

    // Matching Boot 2 disk cache resolves cleanly on a cold daemon.
    save_tree_cache_for_display_with_boot_token(&boot1_snap, None, Some("lb=1795470000000002"))
        .unwrap();
    let cold_match_resp = cold_state
        .handle_request(DaemonRequest::Tap {
            udid: udid.to_string(),
            target: "@e1".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })
        .await;
    assert!(
        cold_match_resp.ok,
        "matching Boot 2 disk @e1 cache should succeed: {:?}",
        cold_match_resp.error
    );

    // Subsequent coordinate tap on original daemon routes cleanly through Boot 2 session!
    let r2 = state
        .handle_request(DaemonRequest::Tap {
            udid: udid.to_string(),
            target: "120,240".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })
        .await;
    assert!(r2.ok, "boot 2 tap failed: {:?}", r2.error);
    assert_eq!(r2.action.unwrap().driver, "mock_gen_2");
    assert!(backend.stale_invalidations.load(Ordering::SeqCst) >= 1);
    assert_eq!(backend.normal_teardowns.load(Ordering::SeqCst), 0);

    // Status reflects the session reconnect count.
    let st = state
        .handle_request(DaemonRequest::Status)
        .await
        .status
        .unwrap();
    assert_eq!(st.session_reconnects, 1);

    // Normal explicit ReleaseLease / disconnect uses `NormalTeardown` (not StaleOrRebooted).
    let rel = state
        .handle_request(DaemonRequest::ReleaseLease {
            udid: udid.to_string(),
        })
        .await;
    assert!(rel.ok);
    assert_eq!(backend.normal_teardowns.load(Ordering::SeqCst), 1);

    // Simulator shuts down and stays down -> tap MUST return ok: false (never false success).
    backend.booted.store(false, Ordering::SeqCst);
    let shut_resp = state
        .handle_request(DaemonRequest::Tap {
            udid: udid.to_string(),
            target: "120,240".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        })
        .await;
    assert!(!shut_resp.ok, "tap on Shutdown simulator must fail");
    assert!(shut_resp
        .error
        .as_deref()
        .unwrap_or("")
        .contains("Shutdown"));
    assert_eq!(state.sessions.active_session_count().await, 0);

    invalidate_tree_cache(udid.as_str());
    let taps = backend.taps_by_gen.lock().unwrap();
    assert_eq!(
        *taps,
        vec![(1, 100.0, 200.0), (2, 50.0, 40.0), (2, 120.0, 240.0)]
    );
}

#[test]
fn daemon_button_dispatch_prefers_native_hid_and_guards_partial_delivery() {
    let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let invalidated = AtomicUsize::new(0);
    let fallback_calls = AtomicUsize::new(0);

    // 1. Native HID success routes with `simulator_daemon_native_hid` and skips `axe`.
    let (driver, detail) = dispatch_button_native_or_fallback(
        &udid,
        Ok("native_hid(dtuhid_xpc) button 'home' (page=0x0c, usage=0x40)".into()),
        || {
            invalidated.fetch_add(1, Ordering::SeqCst);
        },
        || {
            fallback_calls.fetch_add(1, Ordering::SeqCst);
            Ok("axe home".into())
        },
    )
    .expect("native button should succeed");
    assert_eq!(driver, "simulator_daemon_native_hid");
    assert!(detail.contains("dtuhid_xpc"));
    assert_eq!(invalidated.load(Ordering::SeqCst), 0);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);

    // 2. Pre-delivery failure invalidates handle and falls back cleanly to `axe`.
    let (fb_driver, fb_detail) = dispatch_button_native_or_fallback(
        &udid,
        Err(HidGestureError::pre_delivery("dtuhid_button", "service unavailable").into()),
        || {
            invalidated.fetch_add(1, Ordering::SeqCst);
        },
        || {
            fallback_calls.fetch_add(1, Ordering::SeqCst);
            Ok("pressed hardware button 'home'".into())
        },
    )
    .expect("pre-delivery error should fall back to axe");
    assert_eq!(fb_driver, "simulator_daemon_axe");
    assert!(fb_detail.contains("home"));
    assert_eq!(invalidated.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);

    // 3. Partial delivery (after button_down) MUST NEVER replay via `axe`.
    let err = dispatch_button_native_or_fallback(
        &udid,
        Err(HidGestureError::partial_delivery("button_up", "XPC barrier timed out").into()),
        || {
            invalidated.fetch_add(1, Ordering::SeqCst);
        },
        || {
            fallback_calls.fetch_add(1, Ordering::SeqCst);
            Ok("axe duplicate".into())
        },
    )
    .expect_err("partial delivery after button_down must NOT fall back to axe");
    assert!(format!("{err:#}").contains("partial delivery"));
    assert_eq!(invalidated.load(Ordering::SeqCst), 2);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
}
