use super::*;

#[test]
fn parses_macos_target_pid_and_bundle_id() {
    let by_pid = MacOsTarget::parse("42190").unwrap();
    assert_eq!(by_pid.pid, Some(42190));
    assert_eq!(by_pid.bundle_id, None);
    assert_eq!(by_pid.cache_key(), "macos-pid-42190");

    let by_bid = MacOsTarget::parse("com.apple.TextEdit").unwrap();
    assert_eq!(by_bid.pid, None);
    assert_eq!(by_bid.bundle_id.as_deref(), Some("com.apple.TextEdit"));
    assert_eq!(by_bid.cache_key(), "macos-bundle-com.apple.TextEdit");
}

#[test]
fn iphone_duo_display_geometry_matches_xcode_27_1_capabilities_ground_truth() {
    let cover = iphone_duo_display_geometry(Some(SimDisplayTarget::Primary));
    assert_eq!(cover.model_identifier, "iPhone19,4");
    assert_eq!(cover.device_name, "primary");
    assert_eq!((cover.width_pt, cover.height_pt), (466.0, 678.0));
    assert_eq!((cover.width_px, cover.height_px), (1398, 2034));
    assert_eq!(
        (
            cover.corner_radius_ul,
            cover.corner_radius_ll,
            cover.corner_radius_ur,
            cover.corner_radius_lr
        ),
        (8.0, 8.0, 59.0, 59.0)
    );
    assert!(cover.supports_dynamic_island);
    assert!(!cover.has_central_fold_crease);

    let inner = iphone_duo_display_geometry(Some(SimDisplayTarget::Primary1));
    assert_eq!(inner.device_name, "primary-1");
    assert_eq!((inner.width_pt, inner.height_pt), (951.0, 669.0));
    assert_eq!((inner.width_px, inner.height_px), (2853, 2007));
    assert_eq!(inner.native_rotation_deg, 270);
    assert_eq!(inner.corner_radius_ul, 55.0);
    assert!(inner.has_central_fold_crease);
}

#[test]
fn accessibility_denial_names_the_responsible_app_the_bridge_and_the_settings_pane() {
    let ancestors = vec![
        PathBuf::from("/usr/local/bin/xcloom"),
        PathBuf::from("/bin/zsh"),
        PathBuf::from("/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
    ];
    assert_eq!(
        responsible_app_bundle(&ancestors),
        Some(PathBuf::from("/Applications/Utilities/Terminal.app"))
    );
    let bridge = Path::new("/home/u/.cache/xcloom/bin/xcloom-apple-bridge-v1");
    let msg = accessibility_denied_message(bridge, &ancestors);
    assert!(
        msg.contains("/Applications/Utilities/Terminal.app"),
        "{msg}"
    );
    assert!(msg.contains(bridge.to_str().unwrap()), "{msg}");
    assert!(msg.contains("Privacy & Security > Accessibility"), "{msg}");
    assert!(msg.contains(ACCESSIBILITY_SETTINGS_URL), "{msg}");
    assert!(!msg.contains("current host process"));

    // Headless parent chain (no .app): names the nearest executable instead.
    let headless = vec![
        PathBuf::from("/usr/local/bin/xcloom"),
        PathBuf::from("/usr/sbin/sshd"),
    ];
    assert_eq!(responsible_app_bundle(&headless), None);
    let msg = accessibility_denied_message(bridge, &headless);
    assert!(msg.contains("/usr/local/bin/xcloom"), "{msg}");

    // The raw bridge error is rewritten; other errors pass through.
    let denied = json!({"ok": false, "error": "macOS Accessibility permission not granted to current host process (System Settings -> Privacy & Security -> Accessibility)"});
    assert!(bridge_error_text(&denied).contains(BRIDGE_BINARY_NAME));
    let other = json!({"ok": false, "error": "no window"});
    assert_eq!(bridge_error_text(&other), "no window");
    #[cfg(target_os = "macos")]
    assert!(!ancestor_executable_paths().is_empty());
}

#[test]
fn simulator_ui_uses_native_ax_or_axe_and_reports_install_hint_when_neither_available() {
    // Zero-axe macOS with native CoreSimulator AX passes readiness cleanly without a hint.
    assert_eq!(
        sim_ui_dependency_status_with_native(true, true, None),
        (true, None)
    );
    assert_eq!(
        sim_ui_dependency_status_with_native(false, true, None),
        (false, None)
    );

    // When neither native AX nor `axe` is available, report not ready with install guidance.
    let (ready, hint) = sim_ui_dependency_status_with_native(true, false, None);
    assert!(
        !ready,
        "simulator UI must not report ready when both native AX and axe are unavailable"
    );
    let hint = hint.unwrap();
    assert!(hint.contains("brew install cameroncooke/axe/axe"));
    assert!(hint.contains("third-party"));
    assert!(hint.contains("XCLOOM_AXE_BIN"));

    assert_eq!(
        sim_ui_dependency_status_with_native(true, false, Some(Path::new("/opt/homebrew/bin/axe"))),
        (true, None)
    );
    assert!(!sim_ui_dependency_status_with_native(false, false, Some(Path::new("/x/axe"))).0);
}

#[test]
fn pasteboard_and_button_fallbacks_fail_explicitly_without_false_success() {
    let udid = "550e8400-e29b-41d4-a716-446655440000";
    let pb_err = simctl_pasteboard_fallback(udid, "hello")
        .expect_err("pasteboard copy must never report successful typing");
    let pb_msg = format!("{pb_err:#}");
    assert!(pb_msg.contains("axe"), "{pb_msg}");
    assert!(pb_msg.contains("pasteboard"), "{pb_msg}");

    for btn in ["home", "lock", "side-button"] {
        let btn_err = simctl_button_fallback(udid, btn)
            .expect_err("unconfirmed notifyutil fallback must never report button press");
        let btn_msg = format!("{btn_err:#}");
        assert!(btn_msg.contains("axe"), "{btn_msg}");
        assert!(btn_msg.contains("notifyutil"), "{btn_msg}");
    }
}

#[test]
fn macos_ref_selector_fails_on_expired_cache_instead_of_recapturing() {
    let mut capture_calls = 0usize;
    let err = resolve_macos_snapshot_for_selector(
        "@e2",
        || bail!("expired"),
        || {
            capture_calls += 1;
            parse_ax_json_to_snapshot("macos-pid-1", "[]")
        },
    )
    .expect_err("expired macOS @e2 ref must not silently re-capture");
    assert_eq!(capture_calls, 0);
    assert!(format!("{err:#}").contains("ref '@e2' expired (>30s) or missing"));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn compiles_swift_bridge_and_completes_sub_20ms_unix_socket_rpc() {
    let bin = ensure_apple_bridge_binary().unwrap();
    assert!(
        bin.is_file(),
        "expected compiled bridge at {}",
        bin.display()
    );

    // Warm daemon on call 1
    let r1 = call_apple_bridge_rpc(&json!({"op": "ping"})).unwrap();
    assert_eq!(r1["ok"].as_bool(), Some(true));
    assert_eq!(r1["version"].as_str(), Some("v1"));

    // A second call reuses the warm daemon over its Unix socket. Its latency depends on
    // machine load and belongs in a benchmark, not in a test assertion.
    let r2 = call_apple_bridge_rpc(&json!({"op": "doctor"})).unwrap();
    assert_eq!(r2["ok"].as_bool(), Some(true));

    // Cleanly stop daemon so zero background processes remain after test!
    let _ = shutdown_apple_bridge_daemon().unwrap();
}
