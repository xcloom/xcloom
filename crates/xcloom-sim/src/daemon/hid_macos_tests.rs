use super::*;
use crate::daemon::should_fallback_to_axe;

#[test]
fn xpc_barrier_wait_returns_error_on_timeout_and_ok_on_signal() {
    assert!(check_barrier_wait_result(0, DTU_XPC_BARRIER_TIMEOUT_MS).is_ok());

    let err = check_barrier_wait_result(1, DTU_XPC_BARRIER_TIMEOUT_MS)
        .expect_err("non-zero dispatch_semaphore_wait must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("native HID XPC delivery barrier timed out after 1500ms"),
        "unexpected error: {msg}"
    );
    let typed = err.downcast_ref::<HidGestureError>().unwrap();
    assert!(typed.delivered_partial);
    assert!(!should_fallback_to_axe(&err));
}

#[test]
fn tap_and_drag_classify_pre_delivery_vs_post_touch_down_failures() {
    // Pre-delivery failure on touch_down -> safe to fall back to `axe` and no release sent.
    let mut pre_releases = 0usize;
    let pre = run_tap_sequence(
        |ev| {
            if ev == NS_EVENT_LEFT_MOUSE_DOWN {
                Err(HidGestureError::pre_delivery("xpc_envelope", "alloc failed").into())
            } else {
                Ok(())
            }
        },
        || {},
        || {
            pre_releases += 1;
        },
    )
    .unwrap_err();
    assert_eq!(pre_releases, 0);
    assert!(should_fallback_to_axe(&pre));
    assert!(
        !pre.downcast_ref::<HidGestureError>()
            .unwrap()
            .delivered_partial
    );

    // Post-touch-down failure on touch_up -> NEVER safe to fall back to `axe`, releases touch.
    let mut post_releases = 0usize;
    let post = run_tap_sequence(
        |ev| {
            if ev == NS_EVENT_LEFT_MOUSE_UP {
                Err(anyhow::anyhow!("touch_up XPC write failed"))
            } else {
                Ok(())
            }
        },
        || {},
        || {
            post_releases += 1;
        },
    )
    .unwrap_err();
    assert_eq!(post_releases, 1);
    assert!(!should_fallback_to_axe(&post));
    let typed = post.downcast_ref::<HidGestureError>().unwrap();
    assert!(typed.delivered_partial);
    assert_eq!(typed.phase, "touch_up");

    // Drag failure on intermediate touch_move after touch_down -> partial delivery + touch release.
    let mut calls = 0usize;
    let mut released_at = None;
    let drag_err = run_drag_sequence(
        &[(10.0, 20.0), (100.0, 200.0)],
        4,
        |_x, _y, ev| {
            calls += 1;
            if ev == NS_EVENT_LEFT_MOUSE_DRAGGED && calls == 3 {
                Err(anyhow::anyhow!("move barrier failed"))
            } else {
                Ok(())
            }
        },
        || {},
        |rx, ry| {
            released_at = Some((rx, ry));
        },
    )
    .unwrap_err();
    assert!(
        released_at.is_some(),
        "mid-drag failure must emit best-effort touch-up"
    );
    assert!(!should_fallback_to_axe(&drag_err));
    let drag_typed = drag_err.downcast_ref::<HidGestureError>().unwrap();
    assert!(drag_typed.delivered_partial);
    assert_eq!(drag_typed.phase, "touch_move");

    // Key failure on key_up after key_down -> partial delivery.
    let key_err =
        run_key_sequence(|| Ok(()), || {}, || Err(anyhow::anyhow!("key_up failed"))).unwrap_err();
    assert!(!should_fallback_to_axe(&key_err));
    assert!(
        key_err
            .downcast_ref::<HidGestureError>()
            .unwrap()
            .delivered_partial
    );
}

#[test]
fn warm_hid_handle_health_reconnects_on_boot_change_or_dead_transport() {
    // Real Xcode 27.2 `lastBootedAt` microsecond tokens (`lb=<us>`).
    assert_eq!(
        evaluate_handle_health(
            Some("lb=1795470000123456"),
            Some("lb=1795470000123456"),
            false
        ),
        HandleHealth::Reuse
    );
    assert_eq!(
        evaluate_handle_health(
            Some("lb=1795470000123456"),
            Some("lb=1795470055654321"),
            false
        ),
        HandleHealth::Reconnect("boot_generation_changed")
    );
    // Composite `bootSessionUUID` + `bootGeneration` tokens.
    assert_eq!(
        evaluate_handle_health(Some("bs=AAA;gen=1"), Some("bs=AAA;gen=1"), false),
        HandleHealth::Reuse
    );
    assert_eq!(
        evaluate_handle_health(Some("bs=AAA;gen=1"), Some("bs=BBB;gen=2"), false),
        HandleHealth::Reconnect("boot_generation_changed")
    );
    assert_eq!(
        evaluate_handle_health(Some(""), Some("lb=1795470000123456"), false),
        HandleHealth::Reconnect("boot_generation_changed")
    );
    assert_eq!(
        evaluate_handle_health(None, Some("lb=1795470000123456"), false),
        HandleHealth::Reconnect("boot_generation_changed")
    );
    // When live boot token is unavailable on older SDK, keep reusing while transport is alive,
    // but still reconnect immediately if XPC transport died.
    assert_eq!(
        evaluate_handle_health(Some("lb=1795470000123456"), None, false),
        HandleHealth::Reuse
    );
    assert_eq!(
        evaluate_handle_health(None, None, false),
        HandleHealth::Reuse
    );
    assert_eq!(
        evaluate_handle_health(
            Some("lb=1795470000123456"),
            Some("lb=1795470000123456"),
            true
        ),
        HandleHealth::Reconnect("hid_transport_invalidated")
    );
    assert_eq!(
        evaluate_handle_health(None, None, true),
        HandleHealth::Reconnect("hid_transport_invalidated")
    );
}

#[test]
fn bounded_retry_only_runs_once_for_pre_delivery_dead_transport() {
    let pre_err: anyhow::Error =
        HidGestureError::pre_delivery("xpc_connection", "dtuhidd XPC invalidated").into();
    let partial_err: anyhow::Error =
        HidGestureError::partial_delivery("xpc_barrier", "dtuhidd died mid-gesture").into();

    assert!(should_retry_pre_delivery_dead_transport(&pre_err, true, 0));
    assert!(!should_retry_pre_delivery_dead_transport(&pre_err, true, 1));
    assert!(!should_retry_pre_delivery_dead_transport(
        &pre_err, false, 0
    ));
    assert!(!should_retry_pre_delivery_dead_transport(
        &partial_err,
        true,
        0
    ));
}

#[test]
fn resolve_button_code_maps_all_coredevice_consumer_usages_and_watch_side_button() {
    let ios = SimPlatformFamily::Ios;
    let watch = SimPlatformFamily::WatchOs;
    let tv = SimPlatformFamily::TvOs;
    let vision = SimPlatformFamily::VisionOs;

    // Verify touch digitizer target (`0x32`) stays distinct from button targets (`0x33` / `0x15`).
    assert_eq!(INDIGO_TARGET_HARDWARE, 0x32);
    assert_eq!(legacy_button_target(ios), 0x33);
    assert_eq!(legacy_button_target(watch), 0x33);
    assert_eq!(legacy_button_target(vision), 0x33);
    assert_eq!(legacy_button_target(tv), 0x15);

    let home_ios = resolve_button_code("home", ios).unwrap();
    assert_eq!(home_ios.normalized, "home");
    assert_eq!((home_ios.usage_page, home_ios.usage_code), (0x0C, 0x40));
    assert_eq!(home_ios.legacy_button_code, Some(INDIGO_BUTTON_HOME));
    assert_eq!(home_ios.legacy_target, INDIGO_TARGET_BUTTON);

    let home_tv = resolve_button_code("home", tv).unwrap();
    assert_eq!(home_tv.legacy_target, INDIGO_TARGET_TV_BUTTON);

    let crown_watch = resolve_button_code("digital-crown", watch).unwrap();
    assert_eq!(crown_watch.normalized, "home");
    assert_eq!(
        (crown_watch.usage_page, crown_watch.usage_code),
        (0x0C, 0x40)
    );
    assert_eq!(
        crown_watch.legacy_button_code,
        Some(INDIGO_BUTTON_WATCH_HOME)
    );
    assert_eq!(crown_watch.legacy_target, INDIGO_TARGET_BUTTON);

    let lock = resolve_button_code("power", ios).unwrap();
    assert_eq!(lock.normalized, "lock");
    assert_eq!((lock.usage_page, lock.usage_code), (0x0C, 0x30));
    assert_eq!(lock.legacy_button_code, Some(INDIGO_BUTTON_LOCK));

    let side_ios = resolve_button_code("side-button", ios).unwrap();
    assert_eq!(side_ios.normalized, "side-button");
    assert_eq!((side_ios.usage_page, side_ios.usage_code), (0x0C, 0x30));
    assert_eq!(side_ios.legacy_button_code, Some(INDIGO_BUTTON_LOCK));

    let side_watch = resolve_button_code("side-button", watch).unwrap();
    assert_eq!(side_watch.normalized, "side-button");
    assert_eq!((side_watch.usage_page, side_watch.usage_code), (0x0C, 0x95));
    assert_eq!(
        side_watch.legacy_button_code,
        Some(INDIGO_BUTTON_WATCH_SIDE)
    );

    let siri = resolve_button_code("siri", ios).unwrap();
    assert_eq!(siri.normalized, "siri");
    assert_eq!((siri.usage_page, siri.usage_code), (0x0C, 0xCF));
    assert_eq!(siri.legacy_button_code, None);

    let pay = resolve_button_code("apple-pay", ios).unwrap();
    assert_eq!(pay.normalized, "apple-pay");
    assert_eq!((pay.usage_page, pay.usage_code), (0x0C, 0x1BA));
    assert_eq!(pay.legacy_button_code, None);

    assert!(resolve_button_code("nonexistent-btn", ios).is_err());
}

#[test]
fn run_button_sequence_reports_button_phases_and_triggers_best_effort_release_on_partial() {
    // Pre-delivery failure on button_down: reports `button_down`, allows axe fallback, NO release.
    let mut released = false;
    let err = run_button_sequence(
        || Err(HidGestureError::pre_delivery("dtuhid_button", "missing service").into()),
        || panic!("dwell must not run after button_down failure"),
        || panic!("button_up must not run after button_down failure"),
        || released = true,
    )
    .unwrap_err();
    assert!(!released);
    assert!(should_fallback_to_axe(&err));
    let typed = err.downcast_ref::<HidGestureError>().unwrap();
    assert_eq!(typed.phase, "dtuhid_button");
    assert!(!typed.delivered_partial);

    // Partial-delivery failure on button_down (e.g. XPC barrier timeout after sending down):
    // triggers best-effort release so button never stays stuck pressed!
    let mut released = false;
    let err = run_button_sequence(
        || Err(HidGestureError::partial_delivery("xpc_barrier", "barrier timeout").into()),
        || panic!("dwell must not run"),
        || panic!("button_up must not run"),
        || released = true,
    )
    .unwrap_err();
    assert!(released);
    assert!(!should_fallback_to_axe(&err));

    // Failure on button_up after button_down succeeded: reports `button_up`, partial delivery,
    // blocks axe fallback, AND triggers best-effort release.
    let mut released = false;
    let err = run_button_sequence(
        || Ok(()),
        || {},
        || Err(anyhow::anyhow!("button_up failed")),
        || released = true,
    )
    .unwrap_err();
    assert!(released);
    assert!(!should_fallback_to_axe(&err));
    let typed = err.downcast_ref::<HidGestureError>().unwrap();
    assert_eq!(typed.phase, "button_up");
    assert!(typed.delivered_partial);
}

#[test]
fn maps_ascii_characters_to_usb_hid_keycodes_and_shift_flags() {
    assert_eq!(ascii_char_to_hid('a'), Some((4, false)));
    assert_eq!(ascii_char_to_hid('z'), Some((29, false)));
    assert_eq!(ascii_char_to_hid('A'), Some((4, true)));
    assert_eq!(ascii_char_to_hid('Z'), Some((29, true)));
    assert_eq!(ascii_char_to_hid('1'), Some((30, false)));
    assert_eq!(ascii_char_to_hid('0'), Some((39, false)));
    assert_eq!(ascii_char_to_hid('!'), Some((30, true)));
    assert_eq!(ascii_char_to_hid('@'), Some((31, true)));
    assert_eq!(ascii_char_to_hid(' '), Some((0x2C, false)));
    assert_eq!(ascii_char_to_hid('\n'), Some((0x28, false)));
    assert_eq!(ascii_char_to_hid('\t'), Some((0x2B, false)));
    assert_eq!(ascii_char_to_hid('.'), Some((0x37, false)));
    assert_eq!(ascii_char_to_hid('_'), Some((0x2D, true)));
    assert_eq!(ascii_char_to_hid('中'), None);
    assert_eq!(ascii_char_to_hid('🚀'), None);
}

#[test]
fn normalize_crlf_for_typing_prevents_double_enter_and_preserves_lf() {
    assert_eq!(normalize_crlf_for_typing("hello\r\nworld"), "hello\nworld");
    assert_eq!(normalize_crlf_for_typing("a\r\nb\r\n\r\nc"), "a\nb\n\nc");
    let unchanged = normalize_crlf_for_typing("plain\ntext");
    assert!(matches!(
        unchanged,
        std::borrow::Cow::Borrowed("plain\ntext")
    ));
}

#[test]
fn modifier_key_up_guard_releases_on_early_error_and_skips_when_disarmed() {
    let mut released = 0usize;
    {
        let _guard = ModifierKeyUpGuard::armed(|| released += 1);
    }
    assert_eq!(released, 1, "armed guard must fire on Drop/early return");

    {
        let mut guard = ModifierKeyUpGuard::armed(|| released += 1);
        guard.disarm();
    }
    assert_eq!(released, 1, "disarmed guard must not fire on Drop");
}

#[test]
fn framework_candidates_probe_active_developer_dir_private_frameworks_first() {
    let dev = PathBuf::from("/Applications/Xcode-27.2.app/Contents/Developer");
    let cs = core_simulator_framework_candidates(&dev);
    assert_eq!(
        cs[0],
        dev.join("Library/PrivateFrameworks/CoreSimulator.framework/CoreSimulator")
    );
    let sk = simulator_kit_framework_candidates(&dev);
    assert_eq!(
        sk[0],
        dev.join("Library/PrivateFrameworks/SimulatorKit.framework/SimulatorKit")
    );
    assert_eq!(
        sk[1],
        PathBuf::from(
            "/Applications/Xcode-27.2.app/Contents/SharedFrameworks/SimulatorKit.framework/SimulatorKit"
        )
    );
}
