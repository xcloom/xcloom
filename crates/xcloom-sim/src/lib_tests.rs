use super::actions::{
    is_simctl_terminate_not_running, is_transient_simctl_launch_esrch,
    resolve_point_with_cache_policy, sim_press_button_with_axe, sim_type_text_with_axe,
};
use super::*;
use std::ffi::OsString;

#[test]
fn transient_screenshot_surface_timeout_matches_posix_code_60() {
    assert!(is_transient_screenshot_surface_timeout(
            "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=60):\nTimeout waiting for screen surfaces"
        ));
    assert!(is_transient_screenshot_surface_timeout(
        "domain=NSPOSIXErrorDomain, code=60"
    ));
    assert!(!is_transient_screenshot_surface_timeout(
        "Unable to lookup in current state: Shutdown"
    ));
}

#[test]
fn ips_udid_filter_matches_escaped_coresimulator_proc_path_and_excludes_other_sims() {
    let sample_ips = r#"{"app_name":"Sample","bug_type":"309"}
{"procName":"Sample","procPath":"\/Users\/USER\/Library\/Developer\/CoreSimulator\/Devices\/00000000-0000-4000-8000-0000000000A1\/data\/Containers\/Bundle\/Application\/00000000-0000-4000-8000-0000000000F6\/Sample.app\/Sample"}"#;
    assert!(ips_matches_udid(
        sample_ips,
        "00000000-0000-4000-8000-0000000000A1"
    ));
    assert!(ips_matches_udid(
        sample_ips,
        "00000000-0000-4000-8000-0000000000a1"
    ));
    assert!(!ips_matches_udid(
        sample_ips,
        "00000000-1111-2222-3333-444444444444"
    ));
}

#[test]
fn builds_simctl_screenshot_and_enumerate_args_for_iphone_duo_without_booting() {
    let out = Path::new("/tmp/duo_frame.png");
    let udid = "D0000000-1111-2222-3333-444444444444";

    // Default (no display override) omits `--display`
    let default_args = build_simctl_screenshot_args(udid, None, out);
    assert_eq!(
        default_args,
        vec![
            OsString::from("simctl"),
            OsString::from("io"),
            OsString::from(udid),
            OsString::from("screenshot"),
            OsString::from("--type=png"),
            OsString::from("/tmp/duo_frame.png"),
        ]
    );

    // Cover / Outer / Folded / Primary aliases place `--display=primary` BEFORE `--type=png`
    for cover_alias in ["cover", "outer", "folded", "primary", "  COVER "] {
        let args = build_simctl_screenshot_args(udid, Some(cover_alias.parse().unwrap()), out);
        assert_eq!(
            args,
            vec![
                OsString::from("simctl"),
                OsString::from("io"),
                OsString::from(udid),
                OsString::from("screenshot"),
                OsString::from("--display=primary"),
                OsString::from("--type=png"),
                OsString::from("/tmp/duo_frame.png"),
            ],
            "failed for cover alias '{cover_alias}'"
        );
    }

    // Inner / Unfolded / Main / Primary-1 aliases place `--display=primary-1` BEFORE `--type=png`
    for inner_alias in ["inner", "unfolded", "main", "primary-1", "Unfolded"] {
        let args = build_simctl_screenshot_args(udid, Some(inner_alias.parse().unwrap()), out);
        assert_eq!(
            args,
            vec![
                OsString::from("simctl"),
                OsString::from("io"),
                OsString::from(udid),
                OsString::from("screenshot"),
                OsString::from("--display=primary-1"),
                OsString::from("--type=png"),
                OsString::from("/tmp/duo_frame.png"),
            ],
            "failed for inner alias '{inner_alias}'"
        );
    }

    let enum_args = build_simctl_enumerate_args(udid);
    assert_eq!(
        enum_args,
        vec![
            OsString::from("simctl"),
            OsString::from("io"),
            OsString::from(udid),
            OsString::from("enumerate"),
        ]
    );
}

#[test]
fn typing_and_hardware_buttons_without_axe_return_explicit_unavailable_errors() {
    let udid = "550e8400-e29b-41d4-a716-446655440000";

    let type_err = sim_type_text_with_axe(udid, None, "hello")
        .expect_err("typing without axe must NOT return false success via pasteboard");
    let type_msg = format!("{type_err:#}");
    assert!(type_msg.contains("axe"), "{type_msg}");
    assert!(type_msg.contains("pasteboard"), "{type_msg}");

    for btn in ["home", "lock", "side-button", "siri", "apple-pay"] {
        let btn_err = sim_press_button_with_axe(udid, None, btn)
            .expect_err("pressing hardware button without axe must NOT claim false success");
        let btn_msg = format!("{btn_err:#}");
        assert!(btn_msg.contains("axe"), "button={btn}: {btn_msg}");
        assert!(
            !btn_msg.contains("pressed hardware button"),
            "button={btn}: {btn_msg}"
        );
    }
}

#[test]
fn wait_receipt_preserves_the_selected_center_without_echoing_screen_text() {
    let tree = tree::parse_ax_tree(
        "SIM-1",
        r#"[{"type":"Button","AXLabel":"Private note","AXValue":"Secret","frame":{"x":10,"y":20,"width":101,"height":41}}]"#,
        UiTreeFilterOptions::default(),
    )
    .unwrap();
    let node = selector::first_match("label:Private note", &tree.snapshot).unwrap();
    let id = node.ref_id.clone();
    let role = node.role.clone();
    let wait = SimWaitReport::matched("SIM-1".into(), node, std::time::Duration::from_millis(43));
    assert_eq!(
        serde_json::to_value(&wait).unwrap(),
        serde_json::json!({
            "ok": true, "udid": "SIM-1", "ref_id": id, "role": role,
            "x": 60.5, "y": 40.5, "elapsed_ms": 43
        })
    );
    assert_eq!(
        wait.to_string(),
        format!("found [{id}] {role} at (60,40) after 43 ms")
    );
}

#[test]
fn expired_or_missing_ref_selector_fails_instead_of_recapturing_renumbered_tree() {
    let mut capture_calls = 0usize;
    let err = resolve_point_with_cache_policy(
            "@e1",
            selector::SelectOptions::default(),
            || bail!("cache expired"),
            || {
                capture_calls += 1;
                tree::parse_ax_tree(
                    "SIM-1",
                    r#"[{"type":"Button","AXLabel":"Wrong","frame":{"x":0,"y":0,"width":50,"height":50}}]"#,
                    UiTreeFilterOptions::default(),
                )
            },
            |_x, _y| bail!("no hit test"),
        )
        .expect_err("expired @e1 ref must NOT silently recapture and click renumbered @e1");
    assert_eq!(capture_calls, 0);
    let msg = format!("{err:#}");
    assert!(msg.contains("ref '@e1' expired (>30s) or missing"), "{msg}");

    // Semantic selectors still auto-capture live trees when needed.
    let mut live_calls = 0usize;
    let resolved = resolve_point_with_cache_policy(
            "label:Submit",
            selector::SelectOptions::default(),
            || bail!("unused"),
            || {
                live_calls += 1;
                tree::parse_ax_tree(
                    "SIM-1",
                    r#"[{"type":"Button","AXLabel":"Submit","frame":{"x":10,"y":20,"width":100,"height":40}}]"#,
                    UiTreeFilterOptions::default(),
                )
            },
            |_x, _y| {
                Ok(serde_json::json!({"type": "Button", "AXLabel": "Submit",
                    "frame": {"x": 10, "y": 20, "width": 100, "height": 40}}))
            },
        )
        .unwrap();
    assert_eq!(live_calls, 1);
    let (x, y) = resolved.point;
    assert_eq!((x, y), (60.0, 40.0));
}

#[test]
fn simctl_terminate_not_running_is_distinguished_from_hard_failures() {
    assert!(is_simctl_terminate_not_running(
            "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=3):\nfound nothing to terminate"
        ));
    assert!(is_simctl_terminate_not_running("No matching processes"));
    assert!(!is_simctl_terminate_not_running(
        "Invalid device: 11111111-2222-4333-8444-555555555555"
    ));
    assert!(!is_simctl_terminate_not_running(""));
}

#[test]
fn transient_simctl_launch_esrch_retries_bounded_and_never_retries_hard_errors() {
    assert!(is_transient_simctl_launch_esrch(
            "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=3):\nThe request to open \"com.example.App\" failed.\nNo such process"
        ));
    assert!(is_transient_simctl_launch_esrch(
        "domain=NSPOSIXErrorDomain, code = 3 (ESRCH)"
    ));
    assert!(!is_transient_simctl_launch_esrch(
        "The request to open \"com.example.Missing\" failed: Application not installed"
    ));
    assert!(!is_transient_simctl_launch_esrch(
        "domain=NSPOSIXErrorDomain, code=22: Invalid argument"
    ));
    assert!(!is_transient_simctl_launch_esrch(
        "domain=NSPOSIXErrorDomain, code=2: No such file or directory"
    ));

    // 1. Transient ESRCH twice, then succeeds on 3rd attempt with exact backoff schedule.
    let mut attempts = 0usize;
    let mut sleeps = Vec::new();
    let ok_res = retry_transient_simctl_launch(
        &[200, 400, 800],
        |idx| {
            attempts += 1;
            if idx < 2 {
                Err(
                    "simctl launch failed: domain=NSPOSIXErrorDomain, code=3: No such process"
                        .to_string(),
                )
            } else {
                Ok("com.example.App: 4242".to_string())
            }
        },
        |d| sleeps.push(d.as_millis() as u64),
    )
    .expect("should recover on 3rd attempt");
    assert_eq!(ok_res, "com.example.App: 4242");
    assert_eq!(attempts, 3);
    assert_eq!(sleeps, vec![200, 400]);

    // 2. Persistent ESRCH exhausts bounded retries and fails closed with the error.
    let mut exhausted_attempts = 0usize;
    let mut exhausted_sleeps = Vec::new();
    let err = retry_transient_simctl_launch::<String, _, _>(
        &[200, 400, 800],
        |_| {
            exhausted_attempts += 1;
            Err("domain=NSPOSIXErrorDomain, code=3: No such process".to_string())
        },
        |d| exhausted_sleeps.push(d.as_millis() as u64),
    )
    .expect_err("persistent ESRCH must fail closed after bounded retries");
    assert_eq!(exhausted_attempts, 4);
    assert_eq!(exhausted_sleeps, vec![200, 400, 800]);
    assert!(format!("{err:#}").contains("code=3"));

    // 3. Hard non-ESRCH launch failure MUST fail immediately on attempt 1 with zero retries.
    let mut hard_attempts = 0usize;
    let mut hard_sleeps = Vec::new();
    let hard_err = retry_transient_simctl_launch::<String, _, _>(
        &[200, 400, 800],
        |_| {
            hard_attempts += 1;
            Err(
                "simctl launch failed: Application com.example.Missing is not installed"
                    .to_string(),
            )
        },
        |d| hard_sleeps.push(d.as_millis() as u64),
    )
    .expect_err("non-ESRCH error must fail immediately");
    assert_eq!(hard_attempts, 1);
    assert!(hard_sleeps.is_empty());
    assert!(format!("{hard_err:#}").contains("not installed"));
}

#[test]
fn parse_xy_point_accepts_valid_and_rejects_malformed() {
    assert_eq!(parse_xy_point("200,720").unwrap(), (200.0, 720.0));
    assert_eq!(parse_xy_point(" 12.5 , 340.25 ").unwrap(), (12.5, 340.25));
    assert!(parse_xy_point("200").is_err());
    assert!(parse_xy_point("200,300,400").is_err());
    assert!(parse_xy_point("-5,100").is_err());
    assert!(parse_xy_point("NaN,100").is_err());
}

#[test]
fn sim_flow_step_deserializes_drag_sleep_and_legacy_tap() {
    let json = r#"[
            {"op": "tap", "target": "200,400"},
            {"op": "drag", "from": [180.0, 720.0], "to": [180.0, 260.0], "duration_ms": 600, "steps": 50, "settle": "none"},
            {"op": "sleep", "ms": 350},
            {"op": "swipe", "direction": "up", "distance": 300.0, "settle": "none"}
        ]"#;
    let steps: Vec<SimFlowStep> = serde_json::from_str(json).unwrap();
    assert_eq!(steps.len(), 4);
    assert!(matches!(
        &steps[1],
        SimFlowStep::Drag {
            from: (180.0, 720.0),
            to: (180.0, 260.0),
            duration_ms: 600,
            steps: Some(50),
            settle: Some(SettleMode::None),
            ..
        }
    ));
    assert!(matches!(&steps[2], SimFlowStep::Sleep { ms: 350 }));
}
