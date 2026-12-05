use crate::act::*;
use crate::daemon::{DaemonActionResult, DaemonAfterSnapshot, DaemonRequest};
use crate::session::SettleMode;
use crate::telemetry::{ActionOutcome, ActionTelemetry, TreeDiffSummary};
use crate::tree::UiTreeSnapshot;
use serde_json::json;

fn req(v: serde_json::Value) -> SimActRequest {
    serde_json::from_value(v).unwrap()
}

#[test]
fn mcp_arguments_and_cli_flags_land_in_the_same_request() {
    // MCP sends the tool's arguments as they are, `action` included.
    let r = req(
        json!({"action": "swipe", "udid": "booted", "direction": "left", "distance": 120.0, "display": "inner", "after_snapshot": true}),
    );
    assert_eq!(r.action, SimActVerb::Swipe);
    let DaemonRequest::Swipe {
        distance,
        display,
        duration_ms,
        settle,
        ..
    } = daemon_request(&r).unwrap()
    else {
        panic!("swipe request expected");
    };
    // The caller's distance is used (MCP used to send 280 whatever it was given).
    assert_eq!(distance, 120.0);
    assert_eq!(display, Some(crate::display::SimDisplayTarget::Primary1));
    assert_eq!(duration_ms, DEFAULT_SWIPE_DURATION_MS);
    assert_eq!(
        settle,
        SettleMode::Stable {
            quiet_ms: 450,
            max_wait_ms: 5000
        }
    );
    // Unknown display names are rejected while deserializing, before anything runs.
    assert!(
        serde_json::from_value::<SimActRequest>(json!({"action": "tap", "display": "left"}))
            .is_err()
    );
    assert_eq!(req(json!({"action": "tap", "display": ""})).display, None);
}

#[test]
fn settle_defaults_follow_the_verb() {
    let tap = req(json!({"action": "tap", "target": "label:OK"}));
    assert_eq!(default_settle(&tap), SettleMode::None);
    let tap_snap = req(json!({"action": "tap", "target": "label:OK", "after_snapshot": true}));
    assert_eq!(
        default_settle(&tap_snap),
        SettleMode::Stable {
            quiet_ms: 300,
            max_wait_ms: 1500
        }
    );
    let ty = req(json!({"action": "type", "text": "hi", "after_snapshot": true}));
    assert_eq!(
        default_settle(&ty),
        SettleMode::Stable {
            quiet_ms: 250,
            max_wait_ms: 1500
        }
    );
    assert_eq!(
        parse_settle(Some("first_change"), SettleMode::None).unwrap(),
        SettleMode::FirstChange { max_wait_ms: 1500 }
    );
    assert!(parse_settle(Some("soon"), SettleMode::None).is_err());
}

#[test]
fn missing_verb_arguments_fail_before_sending() {
    assert!(daemon_request(&req(json!({"action": "tap"})))
        .unwrap_err()
        .to_string()
        .contains("tap needs `target`"));
    assert!(daemon_request(&req(json!({"action": "type"})))
        .unwrap_err()
        .to_string()
        .contains("type needs `text`"));
    assert!(daemon_request(&req(json!({"action": "swipe"}))).is_err());
    assert!(daemon_request(&req(json!({"action": "drag", "from": "1,2"}))).is_err());
    assert!(daemon_request(&req(
        json!({"action": "drag", "from": "1,2", "to": "3,4", "steps": 1})
    ))
    .is_err());
    let DaemonRequest::Drag { waypoints, .. } = daemon_request(&req(
        json!({"action": "drag", "from": "1,2", "via": ["5,6"], "to": "3,4"}),
    ))
    .unwrap() else {
        panic!("drag request expected");
    };
    assert_eq!(waypoints, vec![(1.0, 2.0), (5.0, 6.0), (3.0, 4.0)]);
}

fn snapshot() -> UiTreeSnapshot {
    UiTreeSnapshot {
        udid: "U".into(),
        viewport_width: 402.0,
        viewport_height: 874.0,
        element_count: 0,
        elements: Vec::new(),
    }
}

fn after(changed: Option<bool>, added: &[&str]) -> DaemonAfterSnapshot {
    DaemonAfterSnapshot {
        settled: changed.map(|_| true),
        settle_waited_ms: changed.map(|_| 300),
        changed_from_baseline: changed,
        snapshot: snapshot(),
        compact_text: String::new(),
        delta: TreeDiffSummary {
            pre_element_count: 1,
            post_element_count: 1 + added.len(),
            added_elements: added.iter().map(|s| s.to_string()).collect(),
            removed_elements: Vec::new(),
            focus_changed_to: None,
            summary: format!("+{}", added.len()),
        },
    }
}

fn daemon_result(after_snapshot: Option<DaemonAfterSnapshot>) -> DaemonActionResult {
    DaemonActionResult {
        udid: "U".into(),
        action: "tap".into(),
        driver: "simulator_daemon_native_hid".into(),
        detail: "tapped".into(),
        elapsed_ms: 5,
        settled: None,
        settle_waited_ms: None,
        after_snapshot,
    }
}

#[test]
fn a_sent_tap_is_verified_only_by_an_observed_change() {
    let v = |a| verification_from_daemon(SimActVerb::Tap, &daemon_result(a));
    assert!(matches!(v(None), Verification::Unverified { .. }));
    assert!(matches!(
        v(Some(after(Some(false), &[]))),
        Verification::Unverified { .. }
    ));
    // No settle record: no frames were compared, so pixels say nothing either way.
    assert!(matches!(
        v(Some(after(None, &[]))),
        Verification::Unverified { .. }
    ));
    assert!(matches!(
        v(Some(after(Some(true), &[]))),
        Verification::Verified { .. }
    ));
    assert!(matches!(
        v(Some(after(None, &["Button Done"]))),
        Verification::Verified { .. }
    ));
    // `type` fails unless the read-back found the text, so a returned type is verified.
    assert!(matches!(
        verification_from_daemon(SimActVerb::Type, &daemon_result(None)),
        Verification::Verified { .. }
    ));
}

#[test]
fn telemetry_results_are_verified_by_a_screen_change_or_a_tree_diff() {
    let outcome = |changed_ms, diff: Option<TreeDiffSummary>| ActionOutcome {
        udid: "U".into(),
        action: "tap".into(),
        ok: true,
        detail: "tapped".into(),
        elapsed_ms: 7,
        driver: None,
        screen_changed_ms: changed_ms,
        telemetry: diff.map(|d| ActionTelemetry {
            tree_diff: Some(d),
            ..ActionTelemetry::default()
        }),
        tree: None,
        compact_tree: None,
    };
    assert!(matches!(
        verification_from_outcome(SimActVerb::Tap, &outcome(Some(120), None)),
        Verification::Verified { .. }
    ));
    assert!(matches!(
        verification_from_outcome(SimActVerb::Tap, &outcome(None, None)),
        Verification::Unverified { .. }
    ));
    let same = after(None, &[]).delta;
    assert!(matches!(
        verification_from_outcome(SimActVerb::Tap, &outcome(None, Some(same))),
        Verification::Unverified { .. }
    ));
    let r = report_from_outcome(
        &req(json!({"action": "tap", "target": "1,2"})),
        outcome(Some(9), None),
    );
    assert!(r.delivered && r.ok);
    assert_eq!(r.screen_changed_ms, Some(9));
}

#[test]
fn report_json_keeps_the_fields_readers_use() {
    let r = report_from_daemon(
        &req(json!({"action": "tap", "target": "1,2"})),
        daemon_result(Some(after(None, &[]))),
    );
    let v = serde_json::to_value(&r).unwrap();
    for k in [
        "udid",
        "action",
        "ok",
        "driver",
        "detail",
        "elapsed_ms",
        "delivered",
        "verification",
        "after_snapshot",
    ] {
        assert!(v.get(k).is_some(), "missing {k}: {v}");
    }
    assert_eq!(v["verification"]["status"], "unverified");
    // No settle record: null, never a fabricated `true`.
    assert!(v["after_snapshot"]["changed_from_baseline"].is_null());
    assert!(v["after_snapshot"]["settled"].is_null());
}
