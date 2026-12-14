use super::*;

#[test]
fn preview_pairing_plist_omits_secrets_and_respects_no_runtime() {
    assert!(preview_url_schemes(true).is_empty());
    assert_eq!(preview_url_schemes(false), vec!["xcloom"]);

    assert!(preview_pairing_plist(
        Some("BHostPub"),
        true,
        Some("https://relay.example.com"),
        Some("claim-1")
    )
    .is_empty());

    let keys = preview_pairing_plist(
        Some("BHostPub"),
        false,
        Some("https://relay.example.com"),
        Some("claim-1"),
    );
    assert_eq!(
        keys.get("XCLoomHostPubkey").map(String::as_str),
        Some("BHostPub")
    );
    assert_eq!(
        keys.get(crate::ota::PLIST_KEY_RELAY_URL)
            .map(String::as_str),
        Some("https://relay.example.com")
    );
    assert_eq!(
        keys.get(crate::ota::PLIST_KEY_PAIR_CLAIM_ID)
            .map(String::as_str),
        Some("claim-1")
    );
    assert!(!keys.contains_key("XCLoomRoomToken"));
    assert!(!keys.contains_key("XCLoomPairSecret"));
}

#[test]
fn live_preview_exit_verdict_covers_ok_degraded_and_once_failed() {
    let ok_rep = serde_json::json!({
        "live": true,
        "ok": true,
        "live_stats": { "degraded": false, "consecutive_failures": 0 },
        "live_outcomes": [{ "gen": 1, "event": "applied" }]
    });
    assert_eq!(
        evaluate_live_preview_report_exit(&ok_rep, true),
        LivePreviewExitVerdict::Ok
    );

    let degraded_rep = serde_json::json!({
        "live": true,
        "ok": false,
        "live_stats": { "degraded": true, "consecutive_failures": 5 },
        "live_outcomes": [{ "gen": 2, "event": "compile_failed", "error": "type mismatch" }]
    });
    assert_eq!(
        evaluate_live_preview_report_exit(&degraded_rep, false),
        LivePreviewExitVerdict::Degraded {
            consecutive_failures: 5,
            detail: "type mismatch".to_string(),
        }
    );

    let once_ota_rep = serde_json::json!({
        "live": true,
        "ok": false,
        "live_stats": { "degraded": false, "consecutive_failures": 0 },
        "live_outcomes": [{ "event": "needs_full_ota", "reasons": ["stored property added"] }]
    });
    assert_eq!(
        evaluate_live_preview_report_exit(&once_ota_rep, true),
        LivePreviewExitVerdict::OnceFailed {
            detail: "needs a full .dev reinstall: stored property added".to_string(),
        }
    );
}
