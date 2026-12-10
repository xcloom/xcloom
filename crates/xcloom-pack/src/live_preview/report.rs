//! Pure live-preview packaging helpers (`Info.plist` keys, URL schemes) and session exit-status
//! verdict evaluators for `xcloom preview --live`.

use super::events::{terminal_outcome, HotWaitOutcome, LiveEvent};
use super::session::LivePreviewStats;
use serde_json::Value;
use std::collections::BTreeMap;

/// URL schemes the `.dev` app registers: `xcloom`, so a pairing link opened in Safari or the
/// Camera reaches the injected runtime (it handles `xcloom://pair` and `xcloom://edge-pair`
/// from `scene(_:openURLContexts:)` and cold-start URL contexts, with an approval sheet).
pub fn preview_url_schemes(no_runtime: bool) -> Vec<String> {
    if no_runtime {
        Vec::new()
    } else {
        vec!["xcloom".to_string()]
    }
}

/// `Info.plist` keys written into the `.dev` app. All of them are public: the room token and pair
/// secret must never travel inside an IPA that the relay stores and anyone with the install link
/// can download. Written: the host public key (the app pins it); in relay mode the relay base URL
/// (`XCLoomRelayUrl`), and with `--live` the pairing claim id (`XCLoomPairClaimId`) the app
/// exchanges a 6-digit code against. The tunnel URL and room ID (`XCLoomTunnelUrl`,
/// `XCLoomRoomId`) stay out, because the runtime treats a partial set of those keys as an
/// incomplete configuration and would then ignore a pairing it saved from the pairing link.
pub fn preview_pairing_plist(
    host_pubkey_b64: Option<&str>,
    no_runtime: bool,
    relay_url: Option<&str>,
    pair_claim_id: Option<&str>,
) -> BTreeMap<String, String> {
    let mut keys = BTreeMap::new();
    if no_runtime {
        return keys;
    }
    if let Some(pub_b64) = host_pubkey_b64 {
        keys.insert("XCLoomHostPubkey".to_string(), pub_b64.to_string());
    }
    if let Some(url) = relay_url {
        keys.insert(crate::ota::PLIST_KEY_RELAY_URL.to_string(), url.to_string());
        if let Some(claim_id) = pair_claim_id {
            keys.insert(
                crate::ota::PLIST_KEY_PAIR_CLAIM_ID.to_string(),
                claim_id.to_string(),
            );
        }
    }
    keys
}

/// Computed status summary for folding a live preview loop run into the preview JSON report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivePreviewSummaryVerdict {
    pub live_ok: bool,
    pub once_failed: bool,
    pub status_override: Option<&'static str>,
}

/// Evaluate whether a finished live preview loop succeeded, degraded, or failed its `--once` pass.
pub fn evaluate_live_preview_summary(
    stats: &LivePreviewStats,
    outcomes: &[LiveEvent],
    once: bool,
) -> LivePreviewSummaryVerdict {
    let last_outcome = outcomes
        .iter()
        .rev()
        .find_map(|e| terminal_outcome(&e.kind));
    let once_failed = once && last_outcome.is_some_and(|(_, o)| o != HotWaitOutcome::Applied);
    let live_ok = stats.failed == 0 && !stats.degraded && !once_failed;
    let status_override = if stats.degraded {
        Some("degraded")
    } else if once_failed {
        Some("failed")
    } else {
        None
    };
    LivePreviewSummaryVerdict {
        live_ok,
        once_failed,
        status_override,
    }
}

/// The error text of the last settled attempt in `rep["live_outcomes"]`, if it failed.
pub fn last_live_report_failure_detail(rep: &Value) -> Option<String> {
    let last = rep["live_outcomes"]
        .as_array()?
        .iter()
        .rev()
        .find(|e| e["gen"].is_u64() || e["event"] == serde_json::json!("needs_full_ota"))?;
    match last["event"].as_str()? {
        "applied" => None,
        "compile_failed" | "apply_failed" => last["error"].as_str().map(str::to_string),
        "needs_full_ota" => Some(format!(
            "needs a full .dev reinstall: {}",
            last["reasons"]
                .as_array()
                .map(|r| r
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", "))
                .unwrap_or_default()
        )),
        other => Some(format!("ended with {other}")),
    }
}

/// Structured exit decision for a preview report after `--live` completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LivePreviewExitVerdict {
    Ok,
    Degraded {
        consecutive_failures: u64,
        detail: String,
    },
    OnceFailed {
        detail: String,
    },
}

/// Pure exit-status evaluator for a finished `xcloom preview --live` JSON report.
pub fn evaluate_live_preview_report_exit(rep: &Value, once: bool) -> LivePreviewExitVerdict {
    if rep["live"] != serde_json::json!(true) {
        return LivePreviewExitVerdict::Ok;
    }
    let degraded = rep["live_stats"]["degraded"].as_bool().unwrap_or(false);
    let detail = last_live_report_failure_detail(rep);
    if degraded {
        let consecutive_failures = rep["live_stats"]["consecutive_failures"]
            .as_u64()
            .unwrap_or(0);
        return LivePreviewExitVerdict::Degraded {
            consecutive_failures,
            detail: detail.unwrap_or_else(|| {
                "consecutive hot-reload failures exceeded --max-failures".to_string()
            }),
        };
    }
    if once && (detail.is_some() || rep["ok"] == serde_json::json!(false)) {
        return LivePreviewExitVerdict::OnceFailed {
            detail: detail.unwrap_or_else(|| "hot-reload batch failed".to_string()),
        };
    }
    LivePreviewExitVerdict::Ok
}

#[cfg(test)]
mod tests {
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
}
