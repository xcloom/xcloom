use super::*;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;

async fn spawn_whoami() -> String {
    let app = Router::new().route(
        "/v1/auth/whoami",
        get(|headers: HeaderMap| async move {
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer tok_good") => Json(json!({
                    "ok": true, "org_slug": "acme", "slot_id": "acme", "plan_id": "pro",
                    "auth_kind": "cloud_token", "token_id": "tok_a", "token_name": "laptop",
                    "scopes": ["ci", "cas", "preview"]
                }))
                .into_response(),
                Some("Bearer tok_paused") => (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "code": "slot_paused", "detail": "slot paused" })),
                )
                    .into_response(),
                Some("Bearer tok_removed") => (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "code": "token_owner_not_member",
                        "detail": "token owner is no longer a member of this workspace"
                    })),
                )
                    .into_response(),
                Some("Bearer tok_held") => (
                    StatusCode::PAYMENT_REQUIRED,
                    Json(json!({
                        "code": "payer_plan_inactive",
                        "reason": "past_due_expired",
                        "detail": "team workspace payer billing is past due beyond the 3-day grace period"
                    })),
                )
                    .into_response(),
                Some("Bearer tok_grace") => Json(json!({
                    "ok": true,
                    "org_slug": "acme-team",
                    "slot_id": "acme-team",
                    "plan_id": "team",
                    "auth_kind": "cloud_token",
                    "token_id": "tok_g",
                    "token_name": "laptop",
                    "scopes": ["ci", "cas"],
                    "billing_status": "past_due",
                    "payer_grace_until": 1_764_858_600.0
                }))
                .into_response(),
                _ => (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "detail": "invalid bearer token" })),
                )
                    .into_response(),
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn live_probe_reports_org_plan_and_token() {
    let base = spawn_whoami().await;
    let p = probe_whoami(&format!("{base}/"), "tok_good", PROBE_TIMEOUT).await;
    assert_eq!(p["status"], "ok");
    assert_eq!(p["org"], "acme");
    assert_eq!(
        format_line(&p),
        "  [ok] XCLoom Cloud         : org acme (pro) · token tok_a (laptop; scopes: ci, cas, preview)"
    );
    assert!(health_findings(&json!({ "cloud_probe": p })).is_empty());
}

#[tokio::test]
async fn revoked_token_is_a_warning_with_login_remediation() {
    let base = spawn_whoami().await;
    let p = probe_whoami(&base, "tok_revoked", PROBE_TIMEOUT).await;
    assert_eq!(p["status"], "unauthorized");
    assert_eq!(
        format_line(&p),
        "  [!!] XCLoom Cloud         : token expired or revoked (run `xcloom login`)"
    );
    let findings = health_findings(&json!({ "cloud_probe": p }));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].check, "cloud_auth");
    assert_eq!(
        findings[0].remediation.as_deref(),
        Some("run `xcloom login`")
    );

    let paused = probe_whoami(&base, "tok_paused", PROBE_TIMEOUT).await;
    assert_eq!(paused["status"], "forbidden");
    assert_eq!(paused["code"], "slot_paused");
    let paused_line = format_line(&paused);
    assert!(
        paused_line.contains("workspace paused by an operator (slot_paused"),
        "{paused_line}"
    );
    let paused_findings = health_findings(&json!({ "cloud_probe": paused }));
    assert_eq!(paused_findings.len(), 1);
    assert!(paused_findings[0].message.contains("slot_paused"));

    let removed = probe_whoami(&base, "tok_removed", PROBE_TIMEOUT).await;
    assert_eq!(removed["status"], "unauthorized");
    assert_eq!(removed["code"], "token_owner_not_member");
    let removed_line = format_line(&removed);
    assert!(
        removed_line.contains("no longer a member of this workspace"),
        "{removed_line}"
    );
    let removed_findings = health_findings(&json!({ "cloud_probe": removed }));
    assert_eq!(removed_findings.len(), 1);
    assert!(removed_findings[0]
        .message
        .contains("token_owner_not_member"));
    assert!(removed_findings[0]
        .remediation
        .as_deref()
        .unwrap_or("")
        .contains("xcloom login --workspace"));

    // The doctor summary turns the finding into a warning.
    let health = crate::doctor_cli::evaluate_doctor_health(
        &json!({ "os": "linux", "cloud_probe": { "status": "unauthorized" } }),
        false,
    );
    assert!(health.warnings.iter().any(|w| w.check == "cloud_auth"));
}

#[tokio::test]
async fn a_server_that_never_answers_is_unreachable_within_the_budget() {
    // Accepts the connection and holds it without answering.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let hold = release.clone();
    let server = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        hold.notified().await;
    });
    let p = probe_whoami(
        &format!("http://{addr}"),
        "tok_good",
        Duration::from_millis(100),
    )
    .await;
    assert_eq!(p["status"], "unreachable");
    assert_eq!(p["detail"], "no answer within 0.1s");
    assert!(format_line(&p).starts_with("  [--] XCLoom Cloud         : http://"));
    assert!(health_findings(&json!({ "cloud_probe": p })).is_empty());
    release.notify_one();
    server.await.unwrap();
}

#[tokio::test]
async fn offline_skips_the_request() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    // A URL nothing listens on: a request would fail, `--offline` must not send one.
    env.set("XCLOOM_CLOUD_URL", "http://127.0.0.1:9")
        .set("XCLOOM_TOKEN", "tok_good")
        .set("XCLOOM_CLOUD_CONFIG", td.path().join("cloud.json"));
    let p = probe_configured_cloud(true).await.unwrap();
    drop(env);
    assert_eq!(p["status"], "skipped");
    assert_eq!(
        format_line(&p),
        "  [--] XCLoom Cloud         : live check skipped (--offline)"
    );
}

#[tokio::test]
async fn payer_hold_and_past_due_grace_surface_doctor_warnings() {
    let base = spawn_whoami().await;

    let held = probe_whoami(&base, "tok_held", PROBE_TIMEOUT).await;
    assert_eq!(held["status"], "held");
    assert_eq!(held["code"], "payer_plan_inactive");
    assert!(
        format_line(&held).contains("workspace on billing hold (payer_plan_inactive:"),
        "{}",
        format_line(&held)
    );
    let held_findings = health_findings(&json!({ "cloud_probe": held }));
    assert_eq!(held_findings.len(), 1);
    assert!(held_findings[0].message.contains("payer_plan_inactive"));

    let grace = probe_whoami(&base, "tok_grace", PROBE_TIMEOUT).await;
    assert_eq!(grace["status"], "ok");
    let grace_line = format_line(&grace);
    assert!(grace_line.contains("[!!]"), "{grace_line}");
    assert!(grace_line.contains("past_due grace until"), "{grace_line}");
    let grace_findings = health_findings(&json!({ "cloud_probe": grace }));
    assert_eq!(grace_findings.len(), 1);
    assert!(grace_findings[0].message.contains("3-day grace until"));
}

#[test]
fn doctor_cloud_warns_non_blocking_on_sdk_build_version_drift() {
    let report = json!({
        "sdk_manifest": { "sdk_build_version": "23B80" },
        "cloud_probe": {
            "status": "ok",
            "cluster_toolchains": [
                { "xcode_version": "26.2", "xcode_build": "17C52", "sdk_build_version": "23C54" }
            ]
        }
    });
    let findings = health_findings(&report);
    let drift = findings
        .iter()
        .find(|f| f.check == "toolchain_drift")
        .expect("expected toolchain_drift finding");
    assert_eq!(drift.severity, "warn");
    assert!(drift.message.contains("23B80") && drift.message.contains("23C54"));

    // Matching SDK build version emits no drift finding.
    let matched = json!({
        "sdk_manifest": { "sdk_build_version": "23C54" },
        "cloud_probe": {
            "status": "ok",
            "cluster_toolchains": [
                { "xcode_version": "26.2", "xcode_build": "17C52", "sdk_build_version": "23C54" }
            ]
        }
    });
    assert!(
        health_findings(&matched)
            .iter()
            .all(|f| f.check != "toolchain_drift"),
        "matching SDK build must not emit toolchain_drift"
    );

    // Worker-reported sdk_build_version with ANSI CSI/OSC and control chars is sanitized before display.
    assert_eq!(
        sanitize_sdk_build_version("\x1b[31m23C54\x1b[0m\r\n\x1b]0;pwn\x07\x08"),
        "23C54"
    );
    let injected = json!({
        "sdk_manifest": { "sdk_build_version": "23B80" },
        "cloud_probe": {
            "status": "ok",
            "cluster_toolchains": [
                { "xcode_version": "26.2", "xcode_build": "17C52", "sdk_build_version": "\x1b[31m23C54\x1b[0m\x1b]0;title\x07\n" }
            ]
        }
    });
    let inj_findings = health_findings(&injected);
    let inj_drift = inj_findings
        .iter()
        .find(|f| f.check == "toolchain_drift")
        .expect("expected sanitized drift finding");
    assert!(inj_drift.message.contains("23C54"));
    assert!(
        !inj_drift.message.contains('\x1b') && !inj_drift.message.contains('\x07'),
        "sanitized finding must not contain escape sequences: {:?}",
        inj_drift.message
    );
}
