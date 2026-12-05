//! Unit and HTTP mock integration tests for `xcloom login --workspace <slug>`,
//! `xcloom login --status`, `xcloom whoami` workspace/hold/grace visibility, and
//! multi-workspace Cloud error handling.
//!
//! Pure Axum HTTP mocks with zero `xcloom-server` dependency so these run under both
//! default features and `--no-default-features`.

use crate::cloud_auth::{
    append_workspace_query_param, build_login_status_hold_report, classify_cloud_http_body,
    format_cloud_http_error_with_workspace, format_whoami_human,
    run_cloud_device_login_with_poll_interval, run_cloud_token_login_for_workspace,
    run_login_status_cmd, run_whoami_cmd, saved_credentials_match,
    saved_workspace_hint_for_credentials, validate_workspace_slug,
};
use crate::output::{error_code, error_exit_code, render_error_message, Output, EXIT_USAGE};
use crate::{Cli, Commands};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xcloom_core::config::CloudCredentials;

async fn spawn_mock_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn login_cli_parses_workspace_and_status_flags_and_enforces_conflicts() {
    let dev = Cli::try_parse_from(["xcloom", "login", "--workspace", "acme-ios", "--no-open"])
        .expect("parse login --workspace");
    assert!(matches!(dev.cmd, Commands::Login(_)));

    let tok = Cli::try_parse_from([
        "xcloom",
        "login",
        "--workspace",
        "acme-ios",
        "--token",
        "xcloom_tok_abc",
        "--url",
        "https://cloud.xcloom.dev",
    ])
    .expect("parse login --workspace --token");
    assert!(matches!(tok.cmd, Commands::Login(_)));

    let st = Cli::try_parse_from(["xcloom", "login", "--status", "--json"])
        .expect("parse login --status");
    assert!(matches!(st.cmd, Commands::Login(_)));

    // Conflicting flag pairs fail with clap usage errors.
    for bad_argv in [
        &["xcloom", "login", "--workspace", "acme", "--slot", "legacy"][..],
        &[
            "xcloom",
            "login",
            "--workspace",
            "acme",
            "--ssh",
            "mac-host",
        ][..],
        &[
            "xcloom",
            "login",
            "--workspace",
            "acme",
            "--admin-token",
            "adm",
        ][..],
        &["xcloom", "login", "--status", "--workspace", "acme"][..],
        &["xcloom", "login", "--status", "--no-open"][..],
    ] {
        assert!(
            Cli::try_parse_from(bad_argv).is_err(),
            "expected usage conflict for {bad_argv:?}"
        );
    }
}

#[test]
fn validate_workspace_slug_and_append_workspace_query_param() {
    assert_eq!(validate_workspace_slug("acme-ios").unwrap(), "acme-ios");
    assert_eq!(
        validate_workspace_slug("  ws_team.1  ").unwrap(),
        "ws_team.1"
    );

    for bad in ["", "   ", "..", "../admin", "a/b", "a?b=1", "a#frag", "a b"] {
        let err = validate_workspace_slug(bad).unwrap_err();
        assert_eq!(error_code(&err), "usage_error", "input={bad:?}: {err:#}");
        assert_eq!(error_exit_code(&err), EXIT_USAGE);
    }

    assert_eq!(
        append_workspace_query_param("https://app.xcloom.dev/device?code=ABCD-1234", "acme-ios"),
        "https://app.xcloom.dev/device?code=ABCD-1234&workspace=acme-ios"
    );
    assert_eq!(
        append_workspace_query_param(
            "https://app.xcloom.dev/device?code=ABCD-1234&workspace=acme-ios",
            "acme-ios"
        ),
        "https://app.xcloom.dev/device?code=ABCD-1234&workspace=acme-ios"
    );
    assert_eq!(
        append_workspace_query_param("https://app.xcloom.dev/device", "acme-ios"),
        "https://app.xcloom.dev/device?workspace=acme-ios"
    );
    assert_eq!(
        append_workspace_query_param(
            "https://app.xcloom.dev/device?code=ABCD-1234#confirm",
            "acme-ios"
        ),
        "https://app.xcloom.dev/device?code=ABCD-1234&workspace=acme-ios#confirm"
    );
}

#[tokio::test]
async fn device_login_with_workspace_sends_workspace_and_persists_bound_credentials() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    let start_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let poll_calls = Arc::new(AtomicUsize::new(0));
    let start_cap = start_bodies.clone();
    let poll_cnt = poll_calls.clone();

    let router = Router::new()
        .route(
            "/v1/auth/device/start",
            post(move |Json(body): Json<Value>| {
                let cap = start_cap.clone();
                async move {
                    cap.lock().unwrap().push(body);
                    Json(json!({
                        "device_code": "dc_mock_ws_1",
                        "user_code": "WXYZ-4321",
                        "verification_uri": "https://console.xcloom.dev/device?code=WXYZ-4321",
                        "expires_in": 600,
                        "interval": 1
                    }))
                }
            }),
        )
        .route(
            "/v1/auth/device/poll",
            post(move |Json(body): Json<Value>| {
                let cnt = poll_cnt.clone();
                async move {
                    assert_eq!(body["device_code"], json!("dc_mock_ws_1"));
                    let n = cnt.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Json(json!({ "status": "pending" }))
                    } else {
                        Json(json!({
                            "status": "approved",
                            "token": "xcloom_tok_team_bound_1",
                            "token_id": "tok_team_1",
                            "org_slug": "acme-ios",
                            "plan_id": "team",
                            "payer_grace_until": 1_764_858_600.0
                        }))
                    }
                }
            }),
        );
    let (base, srv) = spawn_mock_router(router).await;

    run_cloud_device_login_with_poll_interval(
        &base,
        Some("https://console.xcloom.dev"),
        Some("acme-ios"),
        true,
        30,
        Some(Duration::from_millis(10)),
        Output::new(true),
    )
    .await
    .unwrap();

    let starts = start_bodies.lock().unwrap();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0]["workspace"], json!("acme-ios"));
    assert_eq!(
        starts[0]["console_url"],
        json!("https://console.xcloom.dev")
    );
    assert_eq!(poll_calls.load(Ordering::SeqCst), 2);

    let saved = CloudCredentials::load_from(&creds_path);
    assert_eq!(saved.url, base);
    assert_eq!(saved.token, "xcloom_tok_team_bound_1");
    assert_eq!(saved.token_id, "tok_team_1");
    assert_eq!(saved.org_slug, "acme-ios");
    assert_eq!(saved.plan_id, "team");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    srv.abort();
}

#[tokio::test]
async fn device_login_fails_closed_on_workspace_mismatch_without_overwriting_credentials() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    let existing = CloudCredentials {
        url: "https://existing.example.com".into(),
        token: "xcloom_tok_keep".into(),
        org_slug: "keep-ws".into(),
        plan_id: "pro".into(),
        token_id: "tok_keep".into(),
    };
    existing.save_to(&creds_path).unwrap();

    let router = Router::new()
        .route(
            "/v1/auth/device/start",
            post(|| async {
                Json(json!({
                    "device_code": "dc_mismatch",
                    "user_code": "MISM-9999",
                    "verification_uri": "https://console.xcloom.dev/device?code=MISM-9999",
                    "expires_in": 600,
                    "interval": 1
                }))
            }),
        )
        .route(
            "/v1/auth/device/poll",
            post(|| async {
                Json(json!({
                    "status": "approved",
                    "token": "xcloom_tok_wrong_ws",
                    "token_id": "tok_wrong",
                    "org_slug": "personal-alice",
                    "plan_id": "free"
                }))
            }),
        );
    let (base, srv) = spawn_mock_router(router).await;

    let err = run_cloud_device_login_with_poll_interval(
        &base,
        None,
        Some("acme-ios"),
        true,
        30,
        Some(Duration::from_millis(10)),
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert_eq!(error_code(&err), "workspace_mismatch", "{err:#}");
    assert!(
        err.to_string().contains("personal-alice") && err.to_string().contains("acme-ios"),
        "{err:#}"
    );

    // Existing credentials must remain untouched.
    assert_eq!(CloudCredentials::load_from(&creds_path), existing);

    srv.abort();
}

#[tokio::test]
async fn token_login_with_workspace_validates_whoami_and_rejects_mismatch_or_hold() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    let router = Router::new().route(
        "/v1/auth/whoami",
        get(|headers: HeaderMap| async move {
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer tok_acme") => Json(json!({
                    "ok": true,
                    "org_slug": "acme-ios",
                    "slot_id": "acme-ios",
                    "workspace_kind": "team",
                    "role": "member",
                    "plan_id": "team",
                    "token_id": "tok_a1",
                    "token_name": "ci-bot",
                    "scopes": ["ci", "cas"]
                }))
                .into_response(),
                Some("Bearer tok_personal") => Json(json!({
                    "ok": true,
                    "org_slug": "alice-personal",
                    "slot_id": "alice-personal",
                    "workspace_kind": "personal",
                    "role": "owner",
                    "plan_id": "pro",
                    "token_id": "tok_p1"
                }))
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
                _ => (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "detail": "invalid bearer token" })),
                )
                    .into_response(),
            }
        }),
    );
    let (base, srv) = spawn_mock_router(router).await;

    // 1. Wrong workspace -> fails closed, does not write creds.
    let err_mismatch =
        run_cloud_token_login_for_workspace(&base, "tok_personal", "acme-ios", Output::new(true))
            .await
            .unwrap_err();
    assert_eq!(error_code(&err_mismatch), "workspace_mismatch");
    assert!(!creds_path.exists());

    // 2. Invalid token -> fails closed with auth_failed.
    let err_auth =
        run_cloud_token_login_for_workspace(&base, "tok_bad", "acme-ios", Output::new(true))
            .await
            .unwrap_err();
    assert_eq!(error_code(&err_auth), "auth_failed");
    assert!(!creds_path.exists());

    // 3. Held workspace -> fails closed with payer_plan_inactive.
    let err_held =
        run_cloud_token_login_for_workspace(&base, "tok_held", "acme-ios", Output::new(true))
            .await
            .unwrap_err();
    assert_eq!(error_code(&err_held), "payer_plan_inactive");
    assert!(!creds_path.exists());

    // 4. Matching workspace -> succeeds and saves verified workspace metadata.
    run_cloud_token_login_for_workspace(&base, "tok_acme", "acme-ios", Output::new(true))
        .await
        .unwrap();
    let saved = CloudCredentials::load_from(&creds_path);
    assert_eq!(saved.url, base);
    assert_eq!(saved.token, "tok_acme");
    assert_eq!(saved.org_slug, "acme-ios");
    assert_eq!(saved.plan_id, "team");
    assert_eq!(saved.token_id, "tok_a1");

    srv.abort();
}

#[tokio::test]
async fn device_login_maps_multi_workspace_and_hold_errors_cleanly() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    env.set("XCLOOM_CLOUD_CONFIG", td.path().join("cloud.json"));

    let cases = [
        (
            "workspace_required",
            StatusCode::BAD_REQUEST,
            json!({ "code": "workspace_required", "detail": "choose the workspace this device signs in to" }),
            "multiple workspaces",
        ),
        (
            "workspace_not_found",
            StatusCode::NOT_FOUND,
            json!({ "code": "workspace_not_found", "detail": "no such workspace" }),
            "not found",
        ),
        (
            "payer_plan_inactive",
            StatusCode::PAYMENT_REQUIRED,
            json!({
                "code": "payer_plan_inactive",
                "reason": "plan_without_teams",
                "detail": "team workspace payer is no longer on a plan that includes team workspaces"
            }),
            "Team, Scale, or Enterprise",
        ),
        (
            "slot_paused",
            StatusCode::FORBIDDEN,
            json!({ "code": "slot_paused", "detail": "slot is paused" }),
            "paused by an operator",
        ),
    ];

    for (expected_code, status, body, expected_phrase) in cases {
        let b = body.clone();
        let router = Router::new().route(
            "/v1/auth/device/start",
            post(move || {
                let b = b.clone();
                async move { (status, Json(b)) }
            }),
        );
        let (base, srv) = spawn_mock_router(router).await;
        let err = run_cloud_device_login_with_poll_interval(
            &base,
            None,
            Some("acme-ios"),
            true,
            10,
            Some(Duration::from_millis(10)),
            Output::new(true),
        )
        .await
        .unwrap_err();
        assert_eq!(error_code(&err), expected_code, "{err:#}");
        assert!(
            err.to_string().contains(expected_phrase),
            "expected '{expected_phrase}' in '{err:#}'"
        );
        let explain_rep = xcloom_core::explain::explain_error_text(
            &format!("xcloom: error [{expected_code}]: {err:#}"),
            None,
        );
        assert!(
            explain_rep.diagnoses.iter().any(|d| d.id == expected_code),
            "explain missed {expected_code}: {:?}",
            explain_rep.diagnoses
        );
        srv.abort();
    }

    // In-band poll error payload (HTTP 200 with status="error" and code="workspace_required")
    let poll_err_router = Router::new()
        .route(
            "/v1/auth/device/start",
            post(|| async {
                Json(json!({
                    "device_code": "dc_poll_err",
                    "user_code": "POLL-1234",
                    "verification_uri": "https://console.xcloom.dev/device?code=POLL-1234",
                    "expires_in": 600,
                    "interval": 1
                }))
            }),
        )
        .route(
            "/v1/auth/device/poll",
            post(|| async {
                Json(json!({
                    "status": "error",
                    "code": "workspace_required",
                    "detail": "choose the workspace this device signs in to"
                }))
            }),
        );
    let (base, srv) = spawn_mock_router(poll_err_router).await;
    let err = run_cloud_device_login_with_poll_interval(
        &base,
        None,
        None,
        true,
        10,
        Some(Duration::from_millis(10)),
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert_eq!(error_code(&err), "workspace_required", "{err:#}");
    srv.abort();
}

#[test]
fn cloud_http_error_classifier_covers_all_payer_reasons_and_compacts_502_html() {
    for (reason, phrase) in [
        ("plan_without_teams", "Team, Scale, or Enterprise"),
        ("past_due_expired", "3-day grace period"),
        ("suspended", "suspended"),
        ("no_payer", "no active billing payer"),
    ] {
        let body = json!({
            "code": "payer_plan_inactive",
            "reason": reason,
            "detail": "held"
        })
        .to_string();
        let err = classify_cloud_http_body(
            "GET /v1/auth/whoami",
            StatusCode::PAYMENT_REQUIRED,
            &body,
            Some("acme-ios"),
        )
        .expect("classified payer_plan_inactive");
        assert_eq!(error_code(&err), "payer_plan_inactive");
        assert!(err.to_string().contains("acme-ios"), "{err:#}");
        assert!(err.to_string().contains(phrase), "{err:#}");
    }

    let removed_body = json!({
        "code": "token_owner_not_member",
        "detail": "token owner is no longer a member"
    })
    .to_string();
    let err_removed = format_cloud_http_error_with_workspace(
        "GET /v1/auth/whoami",
        StatusCode::UNAUTHORIZED,
        &removed_body,
        Some("acme-ios"),
    );
    assert_eq!(error_code(&err_removed), "auth_failed");
    assert!(
        err_removed.to_string().contains("no longer a member"),
        "{err_removed:#}"
    );

    let giant_html = format!(
        "<html><body><h1>502 Bad Gateway</h1>{}</body></html>",
        "x".repeat(2000)
    );
    let err_html = format_cloud_http_error_with_workspace(
        "POST /v1/auth/device/start",
        StatusCode::BAD_GATEWAY,
        &giant_html,
        None,
    );
    let rendered = err_html.to_string();
    assert!(rendered.contains("HTTP 502"), "{rendered}");
    assert!(
        rendered.len() < 340,
        "expected clipped error, got len {}",
        rendered.len()
    );
}

#[test]
fn format_whoami_human_displays_workspace_role_kind_grace_and_holds() {
    // 1. Team workspace during 3-day past_due grace window.
    let grace_text = format_whoami_human(
        "https://cloud.xcloom.dev",
        &json!({
            "org_slug": "acme-ios",
            "workspace_name": "Acme iOS",
            "workspace_kind": "team",
            "role": "owner",
            "plan_id": "team",
            "billing_status": "past_due",
            "payer_grace_until": 1_764_858_600.0,
            "token_id": "tok_123",
            "token_name": "cli-device-ABCD-1234",
            "scopes": ["cas", "ci"],
            "manage_billing_url": "https://billing.example.com/portal"
        }),
    );
    assert!(
        grace_text.contains("Workspace   : acme-ios (Acme iOS, team)"),
        "{grace_text}"
    );
    assert!(grace_text.contains("Role        : owner"), "{grace_text}");
    assert!(
        grace_text.contains("Plan        : team (past_due)"),
        "{grace_text}"
    );
    assert!(
        grace_text.contains(
            "Grace       : payer billing past_due, 3-day grace until 2025-12-04 14:30 UTC"
        ),
        "{grace_text}"
    );
    assert!(
        grace_text.contains("Billing     : https://billing.example.com/portal"),
        "{grace_text}"
    );

    // 2. Active payer hold surfaced in 200 payload.
    let payer_hold = format_whoami_human(
        "https://cloud.xcloom.dev",
        &json!({
            "org_slug": "acme-ios",
            "workspace_kind": "team",
            "role": "member",
            "plan_id": "team",
            "workspace_hold": "payer_plan_inactive",
            "workspace_hold_reason": "past_due_expired"
        }),
    );
    assert!(
        payer_hold.contains("Workspace   : acme-ios (team)"),
        "{payer_hold}"
    );
    assert!(
        payer_hold.contains(
            "Hold        : payer_plan_inactive (the workspace payer billing is past due beyond the 3-day grace period; update the payer payment method to lift the hold)"
        ),
        "{payer_hold}"
    );

    // 3. Operator pause + payer hold (`both`).
    let both_hold = format_whoami_human(
        "https://cloud.xcloom.dev",
        &json!({
            "org_slug": "acme-ios",
            "plan_id": "team",
            "workspace_hold": "both",
            "workspace_hold_reason": "suspended"
        }),
    );
    assert!(
        both_hold.contains("Hold        : slot_paused + payer_plan_inactive"),
        "{both_hold}"
    );
    assert!(both_hold.contains("suspended"), "{both_hold}");

    // 4. Operator pause only.
    let admin_pause = format_whoami_human(
        "https://cloud.xcloom.dev",
        &json!({
            "org_slug": "acme-ios",
            "plan_id": "team",
            "workspace_hold": "admin_paused"
        }),
    );
    assert!(
        admin_pause.contains("Hold        : slot_paused (workspace paused by an operator"),
        "{admin_pause}"
    );
}

#[tokio::test]
async fn login_status_and_whoami_handle_logged_out_healthy_grace_and_held_states() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    // 1. Logged out: `login --status` succeeds without creating cloud.json.
    run_login_status_cmd("", "", Output::new(true))
        .await
        .unwrap();
    assert!(!creds_path.exists());

    let router = Router::new().route(
        "/v1/auth/whoami",
        get(|headers: HeaderMap| async move {
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer tok_grace") => Json(json!({
                    "ok": true,
                    "org_slug": "acme-ios",
                    "slot_id": "acme-ios",
                    "workspace_kind": "team",
                    "role": "owner",
                    "plan_id": "team",
                    "billing_status": "past_due",
                    "payer_grace_until": 1_764_858_600.0,
                    "token_id": "tok_g1",
                    "token_name": "laptop",
                    "scopes": ["cas", "ci"]
                }))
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
                Some("Bearer tok_paused") => (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "code": "slot_paused",
                        "detail": "slot is paused"
                    })),
                )
                    .into_response(),
                _ => (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "detail": "invalid bearer token" })),
                )
                    .into_response(),
            }
        }),
    );
    let (base, srv) = spawn_mock_router(router).await;

    // 2. Saved credentials in 3-day grace: both `whoami` and `login --status` succeed.
    CloudCredentials {
        url: base.clone(),
        token: "tok_grace".into(),
        org_slug: "acme-ios".into(),
        plan_id: "team".into(),
        token_id: "tok_g1".into(),
    }
    .save_to(&creds_path)
    .unwrap();
    run_whoami_cmd("", "", Output::new(false)).await.unwrap();
    run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap();

    // 3. Held by payer_plan_inactive (HTTP 402): names saved workspace and returns typed code.
    CloudCredentials {
        url: base.clone(),
        token: "tok_held".into(),
        org_slug: "acme-ios".into(),
        plan_id: "team".into(),
        token_id: "tok_h1".into(),
    }
    .save_to(&creds_path)
    .unwrap();
    let err_whoami_held = run_whoami_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_whoami_held), "payer_plan_inactive");
    assert!(
        err_whoami_held.to_string().contains("acme-ios"),
        "{err_whoami_held:#}"
    );
    let err_status_held = run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_status_held), "payer_plan_inactive");

    // 4. Operator pause (HTTP 403 slot_paused): names saved workspace and returns typed code.
    CloudCredentials {
        url: base.clone(),
        token: "tok_paused".into(),
        org_slug: "acme-ios".into(),
        plan_id: "team".into(),
        token_id: "tok_p1".into(),
    }
    .save_to(&creds_path)
    .unwrap();
    let err_status_paused = run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_status_paused), "slot_paused");
    assert!(
        err_status_paused.to_string().contains("acme-ios"),
        "{err_status_paused:#}"
    );

    // 5. Revoked token (HTTP 401): returns auth_failed.
    let err_revoked = run_login_status_cmd(&base, "tok_revoked", Output::new(true))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_revoked), "auth_failed");

    srv.abort();
}

#[tokio::test]
async fn token_override_does_not_misattribute_saved_workspace_on_same_url() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    let router = Router::new().route(
        "/v1/auth/whoami",
        get(|headers: HeaderMap| async move {
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer tok_team_held") => (
                    StatusCode::PAYMENT_REQUIRED,
                    Json(json!({
                        "code": "payer_plan_inactive",
                        "reason": "past_due_expired",
                        "detail": "team workspace payer billing is past due beyond the 3-day grace period"
                    })),
                )
                    .into_response(),
                Some("Bearer tok_team_paused") => (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "code": "slot_paused", "detail": "slot is paused" })),
                )
                    .into_response(),
                _ => (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "detail": "invalid bearer token" })),
                )
                    .into_response(),
            }
        }),
    );
    let (base, srv) = spawn_mock_router(router).await;

    let saved = CloudCredentials {
        url: base.clone(),
        token: "tok_personal_saved".into(),
        org_slug: "personal-alice".into(),
        plan_id: "pro".into(),
        token_id: "tok_p_saved".into(),
    };
    saved.save_to(&creds_path).unwrap();

    // Pure credential-match helpers: only attach saved metadata when BOTH url and token match.
    assert!(saved_credentials_match(&saved, &base, "tok_personal_saved"));
    assert_eq!(
        saved_workspace_hint_for_credentials(&saved, &base, "tok_personal_saved").as_deref(),
        Some("personal-alice")
    );
    assert!(!saved_credentials_match(&saved, &base, "tok_team_held"));
    assert!(saved_workspace_hint_for_credentials(&saved, &base, "tok_team_held").is_none());

    let matched_report = build_login_status_hold_report(
        &saved,
        &creds_path,
        &base,
        "tok_personal_saved",
        "payer_plan_inactive",
        Some("past_due_expired"),
    );
    assert_eq!(matched_report["workspace"], json!("personal-alice"));
    assert_eq!(matched_report["org_slug"], json!("personal-alice"));
    assert_eq!(matched_report["plan_id"], json!("pro"));
    assert_eq!(matched_report["token_id"], json!("tok_p_saved"));

    let override_report = build_login_status_hold_report(
        &saved,
        &creds_path,
        &base,
        "tok_team_held",
        "payer_plan_inactive",
        Some("past_due_expired"),
    );
    assert!(override_report["workspace"].is_null());
    assert!(override_report["org_slug"].is_null());
    assert!(override_report["plan_id"].is_null());
    assert!(override_report["token_id"].is_null());
    assert_eq!(
        override_report["workspace_hold"],
        json!("payer_plan_inactive")
    );
    assert_eq!(
        override_report["workspace_hold_reason"],
        json!("past_due_expired")
    );

    // 1. Explicit `--token` override on the same URL must NOT blame `personal-alice`.
    let err_flag_whoami = run_whoami_cmd(&base, "tok_team_held", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_flag_whoami), "payer_plan_inactive");
    assert!(
        !err_flag_whoami.to_string().contains("personal-alice"),
        "must not misattribute override token to saved workspace: {err_flag_whoami:#}"
    );
    let err_flag_status = run_login_status_cmd(&base, "tok_team_held", Output::new(true))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_flag_status), "payer_plan_inactive");
    assert!(
        !err_flag_status.to_string().contains("personal-alice"),
        "must not misattribute override token to saved workspace: {err_flag_status:#}"
    );

    // 2. `XCLOOM_TOKEN` env override on the same URL must NOT blame `personal-alice`.
    env.set("XCLOOM_TOKEN", "tok_team_paused");
    let err_env_whoami = run_whoami_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_env_whoami), "slot_paused");
    assert!(
        !err_env_whoami.to_string().contains("personal-alice"),
        "must not misattribute XCLOOM_TOKEN to saved workspace: {err_env_whoami:#}"
    );
    let err_env_status = run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_env_status), "slot_paused");
    assert!(
        !err_env_status.to_string().contains("personal-alice"),
        "must not misattribute XCLOOM_TOKEN to saved workspace: {err_env_status:#}"
    );

    srv.abort();
}

#[test]
fn human_mode_error_footer_matches_workspace_and_hold_messages_without_brackets() {
    let errors = [
        (
            "workspace_required",
            format_cloud_http_error_with_workspace(
                "POST /v1/auth/device/poll",
                StatusCode::BAD_REQUEST,
                &json!({ "code": "workspace_required", "detail": "choose a workspace" })
                    .to_string(),
                None,
            ),
        ),
        (
            "workspace_not_found",
            format_cloud_http_error_with_workspace(
                "POST /v1/auth/device/approve",
                StatusCode::NOT_FOUND,
                &json!({ "code": "workspace_not_found", "detail": "no such workspace" })
                    .to_string(),
                Some("acme-ios"),
            ),
        ),
        (
            "workspace_mismatch",
            format_cloud_http_error_with_workspace(
                "POST /v1/auth/device/poll",
                StatusCode::BAD_REQUEST,
                &json!({ "code": "workspace_mismatch", "detail": "different workspace" })
                    .to_string(),
                Some("acme-ios"),
            ),
        ),
        (
            "payer_plan_inactive",
            format_cloud_http_error_with_workspace(
                "GET /v1/auth/whoami",
                StatusCode::PAYMENT_REQUIRED,
                &json!({
                    "code": "payer_plan_inactive",
                    "reason": "past_due_expired",
                    "detail": "expired"
                })
                .to_string(),
                Some("acme-ios"),
            ),
        ),
        (
            "slot_paused",
            format_cloud_http_error_with_workspace(
                "GET /v1/auth/whoami",
                StatusCode::FORBIDDEN,
                &json!({ "code": "slot_paused", "detail": "slot is paused" }).to_string(),
                Some("acme-ios"),
            ),
        ),
    ];

    for (expected_id, err) in errors {
        let raw_msg = render_error_message(&err);
        assert!(
            !raw_msg.contains(&format!("[{expected_id}]")),
            "raw human message should not depend on bracketed code: {raw_msg}"
        );
        let rep = xcloom_core::explain::explain_error_text(&raw_msg, None);
        assert!(
            rep.diagnoses.iter().any(|d| d.id == expected_id),
            "expected explain to match {expected_id} on human message '{raw_msg}', got {:?}",
            rep.diagnoses
        );
        assert!(
            crate::explain_cli::format_error_footer(&raw_msg).is_some(),
            "expected human-mode footer for {expected_id}: {raw_msg}"
        );
    }

    // Also verify the client-side mismatch messages from device/token login match without brackets.
    for msg in [
        "device login was approved for workspace 'personal-a', but --workspace 'acme-ios' was requested; rerun `xcloom login --workspace acme-ios` and approve it under 'acme-ios'",
        "token belongs to workspace 'personal-a', not requested workspace 'acme-ios'; use a token for 'acme-ios' or run `xcloom login --workspace acme-ios`",
    ] {
        let rep = xcloom_core::explain::explain_error_text(msg, None);
        assert!(
            rep.diagnoses.iter().any(|d| d.id == "workspace_mismatch"),
            "expected workspace_mismatch on '{msg}', got {:?}",
            rep.diagnoses
        );
    }
}

/// `403 beta_waitlist` and the billing refusals keep the server's code for `--json` consumers,
/// on both the remote build path and the other Cloud commands; the queue message carries the
/// reason, the Console page, and what keeps working, and never the internal word "waitlist".
#[test]
fn beta_queue_and_billing_refusals_keep_the_server_code() {
    use crate::build_flow::format_remote_http_error;
    let queued = json!({
        "code": "beta_waitlist",
        "beta_status": "waitlist",
        "beta_queue_reason": "github_not_linked",
        "queue_position": 3,
        "console_url": "https://console.example/account",
        "detail": "Hosted builds are not available yet: your account is in the Hosted Beta Batch #2 queue (position 3). Link your GitHub account on the Console account page. Details: https://console.example/account. Local builds and the build cache keep working."
    })
    .to_string();
    for err in [
        format_remote_http_error(StatusCode::FORBIDDEN, &queued),
        format_cloud_http_error_with_workspace(
            "POST /v1/previews",
            StatusCode::FORBIDDEN,
            &queued,
            None,
        ),
    ] {
        assert_eq!(error_code(&err), "beta_waitlist");
        let msg = render_error_message(&err);
        assert!(msg.contains("Link your GitHub account"), "{msg}");
        assert_eq!(
            msg.matches("https://console.example/account").count(),
            1,
            "{msg}"
        );
        assert!(
            msg.contains("Local builds and the build cache keep working."),
            "{msg}"
        );
        assert!(!msg.to_ascii_lowercase().contains("waitlist"), "{msg}");
    }
    // A server that sends `console_url` apart from `detail` still gets the link into the message.
    let split = json!({
        "code": "beta_waitlist",
        "detail": "Your account is in the Hosted Beta Batch #2 queue.",
        "console_url": "https://console.example/account"
    })
    .to_string();
    let msg = render_error_message(&format_remote_http_error(StatusCode::FORBIDDEN, &split));
    assert!(
        msg.ends_with("Details: https://console.example/account"),
        "{msg}"
    );

    let spend_cap = json!({
        "ok": false,
        "code": "spend_cap_exceeded",
        "error": {"code": "spend_cap_exceeded", "message": "This build would pass the monthly spend cap of $20.00."},
        "cap_cents": 2000
    })
    .to_string();
    let err = format_remote_http_error(StatusCode::PAYMENT_REQUIRED, &spend_cap);
    assert_eq!(error_code(&err), "spend_cap_exceeded");
    let msg = render_error_message(&err);
    assert!(msg.contains("monthly spend cap of $20.00"), "{msg}");
    assert!(
        msg.contains("(spend_cap_exceeded, HTTP 402 Payment Required)"),
        "{msg}"
    );

    for code in [
        "quota_exceeded",
        "account_suspended",
        "cas_quota_exceeded",
        "preview_quota_exceeded",
        "audit_quota_exceeded",
        "global_daily_budget_exhausted",
    ] {
        let body = json!({"code": code, "detail": "refused by the server"}).to_string();
        let err = format_remote_http_error(StatusCode::PAYMENT_REQUIRED, &body);
        assert_eq!(error_code(&err), code);
    }
    // Codes the CLI does not know keep the plain message without a code.
    let other = format_remote_http_error(
        StatusCode::BAD_REQUEST,
        r#"{"code":"something_new","detail":"bad input"}"#,
    );
    assert_eq!(error_code(&other), "runtime_error");
    assert!(render_error_message(&other).contains("bad input"));
}

#[test]
fn whoami_and_login_explain_the_queue_and_its_next_step() {
    let v = json!({
        "org_slug": "jane",
        "plan_id": "free",
        "hosted_beta_mode": true,
        "beta_status": "waitlist",
        "beta_waitlist_position": 4,
        "beta_queue": {
            "beta_queue_reason": "github_account_too_new",
            "queue_position": 4,
            "queued_account": "caller",
            "next_step": "Your GitHub account must be at least 30 days old.",
            "console_url": "https://console.example/account",
            "local_builds_available": true
        }
    });
    let human = format_whoami_human("https://cloud.example", &v);
    assert!(
        human.contains("Hosted Beta : Batch #2 queue (#4); hosted builds are not available yet"),
        "{human}"
    );
    assert!(
        human.contains("Next step   : Your GitHub account must be at least 30 days old."),
        "{human}"
    );
    assert!(
        human.contains("Console     : https://console.example/account"),
        "{human}"
    );
    assert!(
        human.contains("Still works : local builds and the build cache"),
        "{human}"
    );
    assert!(!human.to_ascii_lowercase().contains("waitlist"), "{human}");

    let owner = crate::cloud_auth::beta_queue_lines(
        &json!({"queued_account": "workspace_owner", "next_step": "All Batch #1 seats are taken."}),
        None,
        false,
    );
    assert!(
        owner
            .iter()
            .any(|l| l == "  Next step   : (workspace owner) All Batch #1 seats are taken."),
        "{owner:?}"
    );

    // An active account in Hosted Beta mode shows no queue lines.
    let active = format_whoami_human(
        "https://cloud.example",
        &json!({"org_slug": "jane", "hosted_beta_mode": true, "beta_status": "active"}),
    );
    assert!(active.ends_with("Hosted Beta : active"), "{active}");
    assert!(!active.contains("Batch"), "{active}");
    assert!(!active.contains("Next step"), "{active}");
}

/// The private beta (server `beta_max_slots == 0`) has no batches: an account is active (an
/// operator promoted it or it redeemed an invite code) or on the waitlist with a position. The
/// fields and texts are the ones `GET /v1/auth/whoami` returns in that mode.
#[test]
fn whoami_shows_private_beta_access_without_batches() {
    let active = format_whoami_human(
        "https://cloud.example",
        &json!({
            "org_slug": "jane",
            "hosted_beta_mode": true,
            "beta_private_mode": true,
            "beta_status": "active",
            "beta_queue": null,
            "beta_invites_remaining": 2
        }),
    );
    assert!(
        active.ends_with("Hosted Beta : active (private beta)"),
        "{active}"
    );
    assert!(!active.contains("Batch"), "{active}");

    let waiting = json!({
        "org_slug": "jane",
        "hosted_beta_mode": true,
        "beta_private_mode": true,
        "beta_status": "waitlist",
        "beta_waitlist_position": 3,
        "beta_queue": {
            "beta_queue_reason": "private_beta_waitlist",
            "queue_position": 3,
            "queued_account": "caller",
            "next_step": "Request access or redeem an invite code in XCLoom Cloud; we'll email you when your workspace opens.",
            "console_url": "https://console.example/",
            "local_builds_available": true
        }
    });
    let human = format_whoami_human("https://cloud.example", &waiting);
    let beta_lines: Vec<&str> = human
        .lines()
        .skip_while(|l| !l.starts_with("  Hosted Beta"))
        .collect();
    assert_eq!(
        beta_lines,
        [
            "  Hosted Beta : private beta waitlist (#3); hosted builds are not available yet",
            "  Next step   : Request access or redeem an invite code in XCLoom Cloud; we'll email you when your workspace opens.",
            "  Console     : https://console.example/",
            "  Still works : local builds and the build cache",
        ],
        "{human}"
    );
    assert!(!human.contains("Batch"), "{human}");

    // Device login reports only the queue object; its reason alone selects the private wording.
    let login = crate::cloud_auth::beta_queue_lines(&waiting["beta_queue"], None, false);
    assert_eq!(
        login[0],
        "  Hosted Beta : private beta waitlist (#3); hosted builds are not available yet"
    );
}

#[test]
fn logout_revoke_outcome_reports_what_the_server_did() {
    use crate::cloud_auth::{logout_revoke_outcome, LogoutRevoke};
    assert_eq!(
        logout_revoke_outcome(Some(200), r#"{"ok":true,"token_revoked":true}"#, ""),
        LogoutRevoke::Revoked
    );
    for (status, body) in [
        (Some(200), r#"{"ok":true,"token_revoked":false}"#),
        (Some(200), r#"{"ok":true}"#),
        (Some(401), r#"{"detail":"invalid token"}"#),
        (Some(500), "oops"),
        (None, ""),
    ] {
        let LogoutRevoke::NotRevoked(w) = logout_revoke_outcome(status, body, "connection refused")
        else {
            panic!("{status:?} {body} must not count as revoked");
        };
        assert!(!w.is_empty());
        if status.is_none() {
            assert!(
                w.contains("connection refused") && w.contains("Settings > Tokens"),
                "{w}"
            );
        }
    }
}

/// `xcloom logout` presents the saved token to `POST /v1/auth/logout`, then removes local
/// credentials; an unreachable server still ends with the credentials removed.
#[tokio::test]
async fn logout_revokes_the_saved_token_then_removes_credentials_even_offline() {
    let mut env =
        xcloom_test_support::EnvGuard::cleared(&["XCLOOM_TOKEN", "XCLOOM_CLOUD_URL", "XCLOOM_URL"]);
    let td = tempfile::tempdir().unwrap();
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cap = seen.clone();
    let router = Router::new().route(
        "/v1/auth/logout",
        post(move |headers: HeaderMap| {
            let cap = seen_cap.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                cap.lock().unwrap().push(auth);
                Json(json!({"ok": true, "session_revoked": false, "token_revoked": true}))
            }
        }),
    );
    let (base, srv) = spawn_mock_router(router).await;
    let save = |url: &str| {
        CloudCredentials {
            url: url.to_string(),
            token: "xcloom_tok_logout_1".into(),
            token_id: "tok_logout_1".into(),
            org_slug: "jane".into(),
            plan_id: "free".into(),
        }
        .save()
        .unwrap();
        assert!(creds_path.exists());
    };

    save(&base);
    crate::cloud_auth::run_logout_cmd(Output::new(true))
        .await
        .unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["Bearer xcloom_tok_logout_1".to_string()]
    );
    assert!(!creds_path.exists());

    // Nothing listens on port 1: the revoke fails fast and local credentials are still removed.
    save("http://127.0.0.1:1");
    crate::cloud_auth::run_logout_cmd(Output::new(true))
        .await
        .unwrap();
    assert!(!creds_path.exists());
    assert_eq!(seen.lock().unwrap().len(), 1);
    srv.abort();
}

#[test]
fn whoami_and_hold_report_never_show_a_password_in_the_server_url() {
    let base = "https://ci:pw]et9@cloud.example";
    let whoami = serde_json::json!({"workspace": "acme"});
    let human = format_whoami_human(base, &whoami);
    assert!(!human.contains("et9"), "{human}");
    assert!(
        human.contains("https://<redacted>@cloud.example"),
        "{human}"
    );
    let report = build_login_status_hold_report(
        &Default::default(),
        std::path::Path::new("/nonexistent/cloud.json"),
        base,
        "tok",
        "admin_paused",
        None,
    );
    assert!(!report.to_string().contains("et9"), "{report}");
}
