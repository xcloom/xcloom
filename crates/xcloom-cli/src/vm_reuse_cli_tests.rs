//! `--fresh-vm`, `xcloom builds reset-vm`, and the reused-VM summary line, against a loopback
//! mock that answers `POST /v1/account/reset-vm` with the real server's JSON shape.

use crate::build_flow::{build_remote_manifest_body, validate_build_mode_flag_compatibility};
use crate::cloud_api::CloudApi;
use crate::mcp_server::build_args_from_mcp;
use crate::output::error_code;
use crate::source_sync::{build_remote_inline_delta_body, InlineSourceDelta};
use crate::term_style::TermEnv;
use crate::vm_reuse_cli::{render_reset_vm, reset_vm, vm_reuse_line};
use crate::{format_summary, mcp_tools_schema, BuildArgs, Cli, Commands};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use clap::Parser;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const TOKEN: &str = "tok_vm_reuse_test";

fn cli_build_args(argv: &[&str]) -> BuildArgs {
    let cli = Cli::try_parse_from(argv).unwrap();
    let Commands::Build(b) = cli.cmd else {
        panic!("expected Commands::Build");
    };
    b.to_build_args(false)
}

fn manifest_extra(args: &BuildArgs) -> Value {
    build_remote_manifest_body(
        "demo",
        "build",
        "HEAD",
        "App",
        "",
        &[],
        json!({}),
        None,
        args,
    )["extra"]
        .clone()
}

#[test]
fn fresh_vm_flag_sets_extra_fresh_vm_only_when_passed() {
    let fresh = cli_build_args(&["xcloom", "build", "--remote", "--fresh-vm"]);
    assert!(fresh.fresh_vm);
    assert_eq!(manifest_extra(&fresh)["fresh_vm"], json!(true));

    let default = cli_build_args(&["xcloom", "build", "--remote"]);
    assert!(!default.fresh_vm);
    assert!(manifest_extra(&default).get("fresh_vm").is_none());

    // Archives and uploads never run on a reused VM, so they do not take the flag.
    for mode in ["archive", "testflight"] {
        assert!(Cli::try_parse_from(["xcloom", mode, "--fresh-vm"]).is_err());
    }
    // A local build has no VM to choose: a usage error (exit 2), like other mode-flag conflicts.
    let err = validate_build_mode_flag_compatibility(&fresh, true).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("XCLOOM-MODE-FLAG: `--fresh-vm`"),
        "{err}"
    );
    assert_eq!(error_code(&err), "usage_error");
    assert_eq!(crate::output::error_exit_code(&err), crate::EXIT_USAGE);
    validate_build_mode_flag_compatibility(&fresh, false).unwrap();
}

#[test]
fn inline_delta_body_carries_fresh_vm_only_when_set() {
    let delta = InlineSourceDelta {
        base_manifest_id: "sm_base".into(),
        entries: Vec::new(),
        deleted_paths: Vec::new(),
    };
    let body = |args: &BuildArgs| {
        build_remote_inline_delta_body(
            "demo",
            "build",
            "HEAD",
            "App",
            "",
            &delta,
            json!({}),
            None,
            args,
        )
    };
    let fresh = cli_build_args(&["xcloom", "build", "--remote", "--fresh-vm"]);
    assert_eq!(body(&fresh)["extra"]["fresh_vm"], json!(true));
    let default = cli_build_args(&["xcloom", "build", "--remote"]);
    assert!(body(&default)["extra"].get("fresh_vm").is_none());
}

#[test]
fn mcp_build_takes_fresh_vm_like_the_cli() {
    let props = |tool: &str| {
        mcp_tools_schema()
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == tool)
            .unwrap()["inputSchema"]["properties"]
            .clone()
    };
    assert_eq!(props("xcloom_build")["fresh_vm"]["type"], "boolean");
    assert!(props("xcloom_testflight").get("fresh_vm").is_none());

    let on = build_args_from_mcp(&json!({ "fresh_vm": true })).unwrap();
    assert_eq!(manifest_extra(&on)["fresh_vm"], json!(true));
    let off = build_args_from_mcp(&json!({})).unwrap();
    assert!(manifest_extra(&off).get("fresh_vm").is_none());
    assert!(build_args_from_mcp(&json!({ "fresh_vm": "yes" })).is_err());
}

#[derive(Default)]
struct Seen {
    calls: Mutex<Vec<(Method, Option<String>)>>,
}

async fn spawn_mock(condemned: u64) -> (Arc<Seen>, String) {
    let seen = Arc::new(Seen::default());
    let app = Router::new()
        .route(
            "/v1/account/reset-vm",
            post(
                move |State(st): State<Arc<Seen>>, method: Method, headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    st.calls.lock().unwrap().push((method, auth.clone()));
                    if auth.as_deref() == Some("Bearer tok_fork") {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "detail": "untrusted PR tokens cannot reset VMs",
                                "code": "untrusted_pr_forbidden"
                            })),
                        )
                            .into_response();
                    }
                    if auth.as_deref() != Some(&format!("Bearer {TOKEN}")) {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "detail": "Authentication required." })),
                        )
                            .into_response();
                    }
                    Json(json!({
                        "ok": true, "slot_id": "acme", "vm_generation": 3, "condemned_vms": condemned
                    }))
                    .into_response()
                },
            ),
        )
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (seen, format!("http://{addr}"))
}

#[tokio::test]
async fn reset_vm_posts_with_the_token_and_reports_the_server_counts() {
    let (seen, base) = spawn_mock(2).await;
    let doc = reset_vm(&CloudApi::new(&base, TOKEN).unwrap())
        .await
        .unwrap();
    assert_eq!(
        doc,
        json!({ "ok": true, "slot_id": "acme", "vm_generation": 3, "condemned_vms": 2 })
    );
    assert_eq!(
        seen.calls.lock().unwrap().as_slice(),
        [(Method::POST, Some(format!("Bearer {TOKEN}")))]
    );
    assert_eq!(
        render_reset_vm(&doc),
        "Retired 2 warm VMs for acme; the next build starts on a fresh VM (VM generation 3)."
    );
    let one = json!({ "slot_id": "acme", "vm_generation": 1, "condemned_vms": 1 });
    assert!(render_reset_vm(&one).starts_with("Retired 1 warm VM for acme;"));

    let (_, base) = spawn_mock(0).await;
    let doc = reset_vm(&CloudApi::new(&base, TOKEN).unwrap())
        .await
        .unwrap();
    assert_eq!(
        render_reset_vm(&doc),
        "No warm VMs were kept for acme; the next build starts on a fresh VM (VM generation 3)."
    );

    let refused = reset_vm(&CloudApi::new(&base, "tok_wrong").unwrap())
        .await
        .unwrap_err();
    assert_eq!(error_code(&refused), "auth_failed", "{refused:#}");

    // A fork-PR token is refused with the server's reason, and nothing is printed as done.
    let fork = reset_vm(&CloudApi::new(&base, "tok_fork").unwrap())
        .await
        .unwrap_err();
    assert_eq!(error_code(&fork), "runtime_error", "{fork:#}");
    let text = format!("{fork:#}");
    assert!(
        text.contains("HTTP 403") && text.contains("untrusted PR tokens cannot reset VMs"),
        "{text}"
    );
}

#[tokio::test]
async fn reset_vm_on_a_server_without_the_route_is_unavailable() {
    let app = Router::new().fallback(|| async {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "code": "not_found", "detail": "no such API route" })),
        )
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let err = reset_vm(&CloudApi::new(&format!("http://{addr}"), TOKEN).unwrap())
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), "unavailable", "{err:#}");
}

#[test]
fn reset_vm_is_a_builds_subcommand() {
    let cli = Cli::try_parse_from(["xcloom", "builds", "reset-vm", "--format", "json"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Cloud(_)));
    assert!(Cli::try_parse_from(["xcloom", "reset-vm"]).is_err());
}

#[test]
fn summary_mentions_a_reused_vm_only_when_the_server_says_so() {
    let base = json!({
        "build_id": "vx_reuse", "status": "succeeded", "mode": "build", "total_seconds": 9.0
    });
    let with = |fields: Value| {
        let mut b = base.clone();
        for (k, v) in fields.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let reused = with(json!({ "vm_reused": true, "vm_reuse_seq": 2 }));
    let line =
        "vm: reused after 2 earlier builds of this workspace (--fresh-vm starts on a fresh VM)";
    assert_eq!(vm_reuse_line(&reused).as_deref(), Some(line));
    assert!(format_summary(&reused).ends_with(&format!("\n  {line}")));
    let first = with(json!({ "vm_reused": true, "vm_reuse_seq": 1 }));
    assert!(vm_reuse_line(&first)
        .unwrap()
        .starts_with("vm: reused after 1 earlier build of"));
    // No count (an older server) or a zero count still reads as a sentence.
    for no_count in [
        with(json!({ "vm_reused": true })),
        with(json!({ "vm_reused": true, "vm_reuse_seq": 0 })),
    ] {
        assert_eq!(
            vm_reuse_line(&no_count).as_deref(),
            Some("vm: reused from an earlier build of this workspace (--fresh-vm starts on a fresh VM)")
        );
    }

    for fresh in [
        with(json!({ "vm_reused": false, "vm_reuse_seq": 0 })),
        with(json!({ "vm_reused": false, "vm_reuse_seq": 3 })),
        base.clone(),
        with(json!({ "vm_reused": "true" })),
    ] {
        assert_eq!(vm_reuse_line(&fresh), None);
        assert!(!format_summary(&fresh).contains("vm:"), "{fresh}");
    }

    let pipe = TermEnv {
        is_tty: false,
        no_color: false,
        dumb: false,
        ci: false,
    };
    let view = crate::builds_cli::render_build_view("vx_reuse", &reused, pipe);
    assert!(view.contains(&format!("\n  {line}")), "{view}");
    let view = crate::builds_cli::render_build_view("vx_reuse", &base, pipe);
    assert!(!view.contains("vm:"), "{view}");
}
