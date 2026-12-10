//! `builds`, `cache`, `usage`, `tokens` and the grouped root help, against a loopback mock of
//! the control plane that answers with the real server's JSON shapes (and its JSON 404 for
//! routes it does not have).

use crate::builds_cli::{self, BuildsListArgs};
use crate::cloud_api::{CloudApi, CloudConnArgs, FormatArgs};
use crate::cloud_commands::CloudCommands;
use crate::output::error_code;
use crate::term_style::TermEnv;
use crate::{Cli, Commands};
use axum::extract::{Path as AxPath, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::{CommandFactory, Parser};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const TOKEN: &str = "tok_cloud_groups_test";

#[derive(Default)]
struct Mock {
    seen: Mutex<Vec<String>>,
    bodies: Mutex<Vec<Value>>,
}

fn authed(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {TOKEN}"))
}

fn unauthorized() -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "detail": "invalid bearer token" })),
    )
        .into_response()
}

fn build(id: &str, status: &str, repo: &str, branch: &str) -> Value {
    json!({
        "build_id": id, "status": status, "repo_id": repo, "scheme": "App", "mode": "build",
        "created_at": 1_795_900_000.0, "total_seconds": 42.5, "cache_hit_rate": 0.94,
        "extra": { "branch": branch, "repo_name": repo }
    })
}

async fn spawn_mock() -> (Arc<Mock>, String) {
    let state = Arc::new(Mock::default());
    let app = Router::new()
        .route(
            "/v1/builds",
            get(|AxState(st): AxState<Arc<Mock>>, headers: HeaderMap, uri: axum::http::Uri| async move {
                st.seen.lock().unwrap().push(uri.to_string());
                if !authed(&headers) {
                    return unauthorized();
                }
                // Like the real server: query parameters are ignored, newest 20 returned.
                Json(json!({ "builds": [
                    build("vx_20261129_aaaa", "failed", "demo-app", "main"),
                    build("vx_20261129_bbbb", "succeeded", "demo-app", "feature/x"),
                    build("vx_20261128_cccc", "succeeded", "other-app", "main"),
                ]}))
                .into_response()
            }),
        )
        .route(
            "/v1/builds/{id}",
            get(|headers: HeaderMap, AxPath(id): AxPath<String>| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                if id == "vx_missing" {
                    return (StatusCode::NOT_FOUND, Json(json!({ "detail": "build not found" }))).into_response();
                }
                let mut b = build(&id, "failed", "demo-app", "main");
                b["phases"] = json!([
                    { "key": "queue", "label": "Queue", "seconds": 0.8, "status": "done" },
                    { "key": "cas_prefetch", "label": "Cache prefetch", "seconds": 1.9, "status": "done" },
                    { "key": "compile", "label": "Compile & link", "seconds": 14.2, "status": "done" }
                ]);
                b["error"] = json!("xcodebuild exited with 65");
                b["extra"]["preview_url"] = json!("https://cloud.example.com/p/abc");
                Json(b).into_response()
            }),
        )
        .route(
            "/v1/builds/{id}/logs",
            get(|headers: HeaderMap, AxPath(id): AxPath<String>| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                if id == "vx_purged" {
                    return Json(json!({ "ok": true, "logs_purged": true, "logs": "" })).into_response();
                }
                (
                    [("content-type", "text/plain; charset=utf-8")],
                    "Compiling App\n/src/App/ContentView.swift:12:5: error: cannot find 'Foo' in scope\n** BUILD FAILED **\n",
                )
                    .into_response()
            }),
        )
        .route(
            "/v1/builds/{id}/retry",
            post(|headers: HeaderMap, AxPath(id): AxPath<String>| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                let mut b = build("vx_20261129_retry", "queued", "demo-app", "main");
                b["extra"]["retry_of"] = json!(id);
                Json(b).into_response()
            }),
        )
        .route(
            "/v1/billing/summary",
            get(|headers: HeaderMap| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                Json(json!({
                    "slot_id": "acme", "plan_id": "pro", "status": "active",
                    "billing_period_ym": "2026-11", "monthly_free_seconds": 6000,
                    "free_seconds_used": 1500, "free_seconds_remaining": 4500,
                    "credit_balance_cents": 1250, "total_billed_cents": 399,
                    "cas_storage_used_bytes": 1_610_612_736u64, "previews_used_month": 3,
                    "audits_used_month": 1, "manage_billing_url": "https://cloud.example.com/billing"
                }))
                .into_response()
            }),
        )
        .route(
            "/v1/tokens",
            get(|headers: HeaderMap| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                Json(json!({ "slot_id": "acme", "tokens": [
                    { "token_id": "tok_a", "name": "ci", "token_prefix": "xcl_ab", "scopes": ["ci", "cas"],
                      "created_at": 1_795_000_000.0, "expires_at": null, "last_used_at": 1_795_900_000.0, "revoked_at": null },
                    { "token_id": "tok_b", "name": "old", "token_prefix": "xcl_cd", "scopes": ["ci"],
                      "created_at": 1_790_000_000.0, "expires_at": 1_791_000_000.0, "last_used_at": null, "revoked_at": null },
                    { "token_id": "tok_c", "name": "leaked", "token_prefix": "xcl_ef", "scopes": ["cas"],
                      "created_at": 1_790_000_000.0, "expires_at": null, "last_used_at": null, "revoked_at": 1_792_000_000.0 }
                ]}))
                .into_response()
            })
            .post(|AxState(st): AxState<Arc<Mock>>, headers: HeaderMap, Json(body): Json<Value>| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                st.bodies.lock().unwrap().push(body.clone());
                (StatusCode::CREATED, Json(json!({
                    "token_id": "tok_new", "slot_id": "acme", "name": body["name"], "token_prefix": "xcl_zz",
                    "token": "xcl_zz_secret_once", "scopes": body["scopes"], "created_at": 1_795_900_000.0,
                    "expires_at": null
                })))
                .into_response()
            }),
        )
        .route(
            "/v1/tokens/{id}",
            delete(|headers: HeaderMap, AxPath(id): AxPath<String>| async move {
                if !authed(&headers) {
                    return unauthorized();
                }
                Json(json!({ "ok": true, "token_id": id, "revoked": true })).into_response()
            }),
        )
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "not_found", "code": "not_found", "detail": "no such API route" })),
            )
        })
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, format!("http://{addr}"))
}

fn api(base: &str) -> CloudApi {
    CloudApi::new(base, TOKEN).unwrap()
}

fn list_args(repo: Option<&str>, branch: Option<&str>, status: Option<&str>) -> BuildsListArgs {
    BuildsListArgs {
        repo: repo.map(str::to_string),
        branch: branch.map(str::to_string),
        status: status.map(str::to_string),
        limit: 20,
        cursor: None,
        conn: CloudConnArgs::default(),
        fmt: FormatArgs::default(),
    }
}

const PIPE: TermEnv = TermEnv {
    is_tty: false,
    no_color: false,
    dumb: false,
    ci: false,
};
const TTY: TermEnv = TermEnv {
    is_tty: true,
    no_color: false,
    dumb: false,
    ci: false,
};

#[tokio::test]
async fn builds_list_filters_client_side_and_says_so() {
    let (mock, base) = spawn_mock().await;
    let doc = builds_cli::list_builds(
        &api(&base),
        &list_args(Some("demo-app"), Some("main"), None),
    )
    .await
    .unwrap();
    let ids: Vec<&str> = doc["builds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["build_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["vx_20261129_aaaa"]);
    assert_eq!(doc["server_rows"], 3);
    // Filters are also sent to the server, so a server that supports them can apply them.
    let q = mock.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(q, "/v1/builds?repo=demo-app&branch=main&limit=20");
    // Each row carries its Console link.
    assert_eq!(
        doc["builds"][0]["console_url"],
        format!("{base}/builds/vx_20261129_aaaa")
    );

    let text = builds_cli::render_builds_list(&doc, PIPE);
    assert!(text.starts_with("BUILD ID"), "{text}");
    assert!(text.contains("vx_20261129_aaaa  failed"), "{text}");
    assert!(text.contains("2026-11-28 21:06"), "{text}");
    assert!(text.contains("94%"), "{text}");
    assert!(text.ends_with(
        "This server ignored the filters; filtered here from the 3 builds it returned."
    ));
    assert_eq!(doc["filtered_client_side"], true);
    assert!(!text.contains('\x1b'));
    // On a terminal the status column is colored; padding stays aligned.
    let colored = builds_cli::render_builds_list(&doc, TTY);
    assert!(colored.contains("\x1b[31mfailed"), "{colored}");

    let none = builds_cli::list_builds(&api(&base), &list_args(None, None, Some("canceled")))
        .await
        .unwrap();
    assert_eq!(
        builds_cli::render_builds_list(&none, PIPE),
        "No builds match these filters among the 3 newest builds the server returned."
    );
}

#[tokio::test]
async fn builds_view_steps_logs_and_retry_use_the_server_shapes() {
    let (_mock, base) = spawn_mock().await;
    let a = api(&base);
    let v = a.get("/v1/builds/vx_20261129_aaaa").await.unwrap();

    let steps = builds_cli::build_steps_doc("vx_20261129_aaaa", &v);
    assert_eq!(steps["phases"][2]["longest"], true);
    assert_eq!(steps["phases"][0]["longest"], false);
    assert_eq!(steps["phase_seconds_total"], 16.9);
    let text = builds_cli::render_steps(&steps);
    assert!(text.contains("3/3  Compile & link  14.2s  84%"), "{text}");
    assert!(
        text.ends_with("Phases total 16.9s of 42.5s build time"),
        "{text}"
    );

    let mut with_link = v.clone();
    with_link["console_url"] = json!(format!("{base}/builds/vx_20261129_aaaa"));
    let view = builds_cli::render_build_view("vx_20261129_aaaa", &with_link, PIPE);
    assert!(
        view.contains("  Preview: https://cloud.example.com/p/abc"),
        "{view}"
    );
    assert!(
        view.contains(&format!("  Console: {base}/builds/vx_20261129_aaaa")),
        "{view}"
    );
    assert!(view
        .ends_with("Run 'xcloom builds logs vx_20261129_aaaa --errors' for the compiler errors."));

    let (st, body) = a
        .send(reqwest::Method::GET, "/v1/builds/vx_1/logs", None)
        .await
        .unwrap();
    assert!(st.is_success());
    let log = builds_cli::log_text_or_purged("vx_1", body).unwrap();
    let errs = xcloom_core::diagnostics::parse_xcode_diagnostics(&log, None, 50);
    assert_eq!(errs[0].message, "cannot find 'Foo' in scope");
    let (_, purged) = a
        .send(reqwest::Method::GET, "/v1/builds/vx_purged/logs", None)
        .await
        .unwrap();
    let err = builds_cli::log_text_or_purged("vx_purged", purged).unwrap_err();
    assert_eq!(error_code(&err), "logs_purged");

    let retried =
        crate::cluster_cli::retry_remote_build(a.http(), a.base(), a.token(), "vx_20261129_aaaa")
            .await
            .unwrap();
    assert_eq!(retried["extra"]["retry_of"], "vx_20261129_aaaa");

    let missing = a.get("/v1/builds/vx_missing").await.unwrap_err();
    assert_eq!(error_code(&missing), "build_not_found");
}

#[tokio::test]
async fn routes_the_server_lacks_fail_as_unavailable_not_empty_output() {
    let (_mock, base) = spawn_mock().await;
    let a = api(&base);
    for path in [
        "/v1/logs/search?q=error",
        "/v1/cache/stats?repo=demo-app",
        "/v1/cache/list?repo=demo-app",
        "/v1/builds/vx_1/cache-why",
        "/v1/billing/breakdown?by=repo",
    ] {
        let err = a.get(path).await.unwrap_err();
        assert_eq!(error_code(&err), "unavailable", "{path}: {err:#}");
        assert!(
            err.to_string().contains("does not provide that endpoint"),
            "{err:#}"
        );
    }
    let err = a
        .json(
            reqwest::Method::POST,
            "/v1/cache/clear",
            Some(&json!({ "repo": "demo-app", "kind": "all" })),
        )
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), "unavailable");

    let bad = CloudApi::new(&base, "tok_wrong").unwrap();
    let err = bad.get("/v1/builds").await.unwrap_err();
    assert_eq!(error_code(&err), "auth_failed");
    assert!(err.to_string().contains("run `xcloom login`"), "{err:#}");
}

#[tokio::test]
async fn usage_reports_the_served_period_and_refuses_another() {
    let (_mock, base) = spawn_mock().await;
    let a = api(&base);
    let doc = crate::usage_cli::fetch_usage(&a, None, None).await.unwrap();
    assert_eq!(doc["period"], "2026-11");
    let text = crate::usage_cli::render_usage(&doc);
    assert!(
        text.starts_with("XCLoom usage, period 2026-11 (pro plan, active)"),
        "{text}"
    );
    assert!(
        text.contains("Hosted Mac time     25 min of 100 min free used, 75 min left"),
        "{text}"
    );
    assert!(text.contains("Credit balance      $12.50"), "{text}");
    assert!(text.contains("Cache storage       1.5 GiB"), "{text}");

    let same = crate::usage_cli::fetch_usage(&a, Some("2026-11"), None)
        .await
        .unwrap();
    assert_eq!(same["period"], "2026-11");
    let other = crate::usage_cli::fetch_usage(&a, Some("2026-10"), None)
        .await
        .unwrap_err();
    assert_eq!(error_code(&other), "unavailable");
    let breakdown =
        crate::usage_cli::fetch_usage(&a, None, Some(crate::usage_cli::BreakdownBy::Repo))
            .await
            .unwrap_err();
    assert_eq!(error_code(&breakdown), "unavailable");
}

#[tokio::test]
async fn tokens_list_create_and_revoke() {
    let (mock, base) = spawn_mock().await;
    let a = api(&base);
    let doc = a.get("/v1/tokens").await.unwrap();
    let text = crate::tokens_cli::render_tokens(&doc, 1_795_950_000.0, PIPE);
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].starts_with("ID     NAME    PREFIX     SCOPES  STATE"),
        "{text}"
    );
    assert!(lines[1].contains("active"), "{text}");
    assert!(lines[2].contains("expired"), "{text}");
    assert!(lines[3].contains("revoked"), "{text}");

    let cli = Cli::try_parse_from([
        "xcloom",
        "tokens",
        "create",
        "--name",
        "ci-mac",
        "--scopes",
        "ci,cas",
        "--expires-days",
        "30",
    ])
    .unwrap();
    let Commands::Cloud(CloudCommands::Tokens(t)) = cli.cmd else {
        panic!("tokens")
    };
    let crate::tokens_cli::TokensSub::Create(create) = t.sub else {
        panic!("create")
    };
    let body = crate::tokens_cli::create_body(&create).unwrap();
    assert_eq!(
        body,
        json!({ "name": "ci-mac", "scopes": ["ci", "cas"], "expires_in_days": 30 })
    );
    let created = a
        .json(reqwest::Method::POST, "/v1/tokens", Some(&body))
        .await
        .unwrap();
    assert_eq!(created["token"], "xcl_zz_secret_once");
    assert_eq!(mock.bodies.lock().unwrap()[0], body);

    let revoked = a
        .json(reqwest::Method::DELETE, "/v1/tokens/tok_a", None)
        .await
        .unwrap();
    assert_eq!(revoked["revoked"], true);
}

#[tokio::test]
async fn builds_and_tokens_commands_run_end_to_end_with_url_and_token_flags() {
    let _env = xcloom_test_support::EnvGuard::new();
    let (_mock, base) = spawn_mock().await;
    let parse = |argv: &[&str]| Cli::try_parse_from(argv).unwrap();
    let out = crate::Output::new(true);

    let Commands::Cloud(CloudCommands::Builds(b)) = parse(&[
        "xcloom",
        "builds",
        "retry",
        "vx_20261129_aaaa",
        "--url",
        &base,
        "--token",
        TOKEN,
    ])
    .cmd
    else {
        panic!("builds")
    };
    builds_cli::run_builds_sub(b.sub, out).await.unwrap();

    let Commands::Cloud(CloudCommands::Builds(b)) = parse(&[
        "xcloom", "builds", "search", "error", "--url", &base, "--token", TOKEN,
    ])
    .cmd
    else {
        panic!("builds")
    };
    let err = builds_cli::run_builds_sub(b.sub, out).await.unwrap_err();
    assert_eq!(error_code(&err), "unavailable");

    let Commands::Cloud(CloudCommands::Builds(b)) = parse(&[
        "xcloom", "builds", "view", "../x", "--url", &base, "--token", TOKEN,
    ])
    .cmd
    else {
        panic!("builds")
    };
    let err = builds_cli::run_builds_sub(b.sub, out).await.unwrap_err();
    assert_eq!(error_code(&err), "usage_error");

    let Commands::Cloud(CloudCommands::Cache(c)) = parse(&[
        "xcloom", "cache", "clear", "--repo", "demo-app", "--format", "json",
    ])
    .cmd
    else {
        panic!("cache")
    };
    // Without --yes and without a terminal, clearing is refused before any request.
    let err = crate::cache_cli::run_cache_sub(c.sub, out)
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), "usage_error");
    assert!(err.to_string().contains("pass --yes"), "{err:#}");

    let Commands::Cloud(CloudCommands::Usage(u)) = parse(&[
        "xcloom", "usage", "--period", "2026-13", "--url", &base, "--token", TOKEN,
    ])
    .cmd
    else {
        panic!("usage")
    };
    let err = crate::usage_cli::run_usage_cmd(*u, out).await.unwrap_err();
    assert_eq!(error_code(&err), "usage_error");
}

#[test]
fn cloud_group_flags_parse_and_reject_bad_values() {
    let ok = [
        vec![
            "xcloom", "builds", "list", "--repo", ".", "--branch", "main", "--status", "failed",
            "--limit", "5", "--format", "json",
        ],
        vec!["xcloom", "builds", "logs", "vx_1", "--follow"],
        vec!["xcloom", "builds", "logs", "vx_1", "--errors"],
        vec!["xcloom", "builds", "steps", "vx_1"],
        vec!["xcloom", "builds", "search", "linker", "--window", "24h"],
        vec![
            "xcloom",
            "builds",
            "cancel",
            "vx_1",
            "--reason",
            "superseded",
        ],
        vec!["xcloom", "cache", "stats"],
        vec!["xcloom", "cache", "stats", "--remote", "--repo", "."],
        vec!["xcloom", "cache", "list", "--kind", "spm"],
        vec!["xcloom", "cache", "clear", "--kind", "direct_cas", "--yes"],
        vec!["xcloom", "cache", "why"],
        vec!["xcloom", "cache", "why", "vx_20261129_aaaa"],
        vec!["xcloom", "cache", "gc", "--max-gb", "5"],
        vec!["xcloom", "cache", "sync", "--cas-dir", "/tmp/c", "--pull"],
        vec![
            "xcloom",
            "usage",
            "--period",
            "2026-11",
            "--breakdown-by",
            "runner",
        ],
        vec!["xcloom", "tokens", "list", "--format", "table"],
        vec!["xcloom", "tokens", "revoke", "tok_a"],
        vec!["xcloom", "doctor", "--offline"],
    ];
    for argv in ok {
        assert!(Cli::try_parse_from(&argv).is_ok(), "{argv:?}");
    }
    let bad = [
        vec!["xcloom", "builds", "logs", "vx_1", "--follow", "--errors"],
        vec!["xcloom", "cache", "stats", "--repo", "."],
        vec!["xcloom", "cache", "list", "--kind", "all"],
        vec!["xcloom", "cache", "clear", "--kind", "derived"],
        vec!["xcloom", "usage", "--breakdown-by", "team"],
        vec!["xcloom", "builds", "list", "--format", "yaml"],
    ];
    for argv in bad {
        assert!(Cli::try_parse_from(&argv).is_err(), "{argv:?}");
    }
}

fn help_text(all: bool) -> String {
    crate::help_groups::grouped_command(all)
        .render_help()
        .to_string()
}

#[test]
fn root_help_is_grouped_and_hides_low_level_commands() {
    let help = help_text(false);
    let headings: Vec<&str> = help
        .lines()
        .filter(|l| l.ends_with(':') && !l.starts_with(' '))
        .collect();
    assert_eq!(
        headings,
        [
            "Set up:",
            "Build & run:",
            "Simulators & devices:",
            "Release:",
            "Agents & cloud:",
            "Options:",
            "Start here:",
        ],
        "{help}"
    );
    // Command lines are indented two spaces; wrapped descriptions are indented further.
    let listed: Vec<&str> = help
        .lines()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .filter(|l| !l.trim_start().starts_with('-'))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    for hidden in [
        "stamp-archive",
        "order-profile",
        "bundle-spm",
        "cas-serve",
        "cas",
        "cas-gc",
        "cache-why",
        "bsp",
        "record",
        "car",
        "canvas",
        "repro",
        "sandbox",
        "frameworks",
        "branch",
        "xcodebuild",
    ] {
        assert!(
            !listed.contains(&hidden),
            "{hidden} should be hidden:\n{help}"
        );
    }
    for shown in [
        "build", "hot", "verify", "cache", "doctor", "preview", "init", "mcp",
    ] {
        assert!(listed.contains(&shown), "{shown} missing:\n{help}");
    }
    // The first page lists the 19 core commands (plus the three `xcloom` start lines);
    // `help --all` lists the rest.
    assert_eq!(
        listed.iter().filter(|w| **w != "xcloom").count(),
        19,
        "{help}"
    );
    assert!(help.contains("Run `xcloom help --all` to list every command"));
    // Usage and options come from clap as before.
    assert!(help.contains("Usage: xcloom [OPTIONS] <COMMAND>"), "{help}");
    assert!(help.contains("--json"), "{help}");

    let all = help_text(true);
    for (_, names) in crate::help_groups::HELP_GROUPS {
        for name in names
            .iter()
            .filter(|n| Cli::command().find_subcommand(n).is_some())
        {
            assert!(
                all.contains(&format!("\n  {name} ")),
                "{name} missing:\n{all}"
            );
        }
    }
    assert!(all.contains("Low-level commands:"), "{all}");
    assert!(all.contains("  stamp-archive"), "{all}");
    assert!(
        all.contains("Older cache commands (use `xcloom cache`):"),
        "{all}"
    );
    assert!(all.contains("Same as `xcloom cache gc`"), "{all}");
    assert!(!all.contains("__sim-lease-helper"));
}

#[test]
fn every_command_has_exactly_one_help_group_and_hidden_ones_still_run() {
    let cmd = Cli::command();
    let grouped: Vec<&str> = crate::help_groups::HELP_GROUPS
        .iter()
        .flat_map(|(_, n)| n.iter().copied())
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for n in &grouped {
        assert!(seen.insert(*n), "{n} is in two help groups");
    }
    let plumbing = crate::help_groups::LOW_LEVEL;
    let aliases: Vec<&str> = crate::help_groups::CACHE_ALIASES
        .iter()
        .map(|(old, _)| *old)
        .collect();
    for sub in cmd.get_subcommands() {
        let name = sub.get_name();
        if crate::help_groups::is_internal(name)
            || plumbing.contains(&name)
            || aliases.contains(&name)
        {
            continue;
        }
        assert!(
            grouped.contains(&name),
            "visible command `{name}` has no help group"
        );
    }
    let help_cmd = crate::help_groups::grouped_command(false);
    for name in plumbing.iter().chain(aliases.iter()) {
        assert!(
            !grouped.contains(name),
            "{name} is both plumbing and grouped"
        );
        let sub = help_cmd
            .find_subcommand(name)
            .unwrap_or_else(|| panic!("unknown plumbing `{name}`"));
        assert!(sub.is_hide_set(), "{name} should be hidden in --help");
    }
    let feature_gated = ["slots", "server", "worker", "sdk", "linux-build"];
    for n in grouped {
        assert!(
            cmd.find_subcommand(n).is_some() || feature_gated.contains(&n),
            "help group names unknown command `{n}`"
        );
    }
    // Hidden plumbing stays callable.
    for argv in [
        vec!["xcloom", "cas-gc", "--max-gb", "1"],
        vec!["xcloom", "stamp-archive", "--help"],
        vec!["xcloom", "branches", "--help"],
        vec!["xcloom", "cache-why"],
    ] {
        let r = crate::help_groups::parse_cli(
            &argv
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>(),
        );
        match r {
            Ok(_) => {}
            Err(e) => assert_eq!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp,
                "{argv:?}: {e}"
            ),
        }
    }
    let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
    assert!(crate::help_groups::wants_help_all(&os(&[
        "xcloom", "help", "--all"
    ])));
    assert!(crate::help_groups::wants_help_all(&os(&[
        "xcloom", "--help", "--all"
    ])));
    assert!(!crate::help_groups::wants_help_all(&os(&[
        "xcloom", "help", "build"
    ])));
}

#[test]
fn client_side_build_filter_matches_the_server_rules() {
    use crate::builds_cli::{build_branch, build_matches};
    // A CLI or Actions build that records its branch only in `ref`.
    let by_ref = json!({ "build_id": "vx_r", "status": "failed", "repo_id": "demo-app", "ref": "refs/heads/main", "extra": {} });
    assert!(build_matches(&by_ref, None, Some("main"), None));
    assert!(build_matches(&by_ref, None, Some("refs/heads/main"), None));
    assert!(!build_matches(&by_ref, None, Some("dev"), None));
    assert_eq!(build_branch(&by_ref), Some("main"));
    // `ref` of HEAD is not a branch name to show.
    let head = json!({ "build_id": "vx_h", "status": "running", "ref": "HEAD", "extra": {} });
    assert_eq!(build_branch(&head), None);
    // Comma-separated statuses, any case.
    assert!(build_matches(&by_ref, None, None, Some("succeeded,FAILED")));
    assert!(!build_matches(
        &by_ref,
        None,
        None,
        Some("succeeded,canceled")
    ));
}

#[tokio::test]
async fn builds_list_keeps_server_filtered_rows_for_comma_statuses() {
    let (mock, base) = spawn_mock().await;
    let doc = builds_cli::list_builds(
        &api(&base),
        &list_args(None, None, Some("Failed,Succeeded")),
    )
    .await
    .unwrap();
    assert_eq!(doc["builds"].as_array().unwrap().len(), 3);
    assert_eq!(doc["filtered_client_side"], false);
    let q = mock.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(q, "/v1/builds?status=failed%2Csucceeded&limit=20");
    let text = builds_cli::render_builds_list(&doc, PIPE);
    assert!(!text.contains("ignored the filters"), "{text}");
}

#[tokio::test]
async fn builds_retry_and_cancel_failures_carry_cloud_error_codes() {
    let _env = xcloom_test_support::EnvGuard::new();
    let (_mock, base) = spawn_mock().await;
    let out = crate::Output::new(true);
    let run = |argv: Vec<&str>| {
        let Commands::Cloud(CloudCommands::Builds(b)) = Cli::try_parse_from(argv).unwrap().cmd
        else {
            panic!("builds")
        };
        b.sub
    };
    let err = builds_cli::run_builds_sub(
        run(vec![
            "xcloom",
            "builds",
            "retry",
            "vx_1",
            "--url",
            &base,
            "--token",
            "tok_wrong",
        ]),
        out,
    )
    .await
    .unwrap_err();
    assert_eq!(error_code(&err), "auth_failed", "{err:#}");
    // The mock has no cancel route: a missing route, not an invented success.
    let err = builds_cli::run_builds_sub(
        run(vec![
            "xcloom", "builds", "cancel", "vx_1", "--url", &base, "--token", TOKEN,
        ]),
        out,
    )
    .await
    .unwrap_err();
    assert_eq!(error_code(&err), "unavailable", "{err:#}");
}

#[test]
fn format_json_on_cloud_groups_requests_json_errors() {
    use crate::cloud_commands::argv_requests_json_format as wants;
    let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
    assert!(wants(&os(&[
        "xcloom", "builds", "list", "--format", "json"
    ])));
    assert!(wants(&os(&["xcloom", "tokens", "list", "--format=json"])));
    assert!(wants(&os(&[
        "xcloom", "--json", "cache", "stats", "--format", "json"
    ])));
    assert!(!wants(&os(&[
        "xcloom", "builds", "list", "--format", "table"
    ])));
    assert!(!wants(&os(&[
        "xcloom", "builds", "search", "--", "--format", "json"
    ])));
    assert!(!wants(&os(&[
        "xcloom",
        "device",
        "export-agent",
        "--format",
        "json"
    ])));
}
