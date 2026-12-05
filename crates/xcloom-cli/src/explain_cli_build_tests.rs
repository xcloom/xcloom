//! Integration tests for `xcloom explain --build <BUILD_ID>` and MCP `xcloom_explain`
//! (`build_id` / `server` / `url` / `build` aliases) against a local mock HTTP server
//! (and real `xcloom-server` when compiled with `embedded-server`).

use super::*;
use crate::mcp_server::{handle_mcp_request, mcp_tools_schema};
use crate::{Cli, Commands};
use axum::extract::{Path as AxPath, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get as ax_get;
use axum::Router as AxRouter;
use clap::Parser;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use xcloom_core::config::{ClientConfig, CloudCredentials};

const ENV_VARS: &[&str] = &[
    "XCLOOM_SERVER_URL",
    "XCLOOM_CLOUD_URL",
    "XCLOOM_URL",
    "VELOX_URL",
    "XCLOOM_TOKEN",
    "VELOX_TOKEN",
    "XCLOOM_CONFIG",
    "VELOX_CONFIG",
    "XCLOOM_CLOUD_CONFIG",
    "XCLOOM_CONTEXT",
    "XCLOOM_SSH_HOST",
    "VELOX_SSH_HOST",
];

#[derive(Clone)]
enum MockBuildLog {
    Text(String),
    Purged,
}

#[derive(Default)]
struct MockServerState {
    expected_token: String,
    builds: HashMap<String, MockBuildLog>,
    seen_requests: Mutex<Vec<(String, Option<String>)>>,
}

async fn spawn_mock_cloud(
    expected_token: &str,
    builds: Vec<(&str, MockBuildLog)>,
) -> (Arc<MockServerState>, String, tokio::task::JoinHandle<()>) {
    let state = Arc::new(MockServerState {
        expected_token: expected_token.to_string(),
        builds: builds
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        seen_requests: Mutex::new(Vec::new()),
    });
    let app = AxRouter::new()
        .route(
            "/v1/builds/{build_id}/logs",
            ax_get(
                |AxState(st): AxState<Arc<MockServerState>>,
                 headers: HeaderMap,
                 AxPath(build_id): AxPath<String>| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    st.seen_requests
                        .lock()
                        .unwrap()
                        .push((build_id.clone(), auth.clone()));
                    let expected = format!("Bearer {}", st.expected_token);
                    if auth.as_deref() != Some(expected.as_str()) {
                        return (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(json!({ "detail": "invalid bearer token" })),
                        )
                            .into_response();
                    }
                    match st.builds.get(&build_id) {
                        Some(MockBuildLog::Text(txt)) => (
                            StatusCode::OK,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "text/plain; charset=utf-8",
                            )],
                            txt.clone(),
                        )
                            .into_response(),
                        Some(MockBuildLog::Purged) => (
                            StatusCode::OK,
                            axum::Json(json!({
                                "ok": true,
                                "build_id": build_id,
                                "zero_log_retention": true,
                                "logs_purged": true,
                                "logs": "",
                            })),
                        )
                            .into_response(),
                        None => (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({ "detail": "build not found" })),
                        )
                            .into_response(),
                    }
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, format!("http://{addr}"), handle)
}

fn parse_explain_args(argv: &[&str]) -> ExplainArgs {
    let mut full = vec!["xcloom", "explain"];
    full.extend_from_slice(argv);
    let cli = Cli::try_parse_from(full).expect("parse explain CLI args");
    match cli.cmd {
        Commands::Explain(a) => *a,
        _ => panic!("expected Explain command"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_build_fetches_remote_log_with_bearer_auth_and_supports_fix_and_apply() {
    let _env = xcloom_test_support::EnvGuard::cleared(ENV_VARS);

    let log = concat!(
        "=== BUILD ===\n",
        "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt\n",
        "ERROR ITMS-90046: Invalid Code Signing Entitlements (get-task-allow)\n",
    );
    let (state, base, srv) = spawn_mock_cloud(
        "tok_secret_123",
        vec![
            ("bld_123", MockBuildLog::Text(log.to_string())),
            ("bld_purged", MockBuildLog::Purged),
        ],
    )
    .await;

    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    let pbx = proj.join("project.pbxproj");
    fs::write(
        &pbx,
        "buildSettings = {\n\tENABLE_USER_SCRIPT_SANDBOXING = YES;\n};\n",
    )
    .unwrap();
    let repo_str = td.path().to_string_lossy().to_string();

    // 1. Explicit --server + --token + --build + --json + --fix (dry-run).
    let args = parse_explain_args(&[
        "--build",
        "bld_123",
        "--server",
        &base,
        "--token",
        "tok_secret_123",
        "--repo",
        &repo_str,
        "--fix",
        "--json",
    ]);
    let exec = execute_explain_args(&args).expect("explain --build should succeed");
    assert_eq!(exec.json_doc["build_id"], json!("bld_123"));
    assert_eq!(exec.json_doc["matched"], json!(true));
    assert!(exec.json_doc["footer"]
        .as_str()
        .is_some_and(|s| s.starts_with("Hint:")));
    let ids: Vec<&str> = exec.json_doc["diagnoses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert!(ids.contains(&"SandboxBashScriptDenied"), "ids={ids:?}");
    assert!(ids.contains(&"ITMS-90046"), "ids={ids:?}");
    assert_eq!(exec.json_doc["fix_reports"][0]["applied"], json!(false));
    assert!(fs::read_to_string(&pbx)
        .unwrap()
        .contains("ENABLE_USER_SCRIPT_SANDBOXING = YES"));

    // Verify exact path & Authorization: Bearer header sent to mock server.
    {
        let seen = state.seen_requests.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "bld_123");
        assert_eq!(seen[0].1.as_deref(), Some("Bearer tok_secret_123"));
    }

    // 2. --apply + --fix-id works seamlessly on the remotely fetched build log.
    let apply_args = parse_explain_args(&[
        "--build",
        "bld_123",
        "--url",
        &base,
        "--token",
        "tok_secret_123",
        "--repo",
        &repo_str,
        "--apply",
        "--fix-id",
        "SandboxBashScriptDenied",
        "--json",
    ]);
    let applied = execute_explain_args(&apply_args).expect("explain --build --apply should work");
    assert_eq!(applied.json_doc["fix_reports"][0]["applied"], json!(true));
    assert!(fs::read_to_string(&pbx)
        .unwrap()
        .contains("ENABLE_USER_SCRIPT_SANDBOXING = NO"));

    // 3. logs_purged: true returns explicit typed `logs_purged` error, never empty-log false-OK.
    let purged_args = parse_explain_args(&[
        "--build",
        "bld_purged",
        "--server",
        &base,
        "--token",
        "tok_secret_123",
        "--json",
    ]);
    let purged_err = execute_explain_args(&purged_args)
        .err()
        .expect("logs_purged build must fail explicitly");
    assert_eq!(crate::output::error_code(&purged_err), "logs_purged");
    assert!(
        format!("{purged_err:#}").contains("purged"),
        "unexpected error: {purged_err:#}"
    );

    // 4. 401 Unauthorized -> typed `auth_failed`.
    let bad_tok_args = parse_explain_args(&[
        "--build",
        "bld_123",
        "--server",
        &base,
        "--token",
        "wrong_token",
        "--json",
    ]);
    let auth_err = execute_explain_args(&bad_tok_args)
        .err()
        .expect("401 must fail explicitly");
    assert_eq!(crate::output::error_code(&auth_err), "auth_failed");
    assert!(format!("{auth_err:#}").contains("401"));

    // 5. 404 Not Found -> typed `build_not_found`.
    let missing_args = parse_explain_args(&[
        "--build",
        "bld_missing",
        "--server",
        &base,
        "--token",
        "tok_secret_123",
        "--json",
    ]);
    let nf_err = execute_explain_args(&missing_args)
        .err()
        .expect("404 must fail explicitly");
    assert_eq!(crate::output::error_code(&nf_err), "build_not_found");
    assert!(format!("{nf_err:#}").contains("404"));

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_build_resolves_env_and_saved_cloud_profiles_and_never_leaks_tokens() {
    let mut env = xcloom_test_support::EnvGuard::cleared(ENV_VARS);

    let (state, base, srv) = spawn_mock_cloud(
        "tok_saved_profile",
        vec![(
            "bld_auth",
            MockBuildLog::Text(
                "Unable to install \"Demo\": error 0xe8008015 (A valid provisioning profile for this executable was not found.)\n"
                    .to_string(),
            ),
        )],
    )
    .await;

    // 1. Env fallback: XCLOOM_SERVER_URL + XCLOOM_TOKEN.
    env.set("XCLOOM_SERVER_URL", &base);
    env.set("XCLOOM_TOKEN", "tok_saved_profile");
    let env_args = parse_explain_args(&["--build", "bld_auth", "--json"]);
    let env_exec = execute_explain_args(&env_args).expect("XCLOOM_SERVER_URL + XCLOOM_TOKEN");
    assert_eq!(env_exec.json_doc["diagnoses"][0]["id"], json!("0xe8008015"));

    // 2. Saved CloudCredentials (`~/.xcloom/cloud.json` via XCLOOM_CLOUD_CONFIG) fallback.
    env.remove("XCLOOM_SERVER_URL");
    env.remove("XCLOOM_TOKEN");
    let td = tempfile::tempdir().unwrap();
    let cloud_path = td.path().join("cloud.json");
    CloudCredentials {
        url: base.clone(),
        token: "tok_saved_profile".to_string(),
        org_slug: "acme".to_string(),
        plan_id: "pro".to_string(),
        token_id: "tok_1".to_string(),
    }
    .save_to(&cloud_path)
    .unwrap();
    env.set("XCLOOM_CLOUD_CONFIG", &cloud_path);

    let cloud_args = parse_explain_args(&["--build", "bld_auth", "--json"]);
    let cloud_exec = execute_explain_args(&cloud_args).expect("saved cloud.json fallback");
    assert_eq!(
        cloud_exec.json_doc["diagnoses"][0]["id"],
        json!("0xe8008015")
    );

    // 3. Passing a DIFFERENT --server must NEVER leak the saved cloud.json token.
    let foreign_args = parse_explain_args(&[
        "--build",
        "bld_auth",
        "--server",
        "http://127.0.0.1:1",
        "--json",
    ]);
    let foreign_err = execute_explain_args(&foreign_args)
        .err()
        .expect("different --server without token must fail closed");
    assert_eq!(
        crate::output::error_code(&foreign_err),
        xcloom_core::config::LOGIN_REQUIRED_CODE
    );

    // 4. Saved legacy ClientConfig (`XCLOOM_CONFIG`) fallback.
    env.remove("XCLOOM_CLOUD_CONFIG");
    let cfg_path = td.path().join("config.json");
    let ccfg = ClientConfig {
        url: base.clone(),
        token: "tok_saved_profile".to_string(),
        ..ClientConfig::default()
    };
    fs::write(&cfg_path, serde_json::to_string_pretty(&ccfg).unwrap()).unwrap();
    env.set("XCLOOM_CONFIG", &cfg_path);

    let cfg_args = parse_explain_args(&["--build", "bld_auth", "--json"]);
    let cfg_exec = execute_explain_args(&cfg_args).expect("saved config.json fallback");
    assert_eq!(cfg_exec.json_doc["diagnoses"][0]["id"], json!("0xe8008015"));
    assert_eq!(state.seen_requests.lock().unwrap().len(), 3);

    srv.abort();
}

#[test]
fn explain_build_rejects_mutually_exclusive_and_invalid_arguments() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["--build", "bld_1", "--stdin"],
            "cannot combine `--build` with `--stdin`",
        ),
        (
            &["--build", "bld_1", "./build.log"],
            "cannot combine `--build` with a positional",
        ),
        (&["--build", ""], "invalid build_id"),
        (&["--build", "../admin/tokens"], "invalid build_id"),
        (&["--build", "a/b"], "invalid build_id"),
        (&["--build", "bld?x=1"], "invalid build_id"),
        (
            &["--server", "https://cloud.xcloom.dev", "error text"],
            "can only be used with `--build <BUILD_ID>`",
        ),
        (
            &["--token", "secret", "error text"],
            "can only be used with `--build <BUILD_ID>`",
        ),
    ];
    for (argv, needle) in cases {
        let args = parse_explain_args(argv);
        let err = execute_explain_args(&args)
            .err()
            .unwrap_or_else(|| panic!("expected usage error for argv={argv:?}"));
        assert_eq!(
            crate::output::error_code(&err),
            "usage_error",
            "argv={argv:?} err={err:#}"
        );
        assert_eq!(
            crate::output::error_exit_code(&err),
            crate::output::EXIT_USAGE
        );
        assert!(
            err.to_string().contains(needle),
            "argv={argv:?} expected '{needle}' in: {err:#}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_build_handles_oversized_remote_log_tail_without_oom() {
    let _env = xcloom_test_support::EnvGuard::cleared(ENV_VARS);

    let mut huge = String::with_capacity((MAX_EXPLAIN_INPUT_BYTES as usize) + 256 * 1024);
    let pad = "CompileSwift normal arm64 PaddingLine.swift (filler to exceed 4 MiB)\n";
    while (huge.len() as u64) <= MAX_EXPLAIN_INPUT_BYTES + 128 * 1024 {
        huge.push_str(pad);
    }
    huge.push_str("ERROR ITMS-90087: Unsupported Architectures [x86_64]\n");

    let (_state, base, srv) =
        spawn_mock_cloud("tok_big", vec![("bld_huge", MockBuildLog::Text(huge))]).await;

    let args = parse_explain_args(&[
        "--build", "bld_huge", "--server", &base, "--token", "tok_big", "--json",
    ]);
    let exec = execute_explain_args(&args).expect("oversized remote log should tail-slice cleanly");
    assert_eq!(exec.json_doc["matched"], json!(true));
    assert_eq!(exec.json_doc["diagnoses"][0]["id"], json!("ITMS-90087"));

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_xcloom_explain_supports_build_id_server_url_aliases_and_rejects_conflicts() {
    let mut env = xcloom_test_support::EnvGuard::cleared(ENV_VARS);

    let (_state, base, srv) = spawn_mock_cloud(
        "tok_mcp_99",
        vec![
            (
                "bld_mcp",
                MockBuildLog::Text("codesign failed with errSecInternalComponent\n".to_string()),
            ),
            ("bld_purged", MockBuildLog::Purged),
        ],
    )
    .await;
    env.set("XCLOOM_TOKEN", "tok_mcp_99");
    let tools = mcp_tools_schema();

    // 1. Canonical `build_id` + `server`.
    let resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": {
                "name": "xcloom_explain",
                "arguments": {
                    "build_id": "bld_mcp",
                    "server": base,
                }
            }
        }),
        &tools,
    )
    .await
    .expect("mcp explain response");
    assert_eq!(resp["result"]["isError"], json!(false), "resp={resp}");
    let payload: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["build_id"], json!("bld_mcp"));
    assert_eq!(payload["matched"], json!(true));
    assert_eq!(
        payload["diagnoses"][0]["id"],
        json!("XCLOOM-SIGN-KEYCHAIN-UNIMPORTED")
    );

    // 2. CLI-flag aliases `build` + `url` normalize cleanly without -32602.
    let alias_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 902,
            "method": "tools/call",
            "params": {
                "name": "xcloom_explain",
                "arguments": {
                    "build": "bld_mcp",
                    "url": base,
                }
            }
        }),
        &tools,
    )
    .await
    .expect("mcp alias explain response");
    assert_eq!(
        alias_resp["result"]["isError"],
        json!(false),
        "alias_resp={alias_resp}"
    );

    // 3. `logs_purged: true` returns explicit MCP isError=true.
    let purged_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 903,
            "method": "tools/call",
            "params": {
                "name": "xcloom_explain",
                "arguments": {
                    "build_id": "bld_purged",
                    "server": base,
                }
            }
        }),
        &tools,
    )
    .await
    .expect("mcp purged response");
    assert_eq!(purged_resp["result"]["isError"], json!(true));

    // 4. Mutually exclusive `build_id` + `text` or path-traversal `build_id` rejected cleanly.
    for bad_args in [
        json!({ "build_id": "bld_mcp", "text": "inline err" }),
        json!({ "build_id": "bld_mcp", "file": "/tmp/a.log" }),
        json!({ "build_id": "../admin/tokens", "server": base }),
        json!({ "server": base, "text": "inline err" }),
    ] {
        let bad_resp = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 904,
                "method": "tools/call",
                "params": {
                    "name": "xcloom_explain",
                    "arguments": bad_args,
                }
            }),
            &tools,
        )
        .await
        .expect("mcp invalid args response");
        assert_eq!(
            bad_resp["result"]["isError"],
            json!(true),
            "expected isError=true for {bad_args}, got {bad_resp}"
        );
    }

    srv.abort();
}

#[cfg(feature = "embedded-server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_build_end_to_end_against_real_xcloom_server_matches_server_explain_endpoint() {
    use xcloom_server::store::{EnqueueBuildRequest, ServerSettings, Store};

    let _env = xcloom_test_support::EnvGuard::cleared(ENV_VARS);

    let td = tempfile::tempdir().unwrap();
    let sd = td.path().join("state");
    for sub in ["sources", "blobs", "artifacts", "logs"] {
        fs::create_dir_all(sd.join(sub)).unwrap();
    }
    let settings = ServerSettings {
        sources_dir: sd.join("sources"),
        blobs_dir: sd.join("blobs"),
        artifacts_dir: sd.join("artifacts"),
        logs_dir: sd.join("logs"),
        db_path: sd.join("xcloom.db"),
        state_dir: sd,
        static_dir: None,
        s3_endpoint: String::new(),
        s3_worker_endpoint: String::new(),
        s3_region: "auto".into(),
        s3_access_key: "xcloom".into(),
        s3_secret_key: String::new(),
        s3_root: String::new(),
        public_url: String::new(),
        affinity_wait_sec: 0.1,
        local_readonly: false,
        admin_token: "adm_explain_e2e".into(),
        worker_token: "wrk_explain_e2e".into(),
    };
    let store = Store::open(settings).unwrap();
    let (code, slot_rec) = store.create_slot("team-e2e", "E2E", 2).await.unwrap();
    assert_eq!(code, 200);
    let slot_tok = slot_rec["token"].as_str().unwrap().to_string();
    let (created, _) = store
        .enqueue_build_with_request(EnqueueBuildRequest {
            build_id: None,
            slot_id: "team-e2e",
            repo_id: "e2e-app",
            mode: "build",
            git_ref: "main",
            scheme: "E2EApp",
            required_xcode: None,
            extra: &json!({}),
            now: 1_700_000_000.0,
        })
        .unwrap();
    let bid = created["build_id"].as_str().unwrap().to_string();
    store.append_log(
        &bid,
        concat!(
            "error: module compiled with Swift 5.9 cannot be imported by the Swift 6.0 compiler\n",
            "ERROR ITMS-91053: Missing API declaration for PrivacyInfo.xcprivacy\n",
        ),
    );

    let router = xcloom_server::build_router(store);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // CLI `xcloom explain --build <bid> --server <base> --token <tok> --json`
    let cli_args = parse_explain_args(&[
        "--build", &bid, "--server", &base, "--token", &slot_tok, "--json",
    ]);
    let cli_exec = execute_explain_args(&cli_args).expect("CLI against real xcloom-server");

    // Server `GET /v1/builds/<bid>/explain`
    let srv_resp: Value = xcloom_core::http_client::loopback_client()
        .get(format!("{base}/v1/builds/{bid}/explain"))
        .bearer_auth(&slot_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(srv_resp["ok"], json!(true));
    assert_eq!(srv_resp["logs_purged"], json!(false));
    assert_eq!(srv_resp["build_id"], json!(bid));
    assert_eq!(
        cli_exec.json_doc["diagnoses"], srv_resp["diagnoses"],
        "CLI explain --build and server GET /v1/builds/:id/explain must agree identically"
    );
    assert_eq!(cli_exec.json_doc["footer"], srv_resp["footer"]);

    srv.abort();
}

/// Text no catalog entry matches is a failure in MCP as in `xcloom explain --json`: `isError`,
/// `ok: false`, `matched: false`, and the CLI's `no_catalog_match` error object.
#[tokio::test]
async fn mcp_xcloom_explain_no_match_has_the_cli_failure_shape() {
    let tools = mcp_tools_schema();
    let resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 950,
            "method": "tools/call",
            "params": {
                "name": "xcloom_explain",
                "arguments": {"text": "zzqx frobnicated the widget"}
            }
        }),
        &tools,
    )
    .await
    .expect("mcp explain response");
    assert_eq!(resp["result"]["isError"], json!(true), "resp={resp}");
    let doc: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(doc["matched"], json!(false), "{doc}");
    assert_eq!(doc["ok"], json!(false), "{doc}");
    let cli = crate::output::json_status_document(
        json!({}),
        Some((
            crate::explain_cli::NO_CATALOG_MATCH,
            crate::explain_cli::NO_CATALOG_MATCH_MESSAGE,
        )),
    );
    for field in ["code", "message", "exit_code"] {
        assert_eq!(doc["error"][field], cli["error"][field], "{field}: {doc}");
    }
    assert!(doc["error"]["next_command"].is_string(), "{doc}");

    // A match stays a success.
    let ok = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 951,
            "method": "tools/call",
            "params": {
                "name": "xcloom_explain",
                "arguments": {"text": "codesign failed with errSecInternalComponent"}
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert_eq!(ok["result"]["isError"], json!(false), "{ok}");
}
