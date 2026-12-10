//! CLI unit tests covering BSP/LSP, unified hot reload & MCP `xcloom_hot`,
//! `--build-id` upload wiring, `.xcode-version`, `upload_symbols` default, physical `--logs`,
//! warm test simulator reuse, cached signing discovery, and CLI help copy hygiene.

use crate::build_flow::{
    apply_default_archive_upload_symbols, format_remote_http_error, format_summary,
    resolve_required_xcode_version,
};
use crate::cloud_cli::{
    format_whoami_human, upload_cloud_audit, upload_cloud_preview, CloudAuditUploadRequest,
    CloudPreviewUploadRequest,
};
use crate::devux;
use crate::doctor_cli::{detect_remote_cluster_source_with_env, RemoteEnv};
use crate::hot_reload_cli::{
    execute_hot_reload_once, fetch_hot_agent_visible_text, hot_reload_request_from_mcp,
    send_loopback_reload, HotReloadRequest,
};
use crate::mcp_server::mcp_tools_schema;
use crate::{Cli, Commands};
use clap::{CommandFactory, Parser};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xcloom_core::config::{ClientConfig, CloudCredentials, XCLoomRepoConfig};

#[test]
fn lsp_writes_valid_bsp_build_server_json_without_swift_sdk_and_protects_non_xcloom() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DemoRepo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
    let canon = fs::canonicalize(&repo).unwrap();

    let out = devux::generate_lsp_configs(&repo, true).unwrap();
    assert_eq!(out["written"], json!(true));

    let bs: Value =
        serde_json::from_str(&fs::read_to_string(repo.join("buildServer.json")).unwrap()).unwrap();
    assert_eq!(bs["name"], json!("xcloom"));
    assert_eq!(bs["version"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(bs["bspVersion"], json!("2.0.0"));
    assert_eq!(
        bs["argv"],
        json!(["xcloom", "bsp", "--root", canon.to_string_lossy()])
    );
    assert_eq!(
        bs["languages"],
        json!(["swift", "objective-c", "objective-cpp", "c", "cpp"])
    );
    assert!(
        bs["indexStorePath"]
            .as_str()
            .unwrap()
            .ends_with("Index.noindex/DataStore"),
        "expected real Direct Engine Index.noindex/DataStore path, got {bs}"
    );

    let sk: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".sourcekit-lsp/config.json")).unwrap())
            .unwrap();
    assert!(
        sk.get("swiftPM").is_none(),
        "must not write broken swiftPM.swiftSDK Apple triple: {sk}"
    );
    assert_eq!(sk["backgroundIndexing"], json!(true));

    // Existing XCLoom buildServer.json can be refreshed without --force.
    devux::generate_lsp_configs_with_options(&repo, true, false).unwrap();

    // Existing non-XCLoom buildServer.json (e.g. xcode-build-server) must NOT be overwritten
    // unless --force is explicitly passed.
    let foreign = r#"{"name":"xcode build server","argv":["xcode-build-server"]}"#;
    fs::write(repo.join("buildServer.json"), foreign).unwrap();
    let err = devux::generate_lsp_configs_with_options(&repo, true, false).unwrap_err();
    assert!(
        format!("{err:#}").contains("refusing to overwrite existing non-XCLoom buildServer.json"),
        "{err:#}"
    );
    assert_eq!(
        fs::read_to_string(repo.join("buildServer.json")).unwrap(),
        foreign
    );

    // With --force, replacing succeeds cleanly.
    let forced = devux::generate_lsp_configs_with_options(&repo, true, true).unwrap();
    assert_eq!(forced["replaced_existing"], json!(true));
    let bs_after: Value =
        serde_json::from_str(&fs::read_to_string(repo.join("buildServer.json")).unwrap()).unwrap();
    assert_eq!(bs_after["name"], json!("xcloom"));
}

#[test]
fn cli_parses_bsp_init_claude_hook_hot_reload_and_build_id_flags() {
    let bsp = Cli::try_parse_from(["xcloom", "bsp", "--root", "/tmp/demo"]).unwrap();
    assert_eq!(
        crate::telemetry::command_name_for_cli(&bsp.cmd),
        Some("bsp")
    );
    assert!(matches!(bsp.cmd, Commands::Bsp(_)));

    let init = Cli::try_parse_from(["xcloom", "init", "--claude-hook"]).unwrap();
    assert!(matches!(init.cmd, Commands::Init(_)));

    let hot_hook = Cli::try_parse_from([
        "xcloom",
        "hot",
        "--reload",
        "--hook",
        "--quiet",
        "--screenshot",
        "--udid",
        "SIM-1234",
        "--hot-port",
        "8799",
        "--fallback-rebuild",
        "false",
    ])
    .unwrap();
    match hot_hook.cmd {
        Commands::Hot(a) => {
            assert!(a.reload && a.hook && a.quiet && a.screenshot);
            assert_eq!(a.udid.as_deref(), Some("SIM-1234"));
            assert_eq!(a.hot_port, Some(8799));
            assert_eq!(a.fallback_rebuild, Some(false));
        }
        _ => panic!("expected Hot command"),
    }

    let mat =
        Cli::try_parse_from(["xcloom", "matrix", "--upload", "--build-id", "b_mat_1"]).unwrap();
    match mat.cmd {
        Commands::Matrix(a) => {
            assert!(a.upload);
            assert_eq!(a.build_id.as_deref(), Some("b_mat_1"));
        }
        _ => panic!("expected Matrix command"),
    }

    let diff =
        Cli::try_parse_from(["xcloom", "diff-ui", "--upload", "--build-id", "b_diff_2"]).unwrap();
    match diff.cmd {
        Commands::DiffUi(a) => {
            assert!(a.upload);
            assert_eq!(a.build_id.as_deref(), Some("b_diff_2"));
        }
        _ => panic!("expected DiffUi command"),
    }

    let test_keep = Cli::try_parse_from(["xcloom", "test", "--keep-sim"]).unwrap();
    match test_keep.cmd {
        Commands::Test(a) => assert!(a.keep_sim && !a.shutdown_after),
        _ => panic!("expected Test command"),
    }
    assert!(
        Cli::try_parse_from(["xcloom", "test", "--keep-sim", "--shutdown-after"]).is_err(),
        "--keep-sim and --shutdown-after must conflict"
    );

    let arch_no_sym = Cli::try_parse_from(["xcloom", "archive", "--no-upload-symbols"]).unwrap();
    match arch_no_sym.cmd {
        Commands::Archive(a) => assert!(a.signing.no_upload_symbols),
        _ => panic!("expected Archive command"),
    }
}

#[tokio::test]
async fn mcp_xcloom_hot_schema_validation_hook_noop_and_loopback_delivery() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();
    let hot = arr
        .iter()
        .find(|t| t["name"].as_str() == Some("xcloom_hot"))
        .expect("xcloom_hot must be registered in MCP schema");
    let props = hot["inputSchema"]["properties"].as_object().unwrap();
    for key in [
        "repo_dir",
        "file",
        "scheme",
        "platform",
        "udid",
        "hot_port",
        "screenshot",
        "fallback_rebuild",
        "full_output",
    ] {
        assert!(
            props.contains_key(key),
            "xcloom_hot missing schema property '{key}'"
        );
    }

    // Strict MCP argument validation.
    let parsed = hot_reload_request_from_mcp(&json!({
        "repo_dir": "/tmp/app",
        "file": "Sources/ContentView.swift",
        "scheme": "Demo",
        "platform": "ios-simulator",
        "udid": "SIM-1",
        "hot_port": 8791,
        "screenshot": true,
        "fallback_rebuild": false
    }))
    .unwrap();
    assert_eq!(parsed.repo, PathBuf::from("/tmp/app"));
    assert_eq!(
        parsed.file,
        Some(PathBuf::from("Sources/ContentView.swift"))
    );
    assert_eq!(parsed.scheme.as_deref(), Some("Demo"));
    assert_eq!(parsed.platform.as_deref(), Some("ios-simulator"));
    assert_eq!(parsed.udid.as_deref(), Some("SIM-1"));
    assert_eq!(parsed.hot_port, Some(8791));
    assert!(parsed.screenshot);
    assert!(!parsed.fallback_rebuild);
    assert!(hot_reload_request_from_mcp(&json!({"screenshot": "yes"})).is_err());
    assert!(hot_reload_request_from_mcp(&json!({"hot_port": 0})).is_err());

    // `--hook` mode no-ops cleanly with ok=true, skipped=true when no active hot state exists.
    let td = tempfile::tempdir().unwrap();
    let hook_resp = execute_hot_reload_once(&HotReloadRequest {
        repo: td.path().to_path_buf(),
        file: None,
        scheme: None,
        platform: None,
        udid: None,
        hot_port: None,
        screenshot: false,
        fallback_rebuild: true,
        hook: true,
        quiet: true,
        developer_dir: None,
        cloned_source_packages_dir: None,
        out_dylib: None,
        engine: None,
        team_id: String::new(),
        signing: Default::default(),
        adhoc_inspect: false,
        device_tunnel: Default::default(),
    })
    .await
    .unwrap();
    assert!(hook_resp.ok && hook_resp.skipped && !hook_resp.fallback_rebuilt);

    // Non-hook mode with `fallback_rebuild: false` and no `hot-index.json` returns structured JSON failure.
    let missing_resp = execute_hot_reload_once(&HotReloadRequest {
        repo: td.path().to_path_buf(),
        file: None,
        scheme: None,
        platform: None,
        udid: None,
        hot_port: None,
        screenshot: false,
        fallback_rebuild: false,
        hook: false,
        quiet: true,
        developer_dir: None,
        cloned_source_packages_dir: None,
        out_dylib: None,
        engine: None,
        team_id: String::new(),
        signing: Default::default(),
        adhoc_inspect: false,
        device_tunnel: Default::default(),
    })
    .await
    .unwrap();
    assert!(!missing_resp.ok);
    assert!(!missing_resp.fallback_rebuilt);
    assert!(!missing_resp.diagnostics.is_empty());
    let serialized = serde_json::to_value(&missing_resp).unwrap();
    for field in [
        "ok",
        "ms",
        "screenshot_path",
        "visible_text",
        "diagnostics",
        "fallback_rebuilt",
    ] {
        assert!(
            serialized.get(field).is_some(),
            "missing required xcloom_hot response field '{field}': {serialized}"
        );
    }

    // Loopback POST /reload + GET /tree handshake test against a mock XCLoomHotAgent listener.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let body = if req_text.starts_with("POST /reload") {
                r#"{"ok":true,"reload_ms":3.2,"rebound_swift":4,"rebound_objc":1,"rebound_symbols":5,"invalidated_hosting_views":1}"#
            } else {
                r#"{"label":"Root","children":[{"label":"Counter: 3"},{"text":"Updated Label"}]}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    let rec = send_loopback_reload(port, &td.path().join("patch_v1.dylib")).unwrap();
    assert!(rec.ok);
    assert_eq!(rec.rebound_swift, 4);
    assert_eq!(rec.rebound_objc, 1);
    assert_eq!(rec.rebound_symbols, 5);
    assert_eq!(rec.invalidated_hosting_views, 1);

    let texts = fetch_hot_agent_visible_text(port).unwrap();
    assert!(texts.contains(&"Counter: 3".to_string()), "{texts:?}");
    assert!(texts.contains(&"Updated Label".to_string()), "{texts:?}");
    srv.join().unwrap();
}

#[tokio::test]
async fn cloud_uploads_forward_build_id_from_arg_and_env() {
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::routing::post;
    use axum::Router;

    type CapturedUploads = Arc<Mutex<Vec<(String, String)>>>;
    let captured: CapturedUploads = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/audits",
            post(
                |State(cap): State<CapturedUploads>, body: Bytes| async move {
                    cap.lock().unwrap().push((
                        "/v1/audits".into(),
                        String::from_utf8_lossy(&body).into_owned(),
                    ));
                    axum::Json(json!({"id": "aud_1", "url": "http://127.0.0.1/a/aud_1"}))
                },
            ),
        )
        .route(
            "/v1/previews",
            post(
                |State(cap): State<CapturedUploads>, body: Bytes| async move {
                    cap.lock().unwrap().push((
                        "/v1/previews".into(),
                        String::from_utf8_lossy(&body).into_owned(),
                    ));
                    axum::Json(json!({"id": "prv_1", "url": "http://127.0.0.1/p/prv_1"}))
                },
            ),
        )
        .with_state(captured.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("Demo.ipa");
    fs::write(&ipa, b"fake-ipa-payload").unwrap();

    // Use a dedicated temp cloud config file + low-entropy mock token.
    let creds_path = td.path().join("cloud.json");
    let creds = CloudCredentials {
        url: format!("http://{addr}"),
        token: "test_token_local_mock".to_string(),
        token_id: "tok_test".to_string(),
        org_slug: "demo-ws".to_string(),
        plan_id: "free".to_string(),
    };
    fs::write(&creds_path, serde_json::to_string(&creds).unwrap()).unwrap();

    // Only the local mock's credentials: no host cloud URL or token (XCLOOM_URL included).
    let mut env = xcloom_test_support::EnvGuard::cleared(&["XCLOOM_BUILD_ID"]);
    env.isolate_cloud(&td.path().join("cloud"))
        .set("XCLOOM_CLOUD_CONFIG", &creds_path);

    // 1. Explicit build_id on audit upload.
    let audit_res = upload_cloud_audit(CloudAuditUploadRequest {
        kind: "matrix",
        repo: "acme/demo",
        pr_number: Some(12),
        build_id: Some("bld_explicit_123"),
        branch: "main",
        commit_sha: "0123456789abcdef0123456789abcdef01234567",
        verdict: "pass",
        findings_count: 0,
        report_json: "{}".into(),
        composite_png: None,
        base_png: None,
        base_png_name: None,
        head_png: None,
        head_png_name: None,
        diff_png: None,
        diff_png_name: None,
        extra_assets: Vec::new(),
    })
    .await;

    // 2. XCLOOM_BUILD_ID env fallback on preview upload.
    env.set("XCLOOM_BUILD_ID", "bld_from_env_456");
    let prev_res = upload_cloud_preview(CloudPreviewUploadRequest {
        ipa_path: &ipa,
        app_name: "Demo",
        bundle_id: "com.example.demo",
        version: "1.0",
        build_number: "1",
        branch: "main",
        commit_sha: "0123456789abcdef0123456789abcdef01234567",
        icon_png: None,
        passcode: None,
        build_id: None,
    })
    .await;

    // Restore environment before asserting.
    drop(env);
    handle.abort();

    audit_res.unwrap();
    prev_res.unwrap();

    let seen = captured.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, "/v1/audits");
    assert!(
        seen[0].1.contains("name=\"build_id\"") && seen[0].1.contains("bld_explicit_123"),
        "expected build_id multipart field in audit upload: {}",
        seen[0].1
    );
    assert_eq!(seen[1].0, "/v1/previews");
    assert!(
        seen[1].1.contains("name=\"build_id\"") && seen[1].1.contains("bld_from_env_456"),
        "expected XCLOOM_BUILD_ID multipart field in preview upload: {}",
        seen[1].1
    );
}

#[test]
fn xcode_version_file_detection_and_upload_symbols_defaults_work() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join(".xcode-version"), "# pinned\n 26.4 \n").unwrap();

    // Reads `.xcode-version` when neither `--xcode` nor `.xcloom.json` sets it.
    assert_eq!(
        resolve_required_xcode_version("", None, &repo).as_deref(),
        Some("26.4")
    );
    // `.xcode-version` overrides `.xcloom.json` `xcode_version`; explicit `--xcode` overrides both.
    let cfg = XCLoomRepoConfig {
        xcode_version: Some("27.0".to_string()),
        ..Default::default()
    };
    let repo_no_dot = td.path().join("repo-no-dot-xcode");
    fs::create_dir_all(&repo_no_dot).unwrap();
    assert_eq!(
        resolve_required_xcode_version("", Some(&cfg), &repo_no_dot).as_deref(),
        Some("27.0")
    );
    assert_eq!(
        resolve_required_xcode_version("", Some(&cfg), &repo).as_deref(),
        Some("26.4")
    );
    assert_eq!(
        resolve_required_xcode_version("27.2", Some(&cfg), &repo).as_deref(),
        Some("27.2")
    );
    let linux_oss_msg = crate::build_flow::linux_local_build_unavailable_message(false);
    assert!(
        linux_oss_msg.contains("xcloom login")
            && linux_oss_msg.contains("--remote")
            && linux_oss_msg.contains("car")
            && linux_oss_msg.contains("cas")
            && !linux_oss_msg.contains("--features linux-cross")
            && !linux_oss_msg.contains("open-core"),
        "Linux OSS guidance must explain remote macOS builds and local non-Apple-SDK tools without dead feature hints: {linux_oss_msg}"
    );
    let linux_cross_msg = crate::build_flow::linux_local_build_unavailable_message(true);
    assert!(
        linux_cross_msg.contains("xcloom sdk extract-xip") && linux_cross_msg.contains("--remote"),
        "Linux cross-feature guidance must mention SDK extraction and remote builds: {linux_cross_msg}"
    );

    // Default `upload_symbols = true` for archive & testflight; `--no-upload-symbols` opts out.
    let mut vcfg = None;
    assert!(apply_default_archive_upload_symbols(
        &repo, None, false, "archive", false, &mut vcfg
    ));
    assert!(vcfg.as_ref().unwrap().export.upload_symbols);

    let mut vcfg_opt_out = None;
    assert!(!apply_default_archive_upload_symbols(
        &repo,
        None,
        false,
        "testflight",
        true,
        &mut vcfg_opt_out
    ));
    assert!(!vcfg_opt_out.as_ref().unwrap().export.upload_symbols);

    // Explicit `export.upload_symbols: false` in `.xcloom.json` is respected.
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"export": {"upload_symbols": false}}"#,
    )
    .unwrap();
    let mut vcfg_file_false = Some(XCLoomRepoConfig::default());
    assert!(!apply_default_archive_upload_symbols(
        &repo,
        None,
        false,
        "archive",
        false,
        &mut vcfg_file_false
    ));
}

#[test]
fn build_flow_error_extraction_summary_engine_whoami_and_doctor_source() {
    // 403 beta_waitlist JSON must NEVER dump raw JSON or leak the word "waitlist".
    let raw_403 = r#"{"detail":"Your account is in the Hosted Beta Batch #2 queue. Local CLI builds and Direct-CAS caching remain available.","code":"beta_waitlist","beta_status":"waitlist"}"#;
    let err = format_remote_http_error(reqwest::StatusCode::FORBIDDEN, raw_403);
    let msg = format!("{err:#}");
    assert!(
        msg.contains("Hosted Beta Batch #2 queue"),
        "expected clean detail message, got: {msg}"
    );
    assert!(
        !msg.to_ascii_lowercase().contains("waitlist"),
        "must never leak 'waitlist' to terminal: {msg}"
    );
    assert!(
        !msg.contains("{\"detail\""),
        "must never dump raw JSON to terminal: {msg}"
    );

    // Human build summary surfaces `engine` and `engine_fallback_reason`.
    let summary = format_summary(&json!({
        "build_id": "local_1",
        "status": "succeeded",
        "mode": "build",
        "engine": "xcodebuild",
        "engine_fallback_reason": "custom CocoaPods script phase",
        "total_seconds": 5.2
    }));
    assert!(summary.contains("| engine xcodebuild"), "{summary}");
    assert!(
        summary.contains("\n  engine fallback: custom CocoaPods script phase"),
        "{summary}"
    );

    // `whoami` prints `Workspace` and Hosted Beta status without `"waitlist"`.
    let whoami_active = format_whoami_human(
        "https://cloud.xcloom.dev",
        &json!({
            "org_slug": "acme-ios",
            "plan_id": "free",
            "hosted_beta_mode": true,
            "beta_status": "active"
        }),
    );
    assert!(
        whoami_active.contains("Workspace   : acme-ios"),
        "{whoami_active}"
    );
    assert!(
        whoami_active.ends_with("Hosted Beta : active"),
        "{whoami_active}"
    );
    assert!(!whoami_active.contains("Batch"), "{whoami_active}");
    assert!(!whoami_active.contains("Org    :"), "{whoami_active}");

    let whoami_batch2 = format_whoami_human(
        "https://cloud.xcloom.dev",
        &json!({
            "org_slug": "acme-ios",
            "plan_id": "free",
            "hosted_beta_mode": true,
            "beta_status": "waitlist",
            "beta_waitlist_position": 7
        }),
    );
    assert!(
        whoami_batch2.contains("Hosted Beta : Batch #2 queue (#7)"),
        "{whoami_batch2}"
    );
    assert!(
        !whoami_batch2.to_ascii_lowercase().contains("waitlist"),
        "{whoami_batch2}"
    );

    // `doctor` reports the real credential source. The check is pure: a saved Cloud login on
    // the machine running the tests (`~/.xcloom/cloud.json`) must not change its answer.
    let empty_cfg = ClientConfig::default();
    let empty_cloud = CloudCredentials::default();
    let no_env = RemoteEnv::default();
    let source = |cfg: &ClientConfig, cloud: &CloudCredentials, env: &RemoteEnv<'_>| {
        detect_remote_cluster_source_with_env(cfg, cloud, env)
    };
    let cloud_env = RemoteEnv {
        cloud_url: Some("https://cloud.xcloom.dev"),
        ..Default::default()
    };
    assert_eq!(
        source(&empty_cfg, &empty_cloud, &cloud_env),
        Some("XCLOOM_CLOUD_URL")
    );
    let saved_cloud = CloudCredentials {
        url: "https://cloud.xcloom.dev".into(),
        token: "test_token_mock".into(),
        ..Default::default()
    };
    assert_eq!(
        source(&empty_cfg, &saved_cloud, &no_env),
        Some("~/.xcloom/cloud.json")
    );
    let ssh_env = RemoteEnv {
        ssh_host: Some("builder@mac.example"),
        ..Default::default()
    };
    assert_eq!(
        source(&empty_cfg, &empty_cloud, &ssh_env),
        Some("XCLOOM_SSH_HOST")
    );
    let legacy_cfg = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        ..Default::default()
    };
    assert_eq!(
        source(&legacy_cfg, &empty_cloud, &no_env),
        Some("~/.config/xcloom/config.json")
    );
    // An unknown context override still points at a remote, so the build fails loudly.
    let unknown_ctx = RemoteEnv {
        context: Some("staging"),
        ..Default::default()
    };
    assert_eq!(
        source(&empty_cfg, &empty_cloud, &unknown_ctx),
        Some("~/.config/xcloom/config.json")
    );
    assert_eq!(source(&empty_cfg, &empty_cloud, &no_env), None);
}

#[test]
fn physical_device_console_logs_captures_lines_and_fails_explicitly_on_error() {
    // 1. Failing subprocess must return Err — NEVER fake Ok(vec![]).
    let mut fail_cmd = Command::new("/bin/sh");
    fail_cmd.args(["-c", "echo 'devicectl unavailable' >&2; exit 17"]);
    let err = devux::physical_logs::capture_bounded_console_command(
        &mut fail_cmd,
        Duration::from_millis(500),
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("devicectl unavailable"),
        "expected error detail from failing console command, got: {msg}"
    );

    // 2. Bounded capture collects stdout lines and terminates a long-running child cleanly.
    let mut ok_cmd = Command::new("/bin/sh");
    ok_cmd.args([
        "-c",
        // `exec` makes `sleep` the child itself, so terminating the child closes its pipes.
        "echo 'App launched ok'; echo 'Frame 1 ready'; exec sleep 10",
    ]);
    let lines = devux::physical_logs::capture_bounded_console_command(
        &mut ok_cmd,
        Duration::from_millis(150),
    )
    .unwrap();
    assert!(
        lines.iter().any(|l| l.contains("App launched ok")),
        "expected captured stdout line, got: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("Frame 1 ready")),
        "expected second captured stdout line, got: {lines:?}"
    );
}

#[test]
fn warm_test_sim_reuse_adopts_caller_owned_lease_and_skips_foreign_owners() {
    use xcloom_sim::boot::{SimPlatformFamily, SimulatorDevice};
    use xcloom_sim::SimLease;

    let devs = vec![
        SimulatorDevice {
            udid: "FOREIGN-BOOTED".into(),
            name: "iPhone 17 Pro".into(),
            state: "Booted".into(),
            runtime: "iOS 27.0".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".into(),
        },
        SimulatorDevice {
            udid: "CALLER-WARM".into(),
            name: "iPhone 17".into(),
            state: "Booted".into(),
            runtime: "iOS 27.0".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
        },
    ];
    let make_lease = |udid: &str, pid: u32| SimLease {
        udid: udid.into(),
        device_name: "iPhone 17".into(),
        runtime: "iOS 27.0".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid: pid,
        owner_start_time: None,
        acquired_at_epoch_secs: 1000,
        heartbeat_at_epoch_secs: 1000,
        expires_at_epoch_secs: 2000,
        ttl_secs: 1000,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        ..SimLease::default()
    };

    let caller_pid = std::process::id();
    let found = devux::test_sim::find_warm_caller_owned_sim_with(
        None,
        None,
        1100,
        &xcloom_sim::Caller::Pid(caller_pid),
        || Ok(devs.clone()),
        |udid| match udid {
            // launchd stands in for another live agent that is not our ancestor.
            "FOREIGN-BOOTED" => Ok(Some(make_lease("FOREIGN-BOOTED", 1))),
            "CALLER-WARM" => Ok(Some(make_lease("CALLER-WARM", caller_pid))),
            _ => Ok(None),
        },
    )
    .unwrap()
    .expect("must reuse caller-owned warm booted simulator");
    assert_eq!(found.udid, "CALLER-WARM");
    assert!(!found.booted_by_us);

    // When only foreign-owned simulators are booted, returns None (never steals).
    let none = devux::test_sim::find_warm_caller_owned_sim_with(
        None,
        None,
        1100,
        &xcloom_sim::Caller::Pid(caller_pid),
        || Ok(devs),
        |udid| Ok(Some(make_lease(udid, 1))),
    )
    .unwrap();
    assert!(none.is_none(), "must never reuse another owner's simulator");
}

#[test]
fn surface4_copy_has_no_banned_tells_in_cli_help() {
    let mut root = Cli::command();
    let top_help = root.render_long_help().to_string();
    for banned in [
        "native Rust",
        "pure-Rust",
        "zero-intrusion",
        "zero-knowledge",
        "Zero-TCC",
        "Zero-config",
        "XCLoom Cloud organization",
    ] {
        assert!(
            !top_help.contains(banned),
            "top-level help still contains banned copy '{banned}'"
        );
    }

    for sub_name in ["build", "archive", "sign", "sim"] {
        if let Some(sub) = root.find_subcommand_mut(sub_name) {
            let h = sub.render_long_help().to_string();
            for banned in [
                "zero-custody",
                "zero-xcodebuild",
                "zero popups",
                "harmonizes",
            ] {
                assert!(
                    !h.contains(banned),
                    "`xcloom {sub_name} --help` still contains '{banned}'"
                );
            }
        }
    }

    #[cfg(feature = "cloud-server")]
    {
        if let Some(sub) = root.find_subcommand_mut("server") {
            let h = sub.render_long_help().to_string();
            assert!(!h.contains("VELOX_HOST"), "{h}");
            assert!(!h.contains("VELOX_PORT"), "{h}");
        }
    }

    assert!(
        crate::telemetry::FALLBACK_PARITY_REPORT_CMD.contains("verify parity --redact-report"),
        "unexpected parity hint: {}",
        crate::telemetry::FALLBACK_PARITY_REPORT_CMD
    );
}

#[test]
fn sign_cmd_material_resolves_explicit_adhoc_empty_cache_and_partial_cert_errors() {
    use xcloom_sign::SigningMaterial;

    let td = tempfile::tempdir().unwrap();
    let empty_prov = td.path().join("provisioning");
    fs::create_dir_all(&empty_prov).unwrap();

    // Explicit --adhoc skips provisioning cache and returns AdHoc.
    let m1 = crate::sign_asc_cli::resolve_sign_cmd_material(
        true,
        None,
        None,
        None,
        "XCLOOM_P12_PASSWORD",
        None,
        None,
        Some("com.example.demo"),
        Some(&empty_prov),
    )
    .unwrap();
    assert!(matches!(m1, SigningMaterial::AdHoc));

    // Empty provisioning cache falls back cleanly to AdHoc.
    let m2 = crate::sign_asc_cli::resolve_sign_cmd_material(
        false,
        None,
        None,
        None,
        "XCLOOM_P12_PASSWORD",
        None,
        None,
        Some("com.example.demo"),
        Some(&empty_prov),
    )
    .unwrap();
    assert!(matches!(m2, SigningMaterial::AdHoc));

    // Explicit --cert without --key must error rather than falling back to cache/ad-hoc.
    let dummy_cert = td.path().join("cert.pem");
    fs::write(&dummy_cert, b"not-a-cert").unwrap();
    let err = crate::sign_asc_cli::resolve_sign_cmd_material(
        false,
        None,
        Some(&dummy_cert),
        None,
        "XCLOOM_P12_PASSWORD",
        None,
        None,
        Some("com.example.demo"),
        Some(&empty_prov),
    )
    .err()
    .expect("expected error when --cert is passed without --key");
    assert!(
        format!("{err:#}").contains("needs both a certificate and its private key"),
        "{err:#}"
    );
}
