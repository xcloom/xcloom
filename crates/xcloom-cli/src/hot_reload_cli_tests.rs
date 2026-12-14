use super::direct_index::{
    hot_index_baseline_uuid_for_platform, resolve_active_direct_hot_work_dir_in_dd,
    resolve_active_direct_hot_work_dir_in_dd_for_platform,
    try_compile_via_direct_hot_index_in_work_dir,
};
use super::fallback::build_fallback_local_build_options;
use super::hot_session::{build_fallback_hot_session_state, FallbackHotSessionMeta};
use super::loopback::{
    capture_simulator_udid, fallback_simulator_udid, send_loopback_reload_with_token,
};
use super::*;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use xcloom_sign::SigningMaterial;

/// The non-Swift skip is the first check of `--hook`: it answers before the repo or any session
/// file is read. The repo here does not exist, so reaching those steps would fail with
/// `repo_not_found` instead of returning this skip.
#[tokio::test]
async fn hook_mode_skips_non_swift_file_before_reading_the_repo() {
    let req = HotReloadRequest {
        repo: PathBuf::from("/nonexistent/path/that/must/not/be/touched"),
        file: None,
        scheme: None,
        platform: None,
        udid: None,
        hot_port: None,
        screenshot: false,
        fallback_rebuild: false,
        hook: true,
        quiet: true,
        developer_dir: None,
        cloned_source_packages_dir: None,
        out_dylib: None,
        engine: None,
        team_id: String::new(),
        signing: SigningInputs::default(),
        adhoc_inspect: false,
        device_tunnel: HotDeviceTunnel::default(),
    };
    let resp = execute_hot_reload_once_with_hook_stdin(
        &req,
        Some(br#"{"tool_input":{"file_path":"README.md"}}"#),
    )
    .await
    .unwrap();
    assert!(resp.ok, "hook response must exit 0: {resp:?}");
    assert!(resp.skipped, "non-swift edit must skip: {resp:?}");
    assert_eq!(resp.reason.as_deref(), Some("non-swift file"));
}

#[tokio::test]
async fn hook_mode_skips_when_no_active_session_even_if_stale_hot_index_exists() {
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap();
    let work_dir = resolve_direct_hot_work_dir(&repo);
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(work_dir.join("hot-index.json"), "{}").unwrap();

    let req = HotReloadRequest {
        repo: repo.clone(),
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
        signing: SigningInputs::default(),
        adhoc_inspect: false,
        device_tunnel: HotDeviceTunnel::default(),
    };
    let resp = execute_hot_reload_once_with_hook_stdin(
        &req,
        Some(br#"{"tool_input":{"path":"Sources/ContentView.swift"}}"#),
    )
    .await
    .unwrap();
    assert!(resp.ok);
    assert!(resp.skipped);
    assert_eq!(resp.reason.as_deref(), Some("no active hot-reload session"));
    assert!(!resp.fallback_rebuilt);
}

#[tokio::test]
async fn hook_mode_returns_exit_zero_with_diagnostics_when_active_session_has_missing_index() {
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap();
    save_hot_session_state(
        &repo,
        &HotSessionState {
            scheme: "Demo".into(),
            platform: "ios-simulator".into(),
            bundle_id: "com.acme.demo".into(),
            app_path: None,
            udid: None,
            hot_port: 8799,
            room_id: None,
            updated_unix: 0,
            sim_lease_token: None,
            build_variant: None,
            ..Default::default()
        },
    );
    let req = HotReloadRequest {
        repo: repo.clone(),
        file: Some(PathBuf::from("App/ContentView.swift")),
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
        signing: SigningInputs::default(),
        adhoc_inspect: false,
        device_tunnel: HotDeviceTunnel::default(),
    };
    let resp = execute_hot_reload_once_with_hook_stdin(&req, None)
        .await
        .unwrap();
    assert!(resp.ok, "hook mode must exit 0 on transient errors");
    assert_eq!(resp.reloaded, Some(false));
    assert!(!resp.fallback_rebuilt);
    assert!(!resp.diagnostics.is_empty());
}

#[test]
fn save_hot_session_persists_token_0600_and_send_loopback_sends_bearer_header() {
    let td = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = "session-bearer-secret-42";
    xcloom_canvas::register_hot_agent_token(port, token);

    save_hot_session_state(
        td.path(),
        &HotSessionState {
            scheme: "Demo".into(),
            platform: "ios-simulator".into(),
            bundle_id: "com.acme.demo".into(),
            app_path: None,
            udid: None,
            hot_port: port,
            room_id: None,
            updated_unix: 0,
            sim_lease_token: None,
            build_variant: None,
            ..Default::default()
        },
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(hot_session_path(td.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "hot-session.json must be written 0600");
    }
    assert_eq!(load_hot_session_token(td.path()).as_deref(), Some(token));

    let srv = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = r#"{"ok":true,"rebound_swift":2,"rebound_objc":0,"rebound_symbols":2}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(resp.as_bytes());
        req_text
    });
    let rec = send_loopback_reload_with_token(
        port,
        &td.path().join("patch.dylib"),
        load_hot_session_token(td.path()).as_deref(),
    )
    .unwrap();
    xcloom_canvas::unregister_hot_agent_token(port);
    let raw_req = srv.join().unwrap();
    assert!(rec.ok);
    assert_eq!(rec.rebound_symbols, 2);
    assert!(
        raw_req.contains(&format!("Authorization: Bearer {token}\r\n")),
        "expected bearer auth header in:\n{raw_req}"
    );
    assert!(
        raw_req.contains("Content-Type: application/json\r\n"),
        "expected JSON content-type in:\n{raw_req}"
    );
}

#[test]
fn from_hot_cmd_args_wires_cloned_source_packages_out_and_engine_and_hook_defaults() {
    use clap::Parser;

    #[derive(Parser)]
    struct HotCmdWrapper {
        #[command(flatten)]
        args: HotCmdArgs,
    }

    let parsed_hook = HotCmdWrapper::try_parse_from(["hot", "--hook"]).unwrap();
    let req_hook = HotReloadRequest::from_hot_cmd_args(&parsed_hook.args);
    assert!(!req_hook.fallback_rebuild);
    assert!(req_hook.hook);
    assert!(req_hook.quiet);

    let parsed_normal = HotCmdWrapper::try_parse_from([
        "hot",
        "--reload",
        "--local",
        "--cloned-source-packages-dir",
        "/tmp/sp-checkouts",
        "--out",
        "/tmp/custom-patch.dylib",
        "--engine",
        "direct",
        "--developer-dir",
        "/Applications/Xcode-Beta.app/Contents/Developer",
        "--p12",
        "/tmp/dev.p12",
        "--adhoc-inspect",
    ])
    .unwrap();
    let req_normal = HotReloadRequest::from_hot_cmd_args(&parsed_normal.args);
    assert!(req_normal.fallback_rebuild);
    assert!(!req_normal.hook);
    assert_eq!(
        req_normal.cloned_source_packages_dir.as_deref(),
        Some(Path::new("/tmp/sp-checkouts"))
    );
    assert_eq!(
        req_normal.out_dylib.as_deref(),
        Some(Path::new("/tmp/custom-patch.dylib"))
    );
    assert_eq!(req_normal.engine.as_deref(), Some("direct"));

    let opts = build_fallback_local_build_options(
        &req_normal,
        Path::new("/tmp/demo"),
        "Demo",
        "macos",
        "TEAM123",
    )
    .unwrap();
    assert_eq!(opts.engine, xcloom_worker::LocalBuildEngine::Direct);
    assert_eq!(
        opts.cloned_source_packages_dir.as_deref(),
        Some(Path::new("/tmp/sp-checkouts"))
    );
    assert_eq!(opts.p12_path.as_deref(), Some(Path::new("/tmp/dev.p12")));
    assert!(opts.adhoc_inspect);
    assert!(
        opts.extra_xcode_args
            .iter()
            .any(|a| a == "DEVELOPER_DIR=/Applications/Xcode-Beta.app/Contents/Developer"),
        "expected DEVELOPER_DIR in extra_xcode_args: {:?}",
        opts.extra_xcode_args
    );
}

#[tokio::test]
async fn execute_hot_reload_rejects_invalid_engine_flag_eagerly() {
    let td = tempfile::tempdir().unwrap();
    let req = HotReloadRequest {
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
        engine: Some("not-a-real-engine".to_string()),
        team_id: String::new(),
        signing: SigningInputs::default(),
        adhoc_inspect: false,
        device_tunnel: HotDeviceTunnel::default(),
    };
    let err = execute_hot_reload_once_with_hook_stdin(&req, None)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("not-a-real-engine"),
        "expected invalid engine error, got: {err:#}"
    );
}

#[test]
fn pick_reload_simulator_table() {
    let booted = |u: &[&str]| u.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // The simulator `xcloom run` kept (or `--udid`) wins over other booted ones.
    assert_eq!(
        pick_reload_simulator(Some("kept-1"), &booted(&["OTHER", "KEPT-1"])),
        Ok("kept-1".to_string())
    );
    assert_eq!(
        pick_reload_simulator(None, &booted(&["ONLY"])),
        Ok("ONLY".to_string())
    );
    let next = "\n  start the app first: xcloom run";
    for (requested, list, why) in [
        (None, booted(&[]), "no simulator is booted"),
        (
            None,
            booted(&["A", "B"]),
            "2 simulators are booted and none was started by `xcloom run` here",
        ),
        (Some("GONE"), booted(&["A"]), "simulator GONE is not booted"),
        (Some("  "), booted(&[]), "no simulator is booted"),
    ] {
        assert_eq!(
            pick_reload_simulator(requested, &list),
            Err(format!("no running app to reload: {why}{next}")),
            "{requested:?} {list:?}"
        );
    }
}

/// A failed reload prints nothing of its own: `main` prints the returned error once, and it
/// carries one next step.
#[test]
fn failed_hot_reload_is_reported_once_with_one_next_step() {
    let reason = pick_reload_simulator(None, &[]).unwrap_err();
    let resp = HotReloadResponse {
        requires_full_rebuild: false,
        ok: false,
        ms: 12.5,
        screenshot_path: None,
        visible_text: Vec::new(),
        diagnostics: Vec::new(),
        fallback_rebuilt: false,
        skipped: false,
        reason: Some(reason),
        reloaded: Some(false),
        rebound_swift: None,
        rebound_objc: None,
        rebound_symbols: None,
        dylib_path: None,
        module_name: None,
        compiled_files: Vec::new(),
        install_mode: None,
    };
    let (line, result) = hot_reload_outcome(&resp);
    assert_eq!(line, None, "a failure must not also print a summary line");
    let err = result.unwrap_err();
    let shown = crate::output::stderr_error_line(&crate::output::render_error_message(&err));
    assert_eq!(
        shown,
        "xcloom: no running app to reload: no simulator is booted\n  start the app first: xcloom run"
    );
    assert_eq!(shown.matches("no running app").count(), 1);
    assert_eq!(shown.matches("xcloom run").count(), 1);
    assert!(!shown.contains("old code"), "{shown}");

    let ok = HotReloadResponse {
        requires_full_rebuild: false,
        ok: true,
        reloaded: Some(true),
        reason: None,
        ..resp
    };
    let (line, result) = hot_reload_outcome(&ok);
    assert!(result.is_ok());
    assert_eq!(
        line.as_deref(),
        Some("xcloom hot --reload: ok in 12.5ms (reloaded=true, fallback_rebuilt=false)")
    );

    // MCP `xcloom_hot` gives the same code and next step as the CLI, not `build_failed` with
    // `xcloom doctor`.
    let failed = HotReloadResponse {
        ok: false,
        reloaded: Some(false),
        reason: Some(pick_reload_simulator(None, &[]).unwrap_err()),
        ..ok.clone()
    };
    let text = serde_json::to_string(&mcp_hot_document(&failed).unwrap()).unwrap();
    let result =
        crate::mcp_server::tool_call_result("xcloom_hot", &serde_json::json!({}), Ok(text));
    assert_eq!(result["isError"], serde_json::json!(true), "{result}");
    let doc: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(doc["ok"], serde_json::json!(false), "{doc}");
    assert_eq!(doc["error"]["code"], "no_booted_simulator", "{doc}");
    assert_eq!(doc["error"]["next_command"], "xcloom run", "{doc}");
    // Any other failure keeps `build_failed`.
    let compile = HotReloadResponse {
        reason: Some("swiftc failed: Sources/A.swift:3:1: error: x".into()),
        ..failed
    };
    let doc = mcp_hot_document(&compile).unwrap();
    assert_eq!(doc["error"]["code"], "build_failed", "{doc}");
    assert!(mcp_hot_document(&ok).unwrap().get("error").is_none());
}

/// `xcloom run` records the simulator it kept and the lease token; a fallback rebuild on the
/// same simulator keeps the token, one on another simulator drops it.
#[test]
fn run_session_records_kept_simulator_and_token_survives_rebuild_on_it() {
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap();
    let kept = xcloom_sim::lease::KeptLease {
        udid: "KEPT-UDID".into(),
        owner_pid: None,
        ttl_secs: 1800,
        token: xcloom_sim::lease::LeaseToken::parse("ab12").unwrap(),
    };
    let app = repo.join("Demo.app");
    save_run_hot_session(
        &repo,
        "Demo",
        "com.acme.demo",
        &app,
        &kept,
        xcloom_direct::BuildVariant::hot_ready_only(),
    );
    let s = load_hot_session_state(&repo).unwrap();
    assert_eq!(s.udid.as_deref(), Some("KEPT-UDID"));
    assert_eq!(s.sim_lease_token.as_deref(), Some("ab12"));
    assert_eq!(s.platform, "ios-simulator");
    assert_eq!(s.app_path.as_deref(), Some(app.as_path()));
    assert_eq!(
        s.build_variant,
        Some(xcloom_direct::BuildVariant::hot_ready_only())
    );

    let same = build_fallback_hot_session_state(
        Some(&s),
        true,
        FallbackHotSessionMeta {
            scheme: "Demo",
            build_plat: "ios-simulator",
            bundle_id: "com.acme.demo".into(),
            app_path: None,
            udid: Some("KEPT-UDID".into()),
            hot_port: DEFAULT_HOT_AGENT_PORT,
        },
    );
    assert_eq!(same.sim_lease_token.as_deref(), Some("ab12"));
    let other = build_fallback_hot_session_state(
        Some(&s),
        true,
        FallbackHotSessionMeta {
            scheme: "Demo",
            build_plat: "ios-simulator",
            bundle_id: "com.acme.demo".into(),
            app_path: None,
            udid: Some("OTHER".into()),
            hot_port: DEFAULT_HOT_AGENT_PORT,
        },
    );
    assert_eq!(other.sim_lease_token, None);

    // I-4: When overlay reset is NOT confirmed, fallback session preserves prior modified
    // resources and forces `needs_cumulative_repush = true`; only `reset_confirmed = true` clears.
    let mut prior_with_res = s.clone();
    prior_with_res.resource_patch_gen = 5;
    prior_with_res
        .session_modified_resources
        .insert(repo.join("App/en.lproj/Localizable.strings"), false);
    let unconfirmed = build_fallback_hot_session_state(
        Some(&prior_with_res),
        false,
        FallbackHotSessionMeta {
            scheme: "Demo",
            build_plat: "ios-simulator",
            bundle_id: "com.acme.demo".into(),
            app_path: Some(app.clone()),
            udid: Some("KEPT-UDID".into()),
            hot_port: DEFAULT_HOT_AGENT_PORT,
        },
    );
    assert!(unconfirmed.needs_cumulative_repush);
    assert_eq!(unconfirmed.resource_patch_gen, 5);
    assert_eq!(
        unconfirmed.session_modified_resources,
        prior_with_res.session_modified_resources
    );
    let confirmed = build_fallback_hot_session_state(
        Some(&prior_with_res),
        true,
        FallbackHotSessionMeta {
            scheme: "Demo",
            build_plat: "ios-simulator",
            bundle_id: "com.acme.demo".into(),
            app_path: Some(app),
            udid: Some("KEPT-UDID".into()),
            hot_port: DEFAULT_HOT_AGENT_PORT,
        },
    );
    assert!(!confirmed.needs_cumulative_repush);
    assert_eq!(confirmed.resource_patch_gen, 0);
    assert!(confirmed.session_modified_resources.is_empty());
}

/// When `hot-index.json` has no resolvable baseline binary, hook mode fails closed with
/// `requires_full_rebuild` (the flag the agent hook turns into "rebuild with `xcloom hot --reload`")
/// and does not rebuild on its own.
#[tokio::test]
async fn hook_mode_fails_closed_when_baseline_binary_is_missing() {
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap();
    let rel = "App/Model.swift".to_string();
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::write(
        repo.join(&rel),
        "struct Model {\n    var a: Int = 0\n    var b: Int = 0\n}\n",
    )
    .unwrap();
    save_hot_session_state(
        &repo,
        &HotSessionState {
            scheme: "Demo".into(),
            platform: "ios-simulator".into(),
            hot_port: 8799,
            ..HotSessionState::default()
        },
    );
    // The index has no resolvable baseline binary, so binary ABI verification fails closed
    // (`XCLOOM-HOT-ABI-CHANGED` -> `requires_full_rebuild: true`).
    let idx = xcloom_direct::DirectHotIndex {
        version: 3,
        source_root: repo.clone(),
        developer_dir: repo.join("Dev"),
        sdk_path: repo.join("SDK"),
        sdk_version: "18.0".into(),
        default_platform: "ios-simulator".into(),
        shared_module_cache: repo.join("mc"),
        targets: vec![xcloom_direct::DirectHotTargetEntry {
            target_name: "Demo".into(),
            module_name: "Demo".into(),
            triple: "arm64-apple-ios18.0-simulator".into(),
            platform: "ios-simulator".into(),
            min_os: "18.0".into(),
            enable_testability: true,
            swift_files_rel: vec![rel.clone()],
            file_hashes: std::collections::BTreeMap::from([(rel.clone(), "0".repeat(64))]),
            ..Default::default()
        }],
        ..Default::default()
    };
    let work_dir = resolve_direct_hot_work_dir(&repo);
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(
        work_dir.join("hot-index.json"),
        serde_json::to_vec(&idx).unwrap(),
    )
    .unwrap();
    let req = HotReloadRequest {
        repo: repo.clone(),
        file: Some(repo.join(&rel)),
        scheme: None,
        platform: None,
        udid: None,
        hot_port: None,
        screenshot: false,
        fallback_rebuild: false,
        hook: true,
        quiet: true,
        developer_dir: None,
        cloned_source_packages_dir: None,
        out_dylib: None,
        engine: None,
        team_id: String::new(),
        signing: SigningInputs::default(),
        adhoc_inspect: false,
        device_tunnel: HotDeviceTunnel::default(),
    };
    let resp = execute_hot_reload_once_with_hook_stdin(&req, None).await;
    let _ = fs::remove_dir_all(work_dir.parent().unwrap_or(&work_dir));
    let resp = resp.unwrap();
    assert!(resp.requires_full_rebuild, "{resp:?}");
    assert_eq!(resp.reloaded, Some(false));
    assert!(!resp.fallback_rebuilt);
    assert!(
        resp.reason
            .as_deref()
            .unwrap_or("")
            .contains("XCLOOM-HOT-ABI-CHANGED"),
        "{resp:?}"
    );
    let json = serde_json::to_value(&resp).unwrap();
    assert_eq!(json["requires_full_rebuild"], true);
}

fn hot_patch(dylib: &str, rebuild: Option<&str>) -> xcloom_direct::DirectHotPatchResult {
    serde_json::from_value(serde_json::json!({
        "engine": "direct",
        "module_name": "BenchShowcase",
        "target_name": "BenchShowcase",
        "source_file": "/Users/dev/App/AnimatedShaderView.swift",
        "compiled_files": ["/Users/dev/App/AnimatedShaderView.swift"],
        "requires_full_rebuild": rebuild.is_some(),
        "rebuild_reason": rebuild,
        "hot_ready": true,
        "patch_sha12": "1b85167c081d",
        "install_name": "@rpath/patch.dylib",
        "dylib_path": dylib,
        "dylib_bytes": 228128,
        "platform": "ios-simulator",
        "triple": "arm64-apple-ios17.0-simulator",
        "compile_ms": 2752,
        "link_ms": 208,
        "sign_ms": 1,
        "total_ms": 2965,
        "total_seconds": 2.965
    }))
    .unwrap()
}

/// Without `--reload` the patch is only a file: the output says how to load it, with `~` paths.
#[test]
fn hot_without_reload_shows_a_tilde_path_and_the_next_step() {
    let home = Path::new("/Users/dev");
    let res = hot_patch(
        "/Users/dev/.cache/xcloom/derived-data/App-1/direct-build/hot/patch-1b85167c081d.dylib",
        None,
    );
    let text = format_hot_patch_text(&res, Some(home));
    assert_eq!(
        text,
        "xcloom hot (direct): BenchShowcase -> ~/.cache/xcloom/derived-data/App-1/direct-build/hot/patch-1b85167c081d.dylib (228128 bytes, 1 file, 2.965s: compile 2752ms, link 208ms, sign 1ms)\n\
         next: xcloom run, then edit and run xcloom hot --reload (or xcloom dev, which watches for edits)"
    );
    let mut two = hot_patch("/Users/dev/p.dylib", None);
    two.compiled_files.push("/Users/dev/App/Other.swift".into());
    assert!(format_hot_patch_text(&two, Some(home)).contains(" bytes, 2 files, "));
    // Outside the home directory the path stays absolute.
    let elsewhere = hot_patch("/opt/xcloom/hot/patch.dylib", None);
    assert!(
        format_hot_patch_text(&elsewhere, Some(home)).contains(" -> /opt/xcloom/hot/patch.dylib ")
    );
    let rebuild = hot_patch("/Users/dev/p.dylib", Some("stored property added"));
    assert_eq!(
        format_hot_patch_text(&rebuild, Some(home)),
        "xcloom hot (direct): requires_full_rebuild=true (stored property added)\nnext: xcloom run"
    );
}

#[test]
fn a_device_or_mac_fallback_never_takes_a_booted_simulator() {
    for plat in ["ios", "iphoneos", "macos"] {
        assert_eq!(
            fallback_simulator_udid(plat, None, || panic!("must not look for a simulator")),
            None,
            "{plat}"
        );
        assert_eq!(
            fallback_simulator_udid(plat, Some("SIM-1"), || None),
            None,
            "{plat}"
        );
    }
    assert_eq!(
        fallback_simulator_udid("ios-simulator", Some(" SIM-1 "), || panic!(
            "requested wins"
        )),
        Some("SIM-1".to_string())
    );
    assert_eq!(
        fallback_simulator_udid("ios-simulator", None, || Some("BOOTED".into())),
        Some("BOOTED".to_string())
    );
}

#[test]
fn the_token_of_an_agent_this_process_started_beats_a_stale_session_file() {
    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join(".xcloom")).unwrap();
    fs::write(
        td.path().join(".xcloom/hot-session.json"),
        r#"{"hot_port": 47123, "runner_token": "token-from-first-launch"}"#,
    )
    .unwrap();
    assert_eq!(
        resolve_loopback_token(47123, Some(td.path()), None).as_deref(),
        Some("token-from-first-launch")
    );
    xcloom_canvas::register_hot_agent_token(47123, "token-after-relaunch");
    let got = resolve_loopback_token(47123, Some(td.path()), None);
    xcloom_canvas::unregister_hot_agent_token(47123);
    assert_eq!(got.as_deref(), Some("token-after-relaunch"));
}

#[test]
fn captures_for_a_device_or_mac_app_never_look_up_a_simulator() {
    assert_eq!(
        capture_simulator_udid(false, None, || panic!("must not look for a simulator")),
        None
    );
    assert_eq!(capture_simulator_udid(false, Some("SIM-1"), || None), None);
    assert_eq!(
        capture_simulator_udid(true, None, || Some("BOOTED".into())),
        Some("BOOTED".to_string())
    );
    assert_eq!(
        capture_simulator_udid(true, Some("SIM-1"), || panic!("given wins")),
        Some("SIM-1".to_string())
    );
}

#[test]
fn non_hot_ready_message_names_actual_non_ready_targets() {
    let mut single_dep = hot_patch("/Users/dev/p.dylib", None);
    single_dep.target_name = "MixedFwApp".into();
    single_dep.hot_ready = false;
    single_dep.non_hot_ready_targets = vec!["MyFw".into()];
    let msg_one = format_non_hot_ready_message(&single_dep);
    assert!(
        msg_one.starts_with("target 'MyFw' was not built"),
        "expected offending dependency MyFw instead of primary MixedFwApp: {msg_one}"
    );
    assert!(!msg_one.contains("MixedFwApp"), "{msg_one}");

    let mut multi = single_dep.clone();
    multi.non_hot_ready_targets = vec!["CoreKit".into(), "MyFw".into()];
    let msg_multi = format_non_hot_ready_message(&multi);
    assert!(
        msg_multi.starts_with("targets 'CoreKit', 'MyFw' were not built"),
        "{msg_multi}"
    );

    let mut legacy = single_dep;
    legacy.non_hot_ready_targets.clear();
    let msg_legacy = format_non_hot_ready_message(&legacy);
    assert!(
        msg_legacy.starts_with("target 'MixedFwApp' was not built"),
        "{msg_legacy}"
    );
}

#[test]
fn active_direct_hot_work_dir_selects_hot_ready_variant_deterministically() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path();

    let plain_dir = xcloom_direct::direct_build_work_dir(dd, &xcloom_direct::BuildVariant::plain());
    let hot_dir =
        xcloom_direct::direct_build_work_dir(dd, &xcloom_direct::BuildVariant::hot_ready_only());
    let tagged_hot_dir =
        xcloom_direct::direct_build_work_dir(dd, &xcloom_direct::BuildVariant::preview(true, true));
    assert_ne!(plain_dir, hot_dir);
    assert_ne!(hot_dir, tagged_hot_dir);

    // Before any hot_ready index exists, fall back to plain direct-build.
    assert_eq!(resolve_active_direct_hot_work_dir_in_dd(dd), plain_dir);

    // Once the hot_ready variant index exists, it is selected deterministically even when a
    // plain index also exists (no mtime comparison).
    fs::create_dir_all(&hot_dir).unwrap();
    fs::write(hot_dir.join("hot-index.json"), b"{}").unwrap();
    fs::create_dir_all(&plain_dir).unwrap();
    fs::write(plain_dir.join("hot-index.json"), b"{}").unwrap();
    assert_eq!(resolve_active_direct_hot_work_dir_in_dd(dd), hot_dir);

    // Tagged hot_ready variant has highest priority when present (unfiltered lookup).
    fs::create_dir_all(&tagged_hot_dir).unwrap();
    fs::write(tagged_hot_dir.join("hot-index.json"), b"{}").unwrap();
    assert_eq!(resolve_active_direct_hot_work_dir_in_dd(dd), tagged_hot_dir);
}

#[test]
fn active_direct_hot_work_dir_avoids_cross_platform_and_stale_variant_shadowing() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path();

    let hot_v = xcloom_direct::BuildVariant::hot_ready_only();
    let tagged_v = xcloom_direct::BuildVariant::preview(true, true);
    let hot_dir = xcloom_direct::direct_build_work_dir(dd, &hot_v);
    let tagged_dir = xcloom_direct::direct_build_work_dir(dd, &tagged_v);
    fs::create_dir_all(&hot_dir).unwrap();
    fs::create_dir_all(&tagged_dir).unwrap();

    let write_idx = |dir: &Path, platform: &str, variant: xcloom_direct::BuildVariant| {
        let idx = xcloom_direct::DirectHotIndex {
            version: 1,
            default_platform: platform.to_string(),
            variant,
            targets: vec![xcloom_direct::DirectHotTargetEntry {
                target_name: "Demo".into(),
                module_name: "Demo".into(),
                platform: platform.to_string(),
                hot_ready: variant.hot_ready,
                ..xcloom_direct::DirectHotTargetEntry::default()
            }],
            ..xcloom_direct::DirectHotIndex::default()
        };
        fs::write(
            dir.join("hot-index.json"),
            serde_json::to_vec(&idx).unwrap(),
        )
        .unwrap();
    };

    // (a) `preview --live` produced `tagged_hot` for physical `ios`, while `dev`/`run` produced
    // `hot_only` for `ios-simulator`: `ios-simulator` callers must NEVER pick `tagged_hot` (`ios`).
    write_idx(&tagged_dir, "ios", tagged_v);
    write_idx(&hot_dir, "ios-simulator", hot_v);
    assert_eq!(
        resolve_active_direct_hot_work_dir_in_dd_for_platform(dd, None, Some("ios-simulator")),
        hot_dir
    );
    assert_eq!(
        resolve_active_direct_hot_work_dir_in_dd_for_platform(dd, None, Some("ios")),
        tagged_dir
    );

    // (b) Same-platform `ios-simulator` build with explicit session/dev `build_variant = hot_only`
    // must select `hot_dir` over a stale `tagged_hot` index.
    write_idx(&tagged_dir, "ios-simulator", tagged_v);
    assert_eq!(
        resolve_active_direct_hot_work_dir_in_dd_for_platform(
            dd,
            Some(&hot_v),
            Some("ios-simulator")
        ),
        hot_dir
    );
}

#[test]
fn try_compile_via_direct_hot_index_guards_file_coverage_and_host_lc_uuid() {
    let td = tempfile::tempdir().unwrap();
    let repo = fs::canonicalize(td.path()).unwrap();
    let work = repo.join("direct-build");
    let app = work.join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("OtherTarget")).unwrap();
    let covered_file = repo.join("App/Card.swift");
    let uncovered_file = repo.join("OtherTarget/Helper.swift");
    fs::write(&covered_file, "struct Card {}\n").unwrap();
    fs::write(&uncovered_file, "struct Helper {}\n").unwrap();

    // Write a minimal 64-bit Mach-O executable with LC_UUID = [0xaa; 16] (v1).
    let mut macho = Vec::new();
    for word in [0xfeed_facf_u32, 0x0100_000c, 0, 2, 1, 24, 0, 0, 0x1b, 24] {
        macho.extend_from_slice(&word.to_le_bytes());
    }
    macho.extend_from_slice(&[0xaa; 16]);
    let exe = app.join("Demo");
    fs::write(&exe, &macho).unwrap();

    let idx = xcloom_direct::DirectHotIndex {
        version: 4,
        source_root: repo.clone(),
        developer_dir: repo.join("Dev"),
        sdk_path: repo.join("SDK"),
        sdk_version: "18.0".into(),
        default_platform: "ios-simulator".into(),
        shared_module_cache: repo.join("mc"),
        targets: vec![xcloom_direct::DirectHotTargetEntry {
            target_name: "Demo".into(),
            module_name: "Demo".into(),
            platform: "ios-simulator".into(),
            swift_files_rel: vec!["App/Card.swift".into()],
            app_bundle_path: app,
            executable_path: exe,
            ..Default::default()
        }],
        ..Default::default()
    };
    fs::write(
        work.join("hot-index.json"),
        serde_json::to_vec(&idx).unwrap(),
    )
    .unwrap();

    let v1_uuid = hot_index_baseline_uuid_for_platform(&idx, Some("ios-simulator"))
        .expect("resolved v1 LC_UUID");
    assert_eq!(v1_uuid.as_str(), "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA");
    let v0_uuid = xcloom_core::edge_tunnel::patch_chain::BaselineUuid::parse(
        "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB",
    )
    .unwrap();

    // (a) Uncovered file outside indexed targets must return None so caller falls back to CST.
    assert!(
        try_compile_via_direct_hot_index_in_work_dir(
            &work,
            DirectHotIndexCompileRequest {
                repo_real: &repo,
                swift_file: &uncovered_file,
                scheme: "Demo",
                platform: "ios-simulator",
                team_id: "",
                signing_material: SigningMaterial::AdHoc,
                preferred_variant: None,
                expected_host_uuid: Some(&v1_uuid),
            },
        )
        .is_none(),
        "uncovered file must skip Direct hot index"
    );

    // (b) Running host at v0 while hot-index.json moved to v1 must return None (never compile
    //     or push a v1 patch into a v0 host).
    assert!(
        try_compile_via_direct_hot_index_in_work_dir(
            &work,
            DirectHotIndexCompileRequest {
                repo_real: &repo,
                swift_file: &covered_file,
                scheme: "Demo",
                platform: "ios-simulator",
                team_id: "",
                signing_material: SigningMaterial::AdHoc,
                preferred_variant: None,
                expected_host_uuid: Some(&v0_uuid),
            },
        )
        .is_none(),
        "mismatched host LC_UUID must skip Direct hot index"
    );
}
