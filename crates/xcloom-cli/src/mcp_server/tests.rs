use super::*;
use crate::BuildArgs;
use std::fs;

#[tokio::test]
async fn mcp_initialize_reports_cargo_pkg_version_and_22_tools() {
    let tools = mcp_tools_schema();
    let init_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
        &tools,
    )
    .await
    .expect("initialize response");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "xcloom");
    assert_eq!(
        init_resp["result"]["serverInfo"]["version"].as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_ne!(
        init_resp["result"]["serverInfo"]["version"].as_str(),
        Some("3.0.0")
    );

    let list_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
        &tools,
    )
    .await
    .expect("tools/list response");
    let arr = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(arr.len(), crate::expected_mcp_tool_count());

    let ping_resp = process_mcp_stdio_line(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#, &tools)
        .await
        .expect("ping response");
    assert_eq!(ping_resp["id"], 7);
    assert_eq!(ping_resp["result"], json!({}));

    let parse_err = process_mcp_stdio_line("{broken-json", &tools)
        .await
        .expect("parse error response");
    assert_eq!(parse_err["error"]["code"], -32700);
    assert!(parse_err["id"].is_null());
    assert!(process_mcp_stdio_line("   \n", &tools).await.is_none());
}

#[test]
fn mcp_schema_includes_iphone_duo_ota_preview_bisect_sim_status_and_canvas_matrix() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();
    let props_of = |tool: &str| {
        arr.iter()
            .find(|t| t["name"].as_str() == Some(tool))
            .and_then(|t| t["inputSchema"]["properties"].as_object())
            .unwrap_or_else(|| panic!("missing schema for {tool}"))
    };

    let build_props = props_of("xcloom_build");
    assert_eq!(build_props["action"]["enum"], json!(["build", "bisect"]));
    assert!(build_props.contains_key("good"));
    assert!(build_props.contains_key("max_app_bytes"));
    for key in [
        "explain_cache",
        "team_id",
        "p12",
        "p12_password_env",
        "p12_password",
        "profile",
        "cert",
        "key",
        "workspace_root",
    ] {
        assert!(
            build_props.contains_key(key),
            "xcloom_build missing schema property '{key}'"
        );
    }
    let engine_desc = build_props["engine"]["description"].as_str().unwrap_or("");
    assert!(
        engine_desc.contains("build") && engine_desc.contains("bisect"),
        "xcloom_build.engine description should mention both build and bisect: {engine_desc}"
    );

    let sim_props = props_of("xcloom_sim");
    assert!(sim_props.contains_key("display"));
    assert!(sim_props.contains_key("duo_both"));
    assert!(sim_props.contains_key("wait_secs"));
    assert!(sim_props["action"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("status")));
    assert!(sim_props["action"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("profiles")));
    assert!(sim_props["action"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("explain")));
    for k in [
        "category",
        "for_path",
        "profile_path",
        "keep_categories",
        "disable_categories",
        "keep_daemons",
        "include_private_views",
        "exists",
        "not_exists",
        "text_contains",
        "no_truncation",
        "no_crashes",
        "no_error_logs",
        "first",
        "full_output",
    ] {
        assert!(
            sim_props.contains_key(k),
            "xcloom_sim missing expected property '{k}'"
        );
    }
    assert!(sim_props["action"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("assert")));
    assert!(build_props.contains_key("full_output"));

    let canvas_props = props_of("xcloom_canvas");
    assert!(canvas_props.contains_key("device_model"));
    assert!(canvas_props.contains_key("duo_posture"));
    assert!(canvas_props.contains_key("include_duo"));
    let canvas_actions = canvas_props["action"]["enum"].as_array().unwrap();
    assert!(canvas_actions.contains(&json!("matrix_act")));
    assert!(canvas_actions.contains(&json!("broadcast")));
    let canvas_ops = canvas_props["op"]["enum"].as_array().unwrap();
    assert!(canvas_ops.contains(&json!("duo_pair")));
    assert!(canvas_ops.contains(&json!("fold_toggle")));

    let ota_props = props_of("xcloom_ota");
    assert!(ota_props.contains_key("profile"));
    assert!(ota_props.contains_key("relay_token"));
    assert_eq!(
        ota_props["action"]["enum"],
        json!(["serve", "stop", "preview"])
    );
    assert!(ota_props.contains_key("device_udid"));
    assert!(ota_props.contains_key("prepare_only"));

    let branch_props = props_of("xcloom_branch");
    assert_eq!(
        branch_props["platform"]["enum"],
        json!(["ios-simulator", "ios", "ios-bundle", "macos"])
    );

    let matrix_props = props_of("xcloom_matrix");
    for key in [
        "repo_dir",
        "scheme",
        "app",
        "bundle_id",
        "tap",
        "taps",
        "open_url",
        "wait_for",
        "states",
        "out",
        "udid",
        "device_type",
        "devices",
        "runtime",
        "min_os",
        "stock",
        "seed",
        "parallel",
    ] {
        assert!(
            matrix_props.contains_key(key),
            "xcloom_matrix missing schema property '{key}'"
        );
    }

    for snap_act in [
        "snapshot_save",
        "snapshot_restore",
        "snapshot_list",
        "snapshot_delete",
    ] {
        assert!(
            sim_props["action"]["enum"]
                .as_array()
                .unwrap()
                .contains(&json!(snap_act)),
            "xcloom_sim missing snapshot action '{snap_act}'"
        );
    }
    for key in ["name", "keychain", "note", "overwrite"] {
        assert!(
            sim_props.contains_key(key),
            "xcloom_sim missing snapshot property '{key}'"
        );
    }

    let order_props = props_of("xcloom_order_profile");
    for key in [
        "verify",
        "app",
        "ordered_app",
        "linkmap",
        "order_file",
        "rounds",
        "udid",
        "out_md",
    ] {
        assert!(
            order_props.contains_key(key),
            "xcloom_order_profile missing Wave 17 property '{key}'"
        );
    }

    let disk_props = props_of("xcloom_disk");
    assert_eq!(disk_props["action"]["enum"], json!(["scan", "prune"]));
    assert!(disk_props.contains_key("apply"));
    assert!(disk_props.contains_key("older_than_days"));
    assert!(disk_props.contains_key("repo_dir"));

    let explain_props = props_of("xcloom_explain");
    assert!(explain_props.contains_key("text"));
    assert!(explain_props.contains_key("file"));
    assert!(explain_props.contains_key("build_id"));
    assert!(explain_props.contains_key("server"));
    assert!(explain_props.contains_key("fix"));
    assert!(explain_props.contains_key("apply"));
    assert!(explain_props.contains_key("fix_id"));

    let diff_ui_props = props_of("xcloom_diff_ui");
    for key in [
        "range",
        "repo_dir",
        "base_dir",
        "head_dir",
        "out_dir",
        "out_md",
        "pixel_threshold",
        "max_changed_pct",
        "no_pixel_budget",
        "device_type",
        "devices",
        "runtime",
        "min_os",
        "stock",
        "parallel",
        "baseline_config",
        "no_baseline_config",
        "init_baseline",
        "force",
        "comment_pr",
        "gh_repo",
        "dry_run_comment",
        "composite_image_url",
        "run_url",
    ] {
        assert!(
            diff_ui_props.contains_key(key),
            "xcloom_diff_ui missing schema property '{key}'"
        );
    }

    let test_props = props_of("xcloom_test");
    for key in [
        "affected",
        "only_failed",
        "retry_flakes",
        "dry_run",
        "udid",
        "device_type",
        "runtime",
        "min_os",
        "shutdown_after",
        "only_testing",
        "stock",
        "no_cache",
    ] {
        assert!(
            test_props.contains_key(key),
            "xcloom_test missing schema property '{key}'"
        );
    }

    let crash_props = props_of("xcloom_crash");
    for key in [
        "target",
        "app",
        "bundle_id",
        "dsyms",
        "search_roots",
        "full",
        "include_system",
        "limit",
    ] {
        assert!(
            crash_props.contains_key(key),
            "xcloom_crash missing schema property '{key}'"
        );
    }

    let logs_props = props_of("xcloom_logs");
    for key in [
        "udid",
        "bundle_id",
        "process",
        "since",
        "level",
        "subsystems",
        "raw",
        "max_lines",
        "no_crash_attach",
    ] {
        assert!(
            logs_props.contains_key(key),
            "xcloom_logs missing schema property '{key}'"
        );
    }

    let trace_props = props_of("xcloom_trace");
    for key in ["target", "last", "repo_dir", "chrome_trace", "top"] {
        assert!(
            trace_props.contains_key(key),
            "xcloom_trace missing schema property '{key}'"
        );
    }

    for daemon_act in ["snapshot", "daemon_status", "daemon_stop"] {
        assert!(
            sim_props["action"]["enum"]
                .as_array()
                .unwrap()
                .contains(&json!(daemon_act)),
            "xcloom_sim missing daemon/snapshot action '{daemon_act}'"
        );
    }
    for key in ["after_snapshot", "settle", "inspect", "inspect_port"] {
        assert!(
            sim_props.contains_key(key),
            "xcloom_sim missing Wave 27 property '{key}'"
        );
    }
    for ux_act in [
        "location_set",
        "location_route",
        "location_clear",
        "privacy",
        "locale",
        "push",
        "capture",
        "drag",
    ] {
        assert!(
            sim_props["action"]["enum"]
                .as_array()
                .unwrap()
                .contains(&json!(ux_act)),
            "xcloom_sim missing UX Pass 1 action '{ux_act}'"
        );
    }
    for key in [
        "lat",
        "lon",
        "coords",
        "route_path",
        "speed_mps",
        "interval_ms",
        "keep",
        "privacy_action",
        "service",
        "region",
        "payload",
        "manifest",
        "out_dir",
        "booted",
        "shutdown",
        "from",
        "to",
        "via",
        "duration_ms",
        "steps",
        "record",
        "fps",
    ] {
        assert!(
            sim_props.contains_key(key),
            "xcloom_sim missing UX Pass 1 property '{key}'"
        );
    }

    let e2e_props = props_of("xcloom_e2e");
    assert_eq!(
        e2e_props["action"]["enum"],
        json!(["run", "import_maestro"])
    );
    for key in [
        "flow",
        "udid",
        "inspect",
        "fail_fast",
        "timeout_ms",
        "maestro_path",
        "out",
    ] {
        assert!(
            e2e_props.contains_key(key),
            "xcloom_e2e missing schema property '{key}'"
        );
    }

    let ux_props = props_of("xcloom_ux");
    assert_eq!(
        ux_props["action"]["enum"],
        json!([
            "explore",
            "report",
            "verify_pack",
            "session_start",
            "session_step",
            "session_checkpoint",
            "session_backtrack",
            "session_status",
            "session_stop"
        ])
    );
    for key in [
        "graph_path",
        "inline_images",
        "repro_pack",
        "pack_path",
        "session_dir",
        "step_action",
        "target",
        "direction",
        "distance",
        "text",
        "name",
        "snapshot_name",
        "restore_root",
        "owner_pid",
        "bundle_id",
        "app",
        "udid",
        "out_dir",
        "strategy",
        "max_depth",
        "max_nodes",
        "max_edges",
        "max_seconds",
        "deny_patterns",
        "allow_patterns",
        "check_variants",
        "no_cow_snapshots",
        "fail_on_error",
    ] {
        assert!(
            ux_props.contains_key(key),
            "xcloom_ux missing schema property '{key}'"
        );
    }
}

#[test]
fn mcp_build_payload_with_failed_status_is_an_error_result() {
    // The build tools return the JSON record alone; the result is that document (with `ok`)
    // first and one text item with the summary and, on failure, the reason.
    let args = json!({});
    let failed = json!({"build_id": "b1", "status": "failed", "error": "swiftc exited 1"});
    let text = serde_json::to_string_pretty(&failed).unwrap();
    let res = tool_call_result("xcloom_build", &args, Ok(text));
    assert_eq!(res["isError"], true);
    let doc: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["status"], "failed");
    let note = res["content"][1]["text"].as_str().unwrap();
    assert!(note.contains("`failed`"), "{note}");
    assert!(note.contains(&format_summary(&failed)), "{note}");
    assert_eq!(res["content"].as_array().unwrap().len(), 2);

    for ok_status in ["succeeded", "queued", "running"] {
        let v = json!({"build_id": "b2", "status": ok_status});
        let res = tool_call_result(
            "xcloom_testflight",
            &args,
            Ok(serde_json::to_string_pretty(&v).unwrap()),
        );
        assert_eq!(res["isError"], false);
        let doc: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(doc["ok"], true);
    }
    // A dry run is a plan, not a failure: success, with steps and external changes kept, and
    // its summary says so instead of `[FAIL]`.
    let plan = json!({
        "status": "dry_run",
        "mode": "build",
        "steps": ["compile"],
        "external_changes": [],
    });
    for tool in ["xcloom_build", "xcloom_testflight"] {
        let res = tool_call_result(
            tool,
            &args,
            Ok(serde_json::to_string_pretty(&plan).unwrap()),
        );
        assert_eq!(res["isError"], false, "{tool}: {res}");
        let doc: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(doc["ok"], true);
        assert!(doc["steps"].is_array() && doc["external_changes"].is_array());
        let note = res["content"][1]["text"].as_str().unwrap();
        assert!(
            note.starts_with("[DRY RUN]") && !note.contains("FAIL"),
            "{note}"
        );
    }
    let canceled = json!({"build_id": "b3", "status": "canceled"});
    assert_eq!(
        tool_call_result(
            "xcloom_build",
            &args,
            Ok(serde_json::to_string_pretty(&canceled).unwrap())
        )["isError"],
        true
    );
    // Every tool's JSON object result carries `ok`, whether or not the tool wrote it.
    for tool in crate::mcp_server::mcp_tool_names_list() {
        let res = tool_call_result(&tool, &json!({}), Ok("{\"value\": 1}".to_string()));
        let doc: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(doc["ok"], json!(res["isError"] == false), "{tool}: {res}");
    }

    let bisect_ok = tool_call_result(
        "xcloom_build",
        &json!({"action": "bisect"}),
        Ok(r#"{"ok": true, "first_bad_commit": "abc123"}"#.to_string()),
    );
    assert_eq!(bisect_ok["isError"], false);

    assert!(tool_payload_failure("xcloom_ci", &args, "{\"passed\": false}").is_some());
    assert!(tool_payload_failure("xcloom_ci", &args, "## Markdown report").is_none());
    assert!(tool_payload_failure(
        "xcloom_sim",
        &json!({"action": "diff"}),
        "{\"passed\": false}"
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_sim",
        &json!({"action": "tree"}),
        "{\"passed\": false}"
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_sim",
        &json!({"action": "capture"}),
        "{\"ok\": false}"
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_sim",
        &json!({"action": "capture"}),
        "{\"ok\": true}"
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "session_backtrack"}),
        "{\"ok\": false, \"diverged\": true}"
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "session_backtrack"}),
        "{\"ok\": true, \"diverged\": false}"
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_canvas",
        &json!({"action": "patch"}),
        "{\"succeeded\": false}"
    )
    .is_some());
    assert!(
        tool_payload_failure("xcloom_e2e", &json!({"action": "run"}), "{\"ok\": false}").is_some()
    );
    assert!(
        tool_payload_failure("xcloom_e2e", &json!({"action": "run"}), "{\"ok\": true}").is_none()
    );
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "explore"}),
        "{\"ok\": false, \"passed\": false, \"verdict\": \"fail\"}"
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "explore"}),
        "{\"ok\": false, \"passed\": false, \"verdict\": \"unverified\"}"
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "explore"}),
        "{\"ok\": true, \"passed\": true, \"verdict\": \"pass\"}"
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "report"}),
        "{\"ok\": true, \"verdict\": \"fail\"}"
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "report"}),
        "{\"ok\": false, \"verdict\": \"fail\"}"
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "verify_pack"}),
        "{\"ok\": true, \"valid\": true}"
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_ux",
        &json!({"action": "verify_pack"}),
        "{\"ok\": false, \"valid\": false}"
    )
    .is_some());
    for session_action in [
        "session_start",
        "session_step",
        "session_checkpoint",
        "session_backtrack",
        "session_status",
        "session_stop",
    ] {
        assert!(tool_payload_failure(
            "xcloom_ux",
            &json!({"action": session_action}),
            "{\"ok\": true, \"session_id\": \"uxs-1\"}"
        )
        .is_none());
        assert!(tool_payload_failure(
            "xcloom_ux",
            &json!({"action": session_action}),
            "{\"ok\": false}"
        )
        .is_some());
    }
    assert_eq!(
        tool_call_result("xcloom_xray", &args, Err(anyhow::anyhow!("boom")))["isError"],
        true
    );
}

#[test]
fn mcp_protocol_version_negotiation_prefers_the_client_request() {
    for v in SUPPORTED_PROTOCOL_VERSIONS {
        assert_eq!(negotiate_protocol_version(Some(v)), v);
    }
    assert_eq!(
        negotiate_protocol_version(Some("2099-01-01")),
        SUPPORTED_PROTOCOL_VERSIONS[0]
    );
    assert_eq!(
        negotiate_protocol_version(None),
        SUPPORTED_PROTOCOL_VERSIONS[0]
    );
}

#[test]
fn mcp_schema_enums_match_dispatcher_values() {
    let tools = mcp_tools_schema();
    for t in tools.as_array().unwrap() {
        for (prop, schema) in t["inputSchema"]["properties"].as_object().unwrap() {
            if let Some(values) = schema["enum"].as_array() {
                assert!(
                    !values.is_empty() && values.iter().all(Value::is_string),
                    "{}.{prop}: {values:?}",
                    t["name"]
                );
            }
        }
    }
    let car = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xcloom_car")
        .unwrap();
    assert_eq!(
        car["inputSchema"]["properties"]["action"]["enum"],
        json!(["compile", "inspect"])
    );
}

#[tokio::test]
async fn full_output_never_reaches_tools_that_deny_unknown_fields() {
    // Every schema lists `full_output`; `xcloom_ux` parses with `deny_unknown_fields`.
    let td = tempfile::tempdir().unwrap();
    let missing = td.path().join("missing.xcuxpack");
    let err = dispatch_tool(
        "xcloom_ux",
        json!({"action": "verify_pack", "pack_path": missing, "full_output": true}),
    )
    .await
    .err()
    .map(|e| format!("{e:#}"))
    .unwrap_or_default();
    assert!(!err.contains("full_output"), "{err}");
}

#[tokio::test]
async fn mcp_sign_with_only_a_certificate_or_only_a_key_is_an_error_not_ad_hoc() {
    let tools = mcp_tools_schema();
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Demo.app");
    std::fs::create_dir_all(&app).unwrap();
    let pem = td.path().join("x.pem");
    std::fs::write(&pem, "not a real pem").unwrap();
    for half in ["cert", "key"] {
        let resp = handle_mcp_request(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
                "name":"xcloom_sign",
                "arguments":{"action":"sign","target":app, half: pem}}}),
            &tools,
        )
        .await
        .unwrap();
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("needs both a certificate and its private key"),
            "{text}"
        );
        assert!(
            !app.join("_CodeSignature").exists(),
            "{half} alone must not sign ad-hoc"
        );
    }
}

#[tokio::test]
async fn mcp_build_and_test_parity_args_parse_and_reject_half_cert_key() {
    // 1. `build_args_from_mcp` wires all new `xcloom_build` params cleanly.
    let bargs = build_args_from_mcp(&json!({
        "repo_dir": "/tmp/demo",
        "scheme": "Demo",
        "explain_cache": true,
        "team_id": "ABCDE12345",
        "p12": "/tmp/id.p12",
        "p12_password": "pw",
        "profile": "/tmp/demo.mobileprovision",
        "cert": "/tmp/cert.pem",
        "key": "/tmp/key.pem",
        "workspace_root": "/tmp/mono",
        "engine": "direct"
    }))
    .unwrap();
    assert!(bargs.explain_cache);
    assert_eq!(bargs.team_id, "ABCDE12345");
    assert_eq!(bargs.p12, Some(PathBuf::from("/tmp/id.p12")));
    assert_eq!(bargs.p12_password.as_deref(), Some("pw"));
    assert_eq!(
        bargs.profile,
        Some(PathBuf::from("/tmp/demo.mobileprovision"))
    );
    assert_eq!(bargs.cert, Some(PathBuf::from("/tmp/cert.pem")));
    assert_eq!(bargs.key, Some(PathBuf::from("/tmp/key.pem")));
    assert_eq!(bargs.workspace_root, Some(PathBuf::from("/tmp/mono")));
    assert_eq!(bargs.engine.as_deref(), Some("direct"));

    // 2. Half `cert` or `key` without its partner fails closed on `xcloom_build`.
    let tools = mcp_tools_schema();
    for half in ["cert", "key"] {
        let resp = handle_mcp_request(
            &json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
                "name":"xcloom_build",
                "arguments":{"repo_dir":"/tmp/demo", half: "/tmp/only.pem"}}}),
            &tools,
        )
        .await
        .unwrap();
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("XCLOOM-DIRECT-SIGNING")
                && text.contains("needs both a certificate and its private key"),
            "{text}"
        );
    }

    // 3. `test_args_from_mcp` wires `only_testing`, `stock`, and `no_cache` cleanly.
    let targs = crate::test_extras_cli::test_args_from_mcp(&json!({
        "repo_dir": "/tmp/demo",
        "only_testing": ["DemoTests/AuthTests/testLogin", "DemoTests/CartTests"],
        "stock": true,
        "no_cache": true
    }))
    .unwrap();
    assert_eq!(
        targs.only_testing,
        vec!["DemoTests/AuthTests/testLogin", "DemoTests/CartTests"]
    );
    assert!(targs.stock);
    assert!(targs.no_cache);

    assert!(crate::test_extras_cli::test_args_from_mcp(&json!({
        "only_testing": "DemoTests"
    }))
    .is_err());
    assert!(crate::test_extras_cli::test_args_from_mcp(&json!({
        "only_testing": ["DemoTests", 1]
    }))
    .is_err());

    // 4. Relative signing paths resolve against `repo_dir`, empty `p12_password` is omitted,
    //    `p12_password_env` wires through, and orphan password args fail closed.
    let rel_args = build_args_from_mcp(&json!({
        "repo_dir": "/tmp/my-app",
        "p12": "certs/dev.p12",
        "p12_password": "",
        "p12_password_env": "MY_CUSTOM_P12_PW",
        "profile": "certs/app.mobileprovision",
        "cert": "certs/cert.pem",
        "key": "certs/key.pem"
    }))
    .unwrap();
    assert_eq!(
        rel_args.p12,
        Some(PathBuf::from("/tmp/my-app/certs/dev.p12"))
    );
    assert_eq!(rel_args.p12_password, None);
    assert_eq!(rel_args.p12_password_env, "MY_CUSTOM_P12_PW");
    assert!(rel_args.p12_password_env_explicit);
    assert_eq!(
        rel_args.profile,
        Some(PathBuf::from("/tmp/my-app/certs/app.mobileprovision"))
    );
    assert_eq!(
        rel_args.cert,
        Some(PathBuf::from("/tmp/my-app/certs/cert.pem"))
    );
    assert_eq!(
        rel_args.key,
        Some(PathBuf::from("/tmp/my-app/certs/key.pem"))
    );

    // Orphan `p12_password` or `p12_password_env` without `p12` fails closed.
    let err_pw = build_args_from_mcp(&json!({"p12_password": "demo-pass"}))
        .err()
        .expect("orphan p12_password must fail");
    assert!(err_pw.to_string().contains("requires `p12`"), "{err_pw}");
    let err_env = build_args_from_mcp(&json!({"p12_password_env": "MY_CUSTOM_P12_PW"}))
        .err()
        .expect("orphan p12_password_env must fail");
    assert!(err_env.to_string().contains("requires `p12`"), "{err_env}");

    // 5. Validation runs BEFORE `--dry-run` and fails closed when local signing args target remote.
    let td = tempfile::tempdir().unwrap();
    let mut half_dry = BuildArgs {
        repo: td.path().display().to_string(),
        local: true,
        dry_run: true,
        cert: Some(PathBuf::from("/tmp/only.pem")),
        ..Default::default()
    };
    let err_dry_half = crate::build_flow::run_build_flow_inner(&half_dry, "build")
        .await
        .unwrap_err();
    assert!(
        err_dry_half
            .to_string()
            .contains("needs both a certificate and its private key"),
        "{err_dry_half}"
    );
    half_dry.cert = None;
    half_dry.local = false;
    half_dry.remote = true;
    half_dry.p12 = Some(PathBuf::from("/tmp/dev.p12"));
    let err_remote = crate::build_flow::run_build_flow_inner(&half_dry, "build")
        .await
        .unwrap_err();
    assert!(
        err_remote.to_string().contains("XCLOOM-SIGNING-LOCAL-ONLY"),
        "{err_remote}"
    );
}

#[tokio::test]
async fn mcp_tools_call_unknown_tool_and_bad_arguments_are_invalid_params() {
    let tools = mcp_tools_schema();
    let unknown = handle_mcp_request(
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}),
        &tools,
    )
    .await
    .unwrap();
    assert_eq!(unknown["error"]["code"], -32602);
    let bad_args = handle_mcp_request(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xcloom_xray","arguments":[1]}}),
        &tools,
    )
    .await
    .unwrap();
    assert_eq!(bad_args["error"]["code"], -32602);
    assert!(
        handle_mcp_request(&json!({"jsonrpc":"2.0","method":"tools/list"}), &tools)
            .await
            .is_none()
    );
    let null_id = handle_mcp_request(&json!({"jsonrpc":"2.0","id":null,"method":"ping"}), &tools)
        .await
        .unwrap();
    assert_eq!(null_id["error"]["code"], -32600);
}

#[test]
fn regression_05_7_mcp_repro_and_branch_expose_keygen_key_file_and_deprecate_key_hex() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();

    for tool_name in ["xcloom_repro", "xcloom_branch"] {
        let tool = arr
            .iter()
            .find(|t| t["name"] == tool_name)
            .unwrap_or_else(|| panic!("missing MCP tool {tool_name}"));
        let props = tool["inputSchema"]["properties"].as_object().unwrap();

        let actions: Vec<&str> = props["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            actions.contains(&"keygen"),
            "{tool_name} action enum must include `keygen`, got: {actions:?}"
        );
        assert!(
            props.contains_key("key_file"),
            "{tool_name} schema must include `key_file` property"
        );
        assert!(
            props.contains_key("force"),
            "{tool_name} schema must include `force` property for keygen"
        );
        let key_hex_desc = props["key_hex"]["description"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            key_hex_desc.contains("deprecated"),
            "{tool_name} `key_hex` description must mark it deprecated, got: {key_hex_desc}"
        );
    }

    let err_repro = crate::repro_cli::run_mcp_repro(&json!({"action": "keygen"})).unwrap_err();
    assert!(
        err_repro.to_string().contains("out"),
        "xcloom_repro(keygen) without `out` must fail requiring `out`, got: {err_repro}"
    );
    let err_branch = crate::branches_cli::run_mcp_branch(&json!({"action": "keygen"})).unwrap_err();
    assert!(
        err_branch.to_string().contains("out"),
        "xcloom_branch(keygen) without `out` must fail requiring `out`, got: {err_branch}"
    );

    let td = tempfile::TempDir::new().unwrap();
    let repro_key = td.path().join("mcp_repro.key");
    let branch_key = td.path().join("mcp_branch.key");

    let repro_res: Value = serde_json::from_str(
        &crate::repro_cli::run_mcp_repro(&json!({
            "action": "keygen",
            "out": repro_key,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(repro_res["ok"], true);
    assert!(repro_res.get("key_hex").is_none());

    let branch_res: Value = serde_json::from_str(
        &crate::branches_cli::run_mcp_branch(&json!({
            "action": "keygen",
            "out": branch_key,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(branch_res["ok"], true);
    assert!(branch_res.get("key_hex").is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&repro_key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&branch_key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let in_dir = td.path().join("cap_in");
    std::fs::create_dir_all(&in_dir).unwrap();
    std::fs::write(
        in_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    let cap_out = td.path().join("mcp.xclr");
    let pack_out: Value = serde_json::from_str(
        &crate::repro_cli::run_mcp_repro(&json!({
            "action": "pack",
            "input_dir": in_dir,
            "out": cap_out,
            "key_file": repro_key,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pack_out["ok"], true);

    let sb_dir = td.path().join("mcp_sb");
    let unpack_out: Value = serde_json::from_str(
        &crate::repro_cli::run_mcp_repro(&json!({
            "action": "unpack",
            "capsule": cap_out,
            "out_dir": sb_dir,
            "key_file": repro_key,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unpack_out["ok"], true);
}

#[tokio::test]
async fn mcp_sim_launch_instrumented_schema_and_fail_closed_validation() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();
    let sim = arr
        .iter()
        .find(|t| t["name"].as_str() == Some("xcloom_sim"))
        .expect("xcloom_sim schema");
    let sim_props = sim["inputSchema"]["properties"].as_object().unwrap();
    let actions = sim_props["action"]["enum"].as_array().unwrap();
    assert!(
        actions
            .iter()
            .any(|v| v.as_str() == Some("launch_instrumented")),
        "xcloom_sim must expose launch_instrumented action"
    );
    for field in [
        "dylib",
        "dylibs",
        "env",
        "hydrate_dir",
        "timeout_secs",
        "terminate_existing",
        "args",
    ] {
        assert!(
            sim_props.contains_key(field),
            "xcloom_sim missing property '{field}'"
        );
    }

    for bad_args in [
        json!({
            "action": "launch_instrumented",
            "bundle_id": "com.example.App",
            "dylib": "/nonexistent/xcloom/libProbe.dylib"
        }),
        json!({
            "action": "launch_instrumented",
            "udid": "booted",
            "bundle_id": "com.example.App",
            "dylib": "/nonexistent/xcloom/libProbe.dylib"
        }),
        json!({
            "action": "launch_instrumented",
            "udid": "DEAD0000-0000-4000-8000-000000000001",
            "dylib": "/tmp/missing.dylib"
        }),
        json!({
            "action": "launch_instrumented",
            "udid": "DEAD0000-0000-4000-8000-000000000001",
            "bundle_id": "com.example.App"
        }),
        json!({
            "action": "launch_instrumented",
            "udid": "DEAD0000-0000-4000-8000-000000000001",
            "bundle_id": "com.example.App",
            "dylib": "/nonexistent/xcloom/libProbe.dylib"
        }),
        json!({
            "action": "launch_instrumented",
            "udid": "DEAD0000-0000-4000-8000-000000000001",
            "bundle_id": "com.example.App",
            "dylib": "/nonexistent/xcloom/libProbe.dylib",
            "timeout_secs": 0
        }),
    ] {
        let resp = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "xcloom_sim",
                    "arguments": bad_args,
                }
            }),
            &tools,
        )
        .await
        .expect("JSON-RPC response");
        assert_eq!(
            resp["result"]["isError"], true,
            "expected isError=true for invalid launch_instrumented args, got: {resp}"
        );
    }
}

#[tokio::test]
async fn mcp_sim_profiles_and_explain_actions_work_offline_and_fail_closed() {
    let tools = mcp_tools_schema();

    let profiles_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sim",
                "arguments": { "action": "profiles", "category": "widgets" }
            }
        }),
        &tools,
    )
    .await
    .expect("profiles response");
    assert_eq!(profiles_resp["result"]["isError"], false);
    let profiles_text = profiles_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let profiles_val: Value = serde_json::from_str(profiles_text).unwrap();
    assert_eq!(profiles_val["total_categories"], 1);
    assert_eq!(profiles_val["categories"][0]["id"], "widgets");
    let protected = profiles_val["always_protected_daemons"].as_array().unwrap();
    assert!(protected.contains(&json!("com.apple.assistantd")));
    assert!(protected.contains(&json!("com.apple.gamed")));

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MiniRepo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.mcpmini</string>
  <key>NSSupportsLiveActivities</key><true/>
</dict></plist>"#,
    )
    .unwrap();

    let explain_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sim",
                "arguments": {
                    "action": "explain",
                    "for_path": repo.to_string_lossy(),
                    "keep_categories": ["icloud"]
                }
            }
        }),
        &tools,
    )
    .await
    .expect("explain response");
    assert_eq!(explain_resp["result"]["isError"], false);
    let explain_val: Value = serde_json::from_str(
        explain_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let kept: Vec<&str> = explain_val["kept_categories"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(kept.contains(&"widgets"));
    assert!(kept.contains(&"icloud"));

    let missing_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sim",
                "arguments": {
                    "action": "explain",
                    "for_path": "/nonexistent/xcloom/missing.app"
                }
            }
        }),
        &tools,
    )
    .await
    .expect("missing explain response");
    assert_eq!(missing_resp["result"]["isError"], true);
}

#[tokio::test]
async fn mcp_canvas_record_clip_cancel_emits_lock_warning_notification() {
    let tools = mcp_tools_schema();
    let init_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 4100,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"}
        }),
        &tools,
    )
    .await
    .expect("initialize response");
    assert_eq!(
        init_resp["result"]["capabilities"]["logging"],
        json!({}),
        "MCP initialize must declare logging capability for notifications/message"
    );

    let (tx, mut rx) = mpsc::unbounded_channel();
    let inflight: InFlight = Arc::new(Mutex::new(HashMap::new()));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let id = json!(4101);
    inflight
        .lock()
        .unwrap()
        .insert(id_key(&id), cancel_tx.clone());
    let ctx = Arc::new(CallContext {
        tx,
        inflight: inflight.clone(),
        busy_workers: Arc::new(AtomicUsize::new(0)),
        cfg: RuntimeConfig {
            tool_timeout: Some(Duration::from_secs(30)),
            progress_interval: Duration::from_secs(60),
        },
    });
    let udid = "550E8400-E29B-41D4-A716-446655440000";
    let args = json!({
        "action": "record_clip",
        "udid": udid,
        "node_id": "root",
        "duration_secs": 5
    });

    let (started_tx, started_rx) = oneshot::channel::<()>();
    let call_task = tokio::spawn(run_canvas_record_clip_tool_call_with_runner(
        ctx.clone(),
        ToolCallRequest {
            id: id.clone(),
            name: "xcloom_canvas".to_string(),
            args,
            progress_token: None,
        },
        cancel_rx,
        Duration::from_secs(5),
        move |worker_args, cancel| {
            let _ = started_tx.send(());
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if cancel.wait_step(Duration::from_millis(20)) {
                    anyhow::bail!(
                        "motion clip recording canceled during startup; {}",
                        xcloom_canvas::format_lock_recovery_hint(worker_args["udid"].as_str())
                    );
                }
            }
            Ok("unexpected success".to_string())
        },
    ));

    tokio::time::timeout(Duration::from_secs(3), started_rx)
        .await
        .expect("worker must start")
        .unwrap();

    let entry = inflight.lock().unwrap().remove(&id_key(&id));
    assert!(entry.is_some());
    let _ = cancel_tx.send(true);

    tokio::time::timeout(Duration::from_secs(5), call_task)
        .await
        .expect("cancelled record_clip call must finish")
        .unwrap();

    let mut msgs = Vec::new();
    while let Ok((m, runs)) = rx.try_recv() {
        assert!(runs.is_empty());
        msgs.push(m);
    }
    assert!(
        !msgs.iter().any(|m| m.get("id") == Some(&id)),
        "cancelled MCP request must not send a JSON-RPC result for id={id}; got {msgs:?}"
    );
    let warning_notif = msgs
        .iter()
        .find(|m| m["method"] == "notifications/message")
        .unwrap_or_else(|| {
            panic!("expected notifications/message with lock warning on cancel; got {msgs:?}")
        });
    assert_eq!(warning_notif["params"]["level"], "warning");
    assert_eq!(warning_notif["params"]["logger"], "xcloom_canvas");
    let data = warning_notif["params"]["data"].as_str().unwrap_or("");
    assert!(
        data.contains("recording lock may not have been released")
            && data.contains(&format!("xcrun simctl shutdown {udid} && xcloom sim boot {udid}")),
        "cancel warning notification must include lock warning and portable recovery command; got {data:?}"
    );
}

#[tokio::test]
async fn mcp_canvas_record_clip_timeout_includes_lock_warning_and_recovery_cmd() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let inflight: InFlight = Arc::new(Mutex::new(HashMap::new()));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let id = json!(4102);
    inflight
        .lock()
        .unwrap()
        .insert(id_key(&id), cancel_tx.clone());
    let ctx = Arc::new(CallContext {
        tx,
        inflight: inflight.clone(),
        busy_workers: Arc::new(AtomicUsize::new(0)),
        cfg: RuntimeConfig {
            tool_timeout: Some(Duration::from_millis(80)),
            progress_interval: Duration::from_secs(60),
        },
    });
    let udid = "660E8400-E29B-41D4-A716-446655440000";
    let args = json!({
        "action": "record_clip",
        "udid": udid,
        "node_id": "root",
        "duration_secs": 5
    });

    run_canvas_record_clip_tool_call_with_runner(
        ctx,
        ToolCallRequest {
            id: id.clone(),
            name: "xcloom_canvas".to_string(),
            args,
            progress_token: None,
        },
        cancel_rx,
        Duration::from_secs(5),
        move |worker_args, cancel| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if cancel.wait_step(Duration::from_millis(20)) {
                    anyhow::bail!(
                        "motion clip recording canceled during startup; {}",
                        xcloom_canvas::format_lock_recovery_hint(worker_args["udid"].as_str())
                    );
                }
            }
            Ok("unexpected success".to_string())
        },
    )
    .await;

    let (resp, runs) = rx
        .try_recv()
        .expect("timed-out MCP record_clip must return an isError JSON-RPC result");
    assert!(runs.is_empty());
    assert_eq!(resp["id"], id);
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        text.contains("timed out")
            && text.contains("recording lock may not have been released")
            && text.contains(&format!("xcrun simctl shutdown {udid} && xcloom sim boot {udid}")),
        "MCP timeout response must preserve lock warning and portable recovery command; got {text:?}"
    );
}

#[tokio::test]
async fn mcp_sandbox_run_sim_schema_and_fail_closed_validation() {
    let tools = mcp_tools_schema();
    let sandbox_tool = tools
        .as_array()
        .expect("mcp_tools_schema array")
        .iter()
        .find(|t| t["name"] == "xcloom_sandbox")
        .expect("xcloom_sandbox tool must exist");
    let props = &sandbox_tool["inputSchema"]["properties"];
    assert!(
        props["action"]["enum"]
            .as_array()
            .expect("action enum")
            .iter()
            .any(|v| v.as_str() == Some("run_sim")),
        "xcloom_sandbox must expose run_sim action"
    );
    assert!(
        props["platform"]["enum"]
            .as_array()
            .expect("platform enum")
            .iter()
            .any(|v| v.as_str() == Some("ios-simulator")),
        "xcloom_sandbox must expose ios-simulator platform"
    );
    for field in [
        "udid",
        "bundle_id",
        "vp_dylib",
        "vp_config",
        "chaos_scenario",
        "apns_payload",
        "vp_log",
        "timeout_secs",
        "hold_secs",
        "grant_location_privacy",
        "terminate_existing",
    ] {
        assert!(
            props.get(field).is_some(),
            "xcloom_sandbox missing run_sim schema property '{field}'"
        );
    }

    for bad_args in [
        json!({
            "action": "run_sim",
            "bundle_id": "com.example.App"
        }),
        json!({
            "action": "run_sim",
            "udid": "booted",
            "bundle_id": "com.example.App"
        }),
        json!({
            "action": "run_sim",
            "udid": "DEAD0000-0000-4000-8000-000000000001"
        }),
        json!({
            "action": "run_sim",
            "udid": "DEAD0000-0000-4000-8000-000000000001",
            "bundle_id": "com.example.App",
            "timeout_secs": 0
        }),
    ] {
        let resp = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {
                    "name": "xcloom_sandbox",
                    "arguments": bad_args,
                }
            }),
            &tools,
        )
        .await
        .expect("JSON-RPC response");
        assert_eq!(
            resp["result"]["isError"], true,
            "expected isError=true for invalid sandbox run_sim args, got: {resp}"
        );
    }
}

#[tokio::test]
async fn mcp_wave17_explain_diff_ui_and_failure_detection_work_hermetically() {
    let tools = mcp_tools_schema();

    assert!(tool_payload_failure(
        "xcloom_diff_ui",
        &json!({}),
        r#"{"verdict":"fail","summary":"regression"}"#
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_diff_ui",
        &json!({}),
        r#"{"verdict":"pass","summary":"clean"}"#
    )
    .is_none());
    assert!(tool_payload_failure(
        "xcloom_disk",
        &json!({"action":"prune"}),
        r#"{"dry_run":false,"errors":["permission denied"]}"#
    )
    .is_some());
    assert!(tool_payload_failure(
        "xcloom_disk",
        &json!({"action":"prune"}),
        r#"{"dry_run":false,"errors":[]}"#
    )
    .is_none());

    // 0. `xcloom_sim` snapshot_save / snapshot_restore require explicit 8-4-4-4-12 UUID and reject "booted"
    for (req_id, args) in [
        (
            298,
            json!({"action": "snapshot_save", "name": "s1", "bundle_id": "com.example.App"}),
        ),
        (
            299,
            json!({"action": "snapshot_save", "name": "s1", "bundle_id": "com.example.App", "udid": "booted"}),
        ),
        (
            300,
            json!({"action": "snapshot_restore", "name": "s1", "udid": "booted"}),
        ),
    ] {
        let resp = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "xcloom_sim",
                    "arguments": args
                }
            }),
            &tools,
        )
        .await
        .expect("snapshot response");
        assert_eq!(
            resp["result"]["isError"], true,
            "expected isError=true for implicit/booted snapshot call {req_id}: {resp}"
        );
    }

    // 1. `xcloom_explain` JSON-RPC dispatch
    let explain_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "xcloom_explain",
                "arguments": {
                    "text": "Unable to install \"DemoApp\": error 0xe8008015 (A valid provisioning profile for this executable was not found.)"
                }
            }
        }),
        &tools,
    )
    .await
    .expect("explain response");
    assert_eq!(explain_resp["result"]["isError"], false);
    let explain_val: Value = serde_json::from_str(
        explain_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(explain_val["matched"], json!(true));
    assert!(!explain_val["diagnoses"].as_array().unwrap().is_empty());

    // 2. `xcloom_diff_ui` JSON-RPC dispatch on real PNGs in tempdirs (out_dir confined inside repo_dir)
    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    let head_dir = td.path().join("head");
    let out_dir = td.path().join("out");
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();
    let img = xcloom_sim::png_diff::RgbaImage {
        width: 8,
        height: 8,
        pixels: [40, 80, 120, 255].repeat(64),
    };
    let png = xcloom_sim::png_diff::encode_png_rgba(&img).unwrap();
    fs::write(base_dir.join("light.png"), &png).unwrap();
    fs::write(head_dir.join("light.png"), &png).unwrap();

    let diff_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "xcloom_diff_ui",
                "arguments": {
                    "repo_dir": td.path(),
                    "base_dir": base_dir,
                    "head_dir": head_dir,
                    "out_dir": out_dir
                }
            }
        }),
        &tools,
    )
    .await
    .expect("diff_ui response");
    assert_eq!(diff_resp["result"]["isError"], false);
    let diff_val: Value =
        serde_json::from_str(diff_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(diff_val["verdict"], "pass");

    // 2b. `xcloom_diff_ui` rejects conflicting `no_pixel_budget: true` + `max_changed_pct`.
    let conflict_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {
                "name": "xcloom_diff_ui",
                "arguments": {
                    "repo_dir": td.path(),
                    "base_dir": base_dir,
                    "head_dir": head_dir,
                    "out_dir": out_dir,
                    "no_pixel_budget": true,
                    "max_changed_pct": 1.0
                }
            }
        }),
        &tools,
    )
    .await
    .expect("diff_ui conflict response");
    assert_eq!(conflict_resp["result"]["isError"], true);

    // 3. `xcloom_frameworks` `snapshot_verify` sets `isError: true` when verification fails.
    let pods_dir = td.path().join("Pods");
    let store_dir = td.path().join("snap-store");
    let lock_path = td.path().join("Podfile.lock");
    fs::create_dir_all(&pods_dir).unwrap();
    fs::write(&lock_path, "PODS:\n  - React (0.79.0)\n").unwrap();
    let verify_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 304,
            "method": "tools/call",
            "params": {
                "name": "xcloom_frameworks",
                "arguments": {
                    "action": "snapshot_verify",
                    "dir": pods_dir,
                    "lockfile": lock_path,
                    "store": store_dir
                }
            }
        }),
        &tools,
    )
    .await
    .expect("frameworks snapshot_verify response");
    // The JSON document comes first; the failure reason is the second (text) item.
    assert_eq!(verify_resp["result"]["isError"], true);
    assert!(verify_resp["result"]["content"][1]["text"]
        .as_str()
        .unwrap()
        .contains("framework snapshot verification failed"));
    let verify_val: Value = serde_json::from_str(
        verify_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_val["ok"], false);
    assert_eq!(verify_val["valid"], false);
}

#[tokio::test]
async fn mcp_verify_diff_returns_the_report_first_like_every_other_tool() {
    let tools = mcp_tools_schema();
    let td = tempfile::tempdir().unwrap();
    let app = |name: &str, body: &[u8]| {
        let dir = td.path().join(name).join("Demo.app");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("payload.txt"), body).unwrap();
        dir
    };
    let (a, b, c) = (app("a", b"same"), app("b", b"same"), app("c", b"changed"));
    let call = |rhs: &Path| {
        json!({
            "jsonrpc": "2.0",
            "id": 401,
            "method": "tools/call",
            "params": {
                "name": "xcloom_verify",
                "arguments": {"action": "diff_ipa", "lhs": a, "rhs": rhs, "no_codesign": true}
            }
        })
    };
    let resp = handle_mcp_request(&call(&c), &tools).await.unwrap();
    let result = &resp["result"];
    assert_eq!(result["isError"], true, "{result}");
    let doc: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap())
        .expect("first content item is the JSON report");
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["equivalent"], false);
    assert_eq!(doc["error"]["code"], "not_equivalent");
    let note = result["content"][1]["text"].as_str().unwrap();
    assert!(note.starts_with("xcloom: xcloom_verify failed: "), "{note}");
    assert!(!note.contains('{'), "{note}");

    let resp = handle_mcp_request(&call(&b), &tools).await.unwrap();
    assert_eq!(resp["result"]["isError"], false);
    let doc: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(resp["result"]["content"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn mcp_wave20_crash_logs_trace_and_diff_ui_baseline_work_hermetically() {
    let tools = mcp_tools_schema();
    let td = tempfile::tempdir().unwrap();

    // 1. `xcloom_crash` on an explicit `.ips` crash file
    let ips_path = td.path().join("Demo-2026-11-22-120000.ips");
    let ips_content = concat!(
        r#"{"app_name":"DemoApp","timestamp":"2026-11-22 12:00:00.00 +0000","bug_type":"309","os_version":"iPhone OS 18.0"}"#,
        "\n",
        r#"{
          "procName": "DemoApp",
          "bundleID": "com.example.DemoApp",
          "pid": 1234,
          "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "subtype": "KERN_INVALID_ADDRESS at 0x0000000000000000"},
          "faultingThread": 0,
          "usedImages": [{"source": "P", "arch": "arm64", "base": 4294967296, "size": 65536, "uuid": "11111111-2222-3333-4444-555555555555", "path": "/private/var/containers/Bundle/Application/DemoApp.app/DemoApp", "name": "DemoApp"}],
          "threads": [{"triggered": true, "frames": [{"imageIndex": 0, "imageOffset": 4096}]}]
        }"#
    );
    fs::write(&ips_path, ips_content).unwrap();

    let crash_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 401,
            "method": "tools/call",
            "params": {
                "name": "xcloom_crash",
                "arguments": {
                    "target": ips_path,
                    "search_roots": [td.path()]
                }
            }
        }),
        &tools,
    )
    .await
    .expect("crash response");
    assert_eq!(crash_resp["result"]["isError"], false, "{crash_resp}");
    let crash_val: Value =
        serde_json::from_str(crash_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(crash_val["ok"], true);
    assert_eq!(crash_val["app_name"], "DemoApp");

    // 2. `xcloom_logs` rejects non-UUID explicit udid without booting any simulator
    let bad_logs_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 402,
            "method": "tools/call",
            "params": {
                "name": "xcloom_logs",
                "arguments": {
                    "udid": "booted"
                }
            }
        }),
        &tools,
    )
    .await
    .expect("logs response");
    assert_eq!(bad_logs_resp["result"]["isError"], true);

    // 3. `xcloom_trace` parses a persisted trace JSON and writes `--chrome-trace` atomically
    let trace_json_path = td.path().join("direct-trace.json");
    let chrome_out = td.path().join("chrome-trace.json");
    let trace_rep = xcloom_core::trace::finalize_build_trace_report(
        "direct",
        1_763_800_000,
        Some("/tmp/demo".to_string()),
        Some("DemoApp".to_string()),
        Some(150.0),
        vec![xcloom_core::trace::BuildTraceSpan {
            id: "span-0001".to_string(),
            name: "Compile App.swift".to_string(),
            category: "swift".to_string(),
            target: "DemoApp".to_string(),
            file: Some("Sources/App.swift".to_string()),
            start_ms: 0.0,
            duration_ms: 150.0,
            lane: 0,
            cached: false,
            max_rss_bytes: None,
            cpu_time_ms: None,
        }],
        Vec::new(),
        Vec::new(),
    );
    fs::write(
        &trace_json_path,
        serde_json::to_vec_pretty(&trace_rep).unwrap(),
    )
    .unwrap();
    let trace_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 403,
            "method": "tools/call",
            "params": {
                "name": "xcloom_trace",
                "arguments": {
                    "target": trace_json_path,
                    "repo_dir": td.path(),
                    "chrome_trace": chrome_out,
                    "top": 5
                }
            }
        }),
        &tools,
    )
    .await
    .expect("trace response");
    assert_eq!(trace_resp["result"]["isError"], false, "{trace_resp}");
    assert!(chrome_out.is_file());
    let chrome_val: Value =
        serde_json::from_str(&fs::read_to_string(&chrome_out).unwrap()).unwrap();
    assert!(chrome_val["traceEvents"].is_array());

    // 4. `xcloom_diff_ui` `init_baseline` writes confined starter file and refuses escape
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let init_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 404,
            "method": "tools/call",
            "params": {
                "name": "xcloom_diff_ui",
                "arguments": {
                    "repo_dir": repo,
                    "init_baseline": true
                }
            }
        }),
        &tools,
    )
    .await
    .expect("init_baseline response");
    assert_eq!(init_resp["result"]["isError"], false, "{init_resp}");
    assert!(repo.join(".xcloom-ui-baseline.json").is_file());

    let escape_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 405,
            "method": "tools/call",
            "params": {
                "name": "xcloom_diff_ui",
                "arguments": {
                    "repo_dir": repo,
                    "init_baseline": true,
                    "baseline_config": td.path().join("outside.json")
                }
            }
        }),
        &tools,
    )
    .await
    .expect("escaped init_baseline response");
    assert_eq!(escape_resp["result"]["isError"], true);
    assert!(!td.path().join("outside.json").exists());
}

#[tokio::test]
async fn mcp_sim_snapshot_list_returns_structured_ok_envelope() {
    let tools = mcp_tools_schema();
    let resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 501,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sim",
                "arguments": {
                    "action": "snapshot_list",
                    "bundle_id": "com.example.nonexistent.r7.test"
                }
            }
        }),
        &tools,
    )
    .await
    .expect("snapshot_list MCP response");
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("MCP content text");
    let doc: Value = serde_json::from_str(text).expect("valid JSON envelope");
    assert_eq!(doc["ok"], json!(true), "{doc}");
    assert!(doc["store"].is_string(), "{doc}");
    assert_eq!(doc["count"], json!(0), "{doc}");
    // MCP results leave out empty lists; `count` carries the answer.
    assert!(doc.get("snapshots").is_none(), "{doc}");
}

#[tokio::test]
async fn mcp_sign_forwards_p12_password_env_and_chain() {
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, CodeSignPrivateKey,
    };

    let tools = mcp_tools_schema();
    let td = tempfile::tempdir().unwrap();
    let app = crate::devux::tests::make_valid_appstore_app(td.path(), "McpSignP12EnvApp");

    let key = CodeSignPrivateKey::generate_p256();
    let cert_der = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: MCP R2 Test (R2TEAM1234)",
        "R2TEAM1234",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let p12_pw = "wave-r2-custom-p12-pass";
    let p12_bytes =
        export_pkcs12_bundle(&key, std::slice::from_ref(&cert_der), p12_pw, "r2").unwrap();
    let p12_path = td.path().join("identity.p12");
    std::fs::write(&p12_path, &p12_bytes).unwrap();

    // Build a valid intermediate CA cert file to verify `chain` is forwarded and parsed.
    let ca_key = CodeSignPrivateKey::generate_p256();
    let ca_der = build_self_signed_x509_cert_with_ou_der(
        &ca_key,
        2,
        "Test Intermediate CA",
        "CA00000001",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let chain_path = td.path().join("chain.cer");
    std::fs::write(&chain_path, &ca_der).unwrap();

    const CUSTOM_PW_ENV: &str = "XCLOOM_TEST_WAVE_R2_MCP_SIGN_P12_PW";
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set(CUSTOM_PW_ENV, p12_pw);

    // 1. Valid custom `p12_password_env` + `chain` must succeed and produce a CMS signature.
    let ok_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 601,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sign",
                "arguments": {
                    "action": "sign",
                    "target": app,
                    "p12": p12_path,
                    "p12_password_env": CUSTOM_PW_ENV,
                    "chain": chain_path
                }
            }
        }),
        &tools,
    )
    .await
    .expect("xcloom_sign response");
    assert_eq!(ok_resp["result"]["isError"], false, "{ok_resp}");
    let doc: Value =
        serde_json::from_str(ok_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(doc["signed_items"].as_u64().unwrap_or(0) >= 1, "{doc}");
    assert_eq!(doc["verified"]["valid"], json!(true), "{doc}");
    assert_eq!(doc["verified"]["adhoc"], json!(false), "{doc}");
    assert_eq!(doc["verified"]["has_cms"], json!(true), "{doc}");
    assert_eq!(doc["verified"]["team_id"], json!("R2TEAM1234"), "{doc}");

    // 2. Forwarding a bogus `chain` path must fail (proving `chain` is not ignored).
    let bad_chain = td.path().join("missing-chain.pem");
    let bad_chain_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 602,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sign",
                "arguments": {
                    "action": "sign",
                    "target": app,
                    "p12": p12_path,
                    "p12_password_env": CUSTOM_PW_ENV,
                    "chain": bad_chain
                }
            }
        }),
        &tools,
    )
    .await
    .expect("xcloom_sign bad chain response");
    assert_eq!(
        bad_chain_resp["result"]["isError"], true,
        "{bad_chain_resp}"
    );

    // 3. Forwarding an unset `p12_password_env` must fail (proving the custom env name is used).
    let bad_env_resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 603,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sign",
                "arguments": {
                    "action": "sign",
                    "target": app,
                    "p12": p12_path,
                    "p12_password_env": "XCLOOM_TEST_WAVE_R2_UNSET_P12_PW"
                }
            }
        }),
        &tools,
    )
    .await
    .expect("xcloom_sign unset env response");
    assert_eq!(bad_env_resp["result"]["isError"], true, "{bad_env_resp}");
}

#[tokio::test]
async fn mcp_cas_gc_prunes_l1_and_direct_cas_and_honors_local_cas_env() {
    let tools = mcp_tools_schema();
    let td = tempfile::tempdir().unwrap();
    let l1_dir = td.path().join("cas-l1");
    let l1_blob = l1_dir.join("raw").join("aa").join("aa0001");
    let direct_entry = td
        .path()
        .join("direct-cas")
        .join("compile")
        .join("entry-001");
    std::fs::create_dir_all(l1_blob.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&direct_entry).unwrap();
    std::fs::write(&l1_blob, vec![0xAAu8; 4096]).unwrap();
    std::fs::write(direct_entry.join("out.o"), vec![0xBBu8; 4096]).unwrap();

    // 1. MCP `xcloom_cas_gc` must prune BOTH `cas-l1` AND sibling `direct-cas`.
    let resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 604,
            "method": "tools/call",
            "params": {
                "name": "xcloom_cas_gc",
                "arguments": {
                    "l1_dir": l1_dir,
                    "max_bytes": 0,
                    "max_age_days": 0
                }
            }
        }),
        &tools,
    )
    .await
    .expect("xcloom_cas_gc response");
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let doc: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(doc["removed_files"].as_u64().unwrap_or(0) >= 1, "{doc}");
    assert!(
        doc["direct_cas"]["roots_scanned"].as_u64().unwrap_or(0) >= 1,
        "{doc}"
    );
    assert!(
        doc["direct_cas"]["removed_entries"].as_u64().unwrap_or(0) >= 1,
        "{doc}"
    );
    assert!(!l1_blob.exists());
    assert!(!direct_entry.exists());

    // 2. Shared helper honors `XCLOOM_LOCAL_CAS_DIR` for both L1 and sibling Direct CAS.
    let td_env = tempfile::tempdir().unwrap();
    let env_l1 = td_env.path().join("cas-l1");
    let env_l1_blob = env_l1.join("raw").join("bb").join("bb0002");
    let env_direct = td_env
        .path()
        .join("direct-cas")
        .join("compile")
        .join("entry-002");
    std::fs::create_dir_all(env_l1_blob.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&env_direct).unwrap();
    std::fs::write(&env_l1_blob, vec![0xCCu8; 2048]).unwrap();
    std::fs::write(env_direct.join("out2.o"), vec![0xDDu8; 2048]).unwrap();

    let res = crate::cluster_cli::execute_cas_gc_with(
        "",
        Some(env_l1.to_str().unwrap()),
        0.0,
        Some(0),
        0,
        std::time::SystemTime::now(),
    )
    .expect("execute_cas_gc_with env override");
    assert_eq!(res.l1_root, env_l1);
    assert!(res.l1_stats.removed_files >= 1);
    assert!(res.direct_stats.removed_entries >= 1);
    assert!(!env_l1_blob.exists());
    assert!(!env_direct.exists());
}

#[test]
fn cas_gc_fails_when_a_build_holds_a_direct_cas_root() {
    let td = tempfile::tempdir().unwrap();
    let l1 = td.path().join("cas-l1");
    let direct = td.path().join("direct-cas");
    std::fs::create_dir_all(direct.join("compile/entry")).unwrap();
    std::fs::write(direct.join("compile/entry/out.o"), vec![0u8; 64]).unwrap();
    let reader = xcloom_core::cas_entry::gate::shared(&direct).unwrap();
    let res = crate::cluster_cli::execute_cas_gc_with(
        l1.to_str().unwrap(),
        None,
        0.0,
        Some(0),
        0,
        std::time::SystemTime::now(),
    )
    .unwrap();
    drop(reader);
    assert!(direct.join("compile/entry/out.o").exists());
    let doc = res.status_document().unwrap();
    assert_eq!(doc["ok"], false, "{doc}");
    assert_eq!(doc["error"]["code"], crate::cluster_cli::CAS_GC_ROOTS_BUSY);
    assert_eq!(doc["direct_cas"]["roots_busy"], 1);
}

/// MCP `xcloom_hot` / `xcloom_build` / `xcloom_tunnel` replies carry unread `preview --live`
/// feedback as `device_feedback`; other replies and non-object replies are left as they are.
#[test]
fn unread_device_feedback_is_attached_to_object_replies() {
    use crate::preview_live::feedback_inbox::UnreadFeedback;
    let td = tempfile::tempdir().unwrap();
    let unread = vec![UnreadFeedback {
        artifacts_dir: td.path().to_path_buf(),
        events: Vec::new(),
        not_shown: 2,
        seen_through: 4,
    }];
    let out = super::attach_device_feedback(r#"{"ok":true}"#.into(), &unread);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["device_feedback"][0]["not_shown"], 2);
    assert_eq!(
        super::attach_device_feedback("plain text".into(), &unread),
        "plain text"
    );
    assert_eq!(
        super::attach_device_feedback(r#"{"ok":true}"#.into(), &[]),
        r#"{"ok":true}"#
    );
}

#[test]
fn mcp_registry_matches_schema_tools_exactly() {
    use std::collections::BTreeSet;
    let mut reg_all = BTreeSet::new();
    let mut reg_primary = BTreeSet::new();
    for spec in super::registry::TOOLS {
        assert!(
            reg_all.insert(spec.name),
            "duplicate tool name in TOOLS registry: {}",
            spec.name
        );
        if !spec.legacy_alias {
            reg_primary.insert(spec.name);
        }
    }
    #[cfg(not(feature = "linux-cross"))]
    reg_primary.remove("xcloom_linux_build");

    let schema_names: BTreeSet<String> = super::mcp_tool_names_list().into_iter().collect();
    let reg_strings: BTreeSet<String> = reg_primary.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        reg_strings, schema_names,
        "TOOLS registry primary entries must match mcp_tools_schema() exactly"
    );
}

#[tokio::test]
async fn mcp_e2e_trims_and_rejects_whitespace_only_udid_and_maestro_path() {
    use super::dispatch_sim::{e2e_import_maestro_paths_from_mcp, e2e_run_request_from_mcp};

    // Whitespace-only `udid` becomes `None` so it never overrides a flow's `udid` into `"booted"`.
    let (flow_path, opts) = e2e_run_request_from_mcp(&json!({
        "flow": "  flows/smoke.yaml  ",
        "udid": "   ",
    }))
    .expect("valid flow with whitespace udid");
    assert_eq!(flow_path, PathBuf::from("flows/smoke.yaml"));
    assert_eq!(opts.udid, None);

    // Leading/trailing spaces on `udid` are trimmed.
    let (_, trimmed_opts) = e2e_run_request_from_mcp(&json!({
        "flow": "flows/smoke.yaml",
        "udid": "  11111111-2222-3333-4444-555555555555  ",
    }))
    .expect("valid flow with padded udid");
    assert_eq!(
        trimmed_opts.udid.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );

    // Whitespace-only `flow` fails closed.
    let flow_err = e2e_run_request_from_mcp(&json!({ "flow": "   " }))
        .expect_err("whitespace-only flow must fail");
    assert!(flow_err.to_string().contains("requires `flow`"));

    // Whitespace-only `maestro_path` and `out` fail closed.
    let mp_err = e2e_import_maestro_paths_from_mcp(&json!({
        "maestro_path": "   ",
        "out": "/tmp/out",
    }))
    .expect_err("whitespace-only maestro_path must fail");
    assert!(mp_err.to_string().contains("requires `maestro_path`"));

    let out_err = e2e_import_maestro_paths_from_mcp(&json!({
        "maestro_path": "flows/maestro.yaml",
        "out": " \t ",
    }))
    .expect_err("whitespace-only out must fail");
    assert!(out_err.to_string().contains("requires `out`"));

    let (mp, out_dir) = e2e_import_maestro_paths_from_mcp(&json!({
        "maestro_path": "  flows/maestro.yaml  ",
        "out": "  out/e2e  ",
    }))
    .expect("valid trimmed import_maestro paths");
    assert_eq!(mp, PathBuf::from("flows/maestro.yaml"));
    assert_eq!(out_dir, PathBuf::from("out/e2e"));

    // End-to-end MCP dispatch rejects whitespace-only `maestro_path`.
    let tools = mcp_tools_schema();
    let resp = handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 499,
            "method": "tools/call",
            "params": {
                "name": "xcloom_e2e",
                "arguments": {
                    "action": "import_maestro",
                    "maestro_path": "   ",
                    "out": "/tmp/out"
                }
            }
        }),
        &tools,
    )
    .await
    .expect("mcp response");
    assert_eq!(resp["result"]["isError"], true, "{resp}");
}

#[tokio::test]
async fn mcp_keeps_artifacts_through_write_and_releases_on_disconnect() {
    use tokio::io::{duplex, AsyncReadExt};
    use xcloom_core::test_results::TestRunDir;
    for disconnect in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (mut reader, writer) = duplex(1);
        let first = TestRunDir::create(tmp.path(), 2).unwrap();
        let second = TestRunDir::create(tmp.path(), 2).unwrap();
        let dirs = [first.path().to_owned(), second.path().to_owned()];
        for run in [first, second] {
            tx.send((json!({"ok":true}), vec![run])).unwrap();
        }
        drop(tx);
        let task = tokio::spawn(stdio::write_responses(writer, rx));
        // One byte read and one byte buffered. The first write and the queued second
        // response still need their files even with a full retention window.
        assert_eq!(reader.read_u8().await.unwrap(), b'{');
        let rotate = || {
            for _ in 0..4 {
                TestRunDir::create(tmp.path(), 2).unwrap();
            }
        };
        rotate();
        assert!(dirs.iter().all(|d| d.is_dir()));
        if disconnect {
            drop(reader);
        } else {
            let mut data = String::from("{");
            reader.read_to_string(&mut data).await.unwrap();
            assert_eq!(data, "{\"ok\":true}\n{\"ok\":true}\n");
        }
        task.await.unwrap();
        rotate();
        assert!(dirs.iter().all(|d| !d.exists()));
    }
}
