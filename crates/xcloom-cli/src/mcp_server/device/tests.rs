use super::*;

#[test]
fn an_out_of_range_port_is_rejected_instead_of_truncated() {
    let err =
        parse::<DeviceRunnerArgs>(&json!({"action": "tree", "port": 70000}), "tree").unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("70000") && text.contains("out of range"),
        "{text}"
    );
    let err =
        parse::<DeviceRunnerArgs>(&json!({"action": "tree", "port": "8100"}), "tree").unwrap_err();
    assert!(format!("{err:#}").contains("integer"), "{err:#}");
    let ok: DeviceRunnerArgs = parse(&json!({"port": 8100, "runner_port": 9100}), "tree").unwrap();
    assert_eq!(ok.port, Some(8100));
    assert_eq!(ok.start.runner_port, Some(9100));
}

#[test]
fn launch_arguments_are_passed_through() {
    let args = json!({"args": ["-UITest", "--seed", "7"]});
    assert_eq!(
        string_list(&args, "args").unwrap(),
        vec!["-UITest", "--seed", "7"]
    );
    assert!(string_list(&json!({}), "args").unwrap().is_empty());
    assert!(string_list(&json!({"args": ["ok", 3]}), "args").is_err());
    assert!(string_list(&json!({"args": "-flag"}), "args").is_err());
}

#[test]
fn export_runner_uses_the_given_prefix_and_team() {
    let tmp = tempfile::TempDir::new().unwrap();
    let out = tmp.path().join("Runner");
    let reply = run_mcp_device(&json!({
        "action": "export_runner",
        "out_dir": out,
        "bundle_id_prefix": "dev.acme",
        "team_id": "TEAM12345",
    }))
    .unwrap();
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(v["bundle_id"], "dev.acme.XCLoomDeviceRunnerUITests");
    let pbx = fs::read_to_string(out.join("XCLoomDeviceRunner.xcodeproj/project.pbxproj")).unwrap();
    assert!(pbx.contains("DEVELOPMENT_TEAM = TEAM12345;"));
    assert!(pbx.contains("name = Debug;") && pbx.contains("name = Release;"));
}

#[test]
fn export_agent_writes_spm_package_and_single_file_formats() {
    let tmp = tempfile::TempDir::new().unwrap();
    let spm_out = tmp.path().join("AgentPkg");
    let reply = run_mcp_device(&json!({
        "action": "export_agent",
        "out_dir": spm_out,
        "format": "spm",
    }))
    .unwrap();
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(v["format"], "spm");
    assert!(
        spm_out.join("XCLoomHotAgent/Package.swift").is_file(),
        "{v}"
    );
    assert!(PathBuf::from(v["swift_path"].as_str().unwrap()).is_file());

    let file_out = tmp.path().join("AgentFile");
    let reply = run_mcp_device(&json!({
        "action": "export_agent",
        "out_dir": file_out,
        "format": "file",
    }))
    .unwrap();
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert!(!file_out.join("Package.swift").exists(), "{v}");
    assert!(PathBuf::from(v["swift_path"].as_str().unwrap()).is_file());

    let err = run_mcp_device(&json!({
        "action": "export_agent",
        "out_dir": file_out,
        "format": "zip",
    }))
    .unwrap_err();
    assert!(err.to_string().contains("unknown `format`"), "{err:#}");
}

#[test]
fn the_schema_lists_every_device_action_and_option_the_handler_reads() {
    let schema = crate::mcp_server::mcp_tools_schema();
    let tool = schema
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xcloom_device")
        .unwrap();
    let props = &tool["inputSchema"]["properties"];
    for key in [
        "args",
        "bundle_id_prefix",
        "team_id",
        "project",
        "runner_port",
        "local_port",
        "ready_timeout_secs",
        "format",
    ] {
        assert!(props.get(key).is_some(), "schema misses `{key}`");
    }
    let actions: Vec<&str> = props["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for a in [
        "runner_start",
        "runner_stop",
        "runner_status",
        "runner_attach",
        "export_agent",
    ] {
        assert!(actions.contains(&a), "schema misses action `{a}`");
    }
}

#[tokio::test]
async fn mcp_device_runner_attach_and_tree_bundle_id_hit_wda_apps_launch() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_app = Arc::new(Mutex::new("com.apple.springboard".to_string()));
    let launch_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let active_srv = Arc::clone(&active_app);
    let launches_srv = Arc::clone(&launch_calls);

    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { return };
            let active_srv = Arc::clone(&active_srv);
            let launches_srv = Arc::clone(&launches_srv);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut parts = line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let mut cl = 0usize;
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut req_body = vec![0u8; cl];
                    if cl > 0 {
                        reader.read_exact(&mut req_body).unwrap();
                    }
                    let body = match (method, path) {
                        ("GET", "/status") => {
                            let cur = active_srv.lock().unwrap().clone();
                            json!({
                                "sessionId": "xcloom-1",
                                "value": {
                                    "ready": true,
                                    "runner": "xcloom-device-runner",
                                    "activeBundleId": cur,
                                    "os": {"name": "iOS", "version": "27.1"}
                                }
                            })
                            .to_string()
                        }
                        ("POST", "/wda/apps/launch") => {
                            let v: Value = serde_json::from_slice(&req_body).unwrap();
                            let bid = v["bundleId"].as_str().unwrap().to_string();
                            *active_srv.lock().unwrap() = bid.clone();
                            launches_srv.lock().unwrap().push(v);
                            json!({"sessionId": "xcloom-1", "value": {"bundleId": bid}}).to_string()
                        }
                        ("POST", "/xcloom/act") => {
                            let cur = active_srv.lock().unwrap().clone();
                            json!({
                                "ok": true,
                                "detail": format!("executed tree on {cur}"),
                                "viewport": {"width": 393.0, "height": 852.0},
                                "tree": {
                                    "type": "Application",
                                    "label": cur,
                                    "frame": {"x": 0.0, "y": 0.0, "width": 393.0, "height": 852.0},
                                    "children": [{
                                        "type": "StaticText",
                                        "label": format!("Screen:{cur}"),
                                        "enabled": true,
                                        "frame": {"x": 10.0, "y": 20.0, "width": 100.0, "height": 20.0}
                                    }]
                                }
                            })
                            .to_string()
                        }
                        _ => r#"{"error":"not_found"}"#.to_string(),
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(hdr.as_bytes()).is_err()
                        || stream.write_all(body.as_bytes()).is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let tools = crate::mcp_server::mcp_tools_schema();

    // 1. Full JSON-RPC `tools/call` for `xcloom_device(action: "runner_attach")` passes schema
    //    normalization and calls POST /wda/apps/launch with bundle_id + args.
    let attach_resp = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "xcloom_device",
                "arguments": {
                    "action": "runner_attach",
                    "bundle_id": "com.acme.McpApp",
                    "args": ["--mode", "qa"],
                    "port": port
                }
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(attach_resp.get("error").is_none(), "{attach_resp}");
    assert_eq!(attach_resp["result"]["isError"], false, "{attach_resp}");
    let attach_text = attach_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let attach_doc: Value = serde_json::from_str(attach_text).unwrap();
    assert_eq!(attach_doc["bundle_id"], "com.acme.McpApp");

    // 2. Full JSON-RPC `tools/call` for `xcloom_device(action: "tree", bundle_id: "com.acme.Second")`
    //    switches the runner from McpApp -> Second before reading the tree.
    let tree_resp = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "xcloom_device",
                "arguments": {
                    "action": "tree",
                    "bundle_id": "com.acme.Second",
                    "port": port
                }
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(tree_resp.get("error").is_none(), "{tree_resp}");
    assert_eq!(tree_resp["result"]["isError"], false, "{tree_resp}");
    let tree_text = tree_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        tree_text.contains("Screen:com.acme.Second"),
        "expected target app tree, got: {tree_text}"
    );

    let recorded = launch_calls.lock().unwrap();
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    assert_eq!(
        recorded[0],
        json!({"bundleId": "com.acme.McpApp", "arguments": ["--mode", "qa"]})
    );
    assert_eq!(
        recorded[1],
        json!({"bundleId": "com.acme.Second", "arguments": []})
    );
}
