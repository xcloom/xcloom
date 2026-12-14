use super::*;
use std::net::TcpListener;

#[test]
fn replay_actions_sends_bearer_token_and_rejects_401() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected_tok = "dev-replay-secret-99";
    let actions = vec![json!({"op": "tap", "target": "Continue"})];

    // Server enforces fail-closed Bearer auth just like `XCLoomHotAgent`.
    let srv = std::thread::spawn(move || {
        let mut seen_headers = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let authorized = req.contains(&format!("Authorization: Bearer {expected_tok}\r\n"));
            seen_headers.push(req);
            let resp = if authorized {
                let body = r#"{"ok":true}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                let body = r#"{"ok":false,"error":"unauthorized"}"#;
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            };
            let _ = sock.write_all(resp.as_bytes());
        }
        seen_headers
    });

    let unauth_count = replay_actions_to_hot_agent_port_with_token(&actions, port, None);
    assert_eq!(
        unauth_count, 0,
        "401 unauthorized must not count as replayed"
    );

    let auth_count =
        replay_actions_to_hot_agent_port_with_token(&actions, port, Some(expected_tok));
    assert_eq!(auth_count, 1, "authenticated 200 ok must count as replayed");

    let seen = srv.join().unwrap();
    assert!(!seen[0].contains("Authorization: Bearer"));
    assert!(seen[1].contains(&format!("Authorization: Bearer {expected_tok}\r\n")));
}

#[test]
fn build_pure_spm_hot_command_includes_hot_reload_host_flags() {
    let cmd = build_pure_spm_hot_command(Path::new("/tmp/pkg"));
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args.first().map(String::as_str), Some("build"));
    assert!(
        args.iter().any(|a| a == "-enable-implicit-dynamic"),
        "pure SwiftPM rebuild must pass -enable-implicit-dynamic: {args:?}"
    );
    assert!(
        args.iter().any(|a| a == "-enable-private-imports"),
        "pure SwiftPM rebuild must pass -enable-private-imports: {args:?}"
    );
}

#[test]
fn xcassets_dest_dir_uses_contents_resources_for_macos_bundle() {
    let td = tempfile::tempdir().unwrap();
    let mac_app = td.path().join("Demo.app");
    fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
    let ios_app = td.path().join("IosDemo.app");
    fs::create_dir_all(&ios_app).unwrap();
    let fallback = td.path().join("fallback");

    assert_eq!(
        xcassets_car_dest_dir(Some(&mac_app), true, &fallback),
        mac_app.join("Contents/Resources")
    );
    assert_eq!(
        xcassets_car_dest_dir(Some(&ios_app), false, &fallback),
        ios_app
    );
    assert_eq!(xcassets_car_dest_dir(None, false, &fallback), fallback);
}

#[test]
fn physical_crash_collection_filters_stale_ips_by_captured_timestamp_not_mtime() {
    let td = tempfile::tempdir().unwrap();
    let stale_ips = concat!(
        r#"{"app_name":"DemoApp","timestamp":"2020-01-01 00:00:00.00 +0000","app_version":"1.0","bundleID":"com.example.demo"}"#,
        "\n",
        r#"{"procName":"DemoApp","captureTime":"2020-01-01 00:00:00.0000 +0000","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}]}"#
    );
    let fresh_ips = concat!(
        r#"{"app_name":"DemoApp","timestamp":"2030-06-15 12:00:10.00 +0000","app_version":"1.0","bundleID":"com.example.demo"}"#,
        "\n",
        r#"{"procName":"DemoApp","captureTime":"2030-06-15 12:00:10.0000 +0000","exception":{"type":"EXC_BREAKPOINT","signal":"SIGTRAP"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}]}"#
    );
    let other_app_ips = concat!(
        r#"{"app_name":"OtherApp","timestamp":"2030-06-15 12:00:12.00 +0000","app_version":"1.0","bundleID":"com.example.other"}"#,
        "\n",
        r#"{"procName":"OtherApp","captureTime":"2030-06-15 12:00:12.0000 +0000","exception":{"type":"EXC_CRASH","signal":"SIGABRT"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}]}"#
    );
    // All three files have brand-new filesystem mtimes (simulating `devicectl device copy`).
    fs::write(td.path().join("DemoApp-stale.ips"), stale_ips).unwrap();
    fs::write(td.path().join("DemoApp-fresh.ips"), fresh_ips).unwrap();
    fs::write(td.path().join("OtherApp-fresh.ips"), other_app_ips).unwrap();

    // 2030-06-15 12:00:05 UTC = 1907755205
    let launch_started_unix = 1_907_755_205u64;
    let found = collect_physical_crashes_from_dir(
        td.path(),
        "com.example.demo",
        "DemoApp",
        None,
        launch_started_unix,
    )
    .unwrap();
    assert_eq!(
        found.len(),
        1,
        "must ignore stale & other-app crashes: {found:?}"
    );
    assert!(
        found[0].ips_path.ends_with("DemoApp-fresh.ips"),
        "unexpected ips path: {}",
        found[0].ips_path.display()
    );
}

#[test]
fn replay_action_converters_preserve_fields_for_usb_and_tunnel() {
    let act = json!({
        "op": "tap",
        "target": "Sign In",
        "x": 120.5,
        "y": 340.0
    });
    let usb = replay_action_value_to_device_act_request(&act).unwrap();
    assert_eq!(usb.op, "tap");
    assert_eq!(usb.target.as_deref(), Some("Sign In"));
    assert_eq!(usb.x, Some(120.5));
    assert_eq!(usb.y, Some(340.0));
    assert!(!usb.return_tree);

    let tun = replay_action_value_to_tunnel_cmd(&act);
    assert_eq!(tun["cmd"], "act");
    assert_eq!(tun["op"], "tap");
    assert_eq!(tun["target"], "Sign In");
    assert_eq!(tun["returnTree"], false);
}
