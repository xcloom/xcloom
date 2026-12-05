use super::*;
use crate::edge_cli::execute_tunnel_start_with_paths;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, EdgePollResponse, PairEdgeRoomRequest,
    TunnelEnvelope, TunnelKeyPair, TunnelRole, ROOM_TOKEN_HEADER,
};

fn macho_like(marker: &[u8]) -> Vec<u8> {
    let mut v = vec![0xcf, 0xfa, 0xed, 0xfe];
    v.extend(std::iter::repeat_n(0u8, 28));
    v.extend_from_slice(marker);
    v
}

fn request(room_id: &str, branch: &str) -> SwitchDeviceRequest {
    SwitchDeviceRequest {
        room_id: room_id.to_string(),
        branch: branch.to_string(),
        patch_dylib: None,
        gear: None,
        base: None,
        target: None,
        api_base_url: None,
        api_rewrite_hosts: Vec::new(),
        ota_manifest_url: None,
        agent_session_id: None,
        accept_device: None,
        target_host_uuid: None,
        ack_timeout_secs: 5,
    }
}

#[test]
fn spec_requires_a_gear_and_refuses_a_dylib_for_the_cold_gear() {
    let td = tempfile::tempdir().unwrap();
    let err = build_switch_device_spec(&request("rm", "feat")).unwrap_err();
    assert!(
        format!("{err:#}").contains("choose the switch gear"),
        "{err:#}"
    );

    // `baseline` without a dylib needs no gear.
    let (spec, _) = build_switch_device_spec(&request("rm", "baseline")).unwrap();
    assert_eq!(spec.gear, SwitchGear::InProcessDylib);

    // Classifying a stored-property change picks the cold gear, so a dylib is refused.
    let base = td.path().join("base");
    let target = td.path().join("target");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(base.join("M.swift"), "struct M { let a: Int }\n").unwrap();
    fs::write(
        target.join("M.swift"),
        "struct M { let a: Int\n let b: Int }\n",
    )
    .unwrap();
    let dylib = td.path().join("b.dylib");
    fs::write(&dylib, macho_like(b"x")).unwrap();
    let mut req = request("rm", "feat");
    req.base = Some(base);
    req.target = Some(target);
    req.patch_dylib = Some(dylib.clone());
    let err = build_switch_device_spec(&req).unwrap_err();
    assert!(format!("{err:#}").contains("cold gear"), "{err:#}");

    let mut not_macho = request("rm", "feat");
    not_macho.gear = Some(GearChoice::InProcessDylib);
    let text = td.path().join("t.dylib");
    fs::write(&text, b"plain text, not a dylib at all......").unwrap();
    not_macho.patch_dylib = Some(text);
    assert!(build_switch_device_spec(&not_macho).is_err());
}

/// End to end against the in-repo relay: the host seals the `switch_branch` command into the
/// paired room, a simulated agent opens it, checks the fields it reads, and answers.
#[tokio::test(flavor = "multi_thread")]
async fn regression_b1_switch_device_sends_switch_branch_over_the_tunnel() {
    let td = tempfile::tempdir().unwrap();
    let rooms_dir = td.path().join("rooms");
    let active_file = td.path().join("active.json");
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let relay_url = format!("http://127.0.0.1:{port}");
    let paths = TunnelStatePaths {
        rooms_dir: rooms_dir.clone(),
        active_file: active_file.clone(),
    };
    let secret = "b1-switch-device-pair-secret-0123456789".to_string();
    let start = execute_tunnel_start_with_paths(
        &crate::edge_cli::TunnelStartOptions {
            relay_url: Some(relay_url.clone()),
            pair_secret: Some(secret.clone()),
            once: true,
            ..Default::default()
        },
        &paths,
        crate::edge_cli::TunnelStartMode::Foreground {
            print: false,
            json: true,
        },
        Some(&create_token),
    )
    .await
    .unwrap();
    let room_id = start["room_id"].as_str().unwrap().to_string();
    // Start results never carry the room token; the private handout file does.
    let room_token = fs::read_to_string(start["device_env_file"].as_str().unwrap())
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("XCLOOM_ROOM_TOKEN=").map(str::to_string))
        .expect("room token in the handout");
    let (host_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(
        start["host_pubkey_x963_b64"].as_str().unwrap(),
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let http = xcloom_core::http_client::loopback_client();
    let pair = PairEdgeRoomRequest {
        device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
        pair_hmac: compute_pair_hmac_hex(
            &room_token,
            &room_id,
            &host_x963,
            &dev_kp.public_key_x963(),
        )
        .unwrap(),
        pair_secret_hmac: Some(
            compute_pair_hmac_hex(&secret, &room_id, &host_x963, &dev_kp.public_key_x963())
                .unwrap(),
        ),
        pair_gate: Some(compute_relay_pair_gate_hex(&secret).unwrap()),
    };
    assert!(http
        .post(format!("{relay_url}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .json(&pair)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let mut dev_sess = dev_kp
        .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_id, Some(&secret))
        .unwrap();

    let dylib_bytes = macho_like(b"branch-checkout-v2");
    let dylib = td.path().join("checkout.dylib");
    fs::write(&dylib, &dylib_bytes).unwrap();
    let mut req = request(&room_id, "feat-checkout");
    req.gear = Some(GearChoice::InProcessDylib);
    req.patch_dylib = Some(dylib);
    req.api_base_url = Some("https://pr-9.preview.example".to_string());
    req.api_rewrite_hosts = vec![
        "api.prod.example".to_string(),
        "*.api.prod.example".to_string(),
    ];

    // Simulated agent: answers the first command, then a zero-rebind receipt for the second.
    let expected_sha = xcloom_branches::sha256_hex(&dylib_bytes);
    let device = async {
        let mut cursor = 0u64;
        let mut answered = 0;
        let mut seen = Vec::new();
        while answered < 2 {
            let poll: EdgePollResponse = http
                .get(format!(
                    "{relay_url}/v1/edge/rooms/{room_id}/device-poll?after_seq={cursor}&wait_ms=5000"
                ))
                .header(ROOM_TOKEN_HEADER, &room_token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            for item in poll.items {
                cursor = item.seq;
                let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
                let xcloom_core::edge_tunnel::OpenedTunnelEnvelope::Inline(plain) =
                    dev_sess.open_envelope(&env).unwrap()
                else {
                    panic!("a switch_branch command this small is sent inline");
                };
                let cmd: Value = serde_json::from_slice(&plain).unwrap();
                seen.push(cmd.clone());
                let rebound = if answered == 0 { 3 } else { 0 };
                let ack = json!({
                    "ok": true, "ack_seq": env.seq, "kind": "branch_switched",
                    "branch_id": cmd["branch_id"], "rebound_swift": rebound, "rebound_objc": 0,
                    "loaded_path": "/var/mobile/Containers/Data/Application/X/Library/XCLoomBranches/dylibs/a.dylib"
                });
                // Unrelated device traffic first: it must be skipped, not taken as the receipt.
                for payload in [
                    json!({"ok": true, "ack_seq": 999, "kind": "payload_received"}),
                    ack,
                ] {
                    let sealed = dev_sess
                        .seal_payload(&serde_json::to_vec(&payload).unwrap())
                        .unwrap();
                    http.post(format!(
                        "{relay_url}/v1/edge/rooms/{room_id}/device-to-host"
                    ))
                    .header(ROOM_TOKEN_HEADER, &room_token)
                    .json(&sealed.envelope)
                    .send()
                    .await
                    .unwrap();
                }
                answered += 1;
            }
        }
        seen
    };
    // R-2: nothing is sent to a device this host has not approved for the room.
    let no_prompt = |_: &str, _: &str| -> Option<bool> { None };
    let refused = execute_switch_device_with(&req, &paths, &no_prompt)
        .await
        .unwrap_err();
    assert!(
        format!("{refused:#}").contains("fingerprint"),
        "{refused:#}"
    );
    req.accept_device = Some(
        xcloom_core::edge_tunnel::tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap(),
    );
    let host = async {
        let first = execute_switch_device_with(&req, &paths, &no_prompt)
            .await
            .unwrap();
        // The approval is saved with the room: no flag needed the second time.
        let mut again = req.clone();
        again.accept_device = None;
        let second = execute_switch_device_with(&again, &paths, &no_prompt)
            .await
            .unwrap();
        (first, second)
    };
    let ((first, second), seen) = tokio::join!(host, device);

    let cmd = &seen[0];
    assert_eq!(cmd["cmd"], "switch_branch");
    assert_eq!(cmd["branch_id"], "feat-checkout");
    assert_eq!(cmd["switch_gear"]["gear"], "in_process_dylib");
    assert_eq!(cmd["needs_full_ota"], false);
    assert_eq!(cmd["api_base_url"], "https://pr-9.preview.example");
    assert_eq!(
        cmd["api_rewrite_hosts"],
        json!(["api.prod.example", "*.api.prod.example"])
    );
    assert_eq!(cmd["dylib_sha256"], expected_sha);
    // Always a gear, and the room's persisted generation counter (shared with push-dylib).
    assert_eq!(seen[1]["switch_gear"]["gear"], "in_process_dylib");
    assert_eq!(cmd["generation"], 1);
    assert_eq!(seen[1]["generation"], 2);
    assert_eq!(first["generation"], 1);
    assert_eq!(second["generation"], 2);
    assert!(!cmd["dylib_base64"].as_str().unwrap().is_empty());
    assert!(cmd.get("sandbox_dir").is_none());

    assert_eq!(first["ok"], true, "{first}");
    assert_eq!(first["outcome"], "switched");
    assert_eq!(first["device_ack"]["rebound_swift"], 3);
    assert!(switch_device_result(&first).is_ok());

    // B-9 on the host: a receipt that rebound nothing is not a successful switch.
    assert_eq!(second["ok"], false, "{second}");
    assert_eq!(second["outcome"], "failed");
    assert!(second["error"].as_str().unwrap().contains("0 Swift"));
    assert!(switch_device_result(&second).is_err());
    assert!(second["seq"].as_u64() > first["seq"].as_u64());
    srv.abort();
}
