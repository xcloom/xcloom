use super::*;
use crate::{Cli, Commands};
use clap::Parser;

#[test]
fn dev_physical_targets_the_hot_agent_port_not_the_xctest_runner() {
    let parsed = Cli::try_parse_from(["xcloom", "dev", "--device", "physical"]).unwrap();
    let Commands::Dev(d) = parsed.cmd else {
        panic!("expected Dev");
    };
    assert_eq!(d.runner_port, 8790);
    assert_ne!(
        d.runner_port,
        xcloom_sim::physical_device::managed_runner::DEFAULT_RUNNER_DEVICE_PORT
    );
}

#[test]
fn device_ui_commands_use_the_managed_runner_unless_a_port_is_given() {
    let parsed = Cli::try_parse_from(["xcloom", "device", "tree", "--device", "UDID-1"]).unwrap();
    let Commands::Device(d) = parsed.cmd else {
        panic!("expected Device");
    };
    let DeviceSub::Tree(t) = d.sub else {
        panic!("expected tree");
    };
    assert_eq!(t.runner.port, None);
    assert_eq!(t.runner.start.device, "UDID-1");

    let manual = DeviceRunnerArgs {
        port: Some(8100),
        ..Default::default()
    };
    assert_eq!(
        runner_client(&manual).unwrap().target_cache_key(),
        "device-127.0.0.1-8100"
    );
    let host_only = DeviceRunnerArgs {
        host: Some("10.0.0.2".into()),
        ..Default::default()
    };
    let err = runner_client(&host_only)
        .err()
        .expect("--host without --port");
    assert!(err.to_string().contains("--port"), "{err}");
}

#[test]
fn runner_start_flags_map_onto_the_shared_options() {
    let parsed = Cli::try_parse_from([
        "xcloom",
        "device",
        "runner",
        "start",
        "--team-id",
        "TEAM12345",
        "--runner-port",
        "9100",
        "--local-port",
        "49200",
    ])
    .unwrap();
    let Commands::Device(d) = parsed.cmd else {
        panic!("expected Device");
    };
    let DeviceSub::Runner {
        sub: DeviceRunnerSub::Start(s),
    } = d.sub
    else {
        panic!("expected runner start");
    };
    let o = s.opts.to_options_with_bundle_id(s.bundle_id.clone());
    assert_eq!(o.device, "auto");
    assert_eq!(o.team_id.as_deref(), Some("TEAM12345"));
    assert_eq!(o.device_port, Some(9100));
    assert_eq!(o.local_port, Some(49200));
    assert_eq!(o.bundle_id, None);
}

#[test]
fn swipe_without_a_known_screen_size_is_refused() {
    // A port nothing has read a tree from, so no viewport is cached for it.
    let client = DeviceRunnerClient::new("127.0.0.1", 1);
    let err = device_swipe_coords(&client, "up", 300.0)
        .unwrap_err()
        .to_string();
    assert!(err.contains("screen size is unknown"), "{err}");
}

#[test]
fn device_ui_commands_parse_room_id_tunnel_flags() {
    // `--room-id` + `--accept-device` + `--ack-timeout-secs` on tree
    let parsed = Cli::try_parse_from([
        "xcloom",
        "device",
        "tree",
        "--room-id",
        "rm_live_42",
        "--accept-device",
        "AB12 CD34 EF56 7890",
        "--ack-timeout-secs",
        "12",
    ])
    .unwrap();
    let Commands::Device(d) = parsed.cmd else {
        panic!("expected Device");
    };
    let DeviceSub::Tree(t) = d.sub else {
        panic!("expected Tree");
    };
    assert_eq!(t.runner.room_id.as_deref(), Some("rm_live_42"));
    assert_eq!(
        t.runner.accept_device.as_deref(),
        Some("AB12 CD34 EF56 7890")
    );
    assert_eq!(t.runner.ack_timeout_secs, 12);

    // `--room` alias works across screenshot, tap, type, swipe, act.
    for argv in [
        vec![
            "xcloom",
            "device",
            "screenshot",
            "out.png",
            "--room",
            "rm_1",
        ],
        vec!["xcloom", "device", "tap", "@e1", "--room", "rm_1"],
        vec!["xcloom", "device", "type", "hello", "--room", "rm_1"],
        vec!["xcloom", "device", "swipe", "up", "--room", "rm_1"],
        vec![
            "xcloom", "device", "act", "tap", "--target", "@e1", "--room", "rm_1",
        ],
    ] {
        let p = Cli::try_parse_from(argv.clone()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        let Commands::Device(dev) = p.cmd else {
            panic!("expected Device");
        };
        let room_id = match dev.sub {
            DeviceSub::Screenshot(a) => a.runner.room_id,
            DeviceSub::Tap(a) => a.runner.room_id,
            DeviceSub::Type(a) => a.runner.room_id,
            DeviceSub::Swipe(a) => a.runner.room_id,
            DeviceSub::Act(act) => act.runner.room_id,
            _ => None,
        };
        assert_eq!(room_id.as_deref(), Some("rm_1"));
    }
}

/// Minimal valid 1x1 RGBA PNG bytes for screenshot decode/IHDR tests.
fn sample_png_1x1() -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, 1, 1);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().unwrap();
    writer.write_image_data(&[255, 0, 128, 255]).unwrap();
    drop(writer);
    out
}

/// Standard base64 encoder for test PNG fixtures without adding crate dependencies.
fn encode_b64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[tokio::test]
async fn tunnel_device_tree_screenshot_and_act_roundtrip_over_e2ee_relay() {
    use xcloom_core::edge_tunnel::{
        compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
        EdgePollResponse, OpenedTunnelEnvelope, PairEdgeRoomRequest, TunnelEnvelope, TunnelKeyPair,
        TunnelRole, ROOM_TOKEN_HEADER,
    };
    use xcloom_edge_relay::build_local_edge_relay_router;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (router, create_token) = build_local_edge_relay_router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let paths = crate::tunnel_cli::TunnelStatePaths::under(td.path());
    let (host_scalar, host_kp) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let mut init_client = xcloom_sim::EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token.clone()))
        .with_persistent_host_scalar(Some(host_scalar));
    let (room_id, room_token, _, payload) = init_client.create_room(&base, None).await.unwrap();
    let secret = payload.pair_secret.clone().unwrap();
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host_scalar,
            pair_secret: &secret,
            local_hub: false,
            create_room_token: Some(&create_token),
        },
    )
    .unwrap();

    // Pair simulated iPhone device.
    let dev_kp = TunnelKeyPair::generate();
    let dev_fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    let host_x963 = host_kp.public_key_x963();
    let http = xcloom_core::http_client::loopback_client();
    let pair_resp = http
        .post(format!("{base}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .json(&PairEdgeRoomRequest {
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
        })
        .send()
        .await
        .unwrap();
    assert!(pair_resp.status().is_success());

    let png_bytes = sample_png_1x1();
    let png_b64 = encode_b64_standard(&png_bytes);
    let png_b64_dev = png_b64.clone();
    let base_dev = base.clone();
    let room_dev = room_id.clone();
    let tok_dev = room_token.clone();

    // Spawn device responder handling 6 commands: tree, screenshot (value), screenshot
    // (screenshot_png_base64), tap, type, swipe.
    let dev_task = tokio::spawn(async move {
        let mut dev_sess = dev_kp
            .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_dev, Some(&secret))
            .unwrap();
        let mut cursor = 0u64;
        let mut seen_seqs = Vec::new();
        let mut shot_calls = 0usize;
        for _ in 0..6 {
            let item = loop {
                let poll: EdgePollResponse = http
                    .get(format!(
                        "{base_dev}/v1/edge/rooms/{room_dev}/device-poll?after_seq={cursor}&wait_ms=2000"
                    ))
                    .header(ROOM_TOKEN_HEADER, &tok_dev)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if let Some(it) = poll.items.into_iter().next() {
                    cursor = it.seq;
                    break it;
                }
            };
            let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
            let OpenedTunnelEnvelope::Inline(plain) = dev_sess.open_envelope(&env).unwrap() else {
                panic!("expected inline payload");
            };
            seen_seqs.push(env.seq);
            let req: serde_json::Value = serde_json::from_slice(&plain).unwrap();
            let cmd = req["cmd"].as_str().unwrap_or("");
            let reply = match cmd {
                "tree" => serde_json::json!({
                    "ok": true,
                    "ack_seq": env.seq,
                    "kind": "tree",
                    "status": 200,
                    "viewport": {"width": 430.0, "height": 932.0},
                    "elements": [
                        {"id": "@e1", "role": "Button", "label": "Continue", "frame": {"x": 20, "y": 400, "w": 390, "h": 50}}
                    ]
                }),
                "screenshot" => {
                    shot_calls += 1;
                    if shot_calls == 1 {
                        serde_json::json!({
                            "ok": true,
                            "ack_seq": env.seq,
                            "kind": "screenshot",
                            "status": 200,
                            "value": png_b64_dev
                        })
                    } else {
                        serde_json::json!({
                            "ok": true,
                            "ack_seq": env.seq,
                            "kind": "screenshot",
                            "status": 200,
                            "screenshot_png_base64": png_b64_dev
                        })
                    }
                }
                "act" => {
                    let op = req["op"].as_str().unwrap_or("");
                    serde_json::json!({
                        "ok": true,
                        "ack_seq": env.seq,
                        "kind": "act",
                        "status": 200,
                        "detail": format!("executed {op} via XCLoomHotAgent"),
                        "tree": {
                            "viewport": {"width": 430.0, "height": 932.0},
                            "elements": [{"id": "@e1", "role": "Button", "label": "Done"}]
                        }
                    })
                }
                other => panic!("unexpected cmd: {other}"),
            };
            let sealed = dev_sess
                .seal_payload(&serde_json::to_vec(&reply).unwrap())
                .unwrap();
            let post = http
                .post(format!(
                    "{base_dev}/v1/edge/rooms/{room_dev}/device-to-host"
                ))
                .header(ROOM_TOKEN_HEADER, &tok_dev)
                .json(&sealed.envelope)
                .send()
                .await
                .unwrap();
            assert!(post.status().is_success());
        }
        seen_seqs
    });

    let opts = tunnel_ctl::TunnelDeviceOptions {
        room_id: room_id.clone(),
        accept_device: Some(dev_fp.clone()),
        ack_timeout: std::time::Duration::from_secs(10),
    };
    let no_tty = |_: &str, _: &str| -> Option<bool> { None };

    // 1. tree
    let tree_rep = tunnel_ctl::execute_tunnel_tree_at(&opts, &paths, &no_tty)
        .await
        .unwrap();
    assert_eq!(tree_rep["ok"], serde_json::json!(true));
    assert_eq!(tree_rep["ack_seq"], serde_json::json!(1));
    assert_eq!(tree_rep["elements"][0]["id"], serde_json::json!("@e1"));
    let tree_txt = tunnel_ctl::render_tunnel_tree_text(&tree_rep);
    assert!(tree_txt.contains("Continue"), "{tree_txt}");

    // 2. screenshot (`value` key)
    let shot1_path = td.path().join("shot1.png");
    let shot1 = tunnel_ctl::execute_tunnel_screenshot_at(&opts, &shot1_path, &paths, &no_tty)
        .await
        .unwrap();
    assert_eq!(shot1["ok"], serde_json::json!(true));
    assert_eq!(shot1["width"], serde_json::json!(1));
    assert_eq!(shot1["height"], serde_json::json!(1));
    assert_eq!(shot1["ack_seq"], serde_json::json!(2));
    assert_eq!(std::fs::read(&shot1_path).unwrap(), png_bytes);

    // 3. screenshot (`screenshot_png_base64` key)
    let shot2_path = td.path().join("shot2.png");
    let shot2 = tunnel_ctl::execute_tunnel_screenshot_at(&opts, &shot2_path, &paths, &no_tty)
        .await
        .unwrap();
    assert_eq!(shot2["ok"], serde_json::json!(true));
    assert_eq!(shot2["ack_seq"], serde_json::json!(3));
    assert_eq!(std::fs::read(&shot2_path).unwrap(), png_bytes);

    // 4. tap
    let tap_cmd = tunnel_ctl::build_tunnel_tap_cmd("@e1", false);
    let tap_rep = tunnel_ctl::execute_tunnel_act_at(&opts, tap_cmd, None, &paths, &no_tty)
        .await
        .unwrap();
    assert_eq!(tap_rep["ok"], serde_json::json!(true));
    assert_eq!(tap_rep["ack_seq"], serde_json::json!(4));

    // 5. type
    let type_cmd = tunnel_ctl::build_tunnel_type_cmd("hello world", Some("@e2"), false);
    let type_rep = tunnel_ctl::execute_tunnel_act_at(&opts, type_cmd, None, &paths, &no_tty)
        .await
        .unwrap();
    assert_eq!(type_rep["ok"], serde_json::json!(true));
    assert_eq!(type_rep["ack_seq"], serde_json::json!(5));

    // 6. swipe
    let swipe_cmd = tunnel_ctl::build_tunnel_swipe_cmd("up", 300.0, false);
    let swipe_rep = tunnel_ctl::execute_tunnel_act_at(&opts, swipe_cmd, None, &paths, &no_tty)
        .await
        .unwrap();
    assert_eq!(swipe_rep["ok"], serde_json::json!(true));
    assert_eq!(swipe_rep["ack_seq"], serde_json::json!(6));

    let seen_seqs = dev_task.await.unwrap();
    assert_eq!(seen_seqs, vec![1, 2, 3, 4, 5, 6]);

    srv.abort();
}

#[test]
fn device_runner_attach_and_bundle_id_flags_parse_and_call_wda_apps_launch() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use xcloom_sim::physical_device::managed_runner::ManagedRunnerState;

    // 1. CLI parsing for `device runner start --bundle-id`, `device runner attach` (+ `launch` alias),
    //    and `--bundle-id` on tree/tap/type/swipe/screenshot/act.
    let parsed_start = Cli::try_parse_from([
        "xcloom",
        "device",
        "runner",
        "start",
        "--bundle-id",
        "com.acme.Demo",
    ])
    .unwrap();
    let Commands::Device(d) = parsed_start.cmd else {
        panic!("expected Device");
    };
    let DeviceSub::Runner {
        sub: DeviceRunnerSub::Start(s),
    } = d.sub
    else {
        panic!("expected runner start");
    };
    assert_eq!(s.bundle_id.as_deref(), Some("com.acme.Demo"));

    for verb in ["attach", "launch"] {
        let parsed_attach = Cli::try_parse_from([
            "xcloom",
            "device",
            "runner",
            verb,
            "com.acme.Demo",
            "--port",
            "8100",
            "--json",
            "--",
            "-UITest",
            "1",
        ])
        .unwrap();
        let Commands::Device(d) = parsed_attach.cmd else {
            panic!("expected Device");
        };
        let DeviceSub::Runner {
            sub: DeviceRunnerSub::Attach(a),
        } = d.sub
        else {
            panic!("expected runner attach");
        };
        assert_eq!(a.bundle_id, "com.acme.Demo");
        assert_eq!(a.port, Some(8100));
        assert!(a.json);
        assert_eq!(a.args, vec!["-UITest", "1"]);
    }

    for argv in [
        vec!["xcloom", "device", "tree", "--bundle-id", "com.acme.App"],
        vec![
            "xcloom",
            "device",
            "tap",
            "@e1",
            "--bundle-id",
            "com.acme.App",
        ],
        vec![
            "xcloom",
            "device",
            "type",
            "hello",
            "--bundle-id",
            "com.acme.App",
        ],
        vec![
            "xcloom",
            "device",
            "swipe",
            "up",
            "--bundle-id",
            "com.acme.App",
        ],
        vec![
            "xcloom",
            "device",
            "screenshot",
            "shot.png",
            "--bundle-id",
            "com.acme.App",
        ],
        vec![
            "xcloom",
            "device",
            "act",
            "tap",
            "--target",
            "@e1",
            "--bundle-id",
            "com.acme.App",
        ],
    ] {
        let parsed = Cli::try_parse_from(argv.clone()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        let Commands::Device(dev) = parsed.cmd else {
            panic!("expected Device");
        };
        let bid = match dev.sub {
            DeviceSub::Tree(a) => a.runner.bundle_id,
            DeviceSub::Tap(a) => a.runner.bundle_id,
            DeviceSub::Type(a) => a.runner.bundle_id,
            DeviceSub::Swipe(a) => a.runner.bundle_id,
            DeviceSub::Screenshot(a) => a.runner.bundle_id,
            DeviceSub::Act(act) => act.runner.bundle_id,
            _ => None,
        };
        assert_eq!(bid.as_deref(), Some("com.acme.App"), "{argv:?}");
    }

    // 2. Stateful mock XCLoomDeviceRunner server: starts on com.apple.springboard, switches active
    //    app on POST /wda/apps/launch, and serves distinct UI trees per active app.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_app = Arc::new(Mutex::new("com.apple.springboard".to_string()));
    let launch_log = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let act_apps = Arc::new(Mutex::new(
        Vec::<(String, String, Option<f64>, Option<f64>)>::new(),
    ));

    let active_srv = Arc::clone(&active_app);
    let launches_srv = Arc::clone(&launch_log);
    let acts_srv = Arc::clone(&act_apps);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { return };
            let active_srv = Arc::clone(&active_srv);
            let launches_srv = Arc::clone(&launches_srv);
            let acts_srv = Arc::clone(&acts_srv);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut parts = req_line.split_whitespace();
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
                            serde_json::json!({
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
                            let v: serde_json::Value = serde_json::from_slice(&req_body).unwrap();
                            let bid = v["bundleId"].as_str().unwrap().to_string();
                            *active_srv.lock().unwrap() = bid.clone();
                            launches_srv.lock().unwrap().push(v);
                            serde_json::json!({"sessionId": "xcloom-1", "value": {"bundleId": bid}})
                                .to_string()
                        }
                        ("POST", "/xcloom/act") => {
                            let v: serde_json::Value = serde_json::from_slice(&req_body).unwrap();
                            let op = v["op"].as_str().unwrap_or("").to_string();
                            let cur = active_srv.lock().unwrap().clone();
                            acts_srv.lock().unwrap().push((
                                op.clone(),
                                cur.clone(),
                                v["x"].as_f64(),
                                v["y"].as_f64(),
                            ));
                            serde_json::json!({
                                "ok": true,
                                "detail": format!("executed {op} on {cur}"),
                                "viewport": {"width": 393.0, "height": 852.0},
                                "tree": {
                                    "type": "Application",
                                    "label": cur,
                                    "frame": {"x": 0.0, "y": 0.0, "width": 393.0, "height": 852.0},
                                    "children": [{
                                        "type": "Button",
                                        "label": format!("Action in {cur}"),
                                        "identifier": "primary-btn",
                                        "enabled": true,
                                        "frame": {"x": 20.0, "y": 100.0, "width": 200.0, "height": 44.0}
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

    let tmp = tempfile::TempDir::new().unwrap();
    let store = RunnerStore::at(tmp.path());

    // 2a. Explicit `attach_runner_app_in_store` sends POST /wda/apps/launch with target bundle_id + args.
    let attach_val = attach_runner_app_in_store(
        "com.acme.Wallet",
        &["-UITest".into(), "--seed=7".into()],
        &DeviceRunnerArgs {
            port: Some(port),
            ..Default::default()
        },
        &store,
    )
    .unwrap();
    assert_eq!(attach_val["ok"], serde_json::json!(true));
    assert_eq!(
        attach_val["bundle_id"],
        serde_json::json!("com.acme.Wallet")
    );
    assert_eq!(
        attach_val["arguments"],
        serde_json::json!(["-UITest", "--seed=7"])
    );

    // 2b. `runner_client_in_store` with `--bundle-id com.acme.Target` switches from Wallet -> Target
    //     before reading the UI tree.
    let args = DeviceRunnerArgs {
        port: Some(port),
        bundle_id: Some("com.acme.Target".into()),
        ..Default::default()
    };
    let client = runner_client_in_store(&args, &store).unwrap();
    let tree = client
        .act(&DeviceActRequest {
            op: "tree".into(),
            target: None,
            x: None,
            y: None,
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: true,
            include_screenshot: false,
        })
        .unwrap();
    assert!(
        tree.compact_tree
            .as_deref()
            .unwrap_or("")
            .contains("Action in com.acme.Target"),
        "tree should reflect target app, not SpringBoard: {:?}",
        tree.compact_tree
    );

    // 2c. Subsequent command with the SAME `--bundle-id com.acme.Target` skips relaunch and resolves
    //     `@e2` (the Button child) directly from the preserved tree cache!
    let client2 = runner_client_in_store(&args, &store).unwrap();
    let tap = client2
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: Some("@e2".into()),
            x: None,
            y: None,
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: false,
            include_screenshot: false,
        })
        .unwrap();
    assert!(tap.ok);

    // 2d. `attach_active_managed_runner` leaves receipt untouched when no managed runner is recorded,
    //     and notifies a live managed runner via POST /wda/apps/launch when one IS recorded.
    let mut rec_none = DeviceLaunchReceipt {
        device: "UDID-RUNNER-TEST".into(),
        bundle_id: "com.acme.Launched".into(),
        pid: Some(4242),
        executable: "/app".into(),
        runner_attached: None,
        runner_attach_error: None,
    };
    attach_active_managed_runner(&store, &mut rec_none, &["--fresh".into()]);
    assert_eq!(rec_none.runner_attached, None);

    store
        .save(&ManagedRunnerState {
            udid: "UDID-RUNNER-TEST".into(),
            pid: std::process::id(),
            pid_started: xcloom_core::process_guard::process_start_time(std::process::id()),
            device_port: 8100,
            local_port: port,
            token: "tok-123".into(),
            xctestrun: tmp.path().join("runner.xctestrun"),
            log_path: tmp.path().join("runner.log"),
        })
        .unwrap();
    let mut rec_live = DeviceLaunchReceipt {
        device: "UDID-RUNNER-TEST".into(),
        bundle_id: "com.acme.Launched".into(),
        pid: Some(4242),
        executable: "/app".into(),
        runner_attached: None,
        runner_attach_error: None,
    };
    attach_active_managed_runner(&store, &mut rec_live, &["--fresh".into()]);
    assert_eq!(rec_live.runner_attached, Some(true));
    assert_eq!(rec_live.runner_attach_error, None);

    let launches = launch_log.lock().unwrap();
    assert_eq!(
        launches.len(),
        3,
        "expected 3 POST /wda/apps/launch calls: {launches:?}"
    );
    assert_eq!(
        launches[0],
        serde_json::json!({"bundleId": "com.acme.Wallet", "arguments": ["-UITest", "--seed=7"]})
    );
    assert_eq!(
        launches[1],
        serde_json::json!({"bundleId": "com.acme.Target", "arguments": []})
    );
    assert_eq!(
        launches[2],
        serde_json::json!({"bundleId": "com.acme.Launched", "arguments": ["--fresh"]})
    );

    let acts = act_apps.lock().unwrap();
    assert_eq!(acts.len(), 2);
    assert_eq!(acts[0].0, "tree");
    assert_eq!(acts[0].1, "com.acme.Target");
    assert_eq!(acts[1].0, "tap");
    assert_eq!(acts[1].1, "com.acme.Target");
    // Button (@e2) frame (20, 100, 200x44) -> center (120, 122) resolved from cached tree!
    assert_eq!(acts[1].2, Some(120.0));
    assert_eq!(acts[1].3, Some(122.0));
}
