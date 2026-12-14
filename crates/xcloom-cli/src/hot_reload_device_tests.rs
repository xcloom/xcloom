//! `xcloom hot` / MCP `xcloom_hot` for physical iOS devices: delivery through a tunnel room,
//! honest results without a device receipt, and typed MCP arguments.

use super::direct_index::unconfirmed_reload_outcome;
use super::fallback::{deliver_ios_device_patch_at, fallback_rebuild_outcome};
use super::hot_session::{build_fallback_hot_session_state, FallbackHotSessionMeta};
use super::*;
use crate::tunnel_cli::{NewTunnelRoom, TunnelStatePaths};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::Instant;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint, EdgePollResponse,
    PairEdgeRoomRequest, TunnelEnvelope, TunnelKeyPair, TunnelRole, ROOM_TOKEN_HEADER,
};
use xcloom_sim::EdgeTunnelHostClient;

fn ios_request(accept_device: Option<String>) -> HotReloadRequest {
    let mut req: HotReloadRequest = HotMcpOptions {
        platform: Some("ios".into()),
        ..Default::default()
    }
    .into();
    req.device_tunnel.accept_device = accept_device;
    req
}

fn compiled_patch(dir: &Path) -> DirectHotPatchResult {
    let dylib = dir.join("patch_1.dylib");
    let mut bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
    bytes.extend(std::iter::repeat_n(0u8, 60));
    fs::write(&dylib, bytes).unwrap();
    serde_json::from_value(json!({
        "engine": "direct",
        "module_name": "Demo",
        "target_name": "Demo",
        "source_file": dir.join("ContentView.swift"),
        "compiled_files": [dir.join("ContentView.swift")],
        "hot_ready": true,
        "dylib_path": dylib,
        "dylib_bytes": 64,
        "platform": "ios",
        "triple": "arm64-apple-ios17.0",
        "compile_ms": 1, "link_ms": 1, "sign_ms": 1, "total_ms": 3, "total_seconds": 0.003
    }))
    .unwrap()
}

#[test]
fn mcp_hot_arguments_are_typed() {
    for bad in [
        json!({ "hot_port": 70000 }),
        json!({ "hot_port": 0 }),
        json!({ "hot_port": "8790" }),
        json!({ "screenshot": "yes" }),
        json!({ "platform": 1 }),
    ] {
        assert!(hot_reload_request_from_mcp(&bad).is_err(), "{bad}");
    }
    let req = hot_reload_request_from_mcp(&json!({
        "repo_dir": "/tmp/r",
        "platform": "ios",
        "hot_port": 8790,
        "room_id": " rm_1 ",
        "accept_device": "AB12 CD34 EF56 7890",
        "full_output": true,
    }))
    .unwrap();
    assert_eq!(req.hot_port, Some(8790));
    assert!(req.fallback_rebuild, "fallback_rebuild defaults to true");
    assert_eq!(req.device_tunnel.room_id.as_deref(), Some("rm_1"));
    assert!(!req.device_tunnel.interactive, "MCP never prompts");
}

#[tokio::test]
async fn ios_patch_without_a_tunnel_room_is_unsupported_not_ok() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let resp = deliver_ios_device_patch_at(
        &ios_request(None),
        None,
        compiled_patch(td.path()),
        Vec::new(),
        Instant::now(),
        &paths,
        Duration::from_millis(50),
    )
    .await;
    assert!(!resp.ok);
    assert_eq!(resp.reloaded, Some(false));
    let reason = resp.reason.unwrap();
    assert!(reason.contains("XCLOOM-HOT-DEVICE-UNSUPPORTED"), "{reason}");
    assert!(reason.contains("--device tunnel"), "{reason}");
}

#[tokio::test]
async fn ios_patch_refuses_a_room_whose_relay_is_this_macs_loopback() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (scalar, _) = crate::tunnel_cli::generate_recoverable_host_keypair();
    crate::tunnel_cli::save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: "http://127.0.0.1:9",
            host_relay_url: None,
            room_id: "rm_loop",
            room_token: "rtk",
            host_scalar: &scalar,
            pair_secret: &xcloom_core::edge_tunnel::generate_pair_secret(),
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();
    let resp = deliver_ios_device_patch_at(
        &ios_request(None),
        Some("rm_loop"),
        compiled_patch(td.path()),
        Vec::new(),
        Instant::now(),
        &paths,
        Duration::from_millis(50),
    )
    .await;
    assert!(!resp.ok);
    assert!(resp
        .reason
        .unwrap()
        .contains("XCLOOM-TUNNEL-LOOPBACK-RELAY"));
}

/// The device gets the public URL while this host talks to the hub over loopback (as behind
/// cloudflared); `ok` is set only by the device's encrypted receipt.
#[tokio::test]
async fn ios_patch_is_ok_only_with_the_device_receipt() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let hub = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let (scalar, host_kp) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let mut creator = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token));
    let (room_id, token, _, created) = creator
        .create_room_with_keypair(&hub, None, host_kp)
        .await
        .unwrap();
    let secret = created.pair_secret.unwrap();
    crate::tunnel_cli::save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: "https://brisk-otter-4411.trycloudflare.com",
            host_relay_url: Some(&hub),
            room_id: &room_id,
            room_token: &token,
            host_scalar: &scalar,
            pair_secret: &secret,
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();

    let http = xcloom_core::http_client::loopback_client();
    let dev = TunnelKeyPair::generate();
    let (host_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(&host_pub).unwrap();
    assert!(http
        .post(format!("{hub}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev.public_key_x963_b64(),
            pair_hmac: compute_pair_hmac_hex(&token, &room_id, &host_x963, &dev.public_key_x963())
                .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(&secret, &room_id, &host_x963, &dev.public_key_x963())
                    .unwrap(),
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let fp = tunnel_key_fingerprint(&dev.public_key_x963_b64()).unwrap();

    // Paired but unapproved, non-interactive: nothing is sent.
    let unapproved = deliver_ios_device_patch_at(
        &ios_request(None),
        Some(&room_id),
        compiled_patch(td.path()),
        Vec::new(),
        Instant::now(),
        &paths,
        Duration::from_millis(50),
    )
    .await;
    assert!(!unapproved.ok);
    assert!(unapproved
        .reason
        .unwrap()
        .contains("XCLOOM-TUNNEL-DEVICE-UNCONFIRMED"));

    // Approved, but the device never answers: not ok.
    let silent = deliver_ios_device_patch_at(
        &ios_request(Some(fp.clone())),
        Some(&room_id),
        compiled_patch(td.path()),
        Vec::new(),
        Instant::now(),
        &paths,
        Duration::from_millis(50),
    )
    .await;
    assert!(!silent.ok && silent.reloaded == Some(false), "{silent:?}");

    // The device loads it and answers: ok with the device's own numbers.
    let mut sess = dev
        .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_id, Some(&secret))
        .unwrap();
    let device = async {
        let mut cursor = 0u64;
        loop {
            let poll: EdgePollResponse = http
                .get(format!(
                    "{hub}/v1/edge/rooms/{room_id}/device-poll?after_seq={cursor}&wait_ms=5000"
                ))
                .header(ROOM_TOKEN_HEADER, &token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            for item in poll.items {
                cursor = item.seq;
                let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
                let _ = sess.open_envelope(&env).unwrap();
                if env.seq == 2 {
                    assert_eq!(sess.last_opened_generation(), Some(2));
                    let ack = json!({"ok": true, "ack_seq": 2, "kind": "dylib_reloaded",
                                     "rebound_swift": 4, "rebound_objc": 1});
                    let sealed = sess
                        .seal_payload(&serde_json::to_vec(&ack).unwrap())
                        .unwrap();
                    http.post(format!("{hub}/v1/edge/rooms/{room_id}/device-to-host"))
                        .header(ROOM_TOKEN_HEADER, &token)
                        .json(&sealed.envelope)
                        .send()
                        .await
                        .unwrap();
                    return;
                }
            }
        }
    };
    let req = ios_request(None);
    let patch = compiled_patch(td.path());
    let (ok, ()) = tokio::join!(
        deliver_ios_device_patch_at(
            &req,
            Some(&room_id),
            patch,
            Vec::new(),
            Instant::now(),
            &paths,
            Duration::from_secs(5),
        ),
        device
    );
    assert!(ok.ok, "{ok:?}");
    assert_eq!(ok.reloaded, Some(true));
    assert_eq!((ok.rebound_swift, ok.rebound_objc), (Some(4), Some(1)));
    srv.abort();
}

/// Regression for `02-P1-1`: physical-device hot reload over tunnel must fail (not report `ok: true`)
/// when the device confirms `dlopen` with `rebound_swift + rebound_objc == 0`, and must capture
/// `--screenshot` + `visible_text` over the tunnel when `req.screenshot == true`.
#[tokio::test]
async fn ios_patch_zero_rebound_fails_and_screenshot_captures_over_tunnel() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let hub = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let (scalar, host_kp) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let mut creator = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token));
    let (room_id, token, _, created) = creator
        .create_room_with_keypair(&hub, None, host_kp)
        .await
        .unwrap();
    let secret = created.pair_secret.unwrap();
    crate::tunnel_cli::save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: "https://brisk-otter-4411.trycloudflare.com",
            host_relay_url: Some(&hub),
            room_id: &room_id,
            room_token: &token,
            host_scalar: &scalar,
            pair_secret: &secret,
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();

    let http = xcloom_core::http_client::loopback_client();
    let dev = TunnelKeyPair::generate();
    let (host_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(&host_pub).unwrap();
    assert!(http
        .post(format!("{hub}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev.public_key_x963_b64(),
            pair_hmac: compute_pair_hmac_hex(&token, &room_id, &host_x963, &dev.public_key_x963())
                .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(&secret, &room_id, &host_x963, &dev.public_key_x963())
                    .unwrap(),
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let fp = tunnel_key_fingerprint(&dev.public_key_x963_b64()).unwrap();

    let mut sess = dev
        .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_id, Some(&secret))
        .unwrap();

    // Minimal valid 1x1 RGBA PNG (IHDR + IDAT + IEND).
    let fake_png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    let device = async {
        let mut cursor = 0u64;
        let mut dylib_count = 0usize;
        let mut answered_tree = false;
        while !answered_tree {
            let poll: EdgePollResponse = http
                .get(format!(
                    "{hub}/v1/edge/rooms/{room_id}/device-poll?after_seq={cursor}&wait_ms=5000"
                ))
                .header(ROOM_TOKEN_HEADER, &token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            for item in poll.items {
                cursor = item.seq;
                let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
                let opened = sess.open_envelope(&env).unwrap();
                let raw_bytes = match &opened {
                    xcloom_core::edge_tunnel::OpenedTunnelEnvelope::Inline(b) => b.as_slice(),
                    xcloom_core::edge_tunnel::OpenedTunnelEnvelope::Chunked(_) => &[],
                };
                let ack = if let Ok(v) = serde_json::from_slice::<Value>(raw_bytes) {
                    match v.get("cmd").and_then(Value::as_str) {
                        Some("screenshot") => json!({
                            "ok": true,
                            "ack_seq": env.seq,
                            "kind": "screenshot",
                            "screenshot_png_base64": fake_png_b64,
                        }),
                        Some("tree") => {
                            answered_tree = true;
                            json!({
                                "ok": true,
                                "ack_seq": env.seq,
                                "kind": "tree",
                                "elements": [
                                    { "id": "e1", "label": "Hello Device" }
                                ]
                            })
                        }
                        _ => continue,
                    }
                } else {
                    dylib_count += 1;
                    if dylib_count == 1 {
                        // First push: confirmed dlopen, 0 rebound symbols -> MUST fail!
                        json!({
                            "ok": true,
                            "ack_seq": env.seq,
                            "kind": "dylib_reloaded",
                            "rebound_swift": 0,
                            "rebound_objc": 0
                        })
                    } else {
                        // Second push: confirmed dlopen with 2 rebound symbols -> ok + screenshot + tree!
                        json!({
                            "ok": true,
                            "ack_seq": env.seq,
                            "kind": "dylib_reloaded",
                            "rebound_swift": 2,
                            "rebound_objc": 0
                        })
                    }
                };
                let sealed = sess
                    .seal_payload(&serde_json::to_vec(&ack).unwrap())
                    .unwrap();
                http.post(format!("{hub}/v1/edge/rooms/{room_id}/device-to-host"))
                    .header(ROOM_TOKEN_HEADER, &token)
                    .json(&sealed.envelope)
                    .send()
                    .await
                    .unwrap();
            }
        }
    };

    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let mut req_zero = ios_request(Some(fp.clone()));
    req_zero.repo = repo_dir.clone();
    let patch_zero = compiled_patch(td.path());

    let mut req_shot = ios_request(Some(fp));
    req_shot.repo = repo_dir.clone();
    req_shot.screenshot = true;
    let patch_shot = compiled_patch(td.path());

    let host_flow = async {
        let zero_resp = deliver_ios_device_patch_at(
            &req_zero,
            Some(&room_id),
            patch_zero,
            Vec::new(),
            Instant::now(),
            &paths,
            Duration::from_secs(5),
        )
        .await;
        let shot_resp = deliver_ios_device_patch_at(
            &req_shot,
            Some(&room_id),
            patch_shot,
            Vec::new(),
            Instant::now(),
            &paths,
            Duration::from_secs(5),
        )
        .await;
        (zero_resp, shot_resp)
    };

    let ((zero_resp, shot_resp), ()) = tokio::join!(host_flow, device);
    assert!(
        !zero_resp.ok && zero_resp.reloaded == Some(false),
        "0-rebound physical reload must fail: {zero_resp:?}"
    );
    assert_eq!(zero_resp.rebound_symbols, Some(0));
    assert!(
        zero_resp
            .diagnostics
            .iter()
            .any(|d| d.severity == "error" && d.message.contains("0 symbols")),
        "expected error diagnostic for 0 rebound symbols: {:?}",
        zero_resp.diagnostics
    );

    assert!(
        shot_resp.ok && shot_resp.reloaded == Some(true),
        "{shot_resp:?}"
    );
    let png_path = shot_resp
        .screenshot_path
        .expect("screenshot_path must be populated over tunnel");
    assert!(
        png_path.is_file(),
        "PNG must be written at {}",
        png_path.display()
    );
    assert!(
        shot_resp.visible_text.iter().any(|t| t == "Hello Device"),
        "expected visible_text from tunnel tree, got: {:?}",
        shot_resp.visible_text
    );
    srv.abort();
}

#[test]
fn fallback_rebuild_is_ok_only_after_a_relaunch() {
    assert_eq!(
        fallback_rebuild_outcome("ios-simulator", true),
        (true, None)
    );
    for plat in ["ios", "macos", "ios-simulator"] {
        let (ok, reason) = fallback_rebuild_outcome(plat, false);
        assert!(!ok, "{plat}");
        assert!(reason.is_some());
    }
    assert!(fallback_rebuild_outcome("ios", false)
        .1
        .unwrap()
        .contains("XCLOOM-HOT-NOT-INSTALLED"));
}

#[test]
fn direct_patch_without_a_reload_receipt_is_not_a_success() {
    let out = unconfirmed_reload_outcome(
        Path::new("/r/ContentView.swift"),
        8790,
        &anyhow::anyhow!("connection refused"),
        12.0,
        PathBuf::from("/tmp/p.dylib"),
        Vec::new(),
    );
    assert!(!out.succeeded && !out.reloaded);
    assert_eq!(out.diagnostics[0].severity, "error");
}

#[test]
fn cli_hot_args_wire_room_id_and_accept_device() {
    use clap::Parser;

    #[derive(Parser)]
    struct HotWrapper {
        #[command(flatten)]
        args: crate::args::HotCmdArgs,
    }

    let parsed = HotWrapper::try_parse_from([
        "hot",
        "--reload",
        "--platform",
        "ios",
        "--room-id",
        " rm_cli_99 ",
        "--accept-device",
        " AB12 CD34 EF56 7890 ",
    ])
    .unwrap();
    let req = HotReloadRequest::from_hot_cmd_args(&parsed.args);
    assert_eq!(req.platform.as_deref(), Some("ios"));
    assert_eq!(req.device_tunnel.room_id.as_deref(), Some("rm_cli_99"));
    assert_eq!(
        req.device_tunnel.accept_device.as_deref(),
        Some("AB12 CD34 EF56 7890")
    );
    assert!(req.device_tunnel.interactive);

    let hook_parsed =
        HotWrapper::try_parse_from(["hot", "--hook", "--room-id", "   ", "--accept-device", ""])
            .unwrap();
    let hook_req = HotReloadRequest::from_hot_cmd_args(&hook_parsed.args);
    assert!(hook_req.hook);
    assert!(!hook_req.device_tunnel.interactive);
    assert_eq!(hook_req.device_tunnel.room_id, None);
    assert_eq!(hook_req.device_tunnel.accept_device, None);
}

#[tokio::test]
async fn ios_patch_delivery_failure_keeps_hook_exit_zero_contract() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let mut req = ios_request(None);
    req.hook = true;
    req.device_tunnel.interactive = false;

    let resp = deliver_ios_device_patch_at(
        &req,
        None,
        compiled_patch(td.path()),
        Vec::new(),
        Instant::now(),
        &paths,
        Duration::from_millis(50),
    )
    .await;
    assert!(
        resp.ok,
        "hook mode must keep ok=true so PostToolUse hooks exit 0: {resp:?}"
    );
    assert_eq!(resp.reloaded, Some(false));
    let reason = resp.reason.expect("reason must still record the failure");
    assert!(reason.contains("XCLOOM-HOT-DEVICE-UNSUPPORTED"), "{reason}");
    assert!(reason.contains("--room-id"), "{reason}");
    assert!(!resp.diagnostics.is_empty());
}

#[test]
fn hot_session_room_id_persists_across_skip_initial_build_and_fallback_rebuild() {
    let td = tempfile::tempdir().unwrap();

    // 1. `xcloom dev --device tunnel --skip-initial-build` records the room before any build.
    save_dev_tunnel_hot_session_room(td.path(), "Demo", 8790, "rm_dev_1");
    let after_skip = load_hot_session_state(td.path()).expect("session written");
    assert_eq!(after_skip.room_id.as_deref(), Some("rm_dev_1"));
    assert_eq!(after_skip.platform, "ios");
    assert_eq!(after_skip.scheme, "Demo");

    // 2. Fallback incremental rebuild preserves the saved tunnel room_id instead of wiping it.
    let fallback = build_fallback_hot_session_state(
        Some(&after_skip),
        true,
        FallbackHotSessionMeta {
            scheme: "Demo",
            build_plat: "ios",
            bundle_id: "com.example.demo".to_string(),
            app_path: Some(td.path().join("Demo.app")),
            udid: None,
            hot_port: 8790,
        },
    );
    save_hot_session_state(td.path(), &fallback);
    let after_fallback = load_hot_session_state(td.path()).expect("session preserved");
    assert_eq!(after_fallback.room_id.as_deref(), Some("rm_dev_1"));
    assert_eq!(after_fallback.bundle_id, "com.example.demo");

    // 3. Updating the room in a subsequent `dev --device tunnel --skip-initial-build` keeps
    //    previously recorded bundle_id/app_path while switching to the new room.
    save_dev_tunnel_hot_session_room(td.path(), "", 8790, "rm_dev_2");
    let after_rotate = load_hot_session_state(td.path()).expect("session updated");
    assert_eq!(after_rotate.room_id.as_deref(), Some("rm_dev_2"));
    assert_eq!(after_rotate.bundle_id, "com.example.demo");
    assert_eq!(after_rotate.scheme, "Demo");
}
