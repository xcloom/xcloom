//! Tunnel room safety: nonce state, device approval, generations, redaction, URL policy, and
//! the typed options shared by the CLI and MCP.

use super::*;
use std::collections::BTreeMap;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, PairEdgeRoomRequest, TunnelEnvelope,
};

fn macho_like(marker: &[u8]) -> Vec<u8> {
    let mut v = vec![0xcf, 0xfa, 0xed, 0xfe];
    v.extend(std::iter::repeat_n(0u8, 28));
    v.extend_from_slice(marker);
    v
}

async fn spawn_relay() -> (String, String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (router, create_token) = build_local_edge_relay_router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://127.0.0.1:{port}"), create_token, srv)
}

/// Host polls the relay has answered, so a test can act right after a waiter has seen a state
/// instead of sleeping and hoping it has.
#[derive(Default)]
struct HostPollWatch {
    answered: std::sync::atomic::AtomicUsize,
    notify: tokio::sync::Notify,
}

impl HostPollWatch {
    fn answered(&self) -> usize {
        self.answered.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Return once more than `seen` host polls have been answered.
    async fn wait_past(&self, seen: usize) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.answered() > seen {
                return;
            }
            notified.await;
        }
    }
}

/// [`spawn_relay`] that counts the `host-poll` requests it has answered.
async fn spawn_relay_watching_host_polls() -> (
    String,
    String,
    tokio::task::JoinHandle<()>,
    std::sync::Arc<HostPollWatch>,
) {
    use axum::body::Body;
    use axum::http::Request;
    use axum::middleware::{self, Next};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let watch = std::sync::Arc::new(HostPollWatch::default());
    let mw_watch = std::sync::Arc::clone(&watch);
    let (router, create_token) = build_local_edge_relay_router();
    let router = router.layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let watch = std::sync::Arc::clone(&mw_watch);
            async move {
                let is_host_poll = req.uri().path().ends_with("/host-poll");
                let resp = next.run(req).await;
                if is_host_poll {
                    watch
                        .answered
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    watch.notify.notify_waiters();
                }
                resp
            }
        },
    ));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://127.0.0.1:{port}"), create_token, srv, watch)
}

fn paths_in(dir: &Path) -> TunnelStatePaths {
    TunnelStatePaths::under(dir)
}

async fn start_once(relay: &str, create_token: &str, paths: &TunnelStatePaths) -> Value {
    execute_tunnel_start_with_paths(
        &TunnelStartOptions {
            relay_url: Some(relay.to_string()),
            once: true,
            ..Default::default()
        },
        paths,
        TunnelStartMode::Foreground {
            print: false,
            json: true,
        },
        Some(create_token),
    )
    .await
    .unwrap()
}

fn env_file(start: &Value) -> BTreeMap<String, String> {
    fs::read_to_string(start["device_env_file"].as_str().unwrap())
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.into(), v.into())))
        .collect()
}

/// Pair a device key with the room the way the app does (room token + pair secret proofs).
async fn pair_device(relay: &str, start: &Value) -> TunnelKeyPair {
    let env = env_file(start);
    let room_id = start["room_id"].as_str().unwrap();
    let (host_x963, _) =
        TunnelKeyPair::parse_peer_public_key_x963_b64(&env["XCLOOM_HOST_PUBKEY"]).unwrap();
    let dev = TunnelKeyPair::generate();
    let token = &env["XCLOOM_ROOM_TOKEN"];
    let secret = &env["XCLOOM_PAIR_SECRET"];
    let resp = xcloom_core::http_client::loopback_client()
        .post(format!("{relay}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev.public_key_x963_b64(),
            pair_hmac: compute_pair_hmac_hex(token, room_id, &host_x963, &dev.public_key_x963())
                .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(secret, room_id, &host_x963, &dev.public_key_x963()).unwrap(),
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(secret).unwrap()),
        })
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    dev
}

fn opts(dylib: &Path, room_id: &str) -> TunnelPushOptions {
    TunnelPushOptions {
        dylib_path: dylib.to_path_buf(),
        room_id: Some(room_id.to_string()),
        ..Default::default()
    }
}

fn never(_: &str, _: &str) -> Option<bool> {
    None
}

#[tokio::test]
async fn push_refuses_rooms_without_local_sequence_state() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let dylib = td.path().join("p.dylib");
    fs::write(&dylib, macho_like(b"x")).unwrap();
    // A room id and host key from elsewhere: restarting at seq 1 would reuse nonces.
    let mut foreign = opts(&dylib, "rm_from_another_host");
    foreign.relay_url = Some("http://127.0.0.1:9".into());
    foreign.room_token = Some("rtk_foreign".into());
    foreign.host_secret_hex = Some("11".repeat(32));
    let err = push_dylib_with(&foreign, &paths, None, &never)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("XCLOOM-TUNNEL-NO-LOCAL-STATE"),
        "{err:#}"
    );

    // A known room with a different host key is refused for the same reason.
    let (relay, create_token, srv) = spawn_relay().await;
    let start = start_once(&relay, &create_token, &paths).await;
    let mut other_key = opts(&dylib, start["room_id"].as_str().unwrap());
    other_key.host_secret_hex = Some("22".repeat(32));
    let err = push_dylib_with(&other_key, &paths, None, &never)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("does not match the host key"));
    srv.abort();
}

#[tokio::test]
async fn push_without_any_room_points_to_tunnel_start_instead_of_waiting() {
    let td = tempfile::tempdir().unwrap();
    let dylib = td.path().join("p.dylib");
    fs::write(&dylib, macho_like(b"x")).unwrap();
    let started = Instant::now();
    let err = push_dylib_with(
        &TunnelPushOptions {
            dylib_path: dylib,
            relay_url: Some("http://127.0.0.1:9".into()),
            ..Default::default()
        },
        &paths_in(td.path()),
        None,
        &never,
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("xcloom tunnel start"),
        "{err:#}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "must not wait for a pairing"
    );
}

#[tokio::test]
async fn approval_is_saved_per_room_and_a_different_device_is_refused() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let (relay, create_token, srv) = spawn_relay().await;
    let start = start_once(&relay, &create_token, &paths).await;
    let room_id = start["room_id"].as_str().unwrap().to_string();
    let dylib = td.path().join("p.dylib");
    fs::write(&dylib, macho_like(b"gen")).unwrap();

    assert!(execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some(room_id.clone()),
            device: "not-a-fingerprint".into(),
        },
        &paths,
    )
    .await
    .is_err());

    let dev = pair_device(&relay, &start).await;
    let fp = tunnel_key_fingerprint(&dev.public_key_x963_b64()).unwrap();
    // A wrong --accept-device is refused before anything is reserved or sent.
    let mut wrong = opts(&dylib, &room_id);
    wrong.accept_device = Some("0000 0000 0000 0000".into());
    let err = push_dylib_with(&wrong, &paths, None, &never)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("XCLOOM-TUNNEL-DEVICE-MISMATCH"));

    let approved = execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some(room_id.clone()),
            device: fp.to_lowercase().replace(' ', ""),
        },
        &paths,
    )
    .await
    .unwrap();
    assert_eq!(approved["device_fingerprint"].as_str(), Some(fp.as_str()));
    let pushed = push_dylib_with(&opts(&dylib, &room_id), &paths, None, &never)
        .await
        .unwrap();
    assert_eq!(pushed["device_approval"].as_str(), Some("saved"));
    assert_eq!(pushed["generation"].as_u64(), Some(1));

    // An explicit generation that is not newer is refused (the device would see a replay).
    let mut stale = opts(&dylib, &room_id);
    stale.generation = Some(1);
    let err = push_dylib_with(&stale, &paths, None, &never)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("not newer"), "{err:#}");

    // Approving another fingerprint for the same room is refused.
    let err = execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some(room_id.clone()),
            device: "ABCD ABCD ABCD ABCD".into(),
        },
        &paths,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("XCLOOM-TUNNEL-DEVICE-CHANGED"));
    srv.abort();
}

#[tokio::test]
async fn status_validates_the_relay_url_before_sending_a_token_and_redacts_secrets() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let err = execute_tunnel_status(
        &TunnelStatusOptions {
            relay_url: Some("http://relay.example.com".into()),
            room_id: Some("rm_x".into()),
            room_token: Some("rtk_secret".into()),
            ..Default::default()
        },
        &paths,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("must use https://"), "{err:#}");

    let (relay, create_token, srv) = spawn_relay().await;
    let start = start_once(&relay, &create_token, &paths).await;
    let env = env_file(&start);
    let start_text = start.to_string();
    for key in SECRET_ENV_KEYS {
        assert!(
            !start_text.contains(env[key].as_str()),
            "{key} in start JSON"
        );
        assert!(!start["device_env"].as_object().unwrap().contains_key(key));
    }
    let dev = pair_device(&relay, &start).await;
    let status = execute_tunnel_status(&TunnelStatusOptions::default(), &paths)
        .await
        .unwrap();
    assert_eq!(status["paired"].as_bool(), Some(true));
    assert_eq!(
        status["device_fingerprint"].as_str(),
        Some(
            tunnel_key_fingerprint(&dev.public_key_x963_b64())
                .unwrap()
                .as_str()
        )
    );
    assert_eq!(status["device_approved"].as_bool(), Some(false));
    let status_text = status.to_string();
    for key in SECRET_ENV_KEYS {
        assert!(
            !status_text.contains(env[key].as_str()),
            "{key} in status JSON"
        );
    }
    srv.abort();
}

#[tokio::test]
async fn mcp_options_are_typed_once_is_honored_and_local_rooms_are_forgotten_on_stop() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    // `port` beyond u16 is an error, never a silent truncation.
    let err = run_mcp_tunnel(&json!({
        "action": "start",
        "port": 70000,
        "state_dir": state_dir,
    }))
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("u16"), "{err:#}");
    // `once` applies to MCP too: a local hub would die with the call.
    let err = run_mcp_tunnel(&json!({ "action": "start", "once": true, "state_dir": state_dir }))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("--once"), "{err:#}");
    let err = run_mcp_tunnel(&json!({ "action": "launch" }))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("unknown variant"), "{err:#}");

    let started: Value = serde_json::from_str(
        &run_mcp_tunnel(&json!({ "action": "start", "state_dir": state_dir }))
            .await
            .unwrap(),
    )
    .unwrap();
    let room_id = started["room_id"].as_str().unwrap().to_string();
    let paths = TunnelStatePaths::under(&state_dir);
    assert!(paths.active_file.is_file());
    let link_file = PathBuf::from(started["pair_link_file"].as_str().unwrap());
    let png_file = PathBuf::from(started["pair_qr_png_file"].as_str().unwrap());
    assert!(fs::read_to_string(&link_file)
        .unwrap()
        .starts_with("xcloom://edge-pair?"));
    assert!(
        fs::read(&png_file)
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n"),
        "pairing handout must include a valid PNG QR file"
    );
    let stopped: Value = serde_json::from_str(
        &run_mcp_tunnel(&json!({ "action": "stop", "room_id": room_id }))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stopped["stopped"].as_u64(), Some(1));
    assert!(
        !paths.active_file.exists(),
        "active room must be cleared once its hub stops"
    );
    assert!(
        !link_file.exists(),
        "pairing files of a dead room are removed"
    );
    assert!(
        !png_file.exists(),
        "pairing PNG QR file of a dead room must be removed"
    );
    assert!(load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some(&room_id)
    )
    .is_none());
}

#[test]
fn push_options_deserialize_from_mcp_json_with_cli_defaults() {
    let o: TunnelPushOptions = serde_json::from_value(json!({
        "action": "push_dylib",
        "dylib_path": "/tmp/p.dylib",
        "generation": 7,
        "accept_device": "AB12 CD34 EF56 7890",
        "state_dir": "/tmp/s",
    }))
    .unwrap();
    assert_eq!(o.dylib_path, PathBuf::from("/tmp/p.dylib"));
    assert_eq!(o.generation, Some(7));
    assert_eq!(o.ack_timeout(), Some(Duration::from_secs(20)));
    assert!(serde_json::from_value::<TunnelPushOptions>(json!({ "generation": -1 })).is_err());
    let stop: TunnelStopOptions = serde_json::from_value(json!({ "port": 8443 })).unwrap();
    assert_eq!(stop.port, Some(8443));
}

#[test]
fn loopback_relays_are_refused_for_physical_devices() {
    for url in [
        "http://127.0.0.1:8080",
        "http://localhost:1",
        "http://[::1]:2",
    ] {
        let err = ensure_device_reachable_relay(url, "test").unwrap_err();
        assert!(format!("{err:#}").contains("XCLOOM-TUNNEL-LOOPBACK-RELAY"));
    }
    assert!(ensure_device_reachable_relay("https://abc.trycloudflare.com", "test").is_ok());
}

#[tokio::test]
async fn tunnel_status_bounds_oversized_poll_error_bodies() {
    use axum::{http::StatusCode, routing::get, Router};

    let oversized = "X".repeat(MAX_RELAY_ERROR_BODY_BYTES * 4);
    let body_for_route = oversized.clone();
    let app = Router::new()
        .route(
            "/v1/edge/health",
            get(|| async { axum::Json(json!({"ok": true})) }),
        )
        .route(
            "/v1/edge/rooms/rm_err/host-poll",
            get(move || {
                let body = body_for_route.clone();
                async move { (StatusCode::BAD_GATEWAY, body) }
            }),
        );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let err = execute_tunnel_status(
        &TunnelStatusOptions {
            relay_url: Some(base),
            room_id: Some("rm_err".into()),
            room_token: Some("rtk_err".into()),
            ..Default::default()
        },
        &paths,
    )
    .await
    .expect_err("HTTP 502 on host-poll must error");
    let msg = format!("{err:#}");
    assert!(msg.contains("502"), "{msg}");
    assert!(
        msg.len() <= MAX_RELAY_ERROR_BODY_BYTES + 128,
        "error message must cap the relay body at {MAX_RELAY_ERROR_BODY_BYTES} bytes, got {} bytes",
        msg.len()
    );
    assert!(
        msg.len() < oversized.len(),
        "oversized relay error body must be truncated"
    );
    srv.abort();
}

#[tokio::test]
async fn persistent_host_identity_is_reused_by_default_and_ephemeral_flag_opts_out() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let (relay, create_token, srv) = spawn_relay().await;

    let first = start_once(&relay, &create_token, &paths).await;
    let second = start_once(&relay, &create_token, &paths).await;
    assert_eq!(
        first["host_pubkey_x963_b64"], second["host_pubkey_x963_b64"],
        "persistent host identity must be reused across rooms by default"
    );
    assert_eq!(first["host_fingerprint"], second["host_fingerprint"]);
    assert_eq!(first["persistent_host_key"], json!(true));
    assert!(paths.host_identity_file().is_file());

    let eph = execute_tunnel_start_with_paths(
        &TunnelStartOptions {
            relay_url: Some(relay.clone()),
            once: true,
            ephemeral_host_key: true,
            ..Default::default()
        },
        &paths,
        TunnelStartMode::Foreground {
            print: false,
            json: true,
        },
        Some(&create_token),
    )
    .await
    .unwrap();
    assert_ne!(eph["host_pubkey_x963_b64"], first["host_pubkey_x963_b64"]);
    assert_eq!(eph["persistent_host_key"], json!(false));

    srv.abort();
}

#[tokio::test]
async fn trusted_device_auto_approves_on_new_room_until_revoked() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let (relay, create_token, srv) = spawn_relay().await;

    // Room 1: pair a device and approve it explicitly.
    let room1 = start_once(&relay, &create_token, &paths).await;
    let room1_id = room1["room_id"].as_str().unwrap().to_string();
    let dev = pair_device(&relay, &room1).await;
    let dev_pub = dev.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();

    execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some(room1_id),
            device: dev_fp.clone(),
        },
        &paths,
    )
    .await
    .unwrap();

    // Room 2 on the same Mac (persistent host key) with the same device pubkey -> auto-approved!
    let room2 = start_once(&relay, &create_token, &paths).await;
    let room2_id = room2["room_id"].as_str().unwrap().to_string();
    let approved_fp = approve_room_device(&paths, &room2_id, &dev_pub, None, &never)
        .await
        .expect("previously trusted device must auto-approve without prompt");
    assert_eq!(approved_fp, dev_fp);

    // Listing trusted devices shows our device; revoking removes it.
    let listed = pairing::execute_tunnel_devices(None, &paths).unwrap();
    assert_eq!(listed["devices"].as_array().unwrap().len(), 1);
    let revoked = pairing::execute_tunnel_devices(Some(&dev_fp), &paths).unwrap();
    assert_eq!(revoked["removed_count"], json!(1));

    // Room 3 after revocation MUST NOT auto-approve without prompt or `--accept-device`.
    let room3 = start_once(&relay, &create_token, &paths).await;
    let room3_id = room3["room_id"].as_str().unwrap().to_string();
    let err = approve_room_device(&paths, &room3_id, &dev_pub, None, &never)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("XCLOOM-TUNNEL-DEVICE-UNCONFIRMED"),
        "{err:#}"
    );

    srv.abort();
}

/// `--wait` and `--wait-seq` against a local relay. The timeout case is
/// `edge_cli_tests::tunnel_status_wait_times_out_cleanly_on_an_unpaired_room`.
#[tokio::test]
async fn tunnel_status_wait_blocks_until_paired_and_until_wait_seq() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let (relay, create_token, srv, host_polls) = spawn_relay_watching_host_polls().await;
    let start = start_once(&relay, &create_token, &paths).await;
    let room_id = start["room_id"].as_str().unwrap().to_string();

    // 1. `--wait` blocks while unpaired, then returns `paired: true` as soon as the device pairs.
    //    The device pairs only after the waiter's first poll has been answered (unpaired).
    let polls_before_wait = host_polls.answered();
    let relay_for_pair = relay.clone();
    let start_for_pair = start.clone();
    let pair_watch = std::sync::Arc::clone(&host_polls);
    let pair_task = tokio::spawn(async move {
        pair_watch.wait_past(polls_before_wait).await;
        pair_device(&relay_for_pair, &start_for_pair).await
    });
    // Poll every few milliseconds instead of the CLI's 250 ms: the relay is local.
    let fast_poll = status_wait::StatusWaitPolling {
        initial: Duration::from_millis(5),
        max: Duration::from_millis(20),
        timeout_override: None,
    };
    let waited = execute_tunnel_status(
        &TunnelStatusOptions {
            room_id: Some(room_id.clone()),
            wait: true,
            timeout_secs: 10,
            poll: fast_poll,
            ..Default::default()
        },
        &paths,
    )
    .await
    .unwrap();
    let dev = pair_task.await.unwrap();
    assert_eq!(waited["paired"], json!(true));
    assert!(
        host_polls.answered() >= polls_before_wait + 2,
        "--wait must have polled the unpaired room before seeing it paired"
    );
    assert_eq!(
        waited["device_fingerprint"].as_str(),
        Some(
            tunnel_key_fingerprint(&dev.public_key_x963_b64())
                .unwrap()
                .as_str()
        )
    );

    // 2. `--wait-seq 1` waits until the device polls past seq 1 (`device_cursor_seq >= 1`).
    let env = env_file(&start);
    let room_token = env["XCLOOM_ROOM_TOKEN"].clone();
    let secret = env["XCLOOM_PAIR_SECRET"].clone();
    let (host_x963, _) =
        TunnelKeyPair::parse_peer_public_key_x963_b64(&env["XCLOOM_HOST_PUBKEY"]).unwrap();
    let saved =
        load_attachable_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, &room_id)
            .unwrap();
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .defer_device_ack_to_caller()
        .with_restored_state(&saved.session_state)
        .unwrap();
    host.attach_existing_room(
        &saved.host_relay_url,
        &saved.room_id,
        &saved.room_token,
        saved.host_kp.clone(),
        Some(&saved.pair_secret),
    )
    .unwrap();
    host.wait_for_pair(Duration::from_secs(5)).await.unwrap();
    let metrics = host
        .push_payload_bytes(TunnelPayloadKind::ControlJson, br#"{"cmd":"tree"}"#)
        .await
        .unwrap();
    assert_eq!(metrics.seq, 1);

    let relay_for_poll = relay.clone();
    let room_for_poll = room_id.clone();
    let tok_for_poll = room_token.clone();
    // The device polls only after the waiter's first poll has been answered (cursor still 0).
    let polls_before_seq_wait = host_polls.answered();
    let poll_watch = std::sync::Arc::clone(&host_polls);
    let poll_task = tokio::spawn(async move {
        poll_watch.wait_past(polls_before_seq_wait).await;
        let http = xcloom_core::http_client::loopback_client();
        let mut dev_sess = dev
            .derive_session_with_secret(
                TunnelRole::Device,
                &host_x963,
                &room_for_poll,
                Some(&secret),
            )
            .unwrap();
        let poll: EdgePollResponse = http
            .get(format!(
                "{relay_for_poll}/v1/edge/rooms/{room_for_poll}/device-poll?after_seq=0&wait_ms=1000"
            ))
            .header(ROOM_TOKEN_HEADER, &tok_for_poll)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let item = poll.items.into_iter().next().unwrap();
        let env_msg: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
        let _ = dev_sess.open_envelope(&env_msg).unwrap();
        let _ = http
            .get(format!(
                "{relay_for_poll}/v1/edge/rooms/{room_for_poll}/device-poll?after_seq={}&wait_ms=0",
                item.seq
            ))
            .header(ROOM_TOKEN_HEADER, &tok_for_poll)
            .send()
            .await
            .unwrap();
    });

    let seq_status = execute_tunnel_status(
        &TunnelStatusOptions {
            room_id: Some(room_id),
            wait_seq: Some(1),
            timeout_secs: 10,
            poll: fast_poll,
            ..Default::default()
        },
        &paths,
    )
    .await
    .unwrap();
    poll_task.await.unwrap();
    assert!(
        host_polls.answered() >= polls_before_seq_wait + 2,
        "--wait-seq must have polled before the device's cursor moved"
    );
    assert!(
        seq_status["room"]["device_cursor_seq"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    srv.abort();
}

#[tokio::test]
async fn interleaved_cross_process_sends_preserve_monotonic_tx_seq_and_catch_up_from_live_cursor() {
    let td = tempfile::tempdir().unwrap();
    let paths = paths_in(td.path());
    let (relay, create_token, srv) = spawn_relay().await;
    let start = start_once(&relay, &create_token, &paths).await;
    let room_id = start["room_id"].as_str().unwrap().to_string();
    let env = env_file(&start);
    let room_token = env["XCLOOM_ROOM_TOKEN"].clone();
    let secret = env["XCLOOM_PAIR_SECRET"].clone();
    let (host_x963, _) =
        TunnelKeyPair::parse_peer_public_key_x963_b64(&env["XCLOOM_HOST_PUBKEY"]).unwrap();
    let dev_kp = pair_device(&relay, &start).await;
    let mut dev_sess = dev_kp
        .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_id, Some(&secret))
        .unwrap();

    let saved_a =
        load_attachable_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, &room_id)
            .unwrap();
    let mut handle_a = EdgeTunnelHostClient::new()
        .unwrap()
        .defer_device_ack_to_caller()
        .with_restored_state(&saved_a.session_state)
        .unwrap();
    handle_a
        .attach_existing_room(
            &saved_a.host_relay_url,
            &saved_a.room_id,
            &saved_a.room_token,
            saved_a.host_kp.clone(),
            Some(&saved_a.pair_secret),
        )
        .unwrap();
    handle_a
        .wait_for_pair(Duration::from_secs(5))
        .await
        .unwrap();

    let saved_b =
        load_attachable_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, &room_id)
            .unwrap();
    let mut handle_b = EdgeTunnelHostClient::new()
        .unwrap()
        .defer_device_ack_to_caller()
        .with_restored_state(&saved_b.session_state)
        .unwrap();
    handle_b
        .attach_existing_room(
            &saved_b.host_relay_url,
            &saved_b.room_id,
            &saved_b.room_token,
            saved_b.host_kp.clone(),
            Some(&saved_b.pair_secret),
        )
        .unwrap();
    handle_b
        .wait_for_pair(Duration::from_secs(5))
        .await
        .unwrap();

    let mut sent_seqs = Vec::new();
    for (i, use_a) in [true, false, true, false].into_iter().enumerate() {
        let client = if use_a { &mut handle_a } else { &mut handle_b };
        sync_room_tx_state_at(
            &paths.rooms_dir,
            &paths.active_file,
            &room_id,
            client,
            true,
            false,
        )
        .await
        .unwrap();
        let body = format!(r#"{{"cmd":"ping","turn":{i}}}"#);
        let m = client
            .push_payload_bytes(TunnelPayloadKind::ControlJson, body.as_bytes())
            .await
            .unwrap();
        sync_room_tx_state_at(
            &paths.rooms_dir,
            &paths.active_file,
            &room_id,
            client,
            false,
            false,
        )
        .await
        .unwrap();
        sent_seqs.push(m.seq);
    }
    assert_eq!(
        sent_seqs,
        vec![1, 2, 3, 4],
        "interleaved sends must be strictly monotonic"
    );

    let http = xcloom_core::http_client::loopback_client();
    let poll: EdgePollResponse = http
        .get(format!(
            "{relay}/v1/edge/rooms/{room_id}/device-poll?after_seq=0&wait_ms=1000"
        ))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poll.items.len(), 4);
    let mut rx_seqs = Vec::new();
    let mut last_relay_seq = 0u64;
    for item in poll.items {
        last_relay_seq = item.seq;
        let env_msg: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
        rx_seqs.push(env_msg.seq);
        dev_sess
            .open_envelope(&env_msg)
            .expect("device replay guard must accept strictly increasing seqs");
    }
    assert_eq!(rx_seqs, vec![1, 2, 3, 4]);
    let _ = http
        .get(format!(
            "{relay}/v1/edge/rooms/{room_id}/device-poll?after_seq={last_relay_seq}&wait_ms=0"
        ))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .send()
        .await
        .unwrap();

    // Rewind saved `next_tx_seq` to 1 on disk while relay has `device_cursor_seq == 4`.
    let mut stale =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room_id))
            .unwrap();
    stale.session_state.next_tx_seq = 1;
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &stale).unwrap();

    let saved_c =
        load_attachable_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, &room_id)
            .unwrap();
    let mut handle_c = EdgeTunnelHostClient::new()
        .unwrap()
        .defer_device_ack_to_caller()
        .with_restored_state(&saved_c.session_state)
        .unwrap();
    handle_c
        .attach_existing_room(
            &saved_c.host_relay_url,
            &saved_c.room_id,
            &saved_c.room_token,
            saved_c.host_kp.clone(),
            Some(&saved_c.pair_secret),
        )
        .unwrap();
    handle_c
        .wait_for_pair(Duration::from_secs(5))
        .await
        .unwrap();
    assert!(handle_c.observed_device_cursor_seq() >= 4);

    sync_room_tx_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        &room_id,
        &mut handle_c,
        true,
        false,
    )
    .await
    .unwrap();
    let fifth = handle_c
        .push_payload_bytes(
            TunnelPayloadKind::ControlJson,
            br#"{"cmd":"ping","turn":5}"#,
        )
        .await
        .unwrap();
    assert_eq!(
        fifth.seq, 5,
        "live device_cursor_seq floor must jump past already-delivered seqs"
    );

    let poll2: EdgePollResponse = http
        .get(format!(
            "{relay}/v1/edge/rooms/{room_id}/device-poll?after_seq={last_relay_seq}&wait_ms=1000"
        ))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item5 = poll2.items.into_iter().next().unwrap();
    let env5: TunnelEnvelope = serde_json::from_value(item5.envelope).unwrap();
    assert_eq!(env5.seq, 5);
    dev_sess
        .open_envelope(&env5)
        .expect("seq 5 must pass device replay guard");

    srv.abort();
}

#[tokio::test]
async fn sm4_p0_3_revoked_device_blocked_on_saved_room_and_not_resurrected_by_rotation() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());

    let (host_scalar, host_kp) = generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let host_fp = tunnel_key_fingerprint(&host_pub).unwrap();
    let dev_kp = TunnelKeyPair::generate();
    let dev_pub = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();

    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: "https://relay.example",
            host_relay_url: None,
            room_id: "rm_rev_1",
            room_token: "rtk_rev_1",
            host_scalar: &host_scalar,
            pair_secret: "strong-pair-secret-0123456789abcdef",
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();

    // Approve device on room + trusted-devices.json.
    execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some("rm_rev_1".into()),
            device: dev_fp.clone(),
        },
        &paths,
    )
    .await
    .unwrap();
    TrustedDeviceRegistry::record_approved_at(
        &paths.trusted_devices_file(),
        &dev_fp,
        Some(&dev_pub),
        Some(&host_fp),
    )
    .unwrap();

    // Now revoke the compromised device!
    let rev = pairing::execute_tunnel_devices(Some(&dev_fp), &paths).unwrap();
    assert_eq!(rev["ok"], json!(true));

    // 1. Saved room & active-tunnel.json must have approved_device_fingerprint cleared.
    let saved_after =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some("rm_rev_1"))
            .unwrap();
    assert_eq!(
        saved_after.approved_device_fingerprint, None,
        "SM4-P0-3: --revoke must clear approved_device_fingerprint on saved room"
    );
    let active_raw = fs::read_to_string(&paths.active_file).unwrap();
    let active_after: SavedTunnelRoomState = serde_json::from_str(&active_raw).unwrap();
    assert_eq!(
        active_after.approved_device_fingerprint, None,
        "SM4-P0-3: --revoke must clear approved_device_fingerprint on active-tunnel.json"
    );

    // 2. Even if a stale in-memory caller still passes `saved_fingerprint = Some(&dev_fp)` (or a
    //    permissive confirm callback), approve_device_with_registry MUST reject the revoked device
    //    unless `--accept-device` explicitly re-approves it!
    let err = pairing::approve_device_with_registry(
        &paths,
        "rm_rev_1",
        &host_pub,
        &dev_pub,
        Some(&dev_fp),
        None,
        &|_, _| Some(true),
    )
    .expect_err("SM4-P0-3: revoked device must be rejected BEFORE checking saved_fingerprint");
    assert!(
        format!("{err:#}").contains("REVOKED") || format!("{err:#}").contains("revoked"),
        "expected revocation error, got: {err:#}"
    );

    // 3. save_rotated_room must NEVER resurrect a revoked fingerprint into trusted-devices.json!
    let (relay_router, create_tok) = xcloom_edge_relay::build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_router).await;
    });
    let mut client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_auto_rotate(false);
    let (rm2, tok2, _, payload2) = client
        .create_room_with_keypair(&base, None, host_kp.clone())
        .await
        .unwrap();
    let sec2 = payload2.pair_secret.clone().unwrap();
    let http = xcloom_core::http_client::loopback_client();
    let pair_resp = http
        .post(format!("{base}/v1/edge/rooms/{rm2}/pair"))
        .header(ROOM_TOKEN_HEADER, &tok2)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub.clone(),
            pair_hmac: compute_pair_hmac_hex(
                &tok2,
                &rm2,
                &host_kp.public_key_x963(),
                &dev_kp.public_key_x963(),
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &sec2,
                    &rm2,
                    &host_kp.public_key_x963(),
                    &dev_kp.public_key_x963(),
                )
                .unwrap(),
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&sec2).unwrap()),
        })
        .send()
        .await
        .unwrap();
    assert!(pair_resp.status().is_success());
    client.wait_for_pair(Duration::from_secs(3)).await.unwrap();

    let rot = xcloom_sim::tunnel_client::RoomRotation {
        old_room_id: "rm_rev_1".into(),
        pair_payload: payload2,
        host_secret_scalar: host_scalar,
    };
    rotation::save_rotated_room(&paths, "rm_rev_1", &rot, &client).unwrap();

    let reg = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file()).unwrap();
    assert!(
        !reg.contains_fingerprint(&dev_fp, Some(&host_fp)),
        "SM4-P0-3: save_rotated_room must NEVER resurrect revoked device into trusted-devices.json"
    );
    srv.abort();
}
