use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, PairEdgeRoomRequest, CHUNK_PLAINTEXT_BYTES,
};
use xcloom_edge_relay::spawn_local_edge_relay;

/// High-entropy fixed pairing secret for deterministic tests (>= 128 bits).
const TEST_PAIR_SECRET: &str = "kR7vQ2xN9pL4wT6yH3mB8cJ5dF1gZ0sA";

/// Pair request a genuine device holding `secret` would send.
fn device_pair_request(
    room_token: &str,
    room_id: &str,
    host_pub: &[u8],
    dev_kp: &TunnelKeyPair,
    secret: &str,
) -> PairEdgeRoomRequest {
    PairEdgeRoomRequest {
        device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
        pair_hmac: compute_pair_hmac_hex(room_token, room_id, host_pub, &dev_kp.public_key_x963())
            .unwrap(),
        pair_secret_hmac: Some(
            compute_pair_hmac_hex(secret, room_id, host_pub, &dev_kp.public_key_x963()).unwrap(),
        ),
        pair_gate: Some(compute_relay_pair_gate_hex(secret).unwrap()),
    }
}

#[test]
fn pair_url_percent_encodes_every_non_unreserved_query_byte() {
    let payload = EdgeTunnelPairPayload::new(
        "https://edge.example.com:8443/r",
        "rm_1.a~b",
        "t k&n",
        "BA+/==",
        "\u{e9}#?",
    );
    assert_eq!(
        payload.pair_url,
        "xcloom://edge-pair?relay=https%3A%2F%2Fedge.example.com%3A8443%2Fr&room=rm_1.a~b\
         &token=t%20k%26n&host_pub=BA%2B%2F%3D%3D&secret=%C3%A9%23%3F"
    );
}

#[test]
fn pair_payload_env_vars_and_url_normalization_invariants() {
    assert_eq!(
        normalize_relay_base_url(" https://edge.example.com/ ").unwrap(),
        "https://edge.example.com"
    );
    assert!(normalize_relay_base_url("").is_err());
    assert!(normalize_relay_base_url("ftp://edge.example.com").is_err());
    assert!(normalize_relay_base_url("https://edge.example.com/bad\nline").is_err());

    assert_eq!(
        TunnelPayloadKind::from("dylib"),
        TunnelPayloadKind::HotDylib
    );
    assert_eq!(
        TunnelPayloadKind::from("control_json"),
        TunnelPayloadKind::ControlJson
    );
    assert_eq!(
        TunnelPayloadKind::from(TunnelFrameKind::Inline),
        TunnelPayloadKind::RawBytes
    );

    let payload = EdgeTunnelPairPayload {
        relay_url: "https://edge.example.com".into(),
        room_id: "rm_demo1".into(),
        room_token: "rtk_demo1".into(),
        host_pubkey_x963_b64: "BA==".into(),
        pair_secret: Some("pin42".into()),
        pair_url: "xcloom://edge-pair?room=rm_demo1".into(),
    };
    let vars = payload.device_env_vars(true);
    assert!(vars.contains(&(
        "XCLOOM_TUNNEL_URL".into(),
        "https://edge.example.com".into()
    )));
    assert!(vars.contains(&("XCLOOM_ROOM_ID".into(), "rm_demo1".into())));
    assert!(vars.contains(&("XCLOOM_LAN_DISABLE".into(), "1".into())));
}

#[tokio::test]
async fn pair_secret_mitm_rejected_and_restored_state_preserves_monotonic_tx_seq() {
    let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let http = shared_tunnel_http_client().unwrap();

    // 1. Forged relay/MITM omitting or forging `pair_secret_hmac` is rejected BEFORE deriving key!
    let mut host_mitm = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok.clone()));
    let (rid1, rtok1, hkp1, _) = host_mitm
        .create_room(&base, Some(TEST_PAIR_SECRET))
        .await
        .unwrap();
    let rogue_kp = TunnelKeyPair::generate();
    let relay_hmac = compute_pair_hmac_hex(
        &rtok1,
        &rid1,
        &hkp1.public_key_x963(),
        &rogue_kp.public_key_x963(),
    )
    .unwrap();
    let forged_sec_hmac = compute_pair_hmac_hex(
        "wrong-pin",
        &rid1,
        &hkp1.public_key_x963(),
        &rogue_kp.public_key_x963(),
    )
    .unwrap();
    // A MITM relay can bypass its own pair gate, so model it with a valid gate but forged secret HMAC.
    http.post(format!("{base}/v1/edge/rooms/{rid1}/pair"))
        .header(ROOM_TOKEN_HEADER, &rtok1)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: rogue_kp.public_key_x963_b64(),
            pair_hmac: relay_hmac,
            pair_secret_hmac: Some(forged_sec_hmac),
            pair_gate: Some(compute_relay_pair_gate_hex(TEST_PAIR_SECRET).unwrap()),
        })
        .send()
        .await
        .unwrap();
    let err = host_mitm
        .wait_for_pair(Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("pair_secret_hmac"),
        "unexpected MITM error: {err}"
    );
    assert!(!host_mitm.is_paired());

    // 2. Genuine `pair_secret` + `export_state` / `with_restored_state` across multi-push CLI invocations!
    // This test exercises nonce/seq continuity only, so it explicitly opts out of receipts.
    let mut host1 = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok.clone()))
        .with_ack_timeout(None);
    let (rid2, rtok2, hkp2, _) = host1
        .create_room(&base, Some(TEST_PAIR_SECRET))
        .await
        .unwrap();
    let dev_kp = TunnelKeyPair::generate();
    http.post(format!("{base}/v1/edge/rooms/{rid2}/pair"))
        .header(ROOM_TOKEN_HEADER, &rtok2)
        .json(&device_pair_request(
            &rtok2,
            &rid2,
            &hkp2.public_key_x963(),
            &dev_kp,
            TEST_PAIR_SECRET,
        ))
        .send()
        .await
        .unwrap();

    host1.wait_for_pair(Duration::from_secs(2)).await.unwrap();
    let mut blob1 = vec![0u8; CHUNK_PLAINTEXT_BYTES + 64];
    let mut rng = 0x9988_7766_5544_3322u64;
    for c in blob1.as_chunks_mut::<8>().0 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        *c = rng.to_le_bytes();
    }
    let m1 = host1
        .push_payload_bytes(TunnelPayloadKind::RawBytes, &blob1)
        .await
        .unwrap();
    assert_eq!(m1.seq, 1);
    assert_eq!(m1.chunks_uploaded, 2);

    let saved_state = host1.export_state();
    assert_eq!(saved_state.next_tx_seq, 2);

    // Reconstruct a second `EdgeTunnelHostClient` from persisted state (simulating second CLI call)
    let mut host2 = EdgeTunnelHostClient::new()
        .unwrap()
        .with_ack_timeout(None)
        .with_restored_state(&saved_state)
        .unwrap();
    assert_eq!(host2.next_tx_seq(), 2);
    host2
        .attach_existing_room(&base, &rid2, &rtok2, hkp2, Some(TEST_PAIR_SECRET))
        .unwrap();
    host2.wait_for_pair(Duration::from_secs(2)).await.unwrap();

    let mut blob2 = blob1.clone();
    blob2[CHUNK_PLAINTEXT_BYTES] ^= 0xAA;
    let m2 = host2
        .push_payload_bytes(TunnelPayloadKind::RawBytes, &blob2)
        .await
        .unwrap();
    assert_eq!(
        m2.seq, 2,
        "must advance to seq=2 and NEVER reuse seq=1 nonce"
    );
    assert_eq!(m2.chunks_uploaded, 1);
    assert_eq!(m2.chunks_skipped, 1);

    relay_task.abort();
}

#[tokio::test]
async fn host_client_denies_cross_origin_redirects_without_leaking_room_token() {
    let leaked_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = leaked_hits.clone();
    let canary_app = axum::Router::new().route(
        "/steal",
        axum::routing::any(move |headers: axum::http::HeaderMap| {
            let h = hits_clone.clone();
            async move {
                if headers.contains_key(ROOM_TOKEN_HEADER) {
                    h.fetch_add(1, Ordering::SeqCst);
                }
                "stolen"
            }
        }),
    );
    let canary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canary_port = canary_listener.local_addr().unwrap().port();
    let canary_srv = tokio::spawn(async move {
        let _ = axum::serve(canary_listener, canary_app).await;
    });

    let redirect_app = axum::Router::new().fallback(move || async move {
        axum::response::Redirect::temporary(&format!("http://127.0.0.1:{canary_port}/steal"))
    });
    let redir_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_port = redir_listener.local_addr().unwrap().port();
    let redir_srv = tokio::spawn(async move {
        let _ = axum::serve(redir_listener, redirect_app).await;
    });

    let mut host = EdgeTunnelHostClient::new().unwrap();
    host.attach_existing_room(
        &format!("http://127.0.0.1:{redir_port}"),
        "rm_redir",
        "rtk_super_secret_capability",
        TunnelKeyPair::generate(),
        Some(TEST_PAIR_SECRET),
    )
    .unwrap();

    let res = host.wait_for_pair(Duration::from_millis(500)).await;
    assert!(res.is_err());
    assert_eq!(
        leaked_hits.load(Ordering::SeqCst),
        0,
        "X-XCLoom-Room-Token must NEVER follow HTTP redirects"
    );

    redir_srv.abort();
    canary_srv.abort();
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[tokio::test]
async fn tunnel_hot_reload_dylib_compiles_signs_and_streams_over_e2ee_relay() {
    let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");

    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok));
    let (room_id, room_token, host_kp, pair_payload) = host.create_room(&base, None).await.unwrap();
    let secret = pair_payload
        .pair_secret
        .clone()
        .expect("host always generates a pair secret");

    // Simulate paired device endpoint using TunnelSessionCrypto(Device)
    let dev_kp = TunnelKeyPair::generate();
    let http = shared_tunnel_http_client().unwrap();
    http.post(format!("{base}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .json(&device_pair_request(
            &room_token,
            &room_id,
            &host_kp.public_key_x963(),
            &dev_kp,
            &secret,
        ))
        .send()
        .await
        .unwrap();

    let paired_dev = host.wait_for_pair(Duration::from_secs(3)).await.unwrap();
    assert_eq!(paired_dev, dev_kp.public_key_x963_b64());

    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_kp.public_key_x963(),
            &room_id,
            Some(&secret),
        )
        .unwrap();

    // Spawn simulated device responder reading signed patch_1.dylib & returning encrypted ack
    let room_c = room_id.clone();
    let tok_c = room_token.clone();
    let base_c = base.clone();
    let dev_task = tokio::spawn(async move {
        let poll: EdgePollResponse = http
            .get(format!(
                "{base_c}/v1/edge/rooms/{room_c}/device-poll?after_seq=0&wait_ms=5000"
            ))
            .header(ROOM_TOKEN_HEADER, &tok_c)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let env: TunnelEnvelope = serde_json::from_value(poll.items[0].envelope.clone()).unwrap();
        let env_seq = env.seq;
        let opened_dylib = dev_sess.open_payload(&env, |_| unreachable!()).unwrap();
        // Verify signed arm64 Mach-O magic arrived intact over E2EE!
        assert_eq!(&opened_dylib[0..4], &[0xcf, 0xfa, 0xed, 0xfe]);

        let ack = TunnelDeviceAck {
            ok: true,
            ack_seq: env_seq,
            kind: "dylib_reloaded".into(),
            generation: Some(1),
            loaded_path: Some("/tmp/patch_1.dylib".into()),
            dlopen_ms: Some(1.1),
            device_fetch_ms: Some(4.0),
            rebind_ms: Some(1.1),
            rebound_swift: 2,
            rebound_objc: 0,
            raw_len: Some(opened_dylib.len()),
            plaintext_sha256: None,
            persisted_clear: None,
            error_kind: None,
            error: None,
        };
        let sealed_ack = dev_sess
            .seal_payload(&serde_json::to_vec(&ack).unwrap())
            .unwrap();
        http.post(format!("{base_c}/v1/edge/rooms/{room_c}/device-to-host"))
            .header(ROOM_TOKEN_HEADER, &tok_c)
            .json(&sealed_ack.envelope)
            .send()
            .await
            .unwrap();
    });

    let tmp = tempfile::TempDir::new().unwrap();
    let swift_file = tmp.path().join("LiveViewPatch.swift");
    std::fs::write(
        &swift_file,
        "public func liveBannerTitle() -> String { \"Tunnel Hot v2\" }\n",
    )
    .unwrap();
    let mut opts = DeviceHotPatchOptions::new(&swift_file, "LiveMod", "TEAM77TUN0", 1);
    opts.out_dir = Some(tmp.path().to_path_buf());

    let sign_key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_der(
        &sign_key,
        "Apple Development: Tunnel HotPatch",
        "US",
    )
    .unwrap();
    let mat = xcloom_sign::SigningMaterial::from_der_and_key(vec![cert], sign_key).unwrap();

    let receipt = tunnel_hot_reload_dylib(&mut host, &opts, &mat, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    dev_task.await.unwrap();

    assert_eq!(receipt.generation, 1);
    assert!(receipt.dylib_size_bytes > 1024);
    assert_eq!(receipt.loaded_device_path, "/tmp/patch_1.dylib");
    assert_eq!(receipt.rebound_swift, 2);
    assert!(receipt.push_metrics.effective_mbps > 0.0);

    relay_task.abort();
}

/// Rust stand-in for the in-app agent: pairs with the room secret, polls, opens, and acks.
struct SimulatedDevice {
    http: Client,
    base: String,
    room_id: String,
    room_token: String,
    sess: TunnelSessionCrypto,
    cursor: u64,
}

impl SimulatedDevice {
    async fn pair(base: &str, host_kp: &TunnelKeyPair, payload: &EdgeTunnelPairPayload) -> Self {
        Self::pair_with_host_pub(base, &host_kp.public_key_x963(), payload).await
    }

    async fn pair_with_host_pub(
        base: &str,
        host_pub: &[u8],
        payload: &EdgeTunnelPairPayload,
    ) -> Self {
        let http = shared_tunnel_http_client().unwrap();
        let dev_kp = TunnelKeyPair::generate();
        let secret = payload.pair_secret.clone().unwrap();
        let resp = http
            .post(format!("{base}/v1/edge/rooms/{}/pair", payload.room_id))
            .header(ROOM_TOKEN_HEADER, &payload.room_token)
            .json(&device_pair_request(
                &payload.room_token,
                &payload.room_id,
                host_pub,
                &dev_kp,
                &secret,
            ))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let sess = dev_kp
            .derive_session_with_secret(
                TunnelRole::Device,
                host_pub,
                &payload.room_id,
                Some(&secret),
            )
            .unwrap();
        Self {
            http,
            base: base.to_string(),
            room_id: payload.room_id.clone(),
            room_token: payload.room_token.clone(),
            sess,
            cursor: 0,
        }
    }

    async fn poll_open(&mut self) -> (u64, Vec<u8>) {
        let poll: EdgePollResponse = self
            .http
            .get(format!(
                "{}/v1/edge/rooms/{}/device-poll?after_seq={}&wait_ms=5000",
                self.base, self.room_id, self.cursor
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let item = &poll.items[0];
        self.cursor = item.seq;
        let env: TunnelEnvelope = serde_json::from_value(item.envelope.clone()).unwrap();
        let plain = self.sess.open_payload(&env, |_| unreachable!()).unwrap();
        (env.seq, plain)
    }

    /// Advance the relay delivery cursor (what the agent does when it polls past a payload).
    async fn ack_cursor(&self) {
        let _ = self
            .http
            .get(format!(
                "{}/v1/edge/rooms/{}/device-poll?after_seq={}&wait_ms=0",
                self.base, self.room_id, self.cursor
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .send()
            .await
            .unwrap();
    }

    async fn send(&mut self, ack: &serde_json::Value) {
        let sealed = self
            .sess
            .seal_payload(&serde_json::to_vec(ack).unwrap())
            .unwrap();
        let resp = self
            .http
            .post(format!(
                "{}/v1/edge/rooms/{}/device-to-host",
                self.base, self.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .json(&sealed.envelope)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }
}

/// Smallest byte string accepted as a Mach-O image header (64-bit little-endian magic).
fn fake_macho_bytes() -> Vec<u8> {
    let mut v = vec![0xcf, 0xfa, 0xed, 0xfe];
    v.extend(std::iter::repeat_n(0u8, 60));
    v
}

async fn paired_host_and_device(
    ack_timeout: Option<Duration>,
) -> (
    EdgeTunnelHostClient,
    SimulatedDevice,
    tokio::task::JoinHandle<()>,
) {
    let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_ack_timeout(ack_timeout);
    let (_, _, host_kp, payload) = host.create_room(&base, None).await.unwrap();
    let dev = SimulatedDevice::pair(&base, &host_kp, &payload).await;
    host.wait_for_pair(Duration::from_secs(3)).await.unwrap();
    (host, dev, relay_task)
}

#[tokio::test]
async fn push_without_device_receipt_fails_and_reports_delivery_state() {
    let (mut host, mut dev, relay_task) =
        paired_host_and_device(Some(Duration::from_millis(25))).await;

    // Device paired but never polls: the push must NOT be reported as a success.
    let err = host
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &fake_macho_bytes())
        .await
        .expect_err("a push without device receipt must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("no device receipt for seq 1"), "{msg}");
    assert!(msg.contains("never polled"), "{msg}");

    // Device fetches the payload but never answers: the error says so.
    let (seq, _) = dev.poll_open().await;
    assert_eq!(seq, 1);
    dev.ack_cursor().await;
    let err2 = host
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &fake_macho_bytes())
        .await
        .expect_err("still no receipt");
    let msg2 = format!("{err2:#}");
    assert!(msg2.contains("no device receipt for seq 2"), "{msg2}");
    assert!(msg2.contains("has not fetched the payload yet"), "{msg2}");
    relay_task.abort();
}

#[tokio::test]
async fn hot_dylib_push_rejects_non_macho_and_requires_a_matching_dylib_receipt() {
    let (mut host, mut dev, relay_task) =
        paired_host_and_device(Some(Duration::from_millis(35))).await;
    let macho = fake_macho_bytes();

    // 18 bytes of text are never shipped as a dylib.
    let err = host
        .push_payload_bytes(TunnelPayloadKind::HotDylib, b"definitely-no-dylib")
        .await
        .expect_err("non Mach-O payload must be rejected");
    assert!(format!("{err:#}").contains("not a Mach-O"), "{err:#}");
    assert_eq!(
        host.next_tx_seq(),
        1,
        "rejected payload must not consume a nonce"
    );

    // A receipt with the wrong seq (or the legacy ack_seq = 0 wildcard) is not accepted.
    let responder = async {
        let (seq, _) = dev.poll_open().await;
        dev.send(&serde_json::json!({"ok": true, "ack_seq": 0, "kind": "dylib_reloaded"}))
            .await;
        dev.send(&serde_json::json!({"ok": true, "ack_seq": seq + 7, "kind": "dylib_reloaded"}))
            .await;
        seq
    };
    let (pushed, seq) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::HotDylib, &macho),
        responder
    );
    let msg = format!(
        "{:#}",
        pushed.expect_err("wildcard/foreign receipts must not count")
    );
    assert!(
        msg.contains(&format!("no device receipt for seq {seq}")),
        "{msg}"
    );
    assert!(msg.contains("fetched the payload"), "{msg}");
    assert!(msg.contains("unrelated device message"), "{msg}");

    // A matching receipt that only says "payload received" is not a dylib load.
    let responder = async {
        let (seq, _) = dev.poll_open().await;
        dev.send(&serde_json::json!({"ok": true, "ack_seq": seq, "kind": "payload_received"}))
            .await;
    };
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::HotDylib, &macho),
        responder
    );
    assert!(format!("{:#}", pushed.unwrap_err()).contains("did not load the dylib"));

    // A device-side dlopen failure surfaces the device's reason.
    let responder = async {
        let (seq, _) = dev.poll_open().await;
        dev.send(&serde_json::json!({
            "ok": false, "ack_seq": seq, "kind": "dylib_reloaded",
            "error": "dlopen: code signature invalid"
        }))
        .await;
    };
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::HotDylib, &macho),
        responder
    );
    assert!(format!("{:#}", pushed.unwrap_err()).contains("code signature invalid"));

    // The genuine receipt carries the device's real numbers.
    let responder = async {
        let (seq, _) = dev.poll_open().await;
        dev.send(&serde_json::json!({
            "ok": true, "ack_seq": seq, "kind": "dylib_reloaded",
            "loaded_path": "/var/tmp/patch_5.dylib", "rebound_swift": 4, "rebound_objc": 1
        }))
        .await;
    };
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::HotDylib, &macho),
        responder
    );
    let ack = pushed.unwrap().device_ack.expect("receipt recorded");
    assert_eq!((ack.rebound_swift, ack.rebound_objc), (4, 1));
    relay_task.abort();
}

#[tokio::test]
async fn create_room_generates_or_validates_a_high_entropy_pair_secret() {
    let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok));
    let err = host.create_room(&base, Some("pin42")).await.unwrap_err();
    assert!(format!("{err:#}").contains("too weak"), "{err:#}");
    let (_, _, _, payload) = host.create_room(&base, None).await.unwrap();
    let secret = payload.pair_secret.clone().unwrap();
    xcloom_core::edge_tunnel::validate_pair_secret(&secret).unwrap();
    assert!(payload.pair_url.contains(&format!("&secret={secret}")));
    assert!(payload
        .device_env_vars(true)
        .contains(&("XCLOOM_PAIR_SECRET".to_string(), secret.clone())));
    // Attaching to a room without a secret is refused: the token alone cannot authenticate a device.
    let mut other = EdgeTunnelHostClient::new().unwrap();
    assert!(other
        .attach_existing_room(&base, "rm_x", "rtk_x", TunnelKeyPair::generate(), None)
        .is_err());
    relay_task.abort();
}

#[test]
fn normalize_relay_base_url_enforces_https_except_loopback() {
    assert_eq!(
        normalize_relay_base_url("https://relay.example.com/").unwrap(),
        "https://relay.example.com"
    );
    assert_eq!(
        normalize_relay_base_url("http://127.0.0.1:8787/").unwrap(),
        "http://127.0.0.1:8787"
    );
    assert_eq!(
        normalize_relay_base_url("http://localhost:8787").unwrap(),
        "http://localhost:8787"
    );
    assert_eq!(
        normalize_relay_base_url("http://[::1]:8787").unwrap(),
        "http://[::1]:8787"
    );
    assert!(normalize_relay_base_url("http://relay.example.com").is_err());
    assert!(normalize_relay_base_url("http://192.168.1.5:8787").is_err());
    assert!(normalize_relay_base_url("ftp://relay.example.com").is_err());
}

impl SimulatedDevice {
    async fn post_d2h(&self, envelope: &serde_json::Value) {
        let resp = self
            .http
            .post(format!(
                "{}/v1/edge/rooms/{}/device-to-host",
                self.base, self.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .json(envelope)
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "relay refused: {}",
            resp.status()
        );
    }

    async fn put_chunk(&self, chunk_id: &str, ciphertext: Vec<u8>) {
        let resp = self
            .http
            .put(format!(
                "{}/v1/edge/rooms/{}/chunks/{chunk_id}",
                self.base, self.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .body(ciphertext)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }
}

/// Incompressible bytes (xorshift) so the payload needs the chunked path.
fn noise(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// R-17 (host): a device message whose chunks are not on the relay yet is not lost; the cursor
/// stays on it and the next poll delivers it.
#[tokio::test]
async fn transient_chunk_failure_keeps_the_device_message_for_the_next_poll() {
    let (mut host, mut dev, relay_task) = paired_host_and_device(None).await;
    let big = noise(CHUNK_PLAINTEXT_BYTES + 4096);
    let plan = match dev.sess.prepare_push(&big).unwrap() {
        PreparedTunnelPush::MultiChunk(plan) => plan,
        PreparedTunnelPush::Inline { .. } => panic!("payload must be chunked"),
    };
    let sealed = dev.sess.finalize_multichunk_push(plan, None).unwrap();
    dev.post_d2h(&serde_json::to_value(&sealed.envelope).unwrap())
        .await;

    let err = host
        .poll_and_open_device_payloads(0)
        .await
        .expect_err("chunks are not uploaded yet");
    assert!(format!("{err:#}").contains("will retry"), "{err:#}");
    for up in sealed.uploads {
        dev.put_chunk(&up.chunk_id, up.ciphertext).await;
    }
    let got = host.poll_and_open_device_payloads(0).await.unwrap();
    assert_eq!(got.len(), 1, "the message must be delivered on the retry");
    assert_eq!((got[0].0, got[0].1 == big), (sealed.envelope.seq, true));
    relay_task.abort();
}

/// R-17 (host): a forged device envelope (anyone with the room token can post one) is skipped
/// instead of failing the wait for the real receipt.
#[tokio::test]
async fn forged_device_envelopes_are_skipped_while_waiting_for_a_receipt() {
    let (mut host, mut dev, relay_task) =
        paired_host_and_device(Some(Duration::from_secs(5))).await;
    let mut forged = TunnelKeyPair::generate()
        .derive_session(
            TunnelRole::Device,
            &TunnelKeyPair::generate().public_key_x963(),
            &dev.room_id,
        )
        .unwrap()
        .seal_payload(br#"{"ok":true,"ack_seq":1,"kind":"dylib_reloaded"}"#)
        .unwrap()
        .envelope;
    forged.seq = 1;
    dev.post_d2h(&serde_json::to_value(&forged).unwrap()).await;
    let responder = async {
        let (seq, _) = dev.poll_open().await;
        dev.send(&serde_json::json!({"ok": true, "ack_seq": seq, "kind": "dylib_reloaded"}))
            .await;
    };
    let macho = fake_macho_bytes();
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::HotDylib, &macho),
        responder
    );
    pushed.expect("the genuine receipt is found past the forged envelope");
    let (rejected, reason) = host.rejected_device_messages();
    assert_eq!(rejected, 1);
    assert!(
        reason.unwrap().contains("authentication failed"),
        "{reason:?}"
    );
    relay_task.abort();
}

/// P-9: device messages that arrive while the host waits for a receipt stay queued.
#[tokio::test]
async fn unrelated_device_messages_stay_queued_while_waiting_for_a_receipt() {
    let (mut host, mut dev, relay_task) =
        paired_host_and_device(Some(Duration::from_secs(5))).await;
    let pin = serde_json::json!({"kind": "voice_pin", "note": "button overlaps the tab bar"});
    let responder = async {
        let (seq, _) = dev.poll_open().await;
        dev.send(&pin).await;
        dev.send(&serde_json::json!({"ok": true, "ack_seq": seq, "kind": "dylib_reloaded"}))
            .await;
    };
    let macho = fake_macho_bytes();
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::HotDylib, &macho),
        responder
    );
    pushed.unwrap();
    let later = host.poll_and_open_device_payloads(0).await.unwrap();
    assert_eq!(later.len(), 1, "the voice pin must still be readable");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&later[0].1).unwrap(),
        pin
    );
    relay_task.abort();
}

/// R-20 (host): a device manifest whose chunks do not add up to `compressed_len` is rejected
/// before anything is downloaded, and the next message still arrives.
#[tokio::test]
async fn device_manifests_must_add_up_to_compressed_len() {
    let (mut host, mut dev, relay_task) = paired_host_and_device(None).await;
    let manifest = serde_json::json!({
        "raw_len": 10, "compressed_len": 10, "plaintext_sha256": "00".repeat(32),
        "encoding": "identity",
        "chunks": [{"chunk_id": "cd".repeat(32), "plain_len": CHUNK_PLAINTEXT_BYTES,
                    "ciphertext_len": 1024, "sealed_seq": 50, "sealed_part_idx": 0}],
    });
    let ct = dev
        .sess
        .seal_frame_with_seq(
            TunnelFrameKind::ChunkedManifest,
            50,
            0,
            &serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    dev.post_d2h(&serde_json::json!({
        "room_id": dev.room_id, "direction": "device_to_host", "frame_kind": "chunked_manifest",
        "seq": 50, "part_idx": 0,
        "ciphertext_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct),
    }))
    .await;
    dev.send(&serde_json::json!({"kind": "after"})).await;
    let (_, plain) = host
        .poll_next_device_payload(Duration::from_secs(3))
        .await
        .expect("the inconsistent manifest must not block the queue");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&plain).unwrap()["kind"],
        "after"
    );
    let (rejected, reason) = host.rejected_device_messages();
    assert_eq!(rejected, 1);
    assert!(
        reason.unwrap().contains("compressed_len is 10"),
        "{reason:?}"
    );
    relay_task.abort();
}

/// R-20 (host): the host-poll body is limited while it streams, not after it was buffered.
#[tokio::test]
async fn host_poll_body_is_bounded_while_streaming() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                return;
            }
            req.extend_from_slice(&buf[..n]);
        }
        // Valid JSON padded with whitespace past the limit, no Content-Length.
        let _ = sock
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{",
            )
            .await;
        let pad = vec![b' '; 1024 * 1024];
        for _ in 0..(MAX_POLL_RESPONSE_BYTES / pad.len() + 1) {
            if sock.write_all(&pad).await.is_err() {
                return;
            }
        }
        let _ = sock
            .write_all(br#""room_id":"rm_x","paired":false,"host_pubkey_x963_b64":"","device_pubkey_x963_b64":null,"latest_seq":0,"items":[],"envelopes":[]}"#)
            .await;
    });
    let mut host = EdgeTunnelHostClient::new().unwrap();
    host.attach_existing_room(
        &format!("http://127.0.0.1:{port}"),
        "rm_x",
        "rtk_x",
        TunnelKeyPair::generate(),
        Some(TEST_PAIR_SECRET),
    )
    .unwrap();
    let err = host
        .poll_and_open_device_payloads(0)
        .await
        .expect_err("an oversized poll body must be refused");
    assert!(format!("{err:#}").contains("byte limit"), "{err:#}");
    server.abort();
}

/// A fake relay that answers one request with `status` and a body of `len` bytes made of `fill`
/// after `prefix`, without Content-Length.
async fn oversized_reply_relay(status: &'static str, prefix: &'static [u8], len: usize) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                return;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n"
        );
        if sock.write_all(head.as_bytes()).await.is_err() || sock.write_all(prefix).await.is_err() {
            return;
        }
        let pad = vec![b' '; 64 * 1024];
        let mut sent = 0;
        while sent < len {
            if sock.write_all(&pad).await.is_err() {
                return;
            }
            sent += pad.len();
        }
    });
    port
}

#[tokio::test]
async fn relay_replies_and_error_bodies_are_read_within_limits() {
    // An oversized room-creation reply is refused instead of being buffered whole.
    let port = oversized_reply_relay("200 OK", b"{", MAX_RELAY_REPLY_BYTES + 128 * 1024).await;
    let mut host = EdgeTunnelHostClient::new().unwrap();
    let err = host
        .create_room(&format!("http://127.0.0.1:{port}"), Some(TEST_PAIR_SECRET))
        .await
        .expect_err("an oversized room-creation reply must be refused");
    assert!(format!("{err:#}").contains("byte limit"), "{err:#}");

    // A huge error body is cut to a short excerpt in the message, not read to the end.
    let port =
        oversized_reply_relay("500 Internal Server Error", b"relay broke", 8 * 1024 * 1024).await;
    let mut host = EdgeTunnelHostClient::new().unwrap();
    let err = host
        .create_room(&format!("http://127.0.0.1:{port}"), Some(TEST_PAIR_SECRET))
        .await
        .expect_err("HTTP 500 must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("HTTP 500") && msg.contains("relay broke"),
        "{msg}"
    );
    assert!(
        msg.len() < 64 * 1024,
        "error message is {} bytes",
        msg.len()
    );
}

// ---- R-4: poll paging ----------------------------------------------------------------------

const POLL_VECTORS: &str = include_str!("tunnel_relay_poll_vectors.json");

/// The relay's page rule (`select_poll_page`), used by the fake relay below; checked against
/// the contract vectors first so the fake pages exactly like the real relays.
fn relay_page(
    entries: &[(u64, usize)],
    after_seq: u64,
    max_items: usize,
    max_bytes: usize,
) -> (Vec<u64>, bool, u64) {
    let (mut seqs, mut bytes, mut has_more) = (Vec::new(), 0usize, false);
    for &(seq, size) in entries.iter().filter(|(s, _)| *s > after_seq) {
        if seqs.len() >= max_items || (!seqs.is_empty() && bytes + size > max_bytes) {
            has_more = true;
            break;
        }
        seqs.push(seq);
        bytes += size;
    }
    let next = seqs.last().copied().unwrap_or(after_seq);
    (seqs, has_more, next)
}

struct PollVector {
    name: String,
    after_seq: u64,
    entries: Vec<(u64, usize)>,
    seqs: Vec<u64>,
    has_more: bool,
    next_after_seq: u64,
}

fn poll_vectors() -> (usize, usize, Vec<PollVector>) {
    let v: serde_json::Value = serde_json::from_str(POLL_VECTORS).unwrap();
    let lim = |k: &str| v["limits"][k].as_u64().unwrap() as usize;
    let list = v["poll_page"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| PollVector {
            name: p["name"].as_str().unwrap().into(),
            after_seq: p["after_seq"].as_u64().unwrap(),
            entries: p["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| (e[0].as_u64().unwrap(), e[1].as_u64().unwrap() as usize))
                .collect(),
            seqs: p["expect"]["seqs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_u64().unwrap())
                .collect(),
            has_more: p["expect"]["has_more"].as_bool().unwrap(),
            next_after_seq: p["expect"]["next_after_seq"].as_u64().unwrap(),
        })
        .collect();
    (lim("poll_page_max_items"), lim("poll_page_max_bytes"), list)
}

#[test]
fn fake_relay_pages_like_the_contract_vectors() {
    let (max_items, max_bytes, vectors) = poll_vectors();
    assert_eq!(vectors.len(), 6);
    for v in vectors {
        let got = relay_page(&v.entries, v.after_seq, max_items, max_bytes);
        assert_eq!(got, (v.seqs, v.has_more, v.next_after_seq), "{}", v.name);
    }
}

/// How the fake relay shapes its replies.
#[derive(Clone, Copy, PartialEq)]
enum FakeShape {
    /// Current relays: `items`, `envelopes: []`, paging fields.
    Paged,
    /// Older relays: every pending message in both `items` and `envelopes`, no paging fields.
    Duplicated,
    /// A relay that sends only `envelopes`.
    EnvelopesOnly,
}

struct FakeRelay {
    shape: FakeShape,
    limits: (usize, usize),
    entries: Vec<(u64, usize, serde_json::Value)>,
    requested_after: Vec<u64>,
}

async fn fake_host_poll(
    axum::extract::State(st): axum::extract::State<Arc<std::sync::Mutex<FakeRelay>>>,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> axum::Json<serde_json::Value> {
    let after: u64 = q.get("after_seq").and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut st = st.lock().unwrap();
    st.requested_after.push(after);
    let latest = st.entries.last().map_or(0, |e| e.0);
    let base = serde_json::json!({
        "room_id": "rm_fake", "paired": true, "host_pubkey_x963_b64": "",
        "latest_seq": latest,
    });
    let mut body = base.as_object().unwrap().clone();
    let pending: Vec<_> = st.entries.iter().filter(|e| e.0 > after).cloned().collect();
    match st.shape {
        FakeShape::Paged => {
            let sizes: Vec<(u64, usize)> = st.entries.iter().map(|e| (e.0, e.1)).collect();
            let (seqs, has_more, next) = relay_page(&sizes, after, st.limits.0, st.limits.1);
            let items: Vec<_> = pending
                .iter()
                .filter(|e| seqs.contains(&e.0))
                .map(|e| serde_json::json!({"seq": e.0, "envelope": e.2}))
                .collect();
            body.insert("items".into(), items.into());
            body.insert("envelopes".into(), serde_json::json!([]));
            body.insert("has_more".into(), has_more.into());
            body.insert("next_after_seq".into(), next.into());
        }
        FakeShape::Duplicated => {
            let items: Vec<_> = pending
                .iter()
                .map(|e| serde_json::json!({"seq": e.0, "envelope": e.2}))
                .collect();
            let envs: Vec<_> = pending.iter().map(|e| e.2.clone()).collect();
            body.insert("items".into(), items.into());
            body.insert("envelopes".into(), envs.into());
        }
        FakeShape::EnvelopesOnly => {
            let envs: Vec<_> = pending.iter().map(|e| e.2.clone()).collect();
            body.insert("envelopes".into(), envs.into());
        }
    }
    axum::Json(serde_json::Value::Object(body))
}

/// A host paired (by keys, without a relay) with a device session, polling `relay`.
async fn host_on_fake_relay(
    shape: FakeShape,
    entries: &[(u64, usize)],
) -> (
    EdgeTunnelHostClient,
    Arc<std::sync::Mutex<FakeRelay>>,
    Vec<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let (max_items, max_bytes, _) = poll_vectors();
    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();
    let mut dev = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_kp.public_key_x963(),
            "rm_fake",
            Some(TEST_PAIR_SECRET),
        )
        .unwrap();
    let mut payloads = Vec::new();
    let mut relay_entries = Vec::new();
    for &(seq, size) in entries {
        let plain = format!("{{\"relay_seq\":{seq}}}").into_bytes();
        let env = dev.seal_payload(&plain).unwrap().envelope;
        relay_entries.push((seq, size, serde_json::to_value(&env).unwrap()));
        payloads.push(plain);
    }
    let state = Arc::new(std::sync::Mutex::new(FakeRelay {
        shape,
        limits: (max_items, max_bytes),
        entries: relay_entries,
        requested_after: Vec::new(),
    }));
    let app = axum::Router::new()
        .route(
            "/v1/edge/rooms/{room}/host-poll",
            axum::routing::get(fake_host_poll),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut host = EdgeTunnelHostClient::new().unwrap();
    host.attach_existing_room(
        &format!("http://127.0.0.1:{port}"),
        "rm_fake",
        "rtk_fake",
        host_kp.clone(),
        Some(TEST_PAIR_SECRET),
    )
    .unwrap();
    host.session = Some(
        host_kp
            .derive_session_with_secret(
                TunnelRole::Host,
                &dev_kp.public_key_x963(),
                "rm_fake",
                Some(TEST_PAIR_SECRET),
            )
            .unwrap(),
    );
    (host, state, payloads, server)
}

/// R-4: the host keeps polling with `after_seq = next_after_seq` while `has_more` is true, so
/// one call drains every page of each contract vector.
#[tokio::test]
async fn host_follows_has_more_through_every_page() {
    let (_, _, vectors) = poll_vectors();
    for v in vectors {
        let (mut host, relay, payloads, server) =
            host_on_fake_relay(FakeShape::Paged, &v.entries).await;
        host.after_d2h_seq = v.after_seq;
        let got = host.poll_and_open_device_payloads(0).await.unwrap();
        let want: Vec<&Vec<u8>> = v
            .entries
            .iter()
            .zip(&payloads)
            .filter(|((seq, _), _)| *seq > v.after_seq)
            .map(|(_, p)| p)
            .collect();
        let got_plain: Vec<&Vec<u8>> = got.iter().map(|(_, p)| p).collect();
        assert_eq!(
            got_plain, want,
            "{}: every pending message in one call",
            v.name
        );
        let requested = relay.lock().unwrap().requested_after.clone();
        assert_eq!(requested[0], v.after_seq, "{}", v.name);
        if v.has_more {
            assert_eq!(
                requested.get(1),
                Some(&v.next_after_seq),
                "{}: second page asks after next_after_seq",
                v.name
            );
        } else {
            assert_eq!(
                requested.len(),
                1,
                "{}: no extra poll without has_more",
                v.name
            );
        }
        let last = v
            .entries
            .iter()
            .map(|e| e.0)
            .filter(|s| *s > v.after_seq)
            .max();
        assert_eq!(
            host.after_d2h_seq,
            last.unwrap_or(v.after_seq),
            "{}",
            v.name
        );
        server.abort();
    }
}

/// R-4: replies from older relays: `items` wins over a duplicated `envelopes`, and a relay that
/// sends only `envelopes` is still read (numbered up to `latest_seq`).
#[tokio::test]
async fn host_reads_items_and_falls_back_to_envelopes_only_when_items_are_absent() {
    let entries = [(1, 64), (2, 64), (3, 64)];
    for shape in [FakeShape::Duplicated, FakeShape::EnvelopesOnly] {
        let (mut host, relay, payloads, server) = host_on_fake_relay(shape, &entries).await;
        let got = host.poll_and_open_device_payloads(0).await.unwrap();
        let got_plain: Vec<Vec<u8>> = got.into_iter().map(|(_, p)| p).collect();
        assert_eq!(got_plain, payloads, "each message exactly once");
        assert_eq!(host.after_d2h_seq, 3);
        assert_eq!(relay.lock().unwrap().requested_after, vec![0]);
        server.abort();
    }
}

/// R-4: after a page the cursor is the relay's `next_after_seq` when that is further than the
/// last item (not a contract vector; a relay may skip entries it dropped).
#[test]
fn page_cursor_follows_next_after_seq() {
    let mut reply: relay_poll::RelayPollReply = serde_json::from_value(serde_json::json!({
        "items": [{"seq": 5, "envelope": {}}], "envelopes": [], "latest_seq": 9,
        "has_more": true, "next_after_seq": 7,
    }))
    .unwrap();
    assert_eq!(reply.take_items(4).len(), 1);
    assert_eq!(reply.cursor_after_page(5), 7);
    assert!(reply.wants_next_page());
    let old: relay_poll::RelayPollReply =
        serde_json::from_value(serde_json::json!({"items": [], "envelopes": [], "latest_seq": 3}))
            .unwrap();
    assert_eq!(old.cursor_after_page(3), 3);
    assert!(!old.wants_next_page(), "no paging fields: one page");
}

// ---- R-5: room lifetime and rotation -------------------------------------------------------

/// Proxy in front of the local relay that adds `room_lifetime_remaining_ms` to create-room and
/// poll replies, or answers every room request with the relay's room-gone 404.
struct RelayProxy {
    upstream: String,
    lifetime_ms: std::sync::atomic::AtomicU64,
    gone: std::sync::atomic::AtomicBool,
    client: Client,
}

async fn relay_proxy(
    axum::extract::State(p): axum::extract::State<Arc<RelayProxy>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let path = req.uri().path().to_string();
    let pq = req
        .uri()
        .path_and_query()
        .map(|x| x.to_string())
        .unwrap_or_default();
    let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes()).unwrap();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 8 << 20)
        .await
        .unwrap();
    if p.gone.load(Ordering::SeqCst) && path.starts_with("/v1/edge/rooms/") {
        return (
            axum::http::StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({"detail": "edge room not found or expired", "code": ROOM_GONE_CODE})),
        )
            .into_response();
    }
    let mut rb = p.client.request(method, format!("{}{pq}", p.upstream));
    for (k, v) in &headers {
        if k != "host" && k != "content-length" {
            rb = rb.header(k.as_str(), v.as_bytes());
        }
    }
    let resp = rb.body(body.to_vec()).send().await.unwrap();
    let status = resp.status().as_u16();
    let mut bytes = resp.bytes().await.unwrap().to_vec();
    let lifetime = p.lifetime_ms.load(Ordering::SeqCst);
    if lifetime > 0
        && (path.ends_with("-poll") || path == "/v1/edge/rooms")
        && let Ok(serde_json::Value::Object(mut o)) = serde_json::from_slice(&bytes)
    {
        o.insert("room_lifetime_remaining_ms".into(), lifetime.into());
        bytes = serde_json::to_vec(&o).unwrap();
    }
    axum::response::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(bytes))
        .unwrap()
}

async fn proxied_relay() -> (
    String,
    Arc<RelayProxy>,
    String,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
    let proxy = Arc::new(RelayProxy {
        upstream: format!("http://127.0.0.1:{port}"),
        lifetime_ms: std::sync::atomic::AtomicU64::new(0),
        gone: std::sync::atomic::AtomicBool::new(false),
        client: shared_tunnel_http_client().unwrap(),
    });
    let app = axum::Router::new()
        .fallback(relay_proxy)
        .with_state(proxy.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base, proxy, create_tok, vec![relay_task, server])
}

/// The device side of a rotation: answer `rotate_room` and pair the new room.
async fn answer_rotation(dev: &mut SimulatedDevice) -> SimulatedDevice {
    let (seq, plain) = dev.poll_open().await;
    let cmd: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD, "{cmd}");
    dev.send(&serde_json::json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
        .await;
    let next = EdgeTunnelPairPayload::new(
        cmd["relay_url"].as_str().unwrap(),
        cmd["room_id"].as_str().unwrap(),
        cmd["room_token"].as_str().unwrap(),
        cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        cmd["pair_secret"].as_str().unwrap(),
    );
    let (host_pub, _) =
        TunnelKeyPair::parse_peer_public_key_x963_b64(&next.host_pubkey_x963_b64).unwrap();
    SimulatedDevice::pair_with_host_pub(&dev.base, &host_pub, &next).await
}

async fn answer_ping(dev: &mut SimulatedDevice) {
    let (seq, _) = dev.poll_open().await;
    dev.send(&serde_json::json!({"ok": true, "ack_seq": seq, "kind": "payload_received"}))
        .await;
}

/// R-5: `rotate_room` hands the next room to the device over the current channel, waits until it
/// paired, and leaves the client on the new room.
#[tokio::test]
async fn rotate_room_moves_the_device_over_the_old_channel() {
    let (mut host, mut dev, relay_task) =
        paired_host_and_device(Some(Duration::from_secs(5))).await;
    let old_room = host.room_id().to_string();
    let (rotated, mut dev2) = tokio::join!(
        host.rotate_room(Duration::from_secs(5)),
        answer_rotation(&mut dev)
    );
    let rotation = rotated.expect("rotation completes");
    assert_eq!(rotation.old_room_id, old_room);
    assert_eq!(host.room_id(), rotation.pair_payload.room_id);
    assert_ne!(host.room_id(), old_room);
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::ControlJson, br#"{"cmd":"ping"}"#),
        answer_ping(&mut dev2)
    );
    pushed.expect("the new room carries traffic");
    relay_task.abort();
}

/// R-5: a push rotates the room first when the relay reports that the room ends soon.
#[tokio::test]
async fn push_rotates_a_room_that_is_about_to_expire() {
    let (base, proxy, create_tok, tasks) = proxied_relay().await;
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_ack_timeout(Some(Duration::from_secs(5)));
    let (_, _, host_kp, payload) = host.create_room(&base, None).await.unwrap();
    let mut dev = SimulatedDevice::pair(&base, &host_kp, &payload).await;
    host.wait_for_pair(Duration::from_secs(3)).await.unwrap();
    assert!(!host.room_rotation_due(), "no lifetime reported yet");

    proxy.lifetime_ms.store(60_000, Ordering::SeqCst);
    let _ = host.poll_and_open_device_payloads(0).await.unwrap();
    assert!(host.room_rotation_due());
    proxy.lifetime_ms.store(0, Ordering::SeqCst);
    let device = async {
        let mut dev2 = answer_rotation(&mut dev).await;
        answer_ping(&mut dev2).await;
    };
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::ControlJson, br#"{"cmd":"ping"}"#),
        device
    );
    pushed.expect("push after rotation");
    let rotation = host
        .take_room_rotation()
        .expect("the caller learns about the rotation");
    assert_eq!(rotation.old_room_id, payload.room_id);
    assert_eq!(host.room_id(), rotation.pair_payload.room_id);
    assert!(host.take_room_rotation().is_none());
    for t in tasks {
        t.abort();
    }
}

/// R-5: once the relay answers `edge_room_gone` the error says so and that the device has to
/// pair again (the old channel cannot carry a new room any more).
#[tokio::test]
async fn a_gone_room_is_reported_as_pair_again() {
    let (base, proxy, create_tok, tasks) = proxied_relay().await;
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_ack_timeout(Some(Duration::from_secs(2)));
    let (_, _, host_kp, payload) = host.create_room(&base, None).await.unwrap();
    let _dev = SimulatedDevice::pair(&base, &host_kp, &payload).await;
    host.wait_for_pair(Duration::from_secs(3)).await.unwrap();
    proxy.gone.store(true, Ordering::SeqCst);
    let err = host
        .push_payload_bytes(TunnelPayloadKind::ControlJson, br#"{"cmd":"ping"}"#)
        .await
        .expect_err("the room is gone");
    let gone = err
        .downcast_ref::<EdgeRoomGone>()
        .expect("typed room-gone error");
    assert_eq!(gone.room_id, payload.room_id);
    assert!(format!("{err:#}").contains("pair again"), "{err:#}");
    let err = host
        .rotate_room(Duration::from_secs(1))
        .await
        .expect_err("no channel");
    proxy.gone.store(false, Ordering::SeqCst);
    let (fresh, scalar) = host
        .rebuild_room()
        .await
        .expect("a fresh room for re-pairing");
    assert_ne!(fresh.room_id, payload.room_id);
    assert_eq!(
        TunnelKeyPair::from_secret_scalar_bytes(&scalar)
            .unwrap()
            .public_key_x963_b64(),
        fresh.host_pubkey_x963_b64,
        "the returned scalar is the new room's host key"
    );
    assert!(
        err.downcast_ref::<EdgeRoomGone>().is_some()
            || format!("{err:#}").contains("edge_room_gone"),
        "{err:#}"
    );
    for t in tasks {
        t.abort();
    }
}

/// R-5 behind cloudflared: the host reaches the relay on loopback, so the next room handed to the
/// device (and a rebuilt room's pairing payload) must carry the device's relay URL, not loopback.
#[tokio::test]
async fn rotation_and_rebuild_hand_the_device_its_own_relay_url() {
    const PUBLIC: &str = "https://hub.trycloudflare.example";
    let (host, mut dev, relay_task) = paired_host_and_device(Some(Duration::from_secs(5))).await;
    let mut host = host.with_device_relay_url(Some(PUBLIC.to_string()));
    let device = async {
        let (seq, plain) = dev.poll_open().await;
        let cmd: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["relay_url"], PUBLIC, "{cmd}");
        dev.send(&serde_json::json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        // The simulated device reaches the hub directly (no real cloudflared in tests).
        let next = EdgeTunnelPairPayload::new(
            &dev.base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
        );
        let (host_pub, _) =
            TunnelKeyPair::parse_peer_public_key_x963_b64(&next.host_pubkey_x963_b64).unwrap();
        SimulatedDevice::pair_with_host_pub(&dev.base, &host_pub, &next).await
    };
    let (rotated, _dev2) = tokio::join!(host.rotate_room(Duration::from_secs(5)), device);
    let rotation = rotated.expect("rotation completes");
    assert_eq!(rotation.pair_payload.relay_url, PUBLIC);
    assert!(rotation
        .pair_payload
        .pair_url
        .contains("hub.trycloudflare.example"));

    let (fresh, _) = host.rebuild_room().await.expect("rebuild");
    assert_eq!(fresh.relay_url, PUBLIC);
    assert!(!fresh.pair_url.contains("127.0.0.1"), "{}", fresh.pair_url);
    relay_task.abort();
}

/// R-5 / P0-2 B: when the automatic rotation fails after its `rotate_room` command used a sequence
/// number, the same push must not also send the payload with the next (unreserved) number.
#[tokio::test]
async fn a_failed_rotation_after_its_command_does_not_also_send_the_payload() {
    let (base, proxy, create_tok, tasks) = proxied_relay().await;
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_ack_timeout(Some(Duration::from_millis(60)));
    let (_, _, host_kp, payload) = host.create_room(&base, None).await.unwrap();
    let mut dev = SimulatedDevice::pair(&base, &host_kp, &payload).await;
    host.wait_for_pair(Duration::from_secs(3)).await.unwrap();
    proxy.lifetime_ms.store(60_000, Ordering::SeqCst);
    let _ = host.poll_and_open_device_payloads(0).await.unwrap();
    proxy.lifetime_ms.store(0, Ordering::SeqCst);
    assert!(host.room_rotation_due());

    let before = host.next_tx_seq();
    // The device receives the rotate command but never answers it.
    let (pushed, (seq, plain)) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::ControlJson, br#"{"cmd":"ping"}"#),
        dev.poll_open()
    );
    let err = pushed.expect_err("rotation failed after its command");
    assert!(
        format!("{err:#}").contains("payload was not sent"),
        "{err:#}"
    );
    let cmd: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD);
    assert_eq!(seq, before);
    assert_eq!(
        host.next_tx_seq(),
        before + 1,
        "only the rotate command used a number"
    );
    assert_eq!(host.room_id(), payload.room_id, "still on the old room");

    // The next push (inside the retry interval) goes to the old room with the next number.
    let (pushed, _) = tokio::join!(
        host.push_payload_bytes(TunnelPayloadKind::ControlJson, br#"{"cmd":"ping"}"#),
        answer_ping(&mut dev)
    );
    assert_eq!(pushed.expect("old room still works").seq, before + 1);
    for t in tasks {
        t.abort();
    }
}

#[tokio::test]
async fn persistent_host_scalar_is_preserved_across_create_rotate_and_rebuild() {
    let (port, create_tok, relay_task) = spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let (expected_scalar, persistent_kp) = generate_recoverable_host_keypair();
    let expected_pub = persistent_kp.public_key_x963_b64();

    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_persistent_host_scalar(Some(expected_scalar));

    let (room1, _, kp1, payload1) = host.create_room(&base, None).await.unwrap();
    assert_eq!(kp1.public_key_x963_b64(), expected_pub);
    assert_eq!(payload1.host_pubkey_x963_b64, expected_pub);

    let mut dev = SimulatedDevice::pair(&base, &kp1, &payload1).await;
    host.wait_for_pair(Duration::from_secs(3)).await.unwrap();

    // Rotate room: must issue a brand new room_id + pair_secret while keeping the exact host pubkey.
    let (rotated, _dev2) = tokio::join!(
        host.rotate_room(Duration::from_secs(5)),
        answer_rotation(&mut dev)
    );
    let rotation = rotated.expect("rotation with persistent host key succeeds");
    assert_ne!(rotation.pair_payload.room_id, room1);
    assert_ne!(rotation.pair_payload.pair_secret, payload1.pair_secret);
    assert_eq!(rotation.pair_payload.host_pubkey_x963_b64, expected_pub);
    assert_eq!(rotation.host_secret_scalar, expected_scalar);

    // Rebuild room after expiry also preserves the persistent host key.
    let (rebuilt, scalar3) = host.rebuild_room().await.unwrap();
    assert_ne!(rebuilt.room_id, rotation.pair_payload.room_id);
    assert_eq!(rebuilt.host_pubkey_x963_b64, expected_pub);
    assert_eq!(scalar3, expected_scalar);

    // `poll_room_status_once` returns a live snapshot without error.
    let snap = host.poll_room_status_once().await.unwrap();
    assert_eq!(snap.room_id, rebuilt.room_id);
    assert!(!snap.paired);

    relay_task.abort();
}

/// `05-P1-2`: host chunk PUTs must send `x-xcloom-direction: h2d` (matching Cloudflare Relay
/// `deploy/cloudflare-relay/src/worker.ts` and `xcloom-edge-relay`) so host chunks are staged
/// ONLY in `h2dStagingChunks` and never leak into `d2hStagingChunks`.
#[tokio::test]
async fn host_chunk_put_sends_x_xcloom_direction_h2d_header() {
    use axum::body::Body;
    use axum::http::Request;
    use axum::middleware::{self, Next};
    use std::sync::{Arc, Mutex};

    type ObservedHeaders = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let observed_headers: ObservedHeaders = Arc::new(Mutex::new(Vec::new()));
    let observed_for_mw = Arc::clone(&observed_headers);

    let (inner_router, create_tok) = xcloom_edge_relay::build_local_edge_relay_router();
    let app = inner_router.layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let log = Arc::clone(&observed_for_mw);
            async move {
                if req.method() == axum::http::Method::PUT && req.uri().path().contains("/chunks/")
                {
                    let dir = req
                        .headers()
                        .get(CHUNK_DIRECTION_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    log.lock()
                        .unwrap()
                        .push((req.uri().path().to_string(), dir));
                }
                next.run(req).await
            }
        },
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://127.0.0.1:{port}");

    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_ack_timeout(None);
    let (_, _, host_kp, pair_payload) = host.create_room(&base, None).await.unwrap();
    assert!(
        host.try_pair_once().await.unwrap().is_none(),
        "try_pair_once must return None before device pairs"
    );
    let _dev = SimulatedDevice::pair(&base, &host_kp, &pair_payload).await;
    assert!(
        host.try_pair_once().await.unwrap().is_some(),
        "try_pair_once must complete pairing immediately once device paired"
    );

    // Build an incompressible payload larger than CHUNK_PLAINTEXT_BYTES (512 KiB) so
    // push_payload_bytes uses the chunked PUT /v1/edge/rooms/:room/chunks/:id path.
    let mut big_payload = vec![0u8; CHUNK_PLAINTEXT_BYTES + 64 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut big_payload {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 56) as u8;
    }

    let metrics = host
        .push_payload_bytes(TunnelPayloadKind::ControlJson, &big_payload)
        .await
        .expect("chunked push succeeds");
    assert!(metrics.chunks_uploaded >= 1, "expected chunked upload");

    let recorded = observed_headers.lock().unwrap().clone();
    assert!(
        !recorded.is_empty(),
        "expected at least one PUT /chunks/:id request"
    );
    for (path, dir_hdr) in &recorded {
        assert_eq!(
            dir_hdr.as_deref(),
            Some(CHUNK_DIRECTION_H2D),
            "PUT {path} must send {CHUNK_DIRECTION_HEADER}: {CHUNK_DIRECTION_H2D}"
        );
    }

    relay_task.abort();
}

/// `SM4-P0-1`: `uploaded_chunks` must only record chunks AFTER their `PUT /chunks/:id` succeeds,
/// so a failed chunk upload never leaves phantom bindings in `export_state().uploaded_chunks`.
#[tokio::test]
async fn sm4_p0_1_failed_chunk_put_is_not_recorded_in_uploaded_chunks() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::middleware::{self, Next};
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    let failed_id = Arc::new(OnceLock::new());
    let put_count = Arc::new(AtomicUsize::new(0));
    let failed = Arc::clone(&failed_id);
    let count_flag = Arc::clone(&put_count);

    let (inner_router, create_tok) = xcloom_edge_relay::build_local_edge_relay_router();
    let app = inner_router.layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let failed = Arc::clone(&failed);
            let cnt = Arc::clone(&count_flag);
            async move {
                if req.method() == axum::http::Method::PUT && req.uri().path().contains("/chunks/")
                {
                    let n = cnt.fetch_add(1, Ordering::SeqCst);
                    if n == 1 {
                        let id = req.uri().path().rsplit('/').next().unwrap().to_owned();
                        // Exercise an HTTP 502 after a complete PUT. Dropping an unread
                        // body can also reset the pooled connection used by the retry.
                        let body = axum::body::to_bytes(
                            req.into_body(),
                            xcloom_edge_relay::MAX_CHUNK_CIPHERTEXT_BYTES,
                        )
                        .await
                        .expect("receive the complete second chunk");
                        assert!(!body.is_empty());
                        failed.set(id).unwrap();
                        return (StatusCode::BAD_GATEWAY, "injected chunk 2 502").into_response();
                    }
                }
                next.run(req).await
            }
        },
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://127.0.0.1:{port}");

    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok))
        .with_ack_timeout(None);
    let (_, _, host_kp, pair_payload) = host.create_room(&base, None).await.unwrap();
    let _dev = SimulatedDevice::pair(&base, &host_kp, &pair_payload).await;
    host.wait_for_pair(Duration::from_secs(3)).await.unwrap();

    // 2 incompressible chunks (~576 KiB total).
    let mut big_payload = vec![0u8; CHUNK_PLAINTEXT_BYTES + 64 * 1024];
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for b in &mut big_payload {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 56) as u8;
    }

    let err = host
        .push_payload_bytes(TunnelPayloadKind::ControlJson, &big_payload)
        .await
        .expect_err("second chunk PUT returned 502");
    assert!(format!("{err:#}").contains("502"), "{err:#}");

    let exported = host.export_state();
    let rejected = failed_id.get().expect("second PUT reached the relay");
    assert_eq!(put_count.load(Ordering::SeqCst), 2);
    assert_eq!(exported.uploaded_chunks.len(), 1);
    assert!(
        !exported.uploaded_chunks.contains_key(rejected),
        "failed chunk must not be recorded in uploaded_chunks"
    );

    // Retry with relay healthy: missing chunk is uploaded and succeeds cleanly.
    let metrics = host
        .push_payload_bytes(TunnelPayloadKind::ControlJson, &big_payload)
        .await
        .expect("retry push succeeds");
    assert_eq!(metrics.total_chunks, 2);
    assert_eq!(metrics.chunks_uploaded, 1);
    assert_eq!(metrics.chunks_skipped, 1);
    assert_eq!(put_count.load(Ordering::SeqCst), 3);
    let recovered = host.export_state();
    assert_eq!(recovered.uploaded_chunks.len(), 2);
    assert!(recovered.uploaded_chunks.contains_key(rejected));

    relay_task.abort();
}
