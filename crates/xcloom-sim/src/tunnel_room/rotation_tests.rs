use super::*;
use crate::tunnel_client::{ACK_KIND_ROOM_ROTATED, ROTATE_ROOM_CMD};
use crate::tunnel_room::{
    execute_tunnel_approve, generate_recoverable_host_keypair, pairing::resolve_host_keypair,
    push_dylib_with, save_host_created_tunnel_room_as_active_at, save_host_created_tunnel_room_at,
    NewTunnelRoom, TunnelApproveOptions, TunnelPushOptions,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, EdgePollResponse, PairEdgeRoomRequest,
    TunnelEnvelope, TunnelKeyPair, TunnelRole, TunnelSessionCrypto, ROOM_TOKEN_HEADER,
};
use xcloom_edge_relay::{build_edge_relay_router_with_hub, EdgeRelayConfig, EdgeRelayHub};

/// A relay whose rooms all end within the host's rotation margin.
async fn short_lived_relay() -> (String, String, tokio::task::JoinHandle<()>) {
    let token = xcloom_edge_relay::generate_edge_create_token();
    let hub = EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        max_room_lifetime: Duration::from_secs(10 * 60),
        ..EdgeRelayConfig::default()
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let router = build_edge_relay_router_with_hub(Arc::new(hub));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base, token, task)
}

/// How long [`Device::next`] waits for one host payload.
const DEVICE_WAIT: Duration = Duration::from_secs(30);

/// The app side of a room: pairs with a key and opens / answers host payloads.
pub(crate) struct Device {
    http: reqwest::Client,
    base: String,
    room_id: String,
    token: String,
    sess: TunnelSessionCrypto,
    cursor: u64,
}

impl Device {
    pub(crate) async fn pair(
        kp: &TunnelKeyPair,
        base: &str,
        room_id: &str,
        token: &str,
        secret: &str,
        host_pub_b64: &str,
    ) -> Self {
        let http = xcloom_core::http_client::loopback_client();
        let (host_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(host_pub_b64).unwrap();
        let status = http
            .post(format!("{base}/v1/edge/rooms/{room_id}/pair"))
            .header(ROOM_TOKEN_HEADER, token)
            .json(&PairEdgeRoomRequest {
                device_pubkey_x963_b64: kp.public_key_x963_b64(),
                pair_hmac: compute_pair_hmac_hex(token, room_id, &host_x963, &kp.public_key_x963())
                    .unwrap(),
                pair_secret_hmac: Some(
                    compute_pair_hmac_hex(secret, room_id, &host_x963, &kp.public_key_x963())
                        .unwrap(),
                ),
                pair_gate: Some(compute_relay_pair_gate_hex(secret).unwrap()),
            })
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_success(), "pair {room_id}: {status}");
        let sess = kp
            .derive_session_with_secret(TunnelRole::Device, &host_x963, room_id, Some(secret))
            .unwrap();
        Self {
            http,
            base: base.to_string(),
            room_id: room_id.to_string(),
            token: token.to_string(),
            sess,
            cursor: 0,
        }
    }

    /// One device poll that waits at most `wait_ms`.
    async fn poll(&self, wait_ms: u64) -> EdgePollResponse {
        let url = format!(
            "{}/v1/edge/rooms/{}/device-poll?after_seq={}&wait_ms={wait_ms}",
            self.base, self.room_id, self.cursor
        );
        let resp = self
            .http
            .get(&url)
            .header(ROOM_TOKEN_HEADER, &self.token)
            .send()
            .await
            .unwrap_or_else(|e| panic!("device poll {url}: {e:#}"));
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        assert!(
            status.is_success(),
            "device poll {url}: HTTP {status}: {body}"
        );
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("device poll {url}: {e}: {body}"))
    }

    /// Poll once without waiting, so the relay counts the device as polling. A continuity
    /// rotation (`try_continue_relay_room_via_rotation`) sends nothing to a room whose device has
    /// not polled recently, so a test must do this before the host checks the room.
    async fn mark_polling(&self) {
        let poll = self.poll(0).await;
        assert!(poll.items.is_empty(), "no host payload is expected yet");
    }

    /// The next host payload: `(envelope seq, plaintext)`. Fails after [`DEVICE_WAIT`] instead
    /// of polling until the room expires when the host never sends one.
    async fn next(&mut self) -> (u64, Vec<u8>) {
        let deadline = tokio::time::Instant::now() + DEVICE_WAIT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !left.is_zero(),
                "device waited {}s in room {} for a host payload after seq {} and none came; the host side gave up or never sent one",
                DEVICE_WAIT.as_secs(),
                self.room_id,
                self.cursor
            );
            let wait_ms = u64::try_from(left.as_millis())
                .unwrap_or(u64::MAX)
                .min(5000);
            let poll = self.poll(wait_ms).await;
            if let Some(item) = poll.items.into_iter().next() {
                self.cursor = item.seq;
                let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
                let xcloom_core::edge_tunnel::OpenedTunnelEnvelope::Inline(plain) =
                    self.sess.open_envelope(&env).unwrap()
                else {
                    panic!("test payloads are small enough to travel inline");
                };
                return (env.seq, plain);
            }
        }
    }

    async fn send(&mut self, v: &Value) {
        let sealed = self
            .sess
            .seal_payload(&serde_json::to_vec(v).unwrap())
            .unwrap();
        self.http
            .post(format!(
                "{}/v1/edge/rooms/{}/device-to-host",
                self.base, self.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &self.token)
            .json(&sealed.envelope)
            .send()
            .await
            .unwrap();
    }
}

/// R-5 end to end on a saved room: a push to a room that ends soon first moves the approved
/// device to a new room over the old channel, then saves the new room (sequence state, approval,
/// relay URL for the device) in place of the old one and delivers the patch there.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_to_a_room_that_ends_soon_moves_the_device_and_saves_the_new_room() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (base, create_token, relay) = short_lived_relay().await;
    let (scalar, host_kp) = generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let mut creator = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token.clone()));
    let (room_id, token, _, created) = creator
        .create_room_with_keypair(&base, None, host_kp)
        .await
        .unwrap();
    let secret = created.pair_secret.unwrap();
    save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room_id,
            room_token: &token,
            host_scalar: &scalar,
            pair_secret: &secret,
            // A hub this host runs: its create token is saved, so a later process can rotate.
            local_hub: true,
            create_room_token: Some(&create_token),
        },
    )
    .unwrap();
    let dev_kp = TunnelKeyPair::generate();
    let mut dev = Device::pair(&dev_kp, &base, &room_id, &token, &secret, &host_pub).await;
    let fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();

    let dylib = td.path().join("patch.dylib");
    let mut bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
    bytes.extend(std::iter::repeat_n(0u8, 60));
    std::fs::write(&dylib, &bytes).unwrap();
    let opts = TunnelPushOptions {
        dylib_path: dylib,
        room_id: Some(room_id.clone()),
        accept_device: Some(fp.clone()),
        ..Default::default()
    };

    let device = async {
        let (seq, plain) = dev.next().await;
        let cmd: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD, "{cmd}");
        assert_eq!(cmd["relay_url"], base.as_str());
        dev.send(&json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        let mut next = Device::pair(
            &dev_kp,
            &base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .await;
        let (seq, plain) = next.next().await;
        assert_eq!(plain, bytes, "the patch arrives in the new room");
        next.send(
            &json!({"ok": true, "ack_seq": seq, "kind": "dylib_reloaded",
                          "rebound_swift": 1, "rebound_objc": 0}),
        )
        .await;
        next.room_id.clone()
    };
    let no_prompt = |_: &str, _: &str| -> Option<bool> { None };
    let (pushed, new_room) = tokio::join!(
        push_dylib_with(
            &opts,
            &paths,
            Some(Duration::from_secs(10)),
            &no_prompt,
            None
        ),
        device
    );
    let out = pushed.expect("push after rotation");
    assert_ne!(new_room, room_id);
    assert_eq!(out["room_id"], new_room.as_str(), "{out}");

    // The old room is forgotten; the new one is saved with its state and the approval.
    let old_state =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room_id));
    assert!(old_state.is_none_or(|s| s.room_id != room_id));
    let saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&new_room))
            .expect("new room saved");
    assert_eq!(saved.room_id, new_room);
    assert_eq!(saved.relay_url, base);
    assert_eq!(
        saved.approved_device_fingerprint.as_deref(),
        Some(fp.as_str())
    );
    assert!(
        saved.session_state.next_tx_seq >= 2,
        "{:?}",
        saved.session_state
    );
    assert_eq!(saved.last_generation, 1);
    assert_eq!(
        saved.create_room_token.as_deref(),
        Some(create_token.as_str())
    );
    relay.abort();
}

/// A saved room the relay no longer has is removed, and the error says how to pair again.
#[test]
fn a_gone_room_is_forgotten_with_pairing_instructions() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (scalar, _) = generate_recoverable_host_keypair();
    save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: "https://relay.example",
            host_relay_url: None,
            room_id: "rm_gone",
            room_token: "tok",
            host_scalar: &scalar,
            pair_secret: "a-pair-secret-long-enough-0123456789",
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();
    assert!(load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some("rm_gone")
    )
    .is_some());
    let err = on_room_gone(
        &paths,
        anyhow::Error::new(EdgeRoomGone {
            room_id: "rm_gone".into(),
        }),
    );
    let msg = format!("{err:#}");
    assert!(msg.starts_with(ROOM_GONE_ERROR_CODE), "{msg}");
    assert!(msg.contains("xcloom tunnel start"), "{msg}");
    assert!(err.downcast_ref::<EdgeRoomGone>().is_some());
    assert!(load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some("rm_gone")
    )
    .is_none_or(|s| s.room_id != "rm_gone"));
    // Other errors pass through untouched.
    let other = on_room_gone(&paths, anyhow::anyhow!("network down"));
    assert_eq!(format!("{other:#}"), "network down");
}

#[tokio::test]
async fn fixed_relay_continuity_rotates_paired_room_preserving_persistent_host_identity() {
    let (base, create_token, relay) = short_lived_relay().await;
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());

    // Create Room 1 using the persistent host identity.
    let resolved_key = resolve_host_keypair(&paths, false).unwrap();
    let expected_host_pub = resolved_key.keypair.public_key_x963_b64();

    let mut initial_client = saved_room_client(&base, Some(&create_token))
        .unwrap()
        .with_persistent_host_scalar(resolved_key.persistent_scalar());
    let (room1_id, room1_token, _, pair1) = initial_client.create_room(&base, None).await.unwrap();
    let secret1 = pair1.pair_secret.clone().unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room1_id,
            room_token: &room1_token,
            host_scalar: resolved_key.scalar_bytes(),
            pair_secret: &secret1,
            local_hub: false,
            create_room_token: Some(&create_token),
        },
    )
    .unwrap();

    // Pair and approve the device on Room 1.
    let dev_kp = TunnelKeyPair::generate();
    let dev_fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    let mut dev = Device::pair(
        &dev_kp,
        &base,
        &room1_id,
        &room1_token,
        &secret1,
        &expected_host_pub,
    )
    .await;
    execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some(room1_id.clone()),
            device: dev_fp.clone(),
        },
        &paths,
    )
    .await
    .unwrap();
    // The host only rotates a room whose device polled recently. Without this poll the host's
    // status check can reach the relay before the device's first long poll, find no poll, and
    // return None, leaving the device waiting for a `rotate_room` that is never sent.
    dev.mark_polling().await;

    // Device handles the R-5 `rotate_room` command and pairs onto the successor room.
    let dev_side = async {
        let (seq, plain) = dev.next().await;
        let cmd: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD, "{cmd}");
        assert_eq!(cmd["host_pubkey_x963_b64"], expected_host_pub);
        dev.send(&json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        Device::pair(
            &dev_kp,
            &base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .await
    };

    let req = ContinuityRelayRequest {
        paths: &paths,
        device_relay_url: &base,
        host_api_base: &base,
        create_room_token: Some(&create_token),
        host_scalar: resolved_key.scalar_bytes(),
        host_pubkey_b64: &expected_host_pub,
    };
    let (continued_opt, _dev2) =
        tokio::join!(try_continue_relay_room_via_rotation(&req, None), dev_side);
    let continued = continued_opt.expect("paired room on fixed relay must rotate seamlessly");
    assert_eq!(continued.old_room_id, room1_id);
    assert_ne!(continued.room_id, room1_id);
    assert_eq!(continued.host_pubkey_x963_b64, expected_host_pub);
    assert_eq!(continued.device_fingerprint, dev_fp);

    // Offline/unresponsive device returns None cleanly so preview falls back to a fresh room.
    let fallback = try_continue_relay_room_via_rotation(&req, None).await;
    assert!(fallback.is_none());

    relay.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_room_if_due_advances_past_disk_seq_and_reserves_before_sealing() {
    let (base, create_token, relay) = short_lived_relay().await;
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());

    let resolved_key = resolve_host_keypair(&paths, false).unwrap();
    let expected_host_pub = resolved_key.keypair.public_key_x963_b64();

    let mut host = saved_room_client(&base, Some(&create_token))
        .unwrap()
        .with_persistent_host_scalar(resolved_key.persistent_scalar());
    let (room1_id, room1_token, _, pair1) = host.create_room(&base, None).await.unwrap();
    let secret1 = pair1.pair_secret.clone().unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room1_id,
            room_token: &room1_token,
            host_scalar: resolved_key.scalar_bytes(),
            pair_secret: &secret1,
            local_hub: false,
            create_room_token: Some(&create_token),
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let mut dev = Device::pair(
        &dev_kp,
        &base,
        &room1_id,
        &room1_token,
        &secret1,
        &expected_host_pub,
    )
    .await;
    host.wait_for_pair(Duration::from_secs(5)).await.unwrap();
    assert!(
        host.room_rotation_due(),
        "short-lived room must be due for rotation"
    );
    assert_eq!(host.next_tx_seq(), 1, "host in-memory seq starts at 1");

    // Simulate another process advancing disk `next_tx_seq` to 5 while `host` still has 1 in memory.
    let mut disk =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room1_id))
            .unwrap();
    disk.session_state.next_tx_seq = 5;
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &disk).unwrap();

    let dev_side = async {
        let (seq, plain) = dev.next().await;
        let cmd: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD, "{cmd}");
        assert_eq!(
            seq, 5,
            "rotate_room must merge disk next_tx_seq (5) instead of reusing stale in-memory seq (1)"
        );
        dev.send(&json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        Device::pair(
            &dev_kp,
            &base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .await
    };

    let (rotated, mut dev2) = tokio::join!(
        rotate_room_if_due(&paths, &room1_id, &mut host, None),
        dev_side
    );
    let rotation = rotated.unwrap().expect("rotation must succeed");
    let room2_id = rotation.pair_payload.room_id.clone();

    // Now test a FAILED rotation (device reads rotate_room seq 1 on room2 but never ACKs):
    // disk must STILL have reserved `next_tx_seq >= 2` so seq 1 is never reused.
    let mut short_host = host.with_ack_timeout(Some(Duration::from_millis(200)));
    let _ = short_host.poll_room_status_once().await.unwrap();
    assert!(short_host.room_rotation_due());

    let (failed_rot, (seq_on_room2, _)) = tokio::join!(
        rotate_room_if_due(&paths, &room2_id, &mut short_host, None),
        dev2.next()
    );
    assert!(
        failed_rot.unwrap().is_none(),
        "unacked rotation falls back cleanly"
    );
    assert_eq!(seq_on_room2, 1);
    let after_fail =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room2_id))
            .expect("room2 state preserved on failed rotation");
    assert!(
        after_fail.session_state.next_tx_seq >= 2,
        "reserved seq must remain >= 2 after failed rotate_room (got {})",
        after_fail.session_state.next_tx_seq
    );

    relay.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn try_continue_relay_room_via_rotation_advances_past_live_device_cursor_seq() {
    let (base, create_token, relay) = short_lived_relay().await;
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());

    let resolved_key = resolve_host_keypair(&paths, false).unwrap();
    let expected_host_pub = resolved_key.keypair.public_key_x963_b64();

    let mut host = saved_room_client(&base, Some(&create_token))
        .unwrap()
        .defer_device_ack_to_caller()
        .with_persistent_host_scalar(resolved_key.persistent_scalar());
    let (room1_id, room1_token, _, pair1) = host.create_room(&base, None).await.unwrap();
    let secret1 = pair1.pair_secret.clone().unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room1_id,
            room_token: &room1_token,
            host_scalar: resolved_key.scalar_bytes(),
            pair_secret: &secret1,
            local_hub: false,
            create_room_token: Some(&create_token),
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    let mut dev = Device::pair(
        &dev_kp,
        &base,
        &room1_id,
        &room1_token,
        &secret1,
        &expected_host_pub,
    )
    .await;
    execute_tunnel_approve(
        &TunnelApproveOptions {
            room_id: Some(room1_id.clone()),
            device: dev_fp.clone(),
        },
        &paths,
    )
    .await
    .unwrap();
    host.wait_for_pair(Duration::from_secs(5)).await.unwrap();

    // Push seq 1 and seq 2 and have the device receive & poll past them so `device_cursor_seq == 2`.
    for i in 1..=2u64 {
        let m = host
            .push_payload_bytes(
                crate::TunnelPayloadKind::ControlJson,
                format!(r#"{{"cmd":"ping","n":{i}}}"#).as_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(m.seq, i);
        let (rx_seq, _) = dev.next().await;
        assert_eq!(rx_seq, i);
    }
    // Advance relay `h2d.acked_seq` (`device_cursor_seq`) to 2.
    dev.mark_polling().await;

    // Simulate stale disk (`next_tx_seq = 1`) even though live relay `device_cursor_seq == 2`.
    let mut stale =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room1_id))
            .unwrap();
    stale.session_state.next_tx_seq = 1;
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &stale).unwrap();

    let dev_side = async {
        let (seq, plain) = dev.next().await;
        let cmd: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD, "{cmd}");
        assert_eq!(
            seq, 3,
            "try_continue_relay_room_via_rotation must advance past live device_cursor_seq (2) to seq 3"
        );
        dev.send(&json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        Device::pair(
            &dev_kp,
            &base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .await
    };

    let req = ContinuityRelayRequest {
        paths: &paths,
        device_relay_url: &base,
        host_api_base: &base,
        create_room_token: Some(&create_token),
        host_scalar: resolved_key.scalar_bytes(),
        host_pubkey_b64: &expected_host_pub,
    };
    let (continued, _dev2) =
        tokio::join!(try_continue_relay_room_via_rotation(&req, None), dev_side);
    let cont = continued.expect("continuity rotation must succeed past live device_cursor_seq");
    assert_eq!(cont.old_room_id, room1_id);
    assert_ne!(cont.room_id, room1_id);
    assert_eq!(cont.device_fingerprint, dev_fp);

    relay.abort();
}

#[tokio::test]
async fn sm4_p0_2_forget_stopped_local_room_never_unlinks_active_lockfile() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (scalar, _) = generate_recoverable_host_keypair();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: "https://relay.example",
            host_relay_url: None,
            room_id: "rm_locked_old",
            room_token: "rtk_old",
            host_scalar: &scalar,
            pair_secret: "a-pair-secret-long-enough-0123456789",
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();

    let _held = RoomStateFileLock::for_room(&paths.rooms_dir, "rm_locked_old")
        .await
        .unwrap();
    let lock_path = paths.rooms_dir.join("rm_locked_old.lock");
    assert!(lock_path.is_file());

    forget_stopped_local_room(&paths, "rm_locked_old");

    assert!(
        lock_path.is_file(),
        "SM4-P0-2: forget_stopped_local_room must NEVER unlink active .lock file"
    );
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    let acquired = xcloom_core::fs_safe::try_lock_file_exclusive(&probe).unwrap();
    if acquired {
        xcloom_core::fs_safe::unlock_file(&probe);
    }
    assert!(
        !acquired,
        "SM4-P0-2: non-blocking try_lock on same path must fail with WouldBlock while original lock is held"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm4_p0_2_push_dylib_acquires_new_room_lock_after_rotation_and_releases_before_network_push(
) {
    use axum::body::Body;
    use axum::http::Request;
    use axum::middleware::{self, Next};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let token = xcloom_edge_relay::generate_edge_create_token();
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        max_room_lifetime: Duration::from_secs(10 * 60),
        ..EdgeRelayConfig::default()
    }));

    let (scalar, host_kp) = generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();

    // Shared coordination state for deterministic zero-sleep lock check on rm_new.
    let old_room_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let new_room_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let holding_new_lock = Arc::new(AtomicBool::new(false));
    let bypassed_new_lock = Arc::new(AtomicBool::new(false));
    let lock_held_during_push = Arc::new(AtomicBool::new(false));
    let new_lock_armed = Arc::new(tokio::sync::Notify::new());
    let pushed_to_new_notify = Arc::new(tokio::sync::Notify::new());

    let mw_paths = paths.clone();
    let mw_old = Arc::clone(&old_room_slot);
    let mw_new = Arc::clone(&new_room_slot);
    let mw_holding = Arc::clone(&holding_new_lock);
    let mw_bypassed = Arc::clone(&bypassed_new_lock);
    let mw_held_during_push = Arc::clone(&lock_held_during_push);
    let mw_armed = Arc::clone(&new_lock_armed);
    let mw_pushed = Arc::clone(&pushed_to_new_notify);

    let router = build_edge_relay_router_with_hub(hub).layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let paths = mw_paths.clone();
            let old_slot = Arc::clone(&mw_old);
            let new_slot = Arc::clone(&mw_new);
            let holding = Arc::clone(&mw_holding);
            let bypassed = Arc::clone(&mw_bypassed);
            let held_during_push = Arc::clone(&mw_held_during_push);
            let armed = Arc::clone(&mw_armed);
            let pushed = Arc::clone(&mw_pushed);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let old_id = old_slot.lock().unwrap().clone();
                let is_new_room = path
                    .strip_prefix("/v1/edge/rooms/")
                    .and_then(|rest| rest.split('/').next())
                    .map(|rid| !old_id.is_empty() && rid != old_id && rid.starts_with("rm_"))
                    .unwrap_or(false);
                let rid_opt = path
                    .strip_prefix("/v1/edge/rooms/")
                    .and_then(|rest| rest.split('/').next())
                    .map(str::to_string);

                if is_new_room
                    && method == axum::http::Method::POST
                    && path.ends_with("/host-to-device")
                {
                    if holding.load(Ordering::SeqCst) {
                        bypassed.store(true, Ordering::SeqCst);
                    }
                    pushed.notify_waiters();
                    if let Some(ref rid) = rid_opt {
                        let lp = paths.rooms_dir.join(format!("{rid}.lock"));
                        if lp.exists()
                            && let Ok(f) =
                                std::fs::OpenOptions::new().read(true).write(true).open(&lp)
                        {
                            match xcloom_core::fs_safe::try_lock_file_exclusive(&f) {
                                Ok(true) => xcloom_core::fs_safe::unlock_file(&f),
                                Ok(false) => held_during_push.store(true, Ordering::SeqCst),
                                Err(err) => panic!(
                                    "unexpected I/O error probing room lock {}: {err}",
                                    lp.display()
                                ),
                            }
                        }
                    }
                }

                let resp = next.run(req).await;

                // Right when device pairs rm_new (POST /rm_new/pair succeeds), record rm_new and
                // signal our sibling task to grab rm_new.lock before host finishes rotation.
                if is_new_room
                    && method == axum::http::Method::POST
                    && path.ends_with("/pair")
                    && resp.status().is_success()
                    && let Some(rid) = rid_opt
                {
                    *new_slot.lock().unwrap() = Some(rid);
                    armed.notify_waiters();
                }
                resp
            }
        },
    ));

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let relay = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut creator = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(token.clone()));
    let (room_id, room_token, _, created) = creator
        .create_room_with_keypair(&base, None, host_kp)
        .await
        .unwrap();
    *old_room_slot.lock().unwrap() = room_id.clone();
    let secret = created.pair_secret.unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &scalar,
            pair_secret: &secret,
            local_hub: true,
            create_room_token: Some(&token),
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let mut dev = Device::pair(&dev_kp, &base, &room_id, &room_token, &secret, &host_pub).await;
    let fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();

    let dylib = td.path().join("patch.dylib");
    let mut bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
    bytes.extend(std::iter::repeat_n(0u8, 60));
    std::fs::write(&dylib, &bytes).unwrap();
    let opts = TunnelPushOptions {
        dylib_path: dylib,
        room_id: Some(room_id.clone()),
        accept_device: Some(fp.clone()),
        ..Default::default()
    };

    // Sibling task: acquires rm_new.lock as soon as rm_new pairs, waits until push_dylib drops
    // rm_old.lock (fixed) or bypasses to POST /host-to-device (baseline), then bumps rm_new's
    // next_tx_seq to 10 before releasing rm_new.lock.
    let sib_paths = paths.clone();
    let sib_old = room_id.clone();
    let sib_new_slot = Arc::clone(&new_room_slot);
    let sib_holding = Arc::clone(&holding_new_lock);
    let sib_armed = Arc::clone(&new_lock_armed);
    let sib_pushed = Arc::clone(&pushed_to_new_notify);
    let sibling = tokio::spawn(async move {
        sib_armed.notified().await;
        let new_rid = sib_new_slot.lock().unwrap().clone().unwrap();
        let new_lock = RoomStateFileLock::for_room(&sib_paths.rooms_dir, &new_rid)
            .await
            .unwrap();
        sib_holding.store(true, Ordering::SeqCst);

        // Wait until either rm_old.lock is released (fixed path drops rm_old.lock before acquiring
        // rm_new.lock) OR push_dylib bypassed rm_new.lock and hit POST /host-to-device (baseline).
        let old_lock_path = sib_paths.rooms_dir.join(format!("{sib_old}.lock"));
        loop {
            let old_released = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&old_lock_path)
                .ok()
                .is_some_and(|f| {
                    if matches!(xcloom_core::fs_safe::try_lock_file_exclusive(&f), Ok(true)) {
                        xcloom_core::fs_safe::unlock_file(&f);
                        true
                    } else {
                        false
                    }
                });
            if old_released
                && sib_paths
                    .rooms_dir
                    .join(format!("{new_rid}.json"))
                    .is_file()
            {
                if let Some(mut st) = load_saved_tunnel_room_from_paths(
                    &sib_paths.rooms_dir,
                    &sib_paths.active_file,
                    Some(&new_rid),
                ) {
                    st.session_state.next_tx_seq = 10;
                    persist_tunnel_room_state(&sib_paths.rooms_dir, &sib_paths.active_file, &st)
                        .unwrap();
                }
                sib_holding.store(false, Ordering::SeqCst);
                drop(new_lock);
                return;
            }
            tokio::select! {
                _ = sib_pushed.notified() => {
                    sib_holding.store(false, Ordering::SeqCst);
                    drop(new_lock);
                    return;
                }
                _ = tokio::task::yield_now() => {}
            }
        }
    });

    let device = async {
        let (seq, plain) = dev.next().await;
        let cmd: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD);
        let mut next = Device::pair(
            &dev_kp,
            &base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .await;
        dev.send(&json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        let (seq, plain) = next.next().await;
        assert_eq!(plain, bytes);
        next.send(&json!({
            "ok": true,
            "ack_seq": seq,
            "kind": "dylib_reloaded",
            "rebound_swift": 1,
            "rebound_objc": 0
        }))
        .await;
        seq
    };

    let no_prompt = |_: &str, _: &str| -> Option<bool> { None };
    let (pushed, rx_seq) = tokio::join!(
        push_dylib_with(
            &opts,
            &paths,
            Some(Duration::from_secs(10)),
            &no_prompt,
            None
        ),
        device
    );
    sibling.await.unwrap();
    let out = pushed.expect("push after rotation succeeds");

    assert!(
        !bypassed_new_lock.load(Ordering::SeqCst),
        "SM4-P0-2 violated: push_dylib entered POST /host-to-device on rotated room while sibling held rm_new.lock"
    );
    assert!(
        !lock_held_during_push.load(Ordering::SeqCst),
        "SM4-P0-2 violated: push_dylib must release RoomStateFileLock before network push"
    );
    assert_eq!(
        rx_seq, 10,
        "SM4-P0-2 violated: push_dylib must observe sibling's next_tx_seq=10 under rm_new.lock, got seq={rx_seq} (out={out})"
    );
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm4_p1_4_host_recovers_rotation_when_room_rotated_receipt_drops_with_502() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::middleware::{self, Next};
    use axum::response::IntoResponse;

    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let token = xcloom_edge_relay::generate_edge_create_token();
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        max_room_lifetime: Duration::from_secs(10 * 60),
        ..EdgeRelayConfig::default()
    }));

    let old_room_slot: Arc<std::sync::Mutex<String>> =
        Arc::new(std::sync::Mutex::new(String::new()));
    let mw_old = Arc::clone(&old_room_slot);
    let router = build_edge_relay_router_with_hub(hub).layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let old_slot = Arc::clone(&mw_old);
            async move {
                let old_id = old_slot.lock().unwrap().clone();
                if !old_id.is_empty()
                    && req.method() == axum::http::Method::POST
                    && req.uri().path() == format!("/v1/edge/rooms/{old_id}/device-to-host")
                {
                    return (
                        StatusCode::BAD_GATEWAY,
                        "injected 502 on room_rotated receipt",
                    )
                        .into_response();
                }
                next.run(req).await
            }
        },
    ));

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let relay = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (scalar, host_kp) = generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let mut host = saved_room_client(&base, Some(&token))
        .unwrap()
        .with_persistent_host_scalar(Some(scalar))
        .with_ack_timeout(Some(Duration::from_millis(150)));
    let (room_old, room_token, _, created) = host
        .create_room_with_keypair(&base, None, host_kp)
        .await
        .unwrap();
    *old_room_slot.lock().unwrap() = room_old.clone();
    let secret = created.pair_secret.unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room_old,
            room_token: &room_token,
            host_scalar: &scalar,
            pair_secret: &secret,
            local_hub: true,
            create_room_token: Some(&token),
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let mut dev = Device::pair(&dev_kp, &base, &room_old, &room_token, &secret, &host_pub).await;
    host.wait_for_pair(Duration::from_secs(5)).await.unwrap();
    let _ = host.poll_room_status_once().await.unwrap();
    assert!(host.room_rotation_due());

    // Device pairs the new room BEFORE sending `room_rotated` on `old`, and `room_rotated` hits 502!
    let dev_side = async {
        let (seq, plain) = dev.next().await;
        let cmd: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(cmd["cmd"], ROTATE_ROOM_CMD);
        let next_dev = Device::pair(
            &dev_kp,
            &base,
            cmd["room_id"].as_str().unwrap(),
            cmd["room_token"].as_str().unwrap(),
            cmd["pair_secret"].as_str().unwrap(),
            cmd["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .await;
        // Attempt receipt on old room -> relay returns 502 (dropped!).
        dev.send(&json!({"ok": true, "ack_seq": seq, "kind": ACK_KIND_ROOM_ROTATED}))
            .await;
        next_dev
    };

    let (rotated, mut next_dev) = tokio::join!(
        rotate_room_if_due(&paths, &room_old, &mut host, None),
        dev_side
    );
    let rot = rotated.expect("rotation must not error").expect(
        "SM4-P1-4: host must recover paired successor room even when room_rotated receipt hits 502",
    );
    assert_eq!(rot.pair_payload.room_id, next_dev.room_id);
    assert_eq!(host.room_id(), next_dev.room_id);

    // Confirm host and device still communicate cleanly on the recovered room.
    host.set_ack_timeout(None);
    host.push_payload_bytes(crate::TunnelPayloadKind::ControlJson, br#"{"cmd":"ping"}"#)
        .await
        .unwrap();
    let (_, got) = next_dev.next().await;
    assert_eq!(got, br#"{"cmd":"ping"}"#);

    relay.abort();
}

#[tokio::test]
async fn sm4_p1_4_continuity_recovers_pending_successor_when_old_room_is_gone_or_stale() {
    use axum::body::Body;
    use axum::http::Request;
    use axum::middleware::{self, Next};
    use xcloom_edge_relay::{
        build_edge_relay_router_with_hub, generate_edge_create_token, EdgeRelayConfig, EdgeRelayHub,
    };

    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let token = generate_edge_create_token();
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        ..EdgeRelayConfig::default()
    }));

    let stale_room_slot: Arc<std::sync::Mutex<String>> =
        Arc::new(std::sync::Mutex::new(String::new()));
    let mw_stale = Arc::clone(&stale_room_slot);
    let router = build_edge_relay_router_with_hub(hub).layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let stale_slot = Arc::clone(&mw_stale);
            async move {
                let stale_id = stale_slot.lock().unwrap().clone();
                let is_stale_poll = !stale_id.is_empty()
                    && req.method() == axum::http::Method::GET
                    && req.uri().path() == format!("/v1/edge/rooms/{stale_id}/host-poll");
                let resp = next.run(req).await;
                if is_stale_poll && resp.status().is_success() {
                    let (mut parts, body) = resp.into_parts();
                    let bytes = axum::body::to_bytes(body, 4 * 1024 * 1024)
                        .await
                        .unwrap_or_default();
                    if let Ok(mut val) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("device_last_poll_age_ms".into(), json!(120_000));
                        }
                        let new_bytes = serde_json::to_vec(&val).unwrap();
                        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                        return axum::response::Response::from_parts(parts, Body::from(new_bytes));
                    }
                    return axum::response::Response::from_parts(parts, Body::from(bytes));
                }
                resp
            }
        },
    ));

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let relay = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (scalar, host_kp) = generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let dev_kp = TunnelKeyPair::generate();
    let dev_pub = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();
    let http = xcloom_core::http_client::loopback_client();

    // Helper: create a live successor room on the relay, pair the device, and poll it once so
    // `device_last_poll_age_ms` is fresh (<= 60s).
    let make_live_successor = |base: String,
                               token: String,
                               scalar: [u8; 32],
                               host_kp: TunnelKeyPair,
                               dev_kp: TunnelKeyPair,
                               http: reqwest::Client| async move {
        let mut c = saved_room_client(&base, Some(&token))
            .unwrap()
            .with_persistent_host_scalar(Some(scalar));
        let (rid, rtok, _, payload) = c
            .create_room_with_keypair(&base, None, host_kp)
            .await
            .unwrap();
        let sec = payload.pair_secret.clone().unwrap();
        let _dev = Device::pair(
            &dev_kp,
            &base,
            &rid,
            &rtok,
            &sec,
            &payload.host_pubkey_x963_b64,
        )
        .await;
        // Device actively polls the successor room.
        let poll = http
            .get(format!(
                "{base}/v1/edge/rooms/{rid}/device-poll?after_seq=0&wait_ms=0"
            ))
            .header(ROOM_TOKEN_HEADER, &rtok)
            .send()
            .await
            .unwrap();
        assert!(poll.status().is_success());
        (rid, rtok, sec, payload)
    };

    // Subcase A: `rm_old` is GONE (410) on the relay, while `rm_new` is paired & actively polled.
    let (rm_new_a, rtok_new_a, sec_new_a, _) = make_live_successor(
        base.clone(),
        token.clone(),
        scalar,
        host_kp.clone(),
        dev_kp.clone(),
        http.clone(),
    )
    .await;
    save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &rm_new_a,
            room_token: &rtok_new_a,
            host_scalar: &scalar,
            pair_secret: &sec_new_a,
            local_hub: false,
            create_room_token: Some(&token),
        },
    )
    .unwrap();
    let rm_gone_id = "rm_gone_410_old";
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: rm_gone_id,
            room_token: "rtk_gone_410",
            host_scalar: &scalar,
            pair_secret: "gone-room-pair-secret-0123456789abcdef",
            local_hub: false,
            create_room_token: Some(&token),
        },
    )
    .unwrap();
    let mut old_a =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(rm_gone_id))
            .unwrap();
    old_a.approved_device_fingerprint = Some(dev_fp.clone());
    old_a.pending_successor_room_id = Some(rm_new_a.clone());
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &old_a).unwrap();

    let req = ContinuityRelayRequest {
        paths: &paths,
        device_relay_url: &base,
        host_api_base: &base,
        create_room_token: Some(&token),
        host_scalar: &scalar,
        host_pubkey_b64: &host_pub,
    };
    let cont_a = try_continue_relay_room_via_rotation(&req, None)
        .await
        .expect(
        "SM4-P1-4: continuity must adopt paired pending_successor_room_id even when rm_old is 410",
    );
    assert_eq!(cont_a.room_id, rm_new_a);
    assert_eq!(cont_a.device_fingerprint, dev_fp);
    assert!(
        !paths.rooms_dir.join(format!("{rm_gone_id}.json")).exists(),
        "rm_old must be retired after adopting pending successor"
    );

    // Subcase B: `rm_old` still exists on relay, but its `device_last_poll_age_ms` is stale (120s)
    // because the device moved exclusively to `rm_new_b` (actively polled).
    let (rm_stale_b, rtok_stale_b, sec_stale_b, _) = make_live_successor(
        base.clone(),
        token.clone(),
        scalar,
        host_kp.clone(),
        dev_kp.clone(),
        http.clone(),
    )
    .await;
    *stale_room_slot.lock().unwrap() = rm_stale_b.clone();
    let (rm_new_b, rtok_new_b, sec_new_b, _) = make_live_successor(
        base.clone(),
        token.clone(),
        scalar,
        host_kp.clone(),
        dev_kp.clone(),
        http.clone(),
    )
    .await;
    save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &rm_new_b,
            room_token: &rtok_new_b,
            host_scalar: &scalar,
            pair_secret: &sec_new_b,
            local_hub: false,
            create_room_token: Some(&token),
        },
    )
    .unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &rm_stale_b,
            room_token: &rtok_stale_b,
            host_scalar: &scalar,
            pair_secret: &sec_stale_b,
            local_hub: false,
            create_room_token: Some(&token),
        },
    )
    .unwrap();
    let mut old_b =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&rm_stale_b))
            .unwrap();
    old_b.approved_device_fingerprint = Some(dev_fp.clone());
    old_b.pending_successor_room_id = Some(rm_new_b.clone());
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &old_b).unwrap();

    let cont_b = try_continue_relay_room_via_rotation(&req, None)
        .await
        .expect("SM4-P1-4: continuity must adopt paired pending_successor_room_id when rm_old has stale poll age");
    assert_eq!(cont_b.room_id, rm_new_b);

    // Subcase C: Revoked device on pending successor must NEVER be adopted even when rm_old is 410!
    let (rm_new_c, rtok_new_c, sec_new_c, _) = make_live_successor(
        base.clone(),
        token.clone(),
        scalar,
        host_kp.clone(),
        dev_kp.clone(),
        http.clone(),
    )
    .await;
    save_host_created_tunnel_room_at(
        &paths.rooms_dir,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &rm_new_c,
            room_token: &rtok_new_c,
            host_scalar: &scalar,
            pair_secret: &sec_new_c,
            local_hub: false,
            create_room_token: Some(&token),
        },
    )
    .unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: "rm_gone_revoked",
            room_token: "rtk_gone_rev",
            host_scalar: &scalar,
            pair_secret: "gone-rev-pair-secret-0123456789abcdef",
            local_hub: false,
            create_room_token: Some(&token),
        },
    )
    .unwrap();
    let mut old_c = load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some("rm_gone_revoked"),
    )
    .unwrap();
    old_c.approved_device_fingerprint = Some(dev_fp.clone());
    old_c.pending_successor_room_id = Some(rm_new_c);
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &old_c).unwrap();
    TrustedDeviceRegistry::revoke_at(&paths.trusted_devices_file(), &dev_fp).unwrap();

    let cont_c = try_continue_relay_room_via_rotation(&req, None).await;
    assert!(
        cont_c.is_none(),
        "SM4-P0-3 + SM4-P1-4: continuity recovery must refuse a revoked device on pending successor"
    );

    relay.abort();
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
    let rev = crate::tunnel_room::execute_tunnel_devices(Some(&dev_fp), &paths).unwrap();
    assert_eq!(rev["ok"], json!(true));

    // 1. Saved room & active-tunnel.json must have approved_device_fingerprint cleared.
    let saved_after =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some("rm_rev_1"))
            .unwrap();
    assert_eq!(
        saved_after.approved_device_fingerprint, None,
        "SM4-P0-3: --revoke must clear approved_device_fingerprint on saved room"
    );
    let active_raw = std::fs::read_to_string(&paths.active_file).unwrap();
    let active_after: SavedTunnelRoomState = serde_json::from_str(&active_raw).unwrap();
    assert_eq!(
        active_after.approved_device_fingerprint, None,
        "SM4-P0-3: --revoke must clear approved_device_fingerprint on active-tunnel.json"
    );

    // 2. Even if a stale in-memory caller still passes `saved_fingerprint = Some(&dev_fp)` (or a
    //    permissive confirm callback), approve_device_with_registry MUST reject the revoked device
    //    unless `--accept-device` explicitly re-approves it!
    let err = crate::tunnel_room::pairing::approve_device_with_registry(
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

    let rot = crate::tunnel_client::RoomRotation {
        old_room_id: "rm_rev_1".into(),
        pair_payload: payload2,
        host_secret_scalar: host_scalar,
    };
    save_rotated_room(&paths, "rm_rev_1", &rot, &client).unwrap();

    let reg = TrustedDeviceRegistry::load_or_default(&paths.trusted_devices_file()).unwrap();
    assert!(
        !reg.contains_fingerprint(&dev_fp, Some(&host_fp)),
        "SM4-P0-3: save_rotated_room must NEVER resurrect revoked device into trusted-devices.json"
    );
    srv.abort();
}
