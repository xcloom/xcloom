use super::*;
use crate::handlers::is_valid_room_id;
use axum::http::StatusCode;
use serde_json::{json, Value};
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, CreateEdgeRoomRequest, CreateEdgeRoomResponse, EdgePollResponse,
    MissingChunksRequest, MissingChunksResponse, PairEdgeRoomRequest, PairEdgeRoomResponse,
    TunnelKeyPair, ROOM_TOKEN_HEADER,
};

pub(crate) fn shared_test_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(xcloom_core::http_client::loopback_client)
        .clone()
}

fn allow_any_room_create() -> RoomCreateAuthValidator {
    Arc::new(|_: &HeaderMap, _: Option<IpAddr>| Some("test-owner".to_string()))
}

/// Hub whose room creation is explicitly opened by a validator (tests only): the production
/// default fails closed without `XCLOOM_EDGE_CREATE_TOKEN`.
fn open_create_test_hub() -> EdgeRelayHub {
    EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: None,
        custom_create_auth: Some(allow_any_room_create()),
        ..EdgeRelayConfig::default()
    })
}

pub(crate) async fn spawn_edge_server(
    hub: Arc<EdgeRelayHub>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = build_edge_relay_router_with_hub(hub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn edge_relay_create_room_and_pair_hmac_validation_and_hijack_409() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();

    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();
    let rogue_kp = TunnelKeyPair::generate();

    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(created.room_id.starts_with("rm_"));
    assert!(created.room_token.starts_with("rtk_"));

    // Invalid pairing HMAC rejected with 401
    let bad_pair = client
        .post(format!("{base}/v1/edge/rooms/{}/pair", created.room_id))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
            pair_hmac: "0".repeat(64),
            pair_secret_hmac: None,
            pair_gate: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pair.status(), StatusCode::UNAUTHORIZED);

    // Valid pairing succeeds
    let good_hmac = compute_pair_hmac_hex(
        &created.room_token,
        &created.room_id,
        &host_kp.public_key_x963(),
        &dev_kp.public_key_x963(),
    )
    .unwrap();
    let ok_pair: PairEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms/{}/pair", created.room_id))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
            pair_hmac: good_hmac.clone(),
            pair_secret_hmac: None,
            pair_gate: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ok_pair.paired);
    assert_eq!(ok_pair.device_pubkey_x963_b64, dev_kp.public_key_x963_b64());

    // Idempotent retry by the SAME device succeeds (200 OK)
    let retry = client
        .post(format!("{base}/v1/edge/rooms/{}/pair", created.room_id))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
            pair_hmac: good_hmac,
            pair_secret_hmac: None,
            pair_gate: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::OK);

    // Rogue second device trying to overwrite pairing even with room_token gets 409 CONFLICT
    let rogue_hmac = compute_pair_hmac_hex(
        &created.room_token,
        &created.room_id,
        &host_kp.public_key_x963(),
        &rogue_kp.public_key_x963(),
    )
    .unwrap();
    let hijack = client
        .post(format!("{base}/v1/edge/rooms/{}/pair", created.room_id))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: rogue_kp.public_key_x963_b64(),
            pair_hmac: rogue_hmac,
            pair_secret_hmac: None,
            pair_gate: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(hijack.status(), StatusCode::CONFLICT);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_pair_wakes_waiting_host_instantly_via_notify() {
    let hub = Arc::new(open_create_test_hub());
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();

    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Host begins 5000ms long-poll BEFORE device pairs; wait deterministically until
    // the server registers the Notify waiter (`active_poll_waiters() == 1`), then pair!
    let poll_client = client.clone();
    let poll_url = format!(
        "{base}/v1/edge/rooms/{}/host-poll?after_seq=0&wait_ms=5000&until_paired=true",
        created.room_id
    );
    let tok_clone = created.room_token.clone();
    let host_waiter = tokio::spawn(async move {
        poll_client
            .get(poll_url)
            .header(ROOM_TOKEN_HEADER, tok_clone)
            .send()
            .await
            .unwrap()
            .json::<EdgePollResponse>()
            .await
            .unwrap()
    });

    while hub.active_poll_waiters() == 0 {
        tokio::task::yield_now().await;
    }

    let pair_hmac = compute_pair_hmac_hex(
        &created.room_token,
        &created.room_id,
        &host_kp.public_key_x963(),
        &dev_kp.public_key_x963(),
    )
    .unwrap();
    client
        .post(format!("{base}/v1/edge/rooms/{}/pair", created.room_id))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
            pair_hmac,
            pair_secret_hmac: None,
            pair_gate: None,
        })
        .send()
        .await
        .unwrap();

    // Being woken by the pairing (rather than by the long-poll timeout) shows in `paired`;
    // how long that takes on a given machine is not asserted here.
    let woken = host_waiter.await.unwrap();
    assert!(woken.paired);
    assert_eq!(
        woken.device_pubkey_x963_b64.as_deref(),
        Some(dev_kp.public_key_x963_b64().as_str())
    );

    // Also verify `until_paired=true` returns immediately (<< 500ms) when ALREADY paired!
    let immediate: EdgePollResponse = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/host-poll?after_seq=0&wait_ms=5000&until_paired=true",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(immediate.paired);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_bidirectional_notify_long_poll_and_direction_enforcement() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();

    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hmac = compute_pair_hmac_hex(
        &created.room_token,
        &created.room_id,
        &host_kp.public_key_x963(),
        &dev_kp.public_key_x963(),
    )
    .unwrap();
    client
        .post(format!("{base}/v1/edge/rooms/{}/pair", created.room_id))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_kp.public_key_x963_b64(),
            pair_hmac: hmac,
            pair_secret_hmac: None,
            pair_gate: None,
        })
        .send()
        .await
        .unwrap();

    // Wrong direction on /host-to-device rejected with 400
    let wrong_dir = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&json!({ "direction": "device_to_host", "seq": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_dir.status(), StatusCode::BAD_REQUEST);

    // Device starts long-poll (`wait_ms=5000`); Host push wakes it immediately!
    let dev_client = client.clone();
    let dev_url = format!(
        "{base}/v1/edge/rooms/{}/device-poll?after_seq=0&wait_ms=5000",
        created.room_id
    );
    let tok = created.room_token.clone();
    let dev_wait = tokio::spawn(async move {
        dev_client
            .get(dev_url)
            .header(ROOM_TOKEN_HEADER, tok)
            .send()
            .await
            .unwrap()
            .json::<EdgePollResponse>()
            .await
            .unwrap()
    });

    client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&json!({ "direction": "host_to_device", "seq": 1, "cmd": "tree" }))
        .send()
        .await
        .unwrap();

    let dev_got = dev_wait.await.unwrap();
    assert_eq!(dev_got.latest_seq, 1);
    assert_eq!(dev_got.items.len(), 1);
    assert_eq!(dev_got.items[0].envelope["cmd"], "tree");
    // Each envelope is sent once, in `items`; the legacy field stays empty.
    assert!(dev_got.envelopes.is_empty());

    // Polling with after_seq=1 and wait_ms=0 returns empty immediately
    let empty_poll: EdgePollResponse = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=1&wait_ms=0",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(empty_poll.items.is_empty());
    assert_eq!(empty_poll.latest_seq, 1);

    // Paired host starts long-poll (`wait_ms=5000`); Device reply wakes it immediately!
    let host_client = client.clone();
    let host_url = format!(
        "{base}/v1/edge/rooms/{}/host-poll?after_seq=0&wait_ms=5000",
        created.room_id
    );
    let tok2 = created.room_token.clone();
    let host_wait = tokio::spawn(async move {
        host_client
            .get(host_url)
            .header(ROOM_TOKEN_HEADER, tok2)
            .send()
            .await
            .unwrap()
            .json::<EdgePollResponse>()
            .await
            .unwrap()
    });

    client
        .post(format!(
            "{base}/v1/edge/rooms/{}/device-to-host",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&json!({ "direction": "device_to_host", "seq": 1, "status": "reloaded" }))
        .send()
        .await
        .unwrap();

    let host_got = host_wait.await.unwrap();
    assert_eq!(host_got.latest_seq, 1);
    assert_eq!(host_got.items[0].envelope["status"], "reloaded");

    srv.abort();
}

#[tokio::test]
async fn edge_relay_missing_chunks_upload_download_413_oversize_and_400_bad_id() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();

    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let c1 = "a".repeat(64);
    let c2 = "b".repeat(64);

    let miss1: MissingChunksResponse = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/chunks/missing",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&MissingChunksRequest {
            chunk_ids: vec![c1.clone(), c2.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(miss1.missing, vec![c1.clone(), c2.clone()]);

    // Upload exact 600 KiB chunk -> 200 OK
    let exact_600k = vec![0x5Au8; MAX_CHUNK_CIPHERTEXT_BYTES];
    let put_ok = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/{c1}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .body(exact_600k.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_ok.status(), StatusCode::OK);

    // Upload 600 KiB + 1 byte -> 413 PAYLOAD_TOO_LARGE
    let over_600k = vec![0x5Au8; MAX_CHUNK_CIPHERTEXT_BYTES + 1];
    let put_413 = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/{c2}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .body(over_600k)
        .send()
        .await
        .unwrap();
    assert_eq!(put_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Non-sha256 chunk_id -> 400 BAD_REQUEST
    let put_400 = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/not-a-valid-sha256",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .body(vec![0x11u8; 32])
        .send()
        .await
        .unwrap();
    assert_eq!(put_400.status(), StatusCode::BAD_REQUEST);

    // Now /chunks/missing reports ONLY c2 missing!
    let miss2: MissingChunksResponse = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/chunks/missing",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&MissingChunksRequest {
            chunk_ids: vec![c1.clone(), c2.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(miss2.missing, vec![c2.clone()]);

    // GET c1 returns exact 600 KiB bytes; GET c2 returns 404
    let dl_c1 = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/chunks/{c1}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(&dl_c1[..], &exact_600k[..]);

    let dl_c2 = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/chunks/{c2}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_c2.status(), StatusCode::NOT_FOUND);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_constant_time_token_rejects_missing_short_long_and_forged_with_401() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();

    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Missing header -> 401
    let no_hdr = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=0&wait_ms=0",
            created.room_id
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(no_hdr.status(), StatusCode::UNAUTHORIZED);

    // Short token, overlong token, and same-length 1-char-mutated token -> all 401
    let mut same_len_forged = created.room_token.clone();
    let last = same_len_forged.pop().unwrap();
    same_len_forged.push(if last == 'a' { 'b' } else { 'a' });

    for bad_tok in [
        "rtk_short",
        &(created.room_token.clone() + "extra"),
        &same_len_forged,
    ] {
        let r = client
            .get(format!(
                "{base}/v1/edge/rooms/{}/device-poll?after_seq=0&wait_ms=0",
                created.room_id
            ))
            .header(ROOM_TOKEN_HEADER, bad_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    srv.abort();
}

#[tokio::test]
async fn edge_relay_lru_room_eviction_ttl_expiration_and_per_room_chunk_budget() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        max_rooms: 2,
        max_room_bytes: 1024,
        max_hub_bytes: 4096,
        max_chunk_ciphertext_bytes: 1024,
        room_ttl: Duration::from_secs(60),
        create_room_token: None,
        custom_create_auth: Some(allow_any_room_create()),
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let client = shared_test_http_client();
    let kp = TunnelKeyPair::generate();

    let mk_room = || async {
        client
            .post(format!("{base}/v1/edge/rooms"))
            .json(&CreateEdgeRoomRequest {
                host_pubkey_x963_b64: kp.public_key_x963_b64(),
                device_pair_verifier: None,
            })
            .send()
            .await
            .unwrap()
            .json::<CreateEdgeRoomResponse>()
            .await
            .unwrap()
    };

    let r1 = mk_room().await;
    let r2 = mk_room().await;
    // Touch r1 so r2 becomes LRU!
    let touch = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=0&wait_ms=0",
            r1.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &r1.room_token)
        .send()
        .await
        .unwrap();
    assert_eq!(touch.status(), StatusCode::OK);

    // Creating r3 at max_rooms=2 evicts r2 (LRU) while preserving r1!
    let r3 = mk_room().await;
    assert_eq!(hub.room_count(), 2);
    let r2_gone = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=0&wait_ms=0",
            r2.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &r2.room_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r2_gone.status(), StatusCode::NOT_FOUND);

    // Per-room chunk LRU within max_room_bytes=1024. A chunk staged for a manifest that has not
    // been posted is pinned, so a second 600 B chunk does not fit and gets 413.
    let cid_a = "1".repeat(64);
    let cid_b = "2".repeat(64);
    let cid_c = "3".repeat(64);
    let put = |cid: String, fill: u8| {
        let req = client
            .put(format!("{base}/v1/edge/rooms/{}/chunks/{cid}", r3.room_id))
            .header(ROOM_TOKEN_HEADER, &r3.room_token)
            .body(vec![fill; 600]);
        async move { req.send().await.unwrap() }
    };
    assert_eq!(put(cid_a.clone(), 0xA1).await.status(), StatusCode::OK);
    let refused = put(cid_b.clone(), 0xB2).await;
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = refused.json().await.unwrap();
    assert_eq!(body["code"], protocol::ROOM_BUDGET_EXCEEDED_CODE);

    // Post a manifest in each direction and acknowledge both: chunk A is no longer pinned.
    for (route, dir) in [
        ("host-to-device", "host_to_device"),
        ("device-to-host", "device_to_host"),
    ] {
        let r = client
            .post(format!("{base}/v1/edge/rooms/{}/{route}", r3.room_id))
            .header(ROOM_TOKEN_HEADER, &r3.room_token)
            .json(&json!({ "direction": dir }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    for poll in ["device-poll", "host-poll"] {
        let r = client
            .get(format!(
                "{base}/v1/edge/rooms/{}/{poll}?after_seq=1&wait_ms=0",
                r3.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &r3.room_token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    assert_eq!(put(cid_b.clone(), 0xB2).await.status(), StatusCode::OK);
    let miss: MissingChunksResponse = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/chunks/missing",
            r3.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &r3.room_token)
        .json(&MissingChunksRequest {
            chunk_ids: vec![cid_a.clone(), cid_b.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(miss.missing, vec![cid_a]);
    // B is staged again (pinned), so C does not fit either.
    assert_eq!(
        put(cid_c, 0xC3).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // Advance virtual clock past 60s TTL with ZERO sleep -> all rooms expire immediately!
    hub.advance_virtual_time(Duration::from_secs(65));
    assert_eq!(hub.room_count(), 0);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_rejects_malformed_pubkey_and_oversize_envelope() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();

    // Invalid base64 / non-65-byte x963 key rejected with 400
    let bad_create = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: "bm90LWEtcDI1Ni1rZXk=".into(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_create.status(), StatusCode::BAD_REQUEST);

    let host_kp = TunnelKeyPair::generate();
    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Oversize (> 600 KiB) envelope rejected with 413
    let huge = format!(
        "{{\"pad\":\"{}\"}}",
        "x".repeat(MAX_CHUNK_CIPHERTEXT_BYTES + 64)
    );
    let over_env = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(over_env.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Standalone /v1/edge/health endpoint works
    let h: Value = client
        .get(format!("{base}/v1/edge/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h["status"], "ok");
    assert_eq!(h["active_rooms"], 1);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_rejects_invalid_room_id_and_short_chunk_ciphertext() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();

    let bad_room = client
        .get(format!(
            "{base}/v1/edge/rooms/rm..evil/device-poll?after_seq=0&wait_ms=0"
        ))
        .header(ROOM_TOKEN_HEADER, "rtk_any")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_room.status(), StatusCode::BAD_REQUEST);

    let host_kp = TunnelKeyPair::generate();
    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Ciphertext shorter than 16-byte AES-GCM tag rejected with 400
    let short_ct = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/{}",
            created.room_id,
            "c".repeat(64)
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .body(vec![0x11u8; 8])
        .send()
        .await
        .unwrap();
    assert_eq!(short_ct.status(), StatusCode::BAD_REQUEST);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_missing_chunks_normalizes_case_deduplicates_and_caps_count() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();
    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let upper_id = "ABCDEF01".repeat(8);
    let lower_id = upper_id.to_ascii_lowercase();
    let miss: MissingChunksResponse = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/chunks/missing",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&MissingChunksRequest {
            chunk_ids: vec![upper_id, lower_id.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(miss.missing, vec![lower_id]);

    // > MAX_CHUNKS (4096) rejected with 400
    let too_many: Vec<String> = (0..=protocol::MAX_CHUNKS_PER_MANIFEST)
        .map(|i| format!("{i:064x}"))
        .collect();
    let over = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/chunks/missing",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&MissingChunksRequest {
            chunk_ids: too_many,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::BAD_REQUEST);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_short_long_poll_timeout_returns_empty_200_cleanly() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();
    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let polled: EdgePollResponse = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=0&wait_ms=10",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(polled.items.is_empty());
    assert_eq!(polled.latest_seq, 0);

    srv.abort();
}

#[tokio::test]
async fn edge_relay_enforces_create_room_token_global_hub_budget_and_refuses_to_evict_pinned_chunks(
) {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        max_rooms: 8,
        max_room_bytes: 1600,
        max_hub_bytes: 1800,
        max_chunk_ciphertext_bytes: 1024,
        room_ttl: Duration::from_secs(60),
        create_room_token: Some("edge_create_secret_v10".into()),
        custom_create_auth: None,
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let client = shared_test_http_client();
    let kp = TunnelKeyPair::generate();

    // Unauthenticated POST /v1/edge/rooms rejected with 401 when create_room_token is configured!
    let unauth = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let r1: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .bearer_auth("edge_create_secret_v10")
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r2: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .bearer_auth("edge_create_secret_v10")
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: kp.public_key_x963_b64(),
            device_pair_verifier: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // In r1: `cid_pinned` (500 B) is referenced by unacknowledged envelope seq=1, and
    // `cid_staged` (500 B) belongs to a manifest that has not been posted yet. Both are pinned,
    // so a third chunk that does not fit the 1600 B room budget is refused with 413.
    let cid_pinned = "1".repeat(64);
    let cid_staged = "2".repeat(64);
    let cid_push2 = "3".repeat(64);
    let put = |room: &CreateEdgeRoomResponse, cid: &str, len: usize| {
        let req = client
            .put(format!(
                "{base}/v1/edge/rooms/{}/chunks/{cid}",
                room.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &room.room_token)
            .body(vec![0x5Au8; len]);
        async move { req.send().await.unwrap() }
    };
    assert_eq!(put(&r1, &cid_pinned, 500).await.status(), StatusCode::OK);
    client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            r1.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &r1.room_token)
        .json(&json!({ "direction": "host_to_device", "seq": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(put(&r1, &cid_staged, 500).await.status(), StatusCode::OK);
    let refused = put(&r1, &cid_push2, 550).await;
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = refused.json().await.unwrap();
    assert_eq!(body["code"], protocol::ROOM_BUDGET_EXCEEDED_CODE);

    for cid in [&cid_pinned, &cid_staged] {
        let got = client
            .get(format!("{base}/v1/edge/rooms/{}/chunks/{cid}", r1.room_id))
            .header(ROOM_TOKEN_HEADER, &r1.room_token)
            .send()
            .await
            .unwrap();
        assert_eq!(
            got.status(),
            StatusCode::OK,
            "pinned chunk {cid} was evicted"
        );
    }

    // Hub budget 1800 B: r1 holds about 1064 B, all pinned, so 900 B more in r2 does not fit.
    let used_before = hub.total_used_bytes();
    let put_r2 = put(&r2, &"4".repeat(64), 900).await;
    assert_eq!(put_r2.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = put_r2.json().await.unwrap();
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("global relay hub"),
        "{body}"
    );
    assert_eq!(hub.total_used_bytes(), used_before);
    // 700 B fits without evicting anything.
    assert_eq!(
        put(&r2, &"5".repeat(64), 700).await.status(),
        StatusCode::OK
    );
    assert!(hub.total_used_bytes() <= 1800);

    srv.abort();
}

#[test]
fn prop_edge_room_id_validation_rejects_traversal_and_control_chars() {
    use proptest::prelude::*;
    let cfg = ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    proptest!(cfg, |(s in ".*")| {
        let valid = is_valid_room_id(&s);
        if s.is_empty() || s.len() > 64 || s.contains('/') || s.contains('.') || s.contains('\0') {
            prop_assert!(!valid);
        }
    });
}

#[tokio::test]
async fn edge_relay_create_room_fails_closed_without_configured_create_token() {
    // A relay with neither `create_room_token` nor a validator must refuse anonymous room creation
    // (same semantics as the Cloudflare Worker), instead of handing out rooms to anyone.
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: None,
        custom_create_auth: None,
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub).await;
    let resp = shared_test_http_client()
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": TunnelKeyPair::generate().public_key_x963_b64() }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // The process-local router generates a random create token and only accepts that token.
    let (app, token) = build_local_edge_relay_router();
    assert!(token.starts_with("ect_") && token.len() >= 64);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let local = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = shared_test_http_client();
    let body = json!({ "host_pubkey_x963_b64": TunnelKeyPair::generate().public_key_x963_b64() });
    let anon = client
        .post(format!("http://{addr}/v1/edge/rooms"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
    let authed = client
        .post(format!("http://{addr}/v1/edge/rooms"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);
    local.abort();
    srv.abort();
}

#[tokio::test]
async fn edge_relay_pair_gate_rejects_room_token_only_pairing_without_locking_room() {
    use xcloom_core::edge_tunnel::{
        compute_pair_hmac_hex_with_secret, compute_relay_pair_gate_hex,
        compute_relay_pair_verifier_hex, generate_pair_secret,
    };
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();
    let dev_kp = TunnelKeyPair::generate();
    let rogue_kp = TunnelKeyPair::generate();
    let secret = generate_pair_secret();

    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({
            "host_pubkey_x963_b64": host_kp.public_key_x963_b64(),
            "device_pair_verifier": compute_relay_pair_verifier_hex(&secret).unwrap(),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pair_url = format!("{base}/v1/edge/rooms/{}/pair", created.room_id);
    let pair_body = |kp: &TunnelKeyPair, gate: Option<String>| {
        let mut v = json!({
            "device_pubkey_x963_b64": kp.public_key_x963_b64(),
            "pair_hmac": compute_pair_hmac_hex(
                &created.room_token,
                &created.room_id,
                &host_kp.public_key_x963(),
                &kp.public_key_x963(),
            )
            .unwrap(),
            "pair_secret_hmac": compute_pair_hmac_hex_with_secret(
                &secret,
                &created.room_id,
                &host_kp.public_key_x963(),
                &kp.public_key_x963(),
                None,
            )
            .unwrap(),
        });
        if let Some(g) = gate {
            v["pair_gate"] = json!(g);
        }
        v
    };

    // 1. A rogue holding only the room token (valid pair_hmac) cannot pair: 401, room stays unpaired.
    let rogue = client
        .post(&pair_url)
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&pair_body(&rogue_kp, None))
        .send()
        .await
        .unwrap();
    assert_eq!(rogue.status(), StatusCode::UNAUTHORIZED);
    let forged_gate = client
        .post(&pair_url)
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&pair_body(
            &rogue_kp,
            Some(compute_relay_pair_gate_hex(&generate_pair_secret()).unwrap()),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(forged_gate.status(), StatusCode::UNAUTHORIZED);
    let snap: EdgePollResponse = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/host-poll?wait_ms=0",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !snap.paired,
        "room-token-only pairing attempts must not lock the room"
    );

    // 2. The real device (holding the secret) pairs, and re-pairing with the SAME key is idempotent.
    let gate = compute_relay_pair_gate_hex(&secret).unwrap();
    for _ in 0..2 {
        let ok = client
            .post(&pair_url)
            .header(ROOM_TOKEN_HEADER, &created.room_token)
            .json(&pair_body(&dev_kp, Some(gate.clone())))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }

    // 3. A different key is refused with 409 even with a valid gate.
    let other = client
        .post(&pair_url)
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&pair_body(&rogue_kp, Some(gate)))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::CONFLICT);

    // 4. Malformed verifiers are rejected at room creation.
    let bad = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({
            "host_pubkey_x963_b64": host_kp.public_key_x963_b64(),
            "device_pair_verifier": "not-hex",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    srv.abort();
}

#[tokio::test]
async fn edge_relay_host_poll_reports_device_delivery_cursor_and_last_poll() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();
    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": host_kp.public_key_x963_b64() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let host_poll = || {
        client
            .get(format!(
                "{base}/v1/edge/rooms/{}/host-poll?wait_ms=0",
                created.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &created.room_token)
            .send()
    };
    let before: EdgePollResponse = host_poll().await.unwrap().json().await.unwrap();
    assert_eq!(before.device_last_poll_age_ms, None, "device never polled");
    assert_eq!(before.device_cursor_seq, Some(0));

    let pushed: Value = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&json!({ "direction": "host_to_device", "seq": 1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let relay_seq = pushed["seq"].as_u64().unwrap();
    let _ = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq={relay_seq}&wait_ms=0",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap();
    let after: EdgePollResponse = host_poll().await.unwrap().json().await.unwrap();
    assert_eq!(after.device_cursor_seq, Some(relay_seq));
    assert!(after.device_last_poll_age_ms.is_some());
    srv.abort();
}

#[tokio::test]
async fn edge_relay_eviction_wakes_long_pollers_immediately_and_prunes_acked_envelopes() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        max_rooms: 1,
        room_ttl: Duration::from_secs(600),
        create_room_token: None,
        custom_create_auth: Some(allow_any_room_create()),
        ..Default::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let client = shared_test_http_client();
    let host_kp = TunnelKeyPair::generate();

    // 1. Create room A, send an envelope, poll to receive it, then ack it -> queue shrinks & used_bytes drops.
    let room_a: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": host_kp.public_key_x963_b64() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let payload = "x".repeat(4096);
    let pushed: Value = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            room_a.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room_a.room_token)
        .json(&json!({ "direction": "host_to_device", "seq": 1, "blob": payload }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let seq1 = pushed["seq"].as_u64().unwrap();
    let bytes_before_ack = hub.total_used_bytes();
    assert!(bytes_before_ack >= 4096);

    let acked_poll: EdgePollResponse = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq={seq1}&wait_ms=0",
            room_a.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room_a.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acked_poll.latest_seq, seq1);
    assert!(acked_poll.envelopes.is_empty());
    assert_eq!(
        hub.total_used_bytes(),
        0,
        "acked envelopes must be pruned from h2d_queue and release used_bytes"
    );

    // 2. Virtual clock advance must show up in `device_last_poll_age_ms` (`hub.now()` in snapshot_poll).
    hub.advance_virtual_time(Duration::from_secs(5));
    let host_snap: EdgePollResponse = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/host-poll?wait_ms=0",
            room_a.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room_a.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        host_snap.device_last_poll_age_ms.unwrap_or(0) >= 5_000,
        "expected virtual clock age >= 5000ms, got {:?}",
        host_snap.device_last_poll_age_ms
    );

    // 3. Start a 30s long-poll on room A, then create room B (max_rooms=1 -> LRU-evicts room A).
    // The long-poller MUST wake immediately with 404 rather than hanging 30s!
    let poll_client = client.clone();
    let poll_url = format!(
        "{base}/v1/edge/rooms/{}/device-poll?after_seq={seq1}&wait_ms=30000",
        room_a.room_id
    );
    let poll_tok = room_a.room_token.clone();
    let waiter = tokio::spawn(async move {
        poll_client
            .get(poll_url)
            .header(ROOM_TOKEN_HEADER, poll_tok)
            .send()
            .await
            .unwrap()
            .status()
    });

    // Wait deterministically until the long-poller is registered as waiting.
    while hub.active_poll_waiters() == 0 {
        tokio::task::yield_now().await;
    }

    let room_b_resp = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": host_kp.public_key_x963_b64() }))
        .send()
        .await
        .unwrap();
    assert_eq!(room_b_resp.status(), StatusCode::OK);

    let evicted_status = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("eviction must wake long-poller immediately, not hang 30s")
        .unwrap();
    assert_eq!(evicted_status, StatusCode::NOT_FOUND);
    srv.abort();
}

// ---------------------------------------------------------------------------------------------
// Shared protocol fixture (`protocol/relay-protocol.json`), also checked by the Worker tests.
// ---------------------------------------------------------------------------------------------

fn shared_fixture() -> Value {
    serde_json::from_str(include_str!("../protocol/relay-protocol.json")).unwrap()
}

#[test]
fn relay_limits_match_shared_protocol_fixture() {
    let fx = shared_fixture();
    let limits = &fx["limits"];
    let expect: [(&str, u64); 12] = [
        ("max_room_bytes", MAX_ROOM_BYTES as u64),
        (
            "max_chunk_ciphertext_bytes",
            MAX_CHUNK_CIPHERTEXT_BYTES as u64,
        ),
        (
            "max_chunks_per_manifest",
            protocol::MAX_CHUNKS_PER_MANIFEST as u64,
        ),
        (
            "max_queue_envelopes_per_dir",
            MAX_QUEUE_ENVELOPES_PER_DIR as u64,
        ),
        ("max_long_poll_wait_ms", MAX_LONG_POLL_WAIT_MS),
        (
            "default_room_idle_ttl_secs",
            protocol::DEFAULT_ROOM_IDLE_TTL_SECS,
        ),
        ("max_room_lifetime_secs", protocol::MAX_ROOM_LIFETIME_SECS),
        (
            "max_control_json_bytes",
            protocol::MAX_CONTROL_JSON_BYTES as u64,
        ),
        (
            "max_missing_chunks_body_bytes",
            protocol::MAX_MISSING_CHUNKS_BODY_BYTES as u64,
        ),
        ("poll_page_max_items", protocol::POLL_PAGE_MAX_ITEMS as u64),
        ("poll_page_max_bytes", protocol::POLL_PAGE_MAX_BYTES as u64),
        (
            "min_envelope_accounting_bytes",
            protocol::MIN_ENVELOPE_ACCOUNTING_BYTES as u64,
        ),
    ];
    for (key, value) in expect {
        assert_eq!(limits[key].as_u64(), Some(value), "limit {key}");
    }
    assert_eq!(
        limits.as_object().unwrap().len(),
        expect.len(),
        "fixture has limits the Rust relay does not check"
    );
    assert_eq!(fx["codes"]["room_gone"], protocol::ROOM_GONE_CODE);
    assert_eq!(
        fx["codes"]["room_budget_exceeded"],
        protocol::ROOM_BUDGET_EXCEEDED_CODE
    );
    let defaults = EdgeRelayConfig::default();
    assert_eq!(defaults.room_ttl, DEFAULT_ROOM_TTL);
    assert_eq!(defaults.max_room_lifetime, MAX_ROOM_LIFETIME);
    assert_eq!(defaults.max_room_bytes, MAX_ROOM_BYTES);
}

#[test]
fn poll_page_selection_matches_shared_vectors() {
    let fx = shared_fixture();
    for v in fx["poll_page"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let entries: Vec<(u64, usize)> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_u64().unwrap(), e[1].as_u64().unwrap() as usize))
            .collect();
        let after = v["after_seq"].as_u64().unwrap();
        let page = protocol::select_poll_page(entries.iter().copied(), after);
        let seqs: Vec<u64> = entries
            .iter()
            .skip(page.skip)
            .take(page.take)
            .map(|e| e.0)
            .collect();
        let want: Vec<u64> = v["expect"]["seqs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_u64().unwrap())
            .collect();
        assert_eq!(seqs, want, "{name}: seqs");
        assert_eq!(
            Some(page.has_more),
            v["expect"]["has_more"].as_bool(),
            "{name}: has_more"
        );
        assert_eq!(
            Some(page.next_after_seq),
            v["expect"]["next_after_seq"].as_u64(),
            "{name}: next_after_seq"
        );
    }
    for v in fx["latest_seq"].as_array().unwrap() {
        assert_eq!(
            Some(protocol::latest_assigned_seq(
                v["next_seq"].as_u64().unwrap()
            )),
            v["expect"].as_u64(),
            "{}",
            v["name"]
        );
    }
}

#[test]
fn pairing_vectors_match_shared_fixture() {
    use xcloom_core::edge_tunnel::{verify_pair_hmac, verify_relay_pair_gate};
    let fx = shared_fixture();
    for v in fx["pair_hmac"].as_array().unwrap() {
        let (host, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(
            v["host_pubkey_x963_b64"].as_str().unwrap(),
        )
        .unwrap();
        let (dev, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(
            v["device_pubkey_x963_b64"].as_str().unwrap(),
        )
        .unwrap();
        let token = v["room_token"].as_str().unwrap();
        let room = v["room_id"].as_str().unwrap();
        let mac = v["pair_hmac_hex"].as_str().unwrap();
        assert_eq!(
            compute_pair_hmac_hex(token, room, &host, &dev).unwrap(),
            mac
        );
        assert!(verify_pair_hmac(token, room, &host, &dev, mac).unwrap());
        assert!(!verify_pair_hmac(token, room, &dev, &host, mac).unwrap());
    }
    for v in fx["pair_gate"].as_array().unwrap() {
        assert_eq!(
            verify_relay_pair_gate(
                v["verifier_hex"].as_str().unwrap(),
                v["gate_hex"].as_str().unwrap()
            ),
            v["valid"].as_bool().unwrap(),
            "{v}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// R-4 / R-5 / R-8 / R-18 behaviour over HTTP.
// ---------------------------------------------------------------------------------------------

/// Validator mapping `Bearer tok_<name>` to owner `slot:<name>`.
fn owner_from_bearer() -> RoomCreateAuthValidator {
    Arc::new(|h: &HeaderMap, _: Option<IpAddr>| {
        let auth = h.get("authorization")?.to_str().ok()?;
        let name = auth.strip_prefix("Bearer tok_")?;
        Some(format!("slot:{name}"))
    })
}

async fn create_room_as(base: &str, bearer: &str) -> reqwest::Response {
    shared_test_http_client()
        .post(format!("{base}/v1/edge/rooms"))
        .bearer_auth(bearer)
        .json(&json!({ "host_pubkey_x963_b64": TunnelKeyPair::generate().public_key_x963_b64() }))
        .send()
        .await
        .unwrap()
}

async fn room_alive(base: &str, room: &CreateEdgeRoomResponse) -> bool {
    let status = shared_test_http_client()
        .get(format!(
            "{base}/v1/edge/rooms/{}/host-poll?wait_ms=0",
            room.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room.room_token)
        .send()
        .await
        .unwrap()
        .status();
    status == StatusCode::OK
}

#[tokio::test]
async fn edge_relay_poll_pages_backlog_by_count_and_bytes_and_sends_each_envelope_once() {
    let (base, srv) = spawn_edge_server(Arc::new(open_create_test_hub())).await;
    let client = shared_test_http_client();
    let created: CreateEdgeRoomResponse = client
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": TunnelKeyPair::generate().public_key_x963_b64() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let push = |body: Value| {
        let req = client
            .post(format!(
                "{base}/v1/edge/rooms/{}/host-to-device",
                created.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &created.room_token)
            .json(&body);
        async move {
            let r = req.send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
    };
    let poll = |after: u64| {
        let req = client
            .get(format!(
                "{base}/v1/edge/rooms/{}/device-poll?after_seq={after}&wait_ms=0",
                created.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &created.room_token);
        async move { req.send().await.unwrap().json::<Value>().await.unwrap() }
    };

    // Count cap: 70 small envelopes come back as 64 + 6.
    for i in 0..70 {
        push(json!({ "direction": "host_to_device", "n": i })).await;
    }
    let first = poll(0).await;
    assert_eq!(
        first["items"].as_array().unwrap().len(),
        protocol::POLL_PAGE_MAX_ITEMS
    );
    assert_eq!(first["envelopes"].as_array().unwrap().len(), 0);
    assert_eq!(first["has_more"], true);
    assert_eq!(first["next_after_seq"], 64);
    assert_eq!(first["latest_seq"], 70);
    let second = poll(64).await;
    assert_eq!(second["items"].as_array().unwrap().len(), 6);
    assert_eq!(second["has_more"], false);
    assert_eq!(second["next_after_seq"], 70);

    // Byte cap: 8 envelopes of about 590 KiB never come back in one page over 4 MiB.
    let blob = "b".repeat(590 * 1024);
    for _ in 0..8 {
        push(json!({ "direction": "host_to_device", "blob": blob })).await;
    }
    let mut after = 70;
    let mut seen = 0;
    loop {
        let page = poll(after).await;
        let items = page["items"].as_array().unwrap();
        assert!(!items.is_empty());
        let bytes: usize = items.iter().map(|i| i["envelope"].to_string().len()).sum();
        assert!(
            bytes <= protocol::POLL_PAGE_MAX_BYTES,
            "page of {bytes} bytes"
        );
        seen += items.len();
        after = page["next_after_seq"].as_u64().unwrap();
        if page["has_more"] == false {
            break;
        }
    }
    assert_eq!(seen, 8);
    assert_eq!(after, 78);
    srv.abort();
}

#[tokio::test]
async fn edge_relay_room_has_idle_ttl_and_absolute_lifetime_and_reports_both() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        room_ttl: Duration::from_secs(60),
        max_room_lifetime: Duration::from_secs(150),
        create_room_token: None,
        custom_create_auth: Some(allow_any_room_create()),
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let created: Value = shared_test_http_client()
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": TunnelKeyPair::generate().public_key_x963_b64() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["room_idle_ttl_ms"], 60_000);
    assert_eq!(created["room_lifetime_remaining_ms"], 150_000);
    let room: CreateEdgeRoomResponse = serde_json::from_value(created).unwrap();

    // Activity every 50 s keeps the idle TTL from firing...
    for _ in 0..2 {
        hub.advance_virtual_time(Duration::from_secs(50));
        assert!(room_alive(&base, &room).await);
    }
    let snap: Value = shared_test_http_client()
        .get(format!(
            "{base}/v1/edge/rooms/{}/host-poll?wait_ms=0",
            room.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room.room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // 100 s of virtual time plus a few real milliseconds have passed.
    let remaining = snap["room_lifetime_remaining_ms"].as_u64().unwrap();
    assert!((49_000..=50_000).contains(&remaining), "{remaining}");
    // ...but the absolute lifetime still ends the room, with a machine-readable code.
    hub.advance_virtual_time(Duration::from_secs(50));
    let gone = shared_test_http_client()
        .get(format!(
            "{base}/v1/edge/rooms/{}/host-poll?wait_ms=0",
            room.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room.room_token)
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let body: Value = gone.json().await.unwrap();
    assert_eq!(body["code"], protocol::ROOM_GONE_CODE);
    srv.abort();
}

#[tokio::test]
async fn edge_relay_owners_never_evict_each_others_rooms() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        max_rooms: 3,
        max_rooms_per_owner: 2,
        create_room_token: None,
        custom_create_auth: Some(owner_from_bearer()),
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let mk = |bearer: &'static str| {
        let base = base.clone();
        async move {
            let r = create_room_as(&base, bearer).await;
            assert_eq!(r.status(), StatusCode::OK, "create as {bearer}");
            r.json::<CreateEdgeRoomResponse>().await.unwrap()
        }
    };

    let a1 = mk("tok_a").await;
    let a2 = mk("tok_a").await;
    let b1 = mk("tok_b").await;
    // A at its per-owner cap: a third room evicts A's own least recently used room only.
    assert!(room_alive(&base, &a1).await);
    let a3 = mk("tok_a").await;
    assert!(!room_alive(&base, &a2).await, "A's LRU room should go");
    assert!(room_alive(&base, &a1).await && room_alive(&base, &a3).await);
    assert!(room_alive(&base, &b1).await, "B's room must survive A");
    assert_eq!(hub.owner_room_count("slot:a"), 2);

    // The hub is full (3 rooms). C owns nothing to evict, so it is refused instead of evicting.
    let c = create_room_as(&base, "tok_c").await;
    assert_eq!(c.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(room_alive(&base, &a1).await && room_alive(&base, &a3).await);
    assert!(room_alive(&base, &b1).await);
    srv.abort();
}

#[tokio::test]
async fn edge_relay_owner_byte_budget_is_isolated_from_other_owners() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        max_room_bytes: 4096,
        max_owner_bytes: 1500,
        max_hub_bytes: 2500,
        max_chunk_ciphertext_bytes: 1024,
        create_room_token: None,
        custom_create_auth: Some(owner_from_bearer()),
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    let client = shared_test_http_client();
    let a: CreateEdgeRoomResponse = create_room_as(&base, "tok_a").await.json().await.unwrap();
    let b: CreateEdgeRoomResponse = create_room_as(&base, "tok_b").await.json().await.unwrap();
    let put = |room: &CreateEdgeRoomResponse, fill: u8| {
        let req = client
            .put(format!(
                "{base}/v1/edge/rooms/{}/chunks/{}",
                room.room_id,
                format!("{fill:02x}").repeat(32)
            ))
            .header(ROOM_TOKEN_HEADER, &room.room_token)
            .body(vec![fill; 700]);
        async move { req.send().await.unwrap() }
    };

    // Owner A: two staged 700 B chunks fit its 1500 B budget, a third does not.
    assert_eq!(put(&a, 0x01).await.status(), StatusCode::OK);
    assert_eq!(put(&a, 0x02).await.status(), StatusCode::OK);
    let over = put(&a, 0x03).await;
    assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = over.json().await.unwrap();
    assert!(
        body["detail"].as_str().unwrap().contains("per-owner"),
        "{body}"
    );

    // Owner B fills the rest of the hub (2500 - 1400 = 1100 B: one chunk), then is refused.
    assert_eq!(put(&b, 0x11).await.status(), StatusCode::OK);
    let hub_full = put(&b, 0x12).await;
    assert_eq!(hub_full.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // B's pressure never evicted A's chunks.
    let miss: MissingChunksResponse = client
        .post(format!("{base}/v1/edge/rooms/{}/chunks/missing", a.room_id))
        .header(ROOM_TOKEN_HEADER, &a.room_token)
        .json(&MissingChunksRequest {
            chunk_ids: vec!["01".repeat(32), "02".repeat(32)],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(miss.missing.is_empty(), "A lost chunks: {:?}", miss.missing);
    srv.abort();
}

#[tokio::test]
async fn edge_relay_create_accepts_static_token_or_validator() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some("static_create_tok".into()),
        custom_create_auth: Some(owner_from_bearer()),
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub.clone()).await;
    assert_eq!(
        create_room_as(&base, "static_create_tok").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        create_room_as(&base, "tok_slot1").await.status(),
        StatusCode::OK,
        "a slot token must work while XCLOOM_EDGE_CREATE_TOKEN is set"
    );
    assert_eq!(hub.owner_room_count(CREATE_TOKEN_OWNER), 1);
    assert_eq!(hub.owner_room_count("slot:slot1"), 1);
    let bad = create_room_as(&base, "wrong").await;
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    let anon = shared_test_http_client()
        .post(format!("{base}/v1/edge/rooms"))
        .json(&json!({ "host_pubkey_x963_b64": TunnelKeyPair::generate().public_key_x963_b64() }))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
    srv.abort();
}

#[tokio::test]
async fn sm4_p1_1_inline_envelope_does_not_steal_or_unpin_staged_chunks() {
    let hub = Arc::new(EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some("tok_sm4_p1_1".into()),
        max_room_bytes: 1024,
        ..EdgeRelayConfig::default()
    }));
    let (base, srv) = spawn_edge_server(hub).await;
    let client = shared_test_http_client();
    let created: CreateEdgeRoomResponse = create_room_as(&base, "tok_sm4_p1_1")
        .await
        .json()
        .await
        .unwrap();

    let cid_a = "a".repeat(64);
    let cid_b = "b".repeat(64);
    // Process A uploads 600 B chunk A (h2d staged).
    let put_a = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/{cid_a}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .header("x-xcloom-direction", "h2d")
        .body(vec![0x11u8; 600])
        .send()
        .await
        .unwrap();
    assert_eq!(put_a.status(), StatusCode::OK);

    // Process B posts an inline control command (e.g. `device tap`) and the device acks it.
    let inline_post = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&json!({
            "direction": "host_to_device",
            "frame_kind": "inline",
            "seq": 1
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(inline_post.status(), StatusCode::OK);
    let ack_inline = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=1&wait_ms=0",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ack_inline.status(), StatusCode::OK);

    // Chunk A MUST STILL be staged/pinned, so a 600 B chunk B cannot evict it (413).
    let put_b_blocked = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/{cid_b}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .header("x-xcloom-direction", "h2d")
        .body(vec![0x22u8; 600])
        .send()
        .await
        .unwrap();
    assert_eq!(
        put_b_blocked.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "inline envelope must not steal or clear chunk A's h2d staging pin"
    );

    // Once Process A posts its chunked_manifest referencing chunk A and device acks it,
    // chunk A is unpinned and chunk B fits.
    let manifest_post = client
        .post(format!(
            "{base}/v1/edge/rooms/{}/host-to-device",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .json(&json!({
            "direction": "host_to_device",
            "frame_kind": "chunked_manifest",
            "seq": 2,
            "chunk_ids": [cid_a]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest_post.status(), StatusCode::OK);
    let ack_manifest = client
        .get(format!(
            "{base}/v1/edge/rooms/{}/device-poll?after_seq=2&wait_ms=0",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ack_manifest.status(), StatusCode::OK);

    let put_b_ok = client
        .put(format!(
            "{base}/v1/edge/rooms/{}/chunks/{cid_b}",
            created.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &created.room_token)
        .header("x-xcloom-direction", "h2d")
        .body(vec![0x22u8; 600])
        .send()
        .await
        .unwrap();
    assert_eq!(put_b_ok.status(), StatusCode::OK);
    srv.abort();
}
