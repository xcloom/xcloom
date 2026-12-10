//! `xcloom tunnel wait` against the real pieces: the local edge relay
//! (`xcloom_edge_relay::spawn_local_edge_relay`), a simulated device that pairs and seals its
//! payloads with the real E2EE session, and the real `preview --live` receive path
//! (`PreviewHotTunnelBackend::poll_device_artifacts`: relay poll, decrypt, `ingest_device_payload`,
//! `events.jsonl`). Not real: the device is this test, not an iPhone, and no app is built or signed
//! (`preview --live` needs a signing identity and a device to get this far).

use super::*;
use crate::tunnel_cli::status_wait::{
    execute_tunnel_wait, prepare_tunnel_wait, StatusWaitPolling, TunnelWaitOptions, WaitFor,
};
use crate::tunnel_cli::TunnelStatePaths;
use payloads::{
    trace, voice_pin, voice_pin_batch, voice_pin_summary, TRACE_SUMMARY, VOICE_PIN_BATCH_SUMMARY,
};
use serde_json::{json, Value};
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
    PairEdgeRoomRequest, TunnelKeyPair, TunnelRole, TunnelSessionCrypto,
};

#[path = "../tests/support/tunnel_payloads.rs"]
mod payloads;

struct Rig {
    relay_base: String,
    room_id: String,
    room_token: String,
    pair_secret: String,
    host_client: Option<EdgeTunnelHostClient>,
    host_pub_raw: Vec<u8>,
    dev_kp: TunnelKeyPair,
    dev_fp: String,
    dev_sess: Option<TunnelSessionCrypto>,
    state_paths: TunnelStatePaths,
    artifacts_dir: PathBuf,
    http: reqwest::Client,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    relay: tokio::task::JoinHandle<()>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

async fn rig(state_paths: TunnelStatePaths, artifacts_dir: PathBuf) -> Rig {
    let (port, create_token, relay) = xcloom_edge_relay::spawn_local_edge_relay().await.unwrap();
    let relay_base = format!("http://127.0.0.1:{port}");
    let (host_scalar, host_kp) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let host_pub_raw = host_kp.public_key_x963().to_vec();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token))
        .with_auto_rotate(false);
    let (room_id, room_token, _, pair_payload) = host_client
        .create_room_with_keypair(&relay_base, None, host_kp)
        .await
        .unwrap();
    let pair_secret = pair_payload.pair_secret.clone().unwrap();
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &state_paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: &relay_base,
            host_relay_url: Some(&relay_base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host_scalar,
            pair_secret: &pair_secret,
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();
    // What `run_live_preview_loop` does when the session starts.
    artifacts::record_room_artifacts_dir(&state_paths, &room_id, &artifacts_dir)
        .await
        .unwrap();
    let dev_kp = TunnelKeyPair::generate();
    let dev_fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    Rig {
        relay_base,
        room_id,
        room_token,
        pair_secret,
        host_client: Some(host_client),
        host_pub_raw,
        dev_kp,
        dev_fp,
        dev_sess: None,
        state_paths,
        artifacts_dir,
        http: xcloom_core::http_client::loopback_client(),
        cancel_tx: tokio::sync::watch::channel(false).0,
        relay,
    }
}

impl Rig {
    /// The device pairs with the room, as the `.dev` app does after the pairing link.
    async fn pair_device(&mut self) {
        let dev_raw = self.dev_kp.public_key_x963();
        let hmac = |key: &str| {
            compute_pair_hmac_hex(key, &self.room_id, &self.host_pub_raw, &dev_raw).unwrap()
        };
        let resp = self
            .http
            .post(format!(
                "{}/v1/edge/rooms/{}/pair",
                self.relay_base, self.room_id
            ))
            .header("x-xcloom-room-token", &self.room_token)
            .json(&PairEdgeRoomRequest {
                device_pubkey_x963_b64: self.dev_kp.public_key_x963_b64(),
                pair_hmac: hmac(&self.room_token),
                pair_secret_hmac: Some(hmac(&self.pair_secret)),
                pair_gate: Some(compute_relay_pair_gate_hex(&self.pair_secret).unwrap()),
            })
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "pair: {}", resp.status());
        self.dev_sess = Some(
            self.dev_kp
                .derive_session_with_secret(
                    TunnelRole::Device,
                    &self.host_pub_raw,
                    &self.room_id,
                    Some(&self.pair_secret),
                )
                .unwrap(),
        );
    }

    /// The device seals `payload` and posts it to the relay.
    async fn send(&mut self, payload: Value) {
        let env = self
            .dev_sess
            .as_mut()
            .expect("paired")
            .seal_payload(&serde_json::to_vec(&payload).unwrap())
            .unwrap()
            .envelope;
        let resp = self
            .http
            .post(format!(
                "{}/v1/edge/rooms/{}/device-to-host",
                self.relay_base, self.room_id
            ))
            .header("x-xcloom-room-token", &self.room_token)
            .json(&env)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "send: {}", resp.status());
    }

    /// The `preview --live` backend for this room, as `run_live_preview_loop` builds it.
    async fn preview_live_backend(&mut self) -> PreviewHotTunnelBackend {
        let mut client = self.host_client.take().unwrap();
        client.wait_for_pair(Duration::from_secs(30)).await.unwrap();
        let repo = self.artifacts_dir.ancestors().nth(2).unwrap().to_path_buf();
        PreviewHotTunnelBackend::new(
            &repo,
            None,
            "TEAM112233".into(),
            SigningMaterial::AdHoc,
            None,
            client,
            LiveDeviceGate {
                room_id: self.room_id.clone(),
                accept_device: Some(self.dev_fp.clone()),
                state_paths: self.state_paths.clone(),
                active_room_id: None,
            },
            tokio::runtime::Handle::current(),
            self.cancel_tx.subscribe(),
        )
        .with_artifacts_dir(self.artifacts_dir.clone())
    }

    fn assert_no_secrets(&self, out: &str) {
        for secret in [&self.room_token, &self.pair_secret] {
            assert!(!out.contains(secret.as_str()), "secret in {out}");
        }
    }
}

/// One `preview --live` receive pass: poll the relay, decrypt, persist, index.
async fn ingest(
    mut backend: PreviewHotTunnelBackend,
) -> (
    PreviewHotTunnelBackend,
    Vec<artifacts::DevicePayloadDisposition>,
) {
    backend.last_inbox_poll = None;
    tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap()
}

fn path_of(v: &Value, key: &str) -> PathBuf {
    PathBuf::from(v[key].as_str().unwrap_or_else(|| panic!("{key} in {v}")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_wait_returns_pairing_and_feedback_that_preview_live_persists() {
    let td = tempfile::tempdir().unwrap();
    let state_paths = TunnelStatePaths::under(&td.path().join("state"));
    let artifacts_dir = td.path().join("cache/preview-artifacts/repos/repo");
    // Other projects already have directories under the cache root; this one's appears with its
    // first artifact.
    fs::create_dir_all(artifacts_dir.parent().unwrap()).unwrap();
    let mut rig = rig(state_paths.clone(), artifacts_dir.clone()).await;
    let poll = StatusWaitPolling {
        initial: Duration::from_millis(10),
        max: Duration::from_millis(50),
        timeout_override: Some(Duration::from_secs(30)),
    };
    let room = rig.room_id.clone();
    let opts = |for_events: Vec<WaitFor>, since_seq: Option<u64>| TunnelWaitOptions {
        room_id: Some(room.clone()),
        for_events,
        since_seq,
        poll,
        ..TunnelWaitOptions::default()
    };

    // 1. Waiting for the pairing, then the device pairs.
    let paired = prepare_tunnel_wait(&opts(vec![WaitFor::Paired], None), &state_paths).unwrap();
    let waiter = tokio::spawn(paired.run(std::future::pending()));
    rig.pair_device().await;
    let v = waiter.await.unwrap().unwrap();
    assert_eq!(v["event"], json!("paired"));
    assert_eq!(v["room_id"], json!(rig.room_id));
    assert_eq!(v["status"]["paired"], json!(true));
    assert_eq!(v["status"]["device_fingerprint"], json!(rig.dev_fp));
    rig.assert_no_secrets(&v.to_string());

    // 2. Waiting for feedback; the device sends a Circle & Pin, preview --live persists it.
    let backend = rig.preview_live_backend().await;
    let feedback = prepare_tunnel_wait(&opts(vec![WaitFor::Feedback], None), &state_paths).unwrap();
    assert!(
        feedback.describe().contains("events after seq 0"),
        "{}",
        feedback.describe()
    );
    let waiter = tokio::spawn(feedback.run(std::future::pending()));
    rig.send(voice_pin("pin_e2e_1", "make the title blue"))
        .await;
    let (backend, d) = ingest(backend).await;
    assert_eq!(d.len(), 1, "{d:?}");
    let v = waiter.await.unwrap().unwrap();
    assert_eq!(
        (v["event"].clone(), v["seq"].clone()),
        (json!("pin"), json!(1))
    );
    assert_eq!(v["source_tag"], json!("App/ContentView.swift:12"));
    assert_eq!(v["note"], json!("make the title blue"));
    assert_eq!(
        v["summary"],
        json!(voice_pin_summary("make the title blue"))
    );
    assert!(path_of(&v, "artifact_path").is_file());
    assert!(path_of(&v, "voice_path").is_file());
    let shot = path_of(&v, "screenshot_path");
    assert!(shot.ends_with("voice-pins/pin_e2e_1.jpg"), "{v}");
    assert!(fs::read(&shot).unwrap().starts_with(&[0xFF, 0xD8, 0xFF]));
    assert_eq!(v["hit_label"], json!("Title"));
    assert!(v.get("screenshot_paths").is_none(), "{v}");
    rig.assert_no_secrets(&v.to_string());

    // 3. A trace and a second pin arrive together; `--since-seq` walks them one at a time.
    rig.send(trace("cap_e2e_1")).await;
    rig.send(voice_pin("pin_e2e_2", "and bigger")).await;
    let (_backend, d) = ingest(backend).await;
    assert_eq!(d.len(), 2, "{d:?}");
    let next = execute_tunnel_wait(
        &opts(vec![WaitFor::Feedback], Some(1)),
        &state_paths,
        std::future::pending(),
    )
    .await
    .unwrap();
    assert_eq!(
        (
            next["event"].clone(),
            next["seq"].clone(),
            next["id"].clone()
        ),
        (json!("trace"), json!(2), json!("cap_e2e_1"))
    );
    assert!(path_of(&next, "artifact_path").is_file());
    assert!(path_of(&next, "meta_path").is_file());
    assert_eq!(next["summary"], json!(TRACE_SUMMARY));
    let next = execute_tunnel_wait(
        &opts(vec![WaitFor::Feedback], Some(2)),
        &state_paths,
        std::future::pending(),
    )
    .await
    .unwrap();
    assert_eq!(
        (next["seq"].clone(), next["id"].clone()),
        (json!(3), json!("pin_e2e_2"))
    );
    let only_traces = execute_tunnel_wait(
        &TunnelWaitOptions {
            poll: StatusWaitPolling {
                timeout_override: Some(Duration::from_millis(150)),
                ..poll
            },
            ..opts(vec![WaitFor::Trace], Some(2))
        },
        &state_paths,
        std::future::pending(),
    )
    .await
    .unwrap_err();
    assert_eq!(crate::output::error_code(&only_traces), "timeout");
}

/// A `voice_pin_batch` is a `pin` event: `--for pin` and `--for feedback` wake on it with the batch
/// id, its file and the number of comments; the same batch sent again is not indexed twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_wait_wakes_on_a_voice_pin_batch() {
    let td = tempfile::tempdir().unwrap();
    let state_paths = TunnelStatePaths::under(&td.path().join("state"));
    let artifacts_dir = td.path().join("cache/preview-artifacts/repos/repo");
    fs::create_dir_all(artifacts_dir.parent().unwrap()).unwrap();
    let mut rig = rig(state_paths.clone(), artifacts_dir.clone()).await;
    rig.pair_device().await;
    let backend = rig.preview_live_backend().await;
    let room = rig.room_id.clone();
    let opts = |for_events: Vec<WaitFor>, since_seq: Option<u64>| TunnelWaitOptions {
        room_id: Some(room.clone()),
        for_events,
        since_seq,
        poll: StatusWaitPolling {
            initial: Duration::from_millis(10),
            max: Duration::from_millis(50),
            timeout_override: Some(Duration::from_secs(30)),
        },
        ..TunnelWaitOptions::default()
    };

    let pin_wait = prepare_tunnel_wait(&opts(vec![WaitFor::Pin], None), &state_paths).unwrap();
    let waiter = tokio::spawn(pin_wait.run(std::future::pending()));
    rig.send(voice_pin_batch("pin-batch-e2e-1")).await;
    let (backend, d) = ingest(backend).await;
    assert_eq!(d.len(), 1, "{d:?}");
    let v = waiter.await.unwrap().unwrap();
    let check = |v: &Value| {
        assert_eq!(
            (
                v["event"].clone(),
                v["artifact_kind"].clone(),
                v["id"].clone(),
                v["item_count"].clone(),
                v["seq"].clone()
            ),
            (
                json!("pin"),
                json!("voice_pin_batch"),
                json!("pin-batch-e2e-1"),
                json!(3),
                json!(1)
            ),
            "{v}"
        );
        let file = path_of(v, "artifact_path");
        assert_eq!(
            file,
            fs::canonicalize(&artifacts_dir)
                .unwrap()
                .join("voice-pins/pin-batch-e2e-1.json")
        );
        let stored: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(stored["count"], json!(3));
        assert_eq!(v["source_tag"], json!("App/ContentView.swift:11"));
        assert_eq!(v["note"], json!("title too small"));
        assert_eq!(v["summary"], json!(VOICE_PIN_BATCH_SUMMARY));
        assert!(v.get("voice_path").is_none(), "{v}");
        // One image per capture: comments 1 and 3 share the first, 2 has the second.
        let shots: Vec<PathBuf> = v["screenshot_paths"]
            .as_array()
            .unwrap_or_else(|| panic!("screenshot_paths in {v}"))
            .iter()
            .map(|p| PathBuf::from(p.as_str().unwrap()))
            .collect();
        assert_eq!(shots.len(), 2, "{v}");
        assert!(
            shots[0].ends_with("voice-pins/pin-batch-e2e-1-p1.jpg"),
            "{v}"
        );
        assert_eq!(path_of(v, "screenshot_path"), shots[0]);
        assert!(shots
            .iter()
            .all(|p| fs::read(p).unwrap().starts_with(&[0xFF, 0xD8, 0xFF])));
        assert_eq!(v["hit_label"], json!("Row 1"));
        let items = stored["items"].as_array().unwrap();
        assert_eq!(items[2]["screenshot_path"], json!(shots[0]));
        assert_eq!(items[1]["screenshot_path"], json!(shots[1]));
        rig.assert_no_secrets(&v.to_string());
    };
    check(&v);

    // `--for feedback` from the start of the log returns the same line.
    let fb = execute_tunnel_wait(
        &opts(vec![WaitFor::Feedback], Some(0)),
        &state_paths,
        std::future::pending(),
    )
    .await
    .unwrap();
    check(&fb);

    // The device sends the batch again (its outbox replays it): refused, not indexed again.
    rig.send(voice_pin_batch("pin-batch-e2e-1")).await;
    let (_backend, d) = ingest(backend).await;
    assert!(
        matches!(
            d.as_slice(),
            [artifacts::DevicePayloadDisposition::Rejected { .. }]
        ),
        "{d:?}"
    );
    let events = artifacts::events::read_artifact_events(&artifacts_dir).unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
}
