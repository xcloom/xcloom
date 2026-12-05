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
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde_json::{json, Value};
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
    PairEdgeRoomRequest, TunnelKeyPair, TunnelRole, TunnelSessionCrypto,
};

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

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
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
        client.wait_for_pair(Duration::from_secs(5)).await.unwrap();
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
    backend.last_artifact_poll = None;
    tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap()
}

/// A small JPEG (the `FF D8 FF` start the Mac checks) standing in for a marked screenshot.
fn test_jpeg(tag: u8) -> String {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, tag];
    b.resize(600, tag);
    BASE64_STD.encode(b)
}

fn voice_pin(pin_id: &str, note: &str) -> Value {
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";
    json!({
        "kind": "voice_pin",
        "pin_id": pin_id,
        "branch_name": "feat/title",
        "route": "ContentView",
        "created_at_unix_ms": 1_760_000_000_000u64,
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
        "audio_opus_or_wav": BASE64_STD.encode(m4a),
        "transcript": note,
        "hit_element_id": "xcloom.src:App/ContentView.swift:12:ContentView",
        "hit_elements": [{"label": "Title", "traits": ["header"], "source_tag": "App/ContentView.swift:12",
                          "frame": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.1}}],
        "screenshot_jpeg_b64": test_jpeg(1),
        "branch_commit": "abc123",
        "live_activity_status": {"state": "queued"}
    })
}

/// Three comments sent together, the first two with a voice memo, as `sendPinQueue` sends them.
fn voice_pin_batch(batch_id: &str) -> Value {
    let m4a = BASE64_STD.encode(b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom");
    let item = |i: usize, note: &str, audio: bool| {
        let mut v = json!({
            "index": i,
            "pin_id": format!("{batch_id}-pin-{i}"),
            "route": "/ContentView",
            "circle_norm_rect": {"x": 0.1 * i as f64, "y": 0.2, "width": 0.2, "height": 0.2},
            "transcript": note,
            "hit_element_id": format!("xcloom.src:App/ContentView.swift:{}:ContentView", 10 + i),
            "created_at_unix_ms": 1_760_000_000_000u64,
            "hit_elements": [{"label": format!("Row {i}"), "traits": ["button"],
                              "frame": {"x": 0.1 * i as f64, "y": 0.2, "width": 0.2, "height": 0.1}}]
        });
        if audio {
            v["audio_mime"] = json!("audio/mp4");
            v["audio_opus_or_wav"] = json!(m4a);
        }
        v
    };
    json!({
        "kind": "voice_pin_batch",
        "schema_version": 1,
        "batch_id": batch_id,
        "branch_name": "feat/title",
        "branch_commit": "abc123",
        "created_at_unix_ms": 1_760_000_000_500u64,
        "count": 3,
        "items": [item(1, "", true), item(2, "title too small", true), item(3, "align left", false)],
        "screenshots": [
            {"route": "/ContentView", "indices": [1, 3], "jpeg_b64": test_jpeg(2)},
            {"route": "/ContentView", "indices": [2], "jpeg_b64": test_jpeg(3)}
        ]
    })
}

fn trace(capsule_id: &str) -> Value {
    let capsule = json!({
        "virtual_clock": {"anchor_unix_ms": 1_760_000_000_000i64, "timezone_iana": "UTC", "locale_id": "en_US"},
        "keychain_shadow": {"entries": []},
        "user_defaults_json": {"theme": "dark"},
        "sqlite_slices": {},
        "network_exchanges": [],
        "ui_breadcrumbs": [
            {"timestamp_unix_ms": 1_760_000_000_000i64, "kind": "tap", "target": "SaveButton", "metadata": {}}
        ]
    });
    json!({
        "kind": "repro_blackbox_xclr",
        "capsule_id": capsule_id,
        "payload_format": "repro_capsule_json",
        "capsule_payload_b64": BASE64_STD.encode(serde_json::to_vec(&capsule).unwrap()),
        "branch_id": "feat/title"
    })
}

fn path_of(v: &Value, key: &str) -> PathBuf {
    PathBuf::from(v[key].as_str().unwrap_or_else(|| panic!("{key} in {v}")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_wait_returns_pairing_and_feedback_that_preview_live_persists() {
    let td = tempfile::tempdir().unwrap();
    let state_paths = TunnelStatePaths::under(&td.path().join("state"));
    let artifacts_dir = td.path().join("repo/.xcloom/preview-artifacts");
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
    let waiter = tokio::spawn(async move {
        let r = feedback.run(std::future::pending()).await;
        (r, now_ms())
    });
    rig.send(voice_pin("pin_e2e_1", "make the title blue"))
        .await;
    let (backend, d) = ingest(backend).await;
    assert_eq!(d.len(), 1, "{d:?}");
    let (r, exit_ms) = waiter.await.unwrap();
    let v = r.unwrap();
    assert_eq!(
        (v["event"].clone(), v["seq"].clone()),
        (json!("pin"), json!(1))
    );
    assert_eq!(v["source_tag"], json!("App/ContentView.swift:12"));
    assert_eq!(v["note"], json!("make the title blue"));
    assert!(path_of(&v, "artifact_path").is_file());
    assert!(path_of(&v, "voice_path").is_file());
    let shot = path_of(&v, "screenshot_path");
    assert!(shot.ends_with("voice-pins/pin_e2e_1.jpg"), "{v}");
    assert!(fs::read(&shot).unwrap().starts_with(&[0xFF, 0xD8, 0xFF]));
    assert_eq!(v["hit_label"], json!("Title"));
    assert!(v.get("screenshot_paths").is_none(), "{v}");
    rig.assert_no_secrets(&v.to_string());
    let latency = exit_ms.saturating_sub(v["persisted_at_ms"].as_u64().unwrap());
    eprintln!("tunnel wait (in process): persist -> return {latency} ms");
    assert!(latency < 5_000, "{latency} ms");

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
    let artifacts_dir = td.path().join("repo/.xcloom/preview-artifacts");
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
    let waiter = tokio::spawn(async move {
        let r = pin_wait.run(std::future::pending()).await;
        (r, now_ms())
    });
    rig.send(voice_pin_batch("pin-batch-e2e-1")).await;
    let (backend, d) = ingest(backend).await;
    assert_eq!(d.len(), 1, "{d:?}");
    let (r, exit_ms) = waiter.await.unwrap();
    let v = r.unwrap();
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
        assert_eq!(
            v["summary"],
            json!("pin batch (3 comments, 2 voice notes), first at App/ContentView.swift:11: title too small")
        );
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
    let latency = exit_ms.saturating_sub(v["persisted_at_ms"].as_u64().unwrap());
    eprintln!("tunnel wait --for pin (in process): batch persist -> return {latency} ms");
    assert!(latency < 5_000, "{latency} ms");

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

/// `xcloom tunnel wait` as a separate process: the binary built next to this test executable
/// (`cargo build -p xcloom-cli --features oracle-tests --bin xcloom` first). A missing binary
/// fails the test.
#[cfg(feature = "oracle-tests")]
mod binary {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    fn xcloom_bin() -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let bin = exe
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .join(format!("xcloom{}", std::env::consts::EXE_SUFFIX));
        assert!(
            bin.is_file(),
            "{} is missing: run `cargo build -p xcloom-cli --features oracle-tests --bin xcloom` first",
            bin.display()
        );
        bin
    }

    struct WaitProcess {
        child: tokio::process::Child,
        ready_line: String,
    }

    fn wait_command(bin: &Path, home: &Path, cwd: &Path, args: &[&str]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(["tunnel", "wait"])
            .args(args)
            .current_dir(cwd)
            .env("HOME", home)
            .env("DO_NOT_TRACK", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for var in [
            "XCLOOM_CONFIG_DIR",
            "XCLOOM_LOCAL_CACHE_DIR",
            "XCLOOM_CACHE_DIR",
            "XCLOOM_ROOM_ID",
            "XCLOOM_ROOM_TOKEN",
            "XCLOOM_TUNNEL_URL",
        ] {
            cmd.env_remove(var);
        }
        cmd
    }

    /// Start `xcloom tunnel wait <args>` without `--json` and return once it printed its
    /// `waiting for` line on stderr: its baseline is taken by then, so an event persisted after
    /// this returns is new to it.
    async fn start_wait(bin: &Path, home: &Path, cwd: &Path, args: &[&str]) -> WaitProcess {
        assert!(!args.contains(&"--json"), "with --json stderr stays empty");
        let mut child = wait_command(bin, home, cwd, args).spawn().unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let ready_line = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                eprintln!("[xcloom tunnel wait stderr] {line}");
                if line.starts_with("xcloom tunnel wait: waiting for") {
                    return line;
                }
            }
            panic!("xcloom tunnel wait exited before it was ready");
        })
        .await
        .expect("xcloom tunnel wait did not start within 30 s");
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("[xcloom tunnel wait stderr] {line}");
            }
        });
        WaitProcess { child, ready_line }
    }

    /// Wait for the process to exit; returns (exit code, stdout text, exit time in Unix ms).
    async fn finish(mut p: WaitProcess) -> (Option<i32>, String, u64) {
        let status = tokio::time::timeout(Duration::from_secs(30), p.child.wait())
            .await
            .expect("xcloom tunnel wait did not exit within 30 s")
            .unwrap();
        let exit_ms = now_ms();
        let mut out = String::new();
        p.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .await
            .unwrap();
        eprintln!("[xcloom tunnel wait stdout] {}", out.trim());
        (status.code(), out, exit_ms)
    }

    /// Run `xcloom tunnel wait <args> --json` for an event that already happened; returns
    /// (exit code, the one stdout JSON object, stderr).
    async fn wait_json(
        bin: &Path,
        home: &Path,
        cwd: &Path,
        args: &[&str],
    ) -> (Option<i32>, Value, String) {
        let out = tokio::time::timeout(
            Duration::from_secs(30),
            wait_command(bin, home, cwd, args).arg("--json").output(),
        )
        .await
        .expect("xcloom tunnel wait --json did not exit within 30 s")
        .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let v: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
            panic!("stdout is not one JSON object ({e}): {stdout}\nstderr: {stderr}")
        });
        eprintln!("[xcloom tunnel wait --json stdout] {}", stdout.trim());
        (out.status.code(), v, stderr)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn real_binary_tunnel_wait_exits_on_pairing_and_on_feedback() {
        let bin = xcloom_bin();
        let td = tempfile::tempdir().unwrap();
        let home = td.path().join("home");
        let state_dir = xcloom_core::cache_root::home_state_dir_in(&home);
        // The paths `TunnelStatePaths::home()` resolves to in the child with HOME=<home>.
        let state_paths = TunnelStatePaths {
            rooms_dir: state_dir.join("tunnel-rooms"),
            active_file: state_dir.join("active-tunnel.json"),
        };
        let artifacts_dir = td.path().join("repo/.xcloom/preview-artifacts");
        let mut rig = rig(state_paths, artifacts_dir.clone()).await;
        let room = rig.room_id.clone();

        // `--for paired`: waits, then exits 0 once the device pairs.
        let p = start_wait(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "paired"],
        )
        .await;
        assert!(p.ready_line.contains("device pairing"), "{}", p.ready_line);
        rig.pair_device().await;
        let (code, out, _) = finish(p).await;
        assert_eq!(code, Some(0), "{out}");
        assert!(
            out.starts_with(&format!("xcloom tunnel wait: device paired in room {room}")),
            "{out}"
        );
        // With --json: one object on stdout and nothing on stderr.
        let (code, v, err) = wait_json(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "paired"],
        )
        .await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(err, "", "--json must keep stderr empty");
        assert_eq!(
            (v["ok"].clone(), v["event"].clone()),
            (json!(true), json!("paired"))
        );
        assert_eq!(v["status"]["paired"], json!(true));
        rig.assert_no_secrets(&v.to_string());

        // `--for feedback`: the artifacts directory comes from the room state, and the wait
        // returns the pin persisted after it started.
        let backend = rig.preview_live_backend().await;
        let p = start_wait(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "feedback"],
        )
        .await;
        assert!(
            p.ready_line.contains("events after seq 0")
                && p.ready_line.contains(&artifacts_dir.display().to_string()),
            "{}",
            p.ready_line
        );
        rig.send(voice_pin("pin_bin_1", "tighten the spacing"))
            .await;
        let (backend, d) = ingest(backend).await;
        assert_eq!(d.len(), 1, "{d:?}");
        let (code, out, exit_ms) = finish(p).await;
        assert_eq!(code, Some(0), "{out}");
        assert!(
            out.starts_with("xcloom tunnel wait: pin #1 after "),
            "{out}"
        );
        assert!(out.contains("\n  voice: "), "{out}");
        let (code, v, err) = wait_json(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "feedback", "--since-seq", "0"],
        )
        .await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(err, "", "--json must keep stderr empty");
        assert_eq!(
            (v["event"].clone(), v["seq"].clone()),
            (json!("pin"), json!(1))
        );
        assert_eq!(v["source_tag"], json!("App/ContentView.swift:12"));
        assert!(path_of(&v, "artifact_path").is_file());
        assert!(path_of(&v, "voice_path").is_file());
        assert!(
            out.contains(&format!(
                "\n  file : {}",
                v["artifact_path"].as_str().unwrap()
            )),
            "{out}"
        );
        rig.assert_no_secrets(&v.to_string());
        let pin_latency = exit_ms.saturating_sub(v["persisted_at_ms"].as_u64().unwrap());

        // A 15 s trace, waited for by a new process without --since-seq.
        let p = start_wait(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "feedback"],
        )
        .await;
        assert!(
            p.ready_line.contains("events after seq 1"),
            "{}",
            p.ready_line
        );
        rig.send(trace("cap_bin_1")).await;
        let (backend, d) = ingest(backend).await;
        assert_eq!(d.len(), 1, "{d:?}");
        let (code, out, exit_ms) = finish(p).await;
        assert_eq!(code, Some(0), "{out}");
        assert!(
            out.starts_with("xcloom tunnel wait: trace #2 after "),
            "{out}"
        );
        let (code, v, err) = wait_json(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "feedback", "--since-seq", "1"],
        )
        .await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(err, "", "--json must keep stderr empty");
        assert_eq!(
            (v["event"].clone(), v["seq"].clone()),
            (json!("trace"), json!(2))
        );
        assert!(path_of(&v, "artifact_path").is_file());
        let trace_latency = exit_ms.saturating_sub(v["persisted_at_ms"].as_u64().unwrap());

        // Two more events; `--since-seq 2` returns exactly the next one.
        rig.send(voice_pin("pin_bin_2", "one")).await;
        rig.send(voice_pin("pin_bin_3", "two")).await;
        let (backend, d) = ingest(backend).await;
        assert_eq!(d.len(), 2, "{d:?}");
        let (code, v, err) = wait_json(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "feedback", "--since-seq", "2"],
        )
        .await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(err, "", "--json must keep stderr empty");
        assert_eq!(
            (v["seq"].clone(), v["id"].clone()),
            (json!(3), json!("pin_bin_2"))
        );

        // Three comments sent together wake `--for pin` as one event that counts them.
        rig.send(voice_pin_batch("pin-batch-bin-1")).await;
        let (_backend, d) = ingest(backend).await;
        assert_eq!(d.len(), 1, "{d:?}");
        let (code, v, err) = wait_json(
            &bin,
            &home,
            td.path(),
            &["--room-id", &room, "--for", "pin", "--since-seq", "4"],
        )
        .await;
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(err, "", "--json must keep stderr empty");
        assert_eq!(
            (
                v["event"].clone(),
                v["artifact_kind"].clone(),
                v["id"].clone(),
                v["item_count"].clone()
            ),
            (
                json!("pin"),
                json!("voice_pin_batch"),
                json!("pin-batch-bin-1"),
                json!(3)
            )
        );
        assert_eq!(
            path_of(&v, "artifact_path"),
            fs::canonicalize(&artifacts_dir)
                .unwrap()
                .join("voice-pins/pin-batch-bin-1.json")
        );
        assert_eq!(
            v["screenshot_paths"].as_array().map(Vec::len),
            Some(2),
            "{v}"
        );
        assert!(path_of(&v, "screenshot_path").is_file());
        assert_eq!(v["hit_label"], json!("Row 1"));
        rig.assert_no_secrets(&v.to_string());

        // Nothing after the last event: a short timeout exits non-zero with the structured code,
        // as the JSON error on stdout and one summary line on stderr (no progress lines).
        let (code, v, err) = wait_json(
            &bin,
            &home,
            td.path(),
            &[
                "--room-id",
                &room,
                "--for",
                "trace",
                "--since-seq",
                "5",
                "--timeout",
                "1",
            ],
        )
        .await;
        assert_eq!(code, Some(1), "{v}");
        assert_eq!(
            (v["ok"].clone(), v["error"]["code"].clone()),
            (json!(false), json!("timeout"))
        );
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("XCLOOM-TUNNEL-WAIT-TIMEOUT"),
            "{v}"
        );
        let err_lines: Vec<&str> = err.lines().collect();
        assert_eq!(err_lines.len(), 1, "{err}");
        assert!(
            err_lines[0].starts_with("xcloom: error [timeout]: XCLOOM-TUNNEL-WAIT-TIMEOUT"),
            "{err}"
        );

        eprintln!(
            "xcloom tunnel wait (binary): persist -> process exit: pin {pin_latency} ms, trace {trace_latency} ms"
        );
        assert!(pin_latency < 5_000 && trace_latency < 5_000);
    }
}
