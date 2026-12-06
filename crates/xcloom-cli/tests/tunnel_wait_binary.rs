//! End-to-end tests driving the compiled `xcloom` binary (`xcloom tunnel wait`) against a live
//! local edge relay (`xcloom_edge_relay::spawn_local_edge_relay`), a paired E2EE device session,
//! and persisted artifact event logs in `<artifacts_dir>/events.jsonl`.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use xcloom_branches::voice_pin_audio_extension;
use xcloom_core::cache_root::home_state_dir_in;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, compute_relay_pair_verifier_hex,
    generate_pair_secret, CreateEdgeRoomRequest, CreateEdgeRoomResponse, EdgePollResponse,
    OpenedTunnelEnvelope, PairEdgeRoomRequest, TunnelEnvelope, TunnelKeyPair, TunnelRole,
    TunnelSessionCrypto, TunnelSessionStateSnapshot, ROOM_TOKEN_HEADER,
};
use xcloom_repro::capsule::ReproCapsulePayload;
use xcloom_repro::seal_capsule;
use xcloom_sim::tunnel_client::generate_recoverable_host_keypair;

struct Rig {
    relay_base: String,
    room_id: String,
    room_token: String,
    pair_secret: String,
    host_kp: TunnelKeyPair,
    host_pub_raw: Vec<u8>,
    host_sess: Option<TunnelSessionCrypto>,
    after_d2h_seq: u64,
    dev_kp: TunnelKeyPair,
    dev_sess: Option<TunnelSessionCrypto>,
    artifacts_dir: PathBuf,
    next_event_seq: u64,
    http: reqwest::Client,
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

fn sanitize_room_file_stem(room_id: &str) -> String {
    room_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

fn write_json_file(path: &Path, val: &Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut body = serde_json::to_vec_pretty(val).unwrap();
    body.push(b'\n');
    fs::write(path, body).unwrap();
}

async fn rig(state_dir: &Path, artifacts_dir: PathBuf) -> Rig {
    let (port, create_token, relay) = xcloom_edge_relay::spawn_local_edge_relay().await.unwrap();
    let relay_base = format!("http://127.0.0.1:{port}");
    let http = xcloom_core::http_client::loopback_client();
    let (host_scalar, host_kp) = generate_recoverable_host_keypair();
    let host_pub_raw = host_kp.public_key_x963().to_vec();
    let host_pub_b64 = host_kp.public_key_x963_b64();
    let pair_secret = generate_pair_secret();
    let created: CreateEdgeRoomResponse = http
        .post(format!("{relay_base}/v1/edge/rooms"))
        .bearer_auth(&create_token)
        .json(&CreateEdgeRoomRequest {
            host_pubkey_x963_b64: host_pub_b64.clone(),
            device_pair_verifier: Some(compute_relay_pair_verifier_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let room_id = created.room_id;
    let room_token = created.room_token;

    let saved = json!({
        "relay_url": relay_base,
        "room_id": room_id,
        "room_token": room_token,
        "host_pubkey_x963_b64": host_pub_b64,
        "host_secret_hex": hex::encode(host_scalar),
        "pair_secret": pair_secret,
        "last_generation": 0u64,
        "local_hub": false,
        "session_state": TunnelSessionStateSnapshot::default(),
        "artifacts_dir": std::path::absolute(&artifacts_dir).unwrap(),
    });
    let safe_id = sanitize_room_file_stem(&room_id);
    write_json_file(
        &state_dir
            .join("tunnel-rooms")
            .join(format!("{safe_id}.json")),
        &saved,
    );
    write_json_file(&state_dir.join("active-tunnel.json"), &saved);

    let dev_kp = TunnelKeyPair::generate();
    Rig {
        relay_base,
        room_id,
        room_token,
        pair_secret,
        host_kp,
        host_pub_raw,
        host_sess: None,
        after_d2h_seq: 0,
        dev_kp,
        dev_sess: None,
        artifacts_dir,
        next_event_seq: 0,
        http,
        relay,
    }
}

fn pin_source_tag(hit_element_id: &str) -> Option<String> {
    let rest = hit_element_id.trim().strip_prefix("xcloom.src:")?;
    let mut parts = rest.splitn(3, ':');
    let file = parts.next().filter(|f| !f.is_empty())?;
    let line: u32 = parts.next()?.parse().ok()?;
    Some(format!("{file}:{line}"))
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

    async fn wait_for_host_pair(&mut self) {
        let poll: EdgePollResponse = self
            .http
            .get(format!(
                "{}/v1/edge/rooms/{}/host-poll?after_seq=0&wait_ms=0",
                self.relay_base, self.room_id
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(poll.paired, "room should be paired");
        let dev_pub_b64 = poll.device_pubkey_x963_b64.expect("device pubkey");
        let dev_pub_raw = BASE64_STD.decode(dev_pub_b64).unwrap();
        self.host_sess = Some(
            self.host_kp
                .derive_session_with_secret(
                    TunnelRole::Host,
                    &dev_pub_raw,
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

    /// Poll the relay, E2EE-decrypt device payloads, persist the artifact files under the
    /// canonicalized artifacts directory, and append their index lines to `events.jsonl`.
    async fn ingest(&mut self) -> Vec<Value> {
        let poll: EdgePollResponse = self
            .http
            .get(format!(
                "{}/v1/edge/rooms/{}/host-poll?after_seq={}&wait_ms=0",
                self.relay_base, self.room_id, self.after_d2h_seq
            ))
            .header(ROOM_TOKEN_HEADER, &self.room_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut decrypted = Vec::with_capacity(poll.items.len());
        let host_sess = self.host_sess.as_mut().expect("host paired");
        for item in poll.items {
            self.after_d2h_seq = self.after_d2h_seq.max(item.seq);
            let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
            let OpenedTunnelEnvelope::Inline(raw) = host_sess.open_envelope(&env).unwrap() else {
                panic!("expected inline tunnel payload");
            };
            decrypted.push((env.seq, raw));
        }

        let mut persisted = Vec::with_capacity(decrypted.len());
        for (tunnel_seq, raw) in decrypted {
            let v: Value = serde_json::from_slice(&raw).unwrap();
            let line = self.persist_artifact(tunnel_seq, &v);
            self.append_event_line(&line);
            persisted.push(line);
        }
        persisted
    }

    fn persist_artifact(&mut self, tunnel_seq: u64, payload: &Value) -> Value {
        fs::create_dir_all(&self.artifacts_dir).unwrap();
        let canon_root = fs::canonicalize(&self.artifacts_dir).unwrap();
        self.next_event_seq += 1;
        let seq = self.next_event_seq;
        let kind = payload["kind"].as_str().unwrap();

        match kind {
            "voice_pin" => {
                let dir = canon_root.join("voice-pins");
                fs::create_dir_all(&dir).unwrap();
                let pin_id = payload["pin_id"].as_str().unwrap();
                let audio = BASE64_STD
                    .decode(payload["audio_opus_or_wav"].as_str().unwrap())
                    .unwrap();
                let ext = voice_pin_audio_extension(&audio).unwrap();
                let voice_path = dir.join(format!("{pin_id}.{ext}"));
                fs::write(&voice_path, &audio).unwrap();
                let shot_path = dir.join(format!("{pin_id}.jpg"));
                let jpeg = BASE64_STD
                    .decode(payload["screenshot_jpeg_b64"].as_str().unwrap())
                    .unwrap();
                fs::write(&shot_path, &jpeg).unwrap();
                let json_path = dir.join(format!("{pin_id}.json"));
                fs::write(&json_path, serde_json::to_vec_pretty(payload).unwrap()).unwrap();

                let source_tag = pin_source_tag(payload["hit_element_id"].as_str().unwrap());
                let note = payload["transcript"].as_str().unwrap().trim().to_string();
                let hit_label = payload["hit_elements"][0]["label"]
                    .as_str()
                    .map(str::to_string);
                let place = source_tag
                    .as_ref()
                    .map(|t| format!(" at {t}"))
                    .unwrap_or_default();
                let summary = format!("pin{place}: {note}");

                json!({
                    "seq": seq,
                    "kind": "pin",
                    "artifact_kind": "voice_pin",
                    "tunnel_seq": tunnel_seq,
                    "id": pin_id,
                    "artifact_path": json_path,
                    "screenshot_path": shot_path,
                    "hit_label": hit_label,
                    "voice_path": voice_path,
                    "source_tag": source_tag,
                    "note": note,
                    "summary": summary,
                    "persisted_at_ms": now_ms(),
                })
            }
            "voice_pin_batch" => {
                let dir = canon_root.join("voice-pins");
                fs::create_dir_all(&dir).unwrap();
                let batch_id = payload["batch_id"].as_str().unwrap();
                let shots = payload["screenshots"].as_array().unwrap();
                let mut screenshot_paths = Vec::with_capacity(shots.len());
                for (n, shot) in shots.iter().enumerate() {
                    let dst = dir.join(format!("{batch_id}-p{}.jpg", n + 1));
                    let jpeg = BASE64_STD
                        .decode(shot["jpeg_b64"].as_str().unwrap())
                        .unwrap();
                    fs::write(&dst, &jpeg).unwrap();
                    screenshot_paths.push(dst);
                }
                let items = payload["items"].as_array().unwrap();
                let json_path = dir.join(format!("{batch_id}.json"));
                fs::write(&json_path, serde_json::to_vec_pretty(payload).unwrap()).unwrap();

                let source_tag = items
                    .iter()
                    .find_map(|it| pin_source_tag(it["hit_element_id"].as_str().unwrap_or("")));
                let first_note = items.iter().find_map(|it| {
                    let t = it["transcript"].as_str().unwrap_or("").trim();
                    (!t.is_empty()).then(|| t.to_string())
                });
                let hit_label = items
                    .iter()
                    .find_map(|it| it["hit_elements"][0]["label"].as_str().map(str::to_string));
                let summary = format!("pin batch ({} comments)", items.len());

                json!({
                    "seq": seq,
                    "kind": "pin",
                    "artifact_kind": "voice_pin_batch",
                    "tunnel_seq": tunnel_seq,
                    "id": batch_id,
                    "artifact_path": json_path,
                    "item_count": items.len(),
                    "screenshot_path": screenshot_paths.first(),
                    "screenshot_paths": screenshot_paths,
                    "hit_label": hit_label,
                    "source_tag": source_tag,
                    "note": first_note,
                    "summary": summary,
                    "persisted_at_ms": now_ms(),
                })
            }
            "repro_blackbox_xclr" => {
                let dir = canon_root.join("repro-capsules");
                fs::create_dir_all(&dir).unwrap();
                let capsule_id = payload["capsule_id"].as_str().unwrap();
                let decoded = BASE64_STD
                    .decode(payload["capsule_payload_b64"].as_str().unwrap())
                    .unwrap();
                let capsule: ReproCapsulePayload = serde_json::from_slice(&decoded).unwrap();
                let xclr = seal_capsule(&capsule, &[0x42u8; 32]).unwrap();
                let capsule_path = dir.join(format!("{capsule_id}.xclr"));
                fs::write(&capsule_path, &xclr).unwrap();
                let meta_path = dir.join(format!("{capsule_id}.meta.json"));
                fs::write(
                    &meta_path,
                    serde_json::to_vec_pretty(&json!({
                        "capsule_id": capsule_id,
                        "branch_id": payload["branch_id"],
                    }))
                    .unwrap(),
                )
                .unwrap();

                let branch_id = payload["branch_id"].as_str().unwrap_or("baseline");
                let summary = format!(
                    "trace on {branch_id}: {} UI step, {} network exchanges, 0 values redacted",
                    capsule.ui_breadcrumbs.len(),
                    capsule.network_exchanges.len(),
                );
                json!({
                    "seq": seq,
                    "kind": "trace",
                    "artifact_kind": "repro_blackbox_xclr",
                    "tunnel_seq": tunnel_seq,
                    "id": capsule_id,
                    "artifact_path": capsule_path,
                    "meta_path": meta_path,
                    "summary": summary,
                    "persisted_at_ms": now_ms(),
                })
            }
            other => panic!("unexpected device payload kind: {other}"),
        }
    }

    fn append_event_line(&self, line: &Value) {
        let events_path = self.artifacts_dir.join("events.jsonl");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&events_path)
            .unwrap();
        let mut out = serde_json::to_vec(line).unwrap();
        out.push(b'\n');
        f.write_all(&out).unwrap();
        f.sync_data().unwrap();
    }

    fn assert_no_secrets(&self, out: &str) {
        for secret in [&self.room_token, &self.pair_secret] {
            assert!(!out.contains(secret.as_str()), "secret in {out}");
        }
    }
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
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_xcloom"));
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let state_dir = home_state_dir_in(&home);
    let artifacts_dir = td.path().join("repo/.xcloom/preview-artifacts");
    let mut rig = rig(&state_dir, artifacts_dir.clone()).await;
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
    rig.wait_for_host_pair().await;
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
    let d = rig.ingest().await;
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
    let d = rig.ingest().await;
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
    let d = rig.ingest().await;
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
    let d = rig.ingest().await;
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
