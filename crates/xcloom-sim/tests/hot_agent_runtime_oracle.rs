//! T1 oracle for the in-app hot agent (real Swift + CryptoKit, compiled with `swiftc` for macOS)
//! driven against a process-local relay by the real Rust host client: pairing approval, the branch
//! store under `Library/XCLoomBranches/<id>/`, and the in-app branch API.
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command as TokioCommand};
use xcloom_core::edge_tunnel::{
    PreparedTunnelPush, TunnelFrameKind, TunnelKeyPair, TunnelRole, CHUNK_PLAINTEXT_BYTES,
    ROOM_TOKEN_HEADER,
};
use xcloom_edge_relay::spawn_local_edge_relay;
use xcloom_sim::{
    EdgeTunnelHostClient, EdgeTunnelPairPayload, TunnelPayloadKind,
    XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT,
};

const DRIVER: &str = include_str!("hot_agent_runtime_oracle_driver.swift");
const STRONG_SECRET: &str = "Vt3qP9wKx7LmR2sYb8NcJ4hFd6gZa1Ue";
/// Generous: the first `dlopen` of a new ad-hoc signed dylib can wait on a `syspolicyd` scan.
const ACK_TIMEOUT: Duration = Duration::from_secs(60);

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The agent + driver compiled once per test binary (cached by source hash under the target dir).
fn driver_binary() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        assert!(
            Path::new("/usr/bin/xcrun").is_file(),
            "oracle run requires /usr/bin/xcrun (Xcode command line tools)"
        );
        let mut h = Sha256::new();
        h.update(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT.as_bytes());
        h.update(b"|");
        h.update(DRIVER.as_bytes());
        let key = &hex::encode(h.finalize())[..16];
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("hot-agent-runtime-oracle");
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(format!("driver_{key}"));
        if bin.is_file() {
            return bin;
        }
        let agent = dir.join(format!("agent_{key}.swift"));
        let driver = dir.join(format!("driver_{key}.swift"));
        std::fs::write(&agent, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT).unwrap();
        std::fs::write(&driver, DRIVER).unwrap();
        let tmp_bin = dir.join(format!(".driver_{key}.{}", std::process::id()));
        let out = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk",
                "macosx",
                "swiftc",
                "-Onone",
                "-DDEBUG",
                "-parse-as-library",
            ])
            .arg(&agent)
            .arg(&driver)
            .arg("-o")
            .arg(&tmp_bin)
            .output()
            .expect("invoke swiftc");
        assert!(
            out.status.success(),
            "compiling the hot agent oracle driver failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(&tmp_bin, &bin).unwrap();
        bin
    })
}

/// Tiny macOS dylib exporting `xcloom_test_marker_<name>`, cached by source under the target dir so
/// its code-signature hash stays stable across runs (a new hash costs a `syspolicyd` scan on load).
fn marker_dylib(name: &str) -> Vec<u8> {
    let src = format!(
        "#include <stddef.h>\nint xcloom_test_marker_{name}(void) {{ return 7; }}\nsize_t xcloom_last_rebound_swift_count(void) {{ return 2; }}\n"
    );
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("hot-agent-runtime-oracle");
    std::fs::create_dir_all(&dir).unwrap();
    let key = &sha256_hex(src.as_bytes())[..16];
    let out = dir.join(format!("{name}_{key}.dylib"));
    if !out.is_file() {
        let c_path = dir.join(format!("{name}_{key}.c"));
        std::fs::write(&c_path, &src).unwrap();
        let tmp = dir.join(format!(".{name}_{key}.{}.dylib", std::process::id()));
        let st = Command::new("/usr/bin/clang")
            .args(["-dynamiclib", "-O1"])
            .arg(&c_path)
            .arg("-o")
            .arg(&tmp)
            .status()
            .expect("invoke clang");
        assert!(st.success(), "clang failed for {name}");
        std::fs::rename(&tmp, &out).unwrap();
    }
    std::fs::read(&out).unwrap()
}

/// One simulated app container (Library and Caches). On macOS every driver process shares
/// `NSTemporaryDirectory()`, where the agent stages `patch_<gen>.dylib`; on a device each app
/// has its own tmp. Tests therefore run one at a time (`serial()`).
struct DeviceDirs {
    _root: TempDir,
    agent: PathBuf,
    branches: PathBuf,
    chunks: PathBuf,
}

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

impl DeviceDirs {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let agent = root.path().join("agent");
        let branches = root.path().join("Library/XCLoomBranches");
        let chunks = root.path().join("Caches/XCLoomChunks");
        Self {
            _root: root,
            agent,
            branches,
            chunks,
        }
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        vec![
            ("XCLOOM_AGENT_STATE_DIR", self.agent.display().to_string()),
            (
                "XCLOOM_BRANCHES_STATE_DIR",
                self.branches.display().to_string(),
            ),
            ("XCLOOM_CHUNK_CACHE_DIR", self.chunks.display().to_string()),
        ]
    }
}

struct Device {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Device {
    async fn launch(dirs: &DeviceDirs) -> Self {
        let mut child = TokioCommand::new(driver_binary())
            .envs(dirs.env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn hot agent oracle driver");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    async fn rpc(&mut self, req: Value) -> Value {
        let mut line = serde_json::to_vec(&req).unwrap();
        line.push(b'\n');
        self.stdin.write_all(&line).await.unwrap();
        self.stdin.flush().await.unwrap();
        let mut resp = String::new();
        let n = self.stdout.read_line(&mut resp).await.unwrap();
        assert!(n > 0, "driver exited during {req}");
        serde_json::from_str(resp.trim()).expect("driver JSON reply")
    }

    async fn quit(mut self) {
        let _ = self.rpc(json!({"cmd": "quit"})).await;
        let _ = self.child.wait().await;
    }
}

fn agent_env(payload: &EdgeTunnelPairPayload) -> Value {
    let mut env = serde_json::Map::new();
    for (k, v) in payload.device_env_vars(true) {
        env.insert(k, Value::String(v));
    }
    Value::Object(env)
}

struct Room {
    host: EdgeTunnelHostClient,
    payload: EdgeTunnelPairPayload,
    relay: tokio::task::JoinHandle<()>,
    port: u16,
    create_token: String,
}

async fn new_room(ack_timeout: Duration) -> Room {
    new_room_with_key(ack_timeout, TunnelKeyPair::generate()).await
}

/// A room at a new local relay whose host uses `host_key`, as a Mac with a persistent key does.
async fn new_room_with_key(ack_timeout: Duration, host_key: TunnelKeyPair) -> Room {
    let (port, create_tok, relay) = spawn_local_edge_relay().await.unwrap();
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok.clone()))
        .with_ack_timeout(Some(ack_timeout));
    let (_, _, _, payload) = host
        .create_room_with_keypair(&format!("http://127.0.0.1:{port}"), None, host_key)
        .await
        .unwrap();
    Room {
        host,
        payload,
        relay,
        port,
        create_token: create_tok,
    }
}

/// Launch the agent with the room in its launch environment and wait until both sides paired.
async fn launch_paired(dirs: &DeviceDirs, room: &mut Room) -> Device {
    let mut dev = Device::launch(dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": agent_env(&room.payload)}))
        .await;
    let (st, paired) = tokio::join!(
        dev.rpc(json!({"cmd": "agent_wait_status", "want": "paired"})),
        room.host.wait_for_pair(Duration::from_secs(10))
    );
    assert_eq!(st["paired"], true, "{st}");
    paired.unwrap();
    dev
}

fn https_link(host_pub_b64: Option<&str>, secret: &str) -> String {
    edge_link("https://Relay.Example.test/", host_pub_b64, secret)
}

fn edge_link(relay: &str, host_pub_b64: Option<&str>, secret: &str) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect::<String>()
    };
    let mut url = format!(
        "xcloom://edge-pair?relay={}&room=rm_other&token=tok_other&secret={}",
        enc(relay),
        enc(secret)
    );
    if let Some(hp) = host_pub_b64 {
        url.push_str(&format!("&host_pub={}", enc(hp)));
    }
    url
}

fn expected_fingerprint(host_pub_raw: &[u8]) -> String {
    let hex = hex::encode_upper(&Sha256::digest(host_pub_raw)[..8]);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

async fn push_json(room: &mut Room, body: &Value) -> anyhow::Result<xcloom_sim::TunnelDeviceAck> {
    let m = room
        .host
        .push_payload_bytes(
            TunnelPayloadKind::ControlJson,
            &serde_json::to_vec(body).unwrap(),
        )
        .await?;
    Ok(m.device_ack.expect("receipt"))
}

fn switch_cmd(branch: &str, dylib: &[u8], gear: Option<&str>) -> Value {
    let mut v = json!({
        "cmd": "switch_branch",
        "branch_id": branch,
        "display_name": format!("Branch {branch}"),
        "commit": format!("c0ffee-{branch}"),
        "dylib_base64": base64::engine::general_purpose::STANDARD.encode(dylib),
    });
    if let Some(g) = gear {
        v["switch_gear"] = json!(g);
    }
    v
}

/// P-5: a pairing link is only offered for approval; it never replaces the running pairing on
/// its own, it must name an https relay and pin `host_pub`, and approval pairs for real.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_link_waits_for_approval_and_never_replaces_the_active_room() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room_a = new_room(ACK_TIMEOUT).await;
    // The launch environment path keeps pairing directly.
    let mut dev = launch_paired(&dirs, &mut room_a).await;
    let room_a_id = room_a.payload.room_id.clone();

    let kp = TunnelKeyPair::generate();
    let link = https_link(Some(&kp.public_key_x963_b64()), STRONG_SECRET);
    let r = dev.rpc(json!({"cmd": "handle_url", "url": link})).await;
    assert_eq!(r["handled"], true, "{r}");
    assert_eq!(r["pending"]["room_id"], "rm_other", "{r}");
    assert_eq!(r["pending"]["relay_host"], "relay.example.test", "{r}");
    assert_eq!(
        r["pending"]["fingerprint"],
        expected_fingerprint(&kp.public_key_x963()),
        "{r}"
    );
    assert_eq!(
        r["stored_room"],
        room_a_id.as_str(),
        "link must not be saved before approval: {r}"
    );
    assert_eq!(r["status"], format!("paired({room_a_id})"), "{r}");
    let n = dev.rpc(json!({"cmd": "notifications"})).await;
    assert_eq!(n["pairing_requested"], 1, "{n}");
    assert_eq!(n["pairing_requested_off_main"], 0, "{n}");

    let d = dev.rpc(json!({"cmd": "decline"})).await;
    assert!(d["pending"].is_null(), "{d}");
    assert_eq!(d["stored_room"], room_a_id.as_str(), "{d}");
    let ack = push_json(&mut room_a, &json!({"cmd": "ping"}))
        .await
        .expect("the declined link must leave the current pairing working");
    assert!(ack.ok);

    for (url, why) in [
        (https_link(None, STRONG_SECRET), "host_pub"),
        (room_a.payload.pair_url.clone(), "https"),
        (
            https_link(Some(&kp.public_key_x963_b64()), "pin42"),
            "too weak",
        ),
        (https_link(Some("bm90LWEta2V5"), STRONG_SECRET), "P-256"),
    ] {
        let r = dev.rpc(json!({"cmd": "handle_url", "url": url})).await;
        assert_eq!(r["handled"], false, "{r}");
        assert!(r["pending"].is_null(), "{r}");
        assert!(
            r["rejection"].as_str().unwrap_or("").contains(why),
            "expected `{why}`: {r}"
        );
        assert_eq!(r["stored_room"], room_a_id.as_str(), "{r}");
    }

    // Approval saves the config and pairs with the new room (loopback relay, offered directly).
    let mut room_b = new_room(ACK_TIMEOUT).await;
    let p = &room_b.payload;
    let offered = dev
        .rpc(json!({
            "cmd": "offer_pairing",
            "relay": p.relay_url, "room": p.room_id, "token": p.room_token,
            "secret": p.pair_secret, "host_pub": p.host_pubkey_x963_b64,
        }))
        .await;
    assert_eq!(offered["handled"], true, "{offered}");
    assert_eq!(offered["stored_room"], room_a_id.as_str());
    let (approved, paired) = tokio::join!(
        async {
            let a = dev.rpc(json!({"cmd": "approve"})).await;
            let s = dev
                .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
                .await;
            (a, s)
        },
        room_b.host.wait_for_pair(Duration::from_secs(10))
    );
    assert_eq!(approved.0["ok"], true, "{}", approved.0);
    assert_eq!(approved.0["stored_room"], room_b.payload.room_id.as_str());
    assert_eq!(
        approved.1["status"],
        format!("paired({})", room_b.payload.room_id)
    );
    paired.expect("host B sees the approved device");
    assert!(
        push_json(&mut room_b, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok
    );
    let again = dev.rpc(json!({"cmd": "approve"})).await;
    assert_eq!(again["ok"], false, "nothing left to approve: {again}");

    dev.quit().await;
    room_a.relay.abort();
    room_b.relay.abort();
}

/// B-2 + in-app API: an applied branch is stored as `<id>/patch.dylib` + `meta.json`, listed by
/// `storedBranches()`, and `switchToStoredBranch` reports what really happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applied_branches_are_stored_listed_and_switchable_in_app() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let mut dev = launch_paired(&dirs, &mut room).await;
    let (dylib_a, dylib_b) = (marker_dylib("store_a"), marker_dylib("store_b"));

    let ack = push_json(
        &mut room,
        &switch_cmd("feat-a", &dylib_a, Some("in_process_dylib")),
    )
    .await
    .unwrap();
    assert!(ack.ok, "{ack:?}");
    let dir_a = dirs.branches.join("feat-a");
    assert_eq!(std::fs::read(dir_a.join("patch.dylib")).unwrap(), dylib_a);
    let meta: Value =
        serde_json::from_slice(&std::fs::read(dir_a.join("meta.json")).unwrap()).unwrap();
    assert_eq!(meta["branch_id"], "feat-a");
    assert_eq!(meta["display_name"], "Branch feat-a");
    assert_eq!(meta["commit"], "c0ffee-feat-a");
    assert_eq!(meta["dylib_sha256"], sha256_hex(&dylib_a));
    assert!(meta["saved_at"].as_str().unwrap().ends_with('Z'), "{meta}");
    let state: Value =
        serde_json::from_slice(&std::fs::read(dirs.branches.join("active_state.json")).unwrap())
            .unwrap();
    assert_eq!(state["branch_id"], "feat-a");
    assert_eq!(state["code"], "dylib");
    assert_eq!(
        state["dylib_path"],
        dir_a.join("patch.dylib").display().to_string()
    );

    assert!(
        push_json(
            &mut room,
            &switch_cmd("feat-b", &dylib_b, Some("in_process_dylib"))
        )
        .await
        .unwrap()
        .ok
    );
    let list = dev.rpc(json!({"cmd": "stored_branches"})).await;
    let ids: Vec<&str> = list["branches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2, "{list}");
    assert!(ids.contains(&"feat-a") && ids.contains(&"feat-b"), "{list}");
    let a = list["branches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == "feat-a")
        .unwrap();
    assert_eq!(a["display_name"], "Branch feat-a");
    assert_eq!(a["commit"], "c0ffee-feat-a");
    assert_eq!(a["has_saved_at"], true);

    let cur = dev.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur["branch_id"], "feat-b");
    let s = dev
        .rpc(json!({"cmd": "switch_stored", "id": "feat-a"}))
        .await;
    assert_eq!(s["outcome"], "switched", "{s}");
    assert_eq!(s["current"], "feat-a");
    let s = dev
        .rpc(json!({"cmd": "switch_stored", "id": "feat-a"}))
        .await;
    assert_eq!(s["outcome"], "alreadyActive", "{s}");
    let s = dev
        .rpc(json!({"cmd": "switch_stored", "id": "baseline"}))
        .await;
    assert_eq!(s["outcome"], "failed", "{s}");
    assert!(
        s["reason"]
            .as_str()
            .unwrap()
            .contains("xcloom_branch_switch"),
        "{s}"
    );
    assert_eq!(s["current"], "feat-a");
    let s = dev
        .rpc(json!({"cmd": "switch_stored", "id": "feat-zzz"}))
        .await;
    assert_eq!(s["outcome"], "failed", "{s}");
    assert!(s["reason"].as_str().unwrap().contains("not stored"), "{s}");

    let mut corrupt = dylib_b.clone();
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0xff;
    std::fs::write(dirs.branches.join("feat-b/patch.dylib"), &corrupt).unwrap();
    let s = dev
        .rpc(json!({"cmd": "switch_stored", "id": "feat-b"}))
        .await;
    assert_eq!(s["outcome"], "failed", "{s}");
    assert!(s["reason"].as_str().unwrap().contains("SHA-256"), "{s}");
    assert_eq!(s["current"], "feat-a");

    let n = dev.rpc(json!({"cmd": "notifications"})).await;
    assert!(n["branches_changed"].as_u64().unwrap() >= 3, "{n}");
    assert_eq!(n["branches_changed_off_main"], 0, "{n}");
    dev.quit().await;
    room.relay.abort();
}

async fn current_branch(dev: &mut Device) -> String {
    dev.rpc(json!({"cmd": "current_branch"})).await["branch_id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// P-7: a plain hot patch (no `branch_id`) stays on the current branch.
/// B-4: branch code is only loaded in process for an explicit `switch_gear=in_process_dylib`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_patches_stay_on_the_branch_and_code_switches_need_an_explicit_gear() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let mut dev = launch_paired(&dirs, &mut room).await;

    let m = room
        .host
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &marker_dylib("p7_one"))
        .await
        .expect("plain hot patch is acknowledged");
    let receipt = m.device_ack.unwrap();
    assert_eq!(receipt.kind, "dylib_reloaded");
    // The receipt carries the device's own timing segments for `preview --live`.
    let fetch = receipt
        .device_fetch_ms
        .expect("receipt has device_fetch_ms");
    let rebind = receipt.rebind_ms.expect("receipt has rebind_ms");
    assert!(fetch.is_finite() && fetch >= 0.0, "device_fetch_ms {fetch}");
    assert!(rebind.is_finite() && rebind >= 0.0, "rebind_ms {rebind}");
    assert_eq!(receipt.rebind_ms, receipt.dlopen_ms);
    assert_eq!(current_branch(&mut dev).await, "baseline");
    assert!(!dirs.branches.join("active_state.json").exists());

    for gear in [None, Some("bogus_gear")] {
        let err = push_json(
            &mut room,
            &switch_cmd("feat-g", &marker_dylib("b4_gear"), gear),
        )
        .await
        .expect_err("a code switch without in_process_dylib must be refused");
        assert!(
            format!("{err:#}").contains("switch_gear_refused"),
            "{err:#}"
        );
        assert_eq!(current_branch(&mut dev).await, "baseline");
        assert!(!dirs.branches.join("feat-g").exists());
        let found = dev
            .rpc(json!({"cmd": "dlsym", "name": "xcloom_test_marker_b4_gear"}))
            .await;
        assert_eq!(found["found"], false, "refused code must not be loaded");
    }

    let ack = push_json(
        &mut room,
        &switch_cmd("feat-g", &marker_dylib("b4_gear"), Some("in_process_dylib")),
    )
    .await
    .unwrap();
    assert!(ack.ok);
    assert_eq!(current_branch(&mut dev).await, "feat-g");

    room.host
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &marker_dylib("p7_two"))
        .await
        .expect("hot patch on a branch is acknowledged");
    assert_eq!(current_branch(&mut dev).await, "feat-g");
    for sym in [
        "xcloom_test_marker_p7_one",
        "xcloom_test_marker_p7_two",
        "xcloom_test_marker_b4_gear",
    ] {
        let found = dev.rpc(json!({"cmd": "dlsym", "name": sym})).await;
        assert_eq!(found["found"], true, "{sym}");
    }
    dev.quit().await;
    room.relay.abort();
}

async fn post_raw_h2d(room: &Room, envelope: &Value) {
    let resp = reqwest::Client::new()
        .post(format!(
            "{}/v1/edge/rooms/{}/host-to-device",
            room.payload.relay_url, room.payload.room_id
        ))
        .header(ROOM_TOKEN_HEADER, &room.payload.room_token)
        .json(envelope)
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "relay refused envelope: {}",
        resp.status()
    );
}

/// Seal `bytes` with the host session without posting it (the relay may hold it back).
fn seal_held(room: &mut Room, bytes: &[u8]) -> Value {
    match room
        .host
        .session_mut()
        .unwrap()
        .prepare_push(bytes)
        .unwrap()
    {
        PreparedTunnelPush::Inline { envelope, .. } => serde_json::to_value(envelope).unwrap(),
        PreparedTunnelPush::MultiChunk(_) => panic!("test payload must fit inline"),
    }
}

/// R-17: an envelope that fails AEAD gets no receipt, so whoever holds the room token cannot make
/// a real patch look failed by posting garbage under the same seq first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthenticated_envelopes_get_no_receipt() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let dev = launch_paired(&dirs, &mut room).await;

    let seq = room.host.next_tx_seq();
    let other = TunnelKeyPair::generate();
    let mut forged = other
        .derive_session(
            TunnelRole::Host,
            &TunnelKeyPair::generate().public_key_x963(),
            &room.payload.room_id,
        )
        .unwrap()
        .seal_payload(br#"{"cmd":"ping"}"#)
        .unwrap()
        .envelope;
    forged.seq = seq;
    post_raw_h2d(&room, &serde_json::to_value(&forged).unwrap()).await;

    let ack = push_json(&mut room, &json!({"cmd": "ping"}))
        .await
        .expect("the forged envelope must not produce a failure receipt for the real seq");
    assert_eq!((ack.ok, ack.ack_seq), (true, seq));
    dev.quit().await;
    room.relay.abort();
}

/// R-15: a patch older than the last applied one (by authenticated envelope seq, or by
/// `generation` per branch) is refused, and the ledger survives a relaunch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn older_patches_are_refused_after_newer_ones_even_across_relaunch() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let mut dev = launch_paired(&dirs, &mut room).await;

    // The relay holds patch N back and delivers it after N+1.
    let held = seal_held(&mut room, &marker_dylib("r15_old"));
    let held_seq = held["seq"].as_u64().unwrap();
    let newer = room
        .host
        .push_payload_bytes(TunnelPayloadKind::HotDylib, &marker_dylib("r15_new"))
        .await
        .expect("newer patch applies");
    assert_eq!(newer.seq, held_seq + 1);
    post_raw_h2d(&room, &held).await;
    let err = room
        .host
        .wait_for_device_ack(held_seq, ACK_TIMEOUT)
        .await
        .expect_err("the older patch must be refused");
    assert!(format!("{err:#}").contains("stale_sequence"), "{err:#}");
    let found = dev
        .rpc(json!({"cmd": "dlsym", "name": "xcloom_test_marker_r15_old"}))
        .await;
    assert_eq!(found["found"], false);

    let mut cmd = switch_cmd("feat-r", &marker_dylib("r15_g5"), Some("in_process_dylib"));
    cmd["generation"] = json!(5);
    assert!(push_json(&mut room, &cmd).await.unwrap().ok);
    let mut replay = switch_cmd("feat-r", &marker_dylib("r15_g5b"), Some("in_process_dylib"));
    replay["generation"] = json!(5);
    let err = push_json(&mut room, &replay)
        .await
        .expect_err("same generation again");
    assert!(format!("{err:#}").contains("stale_generation"), "{err:#}");
    dev.quit().await;

    let mut dev = Device::launch(&dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;
    let st = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
        .await;
    assert_eq!(st["paired"], true, "{st}");
    let err = push_json(&mut room, &replay)
        .await
        .expect_err("the ledger is persisted");
    assert!(format!("{err:#}").contains("stale_generation"), "{err:#}");
    replay["generation"] = json!(6);
    assert!(push_json(&mut room, &replay).await.unwrap().ok);
    dev.quit().await;
    room.relay.abort();
}

/// R-23: when the reserved outbound seq cannot be persisted the device sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_refuses_to_send_when_its_seq_cannot_be_persisted() {
    use std::os::unix::fs::PermissionsExt;
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(Duration::from_secs(6)).await;
    let dev = launch_paired(&dirs, &mut room).await;
    assert!(
        push_json(&mut room, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok
    );

    std::fs::set_permissions(&dirs.agent, std::fs::Permissions::from_mode(0o500)).unwrap();
    let err = push_json(&mut room, &json!({"cmd": "ping"})).await;
    std::fs::set_permissions(&dirs.agent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let msg = format!("{:#}", err.expect_err("no receipt without a persisted seq"));
    assert!(msg.contains("no device receipt"), "{msg}");

    assert!(
        push_json(&mut room, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok,
        "sending resumes once the state can be written"
    );
    dev.quit().await;
    room.relay.abort();
}

/// R-20 (device): an authenticated manifest whose chunks do not add up to `compressed_len` is
/// refused before any chunk is fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_rejects_manifests_whose_chunks_do_not_match_compressed_len() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let dev = launch_paired(&dirs, &mut room).await;

    let seq = seal_held(&mut room, b"seq reservation")["seq"]
        .as_u64()
        .unwrap();
    let manifest = json!({
        "raw_len": 10, "compressed_len": 10, "plaintext_sha256": "00".repeat(32),
        "encoding": "identity",
        "chunks": [{"chunk_id": "ab".repeat(32), "plain_len": CHUNK_PLAINTEXT_BYTES,
                    "ciphertext_len": 1024, "sealed_seq": seq, "sealed_part_idx": 0}],
    });
    let sess = room.host.session_mut().unwrap();
    let ct = sess
        .seal_frame_with_seq(
            TunnelFrameKind::ChunkedManifest,
            seq,
            0,
            &serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    let env = json!({
        "room_id": room.payload.room_id, "direction": "host_to_device",
        "frame_kind": "chunked_manifest", "seq": seq, "part_idx": 0,
        "ciphertext_b64": base64::engine::general_purpose::STANDARD.encode(ct),
    });
    post_raw_h2d(&room, &env).await;
    let err = room
        .host
        .wait_for_device_ack(seq, ACK_TIMEOUT)
        .await
        .expect_err("inconsistent manifest is refused");
    assert!(format!("{err:#}").contains("compressed_len"), "{err:#}");
    dev.quit().await;
    room.relay.abort();
}

/// `invalidate()` racing a request: the request fails cleanly instead of creating a task on an
/// invalidated `URLSession` (which raises an Objective-C exception).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_after_invalidate_fail_cleanly() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let r = dev
        .rpc(json!({"cmd": "invalidate_then_poll", "secret": STRONG_SECRET}))
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"], "clientInvalidated", "{r}");
    dev.quit().await;
}

async fn relaunch(dirs: &DeviceDirs) -> (Device, Value) {
    let mut dev = Device::launch(dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;
    let cur = dev.rpc(json!({"cmd": "current_branch"})).await;
    (dev, cur)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// B-2: after a relaunch the stored branch dylib is loaded again with its label and backend; when
/// it cannot be loaded, the label and the backend URL are cleared together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relaunch_restores_the_stored_branch_or_drops_its_label_and_backend() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let dev = launch_paired(&dirs, &mut room).await;
    let mut cmd = switch_cmd(
        "feat-keep",
        &marker_dylib("b2_keep"),
        Some("in_process_dylib"),
    );
    cmd["api_base_url"] = json!("https://pr-7.preview.example.test");
    assert!(push_json(&mut room, &cmd).await.unwrap().ok);
    dev.quit().await;

    let (mut dev, cur) = relaunch(&dirs).await;
    assert_eq!(cur["branch_id"], "feat-keep", "{cur}");
    assert_eq!(
        cur["api_base_url"], "https://pr-7.preview.example.test",
        "{cur}"
    );
    assert!(cur["restore_failure"].is_null(), "{cur}");
    let found = dev
        .rpc(json!({"cmd": "dlsym", "name": "xcloom_test_marker_b2_keep"}))
        .await;
    assert_eq!(
        found["found"], true,
        "the branch code is loaded again after relaunch"
    );
    dev.quit().await;

    let stored = dirs.branches.join("feat-keep/patch.dylib");
    let mut bytes = std::fs::read(&stored).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x5a;
    std::fs::write(&stored, &bytes).unwrap();
    let (mut dev, cur) = relaunch(&dirs).await;
    assert_eq!(cur["branch_id"], "baseline", "{cur}");
    assert!(
        cur["api_base_url"].is_null(),
        "backend URL cleared with the label: {cur}"
    );
    assert!(
        cur["restore_failure"].as_str().unwrap().contains("SHA-256"),
        "{cur}"
    );
    assert!(!dirs.branches.join("active_state.json").exists());
    let found = dev
        .rpc(json!({"cmd": "dlsym", "name": "xcloom_test_marker_b2_keep"}))
        .await;
    assert_eq!(found["found"], false);
    dev.quit().await;
    room.relay.abort();
}

/// B-3: an OTA fallback records only a pending target. The same (old) binary relaunching keeps
/// waiting; the expected binary confirms it; any other binary discards it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ota_fallback_branch_is_confirmed_only_by_the_expected_binary() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let mut dev = launch_paired(&dirs, &mut room).await;
    let other_uuid = "0F0F0F0F-1111-2222-3333-444455556666";
    let err = push_json(
        &mut room,
        &json!({
            "cmd": "switch_branch", "branch_id": "feat-ota", "switch_gear": "incremental_ota",
            "target_host_uuid": other_uuid, "api_base_url": "https://pr-9.preview.example.test",
            "ota_manifest_url": "https://ota.example.test/builds/9/manifest.plist",
        }),
    )
    .await
    .expect_err("an OTA fallback is not an in-process switch");
    assert!(
        format!("{err:#}").contains("branch_requires_full_ota"),
        "{err:#}"
    );
    let pending_path = dirs.branches.join("pending_branch.json");
    let pending = read_json(&pending_path);
    assert_eq!(pending["branch_id"], "feat-ota");
    assert_eq!(pending["expected_host_uuid"], other_uuid);
    assert!(
        !dirs.branches.join("active_state.json").exists(),
        "nothing is active before the install"
    );
    let me = dev.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(me["branch_id"], "baseline");
    let my_uuid = me["host_uuid"].as_str().unwrap().to_string();
    dev.quit().await;

    // The old binary relaunches before the install: still baseline, still pending.
    let (dev, cur) = relaunch(&dirs).await;
    assert_eq!(cur["branch_id"], "baseline", "{cur}");
    assert!(cur["api_base_url"].is_null(), "{cur}");
    assert!(pending_path.exists());
    dev.quit().await;

    // The expected binary launches: confirmed.
    let mut p = read_json(&pending_path);
    p["expected_host_uuid"] = json!(my_uuid);
    std::fs::write(&pending_path, serde_json::to_vec(&p).unwrap()).unwrap();
    let (dev, cur) = relaunch(&dirs).await;
    assert_eq!(cur["branch_id"], "feat-ota", "{cur}");
    assert_eq!(
        cur["api_base_url"], "https://pr-9.preview.example.test",
        "{cur}"
    );
    assert_eq!(
        cur["active_branch_env"], "feat-ota",
        "XCLOOM_ACTIVE_BRANCH_ID must be set on launch #1: {cur}"
    );
    assert_eq!(
        cur["backend_url_env"], "https://pr-9.preview.example.test",
        "XCLOOM_BRANCH_BACKEND_URL must be set on launch #1: {cur}"
    );
    assert!(!pending_path.exists());
    let state = read_json(&dirs.branches.join("active_state.json"));
    assert_eq!(
        (state["branch_id"].as_str(), state["code"].as_str()),
        (Some("feat-ota"), Some("binary"))
    );
    dev.quit().await;

    // A binary that is neither the old nor the expected one discards the pending branch.
    std::fs::remove_file(dirs.branches.join("active_state.json")).unwrap();
    p["expected_host_uuid"] = json!(other_uuid);
    p["written_by_host_uuid"] = json!("ABABABAB-0000-0000-0000-000000000000");
    std::fs::write(&pending_path, serde_json::to_vec(&p).unwrap()).unwrap();
    let (dev, cur) = relaunch(&dirs).await;
    assert_eq!(cur["branch_id"], "baseline", "{cur}");
    assert!(!pending_path.exists());
    dev.quit().await;
    room.relay.abort();
}

/// P-5 wiring: both link hosts parse, and `xcloom:` URLs that iOS hands to the scene delegate are
/// routed to `handlePairingURL` and never forwarded to the app; other URLs reach the app's own
/// implementation (own, inherited, or none) unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xcloom_links_reach_the_agent_through_the_scene_delegate_and_not_the_app() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let kp = TunnelKeyPair::generate();
    let edge = https_link(Some(&kp.public_key_x963_b64()), STRONG_SECRET);
    let pair = edge.replacen("xcloom://edge-pair?", "xcloom://pair?", 1);
    let upper = edge.replacen("xcloom://edge-pair?", "XCLOOM://Pair?", 1);

    let d = dev
        .rpc(json!({"cmd": "url_decision", "urls": [
            &pair, &edge, &upper, "xcloom://settings", "https://relay.example.test/pair",
            "xcloomx://pair?room=r",
        ]}))
        .await;
    let rows: Vec<(bool, bool, bool, bool)> = d["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let b = |k: &str| r[k].as_bool().unwrap();
            (b("pairing"), b("xcloom"), b("parses"), b("to_agent"))
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (true, true, true, true),
            (true, true, true, true),
            (true, true, true, true),
            (false, true, false, true),
            (false, false, false, false),
            (false, false, false, false),
        ],
        "{d}"
    );

    let second = pair.replace("room=rm_other", "room=rm_cold");
    let r = dev
        .rpc(json!({"cmd": "scene_hook", "link1": pair, "link2": second}))
        .await;
    assert_eq!(
        r["mixed"],
        json!(["open:https://app.example.test/item/42"]),
        "{r}"
    );
    assert_eq!(r["pending_after_open"], "rm_other", "{r}");
    assert_eq!(
        r["only_xcloom"],
        json!([]),
        "the app never sees an xcloom link: {r}"
    );
    assert_eq!(r["cold_launch"], json!(["connect"]), "{r}");
    assert_eq!(r["pending_after_connect"], "rm_cold", "{r}");
    assert_eq!(
        r["inherited_child"],
        json!(["parent-open:https://app.example.test/item/42"]),
        "{r}"
    );
    assert_eq!(r["pending_after_child"], "rm_other", "{r}");
    assert_eq!(
        r["parent_untouched"],
        json!(["parent-open:https://app.example.test/item/42"]),
        "{r}"
    );
    assert_eq!(r["bare_responds"], true, "{r}");
    assert_eq!(r["pending_after_bare"], "rm_other", "{r}");
    assert_eq!(r["pairing_requested"], 5, "one per offered link: {r}");
    dev.quit().await;
}

/// R-4 (device): the agent's poll parser follows the paging fields of the contract vectors and
/// reads `envelopes` only when `items` is missing or empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_poll_pages_follow_the_contract_vectors() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let vectors: Value =
        serde_json::from_str(include_str!("../src/tunnel_relay_poll_vectors.json")).unwrap();
    for v in vectors["poll_page"].as_array().unwrap() {
        let after = v["after_seq"].as_u64().unwrap();
        let expect = &v["expect"];
        let items: Vec<Value> = expect["seqs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| json!({"seq": s, "envelope": {"tag": format!("e{s}")}}))
            .collect();
        let latest = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e[0].as_u64().unwrap())
            .max()
            .unwrap_or(0);
        let body = json!({
            "items": items, "envelopes": [], "latest_seq": latest,
            "has_more": expect["has_more"], "next_after_seq": expect["next_after_seq"],
        });
        let r = dev
            .rpc(json!({"cmd": "parse_poll_page", "after_seq": after, "body": body}))
            .await;
        assert_eq!(r["seqs"], expect["seqs"], "{}: {r}", v["name"]);
        assert_eq!(r["wants_next"], expect["has_more"], "{}: {r}", v["name"]);
        assert_eq!(r["cursor"], expect["next_after_seq"], "{}: {r}", v["name"]);
    }

    // Not a contract vector: a relay whose cursor is past its last returned item is followed.
    let ahead = dev
        .rpc(json!({"cmd": "parse_poll_page", "after_seq": 4, "body": {
            "items": [{"seq": 5, "envelope": {"tag": "a"}}], "envelopes": [], "latest_seq": 9,
            "has_more": true, "next_after_seq": 7,
        }}))
        .await;
    assert_eq!(
        (ahead["cursor"].clone(), ahead["wants_next"].clone()),
        (json!(7), json!(true)),
        "{ahead}"
    );

    let envs = json!([{"tag": "a"}, {"tag": "b"}]);
    let dup = dev
        .rpc(json!({"cmd": "parse_poll_page", "after_seq": 4, "body": {
            "items": [{"seq": 5, "envelope": {"tag": "a"}}, {"seq": 6, "envelope": {"tag": "b"}}],
            "envelopes": envs, "latest_seq": 6,
        }}))
        .await;
    assert_eq!(
        (dup["seqs"].clone(), dup["cursor"].clone()),
        (json!([5, 6]), json!(6)),
        "{dup}"
    );
    let only = dev
        .rpc(json!({"cmd": "parse_poll_page", "after_seq": 4, "body": {"envelopes": envs, "latest_seq": 6}}))
        .await;
    assert_eq!(only["seqs"], json!([5, 6]), "{only}");
    assert_eq!(only["envelope_tags"], json!(["a", "b"]), "{only}");
    let bad = dev
        .rpc(json!({"cmd": "parse_poll_page", "after_seq": 0, "body": ["not", "an", "object"]}))
        .await;
    assert_eq!(bad["ok"], false, "{bad}");
    dev.quit().await;
}

/// R-5 (device): the next room is taken only from `rotate_room` on the authenticated channel.
/// A forged `rotate_room` (room-token holder, wrong keys) changes nothing; a real rotation moves
/// the device, is persisted, and survives a relaunch. `edge_room_gone` says to pair again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_rotation_is_accepted_only_over_the_authenticated_channel() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let mut dev = launch_paired(&dirs, &mut room).await;
    let old_room = room.payload.room_id.clone();

    let decoy = TunnelKeyPair::generate();
    let forged_cmd = json!({
        "cmd": "rotate_room", "relay_url": room.payload.relay_url, "room_id": "rm_attacker",
        "room_token": "rtk_attacker", "pair_secret": STRONG_SECRET,
        "host_pubkey_x963_b64": decoy.public_key_x963_b64(),
    });
    let seq = room.host.next_tx_seq();
    let mut forged = TunnelKeyPair::generate()
        .derive_session(
            TunnelRole::Host,
            &TunnelKeyPair::generate().public_key_x963(),
            &old_room,
        )
        .unwrap()
        .seal_payload(&serde_json::to_vec(&forged_cmd).unwrap())
        .unwrap()
        .envelope;
    forged.seq = seq;
    post_raw_h2d(&room, &serde_json::to_value(&forged).unwrap()).await;
    assert!(
        push_json(&mut room, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok
    );
    let st = dev.rpc(json!({"cmd": "stored_room"})).await;
    assert_eq!(st["stored_room"], old_room.as_str(), "{st}");
    assert_eq!(st["status"], format!("paired({old_room})"), "{st}");

    let rotation = room
        .host
        .rotate_room(Duration::from_secs(30))
        .await
        .expect("the device moves to the new room");
    let new_room = rotation.pair_payload.room_id.clone();
    assert_ne!(new_room, old_room);
    assert!(
        push_json(&mut room, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok
    );
    let st = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
        .await;
    assert_eq!(st["status"], format!("paired({new_room})"), "{st}");
    let st = dev.rpc(json!({"cmd": "stored_room"})).await;
    assert_eq!(st["stored_room"], new_room.as_str(), "{st}");
    dev.quit().await;

    let mut dev = Device::launch(&dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;
    let st = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
        .await;
    assert_eq!(st["status"], format!("paired({new_room})"), "{st}");
    assert!(
        push_json(&mut room, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok
    );

    let gone = dev
        .rpc(json!({"cmd": "describe_error", "status": 404,
                    "body": r#"{"detail":"edge room not found or expired","code":"edge_room_gone"}"#}))
        .await;
    assert!(
        gone["text"].as_str().unwrap().contains("pair again"),
        "{gone}"
    );
    assert_eq!(gone["permanent"], true);
    dev.quit().await;
    room.relay.abort();
}

/// P0-2 (device defense-in-depth): `rotate_room` over an authenticated remote `https://` pairing
/// must reject any downgrade to `http://` or redirect to loopback/localhost hosts while allowing a
/// valid remote `https://` rotation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_room_rejects_https_downgrade_and_loopback_while_allowing_valid_https() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let host_kp_1 = TunnelKeyPair::generate();
    let host_kp_2 = TunnelKeyPair::generate();
    let remote_relay = "https://relay.example.test";

    let saved = dev
        .rpc(json!({
            "cmd": "save_pairing_config",
            "relay": remote_relay,
            "room": "rm_remote_1",
            "token": "rtk_remote_1",
            "secret": STRONG_SECRET,
            "host_pub": host_kp_1.public_key_x963_b64(),
        }))
        .await;
    assert_eq!(saved["ok"], true, "{saved}");

    let mut seq = 1u64;
    for (bad_relay, expected_fragment) in [
        ("http://127.0.0.1:8787", "downgrade"),
        ("http://localhost:8787", "downgrade"),
        ("http://[::1]:8787", "downgrade"),
        ("https://127.0.0.1:8443", "loopback"),
        ("https://127.0.0.2:8443", "loopback"),
        ("https://localhost:8443", "loopback"),
        ("https://sub.localhost.:8443", "loopback"),
        ("https://[::1]:8443", "loopback"),
        ("https://[::ffff:127.0.0.1]:8443", "loopback"),
        ("https://0.0.0.0:8443", "loopback"),
    ] {
        let r = dev
            .rpc(json!({
                "cmd": "dispatch_tunnel_payload",
                "config_relay": remote_relay,
                "config_room": "rm_remote_1",
                "config_token": "rtk_remote_1",
                "config_secret": STRONG_SECRET,
                "config_host_pub": host_kp_1.public_key_x963_b64(),
                "seq": seq,
                "payload": {
                    "cmd": "rotate_room",
                    "relay_url": bad_relay,
                    "room_id": format!("rm_bad_{seq}"),
                    "room_token": "rtk_next",
                    "pair_secret": STRONG_SECRET,
                    "host_pubkey_x963_b64": host_kp_2.public_key_x963_b64(),
                }
            }))
            .await;
        seq += 1;
        assert_eq!(
            r["ack"]["ok"], false,
            "expected downgrade {bad_relay} to be rejected: {r}"
        );
        assert_eq!(r["ack"]["kind"], "room_rotated", "{r}");
        let err = r["ack"]["error"].as_str().unwrap_or("");
        assert!(
            err.contains(expected_fragment),
            "expected `{expected_fragment}` for {bad_relay}, got: {err}"
        );
        assert_eq!(r["stored_room"], "rm_remote_1", "{r}");
        assert_eq!(r["stored_relay"], remote_relay, "{r}");
        assert!(r["pending_room"].is_null(), "{r}");
    }

    // Valid remote https:// rotation succeeds and updates persisted pairing config.
    let next_relay = "https://relay-next.example.test";
    let ok = dev
        .rpc(json!({
            "cmd": "dispatch_tunnel_payload",
            "config_relay": remote_relay,
            "config_room": "rm_remote_1",
            "config_token": "rtk_remote_1",
            "config_secret": STRONG_SECRET,
            "config_host_pub": host_kp_1.public_key_x963_b64(),
            "seq": seq,
            "payload": {
                "cmd": "rotate_room",
                "relay_url": next_relay,
                "room_id": "rm_remote_2",
                "room_token": "rtk_remote_2",
                "pair_secret": STRONG_SECRET,
                "host_pubkey_x963_b64": host_kp_2.public_key_x963_b64(),
            }
        }))
        .await;
    assert_eq!(ok["ack"]["ok"], true, "{ok}");
    assert_eq!(ok["ack"]["kind"], "room_rotated", "{ok}");
    assert_eq!(ok["ack"]["room_id"], "rm_remote_2", "{ok}");
    assert_eq!(ok["stored_room"], "rm_remote_2", "{ok}");
    assert_eq!(ok["stored_relay"], next_relay, "{ok}");
    assert_eq!(ok["pending_room"], "rm_remote_2", "{ok}");
    assert_eq!(ok["pending_relay"], next_relay, "{ok}");

    // P1-4 truthfulness check: without branch_runtime.c linked, switch_branch and plain hot
    // patches must honestly report `used_branch_runtime: false`.
    let no_rt_switch = dev
        .rpc(json!({
            "cmd": "dispatch_tunnel_payload",
            "config_relay": next_relay,
            "config_room": "rm_remote_2",
            "config_token": "rtk_remote_2",
            "config_secret": STRONG_SECRET,
            "config_host_pub": host_kp_2.public_key_x963_b64(),
            "seq": 1,
            "payload": switch_cmd("feat-no-rt", &marker_dylib("no_rt_sw"), Some("in_process_dylib")),
        }))
        .await;
    assert_eq!(no_rt_switch["ack"]["ok"], true, "{no_rt_switch}");
    assert_eq!(
        no_rt_switch["ack"]["used_branch_runtime"], false,
        "without branch_runtime.c, used_branch_runtime must be false: {no_rt_switch}"
    );
    assert_eq!(no_rt_switch["ack"]["persisted"], true, "{no_rt_switch}");

    let no_rt_hot = dev
        .rpc(json!({
            "cmd": "dispatch_tunnel_payload",
            "config_relay": next_relay,
            "config_room": "rm_remote_2",
            "config_token": "rtk_remote_2",
            "config_secret": STRONG_SECRET,
            "config_host_pub": host_kp_2.public_key_x963_b64(),
            "seq": 2,
            "payload_b64": base64::engine::general_purpose::STANDARD.encode(marker_dylib("no_rt_hot")),
        }))
        .await;
    assert_eq!(no_rt_hot["ack"]["ok"], true, "{no_rt_hot}");
    assert_eq!(
        no_rt_hot["ack"]["used_branch_runtime"], false,
        "{no_rt_hot}"
    );
    assert_eq!(no_rt_hot["ack"]["persisted"], false, "{no_rt_hot}");
    dev.quit().await;
}

/// P2-5 (device): legacy `envelopes` sequence arithmetic saturates safely near `UInt64.max`
/// (never wraps via `&+` or traps), and a stuck relay returning `has_more: true` without advancing
/// `next_after_seq` cannot spin the outbound poll loop at `wait_ms=0`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_page_saturates_near_u64_max_and_guards_zero_progress_spin() {
    use axum::extract::{Query, State};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;

    // 1. Boundary arithmetic near UInt64.max: previously `afterSeq &+ n` wrapped and trapped.
    let envs = json!([{"tag": "a"}, {"tag": "b"}]);
    for (label, after, latest, expected_seqs) in [
        (
            "overflow_low_latest",
            u64::MAX - 1,
            0u64,
            json!([u64::MAX, u64::MAX]),
        ),
        (
            "u64_max_after",
            u64::MAX,
            u64::MAX,
            json!([u64::MAX, u64::MAX]),
        ),
        (
            "exact_u64_max_landing",
            u64::MAX - 2,
            u64::MAX,
            json!([u64::MAX - 1, u64::MAX]),
        ),
    ] {
        let r = dev
            .rpc(json!({
                "cmd": "parse_poll_page",
                "after_seq": after,
                "body": { "envelopes": envs, "latest_seq": latest }
            }))
            .await;
        assert_eq!(r["ok"], true, "{label}: {r}");
        assert_eq!(r["seqs"], expected_seqs, "{label}: {r}");
    }

    // 2. Unit check on nextPollWaitMs: zero progress -> 25_000 ms; real progress -> 0 ms.
    let stuck = dev
        .rpc(json!({
            "cmd": "parse_poll_page",
            "after_seq": 4,
            "body": { "items": [], "envelopes": [], "latest_seq": 4, "has_more": true, "next_after_seq": 4 }
        }))
        .await;
    assert_eq!(stuck["wants_next"], true, "{stuck}");
    assert_eq!(stuck["next_wait_ms"], 25_000, "{stuck}");

    let advancing = dev
        .rpc(json!({
            "cmd": "parse_poll_page",
            "after_seq": 4,
            "body": { "items": [{"seq": 5, "envelope": {"tag": "x"}}], "envelopes": [], "latest_seq": 9, "has_more": true, "next_after_seq": 5 }
        }))
        .await;
    assert_eq!(advancing["wants_next"], true, "{advancing}");
    assert_eq!(advancing["next_wait_ms"], 0, "{advancing}");
    dev.quit().await;

    // 3. Live outbound loop against a misbehaving relay that always replies `has_more: true`
    // without advancing `next_after_seq` on poll #1, then advances once on poll #2.
    #[derive(Clone)]
    struct StuckRelay {
        host_pub_b64: String,
        waits_seen: Arc<Mutex<Vec<u64>>>,
        notify: Arc<tokio::sync::Notify>,
    }
    let kp = TunnelKeyPair::generate();
    let relay_state = StuckRelay {
        host_pub_b64: kp.public_key_x963_b64(),
        waits_seen: Arc::new(Mutex::new(Vec::new())),
        notify: Arc::new(tokio::sync::Notify::new()),
    };
    let app = Router::new()
        .route(
            "/v1/edge/rooms/{room_id}/pair",
            post(|State(st): State<StuckRelay>| async move {
                Json(json!({
                    "paired": true,
                    "host_pubkey_x963_b64": st.host_pub_b64,
                }))
            }),
        )
        .route(
            "/v1/edge/rooms/{room_id}/device-poll",
            get(
                |State(st): State<StuckRelay>,
                 Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    let wait_ms: u64 = q
                        .get("wait_ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(999_999);
                    let call_idx = {
                        let mut v = st.waits_seen.lock().unwrap();
                        v.push(wait_ms);
                        v.len()
                    };
                    st.notify.notify_waiters();
                    match call_idx {
                        // Poll #1: buggy zero-progress page with has_more=true, next_after_seq=0.
                        1 => Json(json!({
                            "items": [], "envelopes": [], "latest_seq": 0,
                            "has_more": true, "next_after_seq": 0,
                        })),
                        // Poll #2: real cursor advance to 3 with has_more=true -> next poll SHOULD be 0 ms.
                        2 => Json(json!({
                            "items": [], "envelopes": [], "latest_seq": 5,
                            "has_more": true, "next_after_seq": 3,
                        })),
                        // Poll #3+: hold slightly so the test observes the recorded waits cleanly.
                        _ => {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            Json(json!({
                                "items": [], "envelopes": [], "latest_seq": 5,
                                "has_more": false, "next_after_seq": 3,
                            }))
                        }
                    }
                },
            ),
        )
        .with_state(relay_state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dirs2 = DeviceDirs::new();
    let mut dev2 = Device::launch(&dirs2).await;
    dev2.rpc(json!({
        "cmd": "agent_start",
        "env": {
            "XCLOOM_TUNNEL_URL": format!("http://127.0.0.1:{port}"),
            "XCLOOM_ROOM_ID": "rm_stuck_poll",
            "XCLOOM_ROOM_TOKEN": "rtk_stuck_poll",
            "XCLOOM_PAIR_SECRET": STRONG_SECRET,
            "XCLOOM_HOST_PUBKEY": kp.public_key_x963_b64(),
        }
    }))
    .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if relay_state.waits_seen.lock().unwrap().len() >= 3 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for 3 polls; saw {:?}",
            relay_state.waits_seen.lock().unwrap()
        );
        let _ =
            tokio::time::timeout(Duration::from_millis(200), relay_state.notify.notified()).await;
    }
    let waits = relay_state.waits_seen.lock().unwrap().clone();
    assert_eq!(
        &waits[..3],
        &[25_000, 25_000, 0],
        "poll #2 after zero-progress page must stay at 25_000 ms, while poll #3 after real progress uses 0 ms; saw {waits:?}"
    );
    dev2.quit().await;
    server.abort();
}

/// Regression for 02-P1-2: `api_rewrite_hosts` must persist in `meta.json`, `active_state.json`,
/// and `pending_branch.json`, survive cold relaunch and in-app `switchToStoredBranch`, and be
/// cleared from `XCLOOM_API_REWRITE_HOSTS` on branch switch without rewrite hosts or restore failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_rewrite_hosts_survives_cold_relaunch_stored_branch_switch_and_ota_handoff() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let mut dev = launch_paired(&dirs, &mut room).await;
    let (dylib_rw, dylib_plain) = (marker_dylib("rw_hosts"), marker_dylib("rw_plain"));

    // 1. Push branch with api_base_url + api_rewrite_hosts.
    let mut cmd_rw = switch_cmd("feat-rw", &dylib_rw, Some("in_process_dylib"));
    cmd_rw["api_base_url"] = json!("https://pr-42.preview.example.com");
    cmd_rw["api_rewrite_hosts"] = json!(["API.Example.com", "*.staging.example.com"]);
    let ack = push_json(&mut room, &cmd_rw).await.unwrap();
    assert!(ack.ok, "{ack:?}");

    let cur = dev.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur["branch_id"], "feat-rw");
    assert_eq!(cur["api_base_url"], "https://pr-42.preview.example.com");
    assert_eq!(
        cur["api_rewrite_hosts_env"], "api.example.com,*.staging.example.com",
        "{cur}"
    );

    let meta: Value =
        serde_json::from_slice(&std::fs::read(dirs.branches.join("feat-rw/meta.json")).unwrap())
            .unwrap();
    assert_eq!(
        meta["api_rewrite_hosts"],
        json!(["api.example.com", "*.staging.example.com"])
    );
    let state: Value =
        serde_json::from_slice(&std::fs::read(dirs.branches.join("active_state.json")).unwrap())
            .unwrap();
    assert_eq!(
        state["api_rewrite_hosts"],
        json!(["api.example.com", "*.staging.example.com"])
    );

    // 2. Push second branch WITHOUT api_rewrite_hosts -> env var must be cleared.
    let ack2 = push_json(
        &mut room,
        &switch_cmd("feat-plain", &dylib_plain, Some("in_process_dylib")),
    )
    .await
    .unwrap();
    assert!(ack2.ok, "{ack2:?}");
    let cur_plain = dev.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur_plain["branch_id"], "feat-plain");
    assert!(
        cur_plain["api_rewrite_hosts_env"].is_null(),
        "switching to a branch without rewrite hosts must clear XCLOOM_API_REWRITE_HOSTS: {cur_plain}"
    );

    // 3. Switch back to stored `feat-rw` via Dev Hub (`switchToStoredBranch`) -> must restore hosts!
    let switched = dev
        .rpc(json!({"cmd": "switch_stored", "id": "feat-rw"}))
        .await;
    assert_eq!(switched["outcome"], "switched", "{switched}");
    let cur_back = dev.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur_back["branch_id"], "feat-rw");
    assert_eq!(
        cur_back["api_rewrite_hosts_env"], "api.example.com,*.staging.example.com",
        "switchToStoredBranch must restore XCLOOM_API_REWRITE_HOSTS from meta.json: {cur_back}"
    );
    dev.quit().await;

    // 4. Cold relaunch in a fresh process -> must restore XCLOOM_API_REWRITE_HOSTS from active_state.json!
    let mut dev_relaunch = Device::launch(&dirs).await;
    dev_relaunch.rpc(json!({"cmd": "agent_start"})).await;
    let cur_cold = dev_relaunch.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur_cold["branch_id"], "feat-rw", "{cur_cold}");
    assert!(cur_cold["restore_failure"].is_null(), "{cur_cold}");
    assert_eq!(
        cur_cold["api_base_url"],
        "https://pr-42.preview.example.com"
    );
    assert_eq!(
        cur_cold["api_rewrite_hosts_env"], "api.example.com,*.staging.example.com",
        "cold relaunch must restore XCLOOM_API_REWRITE_HOSTS: {cur_cold}"
    );
    let host_uuid = cur_cold["host_uuid"].as_str().unwrap().to_string();
    dev_relaunch.quit().await;

    // 5. Corrupt stored dylib and cold relaunch -> restore fails closed and clears XCLOOM_API_REWRITE_HOSTS!
    let mut bad_dylib = dylib_rw.clone();
    let mid = bad_dylib.len() / 2;
    bad_dylib[mid] ^= 0xff;
    std::fs::write(dirs.branches.join("feat-rw/patch.dylib"), &bad_dylib).unwrap();
    let mut dev_fail = Device::launch(&dirs).await;
    dev_fail
        .rpc(json!({
            "cmd": "agent_start",
            "env": {
                "XCLOOM_API_REWRITE_HOSTS": "stale.example.com"
            }
        }))
        .await;
    let cur_fail = dev_fail.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur_fail["branch_id"], "baseline", "{cur_fail}");
    assert!(cur_fail["restore_failure"].is_string(), "{cur_fail}");
    assert!(
        cur_fail["api_rewrite_hosts_env"].is_null(),
        "restore failure must unset XCLOOM_API_REWRITE_HOSTS: {cur_fail}"
    );
    dev_fail.quit().await;

    // 6. Pending OTA branch target (`pending_branch.json`) preserves `api_rewrite_hosts` onto the new binary!
    std::fs::write(
        dirs.branches.join("pending_branch.json"),
        serde_json::to_vec(&json!({
            "branch_id": "feat-ota-rw",
            "api_base_url": "https://pr-99.preview.example.com",
            "api_rewrite_hosts": ["api.ota.example.com"],
            "expected_host_uuid": host_uuid,
            "written_by_host_uuid": "00000000-0000-0000-0000-000000000000",
            "saved_at_unix_ms": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        }))
        .unwrap(),
    )
    .unwrap();
    let mut dev_ota = Device::launch(&dirs).await;
    dev_ota.rpc(json!({"cmd": "agent_start"})).await;
    let cur_ota = dev_ota.rpc(json!({"cmd": "current_branch"})).await;
    assert_eq!(cur_ota["branch_id"], "feat-ota-rw", "{cur_ota}");
    assert_eq!(cur_ota["api_base_url"], "https://pr-99.preview.example.com");
    assert_eq!(
        cur_ota["api_rewrite_hosts_env"], "api.ota.example.com",
        "incremental_ota confirmation must preserve XCLOOM_API_REWRITE_HOSTS: {cur_ota}"
    );
    let ota_state: Value =
        serde_json::from_slice(&std::fs::read(dirs.branches.join("active_state.json")).unwrap())
            .unwrap();
    assert_eq!(
        ota_state["api_rewrite_hosts"],
        json!(["api.ota.example.com"])
    );
    dev_ota.quit().await;
    room.relay.abort();
}

// ---- Tunnel recovery after an outage and across the app lifecycle --------------------------

const PROXY_PASS: u8 = 0;
const PROXY_DOWN: u8 = 1;
const PROXY_GONE: u8 = 2;
/// Accept every `device-poll` and never answer it (a connection the network silently dropped).
const PROXY_HANG_POLLS: u8 = 3;

/// One `device-poll` request as the proxy saw it: the `wait_ms` the device asked for and the
/// status it got (`None` while in flight, or when the device gave up on it).
#[derive(Clone, Debug)]
struct PollSeen {
    wait_ms: u64,
    status: Option<u16>,
}

/// Proxy between the device and the local relay. It records every device poll, and can play an
/// unreachable relay (502 for every request, also for replies that were in flight when it went
/// down) or a relay that dropped the room (404 `edge_room_gone`, the relay's reply body).
struct FaultProxy {
    base: String,
    upstream: String,
    mode: std::sync::atomic::AtomicU8,
    polls: std::sync::Mutex<Vec<PollSeen>>,
    changed: tokio::sync::Notify,
    client: reqwest::Client,
    server: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl FaultProxy {
    async fn spawn(upstream: &str) -> std::sync::Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = std::sync::Arc::new(Self {
            base: format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port()),
            upstream: upstream.trim_end_matches('/').to_string(),
            mode: std::sync::atomic::AtomicU8::new(PROXY_PASS),
            polls: std::sync::Mutex::new(Vec::new()),
            changed: tokio::sync::Notify::new(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            server: std::sync::Mutex::new(None),
        });
        let app = axum::Router::new()
            .fallback(fault_proxy)
            .with_state(proxy.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        *proxy.server.lock().unwrap() = Some(server);
        proxy
    }

    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, std::sync::atomic::Ordering::SeqCst);
    }

    fn polls(&self) -> Vec<PollSeen> {
        self.polls.lock().unwrap().clone()
    }

    /// Wait until the recorded polls satisfy `done`.
    async fn wait_for(&self, what: &str, done: impl Fn(&[PollSeen]) -> bool) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if done(&self.polls.lock().unwrap()) {
                return;
            }
            tokio::time::timeout(Duration::from_secs(15), notified)
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for {what}: {:?}", self.polls()));
        }
    }

    /// A long poll (`wait_ms=25000`) is in flight.
    async fn wait_for_long_poll(&self) {
        self.wait_for("a long poll in flight", |p| {
            p.iter().any(|r| r.wait_ms == 25_000 && r.status.is_none())
        })
        .await;
    }

    fn stop(&self) {
        if let Some(server) = self.server.lock().unwrap().take() {
            server.abort();
        }
    }
}

async fn fault_proxy(
    axum::extract::State(p): axum::extract::State<std::sync::Arc<FaultProxy>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use std::sync::atomic::Ordering;
    let path = req.uri().path().to_string();
    let pq = req
        .uri()
        .path_and_query()
        .map(|x| x.to_string())
        .unwrap_or_default();
    let poll_idx = path.ends_with("/device-poll").then(|| {
        let wait_ms = req
            .uri()
            .query()
            .unwrap_or("")
            .split('&')
            .find_map(|kv| kv.strip_prefix("wait_ms="))
            .and_then(|v| v.parse().ok())
            .unwrap_or(u64::MAX);
        let mut polls = p.polls.lock().unwrap();
        polls.push(PollSeen {
            wait_ms,
            status: None,
        });
        polls.len() - 1
    });
    p.changed.notify_waiters();
    let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes()).unwrap();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 8 << 20)
        .await
        .unwrap();
    let down = || (502u16, b"relay unreachable".to_vec());
    if poll_idx.is_some() && p.mode.load(Ordering::SeqCst) == PROXY_HANG_POLLS {
        // Dropped when the device gives up on the request.
        std::future::pending::<()>().await;
    }
    let (status, bytes) = match p.mode.load(Ordering::SeqCst) {
        PROXY_GONE if path.starts_with("/v1/edge/rooms/") => (
            404,
            serde_json::to_vec(
                &json!({"detail": "edge room not found or expired", "code": "edge_room_gone"}),
            )
            .unwrap(),
        ),
        PROXY_DOWN => down(),
        _ => {
            let mut rb = p.client.request(method, format!("{}{pq}", p.upstream));
            for (k, v) in &headers {
                if k != "host" && k != "content-length" {
                    rb = rb.header(k.as_str(), v.as_bytes());
                }
            }
            let resp = rb.body(body.to_vec()).send().await.unwrap();
            let status = resp.status().as_u16();
            let bytes = resp.bytes().await.unwrap().to_vec();
            // A reply in flight when the relay became unreachable never reaches the device.
            if p.mode.load(Ordering::SeqCst) == PROXY_DOWN {
                down()
            } else {
                (status, bytes)
            }
        }
    };
    if let Some(i) = poll_idx {
        p.polls.lock().unwrap()[i].status = Some(status);
        p.changed.notify_waiters();
    }
    axum::response::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(bytes))
        .unwrap()
}

/// Like `launch_paired`, with the device reaching the relay through `proxy`.
async fn launch_paired_via(dirs: &DeviceDirs, room: &mut Room, proxy: &FaultProxy) -> Device {
    launch_paired_at(dirs, room, &proxy.base).await
}

/// Like `launch_paired`, with the device reaching the relay at `base`.
async fn launch_paired_at(dirs: &DeviceDirs, room: &mut Room, base: &str) -> Device {
    let mut env = agent_env(&room.payload);
    env["XCLOOM_TUNNEL_URL"] = json!(base);
    let mut dev = Device::launch(dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": env})).await;
    let (st, paired) = tokio::join!(
        dev.rpc(json!({"cmd": "agent_wait_status", "want": "paired"})),
        room.host.wait_for_pair(Duration::from_secs(10))
    );
    assert_eq!(st["paired"], true, "{st}");
    paired.unwrap();
    dev
}

/// A probe waits three measured RTOs (at least 3 x 0.75 s on loopback), not a fixed time: once
/// the link answered fast, a relay that takes the probe and never answers shows as
/// `reconnecting` within a few seconds, and the client renews its connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_probe_fails_after_a_few_measured_round_trips() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mut room = new_room(ACK_TIMEOUT).await;
    let proxy = FaultProxy::spawn(&room.payload.relay_url).await;
    let dirs = DeviceDirs::new();
    let mut dev = launch_paired_via(&dirs, &mut room, &proxy).await;
    proxy.wait_for_long_poll().await;
    // Warm-up: pairing and the first probe were answered at once over loopback.
    let warm = dev.rpc(json!({"cmd": "link_state"})).await;
    let srtt = warm["srtt"]
        .as_f64()
        .expect("a measured round trip after pairing");
    assert!(srtt < 0.2, "{warm}");
    assert!(warm["probe"].as_f64().unwrap() <= 3.0, "{warm}");

    dev.rpc(json!({"cmd": "app_background"})).await;
    let parked_at = proxy.polls().len();
    proxy.set_mode(PROXY_HANG_POLLS);
    let started = std::time::Instant::now();
    let fg = dev.rpc(json!({"cmd": "app_foreground"})).await;
    assert_eq!(fg["action"], "resumed", "{fg}");
    let st = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "reconnecting", "timeout_secs": 30}))
        .await;
    let elapsed = started.elapsed();
    assert!(
        st["status"].as_str().unwrap().starts_with("reconnecting"),
        "the unanswered probe must fail: {st}"
    );
    let polls = proxy.polls();
    assert_eq!(polls[parked_at].wait_ms, 0, "the return probes: {polls:?}");
    assert_eq!(
        polls[parked_at].status, None,
        "the probe got no answer: {polls:?}"
    );
    let after = dev.rpc(json!({"cmd": "link_state"})).await;
    eprintln!(
        "warm srtt {:.4} s, probe timeout {} s; unanswered probe -> reconnecting: {} ms (driver wait {} ms); after: {after}",
        srtt,
        warm["probe"],
        elapsed.as_millis(),
        st["elapsed_ms"]
    );
    assert!(
        elapsed <= Duration::from_millis(3500),
        "a probe on a fast link should fail within 3.5 s, took {elapsed:?}"
    );
    assert!(
        after["renewals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "timed out"),
        "a timeout renews the connections: {after}"
    );
    dev.quit().await;
    proxy.stop();
    room.relay.abort();
}

/// Moving to the background between a loop's background check and its read of `epoch` makes
/// `run` throw `InBackground` with the epoch unchanged; that is cut short, not a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_refused_for_the_background_is_never_counted_as_a_failure() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let r = dev.rpc(json!({"cmd": "lifecycle_cut_short"})).await;
    assert_eq!(r["raced_background"], true, "{r}");
    assert_eq!(r["network_failure"], false, "{r}");
    assert_eq!(r["epoch_moved"], true, "{r}");
    dev.quit().await;
}

/// The poll state machine: a failure or a return to the foreground makes the next poll a probe
/// (`wait_ms=0`) whose success marks the tunnel paired; then the 25 s long poll resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_state_probes_after_a_failure_or_a_return_and_counts_failures() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let plan = |events: &[&str], max: u64| json!({"cmd": "poll_plan", "events": events, "max_failures": max});
    let row = |s: &Value| {
        (
            s["event"].as_str().unwrap().to_string(),
            s["next_wait_ms"].as_u64().unwrap(),
            s["failures"].as_u64().unwrap(),
            s.get("after")
                .or_else(|| s.get("paired_again"))
                .cloned()
                .unwrap_or(Value::Null),
        )
    };
    let r = dev
        .rpc(plan(
            &[
                "page_done",
                "fail",
                "fail",
                "ok",
                "page_done",
                "more_pages",
                "ok",
                "page_done",
            ],
            20,
        ))
        .await;
    let steps: Vec<_> = r["steps"].as_array().unwrap().iter().map(row).collect();
    let s = |e: &str, w: u64, f: u64, a: Value| (e.to_string(), w, f, a);
    assert_eq!(
        steps,
        vec![
            s("page_done", 25_000, 0, Value::Null),
            s("fail", 0, 1, json!("retry 1")),
            s("fail", 0, 2, json!("retry 2")),
            s("ok", 25_000, 0, json!(true)),
            s("page_done", 25_000, 0, Value::Null),
            s("more_pages", 0, 0, Value::Null),
            s("ok", 0, 0, json!(false)),
            s("page_done", 25_000, 0, Value::Null),
        ]
    );
    // A return to the foreground forgets earlier failures, so a long background stay never adds
    // up to the give-up limit; consecutive failures still do.
    let r = dev
        .rpc(plan(
            &[
                "fail",
                "fail",
                "resume",
                "fail",
                "fail",
                "fail",
                "fail_permanent",
            ],
            3,
        ))
        .await;
    let steps: Vec<_> = r["steps"].as_array().unwrap().iter().map(row).collect();
    assert_eq!(
        steps,
        vec![
            s("fail", 0, 1, json!("retry 1")),
            s("fail", 0, 2, json!("retry 2")),
            s("resume", 0, 0, Value::Null),
            s("fail", 0, 1, json!("retry 1")),
            s("fail", 0, 2, json!("retry 2")),
            s("fail", 0, 3, json!("give_up 3")),
            s("fail_permanent", 0, 3, json!("stop")),
        ]
    );
    dev.quit().await;
}

/// After a failed poll the device shows "reconnecting"; once the relay answers again, its next
/// poll is a probe (`wait_ms=0`) that turns the tunnel paired and fetches the queued patch at
/// once, and only the poll after that long-polls again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_poll_is_followed_by_a_probe_that_turns_the_tunnel_paired() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mut room = new_room(ACK_TIMEOUT).await;
    let proxy = FaultProxy::spawn(&room.payload.relay_url).await;
    let dirs = DeviceDirs::new();
    let mut dev = launch_paired_via(&dirs, &mut room, &proxy).await;
    proxy.wait_for_long_poll().await;
    dev.rpc(json!({"cmd": "status_history"})).await;

    proxy.set_mode(PROXY_DOWN);
    let recover = async {
        let st = dev
            .rpc(json!({"cmd": "agent_wait_status", "want": "reconnecting"}))
            .await;
        assert!(
            st["status"].as_str().unwrap().starts_with("reconnecting"),
            "{st}"
        );
        proxy.set_mode(PROXY_PASS);
        let up = std::time::Instant::now();
        let st = dev
            .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
            .await;
        assert_eq!(st["paired"], true, "{st}");
        up.elapsed()
    };
    // The patch's long-poll reply is lost while the relay is down; the probe fetches it again.
    let ping = json!({"cmd": "ping"});
    let (ack, to_paired) = tokio::join!(push_json(&mut room, &ping), recover);
    assert!(ack.unwrap().ok);
    proxy
        .wait_for("the long poll after the probe", |p| {
            let ok = p
                .iter()
                .position(|r| r.status == Some(200) && r.wait_ms == 0);
            ok.is_some_and(|i| p.len() > i + 1)
        })
        .await;

    let polls = proxy.polls();
    let first_fail = polls.iter().position(|r| r.status == Some(502)).unwrap();
    assert_eq!(
        polls[first_fail].wait_ms, 25_000,
        "the poll cut off was the long poll: {polls:?}"
    );
    let recovered = first_fail
        + polls[first_fail..]
            .iter()
            .position(|r| r.status == Some(200))
            .unwrap();
    assert!(
        polls[first_fail + 1..=recovered]
            .iter()
            .all(|r| r.wait_ms == 0),
        "every poll after the failure, up to and including the one that got through, probes: {polls:?}"
    );
    assert_eq!(
        polls[recovered + 1].wait_ms,
        25_000,
        "then the long poll resumes: {polls:?}"
    );
    let history = dev.rpc(json!({"cmd": "status_history"})).await;
    let statuses: Vec<&str> = history["statuses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        statuses
            .first()
            .is_some_and(|s| s.starts_with("reconnecting(attempt 1)"))
            && statuses.last().is_some_and(|s| s.starts_with("paired")),
        "{statuses:?}"
    );
    eprintln!(
        "relay reachable -> paired: {} ms (includes the backoff of the failure before)",
        to_paired.as_millis()
    );
    dev.quit().await;
    proxy.stop();
    room.relay.abort();
}

/// Moving to the background cancels the long poll and sends nothing more, so iOS dropping the
/// sockets counts no failures; returning probes the relay at once and fetches the patch queued
/// meanwhile, without the tunnel ever showing "reconnecting".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_parks_the_tunnel_and_the_return_probes_at_once() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mut room = new_room(ACK_TIMEOUT).await;
    let proxy = FaultProxy::spawn(&room.payload.relay_url).await;
    let dirs = DeviceDirs::new();
    let mut dev = launch_paired_via(&dirs, &mut room, &proxy).await;
    proxy.wait_for_long_poll().await;
    dev.rpc(json!({"cmd": "status_history"})).await;
    let before = dev.rpc(json!({"cmd": "link_state"})).await;

    let bg = dev.rpc(json!({"cmd": "app_background"})).await;
    assert!(bg["status"].as_str().unwrap().starts_with("paired"), "{bg}");
    // The gate refuses new requests at once, so no poll is sent from here until the return.
    let parked_at = proxy.polls().len();
    proxy.set_mode(PROXY_DOWN);

    let resume = async {
        assert_eq!(
            proxy.polls().len(),
            parked_at,
            "no poll while in the background: {:?}",
            proxy.polls()
        );
        proxy.set_mode(PROXY_PASS);
        let started = std::time::Instant::now();
        let fg = dev.rpc(json!({"cmd": "app_foreground"})).await;
        assert_eq!(fg["action"], "resumed", "{fg}");
        started
    };
    let ping = json!({"cmd": "ping"});
    let (ack, started) = tokio::join!(push_json(&mut room, &ping), resume);
    assert!(ack.unwrap().ok);
    let to_ack = started.elapsed();

    let polls = proxy.polls();
    assert_eq!(
        polls[parked_at].wait_ms, 0,
        "the first poll after the return probes: {polls:?}"
    );
    assert_eq!(polls[parked_at].status, Some(200), "{polls:?}");
    let history = dev.rpc(json!({"cmd": "status_history"})).await;
    assert!(
        history["statuses"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s.as_str().unwrap().starts_with("paired")),
        "never reconnecting or failed: {history}"
    );
    // The return renewed the session, so the probe went out on a new connection rather than
    // one a carrier NAT may have dropped while the app was away.
    let after = dev.rpc(json!({"cmd": "link_state"})).await;
    assert_eq!(
        after["generation"].as_u64().unwrap(),
        before["generation"].as_u64().unwrap() + 1,
        "before {before}, after {after}"
    );
    assert_eq!(
        after["renewals"].as_array().unwrap().last().unwrap(),
        "foreground"
    );
    // A second `didBecomeActive` right after the return leaves the running loop alone.
    let again = dev.rpc(json!({"cmd": "app_foreground"})).await;
    assert_eq!(again["action"], "alreadyActive", "{again}");
    let still = dev.rpc(json!({"cmd": "link_state"})).await;
    assert_eq!(
        still["generation"], after["generation"],
        "no renewal without a return"
    );
    eprintln!(
        "return to foreground -> patch receipt: {} ms",
        to_ack.as_millis()
    );
    dev.quit().await;
    proxy.stop();
    room.relay.abort();
}

/// A room the relay dropped (404 `edge_room_gone`) fails the tunnel for good: later returns to
/// the foreground neither poll nor pair again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn returns_to_the_foreground_do_not_retry_a_room_the_relay_dropped() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mut room = new_room(ACK_TIMEOUT).await;
    let proxy = FaultProxy::spawn(&room.payload.relay_url).await;
    let dirs = DeviceDirs::new();
    let mut dev = launch_paired_via(&dirs, &mut room, &proxy).await;
    proxy.wait_for_long_poll().await;

    proxy.set_mode(PROXY_GONE);
    dev.rpc(json!({"cmd": "app_background"})).await;
    let fg = dev.rpc(json!({"cmd": "app_foreground"})).await;
    assert_eq!(fg["action"], "resumed", "{fg}");
    let st = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "failed"}))
        .await;
    assert!(
        st["status"].as_str().unwrap().contains("edge_room_gone"),
        "{st}"
    );
    let polls_after_failure = proxy.polls().len();
    assert_eq!(proxy.polls()[polls_after_failure - 1].status, Some(404));

    for _ in 0..2 {
        dev.rpc(json!({"cmd": "app_background"})).await;
        let fg2 = dev.rpc(json!({"cmd": "app_foreground"})).await;
        assert_eq!(fg2["action"], "permanentFailure", "{fg2}");
        assert_eq!(
            fg2["pair_attempts"], fg["pair_attempts"],
            "no new pairing: {fg2}"
        );
        assert!(
            fg2["status"].as_str().unwrap().starts_with("failed"),
            "{fg2}"
        );
    }
    assert_eq!(
        proxy.polls().len(),
        polls_after_failure,
        "no poll after the failure"
    );
    dev.quit().await;
    proxy.stop();
    room.relay.abort();
}

// ---- In-app "Pair with Mac" (hot_agent_pair_code.swift) ----

const CLAIM_ID: &str = "pcl_5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

/// The pure decisions behind the pairing sheet, table-driven through the real Swift code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_with_mac_decisions_match_the_contract() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;

    // Code normalization: six ASCII digits; spaces and hyphens are dropped, anything else fails.
    let inputs = [
        ("482913", Some("482913")),
        ("482 913", Some("482913")),
        ("482-913", Some("482913")),
        (" 48 29 13\n", Some("482913")),
        ("482\u{2013}913", Some("482913")),
        ("48291", None),
        ("4829134", None),
        ("48a913", None),
        ("", None),
        ("\u{FF14}\u{FF18}\u{FF12}\u{FF19}\u{FF11}\u{FF13}", None),
    ];
    let r = dev
        .rpc(json!({"cmd": "pair_code_normalize", "inputs": inputs.iter().map(|(i, _)| *i).collect::<Vec<_>>()}))
        .await;
    for (idx, (input, want)) in inputs.iter().enumerate() {
        assert_eq!(
            r["normalized"][idx],
            json!(want),
            "normalize({input:?}): {r}"
        );
    }
    let r = dev
        .rpc(json!({"cmd": "pair_code_normalize", "inputs": ["48 29-13", "4829134", "abc12"]}))
        .await;
    assert_eq!(r["field"], json!(["482913", "482913", "12"]), "{r}");

    // Exchange responses, with the bodies the relay sends (see the locked contract: error
    // bodies carry `error`). Each row: case, kind, a field to compare, words the message holds.
    let long_link = format!("xcloom://edge-pair?relay={}", "a".repeat(2100));
    type Row<'a> = (Value, &'a str, Option<(&'a str, Value)>, &'a [&'a str]);
    let rows: Vec<Row> = vec![
        (
            json!({"status": 200, "body": r#"{"ok":true,"pair_url":"xcloom://edge-pair?relay=x"}"#}),
            "pair_url",
            Some(("pair_url", json!("xcloom://edge-pair?relay=x"))),
            &[],
        ),
        (
            json!({"status": 200, "body": r#"{"ok":true,"pair_url":"https://evil.example/"}"#}),
            "invalid_response",
            None,
            &["Scan the QR code"],
        ),
        (
            json!({"status": 200, "body": r#"{"ok":false,"pair_url":"xcloom://edge-pair?relay=x"}"#}),
            "invalid_response",
            None,
            &[],
        ),
        (
            json!({"status": 200, "body": "not json"}),
            "invalid_response",
            None,
            &[],
        ),
        (
            json!({"status": 200, "body": json!({"ok": true, "pair_url": long_link}).to_string()}),
            "invalid_response",
            None,
            &[],
        ),
        (
            json!({"status": 401, "body": r#"{"ok":false,"error":"invalid_pair_code","remaining_attempts":4}"#}),
            "wrong_code",
            Some(("remaining", json!(4))),
            &["4 attempts left"],
        ),
        (
            json!({"status": 401, "body": r#"{"ok":false,"error":"invalid_pair_code","remaining_attempts":1}"#}),
            "wrong_code",
            Some(("remaining", json!(1))),
            &["1 attempt left"],
        ),
        (
            json!({"status": 401, "body": "{}"}),
            "wrong_code",
            Some(("remaining", Value::Null)),
            &["Wrong code"],
        ),
        (
            json!({"status": 410, "body": r#"{"ok":false,"error":"pair_code_locked"}"#}),
            "gone",
            Some(("locked", json!(true))),
            &["Too many wrong codes", "xcloom preview --live"],
        ),
        (
            json!({"status": 410, "body": r#"{"ok":false,"error":"pair_code_expired"}"#}),
            "gone",
            Some(("locked", json!(false))),
            &[
                "expired or was already used",
                "xcloom preview --live",
                "Scan QR Code",
            ],
        ),
        (
            json!({"status": 410, "body": r#"{"ok":false,"error":"pair_code_consumed"}"#}),
            "gone",
            Some(("locked", json!(false))),
            &["expired or was already used", "Scan QR Code"],
        ),
        (
            json!({"status": 410, "body": r#"{"ok":false,"error":"pair_code_not_found"}"#}),
            "gone",
            Some(("locked", json!(false))),
            &["Scan QR Code"],
        ),
        (
            json!({"status": 400, "body": r#"{"ok":false,"error":"invalid_pair_code_format"}"#}),
            "bad_request",
            Some(("error", json!("invalid_pair_code_format"))),
            &["6 digits"],
        ),
        (
            json!({"status": 400, "body": r#"{"ok":false,"error":"invalid_json"}"#}),
            "bad_request",
            Some(("error", json!("invalid_json"))),
            &[],
        ),
        (
            json!({"status": 503, "body": ""}),
            "unexpected",
            Some(("status", json!(503))),
            &["HTTP 503"],
        ),
        // Redirects are not followed, so a 3xx is what the app sees.
        (
            json!({"status": 302, "body": ""}),
            "unexpected",
            Some(("status", json!(302))),
            &[],
        ),
        (
            json!({"network_code": -1001}),
            "network",
            Some(("reason", json!("timed out"))),
            &["timed out"],
        ),
        (
            json!({"network_code": -1004}),
            "network",
            Some(("reason", json!("connection refused"))),
            &[],
        ),
        (
            json!({"network_code": -1003}),
            "network",
            Some(("reason", json!("relay host not found"))),
            &[],
        ),
        (
            json!({"network_code": -1200}),
            "network",
            Some(("reason", json!("secure connection failed"))),
            &[],
        ),
    ];
    let cases: Vec<Value> = rows.iter().map(|(c, ..)| c.clone()).collect();
    let r = dev
        .rpc(json!({"cmd": "pair_code_classify", "cases": cases}))
        .await;
    for (idx, (case, kind, field, words)) in rows.iter().enumerate() {
        let got = &r["results"][idx];
        assert_eq!(got["kind"], *kind, "{case} -> {got}");
        if let Some((key, want)) = field {
            assert_eq!(&got[*key], want, "{case} -> {got}");
        }
        let message = got["message"].as_str().unwrap();
        for word in *words {
            assert!(
                message.contains(word),
                "{case}: `{word}` missing from {message:?}"
            );
        }
    }

    // Host key: decoded bytes compared; standard and URL-safe base64 of one key are the same key.
    let a = TunnelKeyPair::generate();
    let b = TunnelKeyPair::generate();
    let a_b64 = a.public_key_x963_b64();
    let a_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(a.public_key_x963());
    let mut flipped = a.public_key_x963();
    flipped[64] ^= 1;
    let flipped = base64::engine::general_purpose::STANDARD.encode(flipped);
    let cases = json!([
        {"link": a_b64, "pinned": a_b64, "source": "relay_code"},
        {"link": a_b64, "pinned": a_url, "source": "relay_code"},
        {"link": a_b64, "pinned": a_b64, "source": "qr_code"},
        {"link": a_b64, "pinned": b.public_key_x963_b64(), "source": "relay_code"},
        {"link": a_b64, "pinned": flipped, "source": "relay_code"},
        {"link": a_b64, "pinned": b.public_key_x963_b64(), "source": "qr_code"},
        {"link": a_b64, "source": "relay_code"},
        {"link": a_b64, "pinned": "   ", "source": "relay_code"},
        {"link": a_b64, "pinned": "!!not base64!!", "source": "qr_code"},
        {"pinned": a_b64, "source": "relay_code"},
    ]);
    let r = dev
        .rpc(json!({"cmd": "host_key_decision", "cases": cases}))
        .await;
    let d = &r["decisions"];
    let got: Vec<&str> = d
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["decision"].as_str().unwrap())
        .collect();
    assert_eq!(
        got,
        [
            "direct", "direct", "direct", "refuse", "refuse", "confirm", "confirm", "confirm",
            "refuse", "refuse"
        ],
        "{r}"
    );
    assert!(d[3]["reason"].as_str().unwrap().contains("different Mac"));
    assert!(d[8]["reason"].as_str().unwrap().contains("unreadable"));

    // Link policy: https deep-link rules, with loopback http only behind a loopback exchange.
    let a_pub = Some(a_b64.as_str());
    let loopback = edge_link("http://127.0.0.1:9", a_pub, STRONG_SECRET);
    let cases = json!([
        {"url": https_link(a_pub, STRONG_SECRET)},
        {"url": https_link(a_pub, STRONG_SECRET), "exchange_relay": "http://127.0.0.1:9"},
        {"url": loopback},
        {"url": loopback, "exchange_relay": "http://127.0.0.1:9"},
        {"url": loopback, "exchange_relay": "https://relay.example.test"},
        {"url": edge_link("http://192.168.1.5:8787", a_pub, STRONG_SECRET), "exchange_relay": "http://127.0.0.1:9"},
        {"url": edge_link("http://127.0.0.1:9", a_pub, "pin42"), "exchange_relay": "http://127.0.0.1:9"},
        {"url": edge_link("http://127.0.0.1:9", None, STRONG_SECRET), "exchange_relay": "http://127.0.0.1:9"},
        {"url": https_link(a_pub, STRONG_SECRET).replace("edge-pair", "pair")},
        {"url": "https://relay.example.test/pair"},
        {"url": https_link(a_pub, STRONG_SECRET).replace("&secret=", "&nosecret=")},
    ]);
    let r = dev
        .rpc(json!({"cmd": "pair_link_policy", "cases": cases}))
        .await;
    let res = &r["results"];
    let oks: Vec<bool> = res
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["ok"].as_bool().unwrap())
        .collect();
    assert_eq!(
        oks,
        [true, true, false, true, false, false, false, false, false, false, false],
        "{r}"
    );
    assert_eq!(res[0]["room"], "rm_other");
    for (idx, why) in [
        (2, "https"),
        (4, "https"),
        (5, "https"),
        (6, "too weak"),
        (7, "host_pub"),
        (8, "edge-pair"),
        (9, "edge-pair"),
        (10, "missing"),
    ] {
        assert!(
            res[idx]["problem"].as_str().unwrap_or("").contains(why),
            "case {idx} expected `{why}`: {}",
            res[idx]
        );
    }

    // Camera permission.
    let r = dev
        .rpc(json!({"cmd": "camera_decision", "cases": [
            {"access": "authorized", "has_usage": true},
            {"access": "not_determined", "has_usage": true},
            {"access": "denied", "has_usage": true},
            {"access": "restricted", "has_usage": true},
            {"access": "authorized", "has_usage": false},
            {"access": "not_determined", "has_usage": false},
        ]}))
        .await;
    let res = &r["results"];
    let got: Vec<&str> = res
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["decision"].as_str().unwrap())
        .collect();
    assert_eq!(
        got,
        [
            "scan",
            "ask",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable"
        ],
        "{r}"
    );
    assert!(res[2]["message"].as_str().unwrap().contains("Settings"));
    assert!(res[3]["message"].as_str().unwrap().contains("restricted"));
    for idx in [4, 5] {
        assert!(res[idx]["message"]
            .as_str()
            .unwrap()
            .contains("NSCameraUsageDescription"));
    }

    // Exchange endpoint from the baked settings, and the launch environment standing in for
    // Info.plist.
    let r = dev
        .rpc(json!({
            "cmd": "pair_settings",
            "env": {
                "XCLOOM_PAIR_RELAY_URL": "https://relay.example.test/",
                "XCLOOM_PAIR_CLAIM_ID": CLAIM_ID,
                "XCLOOM_HOST_PUBKEY": a_b64,
            },
            "cases": [
                {"relay": "https://relay.example.test", "claim": CLAIM_ID},
                {"relay": "https://relay.example.test/base/", "claim": CLAIM_ID},
                {"relay": "http://127.0.0.1:8787", "claim": CLAIM_ID},
                {"relay": "http://relay.example.test", "claim": CLAIM_ID},
                {"relay": "https://relay.example.test?x=1", "claim": CLAIM_ID},
                {"relay": "https://relay.example.test", "claim": CLAIM_ID.to_uppercase().replace("PCL_", "pcl_")},
                {"relay": "https://relay.example.test", "claim": &CLAIM_ID[..27]},
                {"relay": "https://relay.example.test", "claim": format!("pcl_{}", "ab".repeat(32))},
                {"relay": "https://relay.example.test", "claim": format!("pcl_{}a", "ab".repeat(32))},
                {"relay": "https://relay.example.test", "claim": "pcl_../../../v1/edge/rooms/xxxxxxxx"},
                {"relay": "https://relay.example.test"},
                {"claim": CLAIM_ID},
            ],
        }))
        .await;
    let ep = |base: &str| format!("{base}/v1/edge/pair-codes/{CLAIM_ID}/exchange");
    let legacy: Vec<Value> = r["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["legacy"].clone())
        .collect();
    assert_eq!(
        legacy,
        [
            json!(ep("https://relay.example.test")),
            json!(ep("https://relay.example.test/base")),
            json!(ep("http://127.0.0.1:8787")),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!(format!(
                "https://relay.example.test/v1/edge/pair-codes/pcl_{}/exchange",
                "ab".repeat(32)
            )),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null
        ],
        "{r}"
    );
    // No host key in these cases, so the run's claim is the only endpoint.
    for c in r["cases"].as_array().unwrap() {
        assert!(c["host_pair_slot"].is_null(), "{c}");
        assert_eq!(c["has_code_slot"], json!(!c["legacy"].is_null()), "{c}");
    }
    // The launch environment: the host slot first, then the run's claim.
    let a_slot = xcloom_core::edge_tunnel::derive_host_pair_slot_b64(&a_b64).unwrap();
    let slot_ep = |base: &str| format!("{base}/v1/edge/pair-codes/{a_slot}/exchange");
    assert_eq!(
        r["resolved_endpoints"],
        json!([
            slot_ep("https://relay.example.test"),
            ep("https://relay.example.test")
        ])
    );
    assert_eq!(r["resolved_host_pair_slot"], a_slot.as_str());
    assert_eq!(r["resolved_host_pub"], a_b64.as_str());

    // Host slot endpoints: a key alone is enough; a bad key or relay gives none.
    let a_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(a.public_key_x963());
    let r = dev
        .rpc(json!({
            "cmd": "pair_settings",
            "cases": [
                {"relay": "https://relay.example.test", "host_pub": a_b64},
                {"relay": "https://relay.example.test", "host_pub": a_url, "claim": CLAIM_ID},
                {"relay": "https://relay.example.test", "host_pub": "BA"},
                {"relay": "http://relay.example.test", "host_pub": a_b64, "claim": CLAIM_ID},
                {"host_pub": a_b64},
            ],
        }))
        .await;
    let cases = r["cases"].as_array().unwrap();
    assert_eq!(
        cases[0]["endpoints"],
        json!([slot_ep("https://relay.example.test")]),
        "{r}"
    );
    assert_eq!(cases[0]["has_code_slot"], true);
    assert_eq!(
        cases[1]["endpoints"],
        json!([
            slot_ep("https://relay.example.test"),
            ep("https://relay.example.test")
        ]),
        "a URL-safe key names the same slot: {r}"
    );
    assert_eq!(cases[2]["endpoints"], json!([]), "{r}");
    assert_eq!(cases[2]["has_code_slot"], false);
    assert_eq!(cases[3]["endpoints"], json!([]), "{r}");
    assert_eq!(cases[4]["endpoints"], json!([]), "{r}");

    // Only "nothing registered here" moves on to the run's own claim.
    let r = dev
        .rpc(json!({"cmd": "pair_code_route", "cases": [
            {"status": 410, "body": r#"{"ok":false,"error":"pair_code_not_found","detail":"no pairing code for this claim"}"#},
            {"status": 410, "body": r#"{"ok":false,"error":"pair_code_not_found"}"#},
            {"status": 410, "body": r#"{"ok":false,"error":"pair_code_consumed"}"#},
            {"status": 410, "body": r#"{"ok":false,"error":"pair_code_locked"}"#},
            {"status": 410, "body": r#"{"ok":false,"error":"pair_code_expired"}"#},
            {"status": 401, "body": r#"{"ok":false,"error":"invalid_pair_code","remaining_attempts":4}"#},
            {"status": 404, "body": r#"{"ok":false,"error":"pair_code_not_found"}"#},
            {"status": 400, "body": r#"{"ok":false,"error":"invalid_pair_code_format"}"#},
            {"status": 410, "body": "<html>gone</html>"},
            {"status": 200, "body": r#"{"ok":true,"pair_url":"xcloom://edge-pair?x"}"#},
        ]}))
        .await;
    assert_eq!(
        r["tries_next"],
        json!([true, true, false, false, false, false, false, false, false, false]),
        "{r}"
    );
    dev.quit().await;
}

/// A QR link pairs at once only when its host key is the one baked into the build; any other
/// key, or none baked, goes to the fingerprint confirmation; a non-https QR link is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scanned_pairing_links_follow_the_baked_host_key() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;
    let mac = TunnelKeyPair::generate();
    let other = TunnelKeyPair::generate();
    let link = https_link(Some(&mac.public_key_x963_b64()), STRONG_SECRET);

    let r = dev
        .rpc(
            json!({"cmd": "accept_link", "url": link, "source": "qr_code",
                    "pinned": other.public_key_x963_b64()}),
        )
        .await;
    assert_eq!(r["acceptance"], "awaiting_confirmation", "{r}");
    assert_eq!(
        r["pending"]["fingerprint"],
        expected_fingerprint(&mac.public_key_x963())
    );
    assert!(
        r["stored_room"].is_null(),
        "nothing saved before approval: {r}"
    );
    dev.rpc(json!({"cmd": "decline"})).await;

    let r = dev
        .rpc(json!({"cmd": "accept_link", "url": link, "source": "qr_code"}))
        .await;
    assert_eq!(r["acceptance"], "awaiting_confirmation", "{r}");
    dev.rpc(json!({"cmd": "decline"})).await;

    let r = dev
        .rpc(json!({"cmd": "accept_link",
                    "url": edge_link("http://127.0.0.1:9", Some(&mac.public_key_x963_b64()), STRONG_SECRET),
                    "source": "qr_code", "pinned": mac.public_key_x963_b64()}))
        .await;
    assert_eq!(r["acceptance"], "refused", "{r}");
    assert!(r["reason"].as_str().unwrap().contains("https"), "{r}");
    assert!(r["pending"].is_null() && r["stored_room"].is_null(), "{r}");

    let n = dev.rpc(json!({"cmd": "notifications"})).await;
    assert_eq!(n["pairing_requested"], 2, "{n}");

    let r = dev
        .rpc(
            json!({"cmd": "accept_link", "url": link, "source": "qr_code",
                    "pinned": mac.public_key_x963_b64()}),
        )
        .await;
    assert_eq!(r["acceptance"], "connecting", "{r}");
    assert_eq!(r["relay_host"], "relay.example.test");
    assert!(r["pending"].is_null(), "{r}");
    assert_eq!(r["stored_room"], "rm_other", "approved and saved: {r}");
    let n = dev.rpc(json!({"cmd": "notifications"})).await;
    assert_eq!(
        n["pairing_requested"], 2,
        "a direct connect asks nothing: {n}"
    );
    dev.quit().await;
}

async fn register_pair_code(room: &Room, claim_id: &str, code: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}/v1/edge/pair-codes", room.port))
        .bearer_auth(&room.create_token)
        .json(&json!({
            "claim_id": claim_id,
            "code": code,
            "pair_url": room.payload.pair_url,
            "ttl_secs": 600,
        }))
        .send()
        .await
        .expect("register pair code at the local relay")
}

/// End to end against the real local relay: the agent exchanges a 6-digit code for the room's
/// pairing link and, with the Mac's key baked in, pairs without a prompt; a wrong code, a spent
/// code, five wrong codes, a missing baked key and another Mac's key each end where the
/// contract says. Every `preview --live` run registers a new claim, so each step uses its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_code_exchange_at_the_local_relay_pairs_with_the_baked_mac() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut room = new_room(ACK_TIMEOUT).await;
    let relay = format!("http://127.0.0.1:{}", room.port);
    let host_pub = room.payload.host_pubkey_x963_b64.clone();
    let host_raw = base64::engine::general_purpose::STANDARD
        .decode(&host_pub)
        .unwrap();
    let claim = |n: u8| format!("pcl_{}", hex::encode([n; 16]));
    let env = |claim_id: &str, pinned: &str| {
        json!({
            "XCLOOM_PAIR_RELAY_URL": relay,
            "XCLOOM_PAIR_CLAIM_ID": claim_id,
            "XCLOOM_HOST_PUBKEY": pinned,
        })
    };
    let exchange = |claim_id: &str, code: &str, pinned: &str| json!({"cmd": "pair_code_exchange", "code": code, "env": env(claim_id, pinned)});
    for (n, code) in [(1, "482913"), (2, "135790"), (3, "246801"), (4, "975310")] {
        let reg = register_pair_code(&room, &claim(n), code).await;
        assert_eq!(reg.status().as_u16(), 201, "{:?}", reg.text().await);
    }
    let again = register_pair_code(&room, &claim(1), "111111").await;
    assert_eq!(again.status().as_u16(), 409, "a live claim is not replaced");

    let mut dev = Device::launch(&dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;

    // Wrong code: 401 with the attempts left; nothing offered or saved.
    let r = dev.rpc(exchange(&claim(1), "000 000", &host_pub)).await;
    assert_eq!(r["kind"], "wrong_code", "{r}");
    assert_eq!(r["remaining"], 4, "{r}");
    assert!(r["pending"].is_null() && r["stored_room"].is_null(), "{r}");

    // No key baked into the build: the link waits for the fingerprint confirmation.
    let r = dev.rpc(exchange(&claim(1), "482913", "")).await;
    assert_eq!(r["kind"], "pair_url", "{r}");
    assert_eq!(r["acceptance"], "awaiting_confirmation", "{r}");
    assert_eq!(r["pending"]["fingerprint"], expected_fingerprint(&host_raw));
    assert!(r["stored_room"].is_null(), "{r}");
    dev.rpc(json!({"cmd": "decline"})).await;

    // The code is single use; the message also points at Scan QR Code.
    let r = dev.rpc(exchange(&claim(1), "482913", &host_pub)).await;
    assert_eq!(r["kind"], "gone", "{r}");
    assert_eq!(r["locked"], false, "{r}");
    let message = r["message"].as_str().unwrap();
    assert!(
        message.contains("xcloom preview --live") && message.contains("Scan QR Code"),
        "{r}"
    );

    // A claim the relay never saw (an app from an earlier run) answers the same way.
    let r = dev.rpc(exchange(&claim(9), "482913", &host_pub)).await;
    assert_eq!(r["kind"], "gone", "{r}");
    assert_eq!(r["locked"], false, "{r}");

    // Five wrong codes lock the claim.
    for remaining in [4, 3, 2, 1] {
        let r = dev.rpc(exchange(&claim(4), "000000", &host_pub)).await;
        assert_eq!(r["remaining"], remaining, "{r}");
    }
    let r = dev.rpc(exchange(&claim(4), "000000", &host_pub)).await;
    assert_eq!(
        (r["kind"].as_str(), r["locked"].as_bool()),
        (Some("gone"), Some(true)),
        "{r}"
    );
    assert!(
        r["message"]
            .as_str()
            .unwrap()
            .contains("Too many wrong codes"),
        "{r}"
    );
    let r = dev.rpc(exchange(&claim(4), "975310", &host_pub)).await;
    assert_eq!(r["locked"], true, "the right code no longer works: {r}");

    // A build that pins another Mac refuses the link.
    let other = TunnelKeyPair::generate().public_key_x963_b64();
    let r = dev.rpc(exchange(&claim(2), "135 790", &other)).await;
    assert_eq!(r["acceptance"], "refused", "{r}");
    assert!(
        r["reason"].as_str().unwrap().contains("different Mac"),
        "{r}"
    );
    assert!(r["pending"].is_null() && r["stored_room"].is_null(), "{r}");
    assert_eq!(r["status"], "idle", "{r}");

    // The Mac's own key: the agent saves the link and pairs with the room.
    let (r, paired) = tokio::join!(
        async {
            let r = dev.rpc(exchange(&claim(3), "246-801", &host_pub)).await;
            let st = dev
                .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
                .await;
            (r, st)
        },
        room.host.wait_for_pair(Duration::from_secs(10))
    );
    assert_eq!(r.0["acceptance"], "connecting", "{}", r.0);
    assert_eq!(r.0["relay_host"], "127.0.0.1");
    assert_eq!(r.0["stored_room"], room.payload.room_id.as_str());
    assert_eq!(r.1["paired"], true, "{}", r.1);
    paired.expect("the host sees the device that exchanged the code");
    assert!(
        push_json(&mut room, &json!({"cmd": "ping"}))
            .await
            .unwrap()
            .ok
    );
    let r = dev.rpc(exchange(&claim(3), "246801", &host_pub)).await;
    assert_eq!(r["kind"], "gone", "{r}");

    dev.quit().await;
    room.relay.abort();
}

/// The host slot the Swift runtime derives from `XCLoomHostPubkey` is the one `xcloom-core` (and
/// the Cloudflare Worker) derive: the shared vectors in both base64 spellings, plus fresh keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_pair_slot_ids_match_the_shared_vectors() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../xcloom-edge-relay/protocol/host-pair-slot-vectors.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut keys = Vec::new();
    let mut want = Vec::new();
    for row in vectors["keys"].as_array().unwrap() {
        for spelling in ["host_pub_b64", "host_pub_b64url"] {
            keys.push(row[spelling].clone());
            want.push(row["slot"].clone());
        }
    }
    assert_eq!(keys.len(), 6, "three vector keys in two spellings");
    for _ in 0..4 {
        let k = TunnelKeyPair::generate();
        keys.push(json!(k.public_key_x963_b64()));
        want.push(json!(xcloom_core::edge_tunnel::derive_host_pair_slot(
            &k.public_key_x963()
        )));
    }
    let mut not_a_point = TunnelKeyPair::generate().public_key_x963();
    not_a_point[64] ^= 1;
    keys.extend([
        json!(base64::engine::general_purpose::STANDARD.encode(not_a_point)),
        json!("BA"),
        json!(""),
        Value::Null,
    ]);
    want.extend([Value::Null, Value::Null, Value::Null, Value::Null]);
    let slot = want[0].as_str().unwrap().to_string();
    let r = dev
        .rpc(json!({"cmd": "host_pair_slot_ids", "keys": keys, "ids": [
            slot,
            &slot[..slot.len() - 1],
            format!("{slot}0"),
            slot.replace("pclh_", "pcl_"),
            slot.to_uppercase().replace("PCLH_", "pclh_"),
        ]}))
        .await;
    assert_eq!(r["slots"], Value::Array(want), "{r}");
    let upper_differs = slot.to_uppercase().replace("PCLH_", "pclh_") != slot;
    assert_eq!(
        r["valid"],
        json!([true, false, false, false, !upper_differs]),
        "{r}"
    );
    dev.quit().await;
}

/// Register a code in the host slot of `host` at the local relay, signed by `host`.
async fn register_host_pair_slot(
    room: &Room,
    host: &TunnelKeyPair,
    code: &str,
) -> reqwest::Response {
    let slot = host.host_pair_slot();
    let sig = host.sign_host_pair_slot(&slot, code, &room.payload.pair_url);
    reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}/v1/edge/pair-codes", room.port))
        .bearer_auth(&room.create_token)
        .json(&json!({
            "claim_id": slot,
            "code": code,
            "pair_url": room.payload.pair_url,
            "ttl_secs": 600,
            "host_sig": sig,
        }))
        .send()
        .await
        .expect("register the host slot at the local relay")
}

/// Exchange a code directly at the local relay (what the app's fallback would have spent).
async fn relay_exchange(room: &Room, claim: &str, code: &str) -> Value {
    let resp = reqwest::Client::new()
        .post(format!(
            "http://127.0.0.1:{}/v1/edge/pair-codes/{claim}/exchange",
            room.port
        ))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let mut body: Value = resp.json().await.unwrap();
    body["status"] = json!(status);
    body
}

/// An app installed by an earlier run knows only a spent `pcl_` claim and the Mac's key. The
/// newest run's code, registered in the Mac's host slot, pairs it through the real local relay.
/// The run's own claim is tried only while the host slot holds nothing; a wrong, used or locked
/// host slot code never spends an attempt there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_pair_slot_code_pairs_an_app_from_an_earlier_run_at_the_local_relay() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mac = TunnelKeyPair::generate();
    let host_pub = mac.public_key_x963_b64();
    let slot = mac.host_pair_slot();
    let claim = |n: u8| format!("pcl_{}", hex::encode([n; 16]));
    let exchange_at = |port: u16, claim_id: &str, code: &str| {
        json!({"cmd": "pair_code_exchange", "code": code, "env": {
            "XCLOOM_PAIR_RELAY_URL": format!("http://127.0.0.1:{port}"),
            "XCLOOM_PAIR_CLAIM_ID": claim_id,
            "XCLOOM_HOST_PUBKEY": host_pub,
        }})
    };

    // An older CLI registered only the run's claim: the host slot holds nothing, so the app
    // falls back, and a wrong code is counted once, at the run's claim.
    let mut first = new_room_with_key(ACK_TIMEOUT, mac.clone()).await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;
    assert_eq!(
        register_pair_code(&first, &claim(1), "135790")
            .await
            .status(),
        201
    );
    let r = dev.rpc(exchange_at(first.port, &claim(1), "000000")).await;
    assert_eq!(
        (r["kind"].as_str(), r["remaining"].as_i64()),
        (Some("wrong_code"), Some(4)),
        "{r}"
    );
    let (r, paired) = tokio::join!(
        async {
            let r = dev.rpc(exchange_at(first.port, &claim(1), "135790")).await;
            let st = dev
                .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
                .await;
            (r, st)
        },
        first.host.wait_for_pair(Duration::from_secs(10))
    );
    assert_eq!(
        r.0["kind"], "pair_url",
        "fallback to the run's claim: {}",
        r.0
    );
    assert_eq!(r.0["acceptance"], "connecting", "{}", r.0);
    assert_eq!(r.1["paired"], true, "{}", r.1);
    paired.expect("paired through the run's claim");
    dev.quit().await;
    first.relay.abort();

    // A later run of the same Mac fills the host slot. The app from the earlier run still
    // carries claim(1), which this relay never saw; the code reaches it through the host slot.
    let mut room = new_room_with_key(ACK_TIMEOUT, mac.clone()).await;
    let port = room.port;
    let exchange = |claim_id: &str, code: &str| exchange_at(port, claim_id, code);
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    dev.rpc(json!({"cmd": "agent_start", "env": {}})).await;
    assert_eq!(
        register_pair_code(&room, &claim(2), "246801")
            .await
            .status(),
        201
    );
    assert_eq!(
        register_host_pair_slot(&room, &mac, "246801")
            .await
            .status(),
        201
    );

    // Wrong code at the host slot: final; the run's claim keeps all five attempts.
    let r = dev.rpc(exchange(&claim(2), "000000")).await;
    assert_eq!(
        (r["kind"].as_str(), r["remaining"].as_i64()),
        (Some("wrong_code"), Some(4)),
        "{r}"
    );
    assert_eq!(
        relay_exchange(&room, &claim(2), "000001").await["remaining_attempts"],
        4
    );

    // Right code from the old app (its claim is spent): paired through the host slot.
    let (r, paired) = tokio::join!(
        async {
            let r = dev.rpc(exchange(&claim(1), "246-801")).await;
            let st = dev
                .rpc(json!({"cmd": "agent_wait_status", "want": "paired"}))
                .await;
            (r, st)
        },
        room.host.wait_for_pair(Duration::from_secs(10))
    );
    assert_eq!(r.0["kind"], "pair_url", "{}", r.0);
    assert_eq!(r.0["acceptance"], "connecting", "{}", r.0);
    assert_eq!(r.0["stored_room"], room.payload.room_id.as_str());
    assert_eq!(r.1["paired"], true, "{}", r.1);
    paired.expect("the host sees the device that used the host slot code");

    // Used at the host slot: final, the same code is not spent again at the run's claim.
    let r = dev.rpc(exchange(&claim(2), "246801")).await;
    assert_eq!(
        (r["kind"].as_str(), r["locked"].as_bool()),
        (Some("gone"), Some(false)),
        "{r}"
    );
    assert_eq!(
        relay_exchange(&room, &claim(2), "246801").await["status"],
        200,
        "claim(2) untouched"
    );

    // Locked host slot: final too; the next run replaces it and its code works at once.
    assert_eq!(
        register_host_pair_slot(&room, &mac, "975310")
            .await
            .status(),
        201
    );
    for _ in 0..5 {
        dev.rpc(exchange(&claim(1), "000000")).await;
    }
    let r = dev.rpc(exchange(&claim(1), "975310")).await;
    assert_eq!(
        (r["kind"].as_str(), r["locked"].as_bool()),
        (Some("gone"), Some(true)),
        "{r}"
    );
    assert_eq!(
        register_host_pair_slot(&room, &mac, "864200")
            .await
            .status(),
        201
    );
    let r = dev.rpc(exchange(&claim(1), "000000")).await;
    assert_eq!(r["remaining"], 4, "a replaced slot starts over: {r}");
    let r = dev.rpc(exchange(&claim(1), "864200")).await;
    assert_eq!(r["kind"], "pair_url", "{r}");
    assert_eq!(
        relay_exchange(&room, &slot, "864200").await["error"],
        "pair_code_consumed"
    );

    dev.quit().await;
    room.relay.abort();
}

// ---- Relay link: estimate, leased sessions, lost connections, path changes ----------------

/// The link estimate (RFC 6298), request kinds, session pool, inline retry, path tracker and
/// HTTP/3 marking, table-driven through the real Swift code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_estimate_pool_retry_and_path_rules_hold() {
    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let mut dev = Device::launch(&dirs).await;
    let steps = |r: &Value| r["steps"].as_array().unwrap().clone();
    let answers = |s: f64, n: usize| (0..n).map(|_| json!({"answer": s})).collect::<Vec<_>>();

    // Before any sample: 5 s probe, 25 s long poll + 10 s.
    let r = dev
        .rpc(json!({"cmd": "link_estimate", "events": [{"timeout": 1}, {"timeout": 1}]}))
        .await;
    let st = steps(&r);
    assert_eq!(
        st[0]["probe"], 6.0,
        "a timeout before a sample doubles toward the cap: {r}"
    );
    assert!(st[0]["rto"].is_null());
    assert_eq!(st[1]["long_poll_25s"], 35.0);

    // Fast link (30 ms): RTO at the 0.75 s floor, probe 2.25 s (<= 3 s); long poll + 2.25 s.
    let mut events = answers(0.03, 12);
    // Karn: each timeout doubles the RTO; the probe is capped at 6 s.
    events.extend([
        json!({"timeout": 1}),
        json!({"timeout": 1}),
        json!({"timeout": 1}),
    ]);
    // A new sample ends the backoff; a path change forgets everything.
    events.extend([json!({"answer": 0.03}), json!({"path": 1})]);
    let r = dev
        .rpc(json!({"cmd": "link_estimate", "events": events}))
        .await;
    let st = steps(&r);
    let fast = &st[11];
    assert_eq!(fast["rto"], 0.75, "{fast}");
    assert_eq!(fast["probe"], 2.25, "{fast}");
    assert_eq!(fast["long_poll_25s"], 27.25, "{fast}");
    assert_eq!(
        (st[12]["rto"].as_f64(), st[12]["probe"].as_f64()),
        (Some(1.5), Some(4.5))
    );
    assert_eq!(
        (st[13]["rto"].as_f64(), st[13]["probe"].as_f64()),
        (Some(3.0), Some(6.0))
    );
    assert_eq!(
        (st[14]["rto"].as_f64(), st[14]["probe"].as_f64()),
        (Some(6.0), Some(6.0))
    );
    assert_eq!(
        st[15]["probe"], 2.25,
        "a sample ends the backoff: {}",
        st[15]
    );
    assert!(
        st[16]["srtt"].is_null() && st[16]["rto"].is_null(),
        "{}",
        st[16]
    );
    assert_eq!(st[16]["probe"], 5.0);

    // Slow, jittery link around 800 ms (550 / 1050 ms): the probe widens to 5-6 s.
    let events: Vec<Value> = (0..24)
        .map(|i| json!({"answer": if i % 2 == 0 { 0.55 } else { 1.05 }}))
        .collect();
    let r = dev
        .rpc(json!({"cmd": "link_estimate", "events": events}))
        .await;
    let slow = steps(&r).last().unwrap().clone();
    let srtt = slow["srtt"].as_f64().unwrap();
    let probe = slow["probe"].as_f64().unwrap();
    eprintln!(
        "slow link: srtt {srtt:.3} s, rto {}, probe {probe:.2} s",
        slow["rto"]
    );
    assert!((0.7..0.9).contains(&srtt), "{slow}");
    assert!((5.0..=6.0).contains(&probe), "{slow}");

    // Only probes and ordinary requests are samples; a long poll's wait never is.
    let r = dev
        .rpc(json!({"cmd": "request_kinds", "wait_ms": [0, 25000]}))
        .await;
    assert_eq!(r["polls"][0]["feeds"], true, "{r}");
    assert_eq!(r["polls"][1]["feeds"], false, "{r}");
    assert_eq!(r["polls"][0]["timeout"], 5.0);
    assert_eq!(r["polls"][1]["timeout"], 35.0);
    assert_eq!(r["ordinary_feeds"], true);
    assert!(
        r["ordinary_timeout"].is_null(),
        "ordinary requests keep the session's: {r}"
    );

    // Session pool.
    let r = dev.rpc(json!({"cmd": "session_pool"})).await;
    let held = &r["held"];
    assert_eq!(held["generations"], json!([0, 0, 1]), "{r}");
    assert_eq!(
        held["after_renew"],
        json!([]),
        "no invalidation while leased: {r}"
    );
    assert_eq!(held["after_first_release"], json!([]), "{r}");
    assert_eq!(held["after_last_release"], json!(["finish"]), "{r}");
    assert_eq!(r["idle"]["first_log"], json!(["finish"]), "{r}");
    assert_eq!(
        r["idle"]["sessions_made"], 2,
        "renewals alone make no session: {r}"
    );
    assert_eq!(r["idle"]["generation"], 2);
    assert_eq!(r["idle"]["lease_generation"], 2);
    assert_eq!(r["idle"]["renewals"], json!(["idle", "again"]));
    let c = &r["concurrent"];
    assert_eq!(c["conditional_renewed"], 1, "{c}");
    assert_eq!(c["after_conditional"], 1, "{c}");
    assert_eq!(c["after_unconditional"], 9, "{c}");
    assert_eq!(c["sessions_made"], 1, "{c}");
    assert_eq!(
        c["first_log"],
        json!(["finish"]),
        "finished once, after its lease: {c}"
    );
    assert_eq!(r["answered"], json!([false, true, false]), "{r}");
    assert_eq!(r["close"]["while_held"], json!(["cancel_tasks"]), "{r}");
    assert_eq!(
        r["close"]["after_release"],
        json!(["cancel_tasks", "cancel"]),
        "{r}"
    );
    assert_eq!(r["close"]["lease_after_close"], "none");
    assert_eq!(r["close"]["renew_after_close"], false);

    // Inline retry: once, only for a lost connection that had answered before.
    let r = dev
        .rpc(json!({"cmd": "inline_retry", "scenarios": [
            {"codes": [-1005, 0], "answered": true},
            {"codes": [-1005, -1005, 0], "answered": true},
            {"codes": [-1005, 0], "answered": false},
            {"codes": [-1001, 0], "answered": true},
            {"codes": [0], "answered": true},
        ]}))
        .await;
    assert_eq!(
        r["results"],
        json!([
            {"attempts": 2, "ok": true},
            {"attempts": 2, "ok": false, "code": -1005},
            {"attempts": 1, "ok": false, "code": -1005},
            {"attempts": 1, "ok": false, "code": -1001},
            {"attempts": 1, "ok": true},
        ]),
        "{r}"
    );

    // Path tracker: the first update is the baseline; new interfaces or a path that comes
    // back are changes.
    let up = |ifs: &[&str]| json!({"satisfied": true, "interfaces": ifs});
    let r = dev
        .rpc(json!({"cmd": "path_tracker", "updates": [
            up(&["wifi:en0"]),
            up(&["wifi:en0"]),
            up(&["cellular:pdp_ip0", "wifi:en0"]),
            {"satisfied": false, "interfaces": []},
            up(&["cellular:pdp_ip0"]),
            up(&["cellular:pdp_ip0"]),
            up(&["wifi:en0"]),
        ]}))
        .await;
    assert_eq!(
        r["changes"],
        json!([false, false, true, false, true, false, true]),
        "{r}"
    );

    // HTTP/3 is asked for on https relays only.
    let r = dev
        .rpc(json!({"cmd": "request_h3", "urls": [
            "https://relay.example.test/v1/edge/rooms/x/device-poll",
            "http://127.0.0.1:9/v1/edge/rooms/x/device-poll",
            "HTTPS://Relay.Example.test/",
        ]}))
        .await;
    assert_eq!(r["h3"], json!([true, false, true]), "{r}");
    dev.quit().await;
}

const TCP_PASS: u8 = 0;
/// Close the connection of the next request sent on a connection that already answered one.
const TCP_DROP_NEXT_REUSED: u8 = 1;

/// Raw TCP layer in front of the HTTP proxy, to play a NAT or relay that closed an idle
/// connection the client still thinks is open.
struct TcpFront {
    base: String,
    mode: std::sync::atomic::AtomicU8,
    connections: std::sync::atomic::AtomicUsize,
    drops: std::sync::atomic::AtomicUsize,
    changed: tokio::sync::Notify,
    server: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl TcpFront {
    async fn spawn(upstream_base: &str) -> std::sync::Arc<Self> {
        let upstream: std::net::SocketAddr =
            upstream_base.trim_start_matches("http://").parse().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = std::sync::Arc::new(Self {
            base: format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port()),
            mode: std::sync::atomic::AtomicU8::new(TCP_PASS),
            connections: std::sync::atomic::AtomicUsize::new(0),
            drops: std::sync::atomic::AtomicUsize::new(0),
            changed: tokio::sync::Notify::new(),
            server: std::sync::Mutex::new(None),
        });
        let f = front.clone();
        let server = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                f.connections
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(tcp_front_pipe(client, upstream, f.clone()));
            }
        });
        *front.server.lock().unwrap() = Some(server);
        front
    }

    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, std::sync::atomic::Ordering::SeqCst);
    }

    fn drops(&self) -> usize {
        self.drops.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn wait_for_drop(&self) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.drops() > 0 {
                return;
            }
            tokio::time::timeout(Duration::from_secs(15), notified)
                .await
                .expect("timed out waiting for a dropped reused connection");
        }
    }

    fn stop(&self) {
        if let Some(server) = self.server.lock().unwrap().take() {
            server.abort();
        }
    }
}

async fn tcp_front_pipe(
    mut client: tokio::net::TcpStream,
    upstream: std::net::SocketAddr,
    front: std::sync::Arc<TcpFront>,
) {
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt;
    let Ok(mut up) = tokio::net::TcpStream::connect(upstream).await else {
        return;
    };
    let mut answered = false;
    let mut from_client = vec![0u8; 64 * 1024];
    let mut from_up = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            r = client.read(&mut from_client) => {
                let n = match r { Ok(0) | Err(_) => return, Ok(n) => n };
                if answered
                    && front
                        .mode
                        .compare_exchange(TCP_DROP_NEXT_REUSED, TCP_PASS, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    // Close without forwarding: the request was sent on a dead connection.
                    front.drops.fetch_add(1, Ordering::SeqCst);
                    front.changed.notify_waiters();
                    return;
                }
                if up.write_all(&from_client[..n]).await.is_err() {
                    return;
                }
            }
            r = up.read(&mut from_up) => {
                let n = match r { Ok(0) | Err(_) => return, Ok(n) => n };
                answered = true;
                if client.write_all(&from_up[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A request sent on a reused connection that the other side already closed fails with
/// `NSURLErrorNetworkConnectionLost`; the client renews its session and sends it again once at
/// once, so the tunnel never shows `reconnecting`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reused_connection_is_retried_once_on_a_new_session() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mut room = new_room(ACK_TIMEOUT).await;
    let proxy = FaultProxy::spawn(&room.payload.relay_url).await;
    let front = TcpFront::spawn(&proxy.base).await;
    let dirs = DeviceDirs::new();
    let mut dev = launch_paired_at(&dirs, &mut room, &front.base).await;
    proxy.wait_for_long_poll().await;
    dev.rpc(json!({"cmd": "status_history"})).await;
    let before = dev.rpc(json!({"cmd": "link_state"})).await;

    // The ping answers the long poll; the device's next request goes out on that connection,
    // which the front closes.
    front.set_mode(TCP_DROP_NEXT_REUSED);
    let ack = push_json(&mut room, &json!({"cmd": "ping"}))
        .await
        .expect("the request on the lost connection is sent again and answered");
    assert!(ack.ok);
    front.wait_for_drop().await;
    let polls_after_drop = proxy.polls().len();
    proxy
        .wait_for("a long poll after the retry", |p| {
            p.len() > polls_after_drop
                && p.iter().skip(polls_after_drop).any(|r| r.wait_ms == 25_000)
        })
        .await;
    let ack2 = push_json(&mut room, &json!({"cmd": "ping"})).await.unwrap();
    assert!(ack2.ok);

    let after = dev.rpc(json!({"cmd": "link_state"})).await;
    let history = dev.rpc(json!({"cmd": "status_history"})).await;
    eprintln!(
        "dropped {} reused connection(s); {} TCP connections; before {before}; after {after}; statuses {history}",
        front.drops(),
        front.connections.load(std::sync::atomic::Ordering::SeqCst)
    );
    assert_eq!(front.drops(), 1);
    assert!(
        after["renewals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "connection lost"),
        "the lost connection renews the session: {after}"
    );
    assert!(
        history["statuses"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s.as_str().unwrap().starts_with("paired")),
        "never reconnecting: {history}"
    );
    dev.quit().await;
    front.stop();
    proxy.stop();
    room.relay.abort();
}

/// A network path change while the poll loop waits in backoff renews the connections and
/// probes at once instead of finishing the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_change_during_backoff_probes_at_once() {
    let _ = driver_binary();
    let _serial = serial().await;
    let mut room = new_room(ACK_TIMEOUT).await;
    let proxy = FaultProxy::spawn(&room.payload.relay_url).await;
    let dirs = DeviceDirs::new();
    let mut dev = launch_paired_via(&dirs, &mut room, &proxy).await;
    proxy.wait_for_long_poll().await;

    // Make the relay unreachable, and get the loop off its long poll through a background and
    // return; then let the failures grow the backoff to 4 s (attempt 4).
    proxy.set_mode(PROXY_DOWN);
    dev.rpc(json!({"cmd": "app_background"})).await;
    dev.rpc(json!({"cmd": "app_foreground"})).await;
    let st = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "reconnecting", "attempt": 4, "timeout_secs": 20}))
        .await;
    assert!(
        st["status"]
            .as_str()
            .unwrap()
            .starts_with("reconnecting(attempt 4)"),
        "{st}"
    );
    let before = dev.rpc(json!({"cmd": "link_state"})).await;
    proxy.set_mode(PROXY_PASS);

    let started = std::time::Instant::now();
    let a = dev
        .rpc(json!({"cmd": "path_update", "satisfied": true, "interfaces": ["wifi:en0"]}))
        .await;
    let b = dev
        .rpc(json!({"cmd": "path_update", "satisfied": true, "interfaces": ["cellular:pdp_ip0"]}))
        .await;
    assert!(a["changed"] == true || b["changed"] == true, "{a} {b}");
    let paired = dev
        .rpc(json!({"cmd": "agent_wait_status", "want": "paired", "timeout_secs": 10}))
        .await;
    let elapsed = started.elapsed();
    let after = dev.rpc(json!({"cmd": "link_state"})).await;
    eprintln!(
        "path change during a 4 s backoff -> paired: {} ms; before {before}; after {after}",
        elapsed.as_millis()
    );
    assert_eq!(paired["paired"], true, "{paired}");
    assert!(
        elapsed < Duration::from_millis(1500),
        "the loop must probe at once, took {elapsed:?}"
    );
    assert!(
        after["generation"].as_u64().unwrap() > before["generation"].as_u64().unwrap(),
        "{before} {after}"
    );
    assert!(
        after["renewals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "path changed"),
        "{after}"
    );
    assert!(
        after["srtt"].is_null() || after["srtt"].as_f64().unwrap() < 0.2,
        "{after}"
    );
    dev.quit().await;
    proxy.stop();
    room.relay.abort();
}

/// Real Rust host <-> real compiled Swift kernel patch-chain contract:
/// 1. On pair, Swift sends an unsolicited `hello` (`ack_seq == 0`) with its real Mach-O `LC_UUID`
///    and `applied_gen == 0`.
/// 2. Rust seals `PatchChainMeta` into `TunnelPayloadMeta`; Swift refuses out-of-order links
///    (`parent_gen != applied_gen`) and wrong `baseline_uuid` with `kind: "state_sync"` without
///    mutating `applied_gen`.
/// 3. Rust seals valid sequential links `[1, 2]` with real macOS `.dylib`s; Swift loads and
///    persists both and reports `applied_gen == 1` then `applied_gen == 2`.
/// 4. After process exit and cold relaunch in the same container, Swift replays the persisted
///    chain `[1, 2]` and sends a fresh `hello` carrying `applied_gen == 2`, the same `install_id`,
///    and a new `process_epoch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_host_and_compiled_swift_kernel_reconcile_patch_chain_and_cold_replay() {
    use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, DeviceState, PatchChainMeta};

    let _ = driver_binary();
    let _serial = serial().await;
    let dirs = DeviceDirs::new();
    let (port, create_tok, relay) = spawn_local_edge_relay().await.unwrap();
    let host_key = TunnelKeyPair::generate();
    let mut host = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_tok.clone()))
        .with_ack_timeout(None);
    let (_, _, _, payload) = host
        .create_room_with_keypair(&format!("http://127.0.0.1:{port}"), None, host_key)
        .await
        .unwrap();
    let mut room = Room {
        host,
        payload,
        relay,
        port,
        create_token: create_tok,
    };

    let dev = launch_paired(&dirs, &mut room).await;

    // 1. Unsolicited `hello` on pair (`ack_seq == 0`, valid DeviceState with driver's LC_UUID).
    let (_, hello_bytes) = room
        .host
        .poll_next_device_payload(Duration::from_secs(10))
        .await
        .expect("compiled Swift kernel must send hello after pairing");
    let hello_json: Value = serde_json::from_slice(&hello_bytes).unwrap();
    assert_eq!(hello_json["kind"], "hello", "{hello_json}");
    assert_eq!(
        hello_json["ack_seq"].as_u64().unwrap_or(0),
        0,
        "{hello_json}"
    );
    let hello_state = DeviceState::from_json(&hello_json["device_state"]).unwrap();
    assert_eq!(hello_state.applied_gen, 0, "{hello_state:?}");
    assert!(!hello_state.foreign_patches, "{hello_state:?}");
    let baseline = hello_state.baseline_uuid.clone();
    let first_install_id = hello_state.install_id.clone();
    let first_epoch = hello_state.process_epoch.clone();

    let dylib1 = marker_dylib("chain1");
    let dylib2 = marker_dylib("chain2");
    let sha1 = sha256_hex(&dylib1);
    let sha2 = sha256_hex(&dylib2);

    async fn push_chain_link(
        room: &mut Room,
        meta: PatchChainMeta,
        bytes: &[u8],
    ) -> (Value, DeviceState) {
        {
            let sess = room.host.session_mut().unwrap();
            sess.set_tx_payload_generation(Some(meta.generation));
            sess.set_tx_patch_chain(Some(meta));
        }
        let metrics = room
            .host
            .push_payload_bytes(TunnelPayloadKind::HotDylib, bytes)
            .await
            .unwrap();
        room.host.session_mut().unwrap().set_tx_patch_chain(None);
        loop {
            let (_, raw) = room
                .host
                .poll_next_device_payload(ACK_TIMEOUT)
                .await
                .unwrap();
            let v: Value = serde_json::from_slice(&raw).unwrap();
            if v["ack_seq"].as_u64() == Some(metrics.seq) {
                let st = DeviceState::from_json(&v["device_state"]).unwrap();
                return (v, st);
            }
        }
    }

    // 2a. Out-of-order link (parent_gen=1 while applied_gen=0) -> state_sync, no mutation.
    let (skip_ack, skip_state) = push_chain_link(
        &mut room,
        PatchChainMeta {
            baseline_uuid: baseline.clone(),
            generation: 2,
            parent_gen: 1,
            patch_sha256: sha2.clone(),
        },
        &dylib2,
    )
    .await;
    assert_eq!(skip_ack["ok"], true, "{skip_ack}");
    assert_eq!(skip_ack["kind"], "state_sync", "{skip_ack}");
    assert_eq!(skip_state.applied_gen, 0, "{skip_state:?}");

    // 2b. Wrong baseline_uuid -> state_sync reporting the real baseline, no mutation.
    let (wrong_base_ack, wrong_base_state) = push_chain_link(
        &mut room,
        PatchChainMeta {
            baseline_uuid: BaselineUuid::parse("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF").unwrap(),
            generation: 1,
            parent_gen: 0,
            patch_sha256: sha1.clone(),
        },
        &dylib1,
    )
    .await;
    assert_eq!(wrong_base_ack["ok"], true, "{wrong_base_ack}");
    assert_eq!(wrong_base_ack["kind"], "state_sync", "{wrong_base_ack}");
    assert_eq!(wrong_base_state.baseline_uuid, baseline);
    assert_eq!(wrong_base_state.applied_gen, 0);

    // 2c. Mismatched patch_sha256 -> fail-closed rejection (ok=false), applied_gen stays 0.
    let (bad_sha_ack, bad_sha_state) = push_chain_link(
        &mut room,
        PatchChainMeta {
            baseline_uuid: baseline.clone(),
            generation: 1,
            parent_gen: 0,
            patch_sha256: "0".repeat(64),
        },
        &dylib1,
    )
    .await;
    assert_eq!(bad_sha_ack["ok"], false, "{bad_sha_ack}");
    assert_eq!(bad_sha_state.applied_gen, 0, "{bad_sha_state:?}");

    // 3. Valid sequential links [1, 2] load and advance applied_gen 0 -> 1 -> 2.
    let (ack1, st1) = push_chain_link(
        &mut room,
        PatchChainMeta {
            baseline_uuid: baseline.clone(),
            generation: 1,
            parent_gen: 0,
            patch_sha256: sha1,
        },
        &dylib1,
    )
    .await;
    assert_eq!(ack1["ok"], true, "{ack1}");
    assert_eq!(ack1["kind"], "dylib_reloaded", "{ack1}");
    assert_eq!(st1.applied_gen, 1, "{st1:?}");

    let (ack2, st2) = push_chain_link(
        &mut room,
        PatchChainMeta {
            baseline_uuid: baseline.clone(),
            generation: 2,
            parent_gen: 1,
            patch_sha256: sha2,
        },
        &dylib2,
    )
    .await;
    assert_eq!(ack2["ok"], true, "{ack2}");
    assert_eq!(ack2["kind"], "dylib_reloaded", "{ack2}");
    assert_eq!(st2.applied_gen, 2, "{st2:?}");

    // 4. Cold restart the compiled Swift binary in the SAME container: it must replay persisted
    //    links [1, 2] and emit a fresh `hello` reporting applied_gen == 2 with a new process_epoch.
    dev.quit().await;
    let (_, _, _, payload2) = room
        .host
        .create_room(&format!("http://127.0.0.1:{}", room.port), None)
        .await
        .unwrap();
    room.payload = payload2;
    let dev2 = launch_paired(&dirs, &mut room).await;
    let (_, hello2_bytes) = room
        .host
        .poll_next_device_payload(Duration::from_secs(10))
        .await
        .expect("restarted Swift kernel must send hello after cold replay");
    let hello2_json: Value = serde_json::from_slice(&hello2_bytes).unwrap();
    assert_eq!(hello2_json["kind"], "hello", "{hello2_json}");
    let hello2_state = DeviceState::from_json(&hello2_json["device_state"]).unwrap();
    assert_eq!(hello2_state.baseline_uuid, baseline);
    assert_eq!(
        hello2_state.applied_gen, 2,
        "cold restart must replay persisted chain [1, 2]: {hello2_state:?}"
    );
    assert_eq!(hello2_state.install_id, first_install_id);
    assert_ne!(hello2_state.process_epoch, first_epoch);

    dev2.quit().await;
    room.relay.abort();
}
