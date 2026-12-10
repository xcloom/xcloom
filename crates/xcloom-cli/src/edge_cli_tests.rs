use crate::devux::tests::make_valid_appstore_app;
use crate::edge_cli::*;
use crate::ota_cli::{find_app_info_plist, format_ota_text_report};
use crate::tunnel_cli::load_saved_tunnel_room_from_paths;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{header, StatusCode};
use axum::routing::put;
use bytes::Bytes;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, OpenedTunnelEnvelope, PairEdgeRoomRequest,
    TunnelEnvelope,
};
use xcloom_core::edge_tunnel::{EdgePollResponse, TunnelKeyPair, TunnelRole, ROOM_TOKEN_HEADER};
use xcloom_edge_relay::build_local_edge_relay_router;
use xcloom_pack::ota::{OtaArtifact, OtaServeState};
use xcloom_test_support::PlistWriteNoSyncExt;

/// Bytes that pass the Mach-O header check, followed by a recognizable marker.
fn macho_like(marker: &[u8]) -> Vec<u8> {
    let mut v = vec![0xcf, 0xfa, 0xed, 0xfe];
    v.extend(std::iter::repeat_n(0u8, 28));
    v.extend_from_slice(marker);
    v
}

fn cached_test_no_redirect_http() -> Client {
    static HTTP: std::sync::OnceLock<Client> = std::sync::OnceLock::new();
    HTTP.get_or_init(|| no_redirect_http_client(Duration::from_secs(10)).unwrap())
        .clone()
}

async fn spawn_test_relay() -> (String, String, tokio::task::JoinHandle<()>) {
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

fn test_state_paths(dir: &Path) -> TunnelStatePaths {
    TunnelStatePaths {
        rooms_dir: dir.join("rooms"),
        active_file: dir.join("active.json"),
    }
}

/// `tunnel start --once` on an external test relay (no terminal output).
async fn start_room_on(
    relay_url: &str,
    create_token: &str,
    pair_secret: Option<&str>,
    paths: &TunnelStatePaths,
) -> Value {
    execute_tunnel_start_with_paths(
        &TunnelStartOptions {
            relay_url: Some(relay_url.to_string()),
            pair_secret: pair_secret.map(String::from),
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

/// The launch environment a person would hand the app: read from the private handout file,
/// because start results never carry the room token or pair secret.
fn handout_env(start: &Value) -> BTreeMap<String, String> {
    let file = start["device_env_file"].as_str().expect("device_env_file");
    fs::read_to_string(file)
        .unwrap()
        .lines()
        .filter_map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}

fn push_opts(dylib: &Path, room_id: &str, generation: u64) -> TunnelPushOptions {
    TunnelPushOptions {
        dylib_path: dylib.to_path_buf(),
        room_id: Some(room_id.to_string()),
        generation: Some(generation),
        ..Default::default()
    }
}

fn no_prompt(_: &str, _: &str) -> Option<bool> {
    None
}

#[tokio::test]
async fn tunnel_push_dylib_persists_monotonic_tx_seq_across_cli_invocations() {
    let td = tempfile::tempdir().unwrap();
    let dylib_a = td.path().join("patch_v1.dylib");
    let dylib_b = td.path().join("patch_v2.dylib");
    fs::write(
        &dylib_a,
        macho_like(b"macho-hot-patch-generation-1-payload"),
    )
    .unwrap();
    fs::write(
        &dylib_b,
        macho_like(b"macho-hot-patch-generation-2-payload"),
    )
    .unwrap();

    let (relay_url, create_token, srv) = spawn_test_relay().await;

    let generated_secret = xcloom_core::edge_tunnel::generate_pair_secret();
    let pair_secret = generated_secret.as_str();
    let paths = test_state_paths(td.path());
    let (rooms_dir, active_file) = (paths.rooms_dir.clone(), paths.active_file.clone());
    let start_val = start_room_on(&relay_url, &create_token, Some(pair_secret), &paths).await;
    let room_id = start_val["room_id"].as_str().unwrap().to_string();
    let room_token = handout_env(&start_val)["XCLOOM_ROOM_TOKEN"].clone();
    let host_pub_b64 = start_val["host_pubkey_x963_b64"].as_str().unwrap();

    // Simulate paired iOS device (`POST /v1/edge/rooms/:id/pair`)
    let dev_kp = TunnelKeyPair::generate();
    let dev_pub_b64 = dev_kp.public_key_x963_b64();
    let (host_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(host_pub_b64).unwrap();
    let pair_hmac =
        compute_pair_hmac_hex(&room_token, &room_id, &host_x963, &dev_kp.public_key_x963())
            .unwrap();
    let secret_hmac =
        compute_pair_hmac_hex(pair_secret, &room_id, &host_x963, &dev_kp.public_key_x963())
            .unwrap();
    let http = cached_test_no_redirect_http();
    let join_resp = http
        .post(format!("{relay_url}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub_b64,
            pair_hmac,
            pair_secret_hmac: Some(secret_hmac),
            pair_gate: Some(compute_relay_pair_gate_hex(pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap();
    assert!(join_resp.status().is_success());

    // Invocation 1 -> seq == 1 (this test checks nonce continuity only: explicit --no-wait-ack)
    let dev_fp =
        xcloom_core::edge_tunnel::tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    let mut first = push_opts(&dylib_a, &room_id, 1);
    first.accept_device = Some(dev_fp.clone());
    let push1 = push_dylib_with(&first, &paths, None, &no_prompt)
        .await
        .unwrap();
    assert_eq!(push1["seq"].as_u64(), Some(1));
    assert_eq!(push1["confirmed"].as_bool(), Some(false));
    assert_eq!(push1["device_fingerprint"].as_str(), Some(dev_fp.as_str()));

    // Invocation 2 (separate CLI run reading persisted room state) -> seq == 2 (NEVER 1!); the
    // approval saved by invocation 1 is reused, and the generation defaults to last + 1.
    let mut second = push_opts(&dylib_b, &room_id, 2);
    second.generation = None;
    let push2 = push_dylib_with(&second, &paths, None, &no_prompt)
        .await
        .unwrap();
    assert_eq!(push2["seq"].as_u64(), Some(2));
    assert_eq!(push2["generation"].as_u64(), Some(2));
    assert_eq!(push2["device_approval"].as_str(), Some("saved"));

    // Simulate a mid-flight network failure on Invocation 3 by pointing relay_url to a closed port:
    //Wait: wait_for_pair runs BEFORE reserving seq, whereas if failure happens during push_payload_bytes,
    // `next_tx_seq` is ALREADY advanced on disk! Verify persisted state on disk is now `next_tx_seq == 3`.
    let disk_state =
        load_saved_tunnel_room_from_paths(&rooms_dir, &active_file, Some(&room_id)).unwrap();
    assert_eq!(disk_state.session_state.next_tx_seq, 3);

    // Verify the paired device session decrypts BOTH envelopes in order (`seq = 1`, `seq = 2`) with zero nonce reuse!
    let mut dev_sess = dev_kp
        .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_id, Some(pair_secret))
        .unwrap();
    let poll: EdgePollResponse = http
        .get(format!(
            "{relay_url}/v1/edge/rooms/{room_id}/device-poll?after_seq=0&wait_ms=0"
        ))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poll.items.len(), 2);
    let env1: TunnelEnvelope = serde_json::from_value(poll.items[0].envelope.clone()).unwrap();
    let env2: TunnelEnvelope = serde_json::from_value(poll.items[1].envelope.clone()).unwrap();
    assert_eq!((env1.seq, env2.seq), (1, 2));
    assert_ne!(env1.ciphertext_b64, env2.ciphertext_b64);
    let OpenedTunnelEnvelope::Inline(dec1) = dev_sess.open_envelope(&env1).unwrap() else {
        panic!("expected Inline envelope 1");
    };
    assert_eq!(dev_sess.last_opened_generation(), Some(1));
    let OpenedTunnelEnvelope::Inline(dec2) = dev_sess.open_envelope(&env2).unwrap() else {
        panic!("expected Inline envelope 2");
    };
    assert_eq!(dev_sess.last_opened_generation(), Some(2));
    assert!(dec1
        .windows(b"macho-hot-patch-generation-1-payload".len())
        .any(|w| w == b"macho-hot-patch-generation-1-payload"));
    assert!(dec2
        .windows(b"macho-hot-patch-generation-2-payload".len())
        .any(|w| w == b"macho-hot-patch-generation-2-payload"));

    srv.abort();
}

#[tokio::test]
async fn ota_once_waits_for_final_byte_range_and_ignores_initial_range_probe() {
    let td = tempfile::tempdir().unwrap();
    let ipa_path = td.path().join("App.ipa");
    let total_len: usize = 100_000;
    let payload: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();
    fs::write(&ipa_path, &payload).unwrap();

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let serve_state = Arc::new(OtaServeState::single(
        OtaArtifact {
            token: "tok_once".into(),
            ipa_path,
            bundle_id: "com.example.app.dev".into(),
            version: "1.0".into(),
            title: "App Dev".into(),
            ..Default::default()
        },
        Some(base_url.clone()),
    ));

    let once_notify = Arc::new(Notify::new());
    let app =
        ota_router_with_once_completion(serve_state, total_len as u64, true, once_notify.clone());
    let srv_handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                once_notify.notified().await;
            })
            .await
            .unwrap();
    });

    let http = cached_test_no_redirect_http();
    let ipa_url = format!("{base_url}/ipa/tok_once/app.ipa");

    // 1. Lone tail-range probe `Range: bytes=80000-99999` (`end == total_len - 1` WITHOUT `[0..79999]`) MUST NOT shut down `--once`!
    let r_tail = http
        .get(&ipa_url)
        .header(header::RANGE, "bytes=80000-99999")
        .send()
        .await
        .unwrap();
    assert_eq!(r_tail.status(), StatusCode::PARTIAL_CONTENT);
    let b_tail = r_tail.bytes().await.unwrap();
    assert_eq!(b_tail.len(), 20_000);
    tokio::task::yield_now().await;
    assert!(
        !srv_handle.is_finished(),
        "`ota --once` must NOT shut down on lone tail-byte probe Range: bytes=80000-99999!"
    );

    // 2. Initial `itunesstored` probe `Range: bytes=0-65535` MUST NOT shut down `--once` either (gap 65536..79999 remains)!
    let r1 = http
        .get(&ipa_url)
        .header(header::RANGE, "bytes=0-65535")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::PARTIAL_CONTENT);
    let b1 = r1.bytes().await.unwrap();
    assert_eq!(b1.len(), 65_536);
    tokio::task::yield_now().await;
    assert!(
        !srv_handle.is_finished(),
        "`ota --once` must NOT shut down after partial probe Range: bytes=0-65535!"
    );

    // 3. Remaining range `Range: bytes=65536-99999` closes the gap so `[0, total_len - 1]` is 100% covered AND triggers clean shutdown!
    let r2 = http
        .get(&ipa_url)
        .header(header::RANGE, "bytes=65536-99999")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::PARTIAL_CONTENT);
    let b2 = r2.bytes().await.unwrap();
    assert_eq!(b2.len(), total_len - 65_536);
    assert_eq!(&b2[..], &payload[65_536..]);
    drop(http);

    tokio::time::timeout(Duration::from_secs(5), srv_handle)
        .await
        .expect("`ota --once` server should shut down cleanly after final byte stream finishes")
        .unwrap();
}

#[tokio::test]
async fn ota_tunnel_relay_uploads_ipa_manifest_and_install_html() {
    type RelayUploadMap = Arc<Mutex<BTreeMap<String, (String, usize)>>>;
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "RelayApp");

    let uploaded: RelayUploadMap = Arc::new(Mutex::new(BTreeMap::new()));
    let up_state = uploaded.clone();

    let mock_relay = axum::Router::new()
        .route(
            "/v1/ota/bundles/{token}/{asset}",
            put(
                |AxumState(store): AxumState<RelayUploadMap>,
                 AxumPath((token, asset)): AxumPath<(String, String)>,
                 headers: axum::http::HeaderMap,
                 body: Bytes| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    store
                        .lock()
                        .unwrap()
                        .insert(format!("{token}/{asset}"), (auth, body.len()));
                    StatusCode::OK
                },
            ),
        )
        .with_state(up_state);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay_base = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_relay).await;
    });

    let args = OtaArgs {
        target: app,
        side_by_side: true,
        bundle_id_suffix: ".dev".into(),
        badge: None,
        no_badge: true,
        tunnel: "relay".into(),
        relay_url: Some(relay_base.clone()),
        relay_token: Some("relay-upload-tok-123".into()),
        port: 0,
        p12: None,
        p12_password_env: "XCLOOM_P12_PASSWORD".into(),
        cert: None,
        key: None,
        chain: None,
        profile: None,
        extension_profile: Vec::new(),
        entitlements: "verify".into(),
        url_scheme_include: Vec::new(),
        url_scheme_exclude: Vec::new(),
        // Ad-hoc signing + loopback relay is only allowed as an explicit inspection run.
        adhoc_inspect: true,
        team_id: "TEAM123456".into(),
        once: false,
        dry_run: false,
        json: true,
    };
    let rep = execute_ota(&args, false).await.unwrap();
    assert_eq!(rep["installable"].as_bool(), Some(false));
    let cap = rep["token"].as_str().unwrap();
    assert_eq!(
        rep["install_url"].as_str(),
        Some(format!("{relay_base}/ota/{cap}/install").as_str())
    );
    assert_eq!(
        rep["manifest_url"].as_str(),
        Some(format!("{relay_base}/ota/{cap}/manifest.plist").as_str())
    );
    assert_eq!(
        rep["ipa_url"].as_str(),
        Some(format!("{relay_base}/ota/{cap}/app.ipa").as_str())
    );

    let map = uploaded.lock().unwrap();
    for asset in ["app.ipa", "manifest.plist"] {
        let (auth, len) = map
            .get(&format!("{cap}/{asset}"))
            .unwrap_or_else(|| panic!("missing uploaded relay asset {asset}"));
        assert_eq!(auth, "Bearer relay-upload-tok-123");
        assert!(*len > 32);
    }
    assert!(
        !map.contains_key(&format!("{cap}/install.html")),
        "CLI must not upload arbitrary HTML to the relay origin"
    );
    srv.abort();
}

#[test]
fn checklist_catches_spaced_ignore_cfg_attr_sleep_aliases_and_governance_tamper() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("architecture")).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("architecture/reliability-checklist.json"),
        "{\"version\":1,\"items\":[]}\n",
    )
    .unwrap();
    fs::write(repo.join("REVIEW.md"), "# Constitution\n").unwrap();
    fs::write(repo.join("scripts/verify-gate.sh"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn f() -> u32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a() {}\n}\n",
    )
    .unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let cfg_path = repo.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        let _ = fs::write(&cfg_path, cfg);
    }
    for gargs in [
        &["-c", "core.fsync=none", "add", "."][..],
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=T",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(gargs)
            .status()
            .unwrap()
            .success());
    }

    // 1. Governance tamper alone (including `.github/workflows/ci.yml`) fails closed under default env!
    fs::write(repo.join("REVIEW.md"), "# Weakened\n").unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "name: Tampered CI\n").unwrap();
    let gov_rep = evaluate_checklist(&repo, "main", false).unwrap();
    assert!(!gov_rep.passed);
    assert!(gov_rep
        .gaming_findings
        .iter()
        .any(|g| g.kind == "governance_tamper" && g.file == "REVIEW.md"));
    assert!(gov_rep
        .gaming_findings
        .iter()
        .any(|g| g.kind == "governance_tamper" && g.file == ".github/workflows/ci.yml"));
    let allowed_rep = evaluate_checklist(&repo, "main", true).unwrap();
    assert!(allowed_rep.passed);
    fs::write(repo.join("REVIEW.md"), "# Constitution\n").unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();

    // 2. Spaced `#[ ignore ]`, `#[cfg_attr(all(), ignore)]`, and aliased `sleep` inside `#[cfg(test)]` are caught!
    let spaced_ig = concat!("#[", " ignore ]");
    let cfg_ig = concat!("#[cfg_attr(unix, ", "ignore)]");
    let slp_alias = concat!("use std::thread::sl", "eep as sneaky_pause;");
    fs::write(
        repo.join("src/lib.rs"),
        format!(
            "pub fn f() -> u32 {{ 1 }}\n#[cfg(test)]\nmod tests {{\n    {slp_alias}\n    {spaced_ig}\n    #[test]\n    fn a() {{ sneaky_pause(std::time::Duration::from_millis(1)); }}\n    {cfg_ig}\n    #[test]\n    fn b() {{}}\n}}\n"
        ),
    )
    .unwrap();

    let game_rep = evaluate_checklist(&repo, "main", false).unwrap();
    assert!(!game_rep.passed);
    assert_eq!(
        game_rep
            .gaming_findings
            .iter()
            .filter(|g| g.kind == "added_ignore")
            .count(),
        2
    );
    assert!(game_rep
        .gaming_findings
        .iter()
        .any(|g| g.kind == "added_test_sleep"));
}

fn ota_args_for(target: PathBuf) -> OtaArgs {
    OtaArgs {
        target,
        side_by_side: true,
        bundle_id_suffix: ".dev".into(),
        badge: None,
        no_badge: true,
        tunnel: "local".into(),
        relay_url: None,
        relay_token: None,
        port: 0,
        p12: None,
        p12_password_env: "XCLOOM_P12_PASSWORD".into(),
        cert: None,
        key: None,
        chain: None,
        profile: None,
        extension_profile: Vec::new(),
        entitlements: "verify".into(),
        url_scheme_include: Vec::new(),
        url_scheme_exclude: Vec::new(),
        adhoc_inspect: false,
        team_id: String::new(),
        once: false,
        dry_run: true,
        json: true,
    }
}

/// Development profile (CMS-wrapped XML) listing one device and `cert_der`.
fn write_dev_profile(path: &Path, team: &str, app_id: &str, cert_der: &[u8]) {
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(app_id.into()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String(team.into()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let mut root = plist::Dictionary::new();
    root.insert(
        "Name".into(),
        plist::Value::String("CLI Fixture Dev".into()),
    );
    root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team.into())]),
    );
    root.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(
            std::time::SystemTime::now() + Duration::from_secs(30 * 86_400),
        )),
    );
    root.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String(
            "00008140-0011223344556677".into(),
        )]),
    );
    root.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(cert_der.to_vec())]),
    );
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();
    let cms = xcloom_test_support::cms_signed_data(&xml);
    fs::write(path, cms).unwrap();
}

#[tokio::test]
async fn ota_without_signing_identity_fails_instead_of_reporting_ok() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "NoIdentityApp");
    let err = execute_ota(&ota_args_for(app), false).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("ad-hoc signed build cannot be installed"),
        "{msg}"
    );
    for hint in [
        "--p12",
        "--profile",
        "--extension-profile",
        "--adhoc-inspect",
        "VPN & Device Management",
        "UDID",
    ] {
        assert!(msg.contains(hint), "missing `{hint}` in: {msg}");
    }
}

#[tokio::test]
async fn ota_app_without_bundle_identifier_fails_instead_of_using_example_id() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "NoBundleIdApp");
    let info_p = find_app_info_plist(&app).unwrap();
    let mut dict = plist::Value::from_file(&info_p)
        .unwrap()
        .into_dictionary()
        .unwrap();
    assert!(dict.remove("CFBundleIdentifier").is_some());
    plist::Value::Dictionary(dict)
        .write_xml_nosync(&info_p)
        .unwrap();
    let mut args = ota_args_for(app);
    args.adhoc_inspect = true;
    let msg = format!("{:#}", execute_ota(&args, false).await.unwrap_err());
    assert!(
        msg.contains("CFBundleIdentifier") && msg.contains("PRODUCT_BUNDLE_IDENTIFIER"),
        "{msg}"
    );
    assert!(!msg.contains("com.example"), "{msg}");
}

#[tokio::test]
async fn ota_dry_run_does_not_bind_local_port_in_local_or_cloudflare_mode() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "DryRunNoBindApp");

    // Hold an exclusive listener on 127.0.0.1 so any bind() attempt on the same port fails.
    let held_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let held_port = held_listener.local_addr().unwrap().port();
    let expected_listen = format!("127.0.0.1:{held_port}");

    // 1. Local mode dry-run must succeed without calling bind(), report null URLs, and
    // explicitly state that the port was not checked.
    let mut local_args = ota_args_for(app.clone());
    local_args.adhoc_inspect = true;
    local_args.tunnel = "local".into();
    local_args.port = held_port;
    local_args.dry_run = true;
    let local_rep = execute_ota(&local_args, false).await.unwrap();
    assert_eq!(local_rep["status"].as_str(), Some("dry_run"));
    assert_eq!(local_rep["dry_run"].as_bool(), Some(true));
    assert_eq!(local_rep["installable"].as_bool(), Some(false));
    assert_eq!(
        local_rep["planned_listen"].as_str(),
        Some(expected_listen.as_str())
    );
    assert_eq!(local_rep["port_checked"].as_bool(), Some(false));
    assert_eq!(local_rep["cloudflared_checked"].as_bool(), Some(false));
    assert_eq!(local_rep["url_assigned_at_runtime"].as_bool(), Some(true));
    assert!(local_rep["local_port"].is_null(), "{local_rep}");
    for k in [
        "install_url",
        "manifest_url",
        "ipa_url",
        "itms_services_url",
    ] {
        assert!(
            local_rep[k].is_null(),
            "{k} must be null in dry-run: {local_rep}"
        );
    }
    assert!(
        !local_rep["external_changes"].as_array().unwrap().is_empty(),
        "external_changes must describe planned actions: {local_rep}"
    );
    let local_json = serde_json::to_string(&local_rep).unwrap();
    let local_text = format_ota_text_report(&local_rep);
    for s in [&local_json, &local_text] {
        assert!(!s.contains("dry-run.trycloudflare.com"), "{s}");
        assert!(!s.contains("127.0.0.1:0"), "{s}");
    }
    assert!(
        local_text.contains("unavailable (assigned at runtime)"),
        "{local_text}"
    );

    // 2. Cloudflare tunnel mode dry-run must also succeed without binding or spawning
    // cloudflared, report null URLs, and state port_checked=false & cloudflared_checked=false.
    let mut cf_args = ota_args_for(app);
    cf_args.adhoc_inspect = true;
    cf_args.tunnel = "cloudflare".into();
    cf_args.port = held_port;
    cf_args.dry_run = true;
    let cf_rep = execute_ota(&cf_args, false).await.unwrap();
    assert_eq!(cf_rep["status"].as_str(), Some("dry_run"));
    assert_eq!(cf_rep["dry_run"].as_bool(), Some(true));
    assert_eq!(cf_rep["installable"].as_bool(), Some(false));
    assert_eq!(
        cf_rep["planned_listen"].as_str(),
        Some(expected_listen.as_str())
    );
    assert_eq!(cf_rep["port_checked"].as_bool(), Some(false));
    assert_eq!(cf_rep["cloudflared_checked"].as_bool(), Some(false));
    assert_eq!(cf_rep["url_assigned_at_runtime"].as_bool(), Some(true));
    assert!(cf_rep["local_port"].is_null(), "{cf_rep}");
    for k in [
        "install_url",
        "manifest_url",
        "ipa_url",
        "itms_services_url",
    ] {
        assert!(
            cf_rep[k].is_null(),
            "{k} must be null in cloudflare dry-run: {cf_rep}"
        );
    }
    let cf_json = serde_json::to_string(&cf_rep).unwrap();
    let cf_text = format_ota_text_report(&cf_rep);
    for s in [&cf_json, &cf_text] {
        assert!(!s.contains("dry-run.trycloudflare.com"), "{s}");
        assert!(!s.contains("127.0.0.1:0"), "{s}");
    }
    assert!(
        cf_text.contains("unavailable (assigned at runtime)"),
        "{cf_text}"
    );

    drop(held_listener);
}

#[tokio::test]
async fn ota_dry_run_never_fabricates_port_zero_or_trycloudflare_or_installable_true() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "HonestDryRunApp");

    // 06-4: Local dry-run with default `--port 0` must NEVER emit `127.0.0.1:0`.
    let mut local_zero = ota_args_for(app.clone());
    local_zero.adhoc_inspect = true;
    local_zero.tunnel = "local".into();
    local_zero.port = 0;
    local_zero.dry_run = true;
    let rep0 = execute_ota(&local_zero, false).await.unwrap();
    assert_eq!(rep0["status"].as_str(), Some("dry_run"));
    assert_eq!(rep0["planned_listen"].as_str(), Some("127.0.0.1:ephemeral"));
    assert_eq!(rep0["port_checked"].as_bool(), Some(false));
    assert_eq!(rep0["installable"].as_bool(), Some(false));
    assert!(rep0["local_port"].is_null());
    let rep0_json = serde_json::to_string(&rep0).unwrap();
    let rep0_text = format_ota_text_report(&rep0);
    assert!(!rep0_json.contains("127.0.0.1:0"), "{rep0_json}");
    assert!(!rep0_text.contains("127.0.0.1:0"), "{rep0_text}");

    // 06-3 & 06-5: Signed dev-profile app under `--tunnel cloudflare --dry-run` (even with
    // `--relay-url` supplied and WITHOUT `--adhoc-inspect`) must NEVER fabricate a
    // trycloudflare URL, must ignore `--relay-url`, and must NEVER emit `installable: true`.
    let key = CodeSignPrivateKey::generate_p256();
    let cert =
        build_self_signed_x509_cert_der(&key, "Apple Development: CLI Fixture", "US").unwrap();
    let cert_p = td.path().join("dev.cer");
    let key_p = td.path().join("dev.key");
    fs::write(&cert_p, &cert).unwrap();
    fs::write(&key_p, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_p = td.path().join("dev.mobileprovision");
    write_dev_profile(
        &prof_p,
        "TEAM778899",
        "TEAM778899.com.example.valid.dev",
        &cert,
    );

    let mut cf_signed = ota_args_for(app);
    cf_signed.cert = Some(cert_p);
    cf_signed.key = Some(key_p);
    cf_signed.profile = Some(prof_p);
    cf_signed.team_id = "TEAM778899".into();
    cf_signed.tunnel = "cloudflare".into();
    cf_signed.relay_url = Some("https://should-be-ignored.invalid".into());
    cf_signed.port = 0;
    cf_signed.adhoc_inspect = false;
    cf_signed.dry_run = true;
    let rep_cf = execute_ota(&cf_signed, false).await.unwrap();
    assert_eq!(rep_cf["status"].as_str(), Some("dry_run"));
    assert_eq!(rep_cf["dry_run"].as_bool(), Some(true));
    assert_eq!(
        rep_cf["installability"]["installable"].as_bool(),
        Some(true)
    );
    assert_eq!(
        rep_cf["installable"].as_bool(),
        Some(false),
        "installable must be false when URLs are unavailable in dry-run: {rep_cf}"
    );
    assert_eq!(
        rep_cf["planned_listen"].as_str(),
        Some("127.0.0.1:ephemeral")
    );
    assert_eq!(rep_cf["port_checked"].as_bool(), Some(false));
    assert_eq!(rep_cf["cloudflared_checked"].as_bool(), Some(false));
    assert_eq!(rep_cf["url_assigned_at_runtime"].as_bool(), Some(true));
    for k in [
        "install_url",
        "manifest_url",
        "ipa_url",
        "itms_services_url",
        "local_port",
    ] {
        assert!(
            rep_cf[k].is_null(),
            "{k} must be null in cloudflare dry-run: {rep_cf}"
        );
    }
    let cf_json = serde_json::to_string(&rep_cf).unwrap();
    let cf_text = format_ota_text_report(&rep_cf);
    for s in [&cf_json, &cf_text] {
        assert!(!s.contains("dry-run.trycloudflare.com"), "{s}");
        assert!(!s.contains("should-be-ignored.invalid"), "{s}");
        assert!(!s.contains("127.0.0.1:0"), "{s}");
    }
}

#[tokio::test]
async fn ota_relay_dry_run_emits_null_urls_and_installable_false_even_for_signed_app() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "RelayDryRunSignedApp");
    let key = CodeSignPrivateKey::generate_p256();
    let cert =
        build_self_signed_x509_cert_der(&key, "Apple Development: CLI Fixture", "US").unwrap();
    let cert_p = td.path().join("dev.cer");
    let key_p = td.path().join("dev.key");
    fs::write(&cert_p, &cert).unwrap();
    fs::write(&key_p, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_p = td.path().join("dev.mobileprovision");
    write_dev_profile(
        &prof_p,
        "TEAM778899",
        "TEAM778899.com.example.valid.dev",
        &cert,
    );

    let mut args = ota_args_for(app);
    args.cert = Some(cert_p);
    args.key = Some(key_p);
    args.profile = Some(prof_p);
    args.team_id = "TEAM778899".into();
    args.tunnel = "relay".into();
    args.relay_url = Some("https://relay.example.com".into());
    args.adhoc_inspect = false;
    args.dry_run = true;

    let rep = execute_ota(&args, false).await.unwrap();
    assert_eq!(rep["status"].as_str(), Some("dry_run"));
    assert_eq!(rep["dry_run"].as_bool(), Some(true));
    assert_eq!(rep["tunnel"].as_str(), Some("relay"));
    assert_eq!(rep["relay_uploaded"].as_bool(), Some(false));
    assert_eq!(rep["installability"]["installable"].as_bool(), Some(true));
    assert_eq!(
        rep["installable"].as_bool(),
        Some(false),
        "relay dry-run must never report installable=true when nothing was uploaded: {rep}"
    );
    assert_eq!(
        rep["url_assigned_at_runtime"].as_bool(),
        Some(true),
        "relay dry-run must mark URLs as runtime-assigned: {rep}"
    );
    assert_eq!(
        rep["planned_relay_base_url"].as_str(),
        Some("https://relay.example.com"),
        "relay dry-run must expose planned_relay_base_url: {rep}"
    );
    for k in [
        "install_url",
        "manifest_url",
        "ipa_url",
        "itms_services_url",
        "local_port",
        "token",
    ] {
        assert!(rep[k].is_null(), "{k} must be null in relay dry-run: {rep}");
    }
    let changes = rep["external_changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .filter_map(Value::as_str)
            .any(|c| c.contains("https://relay.example.com")),
        "external_changes must record planned relay upload: {rep}"
    );

    let json_str = serde_json::to_string(&rep).unwrap();
    let text = format_ota_text_report(&rep);
    for s in [&json_str, &text] {
        assert!(
            !s.contains("/ota/ota_"),
            "must not fabricate live relay token URLs in dry-run: {s}"
        );
        assert!(
            !s.contains("itms-services://?action=download-manifest"),
            "must not fabricate live itms-services URL in dry-run: {s}"
        );
    }
    assert!(text.contains("unavailable (assigned at runtime)"), "{text}");
    assert!(text.contains("https://relay.example.com"), "{text}");
}

#[tokio::test]
async fn ota_adhoc_inspect_reports_not_installable_with_reasons() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "InspectApp");
    let mut args = ota_args_for(app);
    args.adhoc_inspect = true;
    let rep = execute_ota(&args, false).await.unwrap();
    assert_eq!(rep["installable"].as_bool(), Some(false));
    let warnings: Vec<&str> = rep["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        warnings.iter().any(|w| w.contains("ad-hoc")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("loopback") || w.contains("HTTPS")),
        "{warnings:?}"
    );
    assert_eq!(rep["installability"]["installable"].as_bool(), Some(false));
}

#[tokio::test]
async fn ota_installable_build_needs_device_reachable_https_and_passes_the_gate() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "InstallableApp");
    let key = CodeSignPrivateKey::generate_p256();
    let cert =
        build_self_signed_x509_cert_der(&key, "Apple Development: CLI Fixture", "US").unwrap();
    let cert_p = td.path().join("dev.cer");
    let key_p = td.path().join("dev.key");
    fs::write(&cert_p, &cert).unwrap();
    fs::write(&key_p, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_p = td.path().join("dev.mobileprovision");
    write_dev_profile(
        &prof_p,
        "TEAM778899",
        "TEAM778899.com.example.valid.dev",
        &cert,
    );

    let mut args = ota_args_for(app);
    args.cert = Some(cert_p);
    args.key = Some(key_p);
    args.profile = Some(prof_p);
    args.team_id = "TEAM778899".into();

    // Loopback HTTP (`--tunnel local`) cannot serve an itms-services install.
    let err = execute_ota(&args, false).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("HTTPS") && msg.contains("--tunnel cloudflare"),
        "{msg}"
    );

    // A device-reachable HTTPS relay (dry run: nothing is uploaded) passes the signing and
    // HTTPS URL gates, while reporting `installable: false` and null URLs because nothing was uploaded.
    args.tunnel = "relay".into();
    args.relay_url = Some("https://ota.example.com".into());
    let rep = execute_ota(&args, false).await.unwrap();
    assert_eq!(rep["status"].as_str(), Some("dry_run"));
    assert_eq!(rep["relay_uploaded"].as_bool(), Some(false));
    assert_eq!(
        rep["installability"]["installable"].as_bool(),
        Some(true),
        "{rep:#}"
    );
    assert_eq!(rep["installable"].as_bool(), Some(false), "{rep:#}");
    assert_eq!(rep["url_assigned_at_runtime"].as_bool(), Some(true));
    assert_eq!(
        rep["planned_relay_base_url"].as_str(),
        Some("https://ota.example.com")
    );
    assert_eq!(rep["bundle_id"].as_str(), Some("com.example.valid.dev"));
    assert_eq!(
        rep["installability"]["bundles"][0]["profile_kind"].as_str(),
        Some("development")
    );
    for k in [
        "install_url",
        "manifest_url",
        "ipa_url",
        "itms_services_url",
        "token",
    ] {
        assert!(rep[k].is_null(), "{k} must be null in relay dry-run: {rep}");
    }
}

#[tokio::test]
async fn mcp_ota_and_mcp_tunnel_start_stop_return_immediately_and_serve_live() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "McpLiveApp");
    let http = cached_test_no_redirect_http();

    // 1. `run_mcp_ota` (`dry_run: false`, local HTTP) returns immediately while keeping HTTP 206 OTA live!
    let ota_raw = tokio::time::timeout(
        Duration::from_secs(5),
        run_mcp_ota(&json!({
            "target": app.to_str().unwrap(),
            "side_by_side": true,
            "no_badge": true,
            "tunnel": "local",
            "adhoc_inspect": true,
            "dry_run": false
        })),
    )
    .await
    .expect("run_mcp_ota must not block on ctrl_c")
    .expect("run_mcp_ota ok");
    let ota_json: Value = serde_json::from_str(&ota_raw).unwrap();
    let manifest_url = ota_json["manifest_url"].as_str().unwrap().to_string();
    let ipa_url = ota_json["ipa_url"].as_str().unwrap().to_string();
    let ota_token = ota_json["token"].as_str().unwrap().to_string();
    assert_eq!(
        ota_json["bundle_id"].as_str(),
        Some("com.example.valid.dev")
    );

    let man_resp = http
        .get(&manifest_url)
        .send()
        .await
        .expect("GET manifest.plist");
    assert_eq!(man_resp.status(), StatusCode::OK);
    let range_resp = http
        .get(&ipa_url)
        .header(header::RANGE, "bytes=0-15")
        .send()
        .await
        .expect("GET Range 0-15 app.ipa");
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);

    // Stopping `xcloom_ota` shuts down the background listener deterministically.
    let stop_ota_raw = run_mcp_ota(&json!({
        "action": "stop",
        "token": ota_token
    }))
    .await
    .expect("stop mcp ota");
    let stop_ota_json: Value = serde_json::from_str(&stop_ota_raw).unwrap();
    assert_eq!(stop_ota_json["stopped"].as_u64(), Some(1));
    assert!(http.get(&manifest_url).send().await.is_err());

    // 2. `run_mcp_tunnel` (`action: "start"`) returns immediately while keeping the local E2EE hub live!
    let state_dir = td.path().join("mcp-tunnel-state");
    let tun_raw = tokio::time::timeout(
        Duration::from_secs(5),
        run_mcp_tunnel(&json!({
            "action": "start",
            "state_dir": state_dir.to_str().unwrap()
        })),
    )
    .await
    .expect("run_mcp_tunnel start must not block on ctrl_c")
    .expect("run_mcp_tunnel start ok");
    let tun_json: Value = serde_json::from_str(&tun_raw).unwrap();
    let relay_url = tun_json["relay_url"].as_str().unwrap().to_string();
    let room_id = tun_json["room_id"].as_str().unwrap().to_string();
    // The room token and pair secret stay in the private handout files, never in the result.
    let env = handout_env(&tun_json);
    for secret_key in ["XCLOOM_ROOM_TOKEN", "XCLOOM_PAIR_SECRET"] {
        let secret = &env[secret_key];
        assert!(secret.len() >= 16, "{secret_key} handed out");
        assert!(
            !tun_raw.contains(secret.as_str()),
            "{secret_key} leaked into MCP JSON"
        );
    }
    assert!(tun_json.get("room_token").is_none() && tun_json.get("pair_secret").is_none());
    assert_eq!(tun_json["device_reachable"].as_bool(), Some(false));

    let status_raw = run_mcp_tunnel(&json!({
        "action": "status",
        "relay_url": relay_url,
        "room_id": room_id,
        "state_dir": state_dir.to_str().unwrap()
    }))
    .await
    .expect("run_mcp_tunnel status while live");
    let status_json: Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status_json["ok"].as_bool(), Some(true));
    assert!(!status_raw.contains(env["XCLOOM_ROOM_TOKEN"].as_str()));

    let stop_tun_raw = run_mcp_tunnel(&json!({
        "action": "stop",
        "room_id": room_id
    }))
    .await
    .expect("run_mcp_tunnel stop");
    let stop_tun_json: Value = serde_json::from_str(&stop_tun_raw).unwrap();
    assert_eq!(stop_tun_json["stopped"].as_u64(), Some(1));
    assert!(
        http.get(format!("{relay_url}/v1/edge/health"))
            .send()
            .await
            .is_err(),
        "expected stopped MCP tunnel hub socket to be closed"
    );
}

/// S5: `tunnel push-dylib` reports success only with the device's load receipt. Text bytes are
/// refused outright; a paired device that never answers turns into an error that still leaves
/// the reserved nonce persisted; a genuine receipt yields the device's real numbers.
#[tokio::test]
async fn tunnel_push_dylib_requires_device_receipt_unless_no_wait_ack() {
    let td = tempfile::tempdir().unwrap();
    let paths = test_state_paths(td.path());
    let (rooms_dir, active_file) = (paths.rooms_dir.clone(), paths.active_file.clone());
    let (relay_url, create_token, srv) = spawn_test_relay().await;
    let start_val = start_room_on(&relay_url, &create_token, None, &paths).await;
    let room_id = start_val["room_id"].as_str().unwrap().to_string();
    let env = handout_env(&start_val);
    let room_token = env["XCLOOM_ROOM_TOKEN"].clone();
    let secret = env["XCLOOM_PAIR_SECRET"].clone();
    xcloom_core::edge_tunnel::validate_pair_secret(&secret).unwrap();
    let (host_x963, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(
        start_val["host_pubkey_x963_b64"].as_str().unwrap(),
    )
    .unwrap();

    // 18 bytes of text are refused before anything is sent.
    let text = td.path().join("not_a_dylib.txt");
    fs::write(&text, b"just eighteen byte").unwrap();
    let err = push_dylib_with(
        &push_opts(&text, &room_id, 1),
        &paths,
        Some(Duration::from_millis(200)),
        &no_prompt,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("not a Mach-O"), "{err:#}");

    let dev_kp = TunnelKeyPair::generate();
    let http = cached_test_no_redirect_http();
    let pair_req = PairEdgeRoomRequest {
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
    };
    assert!(http
        .post(format!("{relay_url}/v1/edge/rooms/{room_id}/pair"))
        .header(ROOM_TOKEN_HEADER, &room_token)
        .json(&pair_req)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // Paired device that never answers: error (not `ok: true`), nonce reservation persisted.
    let dylib = td.path().join("patch.dylib");
    fs::write(&dylib, macho_like(b"generation-1")).unwrap();
    // Nothing is sent to a paired device nobody approved (no TTY, no --accept-device).
    let unapproved = push_dylib_with(
        &push_opts(&dylib, &room_id, 1),
        &paths,
        Some(Duration::from_millis(20)),
        &no_prompt,
    )
    .await
    .unwrap_err();
    let fp =
        xcloom_core::edge_tunnel::tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    let msg = format!("{unapproved:#}");
    assert!(msg.contains("XCLOOM-TUNNEL-DEVICE-UNCONFIRMED"), "{msg}");
    assert!(msg.contains(&fp), "{msg}");
    let untouched =
        load_saved_tunnel_room_from_paths(&rooms_dir, &active_file, Some(&room_id)).unwrap();
    assert_eq!(untouched.session_state.next_tx_seq, 1, "no nonce was used");
    // A declined prompt sends nothing either; a confirmed one approves and pushes.
    let declined = push_dylib_with(
        &push_opts(&dylib, &room_id, 1),
        &paths,
        Some(Duration::from_millis(20)),
        &|_, _| Some(false),
    )
    .await
    .unwrap_err();
    assert!(format!("{declined:#}").contains("was not approved"));
    let silent = push_dylib_with(
        &push_opts(&dylib, &room_id, 1),
        &paths,
        Some(Duration::from_millis(20)),
        &|_, shown| (shown == fp).then_some(true),
    )
    .await
    .unwrap_err();
    let msg = format!("{silent:#}");
    assert!(msg.contains("did not confirm loading it"), "{msg}");
    assert!(msg.contains("never polled"), "{msg}");
    let disk = load_saved_tunnel_room_from_paths(&rooms_dir, &active_file, Some(&room_id)).unwrap();
    assert_eq!(disk.session_state.next_tx_seq, 2);

    // A responding device: the receipt's real values are reported.
    let mut dev_sess = dev_kp
        .derive_session_with_secret(TunnelRole::Device, &host_x963, &room_id, Some(&secret))
        .unwrap();
    let device = async {
        let mut cursor = 0u64;
        loop {
            let poll: EdgePollResponse = http
                .get(format!(
                    "{relay_url}/v1/edge/rooms/{room_id}/device-poll?after_seq={cursor}&wait_ms=5000"
                ))
                .header(ROOM_TOKEN_HEADER, &room_token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            for item in poll.items {
                cursor = item.seq;
                let env: TunnelEnvelope = serde_json::from_value(item.envelope).unwrap();
                let _ = dev_sess.open_envelope(&env).unwrap();
                if env.seq == 2 {
                    let ack = json!({
                        "ok": true, "ack_seq": 2, "kind": "dylib_reloaded",
                        "loaded_path": "/private/var/tmp/patch_2.dylib",
                        "rebound_swift": 6, "rebound_objc": 2
                    });
                    let sealed = dev_sess
                        .seal_payload(&serde_json::to_vec(&ack).unwrap())
                        .unwrap();
                    http.post(format!(
                        "{relay_url}/v1/edge/rooms/{room_id}/device-to-host"
                    ))
                    .header(ROOM_TOKEN_HEADER, &room_token)
                    .json(&sealed.envelope)
                    .send()
                    .await
                    .unwrap();
                    return;
                }
            }
        }
    };
    fs::write(&dylib, macho_like(b"generation-2")).unwrap();
    let gen2 = push_opts(&dylib, &room_id, 2);
    let (pushed, ()) = tokio::join!(
        push_dylib_with(&gen2, &paths, Some(Duration::from_secs(5)), &no_prompt,),
        device
    );
    let pushed = pushed.unwrap();
    assert_eq!(pushed["confirmed"].as_bool(), Some(true));
    assert_eq!(pushed["seq"].as_u64(), Some(2));
    assert_eq!(pushed["rebound_swift"].as_u64(), Some(6));
    assert_eq!(
        pushed["loaded_device_path"].as_str(),
        Some("/private/var/tmp/patch_2.dylib")
    );
    srv.abort();
}

#[tokio::test]
async fn tunnel_start_once_requires_an_external_relay() {
    let td = tempfile::tempdir().unwrap();
    let paths = test_state_paths(td.path());
    let local_once = TunnelStartOptions {
        once: true,
        ..Default::default()
    };
    let err = execute_tunnel_start_with_paths(
        &local_once,
        &paths,
        TunnelStartMode::Foreground {
            print: false,
            json: true,
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("needs an external `--relay-url`"),
        "{err:#}"
    );
    // A weak explicit secret is refused before any room is created.
    let (relay_url, create_token, srv) = spawn_test_relay().await;
    let weak = execute_tunnel_start_with_paths(
        &TunnelStartOptions {
            relay_url: Some(relay_url.clone()),
            pair_secret: Some("s3cr3t".into()),
            once: true,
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
    .unwrap_err();
    assert!(format!("{weak:#}").contains("too weak"), "{weak:#}");
    srv.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_signal_future_resolves_on_sighup() {
    let fut = wait_for_shutdown_signal();
    tokio::pin!(fut);
    // First poll registers the handlers (replacing SIGHUP's default "terminate" action).
    assert!(futures_util::poll!(fut.as_mut()).is_pending());
    // SAFETY: the handler is installed above, so the signal is delivered to tokio's listener.
    unsafe {
        libc::raise(libc::SIGHUP);
    }
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .expect("SIGHUP must end long-running tunnel commands so Drop reaps cloudflared");
}

#[test]
fn ota_options_decoupled_from_clap_args_preserves_all_fields() {
    let args = OtaArgs {
        target: PathBuf::from("/tmp/Demo.ipa"),
        side_by_side: true,
        bundle_id_suffix: ".dev".to_string(),
        badge: Some("DEV".to_string()),
        no_badge: false,
        tunnel: "cloudflare".to_string(),
        relay_url: Some("https://relay.example.com".to_string()),
        relay_token: Some("tok".to_string()),
        port: 8443,
        p12: Some(PathBuf::from("/tmp/dev.p12")),
        p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
        cert: None,
        key: None,
        chain: None,
        profile: Some(PathBuf::from("/tmp/dev.mobileprovision")),
        extension_profile: vec![PathBuf::from("/tmp/ext.mobileprovision")],
        entitlements: "rewrite".to_string(),
        url_scheme_include: vec!["myapp".to_string()],
        url_scheme_exclude: vec!["fb123".to_string()],
        adhoc_inspect: false,
        team_id: "TEAM123456".to_string(),
        once: true,
        dry_run: true,
        json: true,
    };
    let opts = OtaOptions::from(&args);
    assert_eq!(opts.target, args.target);
    assert_eq!(opts.side_by_side, args.side_by_side);
    assert_eq!(opts.bundle_id_suffix, ".dev");
    assert_eq!(opts.badge.as_deref(), Some("DEV"));
    assert_eq!(opts.tunnel, "cloudflare");
    assert_eq!(opts.port, 8443);
    assert_eq!(opts.entitlements, "rewrite");
    assert_eq!(opts.extension_profile.len(), 1);
    assert_eq!(opts.team_id, "TEAM123456");
    assert!(opts.once && opts.dry_run && opts.json);
}

/// `tunnel status --wait` on a room nobody pairs with ends with the structured `timeout` error once
/// `--timeout` passes. Kept apart from the pairing cases in `tunnel_cli::tests` because its
/// one-second wait cannot be shortened (the flag counts whole seconds); libtest starts tests in
/// name order, so here it runs alongside the rest of the suite instead of at the end of it.
#[tokio::test]
async fn tunnel_status_wait_times_out_cleanly_on_an_unpaired_room() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (relay, create_token, srv) = spawn_test_relay().await;
    let start = start_room_on(&relay, &create_token, None, &paths).await;
    let timed_out = execute_tunnel_status(
        &TunnelStatusOptions {
            room_id: Some(start["room_id"].as_str().unwrap().to_string()),
            wait: true,
            timeout_secs: 1,
            poll: crate::tunnel_cli::status_wait::StatusWaitPolling {
                initial: Duration::from_millis(5),
                max: Duration::from_millis(10),
                timeout_override: Some(Duration::from_millis(25)),
            },
            ..Default::default()
        },
        &paths,
    )
    .await
    .unwrap_err();
    let cli_err = timed_out
        .downcast_ref::<crate::output::CliError>()
        .expect("timeout must return CliError");
    assert_eq!(cli_err.code, "timeout");
    srv.abort();
}

#[tokio::test]
async fn mcp_tunnel_status_honors_custom_state_dir() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("isolated-tunnel-state");

    let start_raw = tokio::time::timeout(
        Duration::from_secs(5),
        run_mcp_tunnel(&json!({
            "action": "start",
            "state_dir": state_dir.to_str().unwrap()
        })),
    )
    .await
    .expect("run_mcp_tunnel start must not hang")
    .expect("run_mcp_tunnel start ok");
    let start_doc: Value = serde_json::from_str(&start_raw).unwrap();
    let relay_url = start_doc["relay_url"].as_str().unwrap().to_string();
    let room_id = start_doc["room_id"].as_str().unwrap().to_string();

    // Call `status` with ONLY `state_dir` (no explicit relay_url / room_id / room_token):
    // it must load the saved room from `state_dir`, NOT the default global tunnel state dir.
    let status_raw = run_mcp_tunnel(&json!({
        "action": "status",
        "state_dir": state_dir.to_str().unwrap()
    }))
    .await
    .expect("run_mcp_tunnel status should read saved room from custom state_dir");
    let status_doc: Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status_doc["ok"].as_bool(), Some(true), "{status_doc}");
    assert_eq!(
        status_doc["relay_url"].as_str(),
        Some(relay_url.as_str()),
        "{status_doc}"
    );
    assert_eq!(status_doc["next_tx_seq"].as_u64(), Some(1), "{status_doc}");
    assert_eq!(
        status_doc["room"]["room_id"].as_str(),
        Some(room_id.as_str()),
        "{status_doc}"
    );

    let stop_raw = run_mcp_tunnel(&json!({
        "action": "stop",
        "room_id": room_id
    }))
    .await
    .expect("run_mcp_tunnel stop");
    let stop_doc: Value = serde_json::from_str(&stop_raw).unwrap();
    assert_eq!(stop_doc["stopped"].as_u64(), Some(1));
}
