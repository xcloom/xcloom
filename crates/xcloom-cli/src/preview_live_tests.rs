use super::*;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use plist::{Dictionary, Value as PlistValue};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use xcloom_core::edge_tunnel::{
    compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
    PairEdgeRoomRequest, TunnelKeyPair, TunnelRole,
};
use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
use xcloom_pack::live_preview::full_ota::{OtaFailPhase, OtaStateName};
use xcloom_pack::ota::{EntitlementsPolicy, OtaArtifact};
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};

/// A live session whose backend compiles in a work dir under `dir` holding a direct build's
/// `hot-index.json` (baseline `1A2B3C4D-0000-1111-2222-333344445555`), with its session
/// directory there too.
fn session_in(
    dir: &Path,
    cfg: LivePreviewConfig,
    backend: PreviewHotTunnelBackend,
) -> LivePreviewSession<PreviewHotTunnelBackend> {
    let work = super::tests::fake_hot_work_dir(
        &dir.join("hot-work"),
        [
            0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
            0x55,
        ],
    );
    let backend = backend.with_work_dir(work.clone());
    LivePreviewSession::new(cfg, backend, LiveSessionPaths::for_work_dir(&work)).unwrap()
}

fn synth_test_macho_arm64_with_uuid(uuid_bytes: [u8; 16]) -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes());
    bin[16..20].copy_from_slice(&3u32.to_le_bytes());
    bin[20..24].copy_from_slice(&(152u32 + 72 + 24).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    let c2 = c1 + 72;
    bin[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
    bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c2 + 8..c2 + 24].copy_from_slice(&uuid_bytes);
    bin
}

fn make_dev_profile(team_id: &str, app_id: &str, udids: &[&str], certs: &[&[u8]]) -> Vec<u8> {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        PlistValue::String(app_id.to_string()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        PlistValue::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), PlistValue::Boolean(true));

    let mut root = Dictionary::new();
    root.insert("Name".into(), PlistValue::String("Preview Live Dev".into()));
    root.insert(
        "TeamIdentifier".into(),
        PlistValue::Array(vec![PlistValue::String(team_id.to_string())]),
    );
    root.insert("Entitlements".into(), PlistValue::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        PlistValue::Date(plist::Date::from(
            std::time::SystemTime::now() + Duration::from_secs(90 * 86_400),
        )),
    );
    root.insert(
        "ProvisionedDevices".into(),
        PlistValue::Array(
            udids
                .iter()
                .map(|u| PlistValue::String((*u).into()))
                .collect(),
        ),
    );
    root.insert(
        "DeveloperCertificates".into(),
        PlistValue::Array(certs.iter().map(|c| PlistValue::Data(c.to_vec())).collect()),
    );

    let mut xml = Vec::new();
    PlistValue::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

#[tokio::test]
async fn live_preview_e2ee_relay_receives_persists_voice_pin_and_repro_blackbox() {
    // 1. Start a real in-process local edge relay server.
    let (relay_router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_base = format!("http://{addr}");
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        repo_dir.join("ContentView.swift"),
        "struct ContentView {}\n",
    )
    .unwrap();
    let artifacts_dir = td.path().join("artifacts");
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));

    // 2. Host creates an E2EE room and saves state.
    let host_scalar = [0x42u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_raw = host_kp.public_key_x963();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token))
        .with_auto_rotate(false);
    let (room_id, room_token, _host_kp_ret, pair_payload) = host_client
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
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();

    // 3. Simulated iPhone pairs with the room and uploads Swift-schema voice_pin + repro_blackbox_xclr.
    let device_kp = TunnelKeyPair::generate();
    let device_pub_b64 = device_kp.public_key_x963_b64();
    let device_fp = tunnel_key_fingerprint(&device_pub_b64).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    let pair_req = PairEdgeRoomRequest {
        device_pubkey_x963_b64: device_pub_b64,
        pair_hmac: compute_pair_hmac_hex(
            &room_token,
            &room_id,
            &host_pub_raw,
            &device_kp.public_key_x963(),
        )
        .unwrap(),
        pair_secret_hmac: Some(
            compute_pair_hmac_hex(
                &pair_secret,
                &room_id,
                &host_pub_raw,
                &device_kp.public_key_x963(),
            )
            .unwrap(),
        ),
        pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
    };
    let pair_resp = http
        .post(format!("{relay_base}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&pair_req)
        .send()
        .await
        .unwrap();
    assert!(pair_resp.status().is_success());

    let mut device_session = device_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_raw,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();

    let mut m4a_audio = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom".to_vec();
    m4a_audio.extend_from_slice(&[0x55u8; 64]);
    let voice_pin_json = serde_json::to_vec(&json!({
        "kind": "voice_pin",
        "pin_id": "pin_e2ee_42",
        "branch_name": "feat/checkout",
        "route": "CheckoutView",
        "created_at_unix_ms": 1_760_000_000_000u64,
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.4, "height": 0.3},
        "audio_opus_or_wav": BASE64_STD.encode(&m4a_audio),
        "transcript": "Move the Buy button up 8pt",
        "hit_element_id": "xcloom.src:App/CheckoutView.swift:28:CheckoutView",
        "matched_source_file": "App/CheckoutView.swift",
        "matched_source_line": 28,
        "matched_view_type": "CheckoutView",
        "agent_session_id": "sess_e2ee_1",
        "branch_commit": "abc123def",
        "live_activity_status": {"state": "queued"}
    }))
    .unwrap();
    let voice_env = device_session
        .seal_payload(&voice_pin_json)
        .unwrap()
        .envelope;
    let send1 = http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&voice_env)
        .send()
        .await
        .unwrap();
    assert!(send1.status().is_success());

    let raw_capsule = serde_json::to_vec(&json!({
        "virtual_clock": {
            "anchor_unix_ms": 1_760_000_000_000i64,
            "timezone_iana": "UTC",
            "locale_id": "en_US"
        },
        "keychain_shadow": { "entries": [] },
        "user_defaults_json": { "theme": "dark" },
        "sqlite_slices": {},
        "network_exchanges": [
            {
                "method": "POST",
                "path_and_query": "/v1/checkout",
                "request_headers": {
                    "Authorization": "Bearer sk-live-supersecret999"
                },
                "status": 500,
                "response_headers": {},
                "body": {
                    "kind": "bytes",
                    "data": BASE64_STD.encode(b"{\"error\":\"boom\"}")
                },
                "recorded_at_unix_ms": 1_760_000_000_000i64
            }
        ],
        "ui_breadcrumbs": [
            {
                "timestamp_unix_ms": 1_760_000_000_000i64,
                "kind": "tap",
                "target": "CheckoutButton",
                "metadata": {}
            }
        ]
    }))
    .unwrap();
    let blackbox_json = serde_json::to_vec(&json!({
        "kind": "repro_blackbox_xclr",
        "capsule_id": "cap_e2ee_99",
        "payload_format": "repro_capsule_json",
        "capsule_payload_b64": BASE64_STD.encode(&raw_capsule),
        "branch_id": "feat/checkout",
        "agent_session_id": "sess_e2ee_1"
    }))
    .unwrap();
    let blackbox_env = device_session
        .seal_payload(&blackbox_json)
        .unwrap()
        .envelope;
    let send2 = http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&blackbox_env)
        .send()
        .await
        .unwrap();
    assert!(send2.status().is_success());

    // Three comments circled one after another and sent together (`voice_pin_batch`), the shape
    // `XCLoomDevPinPayload.batch` in hot_agent_dev_style.swift builds.
    let batch_items: Vec<_> = [
        (
            "pin-batch-1",
            0.05,
            "Move the Buy button up 8pt",
            Some(m4a_audio.clone()),
        ),
        ("pin-batch-2", 0.35, "Total wraps on small phones", None),
        ("pin-batch-3", 0.65, "", None),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (pin_id, x, note, audio))| {
        let mut item = json!({
            "index": i + 1,
            "pin_id": pin_id,
            "route": "/Checkout",
            "circle_norm_rect": {"x": x, "y": 0.3, "width": 0.25, "height": 0.1},
            "transcript": note,
            "hit_element_id": format!("xcloom.src:App/CheckoutView.swift:{}:CheckoutView", 30 + i),
            "matched_source_file": "App/CheckoutView.swift",
            "matched_source_line": 30 + i,
            "matched_view_type": "CheckoutView",
            "created_at_unix_ms": 1_760_000_000_100u64 + i as u64,
        });
        if let Some(a) = audio {
            item["audio_mime"] = json!("audio/mp4");
            item["audio_opus_or_wav"] = json!(BASE64_STD.encode(&a));
        }
        item
    })
    .collect();
    let batch_json = serde_json::to_vec(&json!({
        "kind": "voice_pin_batch",
        "schema_version": 1,
        "batch_id": "pin-batch-e2ee-3",
        "branch_name": "feat/checkout",
        "branch_commit": "abc123def",
        "created_at_unix_ms": 1_760_000_000_200u64,
        "count": 3,
        "agent_session_id": "sess_e2ee_1",
        "items": batch_items,
    }))
    .unwrap();
    let batch_env = device_session.seal_payload(&batch_json).unwrap().envelope;
    let send3 = http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&batch_env)
        .send()
        .await
        .unwrap();
    assert!(send3.status().is_success());

    // 4. Construct PreviewHotTunnelBackend and drive poll_device_artifacts() through run_live_session_loop.
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            room_id: room_id.clone(),
            accept_device: Some(device_fp),
            state_paths,
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir.clone());

    let mut cfg =
        LivePreviewConfig::new(&repo_dir, "iPhone Test", &relay_base, "com.acme.demo.dev");
    cfg.debounce_ms = 50;
    let session = session_in(td.path(), cfg, backend);

    let watch_artifacts_dir = artifacts_dir.clone();
    let summary = run_live_session_loop(
        session,
        false,
        crate::preview_live::LiveOutput::Ndjson,
        Duration::from_millis(20),
        cancel_tx,
        async move {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let pin_exists = watch_artifacts_dir
                    .join("voice-pins")
                    .join("pin_e2ee_42.json")
                    .is_file();
                let cap_exists = watch_artifacts_dir
                    .join("repro-capsules")
                    .join("cap_e2ee_99.xclr")
                    .is_file();
                let batch_exists = watch_artifacts_dir
                    .join("voice-pins")
                    .join("pin-batch-e2ee-3.json")
                    .is_file();
                if (pin_exists && cap_exists && batch_exists) || Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(
        summary.received_artifacts.len(),
        3,
        "expected voice_pin, voice_pin_batch and repro_blackbox_xclr to be received & persisted"
    );

    // The batch came through the E2EE tunnel whole: three comments, in order, one memo.
    let batch_ev = summary
        .received_artifacts
        .iter()
        .find(|e| {
            matches!(
                e,
                artifacts::ReceivedDeviceArtifactEvent::VoicePinBatch { .. }
            )
        })
        .expect("voice_pin_batch event");
    let artifacts::ReceivedDeviceArtifactEvent::VoicePinBatch {
        batch_id,
        json_path,
        count,
        pin_ids,
        audio_paths,
        ..
    } = batch_ev
    else {
        unreachable!()
    };
    assert_eq!((batch_id.as_str(), *count), ("pin-batch-e2ee-3", 3));
    assert_eq!(pin_ids, &["pin-batch-1", "pin-batch-2", "pin-batch-3"]);
    assert_eq!(audio_paths.len(), 1);
    assert_eq!(fs::read(&audio_paths[0]).unwrap(), m4a_audio);
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(json_path).unwrap()).unwrap();
    let items = saved["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (i, note) in [
        "Move the Buy button up 8pt",
        "Total wraps on small phones",
        "",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(items[i]["index"], json!(i + 1));
        assert_eq!(items[i]["transcript"], json!(note));
        assert_eq!(items[i]["matched_source_line"], json!(30 + i));
        assert_eq!(items[i]["route"], json!("/Checkout"));
    }
    assert!(artifacts::render_device_artifact_status_line(batch_ev)
        .starts_with("[device] voice_pin_batch pin-batch-e2ee-3 (3 comments) -> "));

    let voice_ev = summary
        .received_artifacts
        .iter()
        .find(|e| matches!(e, artifacts::ReceivedDeviceArtifactEvent::VoicePin { .. }))
        .expect("voice_pin event");
    if let artifacts::ReceivedDeviceArtifactEvent::VoicePin {
        pin_id,
        json_path,
        audio_path,
        matched_source_file,
        matched_source_line,
        ..
    } = voice_ev
    {
        assert_eq!(pin_id, "pin_e2ee_42");
        assert!(json_path.is_file());
        let ap = audio_path.as_ref().expect("m4a audio path");
        assert!(ap.is_file());
        assert_eq!(ap.extension().and_then(|s| s.to_str()), Some("m4a"));
        assert_eq!(
            matched_source_file.as_deref(),
            Some("App/CheckoutView.swift")
        );
        assert_eq!(*matched_source_line, Some(28));
        let v = serde_json::to_value(voice_ev).unwrap();
        assert_eq!(v["kind"], json!("voice_pin"));
    }

    let repro_ev = summary
        .received_artifacts
        .iter()
        .find(|e| {
            matches!(
                e,
                artifacts::ReceivedDeviceArtifactEvent::ReproBlackboxXclr { .. }
            )
        })
        .expect("repro_blackbox_xclr event");
    if let artifacts::ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
        capsule_id,
        capsule_path,
        key_file,
        sealed_on_host,
        redacted_count,
        ..
    } = repro_ev
    {
        assert_eq!(capsule_id, "cap_e2ee_99");
        assert!(*sealed_on_host);
        assert!(*redacted_count >= 1);
        let xclr_bytes = fs::read(capsule_path).unwrap();
        assert_eq!(&xclr_bytes[..4], b"XCLR");
        let key_hex = match key_file {
            Some(kf) => fs::read_to_string(kf).unwrap().trim().to_string(),
            None => std::env::var("XCLOOM_REPRO_KEY_HEX").unwrap(),
        };
        let mut key_bytes = [0u8; 32];
        hex::decode_to_slice(&key_hex, &mut key_bytes).unwrap();
        let unsealed = xcloom_repro::unseal_capsule(&xclr_bytes, &key_bytes).unwrap();
        let auth_hdr = unsealed.network_exchanges[0]
            .request_headers
            .get("Authorization")
            .expect("Authorization header");
        assert!(
            auth_hdr.contains("XCLOOM_REDACTED_") && !auth_hdr.contains("sk-live-supersecret999"),
            "host must re-scrub leaked Bearer secrets before sealing .xclr: got {auth_hdr}"
        );
    }

    srv_handle.abort();
}

#[tokio::test]
async fn live_preview_non_swift_edit_invokes_needs_full_ota_and_rotates_claim_slot() {
    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("Legacy.m"), "// v1\n").unwrap();

    let stage_dir = td.path().join("stage");
    fs::create_dir_all(&stage_dir).unwrap();
    let app_dir = td.path().join("PreviewDemo.app");
    fs::create_dir_all(&app_dir).unwrap();

    let expected_uuid: [u8; 16] = [
        0x1a, 0x2b, 0x3c, 0x4d, 0x00, 0x00, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
        0x55,
    ];
    let macho = synth_test_macho_arm64_with_uuid(expected_uuid);
    fs::write(app_dir.join("PreviewDemo"), &macho).unwrap();
    let rt_dylib = td.path().join("libXCLoomHotKernel.dylib");
    fs::write(&rt_dylib, &macho).unwrap();

    let mut pl = Dictionary::new();
    pl.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("PreviewDemo".into()),
    );
    pl.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.acme.previewdemo".into()),
    );
    pl.insert(
        "CFBundleDisplayName".into(),
        PlistValue::String("PreviewDemo".into()),
    );
    pl.insert("CFBundleVersion".into(), PlistValue::String("1".into()));
    pl.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String("1.0".into()),
    );
    write_plist_with_format(&app_dir.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Preview", "US").unwrap();
    let cert_path = td.path().join("dev.cer");
    let key_path = td.path().join("dev.key");
    fs::write(&cert_path, &cert).unwrap();
    fs::write(&key_path, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_path = td.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        make_dev_profile(
            "TEAM112233",
            "TEAM112233.com.acme.previewdemo.dev",
            &["00008130-0011223344556677"],
            &[&cert],
        ),
    )
    .unwrap();

    let mat = SigningMaterial::from_files(&cert_path, &key_path, None).unwrap();
    let canonical_app = fs::canonicalize(&app_dir).unwrap();
    let resign_lock = Arc::new(std::sync::OnceLock::new());
    let _ = resign_lock.set(crate::preview_cli::PreviewResignContext {
        stage_dir: stage_dir.clone(),
        team_id: "TEAM112233".into(),
        bundle_id_suffix: ".dev".into(),
        packaging: Default::default(),
        entitlements_policy: EntitlementsPolicy::Verify,
        profile_path: prof_path,
        extra_profile_paths: Vec::new(),
        runtime_dylibs: vec![xcloom_pack::ota::RuntimeDylibInjection {
            source: rt_dylib,
            bundle_filename: xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME.to_string(),
        }],
        verified_runtime_dylibs: Vec::new(),
        tunnel_pairing_plist: BTreeMap::from([(
            "XCLoomTunnelURL".into(),
            "https://preview.xcloom.example.com".into(),
        )]),
        signing_material: mat.clone(),
        keychain_plan: None,
        device_udid: None,
        allowed_targets: BTreeMap::from([("default".into(), canonical_app.clone())]),
    });

    let initial_ipa = stage_dir.join("initial.ipa");
    fs::write(&initial_ipa, b"PK\x03\x04initial").unwrap();
    let shared_slot = Arc::new(Mutex::new(crate::preview_cli::PreviewClaimSlot {
        claim_token: "claim-initial-0001".into(),
        claimed: false,
        claimed_at: None,
        ipa_retired: false,
        ipa_size: 11,
        downloaded_ranges: Vec::new(),
        expires_at: Instant::now() + crate::preview_cli::PREVIEW_CLAIM_TTL,
        artifact: OtaArtifact {
            token: "ipa-initial-0001".into(),
            ipa_path: initial_ipa,
            bundle_id: "com.acme.previewdemo.dev".into(),
            version: "1.0".into(),
            title: "PreviewDemo Dev".into(),
            ..Default::default()
        },
        public_base_url: "https://preview.xcloom.example.com".into(),
    }));
    let upgrade_token = "live-upgrade-secret-token-42".to_string();
    let hub = crate::preview_cli::PreviewHubState {
        slot: shared_slot.clone(),
        upgrade_token: upgrade_token.clone(),
        resign_ctx: resign_lock,
        once_notify: Arc::new(Notify::new()),
    };
    let (router, _) = crate::preview_cli::build_preview_router_with_token(hub);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let upgrade_url = format!("http://{addr}/v1/preview/needs-full-ota");
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));
    let backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        mat,
        None,
        EdgeTunnelHostClient::new().unwrap(),
        LiveDeviceGate {
            room_id: "rm_test".into(),
            accept_device: None,
            state_paths,
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_full_ota_upgrade(Some(upgrade::LiveFullOtaUpgradeConfig {
        target: upgrade::FullOtaTarget::LocalHub {
            upgrade_url,
            upgrade_token,
        },
        registered_app_path: canonical_app,
        target_id: "default".into(),
        branch_id: None,
        rebuild_spec: None,
        allow_repackage_without_rebuild: true,
    }));

    let mut cfg = LivePreviewConfig::new(
        &repo_dir,
        "iPhone Test",
        "https://preview.xcloom.example.com",
        "com.acme.previewdemo.dev",
    );
    cfg.debounce_ms = 0;
    let mut session = session_in(td.path(), cfg, backend);
    // Start the full rebuild as soon as the edit lands instead of after the quiet period, and
    // isolate this debounce/OTA test from transient host compile load.
    session.scheduler_policy_mut().full_rebuild_quiet_ms = 0;
    session.scheduler_policy_mut().max_load_1m = f64::INFINITY;

    // A non-Swift file (.m) edit marks a full rebuild pending; the hub performs it.
    fs::write(repo_dir.join("Legacy.m"), "// v2 structural ObjC edit\n").unwrap();

    let summary = run_live_session_loop(
        session,
        true,
        crate::preview_live::LiveOutput::Ndjson,
        Duration::from_millis(10),
        cancel_tx,
        std::future::pending(),
    )
    .await
    .unwrap();

    // Published is not installed: no device is paired, so the prompt fails and the session
    // waits for the install instead of calling the rebuild a success.
    let states: Vec<_> = summary
        .outcomes
        .iter()
        .filter_map(|e| match &e.kind {
            xcloom_pack::live_preview::LiveEventKind::OtaState(u) => Some(u.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        states.iter().map(|u| u.state).collect::<Vec<_>>(),
        vec![
            OtaStateName::Building,
            OtaStateName::Published,
            OtaStateName::Failed
        ],
        "{states:?}"
    );
    assert_eq!(
        states[1].new_baseline_uuid.as_ref().map(|u| u.as_str()),
        Some("1A2B3C4D-0000-1111-2222-333344445555")
    );
    assert_eq!(states[2].phase, Some(OtaFailPhase::Notify));
    assert_eq!(summary.stats.full_installs, 0);
    assert!(!summary.stats.degraded);

    let ota = &summary.full_ota_upgrades[0];
    assert!(ota
        .install_url
        .starts_with("https://preview.xcloom.example.com/install/"));
    assert!(ota.manifest_url.contains("/ota/claim/"));
    assert_eq!(
        states[1].manifest_url.as_deref(),
        Some(ota.manifest_url.as_str())
    );
    assert!(ota
        .itms_services_url
        .starts_with("itms-services://?action=download-manifest&url="));
    assert_eq!(
        ota.target_host_uuid.as_deref(),
        Some("1A2B3C4D-0000-1111-2222-333344445555")
    );
    assert!(ota.qr_png_path.as_ref().is_some_and(|p| p.is_file()));

    // Confirm the hub's claim slot actually rotated away from `claim-initial-0001`.
    let rotated_token = shared_slot.lock().unwrap().claim_token.clone();
    assert_ne!(rotated_token, "claim-initial-0001");
    assert!(ota.install_url.ends_with(&rotated_token));

    srv_handle.abort();
}

#[tokio::test]
async fn live_preview_non_swift_edit_notifies_paired_device_and_accepts_branch_needs_full_ota_ack()
{
    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("Legacy.m"), "// v1\n").unwrap();

    let stage_dir = td.path().join("stage");
    fs::create_dir_all(&stage_dir).unwrap();
    let rt_dylib = stage_dir.join("libXCLoomHotKernel.dylib");
    fs::write(
        &rt_dylib,
        synth_test_macho_arm64_with_uuid([
            0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
            0x12, 0x34,
        ]),
    )
    .unwrap();

    let app_dir = td.path().join("PreviewDemo.app");
    fs::create_dir_all(&app_dir).unwrap();
    let expected_uuid: [u8; 16] = [
        0x1a, 0x2b, 0x3c, 0x4d, 0x00, 0x00, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
        0x55,
    ];
    fs::write(
        app_dir.join("PreviewDemo"),
        synth_test_macho_arm64_with_uuid(expected_uuid),
    )
    .unwrap();
    let mut pl = Dictionary::new();
    pl.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("PreviewDemo".into()),
    );
    pl.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.acme.previewdemo".into()),
    );
    pl.insert(
        "CFBundleName".into(),
        PlistValue::String("PreviewDemo".into()),
    );
    pl.insert("CFBundleVersion".into(), PlistValue::String("1".into()));
    pl.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String("1.0".into()),
    );
    write_plist_with_format(&app_dir.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Preview", "US").unwrap();
    let cert_path = td.path().join("dev.cer");
    let key_path = td.path().join("dev.key");
    fs::write(&cert_path, &cert).unwrap();
    fs::write(&key_path, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_path = td.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        make_dev_profile(
            "TEAM112233",
            "TEAM112233.com.acme.previewdemo.dev",
            &["00008130-0011223344556677"],
            &[&cert],
        ),
    )
    .unwrap();

    let mat = SigningMaterial::from_files(&cert_path, &key_path, None).unwrap();
    let canonical_app = fs::canonicalize(&app_dir).unwrap();
    let resign_lock = Arc::new(std::sync::OnceLock::new());
    let _ = resign_lock.set(crate::preview_cli::PreviewResignContext {
        stage_dir: stage_dir.clone(),
        team_id: "TEAM112233".into(),
        bundle_id_suffix: ".dev".into(),
        packaging: Default::default(),
        entitlements_policy: EntitlementsPolicy::Verify,
        profile_path: prof_path,
        extra_profile_paths: Vec::new(),
        runtime_dylibs: vec![xcloom_pack::ota::RuntimeDylibInjection {
            source: rt_dylib,
            bundle_filename: xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME.to_string(),
        }],
        verified_runtime_dylibs: Vec::new(),
        tunnel_pairing_plist: BTreeMap::from([(
            "XCLoomTunnelURL".into(),
            "https://preview.xcloom.example.com".into(),
        )]),
        signing_material: mat.clone(),
        keychain_plan: None,
        device_udid: None,
        allowed_targets: BTreeMap::from([("default".into(), canonical_app.clone())]),
    });

    let initial_ipa = stage_dir.join("initial.ipa");
    fs::write(&initial_ipa, b"PK\x03\x04initial").unwrap();
    let shared_slot = Arc::new(Mutex::new(crate::preview_cli::PreviewClaimSlot {
        claim_token: "claim-initial-0001".into(),
        claimed: false,
        claimed_at: None,
        ipa_retired: false,
        ipa_size: 11,
        downloaded_ranges: Vec::new(),
        expires_at: Instant::now() + crate::preview_cli::PREVIEW_CLAIM_TTL,
        artifact: OtaArtifact {
            token: "ipa-initial-0001".into(),
            ipa_path: initial_ipa,
            bundle_id: "com.acme.previewdemo.dev".into(),
            version: "1.0".into(),
            title: "PreviewDemo Dev".into(),
            ..Default::default()
        },
        public_base_url: "https://preview.xcloom.example.com".into(),
    }));
    let upgrade_token = "live-upgrade-paired-secret-99".to_string();
    let hub = crate::preview_cli::PreviewHubState {
        slot: shared_slot.clone(),
        upgrade_token: upgrade_token.clone(),
        resign_ctx: resign_lock,
        once_notify: Arc::new(Notify::new()),
    };
    let (router, create_token) = crate::preview_cli::build_preview_router_with_token(hub);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let upgrade_url = format!("{base_url}/v1/preview/needs-full-ota");
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let artifacts_dir = td.path().join("artifacts");
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));

    // Keep EdgeTunnelHostClient::new()'s default ack_timeout (`Some(60s)`) to prove
    // `notify_paired_device_full_ota` disables built-in ack rejection and restores it afterward.
    let host_scalar = [0x51u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_raw = host_kp.public_key_x963();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token))
        .with_auto_rotate(false);
    let initial_ack_timeout = host_client.ack_timeout();
    assert!(
        initial_ack_timeout.is_some(),
        "EdgeTunnelHostClient::new() must start with a default ack_timeout"
    );
    let (room_id, room_token, _kp, pair_payload) = host_client
        .create_room_with_keypair(&base_url, None, host_kp)
        .await
        .unwrap();
    let pair_secret = pair_payload.pair_secret.clone().unwrap();
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &state_paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: &base_url,
            host_relay_url: Some(&base_url),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host_scalar,
            pair_secret: &pair_secret,
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();

    // Pair a simulated physical iPhone with the room.
    let device_kp = TunnelKeyPair::generate();
    let device_pub_b64 = device_kp.public_key_x963_b64();
    let device_fp = tunnel_key_fingerprint(&device_pub_b64).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    let pair_req = PairEdgeRoomRequest {
        device_pubkey_x963_b64: device_pub_b64,
        pair_hmac: compute_pair_hmac_hex(
            &room_token,
            &room_id,
            &host_pub_raw,
            &device_kp.public_key_x963(),
        )
        .unwrap(),
        pair_secret_hmac: Some(
            compute_pair_hmac_hex(
                &pair_secret,
                &room_id,
                &host_pub_raw,
                &device_kp.public_key_x963(),
            )
            .unwrap(),
        ),
        pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
    };
    let pair_resp = http
        .post(format!("{base_url}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&pair_req)
        .send()
        .await
        .unwrap();
    assert!(pair_resp.status().is_success());
    let paired_dev = host_client.try_pair_once().await.unwrap();
    assert!(paired_dev.is_some());
    assert!(host_client.is_paired());

    let mut dev_sess = device_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_raw,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();

    // Simulated iPhone receives `switch_branch (incremental_ota)`, sends an unrelated voice_pin
    // first (proving requeue preserves artifacts), then replies with Swift's exact
    // `{"ok": false, "kind": "branch_needs_full_ota", "needs_full_ota": true}` ACK.
    let dev_base = base_url.clone();
    let dev_room = room_id.clone();
    let dev_tok = room_token.clone();
    let dev_task = tokio::spawn(async move {
        let poll: xcloom_core::edge_tunnel::EdgePollResponse = http
            .get(format!(
                "{dev_base}/v1/edge/rooms/{dev_room}/device-poll?after_seq=0&wait_ms=5000"
            ))
            .header("x-xcloom-room-token", &dev_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(poll.items.len(), 1);
        let env: xcloom_core::edge_tunnel::TunnelEnvelope =
            serde_json::from_value(poll.items[0].envelope.clone()).unwrap();
        let cmd_seq = env.seq;
        let plaintext = dev_sess.open_payload(&env, |_| unreachable!()).unwrap();
        let cmd: xcloom_branches::SwitchBranchCommand = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(cmd.cmd, "switch_branch");
        assert!(cmd.needs_full_ota);
        assert!(matches!(
            cmd.switch_gear,
            xcloom_branches::SwitchGear::IncrementalOta { .. }
        ));
        assert_eq!(
            cmd.target_host_uuid.as_deref(),
            Some("1A2B3C4D-0000-1111-2222-333344445555")
        );
        assert!(cmd
            .ota_manifest_url
            .as_deref()
            .unwrap_or("")
            .contains("/ota/claim/"));

        // Send an unrelated voice_pin BEFORE the full-OTA ACK.
        let voice_pin_json = serde_json::to_vec(&json!({
            "kind": "voice_pin",
            "pin_id": "pin_during_ota_handoff",
            "branch_name": "main",
            "route": "SettingsView",
            "created_at_unix_ms": 1_760_000_005_000u64,
            "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
            "audio_opus_or_wav": "",
            "transcript": "Do not lose this pin during OTA handoff",
            "hit_element_id": "xcloom.src:App/SettingsView.swift:12:SettingsView",
            "branch_commit": "deadbeef",
        }))
        .unwrap();
        let voice_env = dev_sess.seal_payload(&voice_pin_json).unwrap().envelope;
        let r1 = http
            .post(format!(
                "{dev_base}/v1/edge/rooms/{dev_room}/device-to-host"
            ))
            .header("x-xcloom-room-token", &dev_tok)
            .json(&voice_env)
            .send()
            .await
            .unwrap();
        assert!(r1.status().is_success());

        // Send Swift's exact `branch_needs_full_ota` reply (`ok: false`, `needs_full_ota: true`).
        let ack_json = serde_json::to_vec(&json!({
            "ok": false,
            "ack_seq": cmd_seq,
            "kind": "branch_needs_full_ota",
            "needs_full_ota": true,
            "itms_triggered": true,
            "error": "branch_requires_full_ota",
        }))
        .unwrap();
        let ack_env = dev_sess.seal_payload(&ack_json).unwrap().envelope;
        let r2 = http
            .post(format!(
                "{dev_base}/v1/edge/rooms/{dev_room}/device-to-host"
            ))
            .header("x-xcloom-room-token", &dev_tok)
            .json(&ack_env)
            .send()
            .await
            .unwrap();
        assert!(r2.status().is_success());
    });

    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        mat,
        None,
        host_client,
        LiveDeviceGate {
            room_id: room_id.clone(),
            accept_device: Some(device_fp),
            state_paths,
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir.clone())
    .with_full_ota_upgrade(Some(upgrade::LiveFullOtaUpgradeConfig {
        target: upgrade::FullOtaTarget::LocalHub {
            upgrade_url,
            upgrade_token,
        },
        registered_app_path: canonical_app,
        target_id: "default".into(),
        branch_id: None,
        rebuild_spec: None,
        allow_repackage_without_rebuild: true,
    }));
    // PreviewHotTunnelBackend::new calls defer_device_ack_to_caller(); explicitly re-enable
    // ack_timeout here so this test also verifies notify_paired_device_full_ota disables built-in
    // ack rejection during push_payload_bytes and restores the caller's ack_timeout afterward.
    backend.tunnel_client.set_ack_timeout(initial_ack_timeout);

    let mut cfg = LivePreviewConfig::new(
        &repo_dir,
        "iPhone Paired",
        "https://preview.xcloom.example.com",
        "com.acme.previewdemo.dev",
    );
    cfg.debounce_ms = 0;
    let mut session = session_in(td.path(), cfg, backend);
    session.scheduler_policy_mut().full_rebuild_quiet_ms = 0;
    session.scheduler_policy_mut().max_load_1m = f64::INFINITY;

    fs::write(repo_dir.join("Legacy.m"), "// v2 paired structural edit\n").unwrap();

    let (states, ota, disps, restored_ack_timeout) = tokio::task::spawn_blocking(move || {
        let mut states = Vec::new();
        // Hang guard only, with no clock: at most 600 pumps of at most 100 ms each. The loop ends
        // as soon as the rebuild prompts.
        for _ in 0..600 {
            if states.contains(&OtaStateName::Prompted) {
                break;
            }
            for e in session.pump(Duration::from_millis(100)).unwrap().events {
                if let xcloom_pack::live_preview::LiveEventKind::OtaState(u) = e.kind {
                    states.push(u.state);
                }
            }
        }
        assert!(
            states.contains(&OtaStateName::Prompted),
            "no prompt after the rebuild of Legacy.m: {states:?}"
        );
        let backend = session
            .backend_mut()
            .expect("backend is home after the rebuild");
        let ota = backend.take_last_full_ota_upgrade();
        let disps = backend.poll_device_artifacts();
        let ack_to = backend.tunnel_client.ack_timeout();
        (states, ota, disps, ack_to)
    })
    .await
    .unwrap();

    dev_task.await.unwrap();

    // The device took the install prompt; it is not installed until it reports the new build.
    assert_eq!(
        states,
        vec![
            OtaStateName::Building,
            OtaStateName::Published,
            OtaStateName::Prompted
        ]
    );
    let ota = ota.expect("FullOtaUpgradeReceipt emitted");
    assert!(
        ota.device_notified,
        "paired device must be marked notified on branch_needs_full_ota ACK; error={:?}",
        ota.device_notify_error
    );
    assert!(ota.device_notify_error.is_none());
    assert_eq!(
        restored_ack_timeout, initial_ack_timeout,
        "notify_paired_device_full_ota must restore EdgeTunnelHostClient::ack_timeout"
    );

    // Confirm the unrelated voice_pin arriving before the ACK was requeued and persisted.
    let persisted_pin = disps.iter().any(|d| {
        matches!(
            d,
            artifacts::DevicePayloadDisposition::Persisted(ev)
                if matches!(&**ev, artifacts::ReceivedDeviceArtifactEvent::VoicePin { pin_id, .. } if pin_id == "pin_during_ota_handoff")
        )
    });
    assert!(
        persisted_pin,
        "requeued voice_pin must be persisted after full-OTA ACK: {disps:?}"
    );
    assert!(artifacts_dir
        .join("voice-pins/pin_during_ota_handoff.json")
        .is_file());

    srv_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm4_p0_3_preview_live_rechecks_revocation_for_inbox_after_cached_approval() {
    let (relay_router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let relay_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let artifacts_dir = td.path().join("artifacts");
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));

    let host_scalar = [0x51u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_raw = host_kp.public_key_x963();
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
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_pub = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    assert!(http
        .post(format!("{relay_base}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub,
            pair_hmac: compute_pair_hmac_hex(
                &room_token,
                &room_id,
                &host_pub_raw,
                &dev_kp.public_key_x963()
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &pair_secret,
                    &room_id,
                    &host_pub_raw,
                    &dev_kp.public_key_x963()
                )
                .unwrap()
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_raw,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();
    host_client
        .wait_for_pair(Duration::from_secs(3))
        .await
        .unwrap();

    // Approve device in room + trusted-devices.json.
    crate::tunnel_cli::execute_tunnel_approve(
        &crate::tunnel_cli::TunnelApproveOptions {
            room_id: Some(room_id.clone()),
            device: dev_fp.clone(),
        },
        &state_paths,
    )
    .await
    .unwrap();

    let send_pin = |sess: &mut xcloom_core::edge_tunnel::TunnelSessionCrypto, pin_id: &str| {
        let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";
        let payload = serde_json::to_vec(&json!({
            "kind": "voice_pin",
            "pin_id": pin_id,
            "branch_name": "feat/rev",
            "route": "SettingsView",
            "created_at_unix_ms": 1_760_000_000_000u64,
            "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
            "audio_opus_or_wav": BASE64_STD.encode(m4a),
            "transcript": "check revocation",
            "hit_element_id": "xcloom.src:App/SettingsView.swift:12:SettingsView",
            "branch_commit": "abc123",
            "live_activity_status": {"state": "queued"}
        }))
        .unwrap();
        let env = sess.seal_payload(&payload).unwrap().envelope;
        let http = http.clone();
        let url = format!("{relay_base}/v1/edge/rooms/{room_id}/device-to-host");
        let tok = room_token.clone();
        async move {
            assert!(http
                .post(url)
                .header("x-xcloom-room-token", tok)
                .json(&env)
                .send()
                .await
                .unwrap()
                .status()
                .is_success());
        }
    };

    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            room_id: room_id.clone(),
            accept_device: None,
            state_paths: state_paths.clone(),
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir.clone());

    // Poll #1 while approved -> caches `device_approved_for_inbox = true` and persists pin_before.
    send_pin(&mut dev_sess, "pin_before_revoke").await;
    let disps1 = tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap();
    let (mut backend, d1) = disps1;
    assert_eq!(d1.len(), 1);
    assert!(artifacts_dir
        .join("voice-pins/pin_before_revoke.json")
        .is_file());

    // Revoke the device!
    crate::tunnel_cli::pairing::execute_tunnel_devices(Some(&dev_fp), &state_paths).unwrap();

    // Poll #2 after revocation -> MUST reject and NOT accept pin_after_revoke.
    send_pin(&mut dev_sess, "pin_after_revoke").await;
    backend.last_inbox_poll = None;
    let d2 = tokio::task::spawn_blocking(move || backend.poll_device_artifacts())
        .await
        .unwrap();
    assert!(
        d2.is_empty(),
        "SM4-P0-3: revoked device must not deliver inbox artifacts via cached device_approved_for_inbox: {d2:?}"
    );
    assert!(
        !artifacts_dir
            .join("voice-pins/pin_after_revoke.json")
            .is_file(),
        "SM4-P0-3: revoked device artifact must not be persisted"
    );
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm4_p1_2_preview_live_and_device_ctl_share_d2h_inbox_without_stealing_acks_or_dropping_artifacts(
) {
    let (relay_router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let relay_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let artifacts_dir = td.path().join("artifacts");
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));

    let host_scalar = [0x61u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_raw = host_kp.public_key_x963();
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
            local_hub: true,
            create_room_token: None,
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_pub = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    assert!(http
        .post(format!("{relay_base}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub,
            pair_hmac: compute_pair_hmac_hex(
                &room_token,
                &room_id,
                &host_pub_raw,
                &dev_kp.public_key_x963()
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &pair_secret,
                    &room_id,
                    &host_pub_raw,
                    &dev_kp.public_key_x963()
                )
                .unwrap()
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_raw,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();
    host_client
        .wait_for_pair(Duration::from_secs(3))
        .await
        .unwrap();
    crate::tunnel_cli::execute_tunnel_approve(
        &crate::tunnel_cli::TunnelApproveOptions {
            room_id: Some(room_id.clone()),
            device: dev_fp.clone(),
        },
        &state_paths,
    )
    .await
    .unwrap();

    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            room_id: room_id.clone(),
            accept_device: Some(dev_fp.clone()),
            state_paths: state_paths.clone(),
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir.clone());

    // Direction B: Device posts voice_pin (d2h seq 1) BEFORE replying to `device act` (ack_seq=1).
    // `device_cli::tunnel_ctl` drains both while waiting for ack_seq=1; it must NOT drop voice_pin!
    let m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";
    let pin_bytes = serde_json::to_vec(&json!({
        "kind": "voice_pin",
        "pin_id": "pin_shared_inbox_1",
        "branch_name": "feat/inbox",
        "route": "HomeView",
        "created_at_unix_ms": 1_760_000_000_000u64,
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
        "audio_opus_or_wav": BASE64_STD.encode(m4a),
        "transcript": "do not drop me",
        "hit_element_id": "xcloom.src:App/HomeView.swift:10:HomeView",
        "branch_commit": "abc123",
        "live_activity_status": {"state": "queued"}
    }))
    .unwrap();
    let pin_env = dev_sess.seal_payload(&pin_bytes).unwrap().envelope;
    assert!(http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&pin_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // Pre-post the ACK for seq=1 (the exact seq `execute_tunnel_act_at` will send).
    let ack1_bytes = serde_json::to_vec(&json!({
        "ok": true,
        "kind": "act",
        "ack_seq": 1,
        "detail": "tapped_1",
    }))
    .unwrap();
    let ack1_env = dev_sess.seal_payload(&ack1_bytes).unwrap().envelope;
    assert!(http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&ack1_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    let dev_opts = crate::device_cli::tunnel_ctl::TunnelDeviceOptions {
        room_id: room_id.clone(),
        accept_device: Some(dev_fp.clone()),
        ack_timeout: Duration::from_secs(2),
    };
    let act1 = crate::device_cli::tunnel_ctl::execute_tunnel_act_at(
        &dev_opts,
        json!({"cmd": "act", "op": "tap", "target": "@e1"}),
        None,
        &state_paths,
        &|_, _| None,
    )
    .await
    .expect("device act #1 succeeds");
    assert_eq!(act1["detail"], json!("tapped_1"));

    // Now preview --live polls artifacts: voice_pin MUST NOT have been dropped by device_ctl!
    let (mut backend, d_after_act1) = tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap();
    let pin_persisted = d_after_act1.iter().any(|d| {
        matches!(
            d,
            artifacts::DevicePayloadDisposition::Persisted(ev)
                if matches!(&**ev, artifacts::ReceivedDeviceArtifactEvent::VoicePin { pin_id, .. } if pin_id == "pin_shared_inbox_1")
        )
    });
    assert!(
        pin_persisted && artifacts_dir.join("voice-pins/pin_shared_inbox_1.json").is_file(),
        "SM4-P1-2 violated: device_ctl dropped voice_pin while waiting for its own ack_seq! disps={d_after_act1:?}"
    );

    // Direction A: Device posts ACK for seq=2 (`device act #2`), and `preview --live` polls FIRST!
    // `preview --live` must route ack_seq=2 into the shared inbox instead of discarding it as IgnoredAck.
    let ack2_bytes = serde_json::to_vec(&json!({
        "ok": true,
        "kind": "act",
        "ack_seq": 2,
        "detail": "tapped_2",
    }))
    .unwrap();
    let ack2_env = dev_sess.seal_payload(&ack2_bytes).unwrap().envelope;
    assert!(http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&ack2_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    backend.last_inbox_poll = None;
    let _ = tokio::task::spawn_blocking(move || {
        let _ = backend.poll_device_artifacts();
        backend
    })
    .await
    .unwrap();

    let dev_opts2 = crate::device_cli::tunnel_ctl::TunnelDeviceOptions {
        room_id: room_id.clone(),
        accept_device: Some(dev_fp.clone()),
        ack_timeout: Duration::from_millis(250),
    };
    let act2 = crate::device_cli::tunnel_ctl::execute_tunnel_act_at(
        &dev_opts2,
        json!({"cmd": "act", "op": "tap", "target": "@e2"}),
        None,
        &state_paths,
        &|_, _| None,
    )
    .await
    .expect("SM4-P1-2 violated: preview --live stole and discarded device_ctl's ack_seq=2");
    assert_eq!(act2["detail"], json!("tapped_2"));

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm4_p1_5_preview_live_updates_room_id_after_post_rotation_502_and_follows_sibling_rotation(
) {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::middleware::{self, Next};
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicBool, Ordering};

    let token = xcloom_edge_relay::generate_edge_create_token();
    let hub = Arc::new(xcloom_edge_relay::EdgeRelayHub::new(
        xcloom_edge_relay::EdgeRelayConfig {
            create_room_token: Some(token.clone()),
            ..xcloom_edge_relay::EdgeRelayConfig::default()
        },
    ));
    let old_room_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let fail_first_new_h2d = Arc::new(AtomicBool::new(true));
    let mw_old = Arc::clone(&old_room_slot);
    let mw_fail = Arc::clone(&fail_first_new_h2d);

    let router = xcloom_edge_relay::build_edge_relay_router_with_hub(hub).layer(
        middleware::from_fn(move |req: Request<Body>, next: Next| {
            let old_slot = Arc::clone(&mw_old);
            let fail = Arc::clone(&mw_fail);
            async move {
                let old_id = old_slot.lock().unwrap().clone();
                let path = req.uri().path().to_string();
                let is_old_host_poll = req.method() == axum::http::Method::GET
                    && path.ends_with("/host-poll")
                    && !old_id.is_empty()
                    && path.contains(&old_id);
                let is_new_h2d = req.method() == axum::http::Method::POST
                    && path.ends_with("/host-to-device")
                    && !old_id.is_empty()
                    && !path.contains(&old_id);
                if is_new_h2d && fail.swap(false, Ordering::SeqCst) {
                    return (StatusCode::BAD_GATEWAY, "injected post-rotation push 502")
                        .into_response();
                }
                let resp = next.run(req).await;
                if is_old_host_poll && resp.status().is_success() {
                    let (mut parts, body) = resp.into_parts();
                    let bytes = axum::body::to_bytes(body, 4 * 1024 * 1024)
                        .await
                        .unwrap_or_default();
                    if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("room_lifetime_remaining_ms".into(), json!(60_000));
                        }
                        let new_bytes = serde_json::to_vec(&val).unwrap();
                        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                        return axum::response::Response::from_parts(parts, Body::from(new_bytes));
                    }
                    return axum::response::Response::from_parts(parts, Body::from(bytes));
                }
                resp
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let relay_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let artifacts_dir = td.path().join("artifacts");
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));

    let host_scalar = [0x71u8; 32];
    let host_kp = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let host_pub_raw = host_kp.public_key_x963();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(token.clone()))
        .with_persistent_host_scalar(Some(host_scalar))
        .with_auto_rotate(false);
    let (room_old, room_token, _, pair_payload) = host_client
        .create_room_with_keypair(&relay_base, None, host_kp)
        .await
        .unwrap();
    *old_room_slot.lock().unwrap() = room_old.clone();
    let pair_secret = pair_payload.pair_secret.clone().unwrap();
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &state_paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: &relay_base,
            host_relay_url: Some(&relay_base),
            room_id: &room_old,
            room_token: &room_token,
            host_scalar: &host_scalar,
            pair_secret: &pair_secret,
            local_hub: true,
            create_room_token: Some(&token),
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_pub = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    assert!(http
        .post(format!("{relay_base}/v1/edge/rooms/{room_old}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub.clone(),
            pair_hmac: compute_pair_hmac_hex(
                &room_token,
                &room_old,
                &host_pub_raw,
                &dev_kp.public_key_x963()
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &pair_secret,
                    &room_old,
                    &host_pub_raw,
                    &dev_kp.public_key_x963()
                )
                .unwrap()
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_raw,
            &room_old,
            Some(&pair_secret),
        )
        .unwrap();
    host_client
        .wait_for_pair(Duration::from_secs(3))
        .await
        .unwrap();
    let _ = host_client.poll_room_status_once().await.unwrap();
    assert!(host_client.room_rotation_due());

    let active_tracker = Arc::new(Mutex::new(room_old.clone()));
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            room_id: room_old.clone(),
            accept_device: Some(dev_fp.clone()),
            state_paths: state_paths.clone(),
            active_room_id: Some(Arc::clone(&active_tracker)),
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir.clone());

    let mut dylib_bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
    dylib_bytes.extend(std::iter::repeat_n(0u8, 60));

    // Device task handles rotation rm_old -> rm_new, then answers reload #2 on rm_new, then
    // handles a sibling rotation rm_new -> rm_sib and sends a voice_pin on rm_sib.
    let dev_http = http.clone();
    let dev_base = relay_base.clone();
    let dev_old = room_old.clone();
    let dev_old_tok = room_token.clone();
    let dev_kp_task = dev_kp.clone();
    let dev_pub_task = dev_pub.clone();
    let (new_room_tx, new_room_rx) = tokio::sync::oneshot::channel::<(
        String,
        String,
        String,
        xcloom_core::edge_tunnel::TunnelSessionCrypto,
    )>();
    let dev_task = tokio::spawn(async move {
        let cursor = 0u64;
        loop {
            let poll: xcloom_core::edge_tunnel::EdgePollResponse = dev_http
                .get(format!("{dev_base}/v1/edge/rooms/{dev_old}/device-poll?after_seq={cursor}&wait_ms=3000"))
                .header("x-xcloom-room-token", &dev_old_tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if let Some(item) = poll.items.into_iter().next() {
                let env: xcloom_core::edge_tunnel::TunnelEnvelope =
                    serde_json::from_value(item.envelope).unwrap();
                let xcloom_core::edge_tunnel::OpenedTunnelEnvelope::Inline(plain) =
                    dev_sess.open_envelope(&env).unwrap()
                else {
                    panic!("expected inline rotate_room");
                };
                let cmd: serde_json::Value = serde_json::from_slice(&plain).unwrap();
                assert_eq!(cmd["cmd"], "rotate_room");
                let r2 = cmd["room_id"].as_str().unwrap().to_string();
                let t2 = cmd["room_token"].as_str().unwrap().to_string();
                let s2 = cmd["pair_secret"].as_str().unwrap().to_string();
                let h2 = cmd["host_pubkey_x963_b64"].as_str().unwrap().to_string();
                let (h2_raw, _) = TunnelKeyPair::parse_peer_public_key_x963_b64(&h2).unwrap();
                assert!(dev_http
                    .post(format!("{dev_base}/v1/edge/rooms/{r2}/pair"))
                    .header("x-xcloom-room-token", &t2)
                    .json(&PairEdgeRoomRequest {
                        device_pubkey_x963_b64: dev_pub_task.clone(),
                        pair_hmac: compute_pair_hmac_hex(
                            &t2,
                            &r2,
                            &h2_raw,
                            &dev_kp_task.public_key_x963()
                        )
                        .unwrap(),
                        pair_secret_hmac: Some(
                            compute_pair_hmac_hex(
                                &s2,
                                &r2,
                                &h2_raw,
                                &dev_kp_task.public_key_x963()
                            )
                            .unwrap()
                        ),
                        pair_gate: Some(compute_relay_pair_gate_hex(&s2).unwrap()),
                    })
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .is_success());
                let ack = serde_json::to_vec(
                    &json!({"ok": true, "ack_seq": env.seq, "kind": "room_rotated"}),
                )
                .unwrap();
                let ack_env = dev_sess.seal_payload(&ack).unwrap().envelope;
                let _ = dev_http
                    .post(format!("{dev_base}/v1/edge/rooms/{dev_old}/device-to-host"))
                    .header("x-xcloom-room-token", &dev_old_tok)
                    .json(&ack_env)
                    .send()
                    .await;
                let mut sess2 = dev_kp_task
                    .derive_session_with_secret(TunnelRole::Device, &h2_raw, &r2, Some(&s2))
                    .unwrap();

                // Wait for reload #2 dylib on r2 and reply with ok dylib_reloaded!
                let c2 = 0u64;
                loop {
                    let p2: xcloom_core::edge_tunnel::EdgePollResponse = dev_http
                        .get(format!(
                            "{dev_base}/v1/edge/rooms/{r2}/device-poll?after_seq={c2}&wait_ms=2000"
                        ))
                        .header("x-xcloom-room-token", &t2)
                        .send()
                        .await
                        .unwrap()
                        .json()
                        .await
                        .unwrap();
                    if let Some(it) = p2.items.into_iter().next() {
                        let e2: xcloom_core::edge_tunnel::TunnelEnvelope =
                            serde_json::from_value(it.envelope).unwrap();
                        let _ = sess2.open_envelope(&e2).unwrap();
                        let ack2 = serde_json::to_vec(&json!({
                            "ok": true,
                            "ack_seq": e2.seq,
                            "kind": "dylib_reloaded",
                            "rebound_swift": 1,
                            "rebound_objc": 0,
                            "device_state": {
                                "schema_version": 1,
                                "install_id": "install-sm4",
                                "process_epoch": "epoch-sm4",
                                "baseline_uuid": "1A2B3C4D-0000-1111-2222-333344445555",
                                "applied_gen": 1,
                                "foreground": true
                            }
                        }))
                        .unwrap();
                        let ack2_env = sess2.seal_payload(&ack2).unwrap().envelope;
                        let _ = dev_http
                            .post(format!("{dev_base}/v1/edge/rooms/{r2}/device-to-host"))
                            .header("x-xcloom-room-token", &t2)
                            .json(&ack2_env)
                            .send()
                            .await;
                        let _ = new_room_tx.send((r2, t2, s2, sess2));
                        return;
                    }
                }
            }
        }
    });

    let link = PatchChainMeta {
        baseline_uuid: BaselineUuid::parse("1A2B3C4D-0000-1111-2222-333344445555").unwrap(),
        generation: 1,
        parent_gen: 0,
        patch_sha256: xcloom_pack::live_preview::chain_store::sha256_hex(&dylib_bytes),
    };
    // Reload #1: rotation succeeds, then post-rotation push fails with injected 502!
    let links_1 = vec![(link.clone(), dylib_bytes.clone())];
    let (mut backend, out1) = tokio::task::spawn_blocking(move || {
        let o = backend.deliver(&links_1);
        (backend, o)
    })
    .await
    .unwrap();
    assert!(
        out1.failure.is_some() && out1.acks.is_empty(),
        "reload #1 must fail on injected 502: {out1:?}"
    );
    assert_ne!(
        backend.device_gate.room_id, room_old,
        "SM4-P1-5 violated: device_gate.room_id remained stale rm_old after rotation + 502 push failure"
    );
    assert_eq!(*active_tracker.lock().unwrap(), backend.device_gate.room_id);

    // Reload #2 with relay healthy MUST succeed on rm_new!
    let links_2 = vec![(link, dylib_bytes.clone())];
    let (mut backend, out2) = tokio::task::spawn_blocking(move || {
        let o = backend.deliver(&links_2);
        (backend, o)
    })
    .await
    .unwrap();
    assert!(
        out2.failure.is_none()
            && out2.acks.len() == 1
            && out2.device.as_ref().is_some_and(|d| d.applied_gen == 1),
        "SM4-P1-5: reload #2 must succeed on rm_new, got {out2:?}"
    );

    let (rm2, _t2, _s2, _sess2) = new_room_rx.await.unwrap();
    dev_task.await.unwrap();

    // Part B: Sibling process rotates rm2 -> rm3 (removing rm2.json and updating active-tunnel.json).
    // PreviewHotTunnelBackend must follow active-tunnel.json to rm3 and receive voice_pin from rm3!
    let mut sib_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(token.clone()))
        .with_persistent_host_scalar(Some(host_scalar))
        .with_auto_rotate(false);
    let host_kp3 = TunnelKeyPair::from_secret_scalar_bytes(&host_scalar).unwrap();
    let (rm3, tok3, _, payload3) = sib_client
        .create_room_with_keypair(&relay_base, None, host_kp3)
        .await
        .unwrap();
    let sec3 = payload3.pair_secret.clone().unwrap();
    assert!(http
        .post(format!("{relay_base}/v1/edge/rooms/{rm3}/pair"))
        .header("x-xcloom-room-token", &tok3)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub,
            pair_hmac: compute_pair_hmac_hex(&tok3, &rm3, &host_pub_raw, &dev_kp.public_key_x963())
                .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(&sec3, &rm3, &host_pub_raw, &dev_kp.public_key_x963())
                    .unwrap()
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&sec3).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    sib_client
        .wait_for_pair(Duration::from_secs(3))
        .await
        .unwrap();
    let rot_sib = xcloom_sim::tunnel_client::RoomRotation {
        old_room_id: rm2.clone(),
        pair_payload: payload3,
        host_secret_scalar: host_scalar,
    };
    crate::tunnel_cli::rotation::save_rotated_room(&state_paths, &rm2, &rot_sib, &sib_client)
        .unwrap();

    let mut sess3 = dev_kp
        .derive_session_with_secret(TunnelRole::Device, &host_pub_raw, &rm3, Some(&sec3))
        .unwrap();
    let m4a3 = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";
    let pin3 = serde_json::to_vec(&json!({
        "kind": "voice_pin",
        "pin_id": "pin_after_sibling_rot",
        "branch_name": "feat/sib",
        "route": "DetailView",
        "created_at_unix_ms": 1_760_000_000_000u64,
        "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
        "audio_opus_or_wav": BASE64_STD.encode(m4a3),
        "transcript": "followed sibling rotation",
        "hit_element_id": "xcloom.src:App/DetailView.swift:9:DetailView",
        "branch_commit": "def456",
        "live_activity_status": {"state": "queued"}
    }))
    .unwrap();
    let pin3_env = sess3.seal_payload(&pin3).unwrap().envelope;
    assert!(http
        .post(format!("{relay_base}/v1/edge/rooms/{rm3}/device-to-host"))
        .header("x-xcloom-room-token", &tok3)
        .json(&pin3_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    backend.last_inbox_poll = None;
    let (backend, disps3) = tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap();
    assert_eq!(
        backend.device_gate.room_id, rm3,
        "SM4-P1-5: preview --live must follow sibling rotation to rm3"
    );
    assert_eq!(disps3.len(), 1);
    assert!(artifacts_dir
        .join("voice-pins/pin_after_sibling_rot.json")
        .is_file());

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm4_p1_2_buffered_d2h_from_wait_for_pair_survives_prematched_inbox_and_no_wait_ack() {
    use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
    use xcloom_core::edge_tunnel::{
        compute_pair_hmac_hex, compute_relay_pair_gate_hex, tunnel_key_fingerprint,
        PairEdgeRoomRequest, TunnelKeyPair, TunnelRole,
    };
    use xcloom_edge_relay::build_local_edge_relay_router;
    use xcloom_sim::EdgeTunnelHostClient;

    let (router, token) = build_local_edge_relay_router();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let relay_base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let artifacts_dir = td.path().join("artifacts");
    let state_paths = crate::tunnel_cli::TunnelStatePaths::under(&td.path().join("tunnel-state"));

    let (host_scalar, host_kp) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let host_pub_raw = host_kp.public_key_x963();
    let mut host_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(token.clone()))
        .with_auto_rotate(false);
    let (room_id, room_token, _, pair_payload) = host_client
        .create_room_with_keypair(&relay_base, None, host_kp.clone())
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
            local_hub: true,
            create_room_token: Some(&token),
        },
    )
    .unwrap();

    let dev_kp = TunnelKeyPair::generate();
    let dev_pub = dev_kp.public_key_x963_b64();
    let dev_fp = tunnel_key_fingerprint(&dev_pub).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    assert!(http
        .post(format!("{relay_base}/v1/edge/rooms/{room_id}/pair"))
        .header("x-xcloom-room-token", &room_token)
        .json(&PairEdgeRoomRequest {
            device_pubkey_x963_b64: dev_pub.clone(),
            pair_hmac: compute_pair_hmac_hex(
                &room_token,
                &room_id,
                &host_pub_raw,
                &dev_kp.public_key_x963()
            )
            .unwrap(),
            pair_secret_hmac: Some(
                compute_pair_hmac_hex(
                    &pair_secret,
                    &room_id,
                    &host_pub_raw,
                    &dev_kp.public_key_x963()
                )
                .unwrap()
            ),
            pair_gate: Some(compute_relay_pair_gate_hex(&pair_secret).unwrap()),
        })
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let mut dev_sess = dev_kp
        .derive_session_with_secret(
            TunnelRole::Device,
            &host_pub_raw,
            &room_id,
            Some(&pair_secret),
        )
        .unwrap();
    host_client
        .wait_for_pair(Duration::from_secs(3))
        .await
        .unwrap();
    crate::tunnel_cli::approve_room_device(
        &state_paths,
        &room_id,
        &dev_pub,
        Some(&dev_fp),
        &|_, _| None,
    )
    .await
    .unwrap();

    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut backend = PreviewHotTunnelBackend::new(
        &repo_dir,
        None,
        "TEAM112233".into(),
        SigningMaterial::AdHoc,
        None,
        host_client,
        LiveDeviceGate {
            room_id: room_id.clone(),
            accept_device: Some(dev_fp.clone()),
            state_paths: state_paths.clone(),
            active_room_id: None,
        },
        tokio::runtime::Handle::current(),
        cancel_rx,
    )
    .with_artifacts_dir(artifacts_dir.clone());

    // Part A: device posts ack_seq=1 AND voice_pin `pin_wfp_prematched`.
    // 1) A fresh sibling client (`device_ctl`) calls `wait_for_pair`, which buffers BOTH into RAM
    //    and advances `device_ctl`'s `after_d2h_seq`.
    // 2) BEFORE `device_ctl` calls `wait_for_shared_inbox_json_reply`, `preview --live` polls the
    //    relay and parks `ack_seq=1` in `<rid>.inbox.jsonl` (so `device_ctl` hits the pre-matched
    //    inbox branch!).
    // 3) Meanwhile device posts a SECOND `voice_pin` (`pin_buffered_only`) ONLY seen by `device_ctl`
    //    during `wait_for_pair` after `preview --live` already parked `ack_seq=1`!
    let ack1 = serde_json::to_vec(&json!({
        "ok": true,
        "ack_seq": 1,
        "kind": "ui_action",
        "detail": "prematched_ok"
    }))
    .unwrap();
    let ack1_env = dev_sess.seal_payload(&ack1).unwrap().envelope;
    assert!(http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&ack1_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // `preview --live` polls and parks `ack_seq=1` in `<rid>.inbox.jsonl` (relay cursor -> 1).
    backend.last_inbox_poll = None;
    let (mut backend, d0) = tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap();
    assert!(d0.is_empty());

    // Device now posts a `voice_pin` (relay seq 2).
    let make_pin = |id: &str| {
        serde_json::to_vec(&json!({
            "kind": "voice_pin",
            "pin_id": id,
            "created_at_unix_ms": 1_760_000_000_000u64,
            "circle_norm_rect": {"x": 0.1, "y": 0.2, "width": 0.3, "height": 0.2},
            "audio_opus_or_wav": BASE64_STD.encode(b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00"),
            "transcript": id,
            "hit_element_id": "xcloom.src:App/View.swift:7:View",
            "branch_commit": "abc123",
            "live_activity_status": {"state": "queued"}
        }))
        .unwrap()
    };
    let pin_wfp_env = dev_sess
        .seal_payload(&make_pin("pin_wfp_prematched"))
        .unwrap()
        .envelope;
    assert!(http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&pin_wfp_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // `device_ctl` attaches from saved state (after_d2h_relay_seq=1) and calls `wait_for_pair`,
    // which opens relay seq 2 (`pin_wfp_prematched`) into RAM and advances `after_d2h_seq=2`.
    let saved_now = crate::tunnel_cli::load_saved_tunnel_room_from_paths(
        &state_paths.rooms_dir,
        &state_paths.active_file,
        Some(&room_id),
    )
    .unwrap();
    let mut ctl_client = EdgeTunnelHostClient::new()
        .unwrap()
        .with_auto_rotate(false)
        .with_restored_state(&saved_now.session_state)
        .unwrap();
    ctl_client
        .attach_existing_room(
            &relay_base,
            &room_id,
            &room_token,
            host_kp.clone(),
            Some(&pair_secret),
        )
        .unwrap();
    ctl_client
        .wait_for_pair(Duration::from_secs(3))
        .await
        .unwrap();
    assert!(
        ctl_client.has_buffered_d2h_payloads(),
        "wait_for_pair must have buffered pin_wfp_prematched in RAM"
    );

    // Even WITHOUT `sync_room_tx_state_at`, `wait_for_shared_inbox_json_reply` hits pre-matched
    // `ack_seq=1` in `<rid>.inbox.jsonl` AND must still flush `pin_wfp_prematched` from RAM!
    let reply = artifacts::wait_for_shared_inbox_json_reply(
        &state_paths,
        &room_id,
        &mut ctl_client,
        1,
        "ui_action",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(reply["detail"], json!("prematched_ok"));
    assert!(
        !ctl_client.has_buffered_d2h_payloads(),
        "SM4-P1-2: wait_for_shared_inbox_ack_payload must flush buffered RAM payloads even on pre-matched inbox hit"
    );

    // Verify `preview --live` receives `pin_wfp_prematched` from `<rid>.inbox.jsonl` (even though
    // `after_d2h_relay_seq` already advanced to 2 and trimmed relay seq 2)!
    backend.last_inbox_poll = None;
    let (mut backend, d1) = tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap();
    assert_eq!(
        d1.len(),
        1,
        "SM4-P1-2: preview --live must receive pin_wfp_prematched: {d1:?}"
    );
    assert!(artifacts_dir
        .join("voice-pins/pin_wfp_prematched.json")
        .is_file());

    // Part B: `tunnel push-dylib --no-wait-ack` (`ack_timeout = None`) buffers a `voice_pin`
    // during `wait_for_pair` and persists `after_d2h_relay_seq` without waiting for an ACK;
    // the buffered `voice_pin` must STILL survive into `<rid>.inbox.jsonl` + default artifacts dir!
    let pin_nowait_env = dev_sess
        .seal_payload(&make_pin("pin_no_wait_ack"))
        .unwrap()
        .envelope;
    assert!(http
        .post(format!(
            "{relay_base}/v1/edge/rooms/{room_id}/device-to-host"
        ))
        .header("x-xcloom-room-token", &room_token)
        .json(&pin_nowait_env)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    let dylib_file = td.path().join("patch_nowait.dylib");
    let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe];
    macho.extend(std::iter::repeat_n(0u8, 60));
    fs::write(&dylib_file, &macho).unwrap();
    let push_out = crate::tunnel_cli::push_dylib_with(
        &crate::tunnel_cli::TunnelPushOptions {
            dylib_path: dylib_file,
            room_id: Some(room_id.clone()),
            accept_device: Some(dev_fp.clone()),
            no_wait_ack: true,
            ..Default::default()
        },
        &state_paths,
        None,
        &|_, _| None,
    )
    .await
    .unwrap();
    assert_eq!(push_out["ok"], json!(true));

    // Default room preview-artifacts dir must have persisted `pin_no_wait_ack` immediately, AND
    // `preview --live` must also pick it up from `<rid>.inbox.jsonl`!
    let default_dir = artifacts::default_room_preview_artifacts_dir(&state_paths, &room_id);
    assert!(
        default_dir
            .join("voice-pins/pin_no_wait_ack.json")
            .is_file(),
        "SM4-P1-2: --no-wait-ack must persist buffered voice_pin to default preview-artifacts dir"
    );
    backend.last_inbox_poll = None;
    let (_backend, d2) = tokio::task::spawn_blocking(move || {
        let d = backend.poll_device_artifacts();
        (backend, d)
    })
    .await
    .unwrap();
    assert_eq!(
        d2.len(),
        1,
        "SM4-P1-2: preview --live must receive pin_no_wait_ack after --no-wait-ack push: {d2:?}"
    );
    assert!(artifacts_dir
        .join("voice-pins/pin_no_wait_ack.json")
        .is_file());

    srv.abort();
}
