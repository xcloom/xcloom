use super::repackage::repackage_preview_for_needs_full_ota;
use super::repackage::{
    cached_ios_dev_overlay_source_hash, compute_ios_hot_kernel_cache_key, HotKernelCacheKeyInputs,
};
use super::session::apply_live_summary_to_report;
use super::session::execute_preview_internal;
use super::session::resolve_effective_no_runtime;
use super::session::LocalPreviewRoomCleanupGuard;
use super::signing::resolve_preview_signing_from_store;
use super::signing::try_match_cached_cert_for_explicit_profile;
use super::signing::ExplicitProfileStoreLookup;
use super::source_app::build_preview_local_build_options;
use super::source_app::{
    build_preview_local_build_options_with_context, extract_preview_built_app_path,
    preview_build_should_use_local_keychain_adhoc_inspect, preview_signs_with_explicit_material,
    PreviewLocalBuildFallbackContext,
};
use super::tunnel_plan::relay_credentials_missing_error_for;
use super::*;
use crate::ota_cli::{no_redirect_http_client, unpack_ipa_for_ota};
use axum::extract::Path as AxumPath;
use axum::http::HeaderValue;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use plist::{Dictionary, Value as PlistValue};
use serde_json::{json, Value};
use xcloom_branches::XCLOOM_BRANCH_RUNTIME_C;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
use xcloom_sign::{
    format_dev_suffix_profile_mismatch_error, LocalKeychainIdentity, ProvisioningProfileMeta,
};
use xcloom_test_support::PlistWriteNoSyncExt;
use xcloom_worker::LocalBuildEngine;

pub(super) fn make_dev_profile(
    team_id: &str,
    app_id: &str,
    udids: &[&str],
    certs: &[&[u8]],
) -> Vec<u8> {
    make_device_profile(team_id, app_id, udids, certs, true)
}

/// A Development (`get_task_allow`) or Ad Hoc device profile.
pub(super) fn make_device_profile(
    team_id: &str,
    app_id: &str,
    udids: &[&str],
    certs: &[&[u8]],
    get_task_allow: bool,
) -> Vec<u8> {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        PlistValue::String(app_id.to_string()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        PlistValue::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), PlistValue::Boolean(get_task_allow));

    let mut root = Dictionary::new();
    root.insert("Name".into(), PlistValue::String("Preview Dev".into()));
    // Real profiles always carry a UUID; one per distinct fixture keeps them apart.
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut h, app_id.as_bytes());
    sha2::Digest::update(&mut h, [u8::from(get_task_allow)]);
    for c in certs {
        sha2::Digest::update(&mut h, c);
    }
    let d = hex::encode(sha2::Digest::finalize(h));
    root.insert(
        "UUID".into(),
        PlistValue::String(format!(
            "{}-{}-{}-{}-{}",
            &d[..8],
            &d[8..12],
            &d[12..16],
            &d[16..20],
            &d[20..32]
        )),
    );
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

pub(super) fn synth_test_macho_arm64() -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes());
    bin[16..20].copy_from_slice(&2u32.to_le_bytes());
    bin[20..24].copy_from_slice(&(152u32 + 72).to_le_bytes());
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
    bin[c1..c1 + 8][4..8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
    bin
}

#[tokio::test]
async fn preview_end_to_end_prepare_only_verifies_macho_lc_load_dylib_plist_udid_and_single_claim()
{
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let mut _env = xcloom_test_support::EnvGuard::new();
    _env.set("XCLOOM_LOCAL_CACHE_DIR", &cache_dir)
        .set("XCLOOM_CACHE_DIR", &cache_dir);
    let src_dir = td.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let app_dir = td.path().join("PreviewDemo.app");
    fs::create_dir_all(&app_dir).unwrap();

    let macho_bytes = synth_test_macho_arm64();
    fs::write(app_dir.join("PreviewDemo"), &macho_bytes).unwrap();
    let rt_dylib = src_dir.join("libXCLoomHotKernel.dylib");
    fs::write(&rt_dylib, &macho_bytes).unwrap();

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
        PlistValue::String("1.2.0".into()),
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

    // 1. Loopback / 127.0.0.1 / HTTP relay URLs MUST fail explicitly!
    for bad in [
        "https://127.0.0.1:8443",
        "https://localhost:8443",
        "http://relay.example.com",
    ] {
        let err = execute_preview(
            &PreviewOptions {
                target: Some(app_dir.clone()),
                cert: Some(cert_path.clone()),
                key: Some(key_path.clone()),
                profile: Some(prof_path.clone()),
                runtime_dylib: Some(rt_dylib.clone()),
                relay_url: Some(bad.into()),
                prepare_only: Some(td.path().join("bad_stage")),
                ..PreviewOptions::default()
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED"),
            "expected public https error for {bad}, got: {err:#}"
        );
    }

    // 2. Unprovisioned --device-udid MUST return explicit UDID + Developer Mode reboot guidance!
    let udid_err = execute_preview(
        &PreviewOptions {
            target: Some(app_dir.clone()),
            cert: Some(cert_path.clone()),
            key: Some(key_path.clone()),
            profile: Some(prof_path.clone()),
            runtime_dylib: Some(rt_dylib.clone()),
            device_udid: Some("00008130-9999999999999999".into()),
            relay_url: Some("https://preview.xcloom.example.com".into()),
            prepare_only: Some(td.path().join("udid_stage")),
            ..PreviewOptions::default()
        },
        false,
    )
    .await
    .unwrap_err();
    let udid_msg = format!("{udid_err:#}");
    assert!(
        udid_msg.contains("XCLOOM-PREVIEW-UDID-UNPROVISIONED"),
        "{udid_msg}"
    );
    assert!(
        udid_msg.contains("--device 00008130-9999999999999999:iPhone"),
        "{udid_msg}"
    );
    assert!(udid_msg.contains("Developer Mode"), "{udid_msg}");

    // 3. Valid --prepare-only stages .dev app, injects LC_LOAD_DYLIB + pairing plist, passes Apple codesign, and renders QR!
    let out_stage = td.path().join("prepared");
    let rep = execute_preview(
        &PreviewOptions {
            target: Some(app_dir.clone()),
            cert: Some(cert_path.clone()),
            key: Some(key_path.clone()),
            profile: Some(prof_path.clone()),
            runtime_dylib: Some(rt_dylib.clone()),
            device_udid: Some("00008130-0011223344556677".into()),
            relay_url: Some("https://preview.xcloom.example.com".into()),
            prepare_only: Some(out_stage.clone()),
            ..PreviewOptions::default()
        },
        false,
    )
    .await
    .unwrap();

    assert_eq!(rep["ok"], json!(true));
    assert_eq!(rep["status"], json!("prepared"));
    assert_eq!(rep["bundle_id"], json!("com.acme.previewdemo.dev"));
    assert_eq!(rep["injected_runtime_dylib"], json!(true));
    let itms = rep["itms_services_url"].as_str().unwrap();
    assert!(itms.starts_with("itms-services://?action=download-manifest&url=https%3A%2F%2Fpreview.xcloom.example.com%2Fota%2Fclaim%2F"));
    assert!(!itms.contains("127.0.0.1"));
    assert!(!itms.contains("localhost"));
    let install_url = rep["install_url"].as_str().unwrap();
    let expected_qr =
        crate::qr::encode_qr_matrix(install_url.as_bytes(), crate::qr::QrEcLevel::M).unwrap();
    let itms_qr = crate::qr::encode_qr_matrix(itms.as_bytes(), crate::qr::QrEcLevel::M).unwrap();
    let qr_txt = rep["qr_utf8"].as_str().unwrap();
    assert!(qr_txt.contains('█'));
    assert_eq!(qr_txt, crate::qr::render_qr_utf8_half_blocks(&expected_qr));
    assert_ne!(
        qr_txt,
        crate::qr::render_qr_utf8_half_blocks(&itms_qr),
        "preview QR must encode install_url (Safari page), not itms-services://"
    );
    let qr_png_path = PathBuf::from(rep["qr_png_path"].as_str().unwrap());
    let qr_svg_path = PathBuf::from(rep["qr_svg_path"].as_str().unwrap());
    assert!(qr_png_path.is_file());
    assert!(qr_svg_path.is_file());
    assert!(fs::read(&qr_png_path)
        .unwrap()
        .starts_with(b"\x89PNG\r\n\x1a\n"));

    let dev_app = out_stage.join("Payload/PreviewDemo.app");
    let dylib_loads =
        xcloom_core::macho::parse_macho_dylib_loads(&dev_app.join("PreviewDemo")).unwrap();
    assert!(dylib_loads
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomHotKernel.dylib"));

    let (dev_pl, _) = read_plist_preserving_format(&dev_app.join("Info.plist")).unwrap();
    assert!(dev_pl
        .get("XCLoomHostPubkey")
        .and_then(PlistValue::as_string)
        .is_some_and(|s| !s.is_empty()));
    // `--runtime-dylib` embeds the kernel alone: nothing in the app asks for the microphone or
    // camera, so the overlay's usage descriptions are not added.
    assert!(!dev_app
        .join("Frameworks")
        .join(xcloom_sim::XCLOOM_DEV_OVERLAY_DYLIB_NAME)
        .exists());
    for key_name in ["NSMicrophoneUsageDescription", "NSCameraUsageDescription"] {
        assert!(
            dev_pl.get(key_name).is_none(),
            "{key_name} without the overlay"
        );
    }
    // R-2: the IPA goes to the relay and to anyone with the install link, so it never carries
    // the room token or pair secret (nor a partial pairing set the runtime would reject).
    for secret_key in [
        "XCLoomRoomToken",
        "XCLoomPairSecret",
        "XCLoomTunnelURL",
        "XCLoomRoomID",
    ] {
        assert!(
            dev_pl.get(secret_key).is_none(),
            "{secret_key} must not be written into the .dev Info.plist"
        );
    }
    // The app registers `xcloom` so the pairing link opens it; the runtime handles the URL.
    let url_schemes: Vec<&str> = dev_pl
        .get("CFBundleURLTypes")
        .and_then(PlistValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(PlistValue::as_dictionary)
        .filter_map(|d| d.get("CFBundleURLSchemes").and_then(PlistValue::as_array))
        .flatten()
        .filter_map(PlistValue::as_string)
        .collect();
    assert!(url_schemes.contains(&"xcloom"), "{url_schemes:?}");
    // The pairing link is handed out of band instead: a private file, never the report itself.
    let link_file = PathBuf::from(rep["pairing"]["pair_link_file"].as_str().unwrap());
    let link = fs::read_to_string(&link_file).unwrap();
    assert!(
        link.starts_with("xcloom://edge-pair?relay=https%3A%2F%2Fpreview.xcloom.example.com&room=")
    );
    let secret = link
        .trim()
        .split("&secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    assert!(secret.len() >= 32);
    // Device contract (hot_agent_core.swift `XCLoomTunnelPairingConfig(pairingURL:)` and
    // hot_agent_branches.swift `XCLoomPairingLink.validationError`): https relay, room, token,
    // secret, and a required `host_pub` that is a base64 X9.63 P-256 key.
    let query: BTreeMap<String, String> = link
        .trim()
        .split_once('?')
        .unwrap()
        .1
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| {
            let mut out = Vec::new();
            let b = v.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' && i + 2 < b.len() {
                    out.push(u8::from_str_radix(&v[i + 1..i + 3], 16).unwrap());
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            (k.to_string(), String::from_utf8(out).unwrap())
        })
        .collect();
    for key in ["relay", "room", "token", "secret", "host_pub"] {
        assert!(
            query.get(key).is_some_and(|v| !v.is_empty()),
            "pairing link lacks {key}"
        );
    }
    assert!(query["relay"].starts_with("https://"));
    xcloom_core::edge_tunnel::TunnelKeyPair::parse_peer_public_key_x963_b64(&query["host_pub"])
        .expect("host_pub must be a base64 X9.63 P-256 public key");
    assert_eq!(
        rep["pairing"]["host_fingerprint"].as_str(),
        Some(
            xcloom_core::edge_tunnel::tunnel_key_fingerprint(&query["host_pub"])
                .unwrap()
                .as_str()
        )
    );
    // Without the overlay there is no approval sheet to promise.
    let note = rep["pairing"]["note"].as_str().unwrap();
    assert!(
        note.starts_with("Zero-overlay mode") && !note.contains("approval sheet"),
        "{note}"
    );
    assert!(
        !rep.to_string().contains(&secret),
        "pair secret leaked into the report"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&link_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Verify persisted host keypair in --prepare-only can actually answer E2EE for Info.plist!
    let room_key_path = PathBuf::from(rep["host_room_key_path"].as_str().unwrap());
    assert!(
        room_key_path.is_file(),
        "persisted host room key must exist"
    );
    let saved_key_json: Value = serde_json::from_slice(&fs::read(&room_key_path).unwrap()).unwrap();
    let scalar_bytes: [u8; 32] = hex::decode(saved_key_json["host_secret_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let recovered_kp =
        xcloom_core::edge_tunnel::TunnelKeyPair::from_secret_scalar_bytes(&scalar_bytes).unwrap();
    assert_eq!(
        recovered_kp.public_key_x963_b64(),
        dev_pl
            .get("XCLoomHostPubkey")
            .and_then(PlistValue::as_string)
            .unwrap()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out_stage).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for secret_file in [
            out_stage.join("app-dev.ipa"),
            out_stage.join("manifest.plist"),
            out_stage.join("preview-report.json"),
            out_stage.join("qr.txt"),
            room_key_path.clone(),
        ] {
            assert_eq!(
                fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777,
                0o600,
                "secret file {} must be 0600",
                secret_file.display()
            );
        }
    }

    assert!(xcloom_sign::verify_signature_pure(&dev_app).unwrap().valid);
    assert!(
        xcloom_sign::verify_signature_pure(&dev_app.join("Frameworks/libXCLoomHotKernel.dylib"))
            .unwrap()
            .valid
    );

    // 4. Verify single-claim manifest + IPA claim/TTL/retirement + hardened needs-full-ota!
    let mat = SigningMaterial::from_files(&cert_path, &key_path, None).unwrap();
    let canonical_app = fs::canonicalize(&app_dir).unwrap();
    let resign_lock = Arc::new(std::sync::OnceLock::new());
    let _ = resign_lock.set(PreviewResignContext {
        stage_dir: out_stage.clone(),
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
        signing_material: mat,
        keychain_plan: None,
        device_udid: None,
        allowed_targets: BTreeMap::from([("default".into(), canonical_app)]),
    });
    let ipa_file = out_stage.join("app-dev.ipa");
    let ipa_len = fs::metadata(&ipa_file).unwrap().len();
    let once_notify = Arc::new(Notify::new());
    let hub = PreviewHubState {
        slot: Arc::new(Mutex::new(PreviewClaimSlot {
            claim_token: "claim-tok-initial".into(),
            claimed: false,
            claimed_at: None,
            ipa_retired: false,
            ipa_size: ipa_len,
            downloaded_ranges: Vec::new(),
            expires_at: Instant::now() + PREVIEW_CLAIM_TTL,
            artifact: OtaArtifact {
                token: "ipa-tok-initial".into(),
                ipa_path: ipa_file,
                bundle_id: "com.acme.previewdemo.dev".into(),
                version: "1.2.0".into(),
                title: "PreviewDemo Dev".into(),
                ..Default::default()
            },
            public_base_url: "https://preview.xcloom.example.com".into(),
        })),
        upgrade_token: "upg-secret".into(),
        resign_ctx: resign_lock,
        once_notify: once_notify.clone(),
    };
    use tower::ServiceExt;
    let router = build_preview_router_with_token(hub.clone()).0;

    // Before manifest claim, IPA download MUST be refused (410 Gone)!
    let ipa_before_claim = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_before_claim.status(), StatusCode::GONE);

    // First manifest GET claims the slot (200); iOS may fetch it again while the same install
    // is still downloading (200), and only after the download completes is it gone (410).
    let r1 = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ota/claim/claim-tok-initial/manifest.plist")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ota/claim/claim-tok-initial/manifest.plist")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // After manifest claim: HEAD succeeds without retiring; partial ranges succeed until full
    // byte coverage completes, then the IPA retires (410 Gone) and wakes `once_notify`!
    let ipa_head = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::HEAD)
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_head.status(), StatusCode::OK);

    let ipa_part1 = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .header(header::RANGE, "bytes=0-15")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_part1.status(), StatusCode::PARTIAL_CONTENT);
    let part1_bytes = axum::body::to_bytes(ipa_part1.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(part1_bytes.len(), 16);

    // Dropping a partial response BEFORE streaming its body must NOT retire the IPA or wake `--once`!
    let ipa_part2_aborted = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .header(header::RANGE, "bytes=16-")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_part2_aborted.status(), StatusCode::PARTIAL_CONTENT);
    drop(ipa_part2_aborted);
    assert!(
        !hub.slot.lock().unwrap().ipa_retired,
        "IPA must NOT be retired before body finishes streaming"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(40), once_notify.notified())
            .await
            .is_err(),
        "--once must NOT fire when IPA body stream was dropped mid-download"
    );

    // Retrying range 2 and streaming it to EOF MUST retire the IPA and wake `--once`!
    let ipa_part2 = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .header(header::RANGE, "bytes=16-")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_part2.status(), StatusCode::PARTIAL_CONTENT);
    assert!(
        !hub.slot.lock().unwrap().ipa_retired,
        "IPA must remain active while response body has not yet been streamed"
    );
    let part2_bytes = axum::body::to_bytes(ipa_part2.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!((part1_bytes.len() + part2_bytes.len()) as u64, ipa_len);
    // Full range completion after body EOF must wake `--once` immediately (permit stored).
    tokio::time::timeout(Duration::from_secs(1), once_notify.notified())
        .await
        .expect("full IPA download must notify --once completion after body finishes streaming");

    // Once full IPA bytes have been served, subsequent IPA requests return 410 Gone!
    let ipa_after_retire = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_after_retire.status(), StatusCode::GONE);
    let manifest_after_retire = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ota/claim/claim-tok-initial/manifest.plist")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manifest_after_retire.status(), StatusCode::GONE);

    // A passed download window also rejects the IPA even if claimed & unretired.
    {
        let mut g = hub.slot.lock().unwrap();
        g.ipa_retired = false;
        g.claimed_at =
            Some(Instant::now() - preview_ipa_download_window(g.ipa_size) - Duration::from_secs(1));
    }
    let ipa_expired = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ipa/ipa-tok-initial/app.ipa")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ipa_expired.status(), StatusCode::GONE);

    // 5. Hardened `/v1/preview/needs-full-ota` HTTP tests:
    //    (a) missing auth -> 401
    let unauth = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/preview/needs-full-ota")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"branch_id":"feat-x"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    //    (b) arbitrary `app_path` in JSON is rejected (deny_unknown_fields -> 422)!
    let bad_field = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/preview/needs-full-ota")
                .header(header::AUTHORIZATION, "Bearer upg-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    r#"{"app_path":"/Applications/Arbitrary.app"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_field.status(), StatusCode::UNPROCESSABLE_ENTITY);

    //    (c) unregistered target_id -> 403 Forbidden with sanitized body (no host paths!)
    let unreg = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/preview/needs-full-ota")
                .header(header::AUTHORIZATION, "Bearer upg-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"target_id":"not-registered"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unreg.status(), StatusCode::FORBIDDEN);
    let unreg_bytes = axum::body::to_bytes(unreg.into_body(), 16 * 1024)
        .await
        .unwrap();
    let unreg_txt = String::from_utf8_lossy(&unreg_bytes);
    assert!(
        unreg_txt.contains("unregistered_preview_target"),
        "{unreg_txt}"
    );
    assert!(
        !unreg_txt.contains(&td.path().display().to_string()),
        "error leaked host path: {unreg_txt}"
    );

    //    (d) valid authenticated request for registered target succeeds via spawn_blocking!
    let ok_http = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/preview/needs-full-ota")
                .header(header::AUTHORIZATION, "Bearer upg-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"branch_id":"feat-checkout"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_http.status(), StatusCode::OK);
    let ok_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(ok_http.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ok_body["ok"], json!(true));
    assert!(ok_body["itms_services_url"]
        .as_str()
        .unwrap()
        .contains("https%3A%2F%2Fpreview.xcloom.example.com%2Fota%2Fclaim%2F"));

    // Direct call also enforces allowlist: unregistered app dir must fail, registered succeeds.
    let outside_app = td.path().join("Outside.app");
    fs::create_dir_all(&outside_app).unwrap();
    assert!(repackage_preview_for_needs_full_ota(&hub, &outside_app, Some("evil")).is_err());

    let upgraded =
        repackage_preview_for_needs_full_ota(&hub, &app_dir, Some("feat-checkout")).unwrap();
    assert_eq!(upgraded["ok"], json!(true));
    assert!(upgraded["itms_services_url"]
        .as_str()
        .unwrap()
        .contains("https%3A%2F%2Fpreview.xcloom.example.com%2Fota%2Fclaim%2F"));

    // 5. Relay mode has no local hub: the same re-sign is uploaded to the relay under a new
    //    capability token, and the receipt points at the relay.
    let uploads: Arc<Mutex<Vec<(String, String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let manifests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (rec, rec_manifest) = (uploads.clone(), manifests.clone());
    let relay_app = axum::Router::new().route(
        "/v1/ota/bundles/{cap}/{asset}",
        axum::routing::put(
            move |axum::extract::Path((cap, asset)): axum::extract::Path<(String, String)>,
                  body: axum::body::Bytes| {
                let (rec, rec_manifest) = (rec.clone(), rec_manifest.clone());
                async move {
                    if asset == "manifest.plist" {
                        rec_manifest
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&body).into_owned());
                    }
                    rec.lock().unwrap().push((cap, asset, body.len()));
                    StatusCode::OK
                }
            },
        ),
    );
    // The rebuilt app says 4.2.0; the first preview's 3.1.0 must not be advertised.
    let mut info = plist::Value::from_file(app_dir.join("Info.plist"))
        .unwrap()
        .into_dictionary()
        .unwrap();
    info.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("4.2.0".into()),
    );
    plist::Value::Dictionary(info)
        .write_xml_nosync(app_dir.join("Info.plist"))
        .unwrap();
    let repack_dirs = |stage: &Path| {
        fs::read_dir(stage)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("repack-"))
            .count()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", listener.local_addr().unwrap());
    let relay_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_app).await;
    });
    let ctx = hub.resign_ctx.get().unwrap();
    let relay_cfg = Arc::new(super::RelayFullOta {
        resign: PreviewResignContext {
            stage_dir: ctx.stage_dir.clone(),
            team_id: ctx.team_id.clone(),
            bundle_id_suffix: ctx.bundle_id_suffix.clone(),
            packaging: Default::default(),
            entitlements_policy: ctx.entitlements_policy,
            profile_path: ctx.profile_path.clone(),
            extra_profile_paths: Vec::new(),
            runtime_dylibs: ctx.runtime_dylibs.clone(),
            verified_runtime_dylibs: ctx.verified_runtime_dylibs.clone(),
            tunnel_pairing_plist: ctx.tunnel_pairing_plist.clone(),
            signing_material: ctx.signing_material.clone(),
            keychain_plan: None,
            device_udid: None,
            allowed_targets: ctx.allowed_targets.clone(),
        },
        relay_api_base: relay_origin.clone(),
        public_base_url: "https://relay.example.com".into(),
        relay_token: "relay-tok".into(),
        version: "3.1.0".into(),
        ttl_secs: 86_400,
        pair_claim_id: None,
    });
    let repacks_before = repack_dirs(&ctx.stage_dir);
    let receipt = super::republish_full_ota_to_relay(
        relay_cfg.clone(),
        Some("default".into()),
        None,
        "structural edit",
    )
    .await
    .unwrap();
    assert_eq!(
        repack_dirs(&ctx.stage_dir),
        repacks_before,
        "the uploaded copy is not kept"
    );
    let manifest = manifests.lock().unwrap()[0].clone();
    assert!(
        manifest.contains("<string>4.2.0</string>") && !manifest.contains("3.1.0"),
        "{manifest}"
    );
    let ups = uploads.lock().unwrap().clone();
    let assets: Vec<&str> = ups.iter().map(|(_, a, _)| a.as_str()).collect();
    assert!(
        assets.contains(&"app.ipa") && assets.contains(&"manifest.plist"),
        "{ups:?}"
    );
    let cap = &ups[0].0;
    assert!(
        cap.starts_with("prv_") && ups.iter().all(|(c, _, _)| c == cap),
        "{ups:?}"
    );
    assert!(ups.iter().all(|(_, _, n)| *n > 0), "{ups:?}");
    assert_eq!(
        receipt.install_url,
        format!("https://relay.example.com/ota/{cap}/install")
    );
    assert_eq!(
        receipt.manifest_url,
        format!("https://relay.example.com/ota/{cap}/manifest.plist")
    );
    assert!(receipt
        .itms_services_url
        .contains("https%3A%2F%2Frelay.example.com%2Fota%2F"));
    assert_eq!(receipt.trigger_reason, "structural edit");
    assert!(receipt.qr_png_path.as_ref().is_some_and(|p| p.is_file()));
    // A second upgrade gets its own link; an unregistered target is refused, nothing uploaded.
    let again = super::republish_full_ota_to_relay(relay_cfg.clone(), None, None, "again")
        .await
        .unwrap();
    assert_ne!(again.install_url, receipt.install_url);
    let before = uploads.lock().unwrap().len();
    let err = super::republish_full_ota_to_relay(relay_cfg, Some("evil".into()), None, "x")
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("not in the preview re-sign allowlist"),
        "{err:#}"
    );
    assert_eq!(uploads.lock().unwrap().len(), before);
    relay_srv.abort();
}

#[tokio::test]
async fn preview_relay_url_publishes_real_bundle_and_every_emitted_url_returns_http_200() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let mut _env = xcloom_test_support::EnvGuard::new();
    _env.set("XCLOOM_LOCAL_CACHE_DIR", &cache_dir)
        .set("XCLOOM_CACHE_DIR", &cache_dir);
    let src_dir = td.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let app_dir = td.path().join("RelayDemo.app");
    fs::create_dir_all(&app_dir).unwrap();

    let macho_bytes = synth_test_macho_arm64();
    fs::write(app_dir.join("RelayDemo"), &macho_bytes).unwrap();
    let rt_dylib = src_dir.join("libXCLoomHotKernel.dylib");
    fs::write(&rt_dylib, &macho_bytes).unwrap();

    let mut pl = Dictionary::new();
    pl.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("RelayDemo".into()),
    );
    pl.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.acme.relaydemo".into()),
    );
    pl.insert(
        "CFBundleDisplayName".into(),
        PlistValue::String("RelayDemo".into()),
    );
    pl.insert("CFBundleVersion".into(), PlistValue::String("1".into()));
    pl.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String("2.0.0".into()),
    );
    write_plist_with_format(&app_dir.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Relay", "US").unwrap();
    let cert_path = td.path().join("dev.cer");
    let key_path = td.path().join("dev.key");
    fs::write(&cert_path, &cert).unwrap();
    fs::write(&key_path, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_path = td.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        make_dev_profile(
            "TEAMREL001",
            "TEAMREL001.com.acme.relaydemo.dev",
            &["00008130-RELAY0001"],
            &[&cert],
        ),
    )
    .unwrap();

    // 1. Without a relay token (including `--once`), a third-party `--relay-url` fails before
    //    any upload with XCLOOM-PREVIEW-RELAY-TOKEN-REQUIRED, never with a fabricated
    //    `"status":"serving"` or 404 URLs.
    for once_flag in [false, true] {
        let err = execute_preview_internal(
            &PreviewOptions {
                target: Some(app_dir.clone()),
                cert: Some(cert_path.clone()),
                key: Some(key_path.clone()),
                profile: Some(prof_path.clone()),
                runtime_dylib: Some(rt_dylib.clone()),
                tunnel: "relay".into(),
                relay_url: Some("https://relay.example.com".into()),
                relay_token: None,
                once: once_flag,
                ..PreviewOptions::default()
            },
            false,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").starts_with("XCLOOM-PREVIEW-RELAY-TOKEN-REQUIRED: "),
            "expected relay token error for once={once_flag}, got: {err:#}"
        );
    }

    // 2. Stand up a real local HTTP server implementing Cloudflare Worker's exact routes:
    //    - POST /v1/edge/rooms (Bearer auth)
    //    - PUT /v1/ota/bundles/:cap/:asset (Bearer auth)
    //    - GET|HEAD /ota/:cap/install, /ota/:cap/manifest.plist, /ota/:cap/app.ipa (200 & 206)
    let expected_tok = "relay-upload-secret-tok";
    type RelayAssetStore = Arc<Mutex<BTreeMap<(String, String), (String, Vec<u8>)>>>;
    let store: RelayAssetStore = Arc::new(Mutex::new(BTreeMap::new()));

    let store_put = store.clone();
    let store_get = store.clone();
    let relay_router = Router::new()
        .route(
            "/v1/edge/rooms",
            post({
                move |headers: HeaderMap, Json(body): Json<Value>| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {expected_tok}") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let Some(host_pub) = body["host_pubkey_x963_b64"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                    else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "room_id": "rm_relaytest01",
                            "room_token": "rtk_relaytest01",
                            "host_pubkey_x963_b64": host_pub,
                            "expires_in_secs": 900,
                        })),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/v1/ota/bundles/{cap}/{asset}",
            axum::routing::put(
                move |headers: HeaderMap,
                      AxumPath((cap, asset)): AxumPath<(String, String)>,
                      body: axum::body::Bytes| {
                    let st = store_put.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != format!("Bearer {expected_tok}") {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let ctype = headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("application/octet-stream")
                            .to_string();
                        st.lock()
                            .unwrap()
                            .insert((cap.clone(), asset.clone()), (ctype, body.to_vec()));
                        (
                            StatusCode::OK,
                            Json(json!({"ok": true, "cap_token": cap, "asset": asset})),
                        )
                            .into_response()
                    }
                },
            ),
        )
        .route(
            "/ota/{cap}/{asset}",
            get(
                move |headers: HeaderMap, AxumPath((cap, asset)): AxumPath<(String, String)>| {
                    let st = store_get.clone();
                    async move {
                        let guard = st.lock().unwrap();
                        if asset == "install" {
                            if !guard.contains_key(&(cap.clone(), "manifest.plist".into())) {
                                return StatusCode::NOT_FOUND.into_response();
                            }
                            let html = guard
                                .get(&(cap, "install.html".into()))
                                .map(|(_, b)| b.clone())
                                .unwrap_or_else(|| b"<html>install</html>".to_vec());
                            return (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                                html,
                            )
                                .into_response();
                        }
                        let Some((ctype, bytes)) = guard.get(&(cap, asset)).cloned() else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        if let Some(range) =
                            headers.get(header::RANGE).and_then(|v| v.to_str().ok())
                            && range == "bytes=0-31"
                            && bytes.len() >= 32
                        {
                            let cr = format!("bytes 0-31/{}", bytes.len());
                            let mut r =
                                (StatusCode::PARTIAL_CONTENT, bytes[..32].to_vec()).into_response();
                            r.headers_mut()
                                .insert(header::CONTENT_RANGE, HeaderValue::from_str(&cr).unwrap());
                            return r;
                        }
                        let mut r = (StatusCode::OK, bytes).into_response();
                        r.headers_mut()
                            .insert(header::CONTENT_TYPE, HeaderValue::from_str(&ctype).unwrap());
                        r
                    }
                },
            ),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_router).await;
    });
    let local_origin = format!("http://{addr}");

    // 3. Publish via real HTTP against the local relay server while emitting public HTTPS URLs!
    let rep = execute_preview_internal(
        &PreviewOptions {
            target: Some(app_dir.clone()),
            cert: Some(cert_path.clone()),
            key: Some(key_path.clone()),
            profile: Some(prof_path.clone()),
            runtime_dylib: Some(rt_dylib.clone()),
            tunnel: "relay".into(),
            relay_url: Some("https://relay.example.com".into()),
            relay_token: Some(expected_tok.into()),
            ..PreviewOptions::default()
        },
        false,
        Some(&local_origin),
    )
    .await
    .expect("real relay publish must succeed");

    assert_eq!(rep["ok"], json!(true));
    assert_eq!(rep["status"], json!("uploaded"));
    assert_eq!(rep["relay_uploaded"], json!(true));
    assert_eq!(rep["room_id"], json!("rm_relaytest01"));

    let install_url = rep["install_url"].as_str().unwrap();
    let manifest_url = rep["manifest_url"].as_str().unwrap();
    let ipa_url = rep["ipa_url"].as_str().unwrap();
    let itms_url = rep["itms_services_url"].as_str().unwrap();
    assert!(install_url.starts_with("https://relay.example.com/ota/prv_"));
    assert!(install_url.ends_with("/install"));
    assert!(manifest_url.ends_with("/manifest.plist"));
    assert!(ipa_url.ends_with("/app.ipa"));
    assert!(itms_url.contains(&percent_encode_url_param(manifest_url)));

    // Verify EVERY emitted URL resolves to HTTP 200 on the relay!
    let http = no_redirect_http_client(Duration::from_secs(10)).unwrap();
    for url in [install_url, manifest_url, ipa_url] {
        let local_target = url.replacen("https://relay.example.com", &local_origin, 1);
        let resp = http.get(&local_target).send().await.unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "emitted URL {url} did not return 200"
        );
        let body = resp.bytes().await.unwrap();
        assert!(!body.is_empty());
        if url == manifest_url {
            let xml = String::from_utf8_lossy(&body);
            assert!(
                xml.contains(ipa_url),
                "manifest must point to {ipa_url}: {xml}"
            );
        }
    }
    // Verify HTTP 206 byte range on emitted IPA URL!
    let ipa_local = ipa_url.replacen("https://relay.example.com", &local_origin, 1);
    let range_resp = http
        .get(&ipa_local)
        .header(header::RANGE, "bytes=0-31")
        .send()
        .await
        .unwrap();
    assert_eq!(range_resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(range_resp.bytes().await.unwrap().len(), 32);

    // Wrong relay token fails cleanly with XCLOOM-PREVIEW-RELAY-UNAVAILABLE!
    let bad_tok_err = execute_preview_internal(
        &PreviewOptions {
            target: Some(app_dir),
            cert: Some(cert_path),
            key: Some(key_path),
            profile: Some(prof_path),
            runtime_dylib: Some(rt_dylib),
            tunnel: "relay".into(),
            relay_url: Some("https://relay.example.com".into()),
            relay_token: Some("wrong-token".into()),
            ..PreviewOptions::default()
        },
        false,
        Some(&local_origin),
    )
    .await
    .unwrap_err();
    assert!(format!("{bad_tok_err:#}").contains("XCLOOM-PREVIEW-RELAY-UNAVAILABLE"));

    srv.abort();
}

/// Two teams in the partitioned signing cache: both can sign `com.acme.one.dev`, only
/// `TEAMAMB002` can sign `com.acme.two.dev`.
fn write_two_team_cache(cache: &Path) {
    // Populate two teams in the partitioned cache: both can sign `com.acme.one.dev`, only the
    // second `com.acme.two.dev`.
    for (tid, bids) in [
        ("TEAMAMB001", &["com.acme.one.dev"][..]),
        ("TEAMAMB002", &["com.acme.two.dev", "com.acme.one.dev"][..]),
    ] {
        let key = CodeSignPrivateKey::generate_p256();
        let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
            &key,
            1,
            &format!("Apple Development: {tid} ({tid})"),
            tid,
            "US",
            -3600,
            86_400 * 100,
        )
        .unwrap();
        let tdir = cache.join(tid);
        fs::create_dir_all(&tdir).unwrap();
        fs::write(tdir.join("c1.cer"), &cert).unwrap();
        fs::write(tdir.join("c1.key.pem"), key.to_pkcs8_pem().unwrap()).unwrap();
        let p12 = xcloom_sign::der_cms::export_pkcs12_bundle(
            &key,
            std::slice::from_ref(&cert),
            "pw",
            "c1",
        )
        .unwrap();
        fs::write(tdir.join("c1.p12"), &p12).unwrap();

        let details = xcloom_sign::der_cms::extract_x509_cert_details(&cert).unwrap();
        let mut manifest = xcloom_asc::TeamProvisionManifest::new(tid, None);
        manifest.certs.push(xcloom_asc::CachedCertEntry {
            id: "c1".into(),
            sha256_fingerprint: details.sha256_hex,
            sha1_fingerprint: details.sha1_hex,
            serial_hex: details.serial_hex,
            common_name: details.common_name,
            team_id: tid.into(),
            not_after_unix: details.not_after_unix,
            spki_sha256: details.spki_sha256_hex,
            cert_type: "IOS_DEVELOPMENT".into(),
            source: xcloom_asc::CertSource::KeychainImported,
            has_wwdr_chain: false,
            cert_file: "c1.cer".into(),
            key_file: "c1.key.pem".into(),
            p12_file: "c1.p12".into(),
            p12_password_file: None,
        });
        for (n, bid) in bids.iter().enumerate() {
            let prof = make_dev_profile(tid, &format!("{tid}.{bid}"), &["UDID-1"], &[&cert]);
            let file = format!("p{n}.mobileprovision");
            fs::write(tdir.join(&file), &prof).unwrap();
            let pm = ProvisioningProfileMeta::from_bytes(prof).unwrap();
            manifest.profiles.insert(
                format!("development:{bid}"),
                xcloom_asc::CachedProfileEntry {
                    id: pm.uuid.clone(),
                    uuid: pm.uuid.clone(),
                    team_id: pm.team_id.clone(),
                    app_id_prefix: pm.app_id_prefix.clone(),
                    bundle_id_pattern: pm.bundle_id_pattern.clone(),
                    profile_channel: pm.profile_channel,
                    expiration_unix: pm.expiration_unix,
                    cert_sha256s: pm.cert_sha256s.clone(),
                    devices_hash: pm.devices_hash_sha256(),
                    profile_file: file.clone(),
                },
            );
        }
        xcloom_asc::save_team_manifest_locked(cache, &manifest).unwrap();
    }
}

#[test]
fn preview_store_resolution_propagates_ambiguous_team_and_profile_mismatch_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("provisioning");

    write_two_team_cache(&cache);

    // 1. Omitting team_id when 2 teams exist MUST propagate AmbiguousTeamError (never swallowed!).
    let mut team = String::new();
    let mut prof = None;
    let mut warns = Vec::new();
    let amb_err = resolve_preview_signing_from_store(
        Some(&cache),
        "com.acme.one.dev",
        None,
        &mut team,
        &mut prof,
        &mut warns,
    )
    .err()
    .expect("ambiguous team must be propagated");
    assert!(
        amb_err
            .downcast_ref::<xcloom_asc::AmbiguousTeamError>()
            .is_some(),
        "expected AmbiguousTeamError, got: {amb_err:#}"
    );

    // 1b. Only one team can sign `com.acme.two.dev`: that team is used, no `--team-id` needed.
    let (mut team, mut prof, mut warns) = (String::new(), None, Vec::new());
    resolve_preview_signing_from_store(
        Some(&cache),
        "com.acme.two.dev",
        None,
        &mut team,
        &mut prof,
        &mut warns,
    )
    .expect("the one team that covers the bundle is picked");
    assert_eq!(team, "TEAMAMB002");
    assert!(prof.unwrap().starts_with(cache.join("TEAMAMB002")));
    // 1c. No cached team covers the bundle: a plain miss, not an ambiguity.
    let (mut team, mut prof, mut warns) = (String::new(), None, Vec::new());
    let none = resolve_preview_signing_from_store(
        Some(&cache),
        "com.acme.three.dev",
        None,
        &mut team,
        &mut prof,
        &mut warns,
    )
    .err()
    .expect("no team covers com.acme.three.dev");
    assert!(
        none.downcast_ref::<xcloom_asc::AmbiguousTeamError>()
            .is_none(),
        "{none:#}"
    );

    // 2. Selecting TEAMAMB001 with an uncovered bundle ID MUST surface real cert/profile mismatch
    //    (NOT fall through to an import-keychain hint!).
    let mut team_explicit = "TEAMAMB001".to_string();
    let mismatch_err = resolve_preview_signing_from_store(
        Some(&cache),
        "com.acme.missing.dev",
        None,
        &mut team_explicit,
        &mut prof,
        &mut warns,
    )
    .err()
    .expect("uncovered bundle must return mismatch error");
    let msg = format!("{mismatch_err:#}");
    assert!(
        msg.contains("XCLOOM-PREVIEW-SIGNING-MISMATCH") && msg.contains("com.acme.missing.dev"),
        "expected real mismatch diagnostic, got: {msg}"
    );
    assert!(
        !msg.contains("import-keychain"),
        "must not tell user to re-run import-keychain when cert is already cached: {msg}"
    );
}

#[tokio::test]
async fn preview_rejects_live_combined_with_prepare_only() {
    let td = tempfile::tempdir().unwrap();
    let opts = PreviewOptions {
        live: true,
        prepare_only: Some(td.path().join("staged")),
        relay_url: Some("https://preview.example.com".to_string()),
        ..PreviewOptions::default()
    };
    let err = execute_preview(&opts, false)
        .await
        .expect_err("must reject --live combined with --prepare-only");
    assert!(
        format!("{err:#}").contains("--live") && format!("{err:#}").contains("--prepare-only"),
        "unexpected error: {err:#}"
    );
}

fn live_event(
    kind: xcloom_pack::live_preview::LiveEventKind,
) -> xcloom_pack::live_preview::LiveEvent {
    xcloom_pack::live_preview::LiveEvent::new(40, kind)
}

fn live_summary(
    stats: xcloom_pack::live_preview::LivePreviewStats,
    outcomes: Vec<xcloom_pack::live_preview::LiveEvent>,
) -> crate::preview_live::LivePreviewLoopSummary {
    crate::preview_live::LivePreviewLoopSummary {
        stats,
        outcomes,
        full_ota_upgrades: Vec::new(),
        received_artifacts: Vec::new(),
        interrupted: false,
    }
}

#[test]
fn preview_live_report_marks_failure_and_exits_nonzero_when_once_fails_or_degraded() {
    use xcloom_pack::live_preview::{ErrorPhase, LiveEventKind, LivePreviewStats};
    let compile_failed = live_event(LiveEventKind::CompileFailed {
        generation: 1,
        phase: ErrorPhase::Compile,
        error: "type mismatch".into(),
        diagnostics: Vec::new(),
    });
    let failing = LivePreviewStats {
        failed: 1,
        consecutive_failures: 1,
        ..LivePreviewStats::default()
    };

    let mut rep_once = json!({ "ok": true, "status": "serving" });
    apply_live_summary_to_report(
        &mut rep_once,
        &live_summary(failing.clone(), vec![compile_failed.clone()]),
        true,
    )
    .unwrap();
    assert_eq!(rep_once["ok"], json!(false));
    assert_eq!(rep_once["status"], json!("failed"));
    assert_eq!(
        rep_once["live_outcomes"][0]["event"],
        json!("compile_failed")
    );
    let err = check_live_preview_exit_status(&rep_once, true).unwrap_err();
    assert!(format!("{err:#}").contains("type mismatch"), "{err:#}");

    let degraded = LivePreviewStats {
        failed: 3,
        consecutive_failures: 3,
        degraded: true,
        ..LivePreviewStats::default()
    };
    let mut rep_deg = json!({ "ok": true, "status": "serving" });
    apply_live_summary_to_report(
        &mut rep_deg,
        &live_summary(degraded, vec![compile_failed]),
        false,
    )
    .unwrap();
    assert_eq!(rep_deg["ok"], json!(false));
    assert_eq!(rep_deg["status"], json!("degraded"));
    assert!(check_live_preview_exit_status(&rep_deg, false).is_err());

    // `--once` that ended needing a reinstall is not a success either.
    let mut rep_ota = json!({ "ok": true, "status": "serving" });
    apply_live_summary_to_report(
        &mut rep_ota,
        &live_summary(
            LivePreviewStats::default(),
            vec![live_event(LiveEventKind::NeedsFullOta {
                generation: Some(2),
                reasons: vec!["App/Info.plist".into()],
                auto_rebuilding: false,
            })],
        ),
        true,
    )
    .unwrap();
    let err = check_live_preview_exit_status(&rep_ota, true).unwrap_err();
    assert!(format!("{err:#}").contains("App/Info.plist"), "{err:#}");

    let applied = live_event(LiveEventKind::Applied {
        generation: 3,
        baseline_uuid: xcloom_core::edge_tunnel::patch_chain::BaselineUuid::from_bytes([1; 16]),
        rebound_swift: 2,
        rebound_objc: 0,
        compile_ms: 12,
        roundtrip_ms: 8,
        segments: Default::default(),
    });
    let ok_stats = LivePreviewStats {
        applied: 1,
        last_applied_gen: Some(3),
        ..LivePreviewStats::default()
    };
    let mut rep_ok = json!({ "ok": true, "status": "serving" });
    apply_live_summary_to_report(&mut rep_ok, &live_summary(ok_stats, vec![applied]), true)
        .unwrap();
    assert_eq!(rep_ok["ok"], json!(true));
    assert_eq!(rep_ok["live_stats"]["last_applied_gen"], json!(3));
    assert!(check_live_preview_exit_status(&rep_ok, true).is_ok());
}

#[test]
fn resolve_relay_upload_token_precedence_falls_back_to_xcloom_token_and_cloud_creds() {
    use relay_auth::{resolve_relay_token_from, RelayTokenSources};
    // 1. Explicit `--relay-token`, `XCLOOM_OTA_UPLOAD_TOKEN`, and `OTA_UPLOAD_TOKEN` work for
    //    any relay URL (including third-party self-hosted relays).
    assert_eq!(
        resolve_relay_token_from(
            "https://other-relay.example",
            &RelayTokenSources {
                explicit: Some(" explicit_tok "),
                env_primary: Some("ota_xcl"),
                env_legacy: Some("ota_legacy"),
                env_xcloom_token: Some("xcloom_tok"),
                cloud_token: Some("cloud_tok"),
                cloud_url: Some("https://cloud.xcloom.dev"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("explicit_tok")
    );
    assert_eq!(
        resolve_relay_token_from(
            "https://other-relay.example",
            &RelayTokenSources {
                explicit: Some("  "),
                env_primary: Some("ota_xcl"),
                env_legacy: Some("ota_legacy"),
                env_xcloom_token: Some("xcloom_tok"),
                cloud_token: Some("cloud_tok"),
                cloud_url: Some("https://cloud.xcloom.dev"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("ota_xcl")
    );
    assert_eq!(
        resolve_relay_token_from(
            "https://other-relay.example",
            &RelayTokenSources {
                env_legacy: Some("ota_legacy"),
                env_xcloom_token: Some("xcloom_tok"),
                cloud_token: Some("cloud_tok"),
                cloud_url: Some("https://cloud.xcloom.dev"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("ota_legacy")
    );

    // 2. Official XCLoom Cloud relay hosts (`relay.xcloom.dev` / `*.xcloom.dev` over https)
    //    allow fallback to `XCLOOM_TOKEN` and `cloud.json`.
    assert_eq!(
        resolve_relay_token_from(
            "https://relay.xcloom.dev",
            &RelayTokenSources {
                env_legacy: Some(""),
                env_xcloom_token: Some("xcloom_tok"),
                cloud_token: Some("cloud_tok"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("xcloom_tok")
    );
    assert_eq!(
        resolve_relay_token_from(
            "https://preview.xcloom.dev/path",
            &RelayTokenSources {
                cloud_token: Some(" cloud_tok "),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("cloud_tok")
    );

    // 3. Matching `cloud.json` URL, `XCLOOM_CLOUD_URL`/`XCLOOM_URL`, or explicit
    //    `XCLOOM_TRUSTED_RELAY_URL` origin allows fallback.
    assert_eq!(
        resolve_relay_token_from(
            "https://cloud.acme.internal/ota",
            &RelayTokenSources {
                cloud_token: Some("cloud_tok"),
                cloud_url: Some("https://cloud.acme.internal/"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("cloud_tok")
    );
    assert_eq!(
        resolve_relay_token_from(
            "https://env-cloud.acme.internal",
            &RelayTokenSources {
                env_xcloom_token: Some("xcloom_tok"),
                env_cloud_url: Some("https://env-cloud.acme.internal:443"),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("xcloom_tok")
    );
    assert_eq!(
        resolve_relay_token_from(
            "https://trusted-relay.acme.internal",
            &RelayTokenSources {
                cloud_token: Some("cloud_tok"),
                cloud_url: Some("https://cloud.acme.internal"),
                env_trusted_relay_url: Some(
                    "https://other.acme.internal, https://trusted-relay.acme.internal/",
                ),
                ..Default::default()
            },
        )
        .as_deref(),
        Some("cloud_tok")
    );

    // 4. Arbitrary third-party, spoofed, cleartext, port-mismatched, or userinfo URLs MUST
    //    NEVER receive `XCLOOM_TOKEN` or `cloud.json` credentials (fail closed).
    for untrusted_relay in [
        "https://other-relay.example",
        "https://evil.example",
        "https://evilxcloom.dev",
        "https://relay.xcloom.dev.evil.example",
        "http://relay.xcloom.dev",
        "https://cloud.acme.internal:8443",
        "http://cloud.acme.internal",
        "https://relay.xcloom.dev@evil.example",
        "",
    ] {
        assert_eq!(
            resolve_relay_token_from(
                untrusted_relay,
                &RelayTokenSources {
                    env_xcloom_token: Some("xcloom_tok"),
                    cloud_token: Some("cloud_tok"),
                    cloud_url: Some("https://cloud.acme.internal"),
                    env_cloud_url: Some("https://api.acme.internal"),
                    env_xcloom_url: Some("https://legacy.acme.internal"),
                    env_trusted_relay_url: Some("https://allowed-relay.acme.internal"),
                    ..Default::default()
                },
            ),
            None,
            "untrusted relay '{untrusted_relay}' must not receive cloud credentials"
        );
    }

    // 5. Empty/whitespace tokens return None even on trusted origin.
    assert_eq!(
        resolve_relay_token_from(
            "https://relay.xcloom.dev",
            &RelayTokenSources {
                env_primary: Some(" "),
                env_xcloom_token: Some(""),
                cloud_token: Some(" "),
                cloud_url: Some("https://relay.xcloom.dev"),
                ..Default::default()
            },
        ),
        None
    );
}

#[tokio::test]
async fn preview_static_ci_ota_no_runtime_no_live_signs_in_rust_uploads_only_ipa_and_manifest() {
    use clap::Parser;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Verify CLI parsing accepts `--no-runtime --no-live --relay-url ... --json` and rejects `--live --no-live`.
    let parsed = crate::Cli::try_parse_from([
        "xcloom",
        "preview",
        "--target",
        "./out/MyApp.app",
        "--p12",
        "cert.p12",
        "--profile",
        "dev.mobileprovision",
        "--relay-url",
        "https://relay.xcloom.dev",
        "--no-runtime",
        "--no-live",
        "--json",
    ])
    .expect("static CI OTA flags must parse cleanly");
    let crate::Commands::Preview(pargs) = parsed.cmd else {
        panic!("expected Commands::Preview");
    };
    let popts = PreviewOptions::from(pargs.as_ref());
    assert!(popts.no_runtime);
    assert!(popts.no_live);
    assert!(!popts.live);
    assert!(crate::Cli::try_parse_from(["xcloom", "preview", "--live", "--no-live"]).is_err());
    assert!(crate::Cli::try_parse_from(["xcloom", "preview", "--live", "--no-runtime"]).is_err());

    // 2. Build a synthetic unsigned arm64 `.app` + P12 + Development `.mobileprovision`.
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("CiStaticDemo.app");
    fs::create_dir_all(&app_dir).unwrap();
    let macho_bytes = synth_test_macho_arm64();
    fs::write(app_dir.join("CiStaticDemo"), &macho_bytes).unwrap();
    let mut pl = Dictionary::new();
    pl.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("CiStaticDemo".into()),
    );
    pl.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.acme.cistatic".into()),
    );
    pl.insert(
        "CFBundleDisplayName".into(),
        PlistValue::String("CiStaticDemo".into()),
    );
    pl.insert("CFBundleVersion".into(), PlistValue::String("7".into()));
    pl.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String("1.4.0".into()),
    );
    write_plist_with_format(&app_dir.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let key = CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: CI Static (TEAMCI0001)",
        "TEAMCI0001",
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let p12_pw = "ci-static-p12-pass";
    let p12_bytes = xcloom_sign::der_cms::export_pkcs12_bundle(
        &key,
        std::slice::from_ref(&cert),
        p12_pw,
        "ci-dev",
    )
    .unwrap();
    let p12_path = td.path().join("cert.p12");
    fs::write(&p12_path, &p12_bytes).unwrap();
    let prof_path = td.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        make_dev_profile(
            "TEAMCI0001",
            "TEAMCI0001.com.acme.cistatic.dev",
            &["00008130-CISTATIC1"],
            &[&cert],
        ),
    )
    .unwrap();

    // Use a dedicated test env var so parallel tests never contend on XCLOOM_P12_PASSWORD.
    const TEST_PW_ENV: &str = "XCLOOM_TEST_STATIC_CI_OTA_P12_PW";
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set(TEST_PW_ENV, p12_pw);

    // 3. Stand up a mock relay asserting ZERO `/v1/edge/rooms` calls and ONLY `app.ipa` + `manifest.plist` PUTs.
    let expected_tok = "ci-relay-tok-99";
    let room_calls = Arc::new(AtomicUsize::new(0));
    type UploadedAsset = (String, String, Vec<u8>);
    let uploaded_assets: Arc<Mutex<Vec<UploadedAsset>>> = Arc::new(Mutex::new(Vec::new()));
    let rc_clone = room_calls.clone();
    let up_clone = uploaded_assets.clone();
    let relay_router = Router::new()
        .route(
            "/v1/edge/rooms",
            post(move || {
                let rc = rc_clone.clone();
                async move {
                    rc.fetch_add(1, Ordering::SeqCst);
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }),
        )
        .route(
            "/v1/ota/bundles/{cap}/{asset}",
            axum::routing::put(
                move |headers: HeaderMap,
                      AxumPath((cap, asset)): AxumPath<(String, String)>,
                      body: axum::body::Bytes| {
                    let st = up_clone.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != format!("Bearer {expected_tok}") {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        st.lock()
                            .unwrap()
                            .push((cap.clone(), asset.clone(), body.to_vec()));
                        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
                    }
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_origin = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, relay_router).await;
    });

    let rep = execute_preview_internal(
        &PreviewOptions {
            target: Some(app_dir),
            p12: Some(p12_path),
            p12_password_env: TEST_PW_ENV.to_string(),
            profile: Some(prof_path),
            runtime_dylib: None,
            no_runtime: true,
            no_live: true,
            relay_url: Some("https://relay.xcloom.dev".into()),
            relay_token: Some(expected_tok.into()),
            json: true,
            ..PreviewOptions::default()
        },
        false,
        Some(&local_origin),
    )
    .await
    .expect("static CI OTA preview must succeed without runtime dylib or Xcode");

    drop(env);

    assert_eq!(rep["ok"], json!(true));
    assert_eq!(rep["status"], json!("uploaded"));
    assert_eq!(rep["no_runtime"], json!(true));
    assert_eq!(rep["no_live"], json!(true));
    assert_eq!(rep["injected_runtime_dylib"], json!(false));
    assert!(rep["room_id"].is_null());
    assert!(rep["host_room_key_path"].is_null());
    assert_eq!(
        room_calls.load(Ordering::SeqCst),
        0,
        "static --no-runtime preview must never allocate an E2EE room"
    );

    let install_url = rep["install_url"].as_str().unwrap();
    let manifest_url = rep["manifest_url"].as_str().unwrap();
    let ipa_url = rep["ipa_url"].as_str().unwrap();
    let itms_url = rep["itms_services_url"].as_str().unwrap();
    assert!(install_url.starts_with("https://relay.xcloom.dev/ota/prv_"));
    assert!(install_url.ends_with("/install"));
    assert!(manifest_url.ends_with("/manifest.plist"));
    assert!(ipa_url.ends_with("/app.ipa"));
    assert!(itms_url.starts_with("itms-services://?action=download-manifest&url="));

    let qr_utf8 = rep["qr_utf8"].as_str().unwrap();
    let qr_svg = rep["qr_svg"].as_str().unwrap();
    let expected_qr =
        crate::qr::encode_qr_matrix(install_url.as_bytes(), crate::qr::QrEcLevel::M).unwrap();
    assert_eq!(qr_utf8, crate::qr::render_qr_utf8_half_blocks(&expected_qr));
    assert!(qr_utf8.contains('█'));
    assert!(qr_svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(qr_svg.contains("<path d=\"M"));
    assert!(qr_svg.ends_with("</svg>"));
    let qr_png_path = PathBuf::from(rep["qr_png_path"].as_str().unwrap());
    let qr_svg_path = PathBuf::from(rep["qr_svg_path"].as_str().unwrap());
    assert!(qr_png_path.is_file());
    assert!(qr_svg_path.is_file());
    assert!(fs::read(&qr_png_path)
        .unwrap()
        .starts_with(b"\x89PNG\r\n\x1a\n"));
    if let Some(parent) = qr_png_path.parent() {
        let _ = fs::remove_dir_all(parent);
    }

    // Verify ONLY `app.ipa` and `manifest.plist` were uploaded, and unpack the uploaded IPA
    // to confirm pure-Rust signing succeeded with zero runtime dylib / pairing plist keys!
    let uploads = uploaded_assets.lock().unwrap().clone();
    let asset_names: Vec<&str> = uploads.iter().map(|(_, a, _)| a.as_str()).collect();
    assert_eq!(asset_names, vec!["app.ipa", "manifest.plist"]);

    let ipa_bytes = &uploads[0].2;
    let check_dir = td.path().join("verify_ipa");
    fs::create_dir_all(&check_dir).unwrap();
    let uploaded_ipa_file = check_dir.join("uploaded.ipa");
    fs::write(&uploaded_ipa_file, ipa_bytes).unwrap();
    let unpacked_app = unpack_ipa_for_ota(&uploaded_ipa_file, &check_dir.join("out")).unwrap();
    assert!(
        !unpacked_app
            .join("Frameworks/libXCLoomHotKernel.dylib")
            .exists(),
        "--no-runtime must not embed libXCLoomHotKernel.dylib"
    );
    let dylib_loads =
        xcloom_core::macho::parse_macho_dylib_loads(&unpacked_app.join("CiStaticDemo")).unwrap();
    assert!(
        !dylib_loads
            .iter()
            .any(|d| d.path.contains("libXCLoomHotKernel.dylib")),
        "--no-runtime must not inject LC_LOAD_DYLIB"
    );
    let (signed_pl, _) = read_plist_preserving_format(&unpacked_app.join("Info.plist")).unwrap();
    for forbidden_key in [
        "NSMicrophoneUsageDescription",
        "XCLoomTunnelURL",
        "XCLoomRoomID",
        "XCLoomTunnelUrl",
        "XCLoomRoomId",
        "XCLoomRoomToken",
        "XCLoomHostPubkey",
        "XCLoomPairSecret",
    ] {
        assert!(
            signed_pl.get(forbidden_key).is_none(),
            "--no-runtime must not inject {forbidden_key} into Info.plist"
        );
    }
    assert!(
        xcloom_sign::verify_signature_pure(&unpacked_app)
            .unwrap()
            .valid
    );

    srv.abort();
}

#[test]
fn preview_live_build_options_inject_implicit_dynamic_and_interposable_and_help_drops_pure_rust() {
    let live_opts = PreviewOptions {
        live: true,
        scheme: Some("DemoApp".into()),
        ..PreviewOptions::default()
    };
    let live_build = build_preview_local_build_options(&live_opts);
    assert_eq!(
        live_build.engine,
        LocalBuildEngine::Auto,
        "preview --live should use LocalBuildEngine::Auto"
    );
    assert!(
        live_build.extra_xcode_args.iter().any(|a| a
            == "OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports"),
        "preview --live must pass -enable-implicit-dynamic and -enable-private-imports: {:?}",
        live_build.extra_xcode_args
    );
    assert!(
        live_build
            .extra_xcode_args
            .iter()
            .any(|a| a == "OTHER_LDFLAGS=$(inherited) -Wl,-interposable"),
        "preview --live must pass -Wl,-interposable: {:?}",
        live_build.extra_xcode_args
    );

    let static_opts = PreviewOptions {
        live: false,
        ..PreviewOptions::default()
    };
    let static_build = build_preview_local_build_options(&static_opts);
    assert_eq!(
        static_build.engine,
        LocalBuildEngine::Auto,
        "preview should default to LocalBuildEngine::Auto"
    );
    assert_eq!(
        static_build.extra_xcode_args,
        vec!["ENABLE_DEBUG_DYLIB=NO".to_string()],
        "non-live preview should disable ENABLE_DEBUG_DYLIB without forcing dynamic replacement flags: {:?}",
        static_build.extra_xcode_args
    );

    // Copy check: `--no-runtime` help must not pitch implementation language.
    let mut cmd = <PreviewArgs as clap::Args>::augment_args(clap::Command::new("preview"));
    // Help is wrapped, so compare with line breaks folded into spaces.
    let help = cmd.render_long_help().to_string();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !help.contains("pure-Rust"),
        "preview --help must not contain 'pure-Rust':\n{help}"
    );
    assert!(
        help.contains("for static CI OTA signing on Linux and macOS"),
        "preview --help missing updated --no-runtime description:\n{help}"
    );

    // Runtime cache keys incorporate split XCLoomHotKernel + XCLoomDevOverlay Swift + bootstrap C
    // + crash recorder C + toolchain versions without spawning xcrun in this T0 unit test.
    let stub_only_hash = sha256_hex(XCLOOM_BRANCH_RUNTIME_C.as_bytes());
    let fixture_toolchain = xcloom_sim::device_agent_sources::IosRuntimeToolchainVersions {
        swift_version: "Apple Swift version 6.4.2".to_string(),
        clang_version: "Apple clang version 21.0.0".to_string(),
        sdk_version: "27.2".to_string(),
        sdk_build_version: "24B8118".to_string(),
    };
    let kernel_hash = compute_ios_hot_kernel_cache_key(&HotKernelCacheKeyInputs {
        hot_kernel_swift: xcloom_sim::XCLOOM_HOT_KERNEL_SWIFT,
        bootstrap_c: xcloom_sim::XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C,
        crash_recorder_c: xcloom_sim::device_agent_sources::XCLOOM_CRASH_RECORDER_C,
        branch_runtime_c: XCLOOM_BRANCH_RUNTIME_C,
        toolchain: &fixture_toolchain,
        repro_staticlib_sha256: None,
    });
    let overlay_hash = cached_ios_dev_overlay_source_hash(&kernel_hash);
    assert_ne!(kernel_hash, stub_only_hash);
    assert_ne!(overlay_hash, kernel_hash);
    assert!(
        help.contains("--no-overlay"),
        "preview --help missing explicit --no-overlay option:\n{help}"
    );

    // Static `--persist` (without `--live`) skips runtime dylib injection automatically.
    assert!(resolve_effective_no_runtime(&PreviewOptions {
        persist: true,
        live: false,
        no_runtime: false,
        ..PreviewOptions::default()
    }));
    assert!(!resolve_effective_no_runtime(&PreviewOptions {
        persist: true,
        live: true,
        no_runtime: false,
        ..PreviewOptions::default()
    }));
    assert!(!resolve_effective_no_runtime(&PreviewOptions {
        persist: false,
        live: false,
        no_runtime: false,
        ..PreviewOptions::default()
    }));
    assert!(resolve_effective_no_runtime(&PreviewOptions {
        persist: false,
        live: false,
        no_runtime: true,
        ..PreviewOptions::default()
    }));
}

// T1: compiles the real iphoneos runtime dylib with the Xcode toolchain (several seconds).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn preview_ios_runtime_dylib_embeds_real_e2ee_hot_agent_and_swiftui_redraw_bridge() {
    let sdk_ok = std::process::Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphoneos", "--show-sdk-path"])
        .output()
        .is_ok_and(|o| o.status.success());
    // An oracle run without the iphoneos SDK fails instead of passing silently.
    assert!(
        sdk_ok,
        "oracle-tests needs the iphoneos SDK (`xcrun --sdk iphoneos --show-sdk-path`)"
    );
    let td = tempfile::tempdir().unwrap();
    let out = td.path().join("libXCLoomHotKernel.dylib");
    let rep = crate::branches_cli::execute_build_runtime(&out, "ios")
        .expect("compile real iphoneos XCLoomHotAgent dylib");
    assert_eq!(rep["ok"], json!(true));
    assert_eq!(rep["has_e2ee_hot_agent"], json!(true));
    assert_eq!(rep["adhoc_signed"], json!(true));
    assert!(out.is_file());

    let nm = std::process::Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&out)
        .output()
        .expect("nm libXCLoomHotKernel.dylib");
    assert!(nm.status.success());
    let syms = String::from_utf8_lossy(&nm.stdout);
    for required in [
        "xcloom_device_hot_agent_autostart",
        "xcloom_swiftui_invalidate_hosting_view",
        "xcloom_swiftui_invalidate_replaceable_views",
        "xcloom_branch_switch",
        "xcloom_branch_apply_hot_patch",
        "xcloom_branch_host_uuid",
        "XCLoomHotAgent",
        "11TunnelError",
        "12TunnelStatus",
    ] {
        assert!(
            syms.contains(required),
            "libXCLoomHotKernel.dylib must export real E2EE hot agent symbol `{required}`"
        );
    }
}

/// R-10: a claimed install stays downloadable for a window that grows with the IPA size, so a
/// large build on a slow cellular link keeps receiving its Range requests after five minutes.
#[tokio::test]
async fn claimed_ipa_download_window_scales_with_size() {
    use tower::ServiceExt;
    assert_eq!(preview_ipa_download_window(0), Duration::from_secs(300));
    assert!(preview_ipa_download_window(256 * 1024 * 1024) > Duration::from_secs(30 * 60));
    assert_eq!(
        preview_ipa_download_window(u64::MAX),
        Duration::from_secs(2 * 60 * 60)
    );

    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("big.ipa");
    fs::write(&ipa, vec![7u8; 4096]).unwrap();
    let slot = PreviewClaimSlot {
        claim_token: "claim-big".into(),
        claimed: true,
        // Claimed ten minutes ago: past the old fixed five-minute window.
        claimed_at: Some(Instant::now() - Duration::from_secs(600)),
        ipa_retired: false,
        ipa_size: 200_000_000,
        downloaded_ranges: Vec::new(),
        expires_at: Instant::now() - Duration::from_secs(1),
        artifact: OtaArtifact {
            token: "ipa-big".into(),
            ipa_path: ipa,
            bundle_id: "com.acme.big.dev".into(),
            version: "1.0".into(),
            title: "Big Dev".into(),
            ..Default::default()
        },
        public_base_url: "https://preview.xcloom.example.com".into(),
    };
    let hub = PreviewHubState {
        slot: Arc::new(Mutex::new(slot)),
        upgrade_token: "u".into(),
        resign_ctx: Arc::new(std::sync::OnceLock::new()),
        once_notify: Arc::new(Notify::new()),
    };
    let router = build_preview_router_with_token(hub).0;
    let get = |uri: &str, range: Option<&str>| {
        let mut b = axum::http::Request::builder().uri(uri);
        if let Some(r) = range {
            b = b.header(header::RANGE, r);
        }
        b.body(axum::body::Body::empty()).unwrap()
    };
    let ranged = router
        .clone()
        .oneshot(get("/ipa/ipa-big/app.ipa", Some("bytes=100-199")))
        .await
        .unwrap();
    assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
    let refetch = router
        .clone()
        .oneshot(get("/ota/claim/claim-big/manifest.plist", None))
        .await
        .unwrap();
    assert_eq!(refetch.status(), StatusCode::OK);
}

fn write_cached_team_cert_store(
    cache_root: &Path,
    team_id: &str,
    cert_id: &str,
    cached_bundle_id: &str,
) -> (Vec<u8>, CodeSignPrivateKey) {
    let key = CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        &format!("Apple Development: Cached {team_id} ({team_id})"),
        team_id,
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let prof = make_dev_profile(
        team_id,
        &format!("{team_id}.{cached_bundle_id}"),
        &["UDID-OLD"],
        &[&cert],
    );
    let tdir = cache_root.join(team_id);
    fs::create_dir_all(&tdir).unwrap();
    fs::write(tdir.join(format!("{cert_id}.cer")), &cert).unwrap();
    fs::write(
        tdir.join(format!("{cert_id}.key.pem")),
        key.to_pkcs8_pem().unwrap(),
    )
    .unwrap();
    let p12 = xcloom_sign::der_cms::export_pkcs12_bundle(
        &key,
        std::slice::from_ref(&cert),
        "pw",
        cert_id,
    )
    .unwrap();
    fs::write(tdir.join(format!("{cert_id}.p12")), &p12).unwrap();
    fs::write(tdir.join("p1.mobileprovision"), &prof).unwrap();

    let details = xcloom_sign::der_cms::extract_x509_cert_details(&cert).unwrap();
    let mut manifest = xcloom_asc::TeamProvisionManifest::new(team_id, None);
    manifest.certs.push(xcloom_asc::CachedCertEntry {
        id: cert_id.into(),
        sha256_fingerprint: details.sha256_hex,
        sha1_fingerprint: details.sha1_hex,
        serial_hex: details.serial_hex,
        common_name: details.common_name,
        team_id: team_id.into(),
        not_after_unix: details.not_after_unix,
        spki_sha256: details.spki_sha256_hex,
        cert_type: "IOS_DEVELOPMENT".into(),
        source: xcloom_asc::CertSource::KeychainImported,
        has_wwdr_chain: false,
        cert_file: format!("{cert_id}.cer"),
        key_file: format!("{cert_id}.key.pem"),
        p12_file: format!("{cert_id}.p12"),
        p12_password_file: None,
    });
    let pm = ProvisioningProfileMeta::from_bytes(prof).unwrap();
    manifest.profiles.insert(
        format!("development:{cached_bundle_id}"),
        xcloom_asc::CachedProfileEntry {
            id: pm.uuid.clone(),
            uuid: pm.uuid.clone(),
            team_id: pm.team_id.clone(),
            app_id_prefix: pm.app_id_prefix.clone(),
            bundle_id_pattern: pm.bundle_id_pattern.clone(),
            profile_channel: pm.profile_channel,
            expiration_unix: pm.expiration_unix,
            cert_sha256s: pm.cert_sha256s.clone(),
            devices_hash: pm.devices_hash_sha256(),
            profile_file: "p1.mobileprovision".into(),
        },
    );
    xcloom_asc::save_team_manifest_locked(cache_root, &manifest).unwrap();
    (cert, key)
}

/// With no `--profile`, the Keychain match tries Development and then Ad Hoc: a Mac with only a
/// distribution identity and an Ad Hoc profile can preview, and a Development match still wins.
#[test]
fn keychain_signing_tries_ad_hoc_after_development() {
    let td = tempfile::tempdir().unwrap();
    let team_id = "ADHOC12345";
    let identity = |cn: &str, serial: i64| {
        let key = CodeSignPrivateKey::generate_p256();
        let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
            &key,
            serial,
            cn,
            team_id,
            "US",
            -3600,
            86_400 * 100,
        )
        .unwrap();
        let d = xcloom_sign::der_cms::extract_x509_cert_details(&cert).unwrap();
        (
            cert,
            LocalKeychainIdentity {
                sha1_hex: d.sha1_hex.to_ascii_uppercase(),
                common_name: d.common_name,
                team_id: Some(team_id.into()),
                cert_sha256_hex: Some(d.sha256_hex),
                cert_der: None,
            },
        )
    };
    let (dist_cert, dist_id) = identity("Apple Distribution: Team (ADHOC12345)", 7);
    let dir = td.path().join("profiles");
    fs::create_dir_all(&dir).unwrap();
    let adhoc = dir.join("adhoc.mobileprovision");
    fs::write(
        &adhoc,
        make_device_profile(team_id, "ADHOC12345.*", &["UDID-AH"], &[&dist_cert], false),
    )
    .unwrap();
    let resolve = |ids: &[LocalKeychainIdentity]| {
        let (mut team, mut prof, mut warns) = (String::new(), None, Vec::new());
        let backend = resolve_preview_signing_with_overrides(
            None,
            "com.acme.adhoc.dev",
            "com.acme.adhoc",
            None,
            &mut team,
            &mut prof,
            &mut warns,
            true,
            Some(ids),
            Some(std::slice::from_ref(&dir)),
        );
        (backend, team, prof)
    };
    let (backend, team, prof) = resolve(std::slice::from_ref(&dist_id));
    match backend.expect("an Ad Hoc profile and distribution identity are enough") {
        PreviewSigningBackend::MacOsKeychain(plan) => {
            assert_eq!(
                plan.profile.profile_channel,
                xcloom_sign::profile::ProfileChannel::AdHoc
            );
            assert_eq!(plan.identity.sha1_hex, dist_id.sha1_hex);
        }
        PreviewSigningBackend::Pure(_) => panic!("expected the Keychain"),
    }
    assert_eq!((team.as_str(), prof), (team_id, Some(adhoc.clone())));

    // A Development identity and profile next to them win.
    let (dev_cert, dev_id) = identity("Apple Development: Dev (ADHOC12345)", 8);
    let dev = dir.join("dev.mobileprovision");
    fs::write(
        &dev,
        make_dev_profile(team_id, "ADHOC12345.*", &["UDID-AH"], &[&dev_cert]),
    )
    .unwrap();
    let (backend, _, prof) = resolve(&[dist_id, dev_id.clone()]);
    match backend.unwrap() {
        PreviewSigningBackend::MacOsKeychain(plan) => {
            assert_eq!(
                plan.profile.profile_channel,
                xcloom_sign::profile::ProfileChannel::Development
            );
            assert_eq!(plan.identity.sha1_hex, dev_id.sha1_hex);
        }
        PreviewSigningBackend::Pure(_) => panic!("expected the Keychain"),
    }
    assert_eq!(prof, Some(dev));
}

#[test]
fn preview_stale_cached_cert_falls_back_to_macos_keychain_for_explicit_and_xcode_profiles() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("provisioning");
    let team_id = "ABCDE12345";

    // Stale cached cert in `prov_cache` (does NOT match the live Keychain cert or target bundle ID).
    let (stale_cert, _stale_key) =
        write_cached_team_cert_store(&cache, team_id, "stale_c1", "com.acme.unrelated.dev");

    // Live macOS Keychain identity for the same team.
    let live_key = CodeSignPrivateKey::generate_p256();
    let live_cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &live_key,
        2,
        "Apple Development: Live User (ABCDE12345)",
        team_id,
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let live_details = xcloom_sign::der_cms::extract_x509_cert_details(&live_cert).unwrap();
    let live_kc_ids = vec![LocalKeychainIdentity {
        sha1_hex: live_details.sha1_hex.to_ascii_uppercase(),
        common_name: live_details.common_name.clone(),
        team_id: Some(team_id.into()),
        cert_sha256_hex: Some(live_details.sha256_hex.clone()),
        cert_der: Some(live_cert.clone()),
    }];

    // Explicit wildcard `--profile` outside `prov_cache` authorizing ONLY `live_cert` + `UDID-LIVE`.
    let explicit_wildcard = td.path().join("explicit-wildcard.mobileprovision");
    fs::write(
        &explicit_wildcard,
        make_dev_profile(team_id, "ABCDE12345.*", &["UDID-LIVE"], &[&live_cert]),
    )
    .unwrap();

    // 1. Stale cached cert + explicit `--profile` matching live Keychain identity -> MUST succeed
    //    via PreviewSigningBackend::MacOsKeychain instead of failing with XCLOOM-PREVIEW-SIGNING-MISMATCH.
    let mut team1 = team_id.to_string();
    let mut prof1 = Some(explicit_wildcard.clone());
    let mut warns1 = Vec::new();
    let res1 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-LIVE"),
        &mut team1,
        &mut prof1,
        &mut warns1,
        true,
        Some(&live_kc_ids),
        None,
    )
    .expect("stale cached cert must fall through to local Keychain matching explicit --profile");
    match res1 {
        PreviewSigningBackend::MacOsKeychain(plan) => {
            assert_eq!(plan.team_id, team_id);
            assert_eq!(plan.profile_path, explicit_wildcard);
            assert_eq!(plan.identity.sha1_hex, live_kc_ids[0].sha1_hex);
        }
        PreviewSigningBackend::Pure(_) => panic!("expected MacOsKeychain fallback"),
    }
    assert_eq!(prof1, Some(explicit_wildcard.clone()));

    // 2. Stale cached cert + NO `--profile`, but Xcode profile dir holds wildcard matching live
    //    Keychain identity -> MUST also succeed via PreviewSigningBackend::MacOsKeychain.
    let xcode_dir = td.path().join("xcode-profiles");
    fs::create_dir_all(&xcode_dir).unwrap();
    let xcode_wildcard = xcode_dir.join("xcode-wildcard.mobileprovision");
    fs::write(
        &xcode_wildcard,
        make_dev_profile(team_id, "ABCDE12345.*", &["UDID-LIVE"], &[&live_cert]),
    )
    .unwrap();
    let mut team2 = team_id.to_string();
    let mut prof2 = None;
    let mut warns2 = Vec::new();
    let res2 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-LIVE"),
        &mut team2,
        &mut prof2,
        &mut warns2,
        true,
        Some(&live_kc_ids),
        Some(std::slice::from_ref(&xcode_dir)),
    )
    .expect(
        "stale cached cert must fall through to local Keychain matching Xcode wildcard profile",
    );
    match res2 {
        PreviewSigningBackend::MacOsKeychain(plan) => {
            assert_eq!(plan.profile_path, xcode_wildcard);
            assert_eq!(plan.identity.sha1_hex, live_kc_ids[0].sha1_hex);
        }
        PreviewSigningBackend::Pure(_) => panic!("expected MacOsKeychain fallback"),
    }
    assert_eq!(prof2, Some(xcode_wildcard));

    // 3. Explicit `--profile` matching the cached cert STILL prefers Pure cached signing (zero Keychain prompts).
    let explicit_cached = td.path().join("explicit-cached.mobileprovision");
    fs::write(
        &explicit_cached,
        make_dev_profile(team_id, "ABCDE12345.*", &["UDID-LIVE"], &[&stale_cert]),
    )
    .unwrap();
    let mut team3 = team_id.to_string();
    let mut prof3 = Some(explicit_cached.clone());
    let mut warns3 = Vec::new();
    let res3 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-LIVE"),
        &mut team3,
        &mut prof3,
        &mut warns3,
        true,
        Some(&live_kc_ids),
        None,
    )
    .expect("cached cert matching explicit --profile must succeed via Pure backend");
    assert!(matches!(res3, PreviewSigningBackend::Pure(_)));
    assert_eq!(prof3, Some(explicit_cached));

    // 4. Stale cached cert + NO matching Keychain identity + wildcard profile -> MUST surface
    //    XCLOOM-PREVIEW-SIGNING-MISMATCH and NEVER emit a false `--bundle-id-suffix ""` hint!
    let mut team4 = team_id.to_string();
    let mut prof4 = Some(explicit_wildcard);
    let mut warns4 = Vec::new();
    let err4 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-LIVE"),
        &mut team4,
        &mut prof4,
        &mut warns4,
        true,
        Some(&[]),
        None,
    )
    .err()
    .expect("must fail when neither cached cert nor Keychain matches explicit --profile");
    let msg4 = format!("{err4:#}");
    assert!(
        msg4.contains("XCLOOM-PREVIEW-SIGNING-MISMATCH"),
        "expected XCLOOM-PREVIEW-SIGNING-MISMATCH, got: {msg4}"
    );
    assert!(
        !msg4.contains("--bundle-id-suffix"),
        "wildcard cert mismatch must never suggest --bundle-id-suffix: {msg4}"
    );

    let mut team5 = team_id.to_string();
    let mut prof5 = None;
    let mut warns5 = Vec::new();
    let err5 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-LIVE"),
        &mut team5,
        &mut prof5,
        &mut warns5,
        true,
        Some(&[]),
        Some(std::slice::from_ref(&xcode_dir)),
    )
    .err()
    .expect("must fail when neither cached cert nor Keychain matches Xcode wildcard");
    let msg5 = format!("{err5:#}");
    assert!(
        msg5.contains("XCLOOM-PREVIEW-SIGNING-MISMATCH"),
        "expected XCLOOM-PREVIEW-SIGNING-MISMATCH, got: {msg5}"
    );
    assert!(
        !msg5.contains("--bundle-id-suffix"),
        "wildcard profile in Xcode dir must never emit false --bundle-id-suffix hint: {msg5}"
    );
}

#[test]
fn preview_wildcard_udid_and_exact_base_profile_hints_behave_accurately() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("provisioning");
    fs::create_dir_all(&cache).unwrap();
    let team_id = "ABCDE12345";

    let key = CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        3,
        "Apple Development: Dev (ABCDE12345)",
        team_id,
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let details = xcloom_sign::der_cms::extract_x509_cert_details(&cert).unwrap();
    let kc_ids = vec![LocalKeychainIdentity {
        sha1_hex: details.sha1_hex.to_ascii_uppercase(),
        common_name: details.common_name,
        team_id: Some(team_id.into()),
        cert_sha256_hex: Some(details.sha256_hex),
        cert_der: Some(cert.clone()),
    }];

    // 1. Explicit wildcard `--profile` missing the requested UDID reports UDID-UNPROVISIONED (not BaseBundleIdOnly).
    let wild_path = td.path().join("wild.mobileprovision");
    fs::write(
        &wild_path,
        make_dev_profile(team_id, "ABCDE12345.*", &["UDID-OTHER"], &[&cert]),
    )
    .unwrap();
    let mut team1 = team_id.to_string();
    let mut prof1 = Some(wild_path);
    let mut warns1 = Vec::new();
    let err1 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-MISSING"),
        &mut team1,
        &mut prof1,
        &mut warns1,
        true,
        Some(&kc_ids),
        None,
    )
    .err()
    .expect("missing UDID in explicit wildcard profile must fail");
    let msg1 = format!("{err1:#}");
    assert!(
        msg1.contains("XCLOOM-PREVIEW-UDID-UNPROVISIONED"),
        "expected UDID error, got: {msg1}"
    );
    assert!(!msg1.contains("--bundle-id-suffix"), "got: {msg1}");

    // 2. Explicit exact non-wildcard `--profile` for `dev.xcloom.t3demo` STILL reports the helpful
    //    `--bundle-id-suffix ""` hint when `dev.xcloom.t3demo.dev` is requested.
    let exact_base = td.path().join("exact-base.mobileprovision");
    fs::write(
        &exact_base,
        make_dev_profile(
            team_id,
            "ABCDE12345.dev.xcloom.t3demo",
            &["UDID-1"],
            &[&cert],
        ),
    )
    .unwrap();
    let mut team2 = team_id.to_string();
    let mut prof2 = Some(exact_base);
    let mut warns2 = Vec::new();
    let err2 = resolve_preview_signing_with_overrides(
        Some(&cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-1"),
        &mut team2,
        &mut prof2,
        &mut warns2,
        true,
        Some(&kc_ids),
        None,
    )
    .err()
    .expect("exact base profile without .dev must emit suffix hint");
    assert_eq!(
        format!("{err2:#}"),
        format_dev_suffix_profile_mismatch_error("dev.xcloom.t3demo.dev", "dev.xcloom.t3demo")
    );
}

#[test]
fn preview_local_keychain_adhoc_inspect_decision_enforces_host_and_security_guards() {
    let base_opts = PreviewOptions {
        live: true,
        scheme: Some("T3Demo".into()),
        team_id: "ABCDE12345".into(),
        ..PreviewOptions::default()
    };
    let eligible = PreviewLocalBuildFallbackContext {
        is_macos: true,
        fallback_disabled_by_env: false,
        untrusted_pr: false,
        keychain_locked: false,
        has_local_keychain_dev_identity: true,
        has_matching_cached_signing: false,
    };

    // Eligible local macOS fallback without matching cached signing sets `adhoc_inspect: true`
    // AND preserves `--live` hot-ready Swift/linker flags and `team_id`.
    let lopts =
        build_preview_local_build_options_with_context(&base_opts, "ABCDE12345".into(), eligible);
    assert!(lopts.adhoc_inspect);
    assert_eq!(lopts.team_id, "ABCDE12345");
    assert!(lopts
        .extra_xcode_args
        .iter()
        .any(|a| a.contains("-enable-implicit-dynamic")));
    assert!(lopts
        .extra_xcode_args
        .iter()
        .any(|a| a.contains("-Wl,-interposable")));

    // Non-macOS (Linux), CI/headless, untrusted PR, locked Keychain, missing Keychain identity,
    // or matching cached signing MUST keep `adhoc_inspect: false`.
    for (label, ctx) in [
        (
            "non-macos",
            PreviewLocalBuildFallbackContext {
                is_macos: false,
                ..eligible
            },
        ),
        (
            "ci-or-disabled",
            PreviewLocalBuildFallbackContext {
                fallback_disabled_by_env: true,
                ..eligible
            },
        ),
        (
            "untrusted-pr",
            PreviewLocalBuildFallbackContext {
                untrusted_pr: true,
                ..eligible
            },
        ),
        (
            "locked-keychain",
            PreviewLocalBuildFallbackContext {
                keychain_locked: true,
                ..eligible
            },
        ),
        (
            "no-keychain-identity",
            PreviewLocalBuildFallbackContext {
                has_local_keychain_dev_identity: false,
                ..eligible
            },
        ),
        (
            "cached-signing-matches",
            PreviewLocalBuildFallbackContext {
                has_matching_cached_signing: true,
                ..eligible
            },
        ),
    ] {
        assert!(
            !preview_build_should_use_local_keychain_adhoc_inspect(&base_opts, ctx),
            "adhoc_inspect must be false for {label}"
        );
    }

    // Explicit `--p12`, `--cert`, or `--key` MUST NEVER enable Keychain fallback `adhoc_inspect`.
    for (label, opts) in [
        (
            "explicit-p12",
            PreviewOptions {
                p12: Some(PathBuf::from("dev.p12")),
                ..base_opts.clone()
            },
        ),
        (
            "explicit-cert",
            PreviewOptions {
                cert: Some(PathBuf::from("dev.cer")),
                ..base_opts.clone()
            },
        ),
        (
            "explicit-key",
            PreviewOptions {
                key: Some(PathBuf::from("dev.key")),
                ..base_opts.clone()
            },
        ),
    ] {
        assert!(
            !preview_build_should_use_local_keychain_adhoc_inspect(&opts, eligible),
            "adhoc_inspect must be false for {label}"
        );
    }

    // Explicit signing material (`--p12`, or `--cert` + `--key`), cached provisioning material,
    // explicit `--profile`, or `--entitlements strip|rewrite` all build unsigned (`adhoc_inspect`)
    // with `--live` flags so `preview` applies entitlements/bundle-ID rewrites and signs once.
    let no_keychain_no_cache = PreviewLocalBuildFallbackContext {
        is_macos: false,
        has_local_keychain_dev_identity: false,
        has_matching_cached_signing: false,
        ..eligible
    };
    for (label, opts, unsigned, explicit_mat) in [
        (
            "p12",
            PreviewOptions {
                p12: Some(PathBuf::from("dev.p12")),
                ..base_opts.clone()
            },
            true,
            true,
        ),
        (
            "cert-key-profile",
            PreviewOptions {
                cert: Some(PathBuf::from("dev.cer")),
                key: Some(PathBuf::from("dev.pem")),
                profile: Some(PathBuf::from("dev.mobileprovision")),
                ..base_opts.clone()
            },
            true,
            true,
        ),
        (
            "profile-with-strip-entitlements",
            PreviewOptions {
                profile: Some(PathBuf::from("com.example.app.dev.mobileprovision")),
                entitlements: "strip".into(),
                ..base_opts.clone()
            },
            true,
            false,
        ),
        (
            "entitlements-strip-only",
            PreviewOptions {
                entitlements: "strip".into(),
                ..base_opts.clone()
            },
            true,
            false,
        ),
        (
            "entitlements-remove-alias-uppercase",
            PreviewOptions {
                entitlements: "REMOVE".into(),
                ..base_opts.clone()
            },
            true,
            false,
        ),
        (
            "entitlements-suffix-alias",
            PreviewOptions {
                entitlements: "suffix".into(),
                ..base_opts.clone()
            },
            true,
            false,
        ),
        (
            "cert-without-key",
            PreviewOptions {
                cert: Some(PathBuf::from("dev.cer")),
                ..base_opts.clone()
            },
            false,
            false,
        ),
        (
            "key-without-cert",
            PreviewOptions {
                key: Some(PathBuf::from("dev.pem")),
                ..base_opts.clone()
            },
            false,
            false,
        ),
        ("no-material-no-cache", base_opts.clone(), false, false),
    ] {
        let lopts = build_preview_local_build_options_with_context(
            &opts,
            "ABCDE12345".into(),
            no_keychain_no_cache,
        );
        assert_eq!(lopts.adhoc_inspect, unsigned, "{label}");
        assert_eq!(lopts.suppress_adhoc_inspect_warning, unsigned, "{label}");
        assert_eq!(
            preview_signs_with_explicit_material(&opts),
            explicit_mat,
            "{label}"
        );
        for flag in [
            "-enable-implicit-dynamic",
            "-enable-private-imports",
            "-Wl,-interposable",
        ] {
            assert!(
                lopts.extra_xcode_args.iter().any(|a| a.contains(flag)),
                "{label}: {flag}"
            );
        }
    }

    // Matching cached provisioning signing on a trusted repo also skips premature inner device
    // signing (preview signs once with the user's `--entitlements` policy); partial PEM or
    // untrusted PR must stay `false` even when cached signing / `--profile` / `--entitlements`
    // are set.
    let cached_trusted = PreviewLocalBuildFallbackContext {
        has_matching_cached_signing: true,
        ..no_keychain_no_cache
    };
    let lopts_cached = build_preview_local_build_options_with_context(
        &base_opts,
        "ABCDE12345".into(),
        cached_trusted,
    );
    assert!(lopts_cached.adhoc_inspect);
    assert!(lopts_cached.suppress_adhoc_inspect_warning);

    for (label, opts) in [
        (
            "partial-cert-with-cache-profile-strip",
            PreviewOptions {
                cert: Some(PathBuf::from("dev.cer")),
                profile: Some(PathBuf::from("dev.mobileprovision")),
                entitlements: "strip".into(),
                ..base_opts.clone()
            },
        ),
        (
            "partial-key-with-cache-profile-rewrite",
            PreviewOptions {
                key: Some(PathBuf::from("dev.pem")),
                profile: Some(PathBuf::from("dev.mobileprovision")),
                entitlements: "rewrite".into(),
                ..base_opts.clone()
            },
        ),
    ] {
        let lopts_partial = build_preview_local_build_options_with_context(
            &opts,
            "ABCDE12345".into(),
            cached_trusted,
        );
        assert!(!lopts_partial.adhoc_inspect, "{label}");
        assert!(!lopts_partial.suppress_adhoc_inspect_warning, "{label}");
    }

    let cached_untrusted = PreviewLocalBuildFallbackContext {
        untrusted_pr: true,
        ..cached_trusted
    };
    for (label, opts) in [
        ("untrusted-cached-only", base_opts.clone()),
        (
            "untrusted-with-profile-and-rewrite",
            PreviewOptions {
                profile: Some(PathBuf::from("dev.mobileprovision")),
                entitlements: "rewrite".into(),
                ..base_opts.clone()
            },
        ),
    ] {
        let lopts_untrusted = build_preview_local_build_options_with_context(
            &opts,
            "ABCDE12345".into(),
            cached_untrusted,
        );
        assert!(!lopts_untrusted.adhoc_inspect, "{label}");
        assert!(!lopts_untrusted.suppress_adhoc_inspect_warning, "{label}");
    }

    // Verify `try_match_cached_cert_for_explicit_profile` distinguishes stale cert mismatch vs match.
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("provisioning");
    let (cached_cert, _) =
        write_cached_team_cert_store(&cache, "ABCDE12345", "c1", "com.acme.other");
    let other_key = CodeSignPrivateKey::generate_p256();
    let other_cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &other_key,
        9,
        "Apple Development: Other (ABCDE12345)",
        "ABCDE12345",
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let prof_mismatched = ProvisioningProfileMeta::from_bytes(make_dev_profile(
        "ABCDE12345",
        "ABCDE12345.*",
        &["UDID-1"],
        &[&other_cert],
    ))
    .unwrap();
    let prof_matched = ProvisioningProfileMeta::from_bytes(make_dev_profile(
        "ABCDE12345",
        "ABCDE12345.*",
        &["UDID-1"],
        &[&cached_cert],
    ))
    .unwrap();
    assert!(matches!(
        try_match_cached_cert_for_explicit_profile(&cache, Some("ABCDE12345"), &prof_mismatched)
            .unwrap(),
        ExplicitProfileStoreLookup::Mismatched { .. }
    ));
    assert!(matches!(
        try_match_cached_cert_for_explicit_profile(&cache, Some("ABCDE12345"), &prof_matched)
            .unwrap(),
        ExplicitProfileStoreLookup::Matched { ref team_id, .. } if team_id == "ABCDE12345"
    ));
}

fn der_to_cert_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[test]
fn preview_corrupt_manifests_fail_closed_after_readonly_probe_and_pem_cached_cert_matches_profile()
{
    let team_id = "ABCDE12345";
    let live_key = CodeSignPrivateKey::generate_p256();
    let live_cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &live_key,
        7,
        "Apple Development: Live (ABCDE12345)",
        team_id,
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let live_details = xcloom_sign::der_cms::extract_x509_cert_details(&live_cert).unwrap();
    let live_kc_ids = vec![LocalKeychainIdentity {
        sha1_hex: live_details.sha1_hex.to_ascii_uppercase(),
        common_name: live_details.common_name,
        team_id: Some(team_id.into()),
        cert_sha256_hex: Some(live_details.sha256_hex),
        cert_der: Some(live_cert.clone()),
    }];

    let td = tempfile::tempdir().unwrap();
    let explicit_prof_path = td.path().join("explicit-wildcard.mobileprovision");
    let explicit_prof_bytes = make_dev_profile(team_id, "ABCDE12345.*", &["UDID-1"], &[&live_cert]);
    fs::write(&explicit_prof_path, &explicit_prof_bytes).unwrap();
    let explicit_prof_meta = ProvisioningProfileMeta::from_bytes(explicit_prof_bytes).unwrap();

    // 1. Corrupt legacy flat `<cache>/manifest.json`: read-only probe MUST NOT quarantine it, and
    //    `resolve_preview_signing_with_overrides` MUST fail closed with XCLOOM-SIGN-MANIFEST-CORRUPT.
    let legacy_cache = td.path().join("prov-corrupt-legacy");
    fs::create_dir_all(&legacy_cache).unwrap();
    let legacy_manifest = legacy_cache.join("manifest.json");
    fs::write(&legacy_manifest, b"{not valid json").unwrap();

    assert!(
        probe_has_matching_cached_signing_readonly(
            &legacy_cache,
            Some(team_id),
            Some(&explicit_prof_meta),
        ),
        "read-only probe must defer on pending legacy flat manifest"
    );
    assert!(
        probe_has_matching_cached_signing_readonly(&legacy_cache, Some(team_id), None),
        "read-only probe without explicit profile must defer on pending legacy flat manifest"
    );
    assert!(
        legacy_manifest.is_file(),
        "read-only probe must never quarantine or move corrupt legacy manifest.json"
    );

    let mut team_l = team_id.to_string();
    let mut prof_l = Some(explicit_prof_path.clone());
    let mut warns_l = Vec::new();
    let err_legacy = resolve_preview_signing_with_overrides(
        Some(&legacy_cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-1"),
        &mut team_l,
        &mut prof_l,
        &mut warns_l,
        true,
        Some(&live_kc_ids),
        None,
    )
    .err()
    .expect("corrupt legacy flat manifest must fail closed instead of falling back to Keychain");
    assert!(
        format!("{err_legacy:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "expected XCLOOM-SIGN-MANIFEST-CORRUPT, got: {err_legacy:#}"
    );

    // 2. Corrupt per-team `<cache>/<team_id>/manifest.json`: read-only probe MUST NOT quarantine it,
    //    and `resolve_preview_signing_with_overrides` MUST fail closed with XCLOOM-SIGN-MANIFEST-CORRUPT.
    let team_cache = td.path().join("prov-corrupt-team");
    let tdir_corrupt = team_cache.join(team_id);
    fs::create_dir_all(&tdir_corrupt).unwrap();
    let team_manifest = tdir_corrupt.join("manifest.json");
    fs::write(&team_manifest, b"{corrupt team manifest").unwrap();

    assert!(
        probe_has_matching_cached_signing_readonly(
            &team_cache,
            Some(team_id),
            Some(&explicit_prof_meta),
        ),
        "read-only probe must defer on corrupt team manifest"
    );
    assert!(
        probe_has_matching_cached_signing_readonly(&team_cache, Some(team_id), None),
        "read-only probe without explicit profile must defer on corrupt team manifest"
    );
    assert!(
        team_manifest.is_file(),
        "read-only probe must never quarantine or move corrupt <team_id>/manifest.json"
    );

    let mut team_t = team_id.to_string();
    let mut prof_t = Some(explicit_prof_path.clone());
    let mut warns_t = Vec::new();
    let err_team = resolve_preview_signing_with_overrides(
        Some(&team_cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-1"),
        &mut team_t,
        &mut prof_t,
        &mut warns_t,
        true,
        Some(&live_kc_ids),
        None,
    )
    .err()
    .expect("corrupt team manifest must fail closed instead of falling back to Keychain");
    assert!(
        format!("{err_team:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "expected XCLOOM-SIGN-MANIFEST-CORRUPT, got: {err_team:#}"
    );

    // 3. PEM-encoded cached `cert_file` matches explicit `--profile` via `PreviewSigningBackend::Pure`
    //    (never silently skipped by DER-only parsing).
    let pem_cache = td.path().join("prov-pem-cert");
    let pem_tdir = pem_cache.join(team_id);
    fs::create_dir_all(&pem_tdir).unwrap();
    let pem_cert_str = der_to_cert_pem(&live_cert);
    fs::write(pem_tdir.join("pem_c1.cer"), pem_cert_str.as_bytes()).unwrap();
    fs::write(
        pem_tdir.join("pem_c1.key.pem"),
        live_key.to_pkcs8_pem().unwrap(),
    )
    .unwrap();
    let p12 = xcloom_sign::der_cms::export_pkcs12_bundle(
        &live_key,
        std::slice::from_ref(&live_cert),
        "pw",
        "pem_c1",
    )
    .unwrap();
    fs::write(pem_tdir.join("pem_c1.p12"), &p12).unwrap();

    let pem_details = xcloom_sign::der_cms::extract_x509_cert_details(&live_cert).unwrap();
    let mut pem_manifest = xcloom_asc::TeamProvisionManifest::new(team_id, None);
    pem_manifest.certs.push(xcloom_asc::CachedCertEntry {
        id: "pem_c1".into(),
        sha256_fingerprint: pem_details.sha256_hex,
        sha1_fingerprint: pem_details.sha1_hex,
        serial_hex: pem_details.serial_hex,
        common_name: pem_details.common_name,
        team_id: team_id.into(),
        not_after_unix: pem_details.not_after_unix,
        spki_sha256: pem_details.spki_sha256_hex,
        cert_type: "IOS_DEVELOPMENT".into(),
        source: xcloom_asc::CertSource::KeychainImported,
        has_wwdr_chain: false,
        cert_file: "pem_c1.cer".into(),
        key_file: "pem_c1.key.pem".into(),
        p12_file: "pem_c1.p12".into(),
        p12_password_file: None,
    });
    xcloom_asc::save_team_manifest_locked(&pem_cache, &pem_manifest).unwrap();

    assert!(
        probe_has_matching_cached_signing_readonly(
            &pem_cache,
            Some(team_id),
            Some(&explicit_prof_meta),
        ),
        "PEM-encoded cached cert_file must be recognized by read-only probe"
    );
    let mut team_p = team_id.to_string();
    let mut prof_p = Some(explicit_prof_path);
    let mut warns_p = Vec::new();
    let resolved_pem = resolve_preview_signing_with_overrides(
        Some(&pem_cache),
        "dev.xcloom.t3demo.dev",
        "dev.xcloom.t3demo",
        Some("UDID-1"),
        &mut team_p,
        &mut prof_p,
        &mut warns_p,
        true,
        Some(&[]),
        None,
    )
    .expect("PEM-encoded cached cert_file must match explicit --profile");
    assert!(
        matches!(resolved_pem, PreviewSigningBackend::Pure(_)),
        "PEM-encoded cached cert_file must resolve via Pure cached backend"
    );
}

fn install_page_test_hub(td: &Path) -> PreviewHubState {
    let ipa_file = td.join("app-dev.ipa");
    fs::write(&ipa_file, b"PK\x03\x04dummy-ipa-payload").unwrap();
    let ipa_len = fs::metadata(&ipa_file).unwrap().len();
    PreviewHubState {
        slot: Arc::new(Mutex::new(PreviewClaimSlot {
            claim_token: "claim-page-test".into(),
            claimed: false,
            claimed_at: None,
            ipa_retired: false,
            ipa_size: ipa_len,
            downloaded_ranges: Vec::new(),
            expires_at: Instant::now() + PREVIEW_CLAIM_TTL,
            artifact: OtaArtifact {
                token: "ipa-page-test".into(),
                ipa_path: ipa_file,
                bundle_id: "com.acme.pairdemo.dev".into(),
                version: "1.0.0".into(),
                title: "PairDemo Dev".into(),
                ..Default::default()
            },
            public_base_url: "https://preview.xcloom.example.com".into(),
        })),
        upgrade_token: "upg-page-test".into(),
        resign_ctx: Arc::new(std::sync::OnceLock::new()),
        once_notify: Arc::new(Notify::new()),
    }
}

/// The local install page only installs the app: no pairing form, field, button or script for
/// any client or language, no `connect-src`, and no code exchange route on the hub. (A local hub
/// app pairs with the pairing link or its QR code; a relay app takes the code in Pair with Mac.)
#[tokio::test]
async fn local_install_page_takes_no_pairing_code() {
    use tower::ServiceExt;
    let td = tempfile::tempdir().unwrap();
    let router = build_preview_router_with_token(install_page_test_hub(td.path())).0;
    let clients = [
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "safari"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 MicroMessenger/8.0.50", "wechat"),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", "desktop"),
    ];
    let mut pages = 0;
    for lang in ["en-US", "zh-CN"] {
        for (ua, name) in clients {
            let resp = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/install/claim-page-test")
                        .header(header::USER_AGENT, ua)
                        .header(header::ACCEPT_LANGUAGE, lang)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{lang} {name}");
            let csp = resp.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .to_string();
            assert!(!csp.contains("connect-src"), "{lang} {name}: {csp}");
            let html = String::from_utf8(
                axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(html.contains("PairDemo Dev"), "{lang} {name}");
            for needle in [
                "pair-card",
                "id=\"pair-code\"",
                "pair-submit",
                "pair-cfg",
                "/ota/pair-code/",
                "Pair with Mac",
            ] {
                assert!(!html.contains(needle), "{lang} {name}: {needle}");
            }
            pages += 1;
        }
    }
    assert_eq!(pages, 6);

    // The former exchange route is gone.
    let resp = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/ota/pair-code/claim-page-test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(r#"{"code":"482917"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            resp.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ),
        "{}",
        resp.status()
    );
}

#[test]
fn a_zero_rebind_load_is_reported_as_a_failed_apply() {
    use xcloom_pack::live_preview::{ErrorPhase, LiveEventKind, LivePreviewStats};
    let summary = live_summary(
        LivePreviewStats {
            failed: 1,
            consecutive_failures: 1,
            ..LivePreviewStats::default()
        },
        vec![live_event(LiveEventKind::ApplyFailed {
            generation: 1,
            phase: ErrorPhase::Rebind,
            error: "the device loaded the patch but rebound 0 symbols".into(),
        })],
    );
    let mut rep = json!({ "ok": true, "status": "serving", "live": true });
    apply_live_summary_to_report(&mut rep, &summary, true).unwrap();
    assert_eq!(rep["ok"], json!(false));
    assert_eq!(rep["live_outcomes"][0]["phase"], json!("rebind"));
    assert!(check_live_preview_exit_status(&rep, true).is_err());
}

#[test]
fn local_preview_room_cleanup_guard_forgets_initial_and_rotated_rooms_on_drop() {
    let td = tempfile::tempdir().unwrap();
    let paths = crate::tunnel_cli::TunnelStatePaths::under(td.path());
    let (scalar, _) = crate::tunnel_cli::generate_recoverable_host_keypair();
    let test_pair_val = "test-pair-".repeat(5);

    // Save initial local-hub room as active.
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: "https://ephemeral.trycloudflare.com",
            host_relay_url: Some("http://127.0.0.1:49152"),
            room_id: "rm_local_1",
            room_token: "rtk_1",
            host_scalar: &scalar,
            pair_secret: &test_pair_val,
            local_hub: true,
            create_room_token: Some("ctk_1"),
        },
    )
    .unwrap();
    assert!(paths.active_file.is_file());

    let (guard, active_tracker) =
        LocalPreviewRoomCleanupGuard::new(vec![paths.clone()], "rm_local_1".into());

    // Simulate R-5 rotation to `rm_local_2` on the same local hub.
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: "https://ephemeral.trycloudflare.com",
            host_relay_url: Some("http://127.0.0.1:49152"),
            room_id: "rm_local_2",
            room_token: "rtk_2",
            host_scalar: &scalar,
            pair_secret: &test_pair_val,
            local_hub: true,
            create_room_token: Some("ctk_1"),
        },
    )
    .unwrap();
    *active_tracker.lock().unwrap() = "rm_local_2".into();

    drop(guard);

    assert!(
        !paths.active_file.exists(),
        "active-tunnel.json must be cleared when local preview hub stops"
    );
    assert!(
        crate::tunnel_cli::load_saved_tunnel_room_from_paths(
            &paths.rooms_dir,
            &paths.active_file,
            Some("rm_local_1"),
        )
        .is_none(),
        "initial local-hub room file must be removed on exit"
    );
    assert!(
        crate::tunnel_cli::load_saved_tunnel_room_from_paths(
            &paths.rooms_dir,
            &paths.active_file,
            Some("rm_local_2"),
        )
        .is_none(),
        "rotated local-hub room file must be removed on exit"
    );

    // An external relay room saved as active must NOT be clobbered when a different local room stops.
    crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(
        &paths,
        &crate::tunnel_cli::NewTunnelRoom {
            relay_url: "https://relay.xcloom.dev",
            host_relay_url: Some("https://relay.xcloom.dev"),
            room_id: "rm_ext_keep",
            room_token: "rtk_ext",
            host_scalar: &scalar,
            pair_secret: &test_pair_val,
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();
    let (other_guard, _) =
        LocalPreviewRoomCleanupGuard::new(vec![paths.clone()], "rm_local_other".into());
    drop(other_guard);
    assert!(
        paths.active_file.is_file(),
        "unrelated external relay room must remain active"
    );
}

#[test]
fn preview_qr_artifacts_and_live_ready_event_expose_png_and_transient_pair_code() {
    let td = tempfile::tempdir().unwrap();
    let install_url = "https://preview-live.trycloudflare.com/install/tok_abc123";
    let qr = hub::write_preview_qr_artifacts(td.path(), install_url).unwrap();
    assert_eq!(qr.png_path, td.path().join("qr.png"));
    assert_eq!(qr.svg_path, td.path().join("qr.svg"));
    let png_bytes = fs::read(&qr.png_path).unwrap();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&qr.png_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let report = json!({
        "ok": true,
        "status": "serving",
        "install_url": install_url,
        "qr_png_path": qr.png_path,
        "qr_svg_path": qr.svg_path,
        "room_id": "rm_live_99",
    });
    let ready = hub::build_live_ready_json_event(&report, Some("482 917"));
    assert_eq!(ready["event"], json!("ready"));
    assert_eq!(ready["pair_code"], json!("482 917"));
    assert_eq!(ready["install_url"], json!(install_url));
    assert_eq!(ready["qr_png_path"], json!(qr.png_path));
    assert_eq!(ready["room_id"], json!("rm_live_99"));
    assert_eq!(
        ready["wait_command"],
        json!("xcloom tunnel wait --room-id rm_live_99 --for paired --json")
    );
    // Persisted report object itself must remain free of `pair_code`.
    assert!(report.get("pair_code").is_none());
}

/// A used or expired single-claim link shows the expired status page to a browser and keeps the
/// JSON error for other clients.
#[test]
fn closed_claim_link_shows_the_expired_page_to_browsers_and_json_to_clients() {
    use axum::body::to_bytes;
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    let artifact = OtaArtifact {
        version: "1.2".into(),
        build: Some("34".into()),
        title: "Big Dev".into(),
        ..Default::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let body =
        |resp: axum::response::Response| rt.block_on(to_bytes(resp.into_body(), 1 << 20)).unwrap();

    let mut html = HeaderMap::new();
    html.insert(
        header::ACCEPT,
        HeaderValue::from_static("text/html,application/xhtml+xml,*/*;q=0.8"),
    );
    let resp = super::pair_code::closed_claim_response(&html, &artifact);
    assert_eq!(resp.status(), StatusCode::GONE);
    assert!(resp.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    let page = String::from_utf8(body(resp).to_vec()).unwrap();
    assert!(
        page.contains("Big Dev") && page.contains("1.2 (34)"),
        "{page}"
    );
    assert!(!page.contains("manifest_claim_consumed_or_expired"));

    for accept in [
        None,
        Some("application/json"),
        Some("*/*"),
        Some("text/html;q=0"),
    ] {
        let mut h = HeaderMap::new();
        if let Some(a) = accept {
            h.insert(header::ACCEPT, HeaderValue::from_static(a));
        }
        let resp = super::pair_code::closed_claim_response(&h, &artifact);
        assert_eq!(resp.status(), StatusCode::GONE);
        let v: serde_json::Value = serde_json::from_slice(&body(resp)).unwrap();
        assert_eq!(
            v["error"], "manifest_claim_consumed_or_expired",
            "{accept:?}"
        );
    }
}

/// The `--json` error object `xcloom preview --json` prints for `err`.
fn json_error(err: &anyhow::Error) -> Value {
    let exit = crate::output::error_exit_code(err);
    let doc = crate::output::render_cli_error_json(err, exit);
    let text = crate::output::finish_json_text(
        serde_json::to_string_pretty(&doc).unwrap(),
        Some("preview"),
    );
    serde_json::from_str::<Value>(&text).unwrap()["error"].clone()
}

/// `--tunnel relay` without `--relay-url` uses the XCLoom relay; without `xcloom login` it stops
/// with the login-required error for that relay (no fallback: the relay was asked for by name),
/// and it never suggests `xcloom ota`.
#[tokio::test]
async fn relay_tunnel_without_relay_url_uses_the_xcloom_relay_and_needs_login() {
    // Logged out whatever the host has: no cloud token from the environment or config files.
    let td = tempfile::tempdir().unwrap();
    let mut env = xcloom_test_support::EnvGuard::new();
    env.isolate_cloud(&td.path().join("cloud"));
    let err = execute_preview(
        &PreviewOptions {
            tunnel: "relay".into(),
            ..PreviewOptions::default()
        },
        false,
    )
    .await
    .unwrap_err();
    let msg = crate::output::render_error_message(&err);
    assert!(msg.contains("https://relay.xcloom.dev"), "{msg}");
    assert!(!msg.contains("RELAY-URL-REQUIRED"), "{msg}");
    let e = json_error(&err);
    assert_eq!(e["code"], "XCLOOM-CLOUD-LOGIN-REQUIRED", "{e}");
    assert_eq!(e["next_command"], "xcloom login", "{e}");
    for shown in [msg.as_str(), &e.to_string()] {
        assert!(!shown.contains("xcloom ota"), "{shown}");
    }
}

/// An unknown `--tunnel` value names the three accepted ones.
#[tokio::test]
async fn unknown_tunnel_value_names_auto_relay_and_cloudflare() {
    let err = execute_preview(
        &PreviewOptions {
            tunnel: "ngrok".into(),
            ..PreviewOptions::default()
        },
        false,
    )
    .await
    .unwrap_err();
    let msg = crate::output::render_error_message(&err);
    assert!(
        msg.contains("XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED")
            && msg.contains("auto, relay or cloudflare"),
        "{msg}"
    );
}

/// `--tunnel` defaults to `auto` on the command line and in MCP options.
#[test]
fn tunnel_defaults_to_auto() {
    assert_eq!(PreviewOptions::default().tunnel, "auto");
    let args = std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(|| {
            match <crate::Cli as clap::Parser>::try_parse_from(["xcloom", "preview"])
                .unwrap()
                .cmd
            {
                crate::Commands::Preview(a) => a.tunnel.clone(),
                _ => unreachable!(),
            }
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(args, "auto");
}

/// A third-party `--relay-url` with `user:password@` never shows the password in the missing
/// token error, and its next step quotes the URL so a shell reads it as one argument.
#[test]
fn missing_relay_token_error_redacts_and_quotes_the_relay_url() {
    let other = relay_credentials_missing_error_for("https://user:s3cr3t@relay.example.com", false);
    let msg = crate::output::render_error_message(&other);
    let o = json_error(&other);
    let shown = format!("{msg}\n{o}");
    assert!(
        !shown.contains("s3cr3t") && !shown.contains("user:"),
        "{shown}"
    );
    assert!(
        msg.contains("https://<redacted>@relay.example.com is not an XCLoom relay"),
        "{msg}"
    );
    let next = o["next_command"].as_str().unwrap();
    assert_eq!(
        next,
        "xcloom preview --relay-url 'https://<redacted>@relay.example.com' --relay-token <TOKEN>"
    );
    let words = shlex::split(next).unwrap();
    assert_eq!(
        words[3], "https://<redacted>@relay.example.com",
        "{words:?}"
    );

    let odd = relay_credentials_missing_error_for("https://relay.example.com/a;b c", false);
    let next = json_error(&odd)["next_command"]
        .as_str()
        .unwrap()
        .to_string();
    let words = shlex::split(&next).unwrap();
    assert_eq!(words[3], "https://relay.example.com/a;b c", "{next}");

    let hosted = relay_credentials_missing_error_for("https://user:s3cr3t@relay.xcloom.dev", true);
    let shown = format!(
        "{}\n{}",
        crate::output::render_error_message(&hosted),
        json_error(&hosted)
    );
    assert!(!shown.contains("s3cr3t"), "{shown}");
}

/// Missing relay credentials are a local problem: the XCLoom relay takes `xcloom login`, any
/// other relay its own `--relay-token`. Neither error names environment variables `--help` does
/// not document, nor carries the relay-upload (network failure) explanation.
#[test]
fn missing_relay_credentials_point_to_login_or_relay_token_without_internal_env_vars() {
    let hosted = relay_credentials_missing_error_for("https://relay.xcloom.dev", true);
    let other = relay_credentials_missing_error_for("https://relay.example.com", false);

    let hosted_msg = crate::output::render_error_message(&hosted);
    assert_eq!(
        hosted_msg,
        "XCLOOM-CLOUD-LOGIN-REQUIRED: publishing a preview to https://relay.xcloom.dev needs XCLoom Cloud credentials (run `xcloom login`)"
    );
    let e = json_error(&hosted);
    assert_eq!(e["code"], "XCLOOM-CLOUD-LOGIN-REQUIRED");
    assert_eq!(e["next_command"], "xcloom login");

    let other_msg = crate::output::render_error_message(&other);
    assert!(
        other_msg.starts_with("XCLOOM-PREVIEW-RELAY-TOKEN-REQUIRED: ")
            && other_msg.contains("--relay-token <TOKEN>"),
        "{other_msg}"
    );
    let o = json_error(&other);
    assert_eq!(o["code"], "usage_error");
    assert_eq!(o["exit_code"], 2);
    assert_eq!(
        o["next_command"],
        "xcloom preview --relay-url https://relay.example.com --relay-token <TOKEN>"
    );

    for (msg, json, code) in [
        (&hosted_msg, e, "XCLOOM-CLOUD-LOGIN-REQUIRED"),
        (&other_msg, o, "usage_error"),
    ] {
        let footer = crate::explain_cli::format_cli_error_footer(msg, code).unwrap_or_default();
        let shown = format!("{msg}\n{json}\n{footer}");
        for env in [
            "XCLOOM_OTA_UPLOAD_TOKEN",
            "OTA_UPLOAD_TOKEN",
            "XCLOOM_TRUSTED_RELAY_URL",
            "XCLOOM_TOKEN",
        ] {
            assert!(!shown.contains(env), "names {env}: {shown}");
        }
        for network in ["network error", "HTTP error", "RELAY-UNAVAILABLE"] {
            assert!(!shown.contains(network), "network hint: {shown}");
        }
    }
}

/// A repo whose app lives in `ios/` gets the "using <ios>" notice once per preview: the project
/// check before the build and the build options both resolve the folder, and only the second
/// tells the user.
#[test]
fn preview_of_an_ios_subfolder_app_announces_the_folder_once() {
    let td = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(td.path()).unwrap();
    let ios = root.join("ios");
    std::fs::create_dir_all(ios.join("App.xcodeproj")).unwrap();
    std::fs::write(ios.join("App.xcodeproj/project.pbxproj"), "{}").unwrap();
    let opts = PreviewOptions {
        repo: root.clone(),
        scheme: Some("App".into()),
        ..PreviewOptions::default()
    };
    let ctx = PreviewLocalBuildFallbackContext {
        is_macos: true,
        fallback_disabled_by_env: false,
        untrusted_pr: false,
        keychain_locked: false,
        has_local_keychain_dev_identity: false,
        has_matching_cached_signing: false,
    };
    let notices = || crate::project_detect::REBASE_NOTICES.with(std::cell::Cell::get);
    let before = notices();

    super::source_app::require_preview_project(&root).unwrap();
    let lopts = build_preview_local_build_options_with_context(&opts, String::new(), ctx);
    assert_eq!(lopts.repo_dir, ios);
    assert_eq!(super::source_app::preview_project_dir(&root), ios);
    assert_eq!(notices() - before, 1, "the ios/ notice must print once");
}

/// `xcloom preview` in a folder without a project stops before building, signing or picking an
/// engine, with the `project_not_found` error and a `--repo` next step that is true for preview.
#[tokio::test]
async fn preview_in_an_empty_folder_names_the_repo_flag_before_building() {
    let empty = tempfile::tempdir().unwrap();
    let err = execute_preview(
        &PreviewOptions {
            repo: empty.path().to_path_buf(),
            tunnel: "cloudflare".into(),
            ..PreviewOptions::default()
        },
        false,
    )
    .await
    .unwrap_err();
    let msg = crate::output::render_error_message(&err);
    assert!(
        msg.contains("no Xcode project") && msg.contains("xcloom preview --repo path/to/App"),
        "{msg}"
    );
    for wrong in ["Direct Engine", "xcodebuild", "adhoc-inspect"] {
        assert!(!msg.contains(wrong), "{wrong}: {msg}");
    }
    let e = json_error(&err);
    assert_eq!(e["code"], "project_not_found");
    assert_eq!(e["next_command"], "xcloom preview --repo <path/to/App>");
}

/// Source tags: on by default for `--live` builds from source, off for prebuilt targets and
/// without `--live`; `--source-tags` forces them, `--no-source-tags` turns them off.
#[test]
fn source_tags_default_on_for_live_source_builds() {
    use super::source_app::{source_tags_mode, SourceTagsMode::*};
    let opts = |live: bool, target: bool, on: bool, off: bool| PreviewOptions {
        live,
        target: target.then(|| PathBuf::from("App.app")),
        source_tags: on,
        no_source_tags: off,
        ..PreviewOptions::default()
    };
    for (live, target, on, off, want) in [
        (true, false, false, false, Default),
        (true, true, false, false, Off),
        (false, false, false, false, Off),
        (true, false, true, false, Forced),
        (false, false, true, false, Forced),
        (true, false, false, true, Off),
    ] {
        assert_eq!(
            source_tags_mode(&opts(live, target, on, off)),
            want,
            "{live} {target} {on} {off}"
        );
    }
    let parse = |argv: &'static [&'static str]| {
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || <crate::Cli as clap::Parser>::try_parse_from(argv).map(|_| ()))
            .unwrap()
            .join()
            .unwrap()
    };
    assert!(parse(&["xcloom", "preview", "--live", "--no-source-tags"]).is_ok());
    assert!(parse(&["xcloom", "preview", "--source-tags", "--no-source-tags"]).is_err());
}

/// A corrupt team manifest is moved aside on its first read, so every path that reads it must
/// stop there: the per-team retry after an ambiguity, and the connected-device preference, which
/// would otherwise see the second read as an empty cache.
#[test]
fn a_corrupt_team_manifest_stops_every_signing_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("provisioning");
    write_two_team_cache(&cache);
    fs::write(cache.join("TEAMAMB002/manifest.json"), b"{not json").unwrap();
    let (mut team, mut prof, mut warns) = (String::new(), None, Vec::new());
    let err = resolve_preview_signing_from_store(
        Some(&cache),
        "com.acme.one.dev",
        None,
        &mut team,
        &mut prof,
        &mut warns,
    )
    .err()
    .expect("a corrupt manifest must stop the ambiguity retry");
    assert!(
        format!("{err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "{err:#}"
    );

    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("provisioning");
    write_two_team_cache(&cache);
    fs::write(cache.join("TEAMAMB001/manifest.json"), b"{not json").unwrap();
    let (mut team, mut prof, mut warns) = ("TEAMAMB001".to_string(), None, Vec::new());
    let err = super::signing::resolve_preview_signing_preferring_devices(
        xcloom_pack::ota::install_mode::InstallMode::SideBySide,
        Some(&cache),
        "com.acme.one.dev",
        "com.acme.one",
        None,
        &["UDID-1".to_string()],
        &mut team,
        &mut prof,
        &mut warns,
        true,
    )
    .err()
    .expect("a corrupt manifest must stop the device preference");
    assert!(
        format!("{err:#}").contains("XCLOOM-SIGN-MANIFEST-CORRUPT"),
        "{err:#}"
    );
}

/// The connected-device preference picks a profile when it can and says so; it does nothing
/// (and says nothing) for an explicit `--profile`.
#[test]
fn device_preference_reports_only_what_it_chose() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("provisioning");
    write_two_team_cache(&cache);
    let run = |profile: Option<PathBuf>| {
        let (mut team, mut prof, mut warns) = ("TEAMAMB002".to_string(), profile, Vec::new());
        let res = super::signing::resolve_preview_signing_preferring_devices(
            xcloom_pack::ota::install_mode::InstallMode::SideBySide,
            Some(&cache),
            "com.acme.two.dev",
            "com.acme.two",
            None,
            &["UDID-1".to_string()],
            &mut team,
            &mut prof,
            &mut warns,
            true,
        );
        (res.is_ok(), warns)
    };
    let (ok, warns) = run(None);
    assert!(ok);
    assert!(
        warns.iter().any(|w| w.contains("connected iPhone UDID-1")),
        "{warns:?}"
    );
    let explicit = std::fs::read_dir(cache.join("TEAMAMB002"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "mobileprovision"))
        .unwrap();
    let (_, warns) = run(Some(explicit));
    assert!(
        !warns.iter().any(|w| w.contains("connected iPhone")),
        "{warns:?}"
    );
}

/// With several teams cached and no `--team`, an iPhone missing from the one team's profile
/// still gets the specific UDID diagnostic, not a generic "no team" error.
#[test]
fn an_unprovisioned_iphone_is_named_with_several_teams_cached() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("provisioning");
    write_two_team_cache(&cache);
    let (mut team, mut prof, mut warns) = (String::new(), None, Vec::new());
    let err = resolve_preview_signing_from_store(
        Some(&cache),
        "com.acme.two.dev",
        Some("UDID-NOT-IN-PROFILE"),
        &mut team,
        &mut prof,
        &mut warns,
    )
    .err()
    .expect("the iPhone is in no profile");
    let msg = format!("{err:#}");
    assert!(msg.contains("XCLOOM-PREVIEW-UDID-UNPROVISIONED"), "{msg}");
    assert!(msg.contains("UDID-NOT-IN-PROFILE"), "{msg}");
}

#[test]
fn a_specific_ad_hoc_keychain_diagnostic_replaces_a_generic_development_miss() {
    use super::signing::prefer_keychain_match;
    use xcloom_sign::LocalKeychainMatch;
    let unavailable = || LocalKeychainMatch::Unavailable {
        reason: "no Apple Development identity".into(),
    };
    let base_only = |bid: &str| LocalKeychainMatch::BaseBundleIdOnly {
        requested_bundle_id: format!("{bid}.dev"),
        base_bundle_id: bid.into(),
        base_profile_name: bid.into(),
        base_profile_path: PathBuf::from(format!("/p/{bid}.mobileprovision")),
    };
    let base_of = |m: LocalKeychainMatch| match m {
        LocalKeychainMatch::BaseBundleIdOnly { base_bundle_id, .. } => Some(base_bundle_id),
        _ => None,
    };
    // Development has nothing, Ad Hoc names the problem: the Ad Hoc diagnostic is shown.
    assert_eq!(
        base_of(prefer_keychain_match(unavailable(), || base_only(
            "com.adhoc"
        ))),
        Some("com.adhoc".into())
    );
    // Development already names a problem: it is kept.
    assert_eq!(
        base_of(prefer_keychain_match(base_only("com.dev"), || base_only(
            "com.adhoc"
        ))),
        Some("com.dev".into())
    );
    // Both generic: the Development reason is kept.
    assert!(matches!(
        prefer_keychain_match(unavailable(), || LocalKeychainMatch::Unavailable { reason: "adhoc".into() }),
        LocalKeychainMatch::Unavailable { reason } if reason.contains("Development")
    ));
}

#[test]
fn plan_entitlement_changes_name_each_bundle_and_the_app() {
    let app = Path::new("/p/Payload/Sky.app");
    let plan = |path: PathBuf, changes: &[&str]| xcloom_sign::CodesignBundlePlan {
        profile_dest: path.join("embedded.mobileprovision"),
        bundle_path: path,
        bundle_id: String::new(),
        profile_bytes: Vec::new(),
        entitlements: plist::Dictionary::new(),
        entitlement_changes: changes.iter().map(|c| c.to_string()).collect(),
    };
    let plans = [
        plan(app.join("PlugIns/W.appex"), &["removed `a`"]),
        plan(app.join("Watch/S.app"), &["narrowed `b`", "removed `c`"]),
        plan(app.to_path_buf(), &["removed `d`"]),
    ];
    assert_eq!(
        super::signing::plan_entitlement_changes(app, &plans),
        [
            "PlugIns/W.appex: removed `a`",
            "Watch/S.app: narrowed `b`",
            "Watch/S.app: removed `c`",
            "main app: removed `d`",
        ]
    );
}

#[test]
fn only_the_xcloom_login_counts_as_signed_in() {
    use crate::preview_cli::relay_auth::login_token_from;
    assert_eq!(
        login_token_from(Some(" env "), Some("saved")),
        Some("env".into())
    );
    assert_eq!(
        login_token_from(Some("  "), Some("saved")),
        Some("saved".into())
    );
    assert_eq!(login_token_from(None, Some("")), None);
    assert_eq!(login_token_from(None, None), None);
}

/// `--prepare-only` bakes the relay into the app, so it never takes one it was not given, even
/// the XCLoom relay that `--tunnel relay` or a signed-in `auto` would pick.
#[tokio::test]
async fn prepare_only_needs_a_relay_url_of_its_own() {
    let td = tempfile::tempdir().unwrap();
    for tunnel in ["auto", "relay", "cloudflare"] {
        let opts = PreviewOptions {
            repo: td.path().to_path_buf(),
            target: Some(td.path().join("Missing.app")),
            prepare_only: Some(td.path().join("staged")),
            tunnel: tunnel.into(),
            ..PreviewOptions::default()
        };
        let err = execute_preview(&opts, false).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED") && msg.contains("--relay-url"),
            "{tunnel}: {msg}"
        );
    }
}

/// A relay room a run created is forgotten when the run fails before its upload, and kept once
/// the upload succeeded.
#[test]
fn a_fresh_relay_room_is_forgotten_unless_kept() {
    use super::session::LocalPreviewRoomCleanupGuard;
    let td = tempfile::tempdir().unwrap();
    let paths = crate::tunnel_cli::TunnelStatePaths {
        active_file: td.path().join("active.json"),
        rooms_dir: td.path().to_path_buf(),
    };
    for (keep, survives) in [(false, false), (true, true)] {
        let room = td.path().join("room_1.json");
        fs::write(&room, b"{}").unwrap();
        let (mut guard, _) =
            LocalPreviewRoomCleanupGuard::new(vec![paths.clone()], "room_1".to_string());
        if keep {
            guard.keep();
        }
        drop(guard);
        assert_eq!(room.exists(), survives, "keep={keep}");
    }
}

#[test]
fn an_extension_profile_without_the_iphone_is_refused() {
    let td = tempfile::tempdir().unwrap();
    let key = CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: T (TEAMEXT001)",
        "TEAMEXT001",
        "US",
        -3600,
        86_400,
    )
    .unwrap();
    let write = |name: &str, udids: &[&str]| {
        let p = td.path().join(name);
        fs::write(
            &p,
            make_dev_profile(
                "TEAMEXT001",
                "TEAMEXT001.com.acme.sky.dev.widget",
                udids,
                &[&cert],
            ),
        )
        .unwrap();
        p
    };
    let covers = write("covers.mobileprovision", &["UDID-1"]);
    let misses = write("misses.mobileprovision", &["UDID-2"]);
    use super::signing::check_extension_profiles_cover_udid as check;
    assert!(check(std::slice::from_ref(&covers), Some("UDID-1"), "TEAMEXT001").is_ok());
    assert!(
        check(std::slice::from_ref(&misses), None, "TEAMEXT001").is_ok(),
        "no --device-udid"
    );
    let err = check(&[covers, misses], Some("UDID-1"), "TEAMEXT001").unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("XCLOOM-PREVIEW-UDID-UNPROVISIONED") && msg.contains("misses.mobileprovision"),
        "{msg}"
    );
}

/// With no `--profile`, an Apple Distribution identity counts for the local-build fallback: Ad
/// Hoc profiles sign with it.
#[test]
fn a_distribution_identity_can_sign_a_preview() {
    use crate::devux::keychain_sign::preview_identity_matches;
    let id = |cn: &str, team: &str| LocalKeychainIdentity {
        sha1_hex: "A".repeat(40),
        common_name: cn.into(),
        team_id: Some(team.into()),
        cert_sha256_hex: Some("b".repeat(64)),
        cert_der: None,
    };
    for cn in [
        "Apple Development: Dev (TEAM000001)",
        "Apple Distribution: Shop (TEAM000001)",
        "iPhone Distribution: Shop (TEAM000001)",
    ] {
        assert!(
            preview_identity_matches(&id(cn, "TEAM000001"), Some("TEAM000001")),
            "{cn}"
        );
    }
    for cn in [
        "Developer ID Application: Shop (TEAM000001)",
        "3rd Party Mac Developer Application: Shop (TEAM000001)",
    ] {
        assert!(
            !preview_identity_matches(&id(cn, "TEAM000001"), None),
            "{cn}"
        );
    }
    assert!(!preview_identity_matches(
        &id("Apple Distribution: Shop (TEAM000002)", "TEAM000002"),
        Some("TEAM000001")
    ));
}

/// A cached certificate signs with a profile found in the local profile folders (Xcode's,
/// MobileDevice's) when the store has none for the `.dev` app, as the Keychain path does.
#[test]
fn cached_certificates_use_profiles_from_the_local_profile_folders() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("provisioning");
    write_two_team_cache(&cache);
    let cert = fs::read(cache.join("TEAMAMB001/c1.cer")).unwrap();
    let xcode_dir = tmp.path().join("Xcode/UserData/Provisioning Profiles");
    fs::create_dir_all(&xcode_dir).unwrap();
    let local = xcode_dir.join("three.mobileprovision");
    fs::write(
        &local,
        make_dev_profile(
            "TEAMAMB001",
            "TEAMAMB001.com.acme.three.dev",
            &["UDID-1"],
            &[&cert],
        ),
    )
    .unwrap();
    let run = |dirs: &[PathBuf], udid: Option<&str>| {
        let (mut team, mut prof, mut warns) = ("TEAMAMB001".to_string(), None, Vec::new());
        let res = super::signing::resolve_preview_signing_with_overrides(
            Some(&cache),
            "com.acme.three.dev",
            "com.acme.three",
            udid,
            &mut team,
            &mut prof,
            &mut warns,
            true,
            Some(&[]),
            Some(dirs),
        );
        (
            res.map(|b| matches!(b, PreviewSigningBackend::Pure(_))),
            prof,
        )
    };
    let (res, prof) = run(std::slice::from_ref(&xcode_dir), Some("UDID-1"));
    assert!(res.as_ref().is_ok_and(|pure| *pure), "{res:?}");
    assert_eq!(prof.as_deref(), Some(local.as_path()));
    // Not for another iPhone, and not without the folder.
    assert!(run(std::slice::from_ref(&xcode_dir), Some("UDID-9"))
        .0
        .is_err());
    assert!(run(&[], Some("UDID-1")).0.is_err());
}

/// A failed tagged build stops a `--source-tags` run and lets a default run retry untagged.
#[test]
fn source_tags_failures_stop_forced_runs_and_fall_back_by_default() {
    use super::source_app::{untagged_or_stop, SourceTagsMode};
    let err = || anyhow::anyhow!("swift-frontend crashed\nsecond line");
    let stop = untagged_or_stop(SourceTagsMode::Forced, err()).unwrap_err();
    assert_eq!(format!("{stop:#}"), "swift-frontend crashed\nsecond line");
    let note = untagged_or_stop(SourceTagsMode::Default, err()).unwrap();
    assert!(
        note.contains("swift-frontend crashed") && !note.contains("second line"),
        "the first line only: {note}"
    );
    assert!(note.contains("built again without them"), "{note}");

    // Generic `"xcodebuild failed:"` wrapper header pulls the first real diagnostic line into the
    // one-line warning instead of cutting off before the cause.
    let wrapped = anyhow::anyhow!(
        "xcodebuild failed:\n/repo/App.swift:12:5: error: cannot find 'foo' in scope\nthird line"
    )
    .context("building the iOS app for preview");
    let note = untagged_or_stop(SourceTagsMode::Default, wrapped).unwrap();
    assert!(
        note.contains("cannot find 'foo' in scope") && !note.contains("third line"),
        "{note}"
    );
}

#[test]
fn extract_preview_built_app_path_surfaces_failed_builds_with_build_failed_code() {
    let err_failed = extract_preview_built_app_path(&serde_json::json!({
        "ok": false,
        "status": "failed",
        "error": "entitlement aps-environment = development is not in the provisioning profile"
    }))
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err_failed), "build_failed");
    let msg = err_failed.to_string();
    assert!(msg.contains("aps-environment = development"), "{msg}");
    assert!(!msg.contains("succeeded without producing"), "{msg}");

    // `ok: false` without `status` still surfaces as `build_failed`.
    let err_ok_false = extract_preview_built_app_path(&serde_json::json!({
        "ok": false,
        "error": "signing identity expired"
    }))
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err_ok_false), "build_failed");
    assert!(err_ok_false
        .to_string()
        .contains("signing identity expired"));

    // Object-form diagnostics fallback.
    let err_diag_obj = extract_preview_built_app_path(&serde_json::json!({
        "status": "failed",
        "diagnostics": [{"message": "Swift compile error in App.swift"}]
    }))
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err_diag_obj), "build_failed");
    assert!(err_diag_obj.to_string().contains("Swift compile error"));

    // String-array diagnostics fallback.
    let err_diag_str = extract_preview_built_app_path(&serde_json::json!({
        "status": "failed",
        "diagnostics": ["clang: linker command failed with exit code 1"]
    }))
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err_diag_str), "build_failed");
    assert!(err_diag_str
        .to_string()
        .contains("linker command failed with exit code 1"));

    let ok_path = extract_preview_built_app_path(&serde_json::json!({
        "status": "succeeded",
        "app_path": "/tmp/Demo.app"
    }))
    .unwrap();
    assert_eq!(ok_path, PathBuf::from("/tmp/Demo.app"));

    let missing_path_err = extract_preview_built_app_path(&serde_json::json!({
        "status": "succeeded"
    }))
    .unwrap_err()
    .to_string();
    assert!(
        missing_path_err.contains("succeeded without producing an .app bundle path"),
        "{missing_path_err}"
    );
}

#[test]
fn a_live_terminal_run_prints_its_summary_once() {
    let opts = |json: bool| PreviewOptions {
        live: true,
        json,
        ..PreviewOptions::default()
    };
    let uploaded = json!({"relay_uploaded": true});
    let after_loop = json!({"relay_uploaded": true, "live": true});
    assert!(
        super::summary_printed_after(&opts(false), &uploaded),
        "no loop ran"
    );
    assert!(
        !super::summary_printed_after(&opts(false), &after_loop),
        "printed when the loop started"
    );
    assert!(
        super::summary_printed_after(&opts(true), &after_loop),
        "JSON reports the end"
    );
    assert!(!super::summary_printed_after(&opts(false), &json!({})));
}

/// Local profiles are tried in the Keychain path's order: Development before a later-expiring
/// Ad Hoc one, exact App IDs before wildcards, the longer wildcard prefix first.
#[test]
fn local_profiles_put_development_and_specific_app_ids_first() {
    use xcloom_sign::DiscoveredProfile;
    let p = |name: &str, app_id: &str, dev: bool, expires: i64| {
        let mut meta = ProvisioningProfileMeta::from_bytes(make_device_profile(
            "TEAMORD001",
            app_id,
            &["UDID-1"],
            &[],
            dev,
        ))
        .unwrap();
        meta.expiration_unix = expires;
        DiscoveredProfile {
            path: PathBuf::from(name),
            meta,
        }
    };
    let now = 1_000;
    let profiles = [
        p(
            "adhoc-exact-late",
            "TEAMORD001.com.acme.sky.dev",
            false,
            9_000,
        ),
        p("dev-star", "TEAMORD001.*", true, 9_000),
        p("dev-acme-wild", "TEAMORD001.com.acme.*", true, 5_000),
        p(
            "dev-exact-early",
            "TEAMORD001.com.acme.sky.dev",
            true,
            2_000,
        ),
        p(
            "dev-exact-expired",
            "TEAMORD001.com.acme.sky.dev",
            true,
            500,
        ),
    ];
    let order = |mode| -> Vec<String> {
        super::signing::local_profiles_for_preview(
            &profiles,
            &super::signing::LocalProfileQuery {
                dev_bid: "com.acme.sky.dev",
                device_udid: Some("UDID-1"),
                team: Some("TEAMORD001"),
                channels: super::signing::preview_signing_channels(mode),
                now_unix: now,
            },
        )
        .iter()
        .map(|d| d.path.display().to_string())
        .collect()
    };
    use xcloom_pack::ota::install_mode::InstallMode;
    assert_eq!(
        order(InstallMode::SideBySide),
        [
            "dev-exact-early",
            "dev-acme-wild",
            "dev-star",
            "adhoc-exact-late"
        ]
    );
    // In place only Development profiles are candidates: a cached Ad Hoc profile never wins.
    assert_eq!(
        order(InstallMode::InPlace),
        ["dev-exact-early", "dev-acme-wild", "dev-star"]
    );
}

#[test]
fn relay_upload_errors_never_show_the_capability_token() {
    let cap = "prv_0123456789abcdef0123456789abcdef";
    let url = format!("https://relay.example.com/v1/ota/bundles/{cap}/app.ipa?ttl=86400");
    let shown =
        crate::ota_cli::redact_ota_secrets(&format!("PUT {url} failed: {cap} rejected"), cap, None);
    assert!(!shown.contains(cap), "{shown}");
    assert_eq!(
        shown,
        "PUT https://relay.example.com/v1/ota/bundles/<capability>/app.ipa?ttl=86400 failed: <capability> rejected"
    );
    assert_eq!(
        crate::ota_cli::redact_ota_secrets("no token here", "", None),
        "no token here"
    );
}

#[test]
fn preview_no_overlay_is_explicit_and_disables_default_source_tags() {
    use super::source_app::{source_tags_mode, SourceTagsMode};
    use clap::Parser;

    let cli_json_only =
        crate::Cli::try_parse_from(["xcloom", "preview", "--live", "--json"]).unwrap();
    let crate::Commands::Preview(args_json_only) = cli_json_only.cmd else {
        panic!("expected Preview command");
    };
    let opts_json_only = PreviewOptions::from(&*args_json_only);
    assert!(
        !opts_json_only.no_overlay,
        "--no-overlay must NEVER be inferred from --json"
    );
    assert_eq!(source_tags_mode(&opts_json_only), SourceTagsMode::Default);

    let cli_no_overlay =
        crate::Cli::try_parse_from(["xcloom", "preview", "--live", "--no-overlay", "--json"])
            .unwrap();
    let crate::Commands::Preview(args_no_overlay) = cli_no_overlay.cmd else {
        panic!("expected Preview command");
    };
    let opts_no_overlay = PreviewOptions::from(&*args_no_overlay);
    assert!(opts_no_overlay.no_overlay);
    assert_eq!(source_tags_mode(&opts_no_overlay), SourceTagsMode::Off);

    // Explicit --source-tags still overrides default off when combined with --no-overlay.
    let opts_forced = PreviewOptions {
        live: true,
        no_overlay: true,
        source_tags: true,
        ..PreviewOptions::default()
    };
    assert_eq!(source_tags_mode(&opts_forced), SourceTagsMode::Forced);
}

/// The overlay's extras (usage descriptions, approval-sheet note, Pair with Mac code) follow the
/// dylibs the `.dev` app embeds, never the `--no-overlay` flag alone: an explicit
/// `--runtime-dylib` is embedded as the kernel and nothing else, even when the overlay is wanted.
#[test]
fn overlay_extras_follow_the_embedded_dylibs() {
    use super::repackage::{ensure_cached_ios_hot_runtime_dylibs, runtime_includes_overlay};
    use xcloom_pack::ota::RuntimeDylibInjection;
    use xcloom_sim::{
        XCLOOM_DEV_OVERLAY_DYLIB_NAME as OVERLAY, XCLOOM_HOT_KERNEL_DYLIB_NAME as KERNEL,
    };

    let td = tempfile::tempdir().unwrap();
    let kernel = td.path().join("prebuilt-kernel.dylib");
    fs::write(&kernel, synth_test_macho_arm64()).unwrap();
    for want_overlay in [true, false] {
        let explicit = ensure_cached_ios_hot_runtime_dylibs(Some(&kernel), want_overlay).unwrap();
        let names: Vec<&str> = explicit
            .iter()
            .map(|d| d.bundle_filename.as_str())
            .collect();
        assert_eq!(names, [KERNEL]);
        assert!(!runtime_includes_overlay(&explicit));
    }

    let inj = |name: &str| RuntimeDylibInjection {
        source: kernel.clone(),
        bundle_filename: name.to_string(),
    };
    for (list, has_overlay) in [
        (vec![], false),
        (vec![inj(KERNEL)], false),
        (vec![inj(KERNEL), inj(OVERLAY)], true),
        (vec![inj(&format!("{OVERLAY}.bak")), inj(KERNEL)], false),
    ] {
        assert_eq!(runtime_includes_overlay(&list), has_overlay, "{list:?}");
    }
}

/// A rebuild the entitlement gate refuses reaches the `--live` client with the gate's message
/// (`code: reason` and the impact table, without host paths), not only its code. Other refusals
/// carry their code alone, so nothing else the hub knows (host paths) goes out.
#[test]
fn a_refused_full_ota_rebuild_reaches_the_client_with_the_gate_message() {
    use super::repackage::RepackageError;
    use crate::preview_live::upgrade::needs_full_ota_failure;
    let block = "XCLOOM-PREVIEW-ENTITLEMENT-LOSS: main app loses `com.apple.security.application-groups`\npreview_compat_audit (...), install mode side-by-side, --entitlements auto:\n  BLOCK  main app                      com.acme.sky -> com.acme.sky.dev  `com.apple.security.application-groups` dropped";
    let (status, body) = RepackageError::EntitlementGate(block.into()).http_response();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        needs_full_ota_failure(status.as_u16(), &body),
        format!(
            "/v1/preview/needs-full-ota failed (HTTP 422): repackaged_bundle_entitlement_gate: {block}"
        )
    );
    for (err, code) in [
        (
            RepackageError::NotInstallable("/Users/someone/App.app: no profile".into()),
            "HTTP 422): repackaged_bundle_not_installable",
        ),
        (
            RepackageError::Internal(anyhow::anyhow!(
                "reading /Users/someone/dev.mobileprovision"
            )),
            "HTTP 500): preview_repackage_failed",
        ),
    ] {
        let (status, body) = err.http_response();
        assert_eq!(
            needs_full_ota_failure(status.as_u16(), &body),
            format!("/v1/preview/needs-full-ota failed ({code}")
        );
    }
}

fn synth_macho64_uuid(filetype: u32, uuid: [u8; 16], dylib_load: Option<&str>) -> Vec<u8> {
    let mut cmds = Vec::new();
    let mut ncmds: u32 = 1;
    cmds.extend_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid);
    if let Some(path) = dylib_load {
        let raw_len = 24 + path.len() + 1;
        let cmdsize = (raw_len + 7) & !7;
        cmds.extend_from_slice(&0x0cu32.to_le_bytes()); // LC_LOAD_DYLIB
        cmds.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&2u32.to_le_bytes());
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds.extend_from_slice(path.as_bytes());
        cmds.push(0);
        while cmds.len() % 8 != 0 {
            cmds.push(0);
        }
        ncmds += 1;
    }
    let mut out = Vec::with_capacity(32 + cmds.len());
    out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    out.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&filetype.to_le_bytes());
    out.extend_from_slice(&ncmds.to_le_bytes());
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&cmds);
    out
}

#[test]
fn app_baseline_uuid_and_extract_lc_uuid_follow_debug_dylib_and_two_layer_when_stub_unchanged() {
    use xcloom_sim::tunnel_room::reuse::{
        app_baseline_uuid, decide_room_reuse, FreshRoomReason, RoomBuild, RoomReuseDecision,
        RoomReuseInput, RoomReuseWant, SavedDevice, SavedRoomFacts,
    };
    const UUID_A: &str = "1A2B3C4D-0000-1111-2222-333344445555";
    const UUID_B: &str = "9F8E7D6C-0000-1111-2222-333344445555";
    const HOST: &str = "BHostKeyOne";
    const BUNDLE: &str = "com.example.app.dev";
    const UDID: &str = "00008110-001A2B3C4D5E801E";
    const DEVICE_FP: &str = "AB12 CD34 EF56 7890";
    const TTL: u64 = 3_600;
    const NOW: u64 = 1_800_000_000;

    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("DebugApp.app");
    fs::create_dir_all(&app).unwrap();
    let plist_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>CFBundleExecutable</key><string>DebugApp</string>\n\
         <key>CFBundleIdentifier</key><string>com.example.DebugApp</string>\n\
         </dict></plist>\n";
    fs::write(app.join("Info.plist"), plist_xml).unwrap();

    let stub = synth_macho64_uuid(2, [0xAA; 16], Some("@rpath/DebugApp.debug.dylib"));
    let code_v1 = synth_macho64_uuid(
        6,
        [
            0x1A, 0x2B, 0x3C, 0x4D, 0, 0, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
            0x55,
        ],
        None,
    );
    let code_v2 = synth_macho64_uuid(
        6,
        [
            0x9F, 0x8E, 0x7D, 0x6C, 0, 0, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
            0x55,
        ],
        None,
    );
    fs::write(app.join("DebugApp"), &stub).unwrap();
    fs::write(app.join("DebugApp.debug.dylib"), &code_v1).unwrap();

    let base_v1 = app_baseline_uuid(&app).expect("v1 baseline");
    assert_eq!(base_v1.as_str(), UUID_A);
    assert_eq!(
        crate::preview_live::upgrade::extract_app_bundle_lc_uuid(&app).as_deref(),
        Some(UUID_A)
    );

    fs::write(app.join("DebugApp.debug.dylib"), &code_v2).unwrap();
    let base_v2 = app_baseline_uuid(&app).expect("v2 baseline");
    assert_eq!(base_v2.as_str(), UUID_B);
    assert_eq!(
        crate::preview_live::upgrade::extract_app_bundle_lc_uuid(&app).as_deref(),
        Some(UUID_B)
    );

    let saved_v1 = SavedRoomFacts {
        host_pubkey_b64: HOST,
        host_secret_pubkey_b64: Some(HOST),
        pair_secret: Some("pair-secret"),
        pending_successor_room_id: None,
        baseline_uuid: Some(UUID_A),
        bundle_id: Some(BUNDLE),
        device_udid: Some(UDID),
        device: SavedDevice::Approved(DEVICE_FP),
        last_active_unix_secs: NOW - 10,
    };
    let want_v1 = RoomBuild::new(base_v1, BUNDLE, Some(UDID));
    let want_v2 = RoomBuild::new(base_v2, BUNDLE, Some(UDID));
    assert_eq!(
        decide_room_reuse(&RoomReuseInput {
            saved: Some(saved_v1),
            want: RoomReuseWant {
                host_pubkey_b64: HOST,
                build: &want_v1,
                now_unix_secs: NOW,
                idle_ttl_secs: TTL,
            },
            relay: None,
        }),
        RoomReuseDecision::Reuse
    );
    assert_eq!(
        decide_room_reuse(&RoomReuseInput {
            saved: Some(saved_v1),
            want: RoomReuseWant {
                host_pubkey_b64: HOST,
                build: &want_v2,
                now_unix_secs: NOW,
                idle_ttl_secs: TTL,
            },
            relay: None,
        }),
        RoomReuseDecision::Fresh(FreshRoomReason::BaselineChanged)
    );

    let two_app = td.path().join("TwoLayerApp.app");
    fs::create_dir_all(two_app.join("Frameworks")).unwrap();
    let two_plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>CFBundleExecutable</key><string>TwoLayerApp</string>\n\
         <key>CFBundleIdentifier</key><string>com.example.TwoLayerApp</string>\n\
         <key>XCLoomCodeDylibRelPath</key><string>Frameworks/libXCLoomAppCode.dylib</string>\n\
         </dict></plist>\n";
    fs::write(two_app.join("Info.plist"), two_plist).unwrap();
    fs::write(
        two_app.join("TwoLayerApp"),
        synth_macho64_uuid(2, [0xCC; 16], None),
    )
    .unwrap();
    fs::write(two_app.join("Frameworks/libXCLoomAppCode.dylib"), &code_v2).unwrap();
    assert_eq!(app_baseline_uuid(&two_app).unwrap().as_str(), UUID_B);
    assert_eq!(
        crate::preview_live::upgrade::extract_app_bundle_lc_uuid(&two_app).as_deref(),
        Some(UUID_B)
    );
}

#[test]
fn preview_options_two_layer_dev_layout_and_no_runtime_wiring_characterization() {
    use super::source_app::build_preview_local_build_options_with_context_and_two_layer_env;
    use xcloom_core::config::ApplePlatform;
    use xcloom_direct::direct_macos::two_layer::{
        plan_two_layer_link_pure, two_layer_policy_for_dev_layout, TwoLayerEligibilityInput,
        TwoLayerFallbackReason, TwoLayerPlan,
    };
    use xcloom_direct::direct_macos::{DevLayout, MacosDirectBuildOptions};

    let ctx = PreviewLocalBuildFallbackContext {
        is_macos: true,
        fallback_disabled_by_env: false,
        untrusted_pr: false,
        keychain_locked: false,
        has_local_keychain_dev_identity: false,
        has_matching_cached_signing: false,
    };
    let map_to_plan = |lopts: &xcloom_worker::LocalBuildOptions,
                       project_enable_debug_dylib: Option<&str>| {
        let mut direct_opts = MacosDirectBuildOptions::new(&lopts.repo_dir, "/tmp/w", "/tmp/c");
        direct_opts.platform = ApplePlatform::Ios;
        xcloom_worker::local_pipeline::direct::apply_local_two_layer_direct_options(
            lopts,
            &mut direct_opts,
        );
        // Effective ENABLE_DEBUG_DYLIB combines extra_xcode_args override over project setting.
        let extra_override = lopts
            .extra_xcode_args
            .iter()
            .find_map(|arg| arg.strip_prefix("ENABLE_DEBUG_DYLIB="));
        let effective_debug_dylib = extra_override
            .or(project_enable_debug_dylib)
            .map(str::to_string);
        (
            direct_opts.no_runtime,
            plan_two_layer_link_pure(&TwoLayerEligibilityInput {
                policy: two_layer_policy_for_dev_layout(direct_opts.dev_layout),
                platform: direct_opts.platform,
                is_debug: true,
                is_archive: false,
                is_order_profile: false,
                no_runtime: direct_opts.no_runtime,
                enable_debug_dylib_setting: effective_debug_dylib,
                product_name: "DemoApp".to_string(),
                source_root: None,
                other_ldflags: Vec::new(),
                ld_setting_flags: Vec::new(),
                explicit_entry_point: None,
            }),
        )
    };

    // 1. Default (no env var): SingleBinary, injects ENABLE_DEBUG_DYLIB=NO, planner stays Disabled,
    //    and `no_runtime` stays false on `MacosDirectBuildOptions` even for `--persist` so
    //    SingleBinary receipts never diverge.
    let base_opts = PreviewOptions {
        repo: PathBuf::from("/tmp/demo"),
        scheme: Some("DemoApp".into()),
        ..PreviewOptions::default()
    };
    let lopts_default = build_preview_local_build_options_with_context_and_two_layer_env(
        &base_opts,
        String::new(),
        ctx,
        None,
    );
    assert_eq!(lopts_default.dev_layout, DevLayout::SingleBinary);
    assert!(!lopts_default.no_runtime);
    assert!(lopts_default
        .extra_xcode_args
        .iter()
        .any(|a| a == "ENABLE_DEBUG_DYLIB=NO"));
    assert_eq!(
        map_to_plan(&lopts_default, None),
        (
            false,
            TwoLayerPlan::SingleExecutable {
                reason: TwoLayerFallbackReason::PolicyDisabled,
            }
        )
    );
    let lopts_default_persist = build_preview_local_build_options_with_context_and_two_layer_env(
        &PreviewOptions {
            persist: true,
            ..base_opts.clone()
        },
        String::new(),
        ctx,
        None,
    );
    assert!(lopts_default_persist.no_runtime);
    assert!(
        !map_to_plan(&lopts_default_persist, None).0,
        "SingleBinary direct_opts.no_runtime must stay false so preview vs preview --persist share receipts"
    );

    // 2. Explicit opt-in (`XCLOOM_TWO_LAYER_DEV=1`): TwoLayer, does NOT inject ENABLE_DEBUG_DYLIB=NO,
    //    plans bundle-root `DemoApp.xcloom.dylib` unless project explicitly authored ENABLE_DEBUG_DYLIB=NO.
    let lopts_opt_in = build_preview_local_build_options_with_context_and_two_layer_env(
        &base_opts,
        String::new(),
        ctx,
        Some("1"),
    );
    assert_eq!(lopts_opt_in.dev_layout, DevLayout::TwoLayer);
    assert!(!lopts_opt_in.no_runtime);
    assert!(!lopts_opt_in
        .extra_xcode_args
        .iter()
        .any(|a| a.starts_with("ENABLE_DEBUG_DYLIB=")));
    match map_to_plan(&lopts_opt_in, None) {
        (false, TwoLayerPlan::TwoLayer(plan)) => {
            assert_eq!(plan.code_dylib_rel_path, "DemoApp.xcloom.dylib");
            assert_eq!(
                plan.code_dylib_install_name,
                "@executable_path/DemoApp.xcloom.dylib"
            );
        }
        other => panic!("expected TwoLayer plan under XCLOOM_TWO_LAYER_DEV=1, got {other:?}"),
    }
    assert_eq!(
        map_to_plan(&lopts_opt_in, Some("NO")),
        (
            false,
            TwoLayerPlan::SingleExecutable {
                reason: TwoLayerFallbackReason::DebugDylibDisabled,
            }
        )
    );

    // 3. `--no-runtime` (and `--persist` without `--live`) forces fallback even under XCLOOM_TWO_LAYER_DEV=1.
    for (label, opts) in [
        (
            "--no-runtime",
            PreviewOptions {
                no_runtime: true,
                ..base_opts.clone()
            },
        ),
        (
            "--persist without --live",
            PreviewOptions {
                persist: true,
                live: false,
                ..base_opts
            },
        ),
    ] {
        let lopts_nr = build_preview_local_build_options_with_context_and_two_layer_env(
            &opts,
            String::new(),
            ctx,
            Some("1"),
        );
        assert!(lopts_nr.no_runtime, "{label} must set no_runtime=true");
        assert_eq!(
            map_to_plan(&lopts_nr, None),
            (
                true,
                TwoLayerPlan::SingleExecutable {
                    reason: TwoLayerFallbackReason::NoRuntimeRequested,
                }
            ),
            "{label} must fall back to SingleExecutable"
        );
    }
}
