use super::{
    absorb_pack_ipa_result, effective_internal_only, pack_ipa_and_record_asc_writes,
    pack_ipa_with_asc_provisioning, AscPackOptions,
};
use plist::{Dictionary, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use xcloom_asc::AscCredentials;
use xcloom_core::config::ExportMethod;
use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
use xcloom_pack::{PackIpaOptions, PackMethod};
use xcloom_sign::ProvisioningProfileMeta;

#[cfg(feature = "oracle-tests")]
use {
    axum::routing::get,
    axum::{Json, Router},
    base64::engine::general_purpose::STANDARD as B64_STD,
    base64::Engine,
    p256::ecdsa::SigningKey as P256SigningKey,
    p256::elliptic_curve::Generate as _,
    p256::pkcs8::{EncodePrivateKey, LineEnding},
    serde_json::json,
    std::path::Path,
    xcloom_asc::{AscProfileType, AscUploadClient, ProvisionOptions, ProvisionRequest},
    xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS,
    xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, verify_pkcs10_csr_der,
        CodeSignPrivateKey,
    },
};

fn make_arm64_macho_exec() -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    bin[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
    bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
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
    bin
}

#[test]
fn effective_internal_only_clears_flag_when_external_groups_are_specified() {
    assert!(effective_internal_only(true, &[]));
    assert!(!effective_internal_only(false, &[]));
    assert!(!effective_internal_only(true, &["External QA".to_string()]));
    assert!(!effective_internal_only(
        false,
        &["External QA".to_string()]
    ));
}

#[test]
fn absorb_pack_ipa_result_preserves_prior_and_new_asc_writes_on_error() {
    let log = Arc::new(Mutex::new(vec![
        "xcodebuild:allowProvisioningUpdates".to_string()
    ]));
    let pack_err = xcloom_asc::attach_asc_write_calls(
        anyhow::anyhow!("profile creation 500"),
        vec!["POST /v1/certificates".to_string()],
    );
    let err = absorb_pack_ipa_result(Err(pack_err), &log).unwrap_err();
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "xcodebuild:allowProvisioningUpdates".to_string(),
            "POST /v1/certificates".to_string()
        ]
    );
    assert_eq!(
        xcloom_asc::extract_asc_write_calls(&err),
        vec![
            "POST /v1/certificates".to_string(),
            "xcodebuild:allowProvisioningUpdates".to_string()
        ]
    );
}

#[cfg(feature = "oracle-tests")]
#[tokio::test]
async fn pack_ipa_keychainless_auto_provision_cache_eliminates_xcodebuild_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("prov-cache");

    // Build synthetic `.xcarchive`
    let xcarchive = tmp.path().join("Demo.xcarchive");
    let app_dir = xcarchive
        .join("Products")
        .join("Applications")
        .join("Demo.app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join("Demo"), make_arm64_macho_exec()).unwrap();
    fs::write(app_dir.join("PkgInfo"), b"APPL????").unwrap();

    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.packdemo".into()),
    );
    info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0".into()),
    );
    info.insert("CFBundleVersion".into(), Value::String("99".into()));
    write_plist_with_format(&app_dir.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    // Start mock App Store Connect server to provision cert + App Store profile into `cache_dir`
    let p8_key = P256SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_PACK1.p8");
    fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "PACK1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000099".into(),
        p8_path,
    };

    let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
    let minted_der: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

    let router = Router::new()
        .route(
            "/v1/certificates",
            get(|| async { Json(json!({ "data": [] })) }).post({
                let ca = ca_key.clone();
                let md = minted_der.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let csr_b64 = req["data"]["attributes"]["csrContent"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let spki = verify_pkcs10_csr_der(&B64_STD.decode(csr_b64).unwrap()).unwrap();
                    let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                    let subj = build_x500_name_cn("Apple Distribution: Pack Test", "US");
                    let cert_der = build_x509_certificate_der(
                        101,
                        &wwdr.subject_tlv,
                        &subj,
                        &spki,
                        &ca,
                        false,
                    )
                    .unwrap();
                    *md.lock().unwrap() = cert_der.clone();
                    async move {
                        Json(json!({
                            "data": {
                                "id": "CERT_PACK",
                                "attributes": {
                                    "certificateType": "IOS_DISTRIBUTION",
                                    "displayName": "Apple Distribution: Pack Test",
                                    "serialNumber": "101",
                                    "certificateContent": B64_STD.encode(&cert_der),
                                }
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/bundleIds",
            get(|| async { Json(json!({ "data": [] })) }).post(|| async {
                Json(json!({
                    "data": {
                        "id": "BID_PACK",
                        "attributes": {
                            "identifier": "com.example.packdemo",
                            "name": "Pack Demo",
                            "platform": "IOS",
                            "seedId": "TEAMPACK99",
                        }
                    }
                }))
            }),
        )
        .route(
            "/v1/profiles",
            get(|| async { Json(json!({ "data": [] })) }).post({
                let md = minted_der.clone();
                move || {
                    let cert_der = md.lock().unwrap().clone();
                    let mut ent = Dictionary::new();
                    ent.insert(
                        "application-identifier".into(),
                        Value::String("TEAMPACK99.com.example.packdemo".into()),
                    );
                    ent.insert(
                        "com.apple.developer.team-identifier".into(),
                        Value::String("TEAMPACK99".into()),
                    );
                    ent.insert("get-task-allow".into(), Value::Boolean(false));
                    ent.insert("beta-reports-active".into(), Value::Boolean(true));

                    let mut pl = Dictionary::new();
                    pl.insert("UUID".into(), Value::String("uuid-pack-99".into()));
                    pl.insert(
                        "TeamIdentifier".into(),
                        Value::Array(vec![Value::String("TEAMPACK99".into())]),
                    );
                    pl.insert("Entitlements".into(), Value::Dictionary(ent));
                    pl.insert(
                        "DeveloperCertificates".into(),
                        Value::Array(vec![Value::Data(cert_der)]),
                    );
                    pl.insert(
                        "ExpirationDate".into(),
                        Value::Date(plist::Date::from(
                            SystemTime::now() + Duration::from_secs(86_400 * 180),
                        )),
                    );
                    let mut xml = Vec::new();
                    Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                    let cms = xcloom_test_support::cms_signed_data(&xml);
                    async move {
                        Json(json!({
                            "data": {
                                "id": "PROF_PACK",
                                "attributes": {
                                    "name": "XCLoom IOS_APP_STORE com.example.packdemo",
                                    "uuid": "uuid-pack-99",
                                    "profileType": "IOS_APP_STORE",
                                    "profileState": "ACTIVE",
                                    "profileContent": B64_STD.encode(&cms),
                                }
                            }
                        }))
                    }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let asc_client =
        AscUploadClient::new(creds.clone(), Some(format!("http://{addr}")), 4).unwrap();
    let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let assets = asc_client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions::from_request(ProvisionRequest {
                bundle_ids: vec!["com.example.packdemo".into()],
                profile_type: AscProfileType::IosAppStore,
                certificate_type: None,
                team_id: None,
                register_devices: Vec::new(),
                cache_dir: Some(cache_dir.clone()),
                p12_password: "pack-pw".into(),
                force_refresh: false,
            }),
            Some(&mint_key),
        )
        .await
        .unwrap();

    assert!(
        assets.key_path.as_os_str().is_empty(),
        "provisioned cache must not write a plaintext .key.pem; got {:?}",
        assets.key_path
    );
    assert!(assets.p12_path.is_file());
    let pw_path = assets
        .p12_password_path
        .as_ref()
        .expect("provisioned cache must write a 0600 .p12 password file");
    assert!(pw_path.is_file());
    let expected_cert_sha256 = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&*minted_der.lock().unwrap()))
    };

    let unpack_and_verify_ipa = |ipa_path: &Path, stage_name: &str| {
        let extract_root = tmp.path().join(stage_name);
        xcloom_pack::unpack_ipa_confined(ipa_path, &extract_root).unwrap();
        let unpacked_app = extract_root.join("Payload/Demo.app");
        assert!(
            unpacked_app.join("embedded.mobileprovision").is_file(),
            "packaged .ipa must contain Payload/Demo.app/embedded.mobileprovision"
        );
        assert!(
            unpacked_app.join("_CodeSignature/CodeResources").is_file(),
            "packaged .ipa must contain _CodeSignature/CodeResources"
        );
        let report = xcloom_sign::verify_signature_pure(&unpacked_app).unwrap();
        assert!(!report.adhoc, "App Store .ipa must not be ad-hoc signed");
        assert!(report.has_cms, "App Store .ipa must carry a CMS signature");
        assert_eq!(report.team_id, "TEAMPACK99");
        assert_eq!(report.identifier, "com.example.packdemo");
        assert!(report.has_entitlements && report.has_der_entitlements);
        assert_eq!(
            report.signer_cert_sha256.as_deref(),
            Some(expected_cert_sha256.as_str())
        );
    };

    // 1) Auto-provision cache lookup: no explicit cert/key/p12/profile/team_id required.
    let out_ipa_cached = tmp.path().join("Demo-cached.ipa");
    let packed_cached = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: xcarchive.clone(),
            output_ipa: out_ipa_cached.clone(),
            team_id: String::new(),
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            upload_symbols: false,
            provisioning_cache_dir: Some(cache_dir.clone()),
            allow_xcodebuild_fallback: false,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        },
        ..AscPackOptions::default()
    })
    .unwrap();

    assert_eq!(packed_cached.method, PackMethod::PureRustKeychainlessPack);
    assert!(packed_cached.asc_write_calls.is_empty());
    assert!(out_ipa_cached.is_file());
    unpack_and_verify_ipa(&out_ipa_cached, "verify-cached");

    // 2) Explicit `.p12` + generated store password + explicit profile path.
    let store_p12_pw = fs::read_to_string(pw_path)
        .unwrap()
        .trim_end_matches(['\r', '\n'])
        .to_string();
    let out_ipa_p12 = tmp.path().join("Demo-p12.ipa");
    let packed_p12 = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: xcarchive.clone(),
            output_ipa: out_ipa_p12.clone(),
            team_id: String::new(),
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            upload_symbols: false,
            profile_dirs: vec![cache_dir.clone()],
            allow_xcodebuild_fallback: false,
            asc_auth_flags: Vec::new(),
            cert_path: None,
            key_path: None,
            cert_chain_path: None,
            p12_path: Some(assets.p12_path),
            p12_password: store_p12_pw,
            explicit_profile: Some(assets.primary_profile_path.clone()),
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        },
        ..AscPackOptions::default()
    })
    .unwrap();

    assert_eq!(packed_p12.method, PackMethod::PureRustKeychainlessPack);
    assert!(packed_p12.asc_write_calls.is_empty());
    assert!(out_ipa_p12.is_file());
    unpack_and_verify_ipa(&out_ipa_p12, "verify-p12");

    // 3) Explicit `--cert` + `--key` PEM + explicit profile path.
    let key_pem_path = tmp.path().join("explicit-mint.key.pem");
    fs::write(&key_pem_path, mint_key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
    let out_ipa_cert_key = tmp.path().join("Demo-cert-key.ipa");
    let packed_cert_key = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: xcarchive,
            output_ipa: out_ipa_cert_key.clone(),
            team_id: String::new(),
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            upload_symbols: false,
            profile_dirs: vec![cache_dir],
            allow_xcodebuild_fallback: false,
            asc_auth_flags: Vec::new(),
            cert_path: Some(assets.cert_path),
            key_path: Some(key_pem_path),
            cert_chain_path: None,
            p12_path: None,
            p12_password: String::new(),
            explicit_profile: Some(assets.primary_profile_path),
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        },
        ..AscPackOptions::default()
    })
    .unwrap();

    assert_eq!(packed_cert_key.method, PackMethod::PureRustKeychainlessPack);
    assert!(packed_cert_key.asc_write_calls.is_empty());
    assert!(out_ipa_cert_key.is_file());
    unpack_and_verify_ipa(&out_ipa_cert_key, "verify-cert-key");
}

#[test]
fn allow_asc_auto_provision_false_never_calls_asc_api_even_when_identity_missing() {
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Default `AscPackOptions::default().allow_asc_auto_provision` MUST be `false` (read-only).
    assert!(
        !AscPackOptions::default().allow_asc_auto_provision,
        "AscPackOptions::default() must keep allow_asc_auto_provision = false"
    );

    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("NoAutoProv.xcarchive");
    let app = xc.join("Products/Applications/NoAutoProv.app");
    fs::create_dir_all(&app).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("NoAutoProv".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.noautoprov".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    let p8 = tmp.path().join("AuthKey_TEST1.p8");
    fs::write(
        &p8,
        "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "TEST1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000001".into(),
        p8_path: p8,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_bg = hits.clone();
    let stop_bg = stop.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let _ = ready_tx.send(());
        while let Ok((_s, _)) = listener.accept() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });
    ready_rx.recv().unwrap();

    let out_ipa = tmp.path().join("NoAutoProv.ipa");
    let iso_cache = tmp.path().join("prov-cache");
    let base_url = format!("http://{addr}");

    let err = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: xc,
            output_ipa: out_ipa,
            team_id: "TEAMNO1234".into(),
            signing_identity: "NonExistent Distribution Identity For Test".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            profile_dirs: vec![tmp.path().join("empty-profiles")],
            provisioning_cache_dir: Some(iso_cache.clone()),
            allow_xcodebuild_fallback: false,
            force_xcodebuild_export: false,
            ..PackIpaOptions::default()
        },
        asc_creds_override: Some(creds.clone()),
        asc_base_url: Some(base_url.clone()),
        ..AscPackOptions::default()
    })
    .unwrap_err();

    let err_rs = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: tmp.path().join("NoAutoProv.xcarchive"),
            output_ipa: tmp.path().join("RustSignRO.ipa"),
            team_id: "TEAMNO1234".into(),
            signing_identity: "NonExistent Distribution Identity For Test".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            profile_dirs: vec![tmp.path().join("empty-profiles")],
            provisioning_cache_dir: Some(iso_cache.clone()),
            allow_xcodebuild_fallback: true,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        },
        asc_creds_override: Some(creds.clone()),
        asc_base_url: Some(base_url.clone()),
        ..AscPackOptions::default()
    })
    .unwrap_err();
    assert!(
        err_rs.to_string().contains("--allow-asc-writes"),
        "read-only --rust-sign error must mention --allow-asc-writes, got: {err_rs}"
    );

    // `force_xcodebuild_export: true` must bypass ASC auto-provisioning (0 ASC calls)
    // and still record `xcodebuild-export:allowProvisioningUpdates` on error when
    // `-allowProvisioningUpdates` is passed in `asc_auth_flags`.
    let write_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let err_force = pack_ipa_and_record_asc_writes(
        &AscPackOptions {
            pack: PackIpaOptions {
                archive_path: tmp.path().join("NoAutoProv.xcarchive"),
                output_ipa: tmp.path().join("ForceExport.ipa"),
                team_id: "TEAMNO1234".into(),
                signing_identity: "NonExistent Distribution Identity For Test".into(),
                export_method: ExportMethod::AppStore,
                internal_only: true,
                profile_dirs: vec![tmp.path().join("empty-profiles")],
                provisioning_cache_dir: Some(iso_cache),
                allow_xcodebuild_fallback: false,
                force_xcodebuild_export: true,
                asc_auth_flags: vec!["-allowProvisioningUpdates".into()],
                xcodebuild_bin_override: Some(PathBuf::from("/usr/bin/false")),
                ..PackIpaOptions::default()
            },
            allow_asc_auto_provision: true,
            asc_creds_override: Some(creds),
            asc_base_url: Some(base_url),
        },
        &write_log,
    )
    .unwrap_err();

    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "default AscPackOptions and force_xcodebuild_export=true MUST make zero ASC API calls"
    );
    if cfg!(target_os = "macos") {
        assert!(
            err.to_string().contains("not found in local Keychain"),
            "expected missing Keychain error when fallback & auto-provision are off, got: {err}"
        );
        assert_eq!(
            *write_log.lock().unwrap(),
            vec!["xcodebuild-export:allowProvisioningUpdates".to_string()],
            "failed forced xcodebuild export must preserve xcodebuild-export:allowProvisioningUpdates"
        );
    } else {
        let err_s = err.to_string();
        assert!(
            err_s.contains("--rust-sign") && err_s.contains("--allow-asc-writes"),
            "expected --rust-sign + --allow-asc-writes error on non-macOS, got: {err_s}"
        );
    }
    let msg = err_force.to_string();
    assert!(
        msg.contains("xcodebuild -exportArchive") || msg.contains("requires /usr/bin/xcodebuild"),
        "expected direct xcodebuild -exportArchive path, got: {msg}"
    );
}

#[test]
fn pack_ipa_mid_flight_asc_failure_preserves_completed_asc_write_calls() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
    use xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, verify_pkcs10_csr_der,
        CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("MidFlight.xcarchive");
    let app = xc.join("Products/Applications/MidFlight.app");
    fs::create_dir_all(&app).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("MidFlight".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.midflight".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    let p8_key = P256SigningKey::generate();
    let p8 = tmp.path().join("AuthKey_MID1.p8");
    fs::write(&p8, p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
    let creds = AscCredentials {
        key_id: "MID1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000002".into(),
        p8_path: p8,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
        let _ = ready_tx.send(());
        let mut conns = Vec::new();
        while let Ok((mut stream, _)) = listener.accept() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let ca_key = Arc::clone(&ca_key);
            conns.push(std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp_buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp_buf) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp_buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(hend) = header_end
                        && buf.len() >= hend + content_len
                    {
                        break;
                    }
                }
                let Some(hend) = header_end else { return };
                let req_line = String::from_utf8_lossy(&buf[..hend])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let path = target.split('?').next().unwrap_or("");
                let body_bytes = &buf[hend..hend.saturating_add(content_len).min(buf.len())];

                let (status_line, resp_body) = match (method, path) {
                    ("GET", "/v1/certificates")
                    | ("GET", "/v1/bundleIds")
                    | ("GET", "/v1/profiles") => ("200 OK", r#"{"data":[]}"#.to_string()),
                    ("POST", "/v1/certificates") => {
                        let req_v: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap_or_default();
                        let csr_b64 = req_v["data"]["attributes"]["csrContent"]
                            .as_str()
                            .unwrap_or("");
                        let spki = verify_pkcs10_csr_der(&B64.decode(csr_b64).unwrap()).unwrap();
                        let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                        let subj = build_x500_name_cn("Apple Distribution: MidFlight", "US");
                        let cert_der = build_x509_certificate_der(
                            202,
                            &wwdr.subject_tlv,
                            &subj,
                            &spki,
                            &ca_key,
                            false,
                        )
                        .unwrap();
                        (
                            "201 Created",
                            serde_json::json!({
                                "data": {
                                    "id": "CERT_MID",
                                    "attributes": {
                                        "certificateType": "IOS_DISTRIBUTION",
                                        "displayName": "Apple Distribution: MidFlight",
                                        "serialNumber": "202",
                                        "certificateContent": B64.encode(&cert_der),
                                    }
                                }
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/v1/bundleIds") => (
                        "403 Forbidden",
                        r#"{"errors":[{"status":"403","code":"FORBIDDEN_ERROR","title":"Forbidden","detail":"simulated mid-flight failure after cert creation"}]}"#.to_string(),
                    ),
                    _ => ("404 Not Found", r#"{"errors":[]}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }));
        }
        for c in conns {
            let _ = c.join();
        }
    });
    ready_rx.recv().unwrap();

    let base_url = format!("http://{addr}");
    let (err, err_default_fallback) = std::thread::scope(|s| {
        let t1 = s.spawn(|| {
            pack_ipa_with_asc_provisioning(&AscPackOptions {
                pack: PackIpaOptions {
                    archive_path: xc.clone(),
                    output_ipa: tmp.path().join("MidFlight.ipa"),
                    team_id: "TEAMMID123".into(),
                    signing_identity: "NonExistent Distribution Identity For MidFlight".into(),
                    export_method: ExportMethod::AppStore,
                    internal_only: true,
                    profile_dirs: vec![tmp.path().join("empty-profiles")],
                    provisioning_cache_dir: Some(tmp.path().join("prov-cache-1")),
                    allow_xcodebuild_fallback: false,
                    force_xcodebuild_export: false,
                    ..PackIpaOptions::default()
                },
                allow_asc_auto_provision: true,
                asc_creds_override: Some(creds.clone()),
                asc_base_url: Some(base_url.clone()),
            })
            .unwrap_err()
        });
        let t2 = s.spawn(|| {
            pack_ipa_with_asc_provisioning(&AscPackOptions {
                pack: PackIpaOptions {
                    archive_path: xc.clone(),
                    output_ipa: tmp.path().join("MidFlightDefault.ipa"),
                    team_id: "TEAMMID123".into(),
                    signing_identity: "NonExistent Distribution Identity For MidFlight".into(),
                    export_method: ExportMethod::AppStore,
                    internal_only: true,
                    profile_dirs: vec![tmp.path().join("empty-profiles")],
                    provisioning_cache_dir: Some(tmp.path().join("prov-cache-2")),
                    allow_xcodebuild_fallback: true,
                    pure_rust_sign: true,
                    force_xcodebuild_export: false,
                    ..PackIpaOptions::default()
                },
                allow_asc_auto_provision: true,
                asc_creds_override: Some(creds.clone()),
                asc_base_url: Some(base_url.clone()),
            })
            .unwrap_err()
        });
        (t1.join().unwrap(), t2.join().unwrap())
    });

    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();

    let writes = xcloom_asc::extract_asc_write_calls(&err);
    assert!(
        writes.iter().any(|w| w == "POST /v1/certificates"),
        "mid-flight failure error MUST preserve completed POST /v1/certificates in asc_write_calls; got {writes:?} (err={err:#})"
    );
    let writes_default = xcloom_asc::extract_asc_write_calls(&err_default_fallback);
    assert!(
        writes_default.iter().any(|w| w == "POST /v1/certificates"),
        "default allow_xcodebuild_fallback=true + pure_rust_sign=true MUST ALSO preserve POST /v1/certificates; got {writes_default:?} (err={err_default_fallback:#})"
    );
    assert!(
        format!("{err_default_fallback:#}").contains("simulated mid-flight failure"),
        "default fallback path must surface the actual mid-flight ASC error, not swallow it; got: {err_default_fallback:#}"
    );
}

#[test]
fn pack_ipa_loads_partitioned_provisioning_cache_read_only_without_allow_asc_writes() {
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, extract_x509_cert_details,
    };

    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("CachedApp.xcarchive");
    let app = xc.join("Products/Applications/CachedApp.app");
    fs::create_dir_all(&app).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("CachedApp".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.cachedapp".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();
    fs::write(app.join("CachedApp"), make_arm64_macho_exec()).unwrap();

    let cache = tmp.path().join("prov-cache");
    let tdir = cache.join("TEAMCACHE1");
    fs::create_dir_all(&tdir).unwrap();
    let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Distribution: Cached (TEAMCACHE1)",
        "TEAMCACHE1",
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String("TEAMCACHE1.com.example.cachedapp".into()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String("TEAMCACHE1".into()),
    );
    ent.insert("beta-reports-active".into(), Value::Boolean(true));
    let mut root = Dictionary::new();
    root.insert(
        "UUID".into(),
        Value::String("11111111-2222-3333-4444-555555555555".into()),
    );
    root.insert("Name".into(), Value::String("Cached AppStore".into()));
    root.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String("TEAMCACHE1".into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        Value::Array(vec![Value::String("TEAMCACHE1".into())]),
    );
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        Value::Date(plist::Date::from(
            SystemTime::now() + Duration::from_secs(90 * 86_400),
        )),
    );
    root.insert(
        "DeveloperCertificates".into(),
        Value::Array(vec![Value::Data(cert.clone())]),
    );
    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
    let prof = xcloom_test_support::cms_signed_data(&xml);

    fs::write(tdir.join("dist.cer"), &cert).unwrap();
    fs::write(tdir.join("dist.key.pem"), key.to_pkcs8_pem().unwrap()).unwrap();
    let p12 = export_pkcs12_bundle(&key, std::slice::from_ref(&cert), "pw", "dist").unwrap();
    fs::write(tdir.join("dist.p12"), &p12).unwrap();
    fs::write(tdir.join("dist.p12.pass"), "pw").unwrap();
    fs::write(tdir.join("dist.mobileprovision"), &prof).unwrap();

    let details = extract_x509_cert_details(&cert).unwrap();
    let mut manifest = xcloom_asc::TeamProvisionManifest::new("TEAMCACHE1", None);
    manifest.certs.push(xcloom_asc::CachedCertEntry {
        id: "dist1".into(),
        sha256_fingerprint: details.sha256_hex,
        sha1_fingerprint: details.sha1_hex,
        serial_hex: details.serial_hex,
        common_name: details.common_name,
        team_id: "TEAMCACHE1".into(),
        not_after_unix: details.not_after_unix,
        spki_sha256: details.spki_sha256_hex,
        cert_type: "IOS_DISTRIBUTION".into(),
        source: xcloom_asc::CertSource::AscIssued,
        has_wwdr_chain: false,
        cert_file: "dist.cer".into(),
        key_file: "dist.key.pem".into(),
        p12_file: "dist.p12".into(),
        p12_password_file: Some("dist.p12.pass".into()),
    });
    let pm = ProvisioningProfileMeta::from_bytes(prof).unwrap();
    manifest.profiles.insert(
        "app-store:com.example.cachedapp".into(),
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
            profile_file: "dist.mobileprovision".into(),
        },
    );
    xcloom_asc::save_team_manifest_locked(&cache, &manifest).unwrap();

    let out_ipa = tmp.path().join("CachedApp.ipa");
    let packed = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: xc.clone(),
            output_ipa: out_ipa.clone(),
            team_id: "TEAMCACHE1".into(),
            signing_identity: "NonExistent Keychain Identity".into(),
            export_method: ExportMethod::AppStore,
            provisioning_cache_dir: Some(cache.clone()),
            allow_xcodebuild_fallback: false,
            ..PackIpaOptions::default()
        },
        allow_asc_auto_provision: false,
        ..AscPackOptions::default()
    })
    .expect("read-only partitioned cache must work when allow_asc_auto_provision=false");
    assert_eq!(packed.method, PackMethod::PureRustKeychainlessPack);
    assert!(packed.asc_write_calls.is_empty());
    assert!(out_ipa.is_file());

    // Cover the hardened `.p12`-only cache layout (zero plaintext `.key.pem` on disk,
    // `key_file == ""` in manifest).
    fs::remove_file(tdir.join("dist.key.pem")).unwrap();
    manifest.certs[0].key_file.clear();
    xcloom_asc::save_team_manifest_locked(&cache, &manifest).unwrap();

    let out_ipa_p12_only = tmp.path().join("CachedAppP12Only.ipa");
    let packed_p12_only = pack_ipa_with_asc_provisioning(&AscPackOptions {
        pack: PackIpaOptions {
            archive_path: xc,
            output_ipa: out_ipa_p12_only.clone(),
            team_id: "TEAMCACHE1".into(),
            signing_identity: "NonExistent Keychain Identity".into(),
            export_method: ExportMethod::AppStore,
            provisioning_cache_dir: Some(cache),
            allow_xcodebuild_fallback: false,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        },
        allow_asc_auto_provision: false,
        ..AscPackOptions::default()
    })
    .expect("read-only .p12-only partitioned cache must work without plaintext .key.pem");
    assert_eq!(packed_p12_only.method, PackMethod::PureRustKeychainlessPack);
    assert!(packed_p12_only.asc_write_calls.is_empty());
    assert!(out_ipa_p12_only.is_file());

    let extract_root = tmp.path().join("verify-p12-only");
    xcloom_pack::unpack_ipa_confined(&out_ipa_p12_only, &extract_root).unwrap();
    let report =
        xcloom_sign::verify_signature_pure(&extract_root.join("Payload/CachedApp.app")).unwrap();
    assert!(!report.adhoc);
    assert!(report.has_cms);
    assert_eq!(report.team_id, "TEAMCACHE1");
    assert_eq!(report.identifier, "com.example.cachedapp");
}
