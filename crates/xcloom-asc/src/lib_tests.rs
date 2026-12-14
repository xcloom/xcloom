use super::*;
use crate::chunk::JWT_BACKDATE_SECS;
use anyhow::Result;
use axum::extract::Path as AxumPath;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use md5::Md5;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use serde_json::json;
use sha2::Digest;
use std::fs;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn end_to_end_mock_asc_parallel_chunk_upload() {
    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::generate();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let p8_path = tmp.path().join("AuthKey_TESTKEY123.p8");
    fs::write(&p8_path, pem.as_bytes()).unwrap();

    let creds = AscCredentials {
        key_id: "TESTKEY123".into(),
        issuer_id: "00000000-0000-0000-0000-000000000001".into(),
        p8_path,
    };
    let jwt = creds.mint_jwt(300).unwrap();
    assert_eq!(jwt.split('.').count(), 3);
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (iat, exp) = (
        claims["iat"].as_u64().unwrap(),
        claims["exp"].as_u64().unwrap(),
    );
    assert!(iat + JWT_BACKDATE_SECS <= now + 1 && iat + JWT_BACKDATE_SECS + 5 >= now);
    assert_eq!(exp - iat, 300);
    let long: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(creds.mint_jwt(86_400).unwrap().split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        long["exp"].as_u64().unwrap() - long["iat"].as_u64().unwrap(),
        1200
    );

    #[derive(Default)]
    struct MockState {
        chunks: Mutex<Vec<Vec<u8>>>,
        committed_md5: Mutex<String>,
        base_url: Mutex<String>,
    }
    let state = Arc::new(MockState {
        chunks: Mutex::new(vec![Vec::new(); 4]),
        committed_md5: Mutex::new(String::new()),
        base_url: Mutex::new(String::new()),
    });

    let app = Router::new()
        .route(
            "/v1/apps",
            get(|| async {
                Json(json!({
                    "data": [{"id": "6829166596", "attributes": {"bundleId": "com.example.app"}}]
                }))
            }),
        )
        .route(
            "/v1/buildUploads",
            post(|| async { Json(json!({"data": {"id": "bu_123"}})) }),
        )
        .route(
            "/v1/buildUploadFiles",
            post({
                let st = state.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let base = st.base_url.lock().unwrap().clone();
                    let fname = req["data"]["attributes"]["fileName"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    let got_uti = req["data"]["attributes"]["uti"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    if fname.ends_with(".pkg") {
                        assert_eq!(got_uti, "com.apple.pkg");
                    } else {
                        assert_eq!(got_uti, "com.apple.ipa");
                    }
                    async move {
                        let sz = req["data"]["attributes"]["fileSize"].as_u64().unwrap();
                        let part = sz / 4;
                        let ops: Vec<serde_json::Value> = (0..4u64)
                            .map(|i| {
                                let off = i * part;
                                let len = if i == 3 { sz - off } else { part };
                                json!({
                                    "method": "PUT",
                                    "url": format!("{base}/upload-part/{i}"),
                                    "offset": off,
                                    "length": len,
                                    "requestHeaders": [{"name": "x-part", "value": i.to_string()}]
                                })
                            })
                            .collect();
                        Json(json!({
                            "data": {
                                "id": "buf_456",
                                "attributes": { "uploadOperations": ops }
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/upload-part/{idx}",
            axum::routing::put({
                let st = state.clone();
                move |AxumPath(idx): AxumPath<usize>, body: Bytes| {
                    st.chunks.lock().unwrap()[idx] = body.to_vec();
                    async { "ok" }
                }
            }),
        )
        .route(
            "/v1/buildUploadFiles/{id}",
            patch({
                let st = state.clone();
                move |AxumPath(_id): AxumPath<String>, Json(req): Json<serde_json::Value>| {
                    assert_eq!(req["data"]["attributes"]["uploaded"], json!(true));
                    let h = req["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    *st.committed_md5.lock().unwrap() = h;
                    async { Json(json!({"data": {"id": "buf_456"}})) }
                }
            }),
        )
        .with_state(());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    *state.base_url.lock().unwrap() = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let payload: Vec<u8> = (0..10_000usize).map(|i| (i % 251) as u8).collect();
    let expected_md5 = hex::encode(Md5::digest(&payload));

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 8).unwrap();
    let prep = client
        .prepare_build_upload("com.example.app", "1.0", "202611171400", "IOS")
        .await
        .unwrap();
    assert_eq!(prep.app_id, "6829166596");
    assert_eq!(prep.build_upload_id, "bu_123");

    let receipt = client
        .upload_ipa_bytes(&prep, "App.ipa", Bytes::from(payload.clone()), None, None)
        .await
        .unwrap();
    assert_eq!(receipt.chunks_uploaded, 4);
    assert_eq!(receipt.bytes_uploaded, payload.len() as u64);

    let reassembled: Vec<u8> = state
        .chunks
        .lock()
        .unwrap()
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(reassembled, payload);
    assert_eq!(*state.committed_md5.lock().unwrap(), expected_md5);

    // Also verify macOS `.pkg` upload sets `"uti": "com.apple.pkg"`
    let pkg_receipt = client
        .upload_ipa_bytes(&prep, "MacApp.pkg", Bytes::from(payload), None, None)
        .await
        .unwrap();
    assert_eq!(pkg_receipt.chunks_uploaded, 4);
}

#[tokio::test]
async fn end_to_end_auto_provisioning_mints_csr_cert_devices_and_profile_with_0600_cache() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use plist::{Dictionary, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
    use xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, verify_pkcs10_csr_der,
        CodeSignPrivateKey,
    };
    use xcloom_sign::SigningMaterial;

    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("prov-cache");
    let p8_key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_PROVKEY1.p8");
    fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();

    let creds = AscCredentials {
        key_id: "PROVKEY1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000002".into(),
        p8_path,
    };

    struct ProvMock {
        api_hits: AtomicUsize,
        ca_key: CodeSignPrivateKey,
        minted_cert_der: Mutex<Vec<u8>>,
        registered_udids: Mutex<Vec<String>>,
        registered_bundle_ids: Mutex<Vec<String>>,
    }
    let mock = Arc::new(ProvMock {
        api_hits: AtomicUsize::new(0),
        ca_key: CodeSignPrivateKey::test_fixture_rsa_2048(1),
        minted_cert_der: Mutex::new(Vec::new()),
        registered_udids: Mutex::new(Vec::new()),
        registered_bundle_ids: Mutex::new(Vec::new()),
    });

    let app = Router::new()
        .route(
            "/v1/certificates",
            get({
                let m = mock.clone();
                move || {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let der = m.minted_cert_der.lock().unwrap().clone();
                    async move {
                        if der.is_empty() {
                            Json(json!({ "data": [] }))
                        } else {
                            Json(json!({
                                "data": [{
                                    "id": "CERT_777",
                                    "attributes": {
                                        "certificateType": "IOS_DEVELOPMENT",
                                        "displayName": "XCLoom Dev",
                                        "serialNumber": "777",
                                        "certificateContent": B64_STD.encode(&der),
                                    }
                                }]
                            }))
                        }
                    }
                }
            })
            .post({
                let m = mock.clone();
                move |Json(req): Json<serde_json::Value>| {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let csr_b64 = req["data"]["attributes"]["csrContent"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let csr_der = B64_STD.decode(csr_b64).unwrap();
                    // Cryptographically verify the RFC 2986 PKCS#10 CSR generated by `xcloom-asc`!
                    let spki_tlv = verify_pkcs10_csr_der(&csr_der)
                        .expect("CSR sent to ASC must have a valid cryptographic self-signature!");

                    let wwdr_meta = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                    let subj = build_x500_name_cn("Apple Development: XCLoom Test", "US");
                    let cert_der = build_x509_certificate_der(
                        0x777,
                        &wwdr_meta.subject_tlv,
                        &subj,
                        &spki_tlv,
                        &m.ca_key,
                        false,
                    )
                    .unwrap();
                    *m.minted_cert_der.lock().unwrap() = cert_der.clone();
                    async move {
                        Json(json!({
                            "data": {
                                "id": "CERT_777",
                                "type": "certificates",
                                "attributes": {
                                    "certificateType": req["data"]["attributes"]["certificateType"],
                                    "displayName": "Apple Development: XCLoom Test",
                                    "serialNumber": "0777",
                                    "certificateContent": B64_STD.encode(&cert_der),
                                }
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/devices",
            get({
                let m = mock.clone();
                move || {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let udids = m.registered_udids.lock().unwrap().clone();
                    async move {
                        let items: Vec<serde_json::Value> = udids
                            .iter()
                            .enumerate()
                            .map(|(i, u)| {
                                json!({
                                    "id": format!("DEV_{i}"),
                                    "attributes": {
                                        "name": "Test Phone",
                                        "udid": u,
                                        "platform": "IOS",
                                        "deviceClass": "IPHONE",
                                        "status": "ENABLED",
                                    }
                                })
                            })
                            .collect();
                        Json(json!({ "data": items }))
                    }
                }
            })
            .post({
                let m = mock.clone();
                move |Json(req): Json<serde_json::Value>| {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let udid = req["data"]["attributes"]["udid"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let mut list = m.registered_udids.lock().unwrap();
                    let idx = list.len();
                    list.push(udid.clone());
                    async move {
                        Json(json!({
                            "data": {
                                "id": format!("DEV_{idx}"),
                                "attributes": {
                                    "name": req["data"]["attributes"]["name"],
                                    "udid": udid,
                                    "platform": "IOS",
                                    "deviceClass": "IPHONE",
                                    "status": "ENABLED",
                                }
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/bundleIds",
            get({
                let m = mock.clone();
                move || {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let bids = m.registered_bundle_ids.lock().unwrap().clone();
                    async move {
                        let items: Vec<serde_json::Value> = bids
                            .iter()
                            .enumerate()
                            .map(|(i, b)| {
                                json!({
                                    "id": format!("BID_{i}"),
                                    "attributes": {
                                        "identifier": b,
                                        "name": "Example App",
                                        "platform": "IOS",
                                        "seedId": "TEAMABC123",
                                    }
                                })
                            })
                            .collect();
                        Json(json!({ "data": items }))
                    }
                }
            })
            .post({
                let m = mock.clone();
                move |Json(req): Json<serde_json::Value>| {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let bid = req["data"]["attributes"]["identifier"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let mut list = m.registered_bundle_ids.lock().unwrap();
                    let idx = list.len();
                    list.push(bid.clone());
                    async move {
                        Json(json!({
                            "data": {
                                "id": format!("BID_{idx}"),
                                "attributes": {
                                    "identifier": bid,
                                    "name": req["data"]["attributes"]["name"],
                                    "platform": "IOS",
                                    "seedId": "TEAMABC123",
                                }
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/profiles",
            get({
                let m = mock.clone();
                move || {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    async { Json(json!({ "data": [] })) }
                }
            })
            .post({
                let m = mock.clone();
                move |Json(req): Json<serde_json::Value>| {
                    m.api_hits.fetch_add(1, Ordering::SeqCst);
                    let cert_der = m.minted_cert_der.lock().unwrap().clone();
                    let udids = m.registered_udids.lock().unwrap().clone();
                    let bid_id = req["data"]["relationships"]["bundleId"]["data"]["id"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let idx: usize = bid_id.strip_prefix("BID_").unwrap().parse().unwrap();
                    let bid_str = m.registered_bundle_ids.lock().unwrap()[idx].clone();

                    // Synthesize a valid CMS-like `.mobileprovision` wrapping the XML plist
                    let mut ent = Dictionary::new();
                    ent.insert(
                        "application-identifier".into(),
                        Value::String(format!("TEAMABC123.{bid_str}")),
                    );
                    ent.insert(
                        "com.apple.developer.team-identifier".into(),
                        Value::String("TEAMABC123".into()),
                    );
                    ent.insert("get-task-allow".into(), Value::Boolean(true));

                    let mut pl = Dictionary::new();
                    pl.insert("UUID".into(), Value::String(format!("uuid-{idx}")));
                    pl.insert(
                        "TeamIdentifier".into(),
                        Value::Array(vec![Value::String("TEAMABC123".into())]),
                    );
                    pl.insert("Entitlements".into(), Value::Dictionary(ent));
                    pl.insert(
                        "DeveloperCertificates".into(),
                        Value::Array(vec![Value::Data(cert_der)]),
                    );
                    pl.insert(
                        "ProvisionedDevices".into(),
                        Value::Array(udids.into_iter().map(Value::String).collect()),
                    );
                    pl.insert(
                        "ExpirationDate".into(),
                        Value::Date(plist::Date::from(
                            SystemTime::now() + Duration::from_secs(86_400 * 300),
                        )),
                    );
                    let mut xml = Vec::new();
                    Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                    let cms_wrap = xcloom_test_support::cms_signed_data(&xml);

                    async move {
                        Json(json!({
                            "data": {
                                "id": format!("PROF_{idx}"),
                                "attributes": {
                                    "name": req["data"]["attributes"]["name"],
                                    "uuid": format!("uuid-{idx}"),
                                    "profileType": req["data"]["attributes"]["profileType"],
                                    "profileState": "ACTIVE",
                                    "profileContent": B64_STD.encode(&cms_wrap),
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
        axum::serve(
            listener,
            app.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
    let prov_req = ProvisionRequest {
        bundle_ids: vec!["com.example.demo".into(), "com.example.demo.widget".into()],
        profile_type: AscProfileType::IosAppDevelopment,
        certificate_type: None,
        team_id: None,
        register_devices: vec![("00008130-0011223344556677".into(), "QA Test Device".into())],
        cache_dir: Some(cache_dir.clone()),
        p12_password: "test-p12-pw".into(),
        force_refresh: false,
    };

    let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let assets = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions::from_request(prov_req.clone()),
            Some(&mint_key),
        )
        .await
        .unwrap();
    assert!(!assets.cache_hit);
    assert_eq!(assets.team_id, "TEAMABC123");
    assert_eq!(assets.profiles_by_bundle_id.len(), 2);
    assert!(assets.cert_path.is_file());
    assert!(assets.p12_path.is_file());
    assert!(assets.primary_profile_path.is_file());
    // The private key lives only inside the password-protected `.p12`.
    assert!(
        assets.key_path.as_os_str().is_empty(),
        "{:?}",
        assets.key_path
    );
    let team_dir = assets.p12_path.parent().unwrap();
    let plaintext_keys: Vec<_> = fs::read_dir(team_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".key.pem"))
        .collect();
    assert!(plaintext_keys.is_empty(), "{plaintext_keys:?}");
    assert!(assets
        .load_signing_material(None)
        .is_ok_and(|m| m.is_apple_issued()));

    // The cache `.p12` uses its own generated password (never the requested one), so the
    // store loads without user input; it unlocks and completes the Apple WWDR chain.
    let pw_path = assets
        .p12_password_path
        .as_ref()
        .expect("cache p12 password file");
    let store_pw = fs::read_to_string(pw_path).unwrap();
    assert_ne!(store_pw.trim(), "test-p12-pw");
    let mat = SigningMaterial::from_p12_file(&assets.p12_path, store_pw.trim(), None).unwrap();
    assert!(mat.is_apple_issued());

    // Verify `0600` file permissions on Unix!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [
            &assets.cert_path,
            &assets.p12_path,
            &assets.primary_profile_path,
        ] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o600,
                "{} must have 0600 permissions, got {:o}",
                p.display(),
                mode
            );
        }
    }

    // Second call MUST be an instant local cache hit with 0 additional HTTP requests!
    let hits_before = mock.api_hits.load(Ordering::SeqCst);
    let assets2 = client.ensure_signing_assets(&prov_req).await.unwrap();
    assert!(assets2.cache_hit);
    assert_eq!(mock.api_hits.load(Ordering::SeqCst), hits_before);
}

#[tokio::test]
async fn end_to_end_testflight_wait_whats_new_and_beta_groups() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let p8_key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_TFKEY1.p8");
    fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "TFKEY1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000003".into(),
        p8_path,
    };

    struct TfState {
        polls: AtomicUsize,
        whats_new: Mutex<Option<String>>,
        assigned_groups: Mutex<Vec<String>>,
    }
    let st = Arc::new(TfState {
        polls: AtomicUsize::new(0),
        whats_new: Mutex::new(None),
        assigned_groups: Mutex::new(Vec::new()),
    });

    let app = Router::new()
        .route(
            "/v1/apps",
            get(|| async {
                Json(json!({
                    "data": [{"id": "99887766", "attributes": {"bundleId": "com.example.tfapp"}}]
                }))
            }),
        )
        .route(
            "/v1/buildUploads/{id}",
            get({
                let s = st.clone();
                move |AxumPath(id): AxumPath<String>| {
                    let n = s.polls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            Json(json!({
                                "data": {
                                    "id": id,
                                    "attributes": {
                                        "cfBundleShortVersionString": "2.0",
                                        "cfBundleVersion": "200",
                                        "state": { "state": "PROCESSING" }
                                    }
                                }
                            }))
                        } else {
                            Json(json!({
                                "data": {
                                    "id": id,
                                    "attributes": {
                                        "cfBundleShortVersionString": "2.0",
                                        "cfBundleVersion": "200",
                                        "state": { "state": "COMPLETE" }
                                    },
                                    "relationships": {
                                        "build": { "data": { "type": "builds", "id": "BLD_200" } }
                                    }
                                }
                            }))
                        }
                    }
                }
            }),
        )
        .route(
            "/v1/builds/{id}",
            get({
                let s = st.clone();
                move |AxumPath(id): AxumPath<String>| {
                    let n = s.polls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let pstate = if n < 3 { "PROCESSING" } else { "VALID" };
                        Json(json!({
                            "data": {
                                "id": id,
                                "attributes": {
                                    "version": "200",
                                    "processingState": pstate,
                                }
                            }
                        }))
                    }
                }
            })
            .patch(|AxumPath(id): AxumPath<String>, Json(_body): Json<serde_json::Value>| async move {
                Json(json!({ "data": { "id": id } }))
            }),
        )
        .route(
            "/v1/betaBuildLocalizations",
            get({
                let s = st.clone();
                move || {
                    let cur = s.whats_new.lock().unwrap().clone();
                    async move {
                        if let Some(txt) = cur {
                            Json(json!({
                                "data": [{
                                    "id": "LOC_1",
                                    "attributes": { "locale": "en-US", "whatsNew": txt }
                                }]
                            }))
                        } else {
                            Json(json!({ "data": [] }))
                        }
                    }
                }
            })
            .post({
                let s = st.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let wn = req["data"]["attributes"]["whatsNew"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    *s.whats_new.lock().unwrap() = Some(wn);
                    async { Json(json!({ "data": { "id": "LOC_1" } })) }
                }
            }),
        )
        .route(
            "/v1/betaBuildLocalizations/{id}",
            patch({
                let s = st.clone();
                move |AxumPath(id): AxumPath<String>, Json(req): Json<serde_json::Value>| {
                    let wn = req["data"]["attributes"]["whatsNew"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    *s.whats_new.lock().unwrap() = Some(wn);
                    async move { Json(json!({ "data": { "id": id } })) }
                }
            }),
        )
        .route(
            "/v1/betaGroups",
            get(|| async {
                Json(json!({
                    "data": [
                        {"id": "BG_INT", "attributes": {"name": "Core Team", "isInternalGroup": true}},
                        {"id": "BG_EXT", "attributes": {"name": "Public Beta", "isInternalGroup": false}}
                    ]
                }))
            }),
        )
        .route(
            "/v1/betaGroups/{id}/relationships/builds",
            post({
                let s = st.clone();
                move |AxumPath(id): AxumPath<String>, Json(req): Json<serde_json::Value>| {
                    assert_eq!(req["data"][0]["id"], json!("BLD_200"));
                    s.assigned_groups.lock().unwrap().push(id);
                    async { axum::http::StatusCode::NO_CONTENT }
                }
            }),
        )
        .route(
            "/v1/betaAppReviewSubmissions",
            post(|| async { Json(json!({ "data": { "id": "BARS_1" } })) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
    let summary = client
        .complete_testflight_post_upload(
            &WaitForBuildOptions {
                build_upload_id: Some("bu_789".into()),
                app_id_or_bundle_id: Some("com.example.tfapp".into()),
                short_version: Some("2.0".into()),
                build_version: Some("200".into()),
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
            },
            Some("Initial release notes"),
            "en-US",
            &["Core Team,Public Beta".to_string()],
            // Explicit opt-in to both declarations (the pre-fix code made them implicitly).
            &TestFlightReleaseOptions {
                uses_non_exempt_encryption: Some(false),
                submit_beta_review: true,
            },
        )
        .await
        .unwrap();

    assert_eq!(summary.uses_non_exempt_encryption, Some(false));
    assert_eq!(summary.beta_review_submission_id.as_deref(), Some("BARS_1"));
    assert_eq!(summary.build.build_id, "BLD_200");
    assert_eq!(summary.build.processing_state, "VALID");
    assert_eq!(summary.localization_id.as_deref(), Some("LOC_1"));
    assert_eq!(summary.assigned_beta_groups.len(), 2);
    assert_eq!(
        *st.assigned_groups.lock().unwrap(),
        vec!["BG_INT".to_string(), "BG_EXT".to_string()]
    );

    // Verify idempotent PATCH path when `whatsNew` already exists!
    let loc2 = client
        .set_build_whats_new("BLD_200", "en-US", "Updated release notes")
        .await
        .unwrap();
    assert_eq!(loc2, "LOC_1");
    assert_eq!(
        st.whats_new.lock().unwrap().as_deref(),
        Some("Updated release notes")
    );
}

#[tokio::test]
async fn spki_public_key_reuse_across_fresh_cache_skips_csr_mint() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use plist::{Dictionary, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
    use xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let fresh_cache = tmp.path().join("fresh-cache");
    let p8_key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_SPKI1.p8");
    fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "SPKI1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000011".into(),
        p8_path,
    };

    // Pre-existing keypair from Machine A, with its certificate already active on ASC
    let ca_key = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let existing_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let existing_spki = existing_key.public_key_spki_der().unwrap();
    let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
    let subj = build_x500_name_cn("Apple Distribution: Shared Team", "US");
    let existing_cert_der = build_x509_certificate_der(
        0x9001,
        &wwdr.subject_tlv,
        &subj,
        &existing_spki,
        &ca_key,
        false,
    )
    .unwrap();
    assert_eq!(
        spki_sha256_of_private_key(&existing_key).unwrap(),
        spki_sha256_of_cert_der(&existing_cert_der).unwrap()
    );

    // Fresh Machine B ONLY has `machine_a_signing.key.pem` (zero `.cer`, zero `manifest.json`!)
    let standalone_key_path = tmp.path().join("machine_a_signing.key.pem");
    fs::write(&standalone_key_path, existing_key.to_pkcs8_pem().unwrap()).unwrap();

    let post_cert_calls = Arc::new(AtomicUsize::new(0));
    let cert_der_srv = existing_cert_der.clone();

    let app = Router::new()
        .route(
            "/v1/certificates",
            get({
                let c_der = cert_der_srv.clone();
                move || {
                    let b64 = B64_STD.encode(&c_der);
                    async move {
                        Json(json!({
                            "data": [{
                                "id": "CERT_EXISTING_SPKI",
                                "attributes": {
                                    "certificateType": "IOS_DISTRIBUTION",
                                    "displayName": "Apple Distribution: Shared Team",
                                    "serialNumber": "9001",
                                    "expirationDate": "2028-05-01T00:00:00.000+0000",
                                    "certificateContent": b64,
                                }
                            }]
                        }))
                    }
                }
            })
            .post({
                let cnt = post_cert_calls.clone();
                move || {
                    cnt.fetch_add(1, Ordering::SeqCst);
                    async {
                        (
                            axum::http::StatusCode::CONFLICT,
                            Json(json!({ "errors": [{ "code": "MAX_CERTIFICATES" }] })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/bundleIds",
            get(|| async {
                Json(json!({
                    "data": [{
                        "id": "BID_SPKI",
                        "attributes": {
                            "identifier": "com.example.spkiapp",
                            "name": "SPKI App",
                            "platform": "IOS",
                            "seedId": "TEAMSPKI01",
                        }
                    }]
                }))
            }),
        )
        .route(
            "/v1/profiles",
            get(|| async { Json(json!({ "data": [] })) }).post({
                let c_der = existing_cert_der.clone();
                move |Json(req): Json<serde_json::Value>| {
                    assert_eq!(
                        req["data"]["relationships"]["certificates"]["data"][0]["id"],
                        json!("CERT_EXISTING_SPKI")
                    );
                    let mut ent = Dictionary::new();
                    ent.insert(
                        "application-identifier".into(),
                        Value::String("TEAMSPKI01.com.example.spkiapp".into()),
                    );
                    ent.insert("get-task-allow".into(), Value::Boolean(false));
                    ent.insert("beta-reports-active".into(), Value::Boolean(true));

                    let mut pl = Dictionary::new();
                    pl.insert("UUID".into(), Value::String("uuid-spki-1".into()));
                    pl.insert(
                        "TeamIdentifier".into(),
                        Value::Array(vec![Value::String("TEAMSPKI01".into())]),
                    );
                    pl.insert("Entitlements".into(), Value::Dictionary(ent));
                    pl.insert(
                        "DeveloperCertificates".into(),
                        Value::Array(vec![Value::Data(c_der.clone())]),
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
                                "id": "PROF_SPKI_1",
                                "attributes": {
                                    "name": "XCLoom IOS_APP_STORE com.example.spkiapp",
                                    "uuid": "uuid-spki-1",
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
        axum::serve(
            listener,
            app.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
    let assets = client
        .ensure_signing_assets_with_options(&ProvisionOptions {
            request: ProvisionRequest {
                bundle_ids: vec!["com.example.spkiapp".into()],
                profile_type: AscProfileType::IosAppStore,
                certificate_type: None,
                team_id: None,
                register_devices: Vec::new(),
                cache_dir: Some(fresh_cache.clone()),
                p12_password: "spki-pw".into(),
                force_refresh: false,
            },
            candidate_key_paths: vec![standalone_key_path],
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(
        post_cert_calls.load(Ordering::SeqCst),
        0,
        "SPKI match MUST reuse existing ASC cert without calling POST /v1/certificates"
    );
    assert!(assets.reused_existing_cert);
    assert_eq!(assets.certificate_id, "CERT_EXISTING_SPKI");
    assert!(assets.cert_path.is_file());
    assert!(assets.p12_path.is_file());
    assert!(assets.primary_profile_path.is_file());
}

#[tokio::test]
async fn http_409_cert_quota_conflict_formats_active_table_and_revoke_expired_cleans_up() {
    use axum::routing::delete;
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use plist::{Dictionary, Value};
    use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
    use xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, verify_pkcs10_csr_der,
        CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("quota-cache");
    let p8_key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_QUOTA1.p8");
    fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "QUOTA1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000012".into(),
        p8_path,
    };

    #[derive(Clone)]
    struct SlotCert {
        id: String,
        cert_type: String,
        display_name: String,
        serial: String,
        expires: String,
        der: Vec<u8>,
    }

    let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
    let slots = Arc::new(Mutex::new(vec![
        SlotCert {
            id: "CERT_ACT_1".into(),
            cert_type: "IOS_DISTRIBUTION".into(),
            display_name: "Apple Distribution: Primary CI".into(),
            serial: "AA0011".into(),
            expires: "2028-01-15T00:00:00Z".into(),
            der: Vec::new(),
        },
        SlotCert {
            id: "CERT_EXPIRED_OLD".into(),
            cert_type: "IOS_DISTRIBUTION".into(),
            display_name: "Apple Distribution: Legacy Build Mac".into(),
            serial: "DEAD99".into(),
            expires: "2022-06-01T00:00:00.000+0000".into(),
            der: Vec::new(),
        },
        SlotCert {
            id: "CERT_ACT_2".into(),
            cert_type: "DISTRIBUTION".into(),
            display_name: "Apple Distribution: Backup Signer".into(),
            serial: "BB0022".into(),
            expires: "2028-09-01T00:00:00Z".into(),
            der: Vec::new(),
        },
    ]));
    let deleted_ids = Arc::new(Mutex::new(Vec::<String>::new()));

    let app = Router::new()
        .route(
            "/v1/certificates",
            get({
                let sl = slots.clone();
                move || {
                    let list = sl.lock().unwrap().clone();
                    async move {
                        let items: Vec<serde_json::Value> = list
                            .into_iter()
                            .map(|c| {
                                json!({
                                    "id": c.id,
                                    "attributes": {
                                        "certificateType": c.cert_type,
                                        "displayName": c.display_name,
                                        "serialNumber": c.serial,
                                        "expirationDate": c.expires,
                                        "certificateContent": if c.der.is_empty() { String::new() } else { B64_STD.encode(&c.der) },
                                    }
                                })
                            })
                            .collect();
                        Json(json!({ "data": items }))
                    }
                }
            })
            .post({
                let sl = slots.clone();
                let ca = ca_key.clone();
                move |Json(req): Json<serde_json::Value>| {
                    let mut list = sl.lock().unwrap();
                    if list.len() >= 3 {
                        return async {
                            (
                                axum::http::StatusCode::CONFLICT,
                                Json(json!({
                                    "errors": [{
                                        "status": "409",
                                        "code": "ENTITY_ERROR.RELATIONSHIP.INVALID",
                                        "detail": "You already have a current Distribution certificate or a pending certificate request."
                                    }]
                                })),
                            )
                        }
                        .left_future();
                    }
                    let csr_b64 = req["data"]["attributes"]["csrContent"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    let spki =
                        verify_pkcs10_csr_der(&B64_STD.decode(csr_b64).unwrap()).unwrap();
                    let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                    let subj = build_x500_name_cn("Apple Distribution: Fresh Minted", "US");
                    let cert_der = build_x509_certificate_der(
                        0x4444,
                        &wwdr.subject_tlv,
                        &subj,
                        &spki,
                        &ca,
                        false,
                    )
                    .unwrap();
                    list.push(SlotCert {
                        id: "CERT_FRESH_4".into(),
                        cert_type: "IOS_DISTRIBUTION".into(),
                        display_name: "Apple Distribution: Fresh Minted".into(),
                        serial: "4444".into(),
                        expires: "2028-11-17T00:00:00Z".into(),
                        der: cert_der.clone(),
                    });
                    async move {
                        (
                            axum::http::StatusCode::CREATED,
                            Json(json!({
                                "data": {
                                    "id": "CERT_FRESH_4",
                                    "attributes": {
                                        "certificateType": "IOS_DISTRIBUTION",
                                        "displayName": "Apple Distribution: Fresh Minted",
                                        "serialNumber": "4444",
                                        "expirationDate": "2028-11-17T00:00:00Z",
                                        "certificateContent": B64_STD.encode(&cert_der),
                                    }
                                }
                            })),
                        )
                    }
                    .right_future()
                }
            }),
        )
        .route(
            "/v1/certificates/{id}",
            delete({
                let sl = slots.clone();
                let del = deleted_ids.clone();
                move |AxumPath(id): AxumPath<String>| {
                    sl.lock().unwrap().retain(|c| c.id != id);
                    del.lock().unwrap().push(id);
                    async { axum::http::StatusCode::NO_CONTENT }
                }
            }),
        )
        .route(
            "/v1/bundleIds",
            get(|| async {
                Json(json!({
                    "data": [{
                        "id": "BID_Q",
                        "attributes": {
                            "identifier": "com.example.quotaapp",
                            "name": "Quota App",
                            "platform": "IOS",
                            "seedId": "TEAMQUOTA1",
                        }
                    }]
                }))
            }),
        )
        .route(
            "/v1/profiles",
            get(|| async { Json(json!({ "data": [] })) }).post({
                let sl = slots.clone();
                move || {
                    let cert_der = sl
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|c| c.id == "CERT_FRESH_4")
                        .unwrap()
                        .der
                        .clone();
                    let mut ent = Dictionary::new();
                    ent.insert(
                        "application-identifier".into(),
                        Value::String("TEAMQUOTA1.com.example.quotaapp".into()),
                    );
                    ent.insert("get-task-allow".into(), Value::Boolean(false));
                    ent.insert("beta-reports-active".into(), Value::Boolean(true));
                    let mut pl = Dictionary::new();
                    pl.insert("UUID".into(), Value::String("uuid-quota-4".into()));
                    pl.insert(
                        "TeamIdentifier".into(),
                        Value::Array(vec![Value::String("TEAMQUOTA1".into())]),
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
                                "id": "PROF_QUOTA_4",
                                "attributes": {
                                    "name": "XCLoom IOS_APP_STORE com.example.quotaapp",
                                    "uuid": "uuid-quota-4",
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

    use futures_util::FutureExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
    let base_req = ProvisionRequest {
        bundle_ids: vec!["com.example.quotaapp".into()],
        profile_type: AscProfileType::IosAppStore,
        certificate_type: None,
        team_id: None,
        register_devices: Vec::new(),
        cache_dir: Some(cache_dir.clone()),
        p12_password: "quota-pw".into(),
        force_refresh: false,
    };

    let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    // 1) `revoke_expired: false` MUST NOT delete anything and MUST surface the crystal-clear active cert table!
    let err = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions {
                request: base_req.clone(),
                revoke_expired: false,
                ..Default::default()
            },
            Some(&mint_key),
        )
        .await
        .expect_err("expected actionable 409 error when revoke_expired is false");
    let err_txt = format!("{err:#}");
    assert!(err_txt.contains("409 Conflict"), "got: {err_txt}");
    assert!(err_txt.contains("CERT_ACT_1"), "got: {err_txt}");
    assert!(err_txt.contains("AA0011"), "got: {err_txt}");
    assert!(err_txt.contains("CERT_EXPIRED_OLD"), "got: {err_txt}");
    assert!(err_txt.contains("[EXPIRED]"), "got: {err_txt}");
    assert!(deleted_ids.lock().unwrap().is_empty());

    // 2) `revoke_expired: true` revokes `CERT_EXPIRED_OLD` via DELETE and succeeds on retry!
    let assets = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions {
                request: base_req,
                revoke_expired: true,
                ..Default::default()
            },
            Some(&mint_key),
        )
        .await
        .unwrap();
    assert_eq!(assets.certificate_id, "CERT_FRESH_4");
    assert_eq!(
        assets.revoked_certificate_ids,
        vec!["CERT_EXPIRED_OLD".to_string()]
    );
    assert_eq!(
        *deleted_ids.lock().unwrap(),
        vec!["CERT_EXPIRED_OLD".to_string()]
    );
}

#[tokio::test]
async fn entitlements_plist_syncs_missing_asc_bundle_id_capabilities_idempotently() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use plist::{Dictionary, Value};
    use std::collections::BTreeMap;
    use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
    use xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, verify_pkcs10_csr_der,
        CodeSignPrivateKey,
    };

    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cap-cache");
    let p8_key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_CAP1.p8");
    fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "CAP1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000013".into(),
        p8_path,
    };

    let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
    let minted_der = Arc::new(Mutex::new(Vec::<u8>::new()));
    // Pre-seed `PUSH_NOTIFICATIONS` as already enabled; the other 6 capabilities must be POSTed!
    let enabled_caps = Arc::new(Mutex::new(vec!["PUSH_NOTIFICATIONS".to_string()]));
    let posted_caps = Arc::new(Mutex::new(Vec::<String>::new()));

    let app = Router::new()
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
                    let subj = build_x500_name_cn("Apple Distribution: Cap Test", "US");
                    let cert_der = build_x509_certificate_der(
                        0x5555,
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
                                "id": "CERT_CAP_5",
                                "attributes": {
                                    "certificateType": "IOS_DISTRIBUTION",
                                    "displayName": "Apple Distribution: Cap Test",
                                    "serialNumber": "5555",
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
            get(|| async {
                Json(json!({
                    "data": [{
                        "id": "BID_CAP_0",
                        "attributes": {
                            "identifier": "com.example.capapp",
                            "name": "Cap App",
                            "platform": "IOS",
                            "seedId": "TEAMCAP001",
                        }
                    }]
                }))
            }),
        )
        .route(
            "/v1/bundleIds/{id}/bundleIdCapabilities",
            get({
                let ec = enabled_caps.clone();
                move |AxumPath(id): AxumPath<String>| {
                    assert_eq!(id, "BID_CAP_0");
                    let cur = ec.lock().unwrap().clone();
                    async move {
                        let items: Vec<serde_json::Value> = cur
                            .iter()
                            .enumerate()
                            .map(|(i, c)| {
                                json!({
                                    "id": format!("CAP_{i}"),
                                    "type": "bundleIdCapabilities",
                                    "attributes": { "capabilityType": c }
                                })
                            })
                            .collect();
                        Json(json!({ "data": items }))
                    }
                }
            }),
        )
        .route(
            "/v1/bundleIdCapabilities",
            post({
                let ec = enabled_caps.clone();
                let pc = posted_caps.clone();
                move |Json(req): Json<serde_json::Value>| {
                    assert_eq!(
                        req["data"]["relationships"]["bundleId"]["data"]["id"],
                        json!("BID_CAP_0")
                    );
                    let cap = req["data"]["attributes"]["capabilityType"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    ec.lock().unwrap().push(cap.clone());
                    pc.lock().unwrap().push(cap.clone());
                    async move {
                        Json(json!({
                            "data": {
                                "id": format!("CAP_NEW_{cap}"),
                                "type": "bundleIdCapabilities",
                                "attributes": { "capabilityType": cap }
                            }
                        }))
                    }
                }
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
                        Value::String("TEAMCAP001.com.example.capapp".into()),
                    );
                    ent.insert("aps-environment".into(), Value::String("production".into()));
                    ent.insert(
                        "com.apple.security.application-groups".into(),
                        Value::Array(vec![Value::String("group.com.example.capapp".into())]),
                    );
                    ent.insert(
                        "com.apple.developer.associated-domains".into(),
                        Value::Array(vec![Value::String("applinks:example.com".into())]),
                    );
                    ent.insert(
                        "com.apple.developer.applesignin".into(),
                        Value::Array(vec![Value::String("Default".into())]),
                    );
                    ent.insert(
                        "com.apple.developer.icloud-services".into(),
                        Value::Array(vec![Value::String("CloudKit".into())]),
                    );
                    ent.insert(
                        "com.apple.developer.in-app-payments".into(),
                        Value::Array(vec![Value::String("merchant.com.example".into())]),
                    );
                    ent.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));
                    ent.insert("get-task-allow".into(), Value::Boolean(false));
                    ent.insert("beta-reports-active".into(), Value::Boolean(true));

                    let mut pl = Dictionary::new();
                    pl.insert("UUID".into(), Value::String("uuid-cap-5".into()));
                    pl.insert(
                        "TeamIdentifier".into(),
                        Value::Array(vec![Value::String("TEAMCAP001".into())]),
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
                                "id": "PROF_CAP_5",
                                "attributes": {
                                    "name": "XCLoom IOS_APP_STORE com.example.capapp",
                                    "uuid": "uuid-cap-5",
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
        axum::serve(
            listener,
            app.layer(axum::middleware::from_fn(crate::contract::enforce)),
        )
        .await
        .unwrap();
    });

    // Write a real `.entitlements` XML plist file containing all 7 capability families
    let mut app_ent = Dictionary::new();
    app_ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    app_ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.example.capapp".into())]),
    );
    app_ent.insert(
        "com.apple.developer.associated-domains".into(),
        Value::Array(vec![Value::String("applinks:example.com".into())]),
    );
    app_ent.insert(
        "com.apple.developer.applesignin".into(),
        Value::Array(vec![Value::String("Default".into())]),
    );
    app_ent.insert(
        "com.apple.developer.icloud-services".into(),
        Value::Array(vec![Value::String("CloudKit".into())]),
    );
    app_ent.insert(
        "com.apple.developer.in-app-payments".into(),
        Value::Array(vec![Value::String("merchant.com.example".into())]),
    );
    app_ent.insert("com.apple.developer.healthkit".into(), Value::Boolean(true));

    let ent_file = tmp.path().join("CapApp.entitlements");
    let mut ent_xml = Vec::new();
    Value::Dictionary(app_ent.clone())
        .to_writer_xml(&mut ent_xml)
        .unwrap();
    fs::write(&ent_file, &ent_xml).unwrap();

    let mut ent_paths = BTreeMap::new();
    ent_paths.insert("com.example.capapp".to_string(), ent_file);

    let client = AscUploadClient::new(creds, Some(format!("http://{addr}")), 4).unwrap();
    let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let assets = client
        .ensure_signing_assets_with_mint_key(
            &ProvisionOptions {
                request: ProvisionRequest {
                    bundle_ids: vec!["com.example.capapp".into()],
                    profile_type: AscProfileType::IosAppStore,
                    certificate_type: None,
                    team_id: None,
                    register_devices: Vec::new(),
                    cache_dir: Some(cache_dir),
                    p12_password: "cap-pw".into(),
                    force_refresh: false,
                },
                entitlements_paths: ent_paths,
                ..Default::default()
            },
            Some(&mint_key),
        )
        .await
        .unwrap();

    // Sign in with Apple is the documented `CapabilityType` value `APPLE_ID_AUTH`.
    let expected_synced = vec![
        "APPLE_ID_AUTH".to_string(),
        "APPLE_PAY".to_string(),
        "APP_GROUPS".to_string(),
        "ASSOCIATED_DOMAINS".to_string(),
        "HEALTHKIT".to_string(),
        "ICLOUD".to_string(),
    ];
    assert_eq!(
        *posted_caps.lock().unwrap(),
        expected_synced,
        "must POST only the 6 missing capabilities and skip already-enabled PUSH_NOTIFICATIONS"
    );
    assert_eq!(
        assets
            .synced_capabilities_by_bundle_id
            .get("com.example.capapp"),
        Some(&expected_synced)
    );
}

#[test]
fn closed_train_detection_and_patch_version_bump() {
    let closed = AscApiError {
        method: "POST".into(),
        path: "/v1/buildUploads".into(),
        status: 409,
        status_line: "409 Conflict".into(),
        errors: vec![AscApiErrorItem {
            status: "409".into(),
            code: "STATE_ERROR.ENTITY_STATE_INVALID".into(),
            title: "The version train is closed".into(),
            detail: "You cannot upload builds to a version train that is already closed for 1.0.2"
                .into(),
        }],
        body: String::new(),
    };
    assert!(closed.is_closed_train_conflict());
    let wrapped = anyhow::Error::new(closed).context("creating buildUpload");
    assert!(is_closed_train_error(&wrapped));

    let non_closed = AscApiError {
        method: "POST".into(),
        path: "/v1/buildUploads".into(),
        status: 409,
        status_line: "409 Conflict".into(),
        errors: vec![AscApiErrorItem {
            status: "409".into(),
            code: "ENTITY_ERROR.ATTRIBUTE.INVALID".into(),
            title: "Invalid bundle version".into(),
            detail: "Duplicate build number 42".into(),
        }],
        body: String::new(),
    };
    assert!(!non_closed.is_closed_train_conflict());

    assert_eq!(
        bump_patch_marketing_version("1.0.2").as_deref(),
        Some("1.0.3")
    );
    assert_eq!(
        bump_patch_marketing_version("1.2").as_deref(),
        Some("1.2.1")
    );
    assert_eq!(bump_patch_marketing_version("2").as_deref(), Some("2.0.1"));
    assert!(bump_patch_marketing_version("1.0.beta").is_none());

    let hint = format_closed_train_hint("1.0.2");
    assert!(hint.contains("1.0.3"));
    assert!(hint.contains("--auto-bump-closed-train"));
}

#[tokio::test]
async fn canonical_upload_testflight_closed_train_retry_unifies_prepare_and_post_upload_stages() {
    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_CTUNIFY.p8");
    fs::write(
        &p8_path,
        key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "CTUNIFY".into(),
        issuer_id: "00000000-0000-0000-0000-000000000019".into(),
        p8_path,
    };

    let ipa1 = tmp.path().join("v1.ipa");
    let ipa2 = tmp.path().join("v2.ipa");
    fs::write(&ipa1, b"ipa-v1").unwrap();
    fs::write(&ipa2, b"ipa-v2-bumped").unwrap();

    let seen_versions = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_srv = seen_versions.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let upload_url = format!("{base_url}/upload/0");
    let router = Router::new()
        .route(
            "/v1/buildUploads",
            post(move |Json(body): Json<serde_json::Value>| {
                let seen = seen_srv.clone();
                async move {
                    let v = body["data"]["attributes"]["cfBundleShortVersionString"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    seen.lock().unwrap().push(v.clone());
                    if v == "2.0.0" {
                        (
                            axum::http::StatusCode::CONFLICT,
                            Json(json!({
                                "errors": [{
                                    "status": "409",
                                    "code": "STATE_ERROR",
                                    "title": "Closed train",
                                    "detail": "The train version '2.0.0' is a closed train"
                                }]
                            })),
                        )
                    } else {
                        (
                            axum::http::StatusCode::CREATED,
                            Json(json!({ "data": { "id": "bu_unified_1" } })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/buildUploadFiles",
            post(move |Json(body): Json<serde_json::Value>| {
                let u = upload_url.clone();
                async move {
                    let sz = body["data"]["attributes"]["fileSize"].as_u64().unwrap_or(0);
                    (
                        axum::http::StatusCode::CREATED,
                        Json(json!({
                            "data": {
                                "id": "buf_unified_1",
                                "attributes": {
                                    "uploadOperations": [{
                                        "method": "PUT",
                                        "url": u,
                                        "offset": 0,
                                        "length": sz,
                                        "requestHeaders": []
                                    }]
                                }
                            }
                        })),
                    )
                }
            }),
        )
        .route("/upload/0", axum::routing::put(|| async { "ok" }))
        .route(
            "/v1/buildUploadFiles/{id}",
            patch(|| async { Json(json!({ "data": { "id": "buf_unified_1" } })) }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = AscUploadClient::new(creds, Some(base_url), 4).unwrap();
    let release = TestFlightReleaseOptions::default();

    // 1. auto_bump_closed_train = false returns the actionable hint without calling repack.
    let err_no_bump = client
        .upload_testflight_with_closed_train_retry(
            TestFlightUploadInput {
                app_id_or_bundle_id: "6440009999",
                short_version: "2.0.0",
                build_version: "10",
                asc_platform: "IOS",
                ipa_path: &ipa1,
                ipa_filename: "App.ipa",
                md5_hex: None,
                sha256_hex: None,
                wait_processing: false,
                whats_new: None,
                locale: "en-US",
                beta_groups: &[],
                release: &release,
                auto_bump_closed_train: false,
            },
            || {},
            None::<fn(&str, &str) -> Result<RepackedTestFlightIpa<()>>>,
        )
        .await
        .unwrap_err();
    assert!(format!("{err_no_bump:#}").contains("2.0.1"));

    // 2. auto_bump_closed_train = true with repack callback bumps 2.0.0 -> 2.0.1 and succeeds.
    let ipa2_for_cb = ipa2.clone();
    let outcome = client
        .upload_testflight_with_closed_train_retry(
            TestFlightUploadInput {
                app_id_or_bundle_id: "6440009999",
                short_version: "2.0.0",
                build_version: "10",
                asc_platform: "IOS",
                ipa_path: &ipa1,
                ipa_filename: "App.ipa",
                md5_hex: None,
                sha256_hex: None,
                wait_processing: false,
                whats_new: None,
                locale: "en-US",
                beta_groups: &[],
                release: &release,
                auto_bump_closed_train: true,
            },
            || {},
            Some(|old_v: &str, new_v: &str| {
                assert_eq!(old_v, "2.0.0");
                assert_eq!(new_v, "2.0.1");
                Ok(RepackedTestFlightIpa {
                    ipa_path: ipa2_for_cb,
                    md5_hex: None,
                    sha256_hex: None,
                    metadata: 42usize,
                })
            }),
        )
        .await
        .unwrap();
    assert_eq!(outcome.final_short_version, "2.0.1");
    assert_eq!(outcome.auto_bumped_short_version.as_deref(), Some("2.0.1"));
    assert_eq!(outcome.repacked_metadata, Some(42usize));
    assert_eq!(
        *seen_versions.lock().unwrap(),
        vec!["2.0.0", "2.0.0", "2.0.1"]
    );
    srv.abort();
}

#[tokio::test]
async fn canonical_upload_testflight_streams_chunks_preserves_filename_and_md5() {
    use md5::{Digest as _, Md5};

    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_TFSTRM.p8");
    fs::write(
        &p8_path,
        key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = AscCredentials {
        key_id: "TFSTRM".into(),
        issuer_id: "00000000-0000-0000-0000-000000000020".into(),
        p8_path,
    };

    // Deliberately use a non-.ipa staging filename on disk so the test proves `input.ipa_filename`
    // is sent to `/v1/buildUploadFiles` and used for UTI resolution rather than `ipa_path.file_name()`.
    let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let expected_md5 = hex::encode(Md5::digest(payload));
    let ipa_path = tmp.path().join("staged-artifact.bin");
    fs::write(&ipa_path, payload).unwrap();

    let seen_file_names = Arc::new(Mutex::new(Vec::<(String, String, u64)>::new()));
    let seen_chunks = Arc::new(Mutex::new(Vec::<(usize, Vec<u8>)>::new()));
    let seen_hashes = Arc::new(Mutex::new(Vec::<String>::new()));

    let fn_srv = seen_file_names.clone();
    let ch0_srv = seen_chunks.clone();
    let ch1_srv = seen_chunks.clone();
    let hash_srv = seen_hashes.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let url0 = format!("{base_url}/chunk/0");
    let url1 = format!("{base_url}/chunk/1");

    let router = Router::new()
        .route(
            "/v1/buildUploads",
            post(|| async {
                (
                    axum::http::StatusCode::CREATED,
                    Json(json!({ "data": { "id": "bu_stream_1" } })),
                )
            }),
        )
        .route(
            "/v1/buildUploadFiles",
            post(move |Json(body): Json<serde_json::Value>| {
                let fn_srv = fn_srv.clone();
                let u0 = url0.clone();
                let u1 = url1.clone();
                async move {
                    let attrs = &body["data"]["attributes"];
                    let fname = attrs["fileName"].as_str().unwrap_or("").to_string();
                    let uti = attrs["uti"].as_str().unwrap_or("").to_string();
                    let sz = attrs["fileSize"].as_u64().unwrap_or(0);
                    fn_srv.lock().unwrap().push((fname, uti, sz));
                    let split = sz / 2;
                    (
                        axum::http::StatusCode::CREATED,
                        Json(json!({
                            "data": {
                                "id": "buf_stream_1",
                                "attributes": {
                                    "uploadOperations": [
                                        {
                                            "method": "PUT",
                                            "url": u0,
                                            "offset": 0,
                                            "length": split,
                                            "requestHeaders": []
                                        },
                                        {
                                            "method": "PUT",
                                            "url": u1,
                                            "offset": split,
                                            "length": sz - split,
                                            "requestHeaders": []
                                        }
                                    ]
                                }
                            }
                        })),
                    )
                }
            }),
        )
        .route(
            "/chunk/0",
            axum::routing::put(move |body: axum::body::Bytes| {
                let ch = ch0_srv.clone();
                async move {
                    ch.lock().unwrap().push((0, body.to_vec()));
                    "ok"
                }
            }),
        )
        .route(
            "/chunk/1",
            axum::routing::put(move |body: axum::body::Bytes| {
                let ch = ch1_srv.clone();
                async move {
                    ch.lock().unwrap().push((1, body.to_vec()));
                    "ok"
                }
            }),
        )
        .route(
            "/v1/buildUploadFiles/{id}",
            patch(move |Json(body): Json<serde_json::Value>| {
                let h = hash_srv.clone();
                async move {
                    let hash = body["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    h.lock().unwrap().push(hash);
                    Json(json!({ "data": { "id": "buf_stream_1" } }))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = AscUploadClient::new(creds, Some(base_url), 4).unwrap();
    let release = TestFlightReleaseOptions::default();

    // Case 1: `md5_hex: None` computes streaming MD5 off-thread and preserves `ipa_filename`.
    let out1 = client
        .upload_testflight_with_closed_train_retry(
            TestFlightUploadInput {
                app_id_or_bundle_id: "6440009998",
                short_version: "3.0.0",
                build_version: "1",
                asc_platform: "IOS",
                ipa_path: &ipa_path,
                ipa_filename: "CustomScheme.ipa",
                md5_hex: None,
                sha256_hex: None,
                wait_processing: false,
                whats_new: None,
                locale: "en-US",
                beta_groups: &[],
                release: &release,
                auto_bump_closed_train: false,
            },
            || {},
            None::<fn(&str, &str) -> Result<RepackedTestFlightIpa<()>>>,
        )
        .await
        .unwrap();
    assert_eq!(out1.receipt.chunks_uploaded, 2);
    assert_eq!(out1.receipt.bytes_uploaded, payload.len() as u64);

    // Case 2: precomputed `md5_hex: Some(...)` is passed through verbatim.
    let sentinel_md5 = "a".repeat(32);
    let out2 = client
        .upload_testflight_with_closed_train_retry(
            TestFlightUploadInput {
                app_id_or_bundle_id: "6440009998",
                short_version: "3.0.1",
                build_version: "2",
                asc_platform: "IOS",
                ipa_path: &ipa_path,
                ipa_filename: "CustomScheme.ipa",
                md5_hex: Some(sentinel_md5.clone()),
                sha256_hex: Some("b".repeat(64)),
                wait_processing: false,
                whats_new: None,
                locale: "en-US",
                beta_groups: &[],
                release: &release,
                auto_bump_closed_train: false,
            },
            || {},
            None::<fn(&str, &str) -> Result<RepackedTestFlightIpa<()>>>,
        )
        .await
        .unwrap();
    assert_eq!(out2.receipt.chunks_uploaded, 2);

    assert_eq!(
        *seen_file_names.lock().unwrap(),
        vec![
            (
                "CustomScheme.ipa".into(),
                "com.apple.ipa".into(),
                payload.len() as u64
            ),
            (
                "CustomScheme.ipa".into(),
                "com.apple.ipa".into(),
                payload.len() as u64
            ),
        ]
    );
    assert_eq!(
        *seen_hashes.lock().unwrap(),
        vec![expected_md5, sentinel_md5]
    );

    let mut first_upload_chunks: Vec<(usize, Vec<u8>)> = seen_chunks
        .lock()
        .unwrap()
        .iter()
        .take(2)
        .cloned()
        .collect();
    first_upload_chunks.sort_by_key(|(idx, _)| *idx);
    let reassembled: Vec<u8> = first_upload_chunks
        .into_iter()
        .flat_map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(reassembled.as_slice(), payload);

    srv.abort();
}
