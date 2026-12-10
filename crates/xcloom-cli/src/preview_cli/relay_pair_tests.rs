use super::*;
use crate::preview_cli::tests::{make_dev_profile, synth_test_macho_arm64};
use crate::preview_cli::PreviewOptions;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{post, put};
use axum::{Json, Router};
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};
use xcloom_pack::ota::{pair_claim_id_problem, RuntimeDylibInjection};
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
use xcloom_sim::EdgeTunnelPairPayload;

/// Fixture dylibs in place of the compiled default runtime on this test's thread, until dropped.
struct FixtureRuntime;

impl FixtureRuntime {
    fn install(dylibs: Vec<RuntimeDylibInjection>) -> Self {
        crate::preview_cli::repackage::FIXTURE_RUNTIME_DYLIBS
            .with(|f| *f.borrow_mut() = Some(dylibs));
        Self
    }
}

impl Drop for FixtureRuntime {
    fn drop(&mut self) {
        crate::preview_cli::repackage::FIXTURE_RUNTIME_DYLIBS.with(|f| *f.borrow_mut() = None);
    }
}

/// A pairing link built the way `xcloom preview` builds it.
fn pairing_link(relay: &str) -> String {
    let host_pub = TunnelKeyPair::generate().public_key_x963_b64();
    EdgeTunnelPairPayload::new(
        relay,
        "rm_link01",
        "rtk_link01",
        &host_pub,
        &"ab".repeat(32),
    )
    .pair_url
}

#[test]
fn claim_ids_and_codes_have_the_contract_shape() {
    let a = generate_pair_claim_id();
    let b = generate_pair_claim_id();
    assert_eq!(pair_claim_id_problem(&a), None, "{a}");
    assert_eq!(a.len(), 4 + 32);
    assert_ne!(a, b, "every run gets a new claim id");

    for _ in 0..32 {
        let d = generate_pair_code_digits();
        assert!(d.len() == 6 && d.bytes().all(|b| b.is_ascii_digit()), "{d}");
    }
    assert_eq!(format_pair_code("482915", '-'), "482-915");
    assert_eq!(format_pair_code("007000", ' '), "007 000");
    assert_eq!(format_pair_code("12345", '-'), "12345");
}

#[test]
fn the_pairing_link_preview_builds_passes_the_relay_checks() {
    let link = pairing_link("https://relay.example.com");
    assert_eq!(pair_url_problem(&link), None, "{link}");
    assert!(link.len() <= 2048, "{}", link.len());

    let host_pub = TunnelKeyPair::generate().public_key_x963_b64();
    let enc = |s: &str| xcloom_pack::ota::percent_encode_url_param(s);
    let plus_key = std::iter::repeat_with(|| TunnelKeyPair::generate().public_key_x963_b64())
        .find(|k| k.contains('+'))
        .unwrap();
    let refused = [
        (
            "https://edge.example.com/?relay=x".to_string(),
            "xcloom://edge-pair?",
        ),
        (
            format!(
                "{}{}",
                pairing_link("https://relay.example.com"),
                "x".repeat(2048)
            ),
            "2048",
        ),
        (
            format!(
                "xcloom://edge-pair?relay={}&host_pub={} ",
                enc("https://r.example.com"),
                enc(&host_pub)
            ),
            "whitespace",
        ),
        (
            format!(
                "xcloom://edge-pair?relay={}&host_pub={}&x=\"",
                enc("https://r.example.com"),
                enc(&host_pub)
            ),
            "quote",
        ),
        (pairing_link("http://relay.example.com"), "https relay"),
        (
            pairing_link("https://user:pw@relay.example.com"),
            "https relay",
        ),
        (
            format!("xcloom://edge-pair?host_pub={}", enc(&host_pub)),
            "https relay",
        ),
        (
            format!(
                "xcloom://edge-pair?relay={}&host_pub={}",
                enc("https://r.example.com"),
                enc("AAAA")
            ),
            "host_pub",
        ),
        // An unencoded `+` in base64 reads as a space, as in the worker's URLSearchParams.
        (
            format!(
                "xcloom://edge-pair?relay={}&host_pub={}",
                enc("https://r.example.com"),
                plus_key.replace('/', "%2F").replace('=', "%3D")
            ),
            "host_pub",
        ),
    ];
    for (link, needle) in refused {
        let problem = pair_url_problem(&link).unwrap_or_else(|| panic!("accepted {link}"));
        assert!(problem.contains(needle), "{link}: {problem}");
    }
}

#[test]
fn banner_names_the_code_and_its_validity() {
    for (secs, want, why) in [
        (86_400, "24 h", "the requested day"),
        (
            86_398,
            "24 h",
            "a relay clock a few seconds off still reads 24 h",
        ),
        (86_280, "23 h 58 min", "hours and minutes, never 1438 min"),
        (3_660, "1 h 1 min", "just over an hour"),
        (3_599, "1 h", "rounds up to the hour"),
        (3_569, "59 min", "below an hour reads in minutes"),
        (600, "10 min", "ten minutes"),
        (598, "10 min", "rounded to the nearest minute"),
        (60, "1 min", "one minute"),
    ] {
        assert_eq!(
            pair_code_banner("482-915", secs),
            format!("Pair code: 482-915 (valid {want})"),
            "{why}"
        );
    }
    assert_eq!(
        pair_code_banner("482-915", 119),
        "Pair code: 482-915 (valid 2 min)"
    );
    assert_eq!(
        pair_code_banner("482-915", 45),
        "Pair code: 482-915 (valid 45 s)"
    );
    let code = RegisteredPairCode {
        digits: "482915".into(),
        expires_at_ms: 1_000_600_000,
        host_pair_slot: HostPairSlotRegistration::NoPersistentKey,
    };
    assert_eq!(code.valid_secs(1_000_000_000), 600);
    assert_eq!(code.valid_secs(2_000_000_000), 0);
    assert_eq!(code.display(), "482-915");
}

#[test]
fn registration_body_matches_the_relay_contract() {
    let claim = format!("pcl_{}", "ab".repeat(16));
    let body = pair_code_registration_body(
        &claim,
        "048213",
        "xcloom://edge-pair?relay=x",
        PAIR_CODE_TTL,
        None,
    );
    assert_eq!(
        body,
        json!({
            "claim_id": claim,
            "code": "048213",
            "pair_url": "xcloom://edge-pair?relay=x",
            "ttl_secs": 86_400,
        })
    );
}

#[test]
fn host_pair_slot_body_is_the_key_slot_signed_over_the_same_code_and_link() {
    let key = TunnelKeyPair::generate();
    let link = pairing_link("https://relay.example.com");
    let body = host_pair_slot_registration_body(&key, "048213", &link, PAIR_CODE_TTL);
    let slot = key.host_pair_slot();
    assert_eq!(body["claim_id"], json!(slot));
    assert!(xcloom_core::edge_tunnel::is_host_pair_slot_id(&slot));
    assert_eq!(
        xcloom_core::edge_tunnel::derive_host_pair_slot_b64(&key.public_key_x963_b64()),
        Some(slot.clone()),
        "the slot the app derives from XCLoomHostPubkey"
    );
    assert_eq!(
        (body["code"].as_str(), body["pair_url"].as_str()),
        (Some("048213"), Some(link.as_str()))
    );
    assert_eq!(body["ttl_secs"], json!(86_400));
    let sig =
        xcloom_core::edge_tunnel::decode_b64_flexible(body["host_sig"].as_str().unwrap()).unwrap();
    let pub_raw = key.public_key_x963();
    assert!(xcloom_core::edge_tunnel::verify_host_pair_slot_sig(
        &pub_raw, &slot, "048213", &link, &sig
    ));
    assert!(!xcloom_core::edge_tunnel::verify_host_pair_slot_sig(
        &pub_raw, &slot, "048214", &link, &sig
    ));
}

#[test]
fn the_hint_under_the_code_says_which_apps_can_use_it() {
    let reg = pair_code_hint(&HostPairSlotRegistration::Registered("pclh_x".into()));
    assert!(reg.contains("earlier runs too"), "{reg}");
    let eph = pair_code_hint(&HostPairSlotRegistration::NoPersistentKey);
    assert!(
        eph.contains("--ephemeral-host-key") && eph.contains("QR code"),
        "{eph}"
    );
    let failed = pair_code_hint(&HostPairSlotRegistration::Failed(
        "relay does not know host slots".into(),
    ));
    assert!(
        failed.contains("QR code only: relay does not know host slots"),
        "{failed}"
    );
}

#[test]
fn registration_responses_are_classified() {
    let id = "pcl_00000000000000000000000000000000";
    let created = json!({"ok": true, "claim_id": id, "expires_at_ms": 1_765_000_000_000u64});
    assert_eq!(
        classify_pair_code_registration(201, &created.to_string(), id),
        Ok(1_765_000_000_000)
    );
    for bad_ok in [
        String::new(),
        "{}".to_string(),
        json!({"ok": true, "claim_id": id}).to_string(),
        json!({"ok": false, "claim_id": id, "expires_at_ms": 5}).to_string(),
        json!({"ok": true, "claim_id": "pcl_other", "expires_at_ms": 5}).to_string(),
        json!({"ok": true, "claim_id": id, "expires_at_ms": 0}).to_string(),
    ] {
        let err = classify_pair_code_registration(201, &bad_ok, id).unwrap_err();
        assert!(err.contains("expires_at_ms"), "{bad_ok}: {err}");
    }
    let cases: [(u16, Value, &str); 12] = [
        (
            400,
            json!({"ok": false, "error": "invalid_json", "detail": "body must be JSON"}),
            "invalid_json: body must be JSON",
        ),
        (
            400,
            json!({"ok": false, "error": "invalid_claim_id"}),
            "invalid_claim_id",
        ),
        (
            400,
            json!({"ok": false, "error": "invalid_code"}),
            "invalid_code",
        ),
        (
            400,
            json!({"ok": false, "error": "invalid_pair_url"}),
            "relay URL must be https://",
        ),
        (
            400,
            json!({"ok": false, "error": "invalid_ttl_secs"}),
            "invalid_ttl_secs",
        ),
        (
            401,
            json!({"detail": "invalid or missing edge room create token"}),
            "--relay-token",
        ),
        (403, json!({"detail": "forbidden"}), "--relay-token"),
        (
            409,
            json!({"ok": false, "error": "pair_code_exists"}),
            "pair_code_exists",
        ),
        (404, json!(null), "POST /v1/edge/pair-codes"),
        (405, json!(null), "update the relay"),
        (
            503,
            json!({"detail": "EDGE_ROOM_CREATE_TOKEN ... not configured"}),
            "room-create authentication",
        ),
        (502, json!(null), "HTTP 502"),
    ];
    for (status, body, needle) in cases {
        let err = classify_pair_code_registration(status, &body.to_string(), id).unwrap_err();
        assert!(err.contains(needle), "{status} {body}: {err}");
    }
    let conflict = classify_pair_code_registration(409, "{}", id).unwrap_err();
    assert!(conflict.contains(id), "{conflict}");

    // Relay details are cut and stripped of control characters before they reach the terminal.
    let long = format!(r#"{{"detail":"{}\u001b[31m"}}"#, "x".repeat(500));
    let err = classify_pair_code_registration(400, &long, id).unwrap_err();
    assert!(!err.contains('\u{1b}'), "{err}");
    assert!(err.len() < 400, "{}", err.len());
}

type Recorded = Arc<Mutex<Vec<(String, Value)>>>;

async fn spawn_pair_code_relay(status: StatusCode, reply: Value) -> (String, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let app = Router::new().route(
        "/v1/edge/pair-codes",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let rec = rec.clone();
            let reply = reply.clone();
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let mut reply = reply;
                if reply["claim_id"] == json!("<echo>") {
                    reply["claim_id"] = body["claim_id"].clone();
                }
                rec.lock().unwrap().push((auth, body));
                (status, Json(reply)).into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), recorded)
}

#[tokio::test]
async fn register_posts_the_code_with_the_room_create_bearer() {
    let (base, recorded) = spawn_pair_code_relay(
        StatusCode::CREATED,
        json!({"ok": true, "claim_id": "<echo>", "expires_at_ms": 1_765_000_600_000u64}),
    )
    .await;
    let claim = generate_pair_claim_id();
    let link = pairing_link("https://relay.example.com");
    let code = register_relay_pair_code(&format!("{base}/"), "create-tok", &claim, &link, None)
        .await
        .unwrap();
    assert_eq!(code.expires_at_ms, 1_765_000_600_000);
    assert_eq!(
        code.host_pair_slot,
        HostPairSlotRegistration::NoPersistentKey
    );
    let rec = recorded.lock().unwrap().clone();
    assert_eq!(rec.len(), 1);
    let (auth, body) = &rec[0];
    assert_eq!(auth, "Bearer create-tok");
    assert_eq!(
        body.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["claim_id", "code", "pair_url", "ttl_secs"],
        "exactly the contract fields, no secret"
    );
    assert_eq!(body["claim_id"], json!(claim));
    assert_eq!(body["code"], json!(code.digits));
    assert_eq!(body["pair_url"], json!(link));
    assert_eq!(body["ttl_secs"], json!(86_400));
    assert_eq!(code.display().replace('-', ""), code.digits);
}

#[tokio::test]
async fn register_failures_are_errors_never_silent() {
    let (base, recorded) = spawn_pair_code_relay(
        StatusCode::CONFLICT,
        json!({"ok": false, "error": "pair_code_exists"}),
    )
    .await;
    let claim = generate_pair_claim_id();
    let link = pairing_link("https://relay.example.com");
    let err = register_relay_pair_code(&base, "tok", &claim, &link, None)
        .await
        .err()
        .expect("409 must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.starts_with("XCLOOM-PREVIEW-RELAY-UNAVAILABLE:") && msg.contains("HTTP 409"),
        "{msg}"
    );

    // A link the relay would refuse is not sent at all.
    let err = register_relay_pair_code(
        &base,
        "tok",
        &claim,
        &pairing_link("http://relay.example.com"),
        None,
    )
    .await
    .err()
    .expect("an http relay in the link must fail");
    assert!(format!("{err:#}").contains("https relay"), "{err:#}");
    assert_eq!(
        recorded.lock().unwrap().len(),
        1,
        "the bad link never reached the relay"
    );

    // A relay that does not answer at all.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let err = register_relay_pair_code(&dead, "tok", &claim, &link, None)
        .await
        .err()
        .expect("unreachable relay must fail");
    assert!(
        format!("{err:#}").contains("XCLOOM-PREVIEW-RELAY-UNAVAILABLE"),
        "{err:#}"
    );
}

/// Against the real local relay (`xcloom_edge_relay`). Needs the relay's pair-code endpoints
/// (`POST /v1/edge/pair-codes`, `POST /v1/edge/pair-codes/<claim>/exchange`); until they exist on
/// this branch the registration answers 404 and this test fails.
#[tokio::test]
async fn real_local_relay_registers_and_exchanges_a_code_once() {
    let (port, create_token, relay) = xcloom_edge_relay::spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let claim = generate_pair_claim_id();
    let pair_url = pairing_link("https://relay.example.com");

    let code = register_relay_pair_code(&base, &create_token, &claim, &pair_url, None)
        .await
        .expect("register with the room-create token");
    assert!(code.valid_secs(unix_millis_now()) > 0);

    // While the code is live the same claim cannot register another one.
    let err = register_relay_pair_code(&base, &create_token, &claim, &pair_url, None)
        .await
        .err()
        .expect("a second registration while live must be refused");
    assert!(format!("{err:#}").contains("HTTP 409"), "{err:#}");

    let http = crate::ota_cli::no_redirect_http_client(Duration::from_secs(10)).unwrap();
    let exchange = format!("{base}/v1/edge/pair-codes/{claim}/exchange");
    let first = http
        .post(&exchange)
        .json(&json!({"code": code.display()}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status().as_u16(), 200, "the relay drops the hyphen");
    let got: Value = first.json().await.unwrap();
    assert_eq!(got["pair_url"], json!(pair_url));
    let second = http
        .post(&exchange)
        .json(&json!({"code": code.digits}))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status().as_u16(), 410, "a code is single use");
    let gone: Value = second.json().await.unwrap();
    assert_eq!(gone["error"], json!("pair_code_consumed"));

    let err = register_relay_pair_code(
        &base,
        "wrong-token",
        &generate_pair_claim_id(),
        &pair_url,
        None,
    )
    .await
    .err()
    .expect("a wrong bearer must be refused");
    assert!(format!("{err:#}").contains("HTTP 401"), "{err:#}");
    relay.abort();
}

/// Two `preview --live` runs of one Mac against the real local relay: each registers its own
/// `pcl_` claim and the same host slot. An app from the first run (it knows only the host key)
/// trades the second run's code at the slot; the first run's code no longer works there.
#[tokio::test]
async fn real_local_relay_host_pair_slot_takes_each_new_run_code() {
    let (port, create_token, relay) = xcloom_edge_relay::spawn_local_edge_relay().await.unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let host = TunnelKeyPair::generate();
    let host_pub = host.public_key_x963_b64();
    let link_for = |room: &str| {
        EdgeTunnelPairPayload::new(
            "https://relay.example.com",
            room,
            "rtk_link01",
            &host_pub,
            &"ab".repeat(32),
        )
        .pair_url
    };
    let (link1, link2) = (link_for("rm_run1"), link_for("rm_run2"));
    let run1 = register_relay_pair_code(
        &base,
        &create_token,
        &generate_pair_claim_id(),
        &link1,
        Some(&host),
    )
    .await
    .unwrap();
    // The first run's code is used once at the slot.
    let slot = xcloom_core::edge_tunnel::derive_host_pair_slot_b64(&host_pub).unwrap();
    assert_eq!(
        run1.host_pair_slot,
        HostPairSlotRegistration::Registered(slot.clone())
    );
    let http = crate::ota_cli::no_redirect_http_client(Duration::from_secs(10)).unwrap();
    let exchange = |code: String| {
        let http = http.clone();
        let url = format!("{base}/v1/edge/pair-codes/{slot}/exchange");
        async move {
            let resp = http
                .post(&url)
                .json(&json!({ "code": code }))
                .send()
                .await
                .unwrap();
            (resp.status().as_u16(), resp.json::<Value>().await.unwrap())
        }
    };
    assert_eq!(exchange(run1.digits.clone()).await.0, 200);
    assert_eq!(
        exchange(run1.digits.clone()).await.1["error"],
        json!("pair_code_consumed")
    );

    let run2 = register_relay_pair_code(
        &base,
        &create_token,
        &generate_pair_claim_id(),
        &link2,
        Some(&host),
    )
    .await
    .unwrap();
    assert_eq!(
        run2.host_pair_slot,
        HostPairSlotRegistration::Registered(slot.clone())
    );
    if run1.digits != run2.digits {
        assert_eq!(
            exchange(run1.digits.clone()).await.0,
            401,
            "the old code is gone"
        );
    }
    let (status, body) = exchange(run2.digits.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pair_url"], json!(link2));
    relay.abort();
}

/// A relay from before host slots refuses `pclh_` with 400 `invalid_claim_id`: the run goes on
/// with its `pcl_` claim and says why older apps need the QR code.
#[tokio::test]
async fn a_relay_without_host_pair_slots_keeps_the_run_going_on_the_pcl_claim() {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let app = Router::new().route(
        "/v1/edge/pair-codes",
        post(move |Json(body): Json<Value>| {
            let rec = rec.clone();
            async move {
                rec.lock().unwrap().push((String::new(), body.clone()));
                let claim = body["claim_id"].as_str().unwrap_or("").to_string();
                if claim.starts_with("pcl_") {
                    (StatusCode::CREATED, Json(json!({"ok": true, "claim_id": claim, "expires_at_ms": 1_765_000_600_000u64}))).into_response()
                } else {
                    (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": "invalid_claim_id", "detail": "claim_id must match pcl_ and 24 to 64 lowercase hex digits"}))).into_response()
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let host = TunnelKeyPair::generate();
    let link = pairing_link("https://relay.example.com");
    let code =
        register_relay_pair_code(&base, "tok", &generate_pair_claim_id(), &link, Some(&host))
            .await
            .expect("the pcl_ claim is enough to run");
    let HostPairSlotRegistration::Failed(msg) = &code.host_pair_slot else {
        panic!("{:?}", code.host_pair_slot);
    };
    assert!(
        msg.contains("does not know host slots") && msg.contains("HTTP 400"),
        "{msg}"
    );
    let rec = recorded.lock().unwrap().clone();
    assert_eq!(rec.len(), 2);
    assert_eq!(
        rec[0].1["code"], rec[1].1["code"],
        "one code for both claims"
    );
    assert!(rec[0].1.get("host_sig").is_none());
    assert_eq!(rec[1].1["claim_id"], json!(host.host_pair_slot()));
    assert!(rec[1].1["host_sig"].is_string());
}

#[tokio::test]
async fn manifest_upload_carries_the_claim_hint_and_the_ipa_does_not() {
    let mock = MockRelay::default();
    let app = Router::new()
        .route(
            "/v1/ota/bundles/{cap}/{asset}",
            put(
                |State(m): State<MockRelay>,
                 AxumPath((_cap, asset)): AxumPath<(String, String)>,
                 uri: Uri,
                 body: axum::body::Bytes| async move {
                    m.puts
                        .lock()
                        .unwrap()
                        .insert(asset, (uri.to_string(), body.to_vec()));
                    StatusCode::OK
                },
            ),
        )
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("app.ipa");
    fs::write(&ipa, b"PK").unwrap();
    let claim = generate_pair_claim_id();
    crate::preview_cli::publish_preview_bundle_to_relay(
        &origin,
        "prv_cap01",
        "tok",
        &ipa,
        b"<plist/>",
        900,
        Some(&claim),
    )
    .await
    .unwrap();
    srv.abort();
    let puts = mock.puts.lock().unwrap().clone();
    assert!(
        puts["manifest.plist"]
            .0
            .ends_with(&format!("?ttl=900&pair_claim={claim}")),
        "{:?}",
        puts["manifest.plist"].0
    );
    assert!(
        !puts["app.ipa"].0.contains("pair_claim"),
        "{}",
        puts["app.ipa"].0
    );
}

/// Every run of 64+ lowercase hex characters in `bytes` (the shape of `pair_secret`).
fn long_hex_runs(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = Vec::new();
    for &b in bytes.iter().chain(std::iter::once(&b' ')) {
        if b.is_ascii_digit() || (b'a'..=b'f').contains(&b) {
            run.push(b);
        } else {
            if run.len() >= 64 {
                out.push(String::from_utf8_lossy(&run).into_owned());
            }
            run.clear();
        }
    }
    out
}

fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Uploaded asset name -> (request URI, body).
type UploadedAssets = BTreeMap<String, (String, Vec<u8>)>;

#[derive(Clone, Default)]
struct MockRelay {
    puts: Arc<Mutex<UploadedAssets>>,
    pair_code_posts: Arc<Mutex<usize>>,
    /// Accept pair code registrations (201) instead of refusing them (409).
    pair_code_ok: Arc<std::sync::atomic::AtomicBool>,
}

#[tokio::test]
async fn relay_live_dev_bundle_carries_relay_keys_and_no_pairing_secrets() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let mut _env = xcloom_test_support::EnvGuard::new();
    _env.set("XCLOOM_LOCAL_CACHE_DIR", &cache_dir)
        .set("XCLOOM_CACHE_DIR", &cache_dir);
    let app_dir = td.path().join("PairDemo.app");
    fs::create_dir_all(&app_dir).unwrap();
    let macho = synth_test_macho_arm64();
    fs::write(app_dir.join("PairDemo"), &macho).unwrap();
    let rt_dylib = td.path().join("libXCLoomHotKernel.dylib");
    fs::write(&rt_dylib, &macho).unwrap();
    // The default runtime (kernel and overlay) stands in for the compiled pair on this thread;
    // only the overlay has the Pair with Mac sheet that takes a code.
    let overlay_dylib = td.path().join("libXCLoomDevOverlay.dylib");
    fs::write(&overlay_dylib, &macho).unwrap();
    let _fixture_runtime = FixtureRuntime::install(vec![
        RuntimeDylibInjection {
            source: rt_dylib.clone(),
            bundle_filename: xcloom_sim::XCLOOM_HOT_KERNEL_DYLIB_NAME.into(),
        },
        RuntimeDylibInjection {
            source: overlay_dylib,
            bundle_filename: xcloom_sim::XCLOOM_DEV_OVERLAY_DYLIB_NAME.into(),
        },
    ]);
    let mut pl = Dictionary::new();
    for (k, v) in [
        ("CFBundleExecutable", "PairDemo"),
        ("CFBundleIdentifier", "com.acme.pairdemo"),
        ("CFBundleDisplayName", "PairDemo"),
        ("CFBundleVersion", "1"),
        ("CFBundleShortVersionString", "1.0"),
    ] {
        pl.insert(k.into(), PlistValue::String(v.into()));
    }
    write_plist_with_format(&app_dir.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Pair", "US").unwrap();
    let cert_path = td.path().join("dev.cer");
    let key_path = td.path().join("dev.key");
    fs::write(&cert_path, &cert).unwrap();
    fs::write(&key_path, key.to_pkcs8_der().unwrap()).unwrap();
    let prof_path = td.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        make_dev_profile(
            "TEAMPAIR01",
            "TEAMPAIR01.com.acme.pairdemo.dev",
            &["00008130-PAIR00001"],
            &[&cert],
        ),
    )
    .unwrap();

    let mock = MockRelay::default();
    let app = Router::new()
        .route(
            "/v1/edge/rooms",
            post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "room_id": "rm_pairdemo01",
                        "room_token": "rtk_pairdemo_room_token_01",
                        "host_pubkey_x963_b64": body["host_pubkey_x963_b64"],
                        "expires_in_secs": 900,
                    })),
                )
            }),
        )
        .route(
            "/v1/edge/pair-codes",
            post(
                |State(m): State<MockRelay>, Json(body): Json<Value>| async move {
                    *m.pair_code_posts.lock().unwrap() += 1;
                    if m.pair_code_ok.load(std::sync::atomic::Ordering::SeqCst) {
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "ok": true,
                                "claim_id": body["claim_id"],
                                "expires_at_ms": 1_765_000_600_000u64,
                            })),
                        )
                    } else {
                        (
                            StatusCode::CONFLICT,
                            Json(json!({"ok": false, "error": "pair_code_exists"})),
                        )
                    }
                },
            ),
        )
        .route(
            "/v1/ota/bundles/{cap}/{asset}",
            put(
                |State(m): State<MockRelay>,
                 AxumPath((_cap, asset)): AxumPath<(String, String)>,
                 uri: Uri,
                 body: axum::body::Bytes| async move {
                    m.puts
                        .lock()
                        .unwrap()
                        .insert(asset, (uri.to_string(), body.to_vec()));
                    StatusCode::OK
                },
            ),
        )
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let opts = PreviewOptions {
        repo: repo.clone(),
        target: Some(app_dir),
        cert: Some(cert_path),
        key: Some(key_path),
        profile: Some(prof_path),
        runtime_dylib: None,
        tunnel: "relay".into(),
        relay_url: Some("https://relay.example.com/".into()),
        relay_token: Some("create-tok".into()),
        live: true,
        ..PreviewOptions::default()
    };

    // Terminal run: the code is registered before anything is uploaded, and a refused
    // registration stops the run with an error instead of publishing an app that cannot pair.
    let err = crate::preview_cli::session::execute_preview_internal(&opts, false, Some(&origin))
        .await
        .expect_err("a refused pair code registration must fail the run");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("XCLOOM-PREVIEW-RELAY-UNAVAILABLE") && msg.contains("HTTP 409"),
        "{msg}"
    );
    assert_eq!(*mock.pair_code_posts.lock().unwrap(), 1);
    assert!(
        mock.puts.lock().unwrap().is_empty(),
        "nothing is uploaded when the code could not be registered"
    );
    *mock.pair_code_posts.lock().unwrap() = 0;
    mock.pair_code_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let poll_watcher = crate::preview_live::LiveWatcherSpec {
        poll_interval: Some(std::time::Duration::from_millis(20)),
    };

    // MCP call: the code is registered (the run's claim and this Mac's host slot) and handed to
    // the agent, and the live session keeps running in the background until `stop`.
    let rep = crate::preview_cli::session::execute_preview_internal_with_watcher(
        &opts,
        true,
        Some(&origin),
        poll_watcher,
    )
    .await
    .expect("relay --live preview publishes");
    let first_puts = mock.puts.lock().unwrap().clone();
    let stop = |r: &Value| {
        let token = r["stop"]["token"].as_str().unwrap().to_string();
        async move {
            let (n, ids) =
                crate::ota_cli::stop_mcp_active_services("ota", Some(&token), None).await;
            assert_eq!((n, ids), (1, vec![token]), "stop ends the session");
        }
    };
    // The session ran without a direct-engine hot index (this fixture has none): it served the
    // device until `stop` and wrote its closing line to its own event log.
    stop(&rep).await;
    let log = fs::read_to_string(rep["live_log"].as_str().unwrap()).expect("the session's log");
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], json!("summary"), "{log}");
    assert_eq!(last["schema_version"], json!(1), "{log}");
    let again = crate::preview_cli::session::execute_preview_internal_with_watcher(
        &opts,
        true,
        Some(&origin),
        poll_watcher,
    )
    .await
    .expect("second run publishes");
    assert_ne!(
        again["pair_claim_id"], rep["pair_claim_id"],
        "every run builds a new app with a new claim id"
    );
    assert_eq!(
        *mock.pair_code_posts.lock().unwrap(),
        4,
        "claim and host slot, twice"
    );
    let code = rep["pair_code"].as_str().expect("the code for the agent");
    assert_eq!(code.replace('-', "").len(), 6, "{code}");
    assert_eq!(rep["pair_code_expires_at_ms"], json!(1_765_000_600_000u64));
    assert_eq!(rep["live_running"], json!(true));
    assert_eq!(rep["room_id"], json!("rm_pairdemo01"));
    let artifacts = PathBuf::from(rep["artifacts_dir"].as_str().unwrap());
    // Under the cache root, never inside the repository (v8 §4.1).
    assert_eq!(
        artifacts,
        crate::preview_live::default_artifacts_dir(&repo).unwrap()
    );
    assert!(!artifacts.starts_with(fs::canonicalize(&repo).unwrap()));
    assert_eq!(
        PathBuf::from(rep["events_file"].as_str().unwrap()),
        artifacts.join("events.jsonl")
    );
    assert!(rep["feedback_wait_command"]
        .as_str()
        .unwrap()
        .contains("--for feedback --since-seq 0 --json"));
    // One live session per project: a second one is refused in the answer, not in the background.
    let busy = crate::preview_cli::session::execute_preview_internal(&opts, true, Some(&origin))
        .await
        .expect_err("a second live session on the same project");
    assert!(
        format!("{busy:#}").contains("another `xcloom preview --live` session"),
        "{busy:#}"
    );
    stop(&again).await;

    // An explicit `--runtime-dylib` is the kernel alone, which has no Pair with Mac sheet: the
    // run registers no code and the app carries no claim id and no camera or microphone usage
    // description.
    let posts_before = *mock.pair_code_posts.lock().unwrap();
    let kernel_only = PreviewOptions {
        runtime_dylib: Some(rt_dylib.clone()),
        ..opts.clone()
    };
    let bare = crate::preview_cli::session::execute_preview_internal_with_watcher(
        &kernel_only,
        true,
        Some(&origin),
        poll_watcher,
    )
    .await
    .expect("a kernel-only relay --live preview publishes");
    assert!(
        bare["pair_claim_id"].is_null() && bare["pair_code"].is_null(),
        "{bare}"
    );
    assert_eq!(*mock.pair_code_posts.lock().unwrap(), posts_before);
    let bare_ipa = mock.puts.lock().unwrap()["app.ipa"].1.clone();
    stop(&bare).await;
    srv.abort();
    let bare_dir = td.path().join("check-kernel-only");
    fs::create_dir_all(&bare_dir).unwrap();
    fs::write(bare_dir.join("uploaded.ipa"), bare_ipa).unwrap();
    let bare_app =
        crate::ota_cli::unpack_ipa_for_ota(&bare_dir.join("uploaded.ipa"), &bare_dir.join("out"))
            .unwrap();
    assert!(bare_app
        .join("Frameworks/libXCLoomHotKernel.dylib")
        .is_file());
    assert!(!bare_app
        .join("Frameworks/libXCLoomDevOverlay.dylib")
        .exists());
    let (bare_info, _) = read_plist_preserving_format(&bare_app.join("Info.plist")).unwrap();
    for absent in [
        "XCLoomPairClaimId",
        "NSCameraUsageDescription",
        "NSMicrophoneUsageDescription",
    ] {
        assert!(
            bare_info.get(absent).is_none(),
            "kernel-only app has {absent}"
        );
    }

    let claim_id = rep["pair_claim_id"]
        .as_str()
        .expect("pair_claim_id")
        .to_string();
    assert_eq!(pair_claim_id_problem(&claim_id), None);

    let puts = first_puts;
    let (manifest_uri, manifest) = puts.get("manifest.plist").expect("manifest uploaded");
    assert!(
        manifest_uri.contains(&format!("pair_claim={claim_id}")),
        "a registered code gives the manifest its claim hint: {manifest_uri}"
    );
    let (ipa_uri, ipa) = puts.get("app.ipa").expect("ipa uploaded");
    assert!(!ipa_uri.contains("pair_claim"), "{ipa_uri}");

    let check = td.path().join("check");
    fs::create_dir_all(&check).unwrap();
    fs::write(check.join("uploaded.ipa"), ipa).unwrap();
    let unpacked =
        crate::ota_cli::unpack_ipa_for_ota(&check.join("uploaded.ipa"), &check.join("out"))
            .unwrap();
    assert!(unpacked
        .join("Frameworks/libXCLoomDevOverlay.dylib")
        .is_file());
    let (info, _) = read_plist_preserving_format(&unpacked.join("Info.plist")).unwrap();
    let s = |k: &str| {
        info.get(k)
            .and_then(PlistValue::as_string)
            .map(str::to_string)
    };
    assert_eq!(
        s("XCLoomRelayUrl").as_deref(),
        Some("https://relay.example.com")
    );
    assert_eq!(s("XCLoomPairClaimId"), Some(claim_id));
    assert!(s("XCLoomHostPubkey").is_some());
    assert_eq!(
        s("NSCameraUsageDescription").as_deref(),
        Some("Scan the XCLoom QR code in your terminal to pair this dev build with your Mac.")
    );
    for absent in [
        "XCLoomRoomToken",
        "XCLoomPairSecret",
        "XCLoomTunnelUrl",
        "XCLoomRoomId",
    ] {
        assert!(
            info.get(absent).is_none(),
            "{absent} must not be in Info.plist"
        );
    }

    // No pairing secret anywhere in the bundle or the manifest: no room token, no pairing link,
    // and no 64-hex value (the shape of pair_secret).
    let mut scanned = 0usize;
    for (name, bytes) in files_under(&unpacked)
        .into_iter()
        .map(|p| (p.display().to_string(), fs::read(&p).unwrap()))
        .chain(std::iter::once((
            "manifest.plist".to_string(),
            manifest.clone(),
        )))
    {
        scanned += 1;
        let text = String::from_utf8_lossy(&bytes);
        for needle in ["rtk_pairdemo_room_token_01", "edge-pair", "secret="] {
            assert!(!text.contains(needle), "{name} contains {needle}");
        }
        assert!(
            long_hex_runs(&bytes).is_empty(),
            "{name} holds a 64-hex value"
        );
    }
    assert!(scanned >= 4, "scanned only {scanned} files");
    let report = rep.to_string();
    for needle in ["rtk_pairdemo_room_token_01", "edge-pair?"] {
        assert!(!report.contains(needle), "report contains {needle}");
    }
}

#[test]
fn pairing_plist_keys_per_mode() {
    use crate::preview_cli::session::preview_pairing_plist;
    let claim = format!("pcl_{}", "0".repeat(32));
    let keys = |m: &BTreeMap<String, String>| m.keys().cloned().collect::<Vec<_>>();

    let relay_live = preview_pairing_plist(
        Some("BHOST"),
        false,
        Some("https://relay.example.com"),
        Some(&claim),
    );
    assert_eq!(
        keys(&relay_live),
        ["XCLoomHostPubkey", "XCLoomPairClaimId", "XCLoomRelayUrl"]
    );
    let relay_static = preview_pairing_plist(
        Some("BHOST"),
        false,
        Some("https://relay.example.com"),
        None,
    );
    assert_eq!(keys(&relay_static), ["XCLoomHostPubkey", "XCLoomRelayUrl"]);
    let cloudflare = preview_pairing_plist(Some("BHOST"), false, None, Some(&claim));
    assert_eq!(
        keys(&cloudflare),
        ["XCLoomHostPubkey"],
        "a claim id without a relay URL is never written"
    );
    assert!(preview_pairing_plist(
        Some("BHOST"),
        true,
        Some("https://relay.example.com"),
        Some(&claim)
    )
    .is_empty());
}
