//! Regression tests for App Store Connect client defects found in code review.
//! All mock servers enforce the documented request contract (`crate::contract`).

use crate::chunk::{
    backoff_delay, build_upload_uti_for, parse_retry_after, read_file_range,
    ASC_BUILD_UPLOAD_PLATFORMS, BUILD_UPLOAD_ASSET_TYPE,
};
use crate::credentials::AscCredentials;
use crate::provision::{AscProfileType, ProvisionOptions, ProvisionRequest, ProvisionedAssets};
use crate::redact::{redact_tokens, redact_url};
use crate::testflight::{TestFlightReleaseOptions, WaitForBuildOptions};
use crate::upload::{
    AscSleeper, AscUploadClient, PreparedBuildUpload, RetryPolicy, UploadHeader, UploadOperation,
};
use axum::extract::Path as AxumPath;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use md5::Md5;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use serde_json::{json, Value};
use sha2::Digest;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
use xcloom_sign::der_cms::{
    build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, CodeSignPrivateKey,
};

fn creds(dir: &Path) -> AscCredentials {
    let sk = SigningKey::generate();
    let p8 = dir.join("AuthKey_REG1.p8");
    fs::write(&p8, sk.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
    AscCredentials {
        key_id: "REG1".into(),
        issuer_id: "00000000-0000-0000-0000-0000000000aa".into(),
        p8_path: p8,
    }
}

async fn spawn(app: Router) -> String {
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
    format!("http://{addr}")
}

/// Records requested sleeps and returns immediately (no wall-clock waiting in tests).
#[derive(Default)]
struct RecordingSleeper {
    slept: Mutex<Vec<Duration>>,
}

impl AscSleeper for RecordingSleeper {
    fn sleep(&self, d: Duration) -> futures_util::future::BoxFuture<'static, ()> {
        self.slept.lock().unwrap().push(d);
        Box::pin(async {})
    }
}

fn client(c: AscCredentials, base: &str) -> (AscUploadClient, Arc<RecordingSleeper>) {
    let sl = Arc::new(RecordingSleeper::default());
    let cl = AscUploadClient::new(c, Some(base.to_string()), 4)
        .unwrap()
        .with_sleeper(sl.clone());
    (cl, sl)
}

fn asc_error(status: StatusCode, code: &str, detail: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"errors": [{
            "status": status.as_u16().to_string(),
            "code": code,
            "title": "error",
            "detail": detail,
        }]})),
    )
}

fn issued_cert(key: &CodeSignPrivateKey, serial: i64, cn: &str) -> Vec<u8> {
    let ca = CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
    let subj = build_x500_name_cn(cn, "US");
    build_x509_certificate_der(
        serial,
        &wwdr.subject_tlv,
        &subj,
        &key.public_key_spki_der().unwrap(),
        &ca,
        false,
    )
    .unwrap()
}

fn cert_json(id: &str, ctype: &str, exp: &str, der: &[u8]) -> Value {
    json!({
        "id": id,
        "type": "certificates",
        "attributes": {
            "certificateType": ctype,
            "displayName": format!("Name {id}"),
            "serialNumber": "01",
            "expirationDate": exp,
            "certificateContent": B64_STD.encode(der),
        }
    })
}

// ---------------------------------------------------------------- 2. certificate quota

/// Mock whose `POST /v1/certificates` always fails with the given error and which records DELETEs.
async fn quota_mock(
    certs: Vec<Value>,
    post_status: StatusCode,
    post_code: &'static str,
    post_detail: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>, Arc<AtomicUsize>) {
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let posts = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route(
            "/v1/certificates",
            get(move || {
                let c = certs.clone();
                async move { Json(json!({"data": c, "links": {"self": "x"}})) }
            })
            .post({
                let p = posts.clone();
                move || {
                    p.fetch_add(1, Ordering::SeqCst);
                    async move { asc_error(post_status, post_code, post_detail) }
                }
            }),
        )
        .route(
            "/v1/certificates/{id}",
            delete({
                let d = deleted.clone();
                move |AxumPath(id): AxumPath<String>| {
                    d.lock().unwrap().push(id);
                    async { StatusCode::NO_CONTENT }
                }
            }),
        );
    (spawn(app).await, deleted, posts)
}

fn quota_opts(cache: &Path, revoke_expired: bool) -> ProvisionOptions {
    ProvisionOptions {
        request: ProvisionRequest {
            bundle_ids: vec!["com.example.quota".into()],
            profile_type: AscProfileType::IosAppStore,
            cache_dir: Some(cache.to_path_buf()),
            ..Default::default()
        },
        revoke_expired,
        ..Default::default()
    }
}

const QUOTA_DETAIL: &str = "There is a problem with the request entity - You already have a current Distribution certificate or a pending certificate request.";

#[tokio::test]
async fn revoke_expired_never_revokes_an_unexpired_certificate_when_quota_is_full() {
    let tmp = tempfile::tempdir().unwrap();
    let k = CodeSignPrivateKey::generate_p256();
    let der = issued_cert(&k, 7, "Apple Distribution: Busy");
    let (base, deleted, _) = quota_mock(
        vec![
            cert_json("C_LATER", "IOS_DISTRIBUTION", "2031-06-01T00:00:00Z", &der),
            cert_json("C_SOONER", "DISTRIBUTION", "2030-02-01T00:00:00Z", &der),
        ],
        StatusCode::CONFLICT,
        "ENTITY_ERROR.ATTRIBUTE.INVALID",
        QUOTA_DETAIL,
    )
    .await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let mint = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let err = cl
        .ensure_signing_assets_with_mint_key(&quota_opts(&tmp.path().join("c"), true), Some(&mint))
        .await
        .expect_err("quota full with no expired certificate must be an error");
    let txt = format!("{err:#}");
    assert!(
        deleted.lock().unwrap().is_empty(),
        "revoked a valid certificate: {txt}"
    );
    for needle in [
        "C_LATER",
        "C_SOONER",
        "2030-02-01",
        "Name C_SOONER",
        "--revoke-certificate",
    ] {
        assert!(txt.contains(needle), "missing {needle} in: {txt}");
    }
}

#[tokio::test]
async fn non_quota_409_from_certificate_create_is_reported_verbatim_not_as_quota() {
    let tmp = tempfile::tempdir().unwrap();
    let (base, deleted, _) = quota_mock(
        vec![],
        StatusCode::CONFLICT,
        "ENTITY_ERROR.ATTRIBUTE.INVALID",
        "The certificate signing request is invalid.",
    )
    .await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let mint = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let err = cl
        .ensure_signing_assets_with_mint_key(&quota_opts(&tmp.path().join("c"), false), Some(&mint))
        .await
        .unwrap_err();
    let txt = format!("{err:#}");
    assert!(
        !txt.contains("quota is full"),
        "misclassified as quota: {txt}"
    );
    assert!(
        txt.contains("certificate signing request is invalid"),
        "{txt}"
    );
    assert!(deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn revoke_expired_scope_never_widens_to_other_certificate_types() {
    let tmp = tempfile::tempdir().unwrap();
    let k = CodeSignPrivateKey::generate_p256();
    let der = issued_cert(&k, 8, "Developer ID Application: Other");
    let (base, deleted, _) = quota_mock(
        vec![cert_json(
            "C_DEVID_EXPIRED",
            "DEVELOPER_ID_APPLICATION",
            "2020-01-01T00:00:00Z",
            &der,
        )],
        StatusCode::CONFLICT,
        "ENTITY_ERROR.ATTRIBUTE.INVALID",
        QUOTA_DETAIL,
    )
    .await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let mint = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let _ = cl
        .ensure_signing_assets_with_mint_key(&quota_opts(&tmp.path().join("c"), true), Some(&mint))
        .await
        .expect_err("no compatible expired certificate exists");
    assert!(
        deleted.lock().unwrap().is_empty(),
        "revoked a certificate of another type"
    );
}

// ---------------------------------------------------------------- 4. app lookup

#[tokio::test]
async fn lookup_app_id_errors_instead_of_falling_back_to_another_app() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Router::new().route(
        "/v1/apps",
        get(|| async {
            Json(json!({"data": [
                {"id": "111", "type": "apps", "attributes": {"bundleId": "com.example.app.beta"}},
                {"id": "222", "type": "apps", "attributes": {"bundleId": "com.example.other"}}
            ], "links": {"self": "x"}}))
        }),
    );
    let base = spawn(app).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let err = cl
        .lookup_app_id("com.example.app")
        .await
        .expect_err("must not pick another app");
    assert!(err.to_string().contains("com.example.app"), "{err}");
}

// ---------------------------------------------------------------- 5. robustness

#[tokio::test]
async fn api_get_retries_503_with_exponential_backoff_and_honors_retry_after_on_429() {
    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/v1/apps",
        get({
            let h = hits.clone();
            move || {
                let n = h.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 | 1 => asc_error(StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", "try later")
                            .into_response(),
                        2 => {
                            let mut hm = HeaderMap::new();
                            hm.insert("Retry-After", "7".parse().unwrap());
                            (hm, asc_error(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMIT_EXCEEDED", "slow down"))
                                .into_response()
                        }
                        _ => Json(json!({"data": [
                            {"id": "42", "type": "apps", "attributes": {"bundleId": "com.example.app"}}
                        ]}))
                        .into_response(),
                    }
                }
            }
        }),
    );
    let base = spawn(app).await;
    let (cl, sl) = client(creds(tmp.path()), &base);
    assert_eq!(cl.lookup_app_id("com.example.app").await.unwrap(), "42");
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    assert_eq!(
        *sl.slept.lock().unwrap(),
        vec![
            Duration::from_millis(500),
            Duration::from_millis(1000),
            Duration::from_secs(7)
        ]
    );
}

#[tokio::test]
async fn api_post_is_not_retried_on_5xx_but_is_retried_on_429_and_gives_up_after_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let posts = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(Mutex::new(StatusCode::INTERNAL_SERVER_ERROR));
    let app = Router::new().route(
        "/v1/buildUploads",
        post({
            let p = posts.clone();
            let m = mode.clone();
            move || {
                p.fetch_add(1, Ordering::SeqCst);
                let st = *m.lock().unwrap();
                async move { asc_error(st, "X", "server says no") }
            }
        }),
    );
    let base = spawn(app).await;
    let (cl, sl) = client(creds(tmp.path()), &base);
    let err = cl
        .prepare_build_upload("123", "1.0", "1", "IOS")
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("500"), "{err:#}");
    assert_eq!(
        posts.load(Ordering::SeqCst),
        1,
        "non-idempotent POST must not be retried on 5xx"
    );

    *mode.lock().unwrap() = StatusCode::TOO_MANY_REQUESTS;
    posts.store(0, Ordering::SeqCst);
    let _ = cl
        .prepare_build_upload("123", "1.0", "1", "IOS")
        .await
        .unwrap_err();
    assert_eq!(
        posts.load(Ordering::SeqCst),
        RetryPolicy::default().max_attempts as usize
    );
    assert!(sl
        .slept
        .lock()
        .unwrap()
        .iter()
        .all(|d| *d <= RetryPolicy::default().max_delay));
}

#[tokio::test]
async fn list_certificates_follows_links_next_across_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let base_cell = Arc::new(Mutex::new(String::new()));
    let k = CodeSignPrivateKey::generate_p256();
    let der = issued_cert(&k, 9, "Apple Distribution: Paged");
    let app = Router::new().route(
        "/v1/certificates",
        get({
            let b = base_cell.clone();
            move |axum::extract::RawQuery(q): axum::extract::RawQuery| {
                let base = b.lock().unwrap().clone();
                let der = der.clone();
                async move {
                    if q.unwrap_or_default().contains("cursor=P2") {
                        Json(json!({"data": [cert_json("C_PAGE2", "IOS_DISTRIBUTION", "2031-01-01T00:00:00Z", &der)],
                                    "links": {"self": "x"}}))
                    } else {
                        Json(json!({"data": [cert_json("C_PAGE1", "IOS_DISTRIBUTION", "2031-01-01T00:00:00Z", &der)],
                                    "links": {"self": "x", "next": format!("{base}/v1/certificates?cursor=P2&limit=200")}}))
                    }
                }
            }
        }),
    );
    let base = spawn(app).await;
    *base_cell.lock().unwrap() = base.clone();
    let (cl, _) = client(creds(tmp.path()), &base);
    let ids: Vec<String> = cl
        .list_certificates(None)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids, vec!["C_PAGE1".to_string(), "C_PAGE2".to_string()]);
}

#[tokio::test]
async fn pagination_refuses_links_next_pointing_at_another_host() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Router::new().route(
        "/v1/certificates",
        get(|| async {
            Json(json!({"data": [], "links": {"self": "x", "next": "https://evil.example.net/v1/certificates?cursor=2"}}))
        }),
    );
    let base = spawn(app).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let err = cl.list_certificates(None).await.unwrap_err();
    assert!(err.to_string().contains("links.next"), "{err}");
}

/// Mock for a full provisioning run where a local key matches an active remote certificate.
async fn reuse_mock(key: &CodeSignPrivateKey, profiles_status: StatusCode) -> (String, Vec<u8>) {
    let der = issued_cert(key, 0x31, "Apple Distribution: Reuse");
    let cert_list = vec![cert_json(
        "C_REUSE",
        "IOS_DISTRIBUTION",
        "2031-01-01T00:00:00Z",
        &der,
    )];
    let der2 = der.clone();
    let app = Router::new()
        .route(
            "/v1/certificates",
            get(move || {
                let c = cert_list.clone();
                async move { Json(json!({"data": c})) }
            }),
        )
        .route(
            "/v1/bundleIds",
            get(|| async {
                Json(json!({"data": [{"id": "B1", "type": "bundleIds", "attributes": {
                    "identifier": "com.example.reuse", "name": "Reuse", "platform": "IOS", "seedId": "TEAMR"}}]}))
            }),
        )
        .route(
            "/v1/profiles",
            get(move || async move {
                if profiles_status.is_success() {
                    Json(json!({"data": []})).into_response()
                } else {
                    asc_error(profiles_status, "FORBIDDEN_ERROR", "profiles listing denied").into_response()
                }
            })
            .post(move |Json(req): Json<Value>| {
                let der = der2.clone();
                async move {
                    let name = req["data"]["attributes"]["name"].clone();
                    let cms = crate::regression_tests::synth_profile("TEAMR", "com.example.reuse", &der);
                    (
                        StatusCode::CREATED,
                        Json(json!({"data": {"id": "P1", "type": "profiles", "attributes": {
                            "name": name, "uuid": "u-reuse", "profileType": "IOS_APP_STORE",
                            "profileState": "ACTIVE", "profileContent": B64_STD.encode(cms)}}})),
                    )
                }
            }),
        );
    (spawn(app).await, der)
}

pub(crate) fn synth_profile(team: &str, bid: &str, cert_der: &[u8]) -> Vec<u8> {
    use plist::{Dictionary, Value as P};
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        P::String(format!("{team}.{bid}")),
    );
    let mut pl = Dictionary::new();
    pl.insert("UUID".into(), P::String("u-reuse".into()));
    pl.insert(
        "TeamIdentifier".into(),
        P::Array(vec![P::String(team.into())]),
    );
    pl.insert("Entitlements".into(), P::Dictionary(ent));
    pl.insert(
        "DeveloperCertificates".into(),
        P::Array(vec![P::Data(cert_der.to_vec())]),
    );
    pl.insert(
        "ExpirationDate".into(),
        P::Date(plist::Date::from(
            SystemTime::now() + Duration::from_secs(86_400 * 30),
        )),
    );
    let mut xml = Vec::new();
    P::Dictionary(pl).to_writer_xml(&mut xml).unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

fn reuse_opts(cache: &Path, key_path: &Path) -> ProvisionOptions {
    ProvisionOptions {
        request: ProvisionRequest {
            bundle_ids: vec!["com.example.reuse".into()],
            profile_type: AscProfileType::IosAppStore,
            cache_dir: Some(cache.to_path_buf()),
            p12_password: String::new(),
            ..Default::default()
        },
        candidate_key_paths: vec![key_path.to_path_buf()],
        ..Default::default()
    }
}

#[tokio::test]
async fn list_profiles_errors_are_reported_instead_of_swallowed() {
    let tmp = tempfile::tempdir().unwrap();
    let key = CodeSignPrivateKey::generate_p256();
    let kp = tmp.path().join("k.pem");
    fs::write(&kp, key.to_pkcs8_pem().unwrap()).unwrap();
    let (base, _) = reuse_mock(&key, StatusCode::FORBIDDEN).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let err = cl
        .ensure_signing_assets_with_options(&reuse_opts(&tmp.path().join("c"), &kp))
        .await
        .expect_err("GET /v1/profiles failure must surface");
    assert!(format!("{err:#}").contains("/v1/profiles"), "{err:#}");
}

// ---------------------------------------------------------------- 3. TestFlight declarations

#[derive(Default)]
struct TfCalls {
    build_patches: Mutex<Vec<Value>>,
    review_posts: AtomicUsize,
    upload_polls: AtomicUsize,
}

async fn testflight_mock(review_status: StatusCode, flaky_polls: usize) -> (String, Arc<TfCalls>) {
    let calls = Arc::new(TfCalls::default());
    let app = Router::new()
        .route(
            "/v1/buildUploads/{id}",
            get({
                let c = calls.clone();
                move |AxumPath(id): AxumPath<String>| {
                    let n = c.upload_polls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n < flaky_polls {
                            return asc_error(StatusCode::BAD_GATEWAY, "UNAVAILABLE", "upstream").into_response();
                        }
                        Json(json!({"data": {"id": id, "type": "buildUploads", "attributes": {
                            "state": {"state": "COMPLETE"}},
                            "relationships": {"build": {"data": {"type": "builds", "id": "BLD_1"}}}}}))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/v1/builds/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                Json(json!({"data": {"id": id, "type": "builds", "attributes": {"version": "5", "processingState": "VALID"}}}))
            })
            .patch({
                let c = calls.clone();
                move |AxumPath(id): AxumPath<String>, Json(b): Json<Value>| {
                    c.build_patches.lock().unwrap().push(b);
                    async move { Json(json!({"data": {"id": id, "type": "builds"}})) }
                }
            }),
        )
        .route(
            "/v1/apps",
            get(|| async {
                Json(json!({"data": [{"id": "77", "type": "apps", "attributes": {"bundleId": "com.example.tf"}}]}))
            }),
        )
        .route(
            "/v1/betaGroups",
            get(|| async {
                Json(json!({"data": [{"id": "BG_EXT", "type": "betaGroups", "attributes": {"name": "Public", "isInternalGroup": false}}]}))
            }),
        )
        .route(
            "/v1/betaGroups/{id}/relationships/builds",
            post(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/v1/betaAppReviewSubmissions",
            post({
                let c = calls.clone();
                move || {
                    c.review_posts.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if review_status.is_success() {
                            (StatusCode::CREATED, Json(json!({"data": {"id": "BARS_9", "type": "betaAppReviewSubmissions"}})))
                                .into_response()
                        } else {
                            asc_error(review_status, "ENTITY_ERROR", "missing export compliance").into_response()
                        }
                    }
                }
            }),
        );
    (spawn(app).await, calls)
}

fn tf_wait() -> WaitForBuildOptions {
    WaitForBuildOptions {
        build_upload_id: Some("BU_1".into()),
        app_id_or_bundle_id: Some("com.example.tf".into()),
        timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(1),
        ..Default::default()
    }
}

#[tokio::test]
async fn testflight_post_upload_makes_no_compliance_declaration_or_review_submission_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let (base, calls) = testflight_mock(StatusCode::CREATED, 0).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let summary = cl
        .complete_testflight_post_upload(
            &tf_wait(),
            None,
            "en-US",
            &["Public".to_string()],
            &TestFlightReleaseOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(summary.assigned_beta_groups.len(), 1);
    assert!(
        calls.build_patches.lock().unwrap().is_empty(),
        "declared export compliance without being asked"
    );
    assert_eq!(
        calls.review_posts.load(Ordering::SeqCst),
        0,
        "submitted Beta App Review without being asked"
    );
}

#[tokio::test]
async fn testflight_explicit_declaration_is_sent_and_review_errors_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let (base, calls) = testflight_mock(StatusCode::UNPROCESSABLE_ENTITY, 0).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let err = cl
        .complete_testflight_post_upload(
            &tf_wait(),
            None,
            "en-US",
            &["Public".to_string()],
            &TestFlightReleaseOptions {
                uses_non_exempt_encryption: Some(true),
                submit_beta_review: true,
            },
        )
        .await
        .expect_err("beta review failure must be reported");
    assert!(
        format!("{err:#}").contains("missing export compliance"),
        "{err:#}"
    );
    let patches = calls.build_patches.lock().unwrap().clone();
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0]["data"]["attributes"]["usesNonExemptEncryption"],
        json!(true)
    );
    assert_eq!(calls.review_posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn processing_poll_tolerates_transient_errors_beyond_per_request_retries() {
    let tmp = tempfile::tempdir().unwrap();
    // 7 consecutive 502s: more than one request's retry budget (5 attempts), fewer than the poll budget.
    let (base, calls) = testflight_mock(StatusCode::CREATED, 7).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let built = cl.wait_for_build_processing(&tf_wait()).await.unwrap();
    assert_eq!(built.build_id, "BLD_1");
    assert_eq!(built.processing_state, "VALID");
    assert!(calls.upload_polls.load(Ordering::SeqCst) >= 8);
}

// ---------------------------------------------------------------- 7. p12 password

#[tokio::test]
async fn generated_p12_uses_random_per_file_password_stored_0600_not_a_fixed_default() {
    let tmp = tempfile::tempdir().unwrap();
    let key = CodeSignPrivateKey::generate_p256();
    let kp = tmp.path().join("k.pem");
    fs::write(&kp, key.to_pkcs8_pem().unwrap()).unwrap();
    let (base, _) = reuse_mock(&key, StatusCode::OK).await;
    let (cl, _) = client(creds(tmp.path()), &base);
    let assets = cl
        .ensure_signing_assets_with_options(&reuse_opts(&tmp.path().join("c"), &kp))
        .await
        .unwrap();
    let raw = fs::read(&assets.p12_path).unwrap();
    assert!(
        xcloom_sign::der_cms::parse_pkcs12_bundle(&raw, "xcloom").is_err(),
        "p12 must not be encrypted with the fixed legacy default password"
    );
    let pw_path = assets
        .p12_password_path
        .clone()
        .expect("generated password file");
    let pw = fs::read_to_string(&pw_path).unwrap();
    assert!(pw.trim().len() >= 32);
    assert!(xcloom_sign::der_cms::parse_pkcs12_bundle(&raw, pw.trim()).is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&pw_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // JSON output names the password file but never contains the password or the private key.
    let js = serde_json::to_string(&assets).unwrap();
    assert!(!js.contains(pw.trim()));
    assert!(!js.contains("PRIVATE KEY"));
}

// ---------------------------------------------------------------- 8. secrets

#[test]
fn provisioned_assets_debug_and_json_never_print_the_private_key() {
    let assets = ProvisionedAssets {
        certificate_id: "C".into(),
        team_id: "T".into(),
        cert_der: vec![1, 2, 3],
        key_pem: String::from(
            "-----BEGIN PRIVATE KEY-----\nSECRETMATERIAL\n-----END PRIVATE KEY-----\n",
        )
        .into(),
        cert_path: PathBuf::from("c.cer"),
        key_path: PathBuf::from("c.key.pem"),
        p12_path: PathBuf::from("c.p12"),
        p12_password_path: None,
        profiles_by_bundle_id: Default::default(),
        primary_profile_path: PathBuf::from("p.mobileprovision"),
        cache_hit: false,
        reused_existing_cert: false,
        revoked_certificate_ids: Vec::new(),
        synced_capabilities_by_bundle_id: Default::default(),
        warnings: Vec::new(),
        manual_checklist: Vec::new(),
        dev_discovery: None,
    };
    let dbg = format!("{assets:?}");
    assert!(!dbg.contains("SECRETMATERIAL"), "{dbg}");
    assert!(!serde_json::to_string(&assets)
        .unwrap()
        .contains("SECRETMATERIAL"));
}

#[tokio::test]
async fn api_error_messages_never_contain_the_bearer_jwt_even_if_echoed() {
    let tmp = tempfile::tempdir().unwrap();
    let app = Router::new().route(
        "/v1/apps",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            (
                StatusCode::FORBIDDEN,
                Json(json!({"errors": [{"status": "403", "code": "FORBIDDEN",
                "title": "denied", "detail": format!("bad token {auth}")}]})),
            )
        }),
    );
    let base = spawn(app).await;
    let c = creds(tmp.path());
    let (cl, _) = client(c, &base);
    let err = cl.lookup_app_id("com.example.app").await.unwrap_err();
    let txt = format!("{err:#} {err:?}");
    assert!(txt.contains("403"), "{txt}");
    assert!(!txt.contains("eyJ"), "JWT leaked into error: {txt}");
}

#[tokio::test]
async fn chunk_upload_retries_429_per_chunk_and_errors_never_leak_presigned_query() {
    let tmp = tempfile::tempdir().unwrap();
    let base_cell = Arc::new(Mutex::new(String::new()));
    let part_hits = Arc::new(Mutex::new(Vec::<usize>::new()));
    let app = Router::new()
        .route(
            "/v1/buildUploadFiles",
            post({
                let b = base_cell.clone();
                move |Json(req): Json<Value>| {
                    let base = b.lock().unwrap().clone();
                    let sz = req["data"]["attributes"]["fileSize"].as_u64().unwrap();
                    async move {
                        let half = sz / 2;
                        (StatusCode::CREATED, Json(json!({"data": {"id": "F1", "type": "buildUploadFiles", "attributes": {
                            "uploadOperations": [
                                {"method": "PUT", "url": format!("{base}/part/0?X-Signature=TOPSECRETSIG"), "offset": 0, "length": half},
                                {"method": "PUT", "url": format!("{base}/part/1?X-Signature=TOPSECRETSIG"), "offset": half, "length": sz - half}
                            ]}}})))
                    }
                }
            }),
        )
        .route(
            "/part/{idx}",
            put({
                let h = part_hits.clone();
                move |AxumPath(idx): AxumPath<usize>| {
                    let mut v = h.lock().unwrap();
                    v.push(idx);
                    let tries = v.iter().filter(|i| **i == idx).count();
                    async move {
                        match (idx, tries) {
                            (0, 1) => StatusCode::TOO_MANY_REQUESTS,
                            (0, _) => StatusCode::OK,
                            _ => StatusCode::FORBIDDEN,
                        }
                    }
                }
            }),
        )
        .route(
            "/v1/buildUploadFiles/{id}",
            patch(|AxumPath(id): AxumPath<String>| async move { Json(json!({"data": {"id": id, "type": "buildUploadFiles"}})) }),
        );
    let base = spawn(app).await;
    *base_cell.lock().unwrap() = base.clone();
    let (cl, _) = client(creds(tmp.path()), &base);
    let prep = PreparedBuildUpload {
        app_id: "1".into(),
        build_upload_id: "BU1".into(),
    };
    let err = cl
        .upload_ipa_bytes(&prep, "A.ipa", Bytes::from(vec![7u8; 64]), None, None)
        .await
        .unwrap_err();
    let txt = format!("{err:#} {err:?}");
    assert!(txt.contains("403"), "{txt}");
    assert!(
        !txt.contains("TOPSECRETSIG"),
        "presigned URL query leaked: {txt}"
    );
    let hits = part_hits.lock().unwrap().clone();
    assert_eq!(
        hits.iter().filter(|i| **i == 0).count(),
        2,
        "chunk 0 retried once after 429: {hits:?}"
    );
    assert_eq!(
        hits.iter().filter(|i| **i == 1).count(),
        1,
        "403 is not retried: {hits:?}"
    );
}

#[test]
fn upload_operation_debug_hides_presigned_query_and_header_values() {
    let op = UploadOperation {
        method: "PUT".into(),
        url: "https://upload.example.com/part?X-Amz-Signature=SECRETSIG123".into(),
        length: 1,
        offset: 0,
        request_headers: vec![UploadHeader {
            name: "x-amz-security-token".into(),
            value: "SECRETTOKEN456".into(),
        }],
    };
    let dbg = format!("{op:?}");
    assert!(
        !dbg.contains("SECRETSIG123") && !dbg.contains("SECRETTOKEN456"),
        "{dbg}"
    );
    assert!(dbg.contains("x-amz-security-token"));
}

#[test]
fn build_upload_uti_and_retry_after_parsing_follow_documented_values() {
    assert_eq!(build_upload_uti_for("App.IPA").unwrap(), "com.apple.ipa");
    assert_eq!(build_upload_uti_for("Mac.pkg").unwrap(), "com.apple.pkg");
    assert_eq!(
        build_upload_uti_for("Bundle.zip").unwrap(),
        "com.pkware.zip-archive"
    );
    assert!(build_upload_uti_for("App.app").is_err());
    for uti in ["com.apple.ipa", "com.apple.pkg", "com.pkware.zip-archive"] {
        assert!(crate::contract::BUILD_UPLOAD_UTI.contains(&uti));
    }
    assert!(crate::contract::BUILD_UPLOAD_ASSET_TYPE.contains(&BUILD_UPLOAD_ASSET_TYPE));
    for p in ASC_BUILD_UPLOAD_PLATFORMS {
        assert!(crate::contract::PLATFORM.contains(p));
    }

    let mut hm = reqwest::header::HeaderMap::new();
    hm.insert("retry-after", "12".parse().unwrap());
    assert_eq!(parse_retry_after(&hm), Some(Duration::from_secs(12)));
    hm.insert(
        "retry-after",
        "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
    );
    assert_eq!(
        parse_retry_after(&hm),
        None,
        "a past HTTP-date falls back to backoff instead of a 0 ms retry"
    );
    hm.insert("retry-after", "0".parse().unwrap());
    assert_eq!(parse_retry_after(&hm), None);
    hm.insert("retry-after", "soon".parse().unwrap());
    assert_eq!(parse_retry_after(&hm), None);
}

#[tokio::test]
async fn prepare_build_upload_rejects_undocumented_platform_before_any_request() {
    let tmp = tempfile::tempdir().unwrap();
    // Port 9 (discard) is never contacted: validation fails first.
    let (cl, _) = client(creds(tmp.path()), "http://127.0.0.1:9");
    let err = cl
        .prepare_build_upload("123", "1.0", "1", "iOS")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("IOS, MAC_OS, TV_OS, VISION_OS"),
        "{err}"
    );
}

#[tokio::test]
async fn upload_ipa_file_streams_slices_from_disk_with_streaming_md5() {
    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..300_000usize).map(|i| (i * 31 % 251) as u8).collect();
    let ipa = tmp.path().join("Streamed.ipa");
    fs::write(&ipa, &payload).unwrap();

    let base_cell = Arc::new(Mutex::new(String::new()));
    let parts = Arc::new(Mutex::new(
        std::collections::BTreeMap::<usize, Vec<u8>>::new(),
    ));
    let committed = Arc::new(Mutex::new(String::new()));
    let app = Router::new()
        .route(
            "/v1/buildUploadFiles",
            post({
                let b = base_cell.clone();
                move |Json(req): Json<Value>| {
                    let base = b.lock().unwrap().clone();
                    let sz = req["data"]["attributes"]["fileSize"].as_u64().unwrap();
                    async move {
                        let n = 7u64;
                        let part = sz.div_ceil(n);
                        let ops: Vec<Value> = (0..n)
                            .map(|i| {
                                let off = i * part;
                                json!({"method": "PUT", "url": format!("{base}/p/{i}"), "offset": off,
                                       "length": part.min(sz - off)})
                            })
                            .collect();
                        (StatusCode::CREATED, Json(json!({"data": {"id": "F_STREAM", "type": "buildUploadFiles",
                            "attributes": {"uploadOperations": ops}}})))
                    }
                }
            }),
        )
        .route(
            "/p/{idx}",
            put({
                let p = parts.clone();
                move |AxumPath(idx): AxumPath<usize>, body: Bytes| {
                    p.lock().unwrap().insert(idx, body.to_vec());
                    async { StatusCode::OK }
                }
            }),
        )
        .route(
            "/v1/buildUploadFiles/{id}",
            patch({
                let c = committed.clone();
                move |AxumPath(id): AxumPath<String>, Json(b): Json<Value>| {
                    *c.lock().unwrap() = b["data"]["attributes"]["sourceFileChecksums"]["file"]["hash"]
                        .as_str()
                        .unwrap()
                        .to_string();
                    async move { Json(json!({"data": {"id": id, "type": "buildUploadFiles"}})) }
                }
            }),
        );
    let base = spawn(app).await;
    *base_cell.lock().unwrap() = base.clone();
    let (cl, _) = client(creds(tmp.path()), &base);
    let prep = PreparedBuildUpload {
        app_id: "1".into(),
        build_upload_id: "BU1".into(),
    };
    let receipt = cl.upload_ipa_file(&prep, &ipa, None).await.unwrap();
    assert_eq!(receipt.chunks_uploaded, 7);
    assert_eq!(receipt.bytes_uploaded, payload.len() as u64);
    let reassembled: Vec<u8> = parts.lock().unwrap().values().flatten().copied().collect();
    assert_eq!(reassembled, payload);
    assert_eq!(
        *committed.lock().unwrap(),
        hex::encode(Md5::digest(&payload))
    );
    assert_eq!(
        read_file_range(&ipa, 1000, 10).unwrap().as_ref(),
        &payload[1000..1010]
    );
}

// ---------------------------------------------------------------- 2. dry run

#[tokio::test]
async fn provision_dry_run_lists_every_change_and_performs_no_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let k = CodeSignPrivateKey::generate_p256();
    let expired_der = issued_cert(&k, 0x41, "Apple Development: Old");
    let writes = Arc::new(AtomicUsize::new(0));
    let w = || {
        let w = writes.clone();
        move || {
            w.fetch_add(1, Ordering::SeqCst);
            async { StatusCode::INTERNAL_SERVER_ERROR }
        }
    };
    let app = Router::new()
        .route(
            "/v1/certificates",
            get(move || {
                let d = expired_der.clone();
                async move {
                    Json(json!({"data": [cert_json("C_EXPIRED_DEV", "IOS_DEVELOPMENT", "2021-01-01T00:00:00Z", &d)]}))
                }
            })
            .post(w()),
        )
        .route("/v1/certificates/{id}", delete(w()))
        .route("/v1/devices", get(|| async { Json(json!({"data": []})) }).post(w()))
        .route("/v1/bundleIds", get(|| async { Json(json!({"data": []})) }).post(w()))
        .route("/v1/bundleIdCapabilities", post(w()))
        .route(
            "/v1/profiles",
            get(|| async {
                Json(json!({"data": [{"id": "P_OLD", "type": "profiles", "attributes": {
                    "name": "XCLoom IOS_APP_DEVELOPMENT com.example.dry", "profileType": "IOS_APP_DEVELOPMENT",
                    "profileState": "ACTIVE", "uuid": "u-old"}}]}))
            })
            .post(w()),
        )
        .route("/v1/profiles/{id}", delete(w()));
    let base = spawn(app).await;
    let (cl, _) = client(creds(tmp.path()), &base);

    let mut ent = plist::Dictionary::new();
    ent.insert(
        "aps-environment".into(),
        plist::Value::String("development".into()),
    );
    let mut ents = std::collections::BTreeMap::new();
    ents.insert("com.example.dry".to_string(), ent);
    let cache = tmp.path().join("dry-cache");
    let plan = cl
        .plan_signing_assets(&ProvisionOptions {
            request: ProvisionRequest {
                bundle_ids: vec!["com.example.dry".into()],
                profile_type: AscProfileType::IosAppDevelopment,
                register_devices: vec![("00008130-00AA".into(), "QA Phone".into())],
                cache_dir: Some(cache.clone()),
                ..Default::default()
            },
            revoke_expired: true,
            entitlements_by_bundle_id: ents,
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(
        writes.load(Ordering::SeqCst),
        0,
        "dry run sent a write request"
    );
    assert!(!cache.exists(), "dry run wrote to the cache");
    assert!(!plan.cache_hit);
    assert_eq!(plan.certificate, "new:IOS_DEVELOPMENT");
    let summary: Vec<(String, String, bool)> = plan
        .changes
        .iter()
        .map(|c| (c.action.clone(), c.target.clone(), c.only_if_quota_full))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("create_certificate".into(), "IOS_DEVELOPMENT".into(), false),
            ("revoke_certificate".into(), "C_EXPIRED_DEV".into(), true),
            ("register_device".into(), "00008130-00AA".into(), false),
            ("create_bundle_id".into(), "com.example.dry".into(), false),
            (
                "enable_capability".into(),
                "com.example.dry:PUSH_NOTIFICATIONS".into(),
                false
            ),
            ("delete_profile".into(), "P_OLD".into(), false),
            ("create_profile".into(), "com.example.dry".into(), false),
        ]
    );
}

mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn proptest_redaction_removes_jwt_shaped_tokens_and_is_idempotent(
            pre in "[ -~]{0,40}",
            post in "[ -~]{0,40}",
            a in "[A-Za-z0-9_-]{4,30}",
            b in "[A-Za-z0-9_-]{4,30}",
            c in "[A-Za-z0-9_-]{4,30}",
        ) {
            let jwt = format!("eyJ{a}.{b}.{c}");
            let text = format!("{pre} Bearer {jwt} {post}");
            let once = redact_tokens(&text, &jwt);
            prop_assert!(!once.contains(&jwt));
            prop_assert_eq!(redact_tokens(&once, &jwt), once.clone());
            // Generic JWT shape is redacted even when the exact token is unknown.
            prop_assert!(!redact_tokens(&text, "").contains(&jwt));
        }

        #[test]
        fn proptest_backoff_is_monotonic_and_capped(attempt in 1u32..64, base_ms in 1u64..5_000, cap_s in 1u64..120) {
            let p = RetryPolicy { max_attempts: 5, base_delay: Duration::from_millis(base_ms), max_delay: Duration::from_secs(cap_s) };
            let d1 = backoff_delay(&p, attempt, None);
            let d2 = backoff_delay(&p, attempt + 1, None);
            prop_assert!(d1 <= d2);
            prop_assert!(d2 <= p.max_delay);
            prop_assert!(backoff_delay(&p, attempt, Some(Duration::from_secs(10_000))) <= p.max_delay);
        }

        #[test]
        fn proptest_redact_url_never_keeps_query(path in "[a-z/]{1,20}", q in "[A-Za-z0-9=&]{1,40}") {
            let u = format!("https://h.example.com/{path}?{q}");
            prop_assert_eq!(redact_url(&u), format!("https://h.example.com/{path}?<redacted>"));
        }
    }

    #[test]
    fn redact_url_strips_userinfo_and_query_via_core_redactor() {
        assert_eq!(
            redact_url("https://ci:hunter2@h.example.com/upload/part1?sig=secret#frag"),
            "https://<redacted>@h.example.com/upload/part1?<redacted>"
        );
        assert_eq!(
            redact_url("https://token@h.example.com/upload/part1"),
            "https://<redacted>@h.example.com/upload/part1"
        );
    }
}

use axum::response::IntoResponse;

#[test]
fn inline_asc_private_key_supports_raw_pem_escaped_pem_base64_and_path_fallback() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use std::collections::HashMap;

    let td = tempfile::tempdir().unwrap();
    let key_dir = td.path().join("inline-keys");
    let key = SigningKey::generate();
    let raw_pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let escaped_pem = raw_pem.replace('\n', "\\n");
    let b64_pem = B64_STD.encode(raw_pem.as_bytes());
    let b64_der = B64_STD.encode(key.to_pkcs8_der().unwrap().as_bytes());

    // 1. Raw PEM in ASC_PRIVATE_KEY (no HOME required!)
    let env_raw: HashMap<&str, String> = [
        ("ASC_KEY_ID", "KEYRAW1234".into()),
        ("ASC_ISSUER_ID", "issuer-raw".into()),
        ("ASC_PRIVATE_KEY", raw_pem.clone()),
    ]
    .into_iter()
    .collect();
    let c_raw = AscCredentials::discover_local_with(|k| env_raw.get(k).cloned(), None, &key_dir)
        .expect("raw PEM in ASC_PRIVATE_KEY must succeed without HOME");
    assert_eq!(c_raw.key_id, "KEYRAW1234");
    assert_eq!(c_raw.mint_jwt(120).unwrap().split('.').count(), 3);

    // 2. Literal `\n`-escaped PEM in ASC_PRIVATE_KEY
    let c_esc = AscCredentials::from_inline_key("KEYESC1234", "issuer-esc", &escaped_pem, &key_dir)
        .expect("escaped newline PEM must succeed");
    assert_eq!(c_esc.mint_jwt(120).unwrap().split('.').count(), 3);

    // 3. Base64-encoded PEM in ASC_PRIVATE_KEY
    let env_b64: HashMap<&str, String> = [
        ("ASC_KEY_ID", "KEYB641234".into()),
        ("ASC_ISSUER_ID", "issuer-b64".into()),
        ("ASC_PRIVATE_KEY", b64_pem),
    ]
    .into_iter()
    .collect();
    let c_b64 = AscCredentials::discover_local_with(|k| env_b64.get(k).cloned(), None, &key_dir)
        .expect("base64-encoded PEM in ASC_PRIVATE_KEY must succeed");
    assert_eq!(c_b64.mint_jwt(120).unwrap().split('.').count(), 3);

    // 4. Base64-encoded PKCS#8 DER in ASC_PRIVATE_KEY
    let c_der = AscCredentials::from_inline_key("KEYDER1234", "issuer-der", &b64_der, &key_dir)
        .expect("base64-encoded DER must succeed");
    assert_eq!(c_der.mint_jwt(120).unwrap().split('.').count(), 3);

    // 5. File path fallback in ASC_PRIVATE_KEY & explicit ASC_PRIVATE_KEY_PATH precedence
    let p8_file = td.path().join("AuthKey_PATH1234.p8");
    std::fs::write(&p8_file, raw_pem.as_bytes()).unwrap();
    let env_path_fb: HashMap<&str, String> = [
        ("ASC_KEY_ID", "PATH1234".into()),
        ("ASC_ISSUER_ID", "issuer-path".into()),
        ("ASC_PRIVATE_KEY", p8_file.to_string_lossy().into_owned()),
    ]
    .into_iter()
    .collect();
    let c_fb = AscCredentials::discover_local_with(|k| env_path_fb.get(k).cloned(), None, &key_dir)
        .expect("ASC_PRIVATE_KEY file path fallback must succeed");
    assert_eq!(c_fb.p8_path, p8_file);

    let env_explicit: HashMap<&str, String> = [
        ("ASC_KEY_ID", "PATH1234".into()),
        ("ASC_ISSUER_ID", "issuer-path".into()),
        (
            "ASC_PRIVATE_KEY_PATH",
            p8_file.to_string_lossy().into_owned(),
        ),
        ("ASC_PRIVATE_KEY", "not-valid-key".into()),
    ]
    .into_iter()
    .collect();
    let c_exp =
        AscCredentials::discover_local_with(|k| env_explicit.get(k).cloned(), None, &key_dir)
            .expect("ASC_PRIVATE_KEY_PATH must take precedence");
    assert_eq!(c_exp.p8_path, p8_file);

    // 6. Garbage non-file, non-PEM, non-base64 value must fail cleanly.
    assert!(crate::decode_inline_asc_private_key_pem("not-a-key-or-file").is_err());
    let env_bad: HashMap<&str, String> = [
        ("ASC_KEY_ID", "BAD1234".into()),
        ("ASC_ISSUER_ID", "issuer-bad".into()),
        ("ASC_PRIVATE_KEY", "not-a-key-or-file".into()),
    ]
    .into_iter()
    .collect();
    assert!(
        AscCredentials::discover_local_with(|k| env_bad.get(k).cloned(), None, &key_dir).is_none()
    );
}
