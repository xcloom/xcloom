use super::*;

#[test]
fn default_cloud_api_url_targets_production_and_honors_explicit_override() {
    assert_eq!(DEFAULT_CLOUD_API_URL, "https://cloud.xcloom.dev");
    assert_eq!(
        resolve_login_api_url("http://127.0.0.1:1924/"),
        "http://127.0.0.1:1924"
    );
    assert_eq!(
        resolve_login_api_url("https://self-hosted.example.com/"),
        "https://self-hosted.example.com"
    );
}

#[test]
fn http_client_trusts_the_os_certificate_store() {
    // `tls_built_in_native_certs` exists only when the workspace builds reqwest with
    // `rustls-tls-native-roots`. Without it, a CA that a TLS-inspecting proxy installs in
    // the macOS Keychain or `/etc/ssl/certs` is not trusted and every HTTPS call fails.
    let _native_roots_enabled = Client::builder().no_proxy().tls_built_in_native_certs(true);
    cloud_http_client(Duration::from_secs(1)).expect("default Cloud HTTP client");
}

#[test]
fn build_local_cloud_phases_records_measured_timings_without_metered_or_fabrication() {
    // Missing or empty phase_timings_ms never fabricates phase durations.
    assert!(build_local_cloud_phases(
        &json!({ "status": "succeeded", "total_seconds": 4.2 }),
        true
    )
    .is_empty());
    assert!(build_local_cloud_phases(
        &json!({
            "status": "succeeded",
            "total_seconds": 4.2,
            "phase_timings_ms": {},
            "remote_cas_pull_ms": 0,
            "remote_cas_push_ms": 0
        }),
        true
    )
    .is_empty());

    // Real Direct Engine timings produce ordered phases with `metered` never set to true.
    let build_ok = json!({
        "status": "succeeded",
        "phase_timings_ms": {
            "plan_ms": 124,
            "spm_ms": 50,
            "compile_ms": 1400,
            "assets_ms": 150,
            "link_ms": 300,
            "bundle_sign_ms": 220,
            "dsym_ms": 80
        },
        "remote_cas_pull_ms": 456,
        "remote_cas_push_ms": 189
    });
    let phases_ok = build_local_cloud_phases(&build_ok, true);
    assert_eq!(
        phases_ok,
        vec![
            json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.124, "status": "done" }),
            json!({ "key": "cas_prefetch", "label": "Cache prefetch", "seconds": 0.456, "status": "done" }),
            json!({ "key": "compile", "label": "Compile & link", "seconds": 1.9, "status": "done" }),
            json!({ "key": "export", "label": "Bundle & sign", "seconds": 0.3, "status": "done" }),
            json!({ "key": "cas_push", "label": "Cache push", "seconds": 0.189, "status": "done" }),
        ]
    );
    for p in &phases_ok {
        assert!(
            p.get("metered").is_none(),
            "local builds must never set metered: true: {p}"
        );
    }

    // Failed local build marks compile/export failed while keeping plan/prefetch done,
    // and supports remote_cas_pull_ms nested under phase_timings_ms.
    let build_fail = json!({
        "status": "failed",
        "phase_timings_ms": {
            "plan_ms": 80,
            "remote_cas_pull_ms": 210,
            "compile_ms": 950,
            "bundle_sign_ms": 0,
            "dsym_ms": 0
        }
    });
    let phases_fail = build_local_cloud_phases(&build_fail, false);
    assert_eq!(
        phases_fail,
        vec![
            json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.08, "status": "done" }),
            json!({ "key": "cas_prefetch", "label": "Cache prefetch", "seconds": 0.21, "status": "done" }),
            json!({ "key": "compile", "label": "Compile & link", "seconds": 0.95, "status": "failed" }),
        ]
    );

    // Additive Direct Engine fields (`pipeline_ms`, `receipt_ms`, `scripts_ms`, `finalize_ms`)
    // roll into their parent Cloud phases without creating unknown keys.
    let build_extended = json!({
        "status": "succeeded",
        "phase_timings_ms": {
            "plan_ms": 200,
            "pipeline_ms": 15,
            "receipt_ms": 435,
            "spm_ms": 300,
            "scripts_ms": 1050,
            "compile_ms": 800,
            "assets_ms": 50,
            "link_ms": 500,
            "bundle_sign_ms": 120,
            "dsym_ms": 0,
            "finalize_ms": 30,
            "unattributed_ms": 10
        }
    });
    let phases_ext = build_local_cloud_phases(&build_extended, true);
    assert_eq!(
        phases_ext,
        vec![
            json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.65, "status": "done" }),
            json!({ "key": "compile", "label": "Compile & link", "seconds": 2.7, "status": "done" }),
            json!({ "key": "export", "label": "Bundle & sign", "seconds": 0.15, "status": "done" }),
        ]
    );

    // Overlapped background CAS push reports only its non-overlapped wait tail in `cas_push`
    // so phase durations stay additive and never exceed total build wall time.
    let build_overlapped_partial = json!({
        "status": "succeeded",
        "total_seconds": 1.64,
        "phase_timings_ms": {
            "plan_ms": 100,
            "pipeline_ms": 75,
            "receipt_ms": 5,
            "spm_ms": 200,
            "scripts_ms": 100,
            "compile_ms": 400,
            "assets_ms": 50,
            "link_ms": 100,
            "bundle_sign_ms": 40,
            "dsym_ms": 0,
            "finalize_ms": 5,
            "unattributed_ms": 15
        },
        "remote_cas_push_ms": 500,
        "remote_cas_push_wait_ms": 50
    });
    let phases_partial = build_local_cloud_phases(&build_overlapped_partial, true);
    assert_eq!(
        phases_partial,
        vec![
            json!({ "key": "plan", "label": "Plan build graph", "seconds": 0.18, "status": "done" }),
            json!({ "key": "compile", "label": "Compile & link", "seconds": 0.85, "status": "done" }),
            json!({ "key": "export", "label": "Bundle & sign", "seconds": 0.045, "status": "done" }),
            json!({ "key": "cas_push", "label": "Cache push", "seconds": 0.05, "status": "done" }),
        ]
    );
    let sum_partial: f64 = phases_partial
        .iter()
        .map(|p| p["seconds"].as_f64().unwrap())
        .sum();
    assert!(sum_partial <= 1.64, "sum={sum_partial}");

    // When background push finished completely during archive/export (`remote_cas_push_wait_ms = 0`),
    // `cas_push` is omitted rather than falling back to the overlapped `remote_cas_push_ms`.
    let mut build_overlapped_zero = build_overlapped_partial.clone();
    build_overlapped_zero["remote_cas_push_wait_ms"] = json!(0);
    let phases_zero = build_local_cloud_phases(&build_overlapped_zero, true);
    assert!(
        !phases_zero.iter().any(|p| p["key"] == json!("cas_push")),
        "fully overlapped push must not emit duplicate cas_push phase: {phases_zero:?}"
    );
}

#[tokio::test]
async fn report_local_build_to_cloud_forwards_measured_phases_and_cas_timings() {
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured.clone();
    let router = Router::new().route(
        "/v1/builds/record",
        post(move |Json(body): Json<Value>| {
            let cap = cap_clone.clone();
            async move {
                cap.lock().unwrap().push(body);
                Json(json!({ "build_id": "b_local_rec_1" }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let td = tempfile::tempdir().unwrap();
    let build_out = json!({
        "status": "succeeded",
        "engine": "direct",
        "scheme": "DemoApp",
        "total_seconds": 2.6,
        "cache_hits": 10,
        "cache_misses": 2,
        "remote_cas_pulled": 10,
        "remote_cas_pushed": 2,
        "remote_cas_pull_ms": 340,
        "remote_cas_push_ms": 120,
        "phase_timings_ms": {
            "plan_ms": 90,
            "compile_ms": 1500,
            "link_ms": 200,
            "bundle_sign_ms": 250
        }
    });
    let res = report_local_build_to_cloud(&base, "tok_test", td.path(), &build_out, "build")
        .await
        .unwrap();
    assert_eq!(res["cloud_build_id"], json!("b_local_rec_1"));

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let extra = &reqs[0]["extra"];
    assert_eq!(extra["direct_cas_pull_ms"], json!(340));
    assert_eq!(extra["direct_cas_push_ms"], json!(120));
    let phases = extra["phases"].as_array().expect("expected extra.phases");
    assert_eq!(phases.len(), 5);
    assert_eq!(phases[0]["key"], json!("plan"));
    assert_eq!(phases[1]["key"], json!("cas_prefetch"));
    assert_eq!(phases[2]["key"], json!("compile"));
    assert_eq!(phases[2]["seconds"], json!(1.7));
    assert!(phases[2].get("metered").is_none());
    assert_eq!(phases[3]["key"], json!("export"));
    assert_eq!(phases[4]["key"], json!("cas_push"));

    srv.abort();
}

#[test]
fn cloud_login_sync_and_logout_clear_stale_ssh_admin_token_and_slots() {
    use std::collections::BTreeMap;

    let mut cfg = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        ssh_host: "mac-studio".into(),
        token: "old_tok".into(),
        admin_token: "old_adm".into(),
        slots: BTreeMap::from([("team".into(), "slot_tok".into())]),
        ..Default::default()
    };
    sync_legacy_client_config_for_cloud_login(&mut cfg, "https://cloud.xcloom.dev/", "cloud_tok_1");
    assert_eq!(cfg.url, "https://cloud.xcloom.dev");
    assert_eq!(cfg.token, "cloud_tok_1");
    assert!(cfg.ssh_host.is_empty());
    assert!(cfg.admin_token.is_empty());
    assert!(cfg.slots.is_empty());

    // Same-server device login preserves admin_token and slots.
    cfg.admin_token = "cloud_adm".into();
    cfg.slots.insert("ios".into(), "ios_tok".into());
    sync_legacy_client_config_for_cloud_login(&mut cfg, "https://cloud.xcloom.dev", "cloud_tok_2");
    assert_eq!(cfg.token, "cloud_tok_2");
    assert_eq!(cfg.admin_token, "cloud_adm");
    assert_eq!(cfg.slots.get("ios").map(String::as_str), Some("ios_tok"));

    // Logout clears token, admin_token, and all slot tokens.
    assert!(clear_legacy_client_credentials(&mut cfg));
    assert!(cfg.token.is_empty());
    assert!(cfg.admin_token.is_empty());
    assert!(cfg.slots.is_empty());
    assert!(!clear_legacy_client_credentials(&mut cfg));
}

#[tokio::test]
async fn upload_build_test_summary_puts_expected_payload_to_summary_endpoint() {
    use axum::extract::Path as AxumPath;
    use axum::routing::put;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    let captured: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured.clone();
    let router = Router::new().route(
        "/v1/builds/{build_id}/summary",
        put(
            move |AxumPath(bid): AxumPath<String>, Json(body): Json<Value>| {
                let cap = cap_clone.clone();
                async move {
                    cap.lock().unwrap().push((bid.clone(), body));
                    Json(json!({ "ok": true, "build_id": bid }))
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut rep = crate::devux::parse_test_output(
        "direct",
        false,
        "Test Case '-[AuthTests testOk]' passed (0.010 seconds).\nTest Case '-[AuthTests testBad]' failed (0.020 seconds).\n",
        1.25,
        Vec::new(),
        None,
    );
    rep.skipped = 1;
    rep.executed = 3;
    let out = upload_build_test_summary_to(&base, "tok_test", "b_test_42", &rep)
        .await
        .unwrap();
    assert_eq!(out["ok"], json!(true));
    assert_eq!(out["build_id"], json!("b_test_42"));

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].0, "b_test_42");
    let ts = &reqs[0].1["test_summary"];
    assert_eq!(ts["total"], json!(3));
    assert_eq!(ts["passed"], json!(1));
    assert_eq!(ts["failed"], json!(1));
    assert_eq!(ts["skipped"], json!(1));
    assert_eq!(ts["duration_ms"], json!(1250));
    assert_eq!(ts["failed_tests"].as_array().unwrap().len(), 1);

    srv.abort();
}
