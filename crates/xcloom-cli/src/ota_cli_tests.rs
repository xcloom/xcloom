//! OTA options shared by the CLI and MCP, and streamed relay uploads.

use super::*;
use axum::extract::Request as AxumRequest;
use axum::routing::put;

#[test]
fn mcp_ota_arguments_deserialize_into_the_cli_options_struct() {
    let o: OtaOptions = serde_json::from_value(json!({
        "target": "/tmp/App.ipa",
        "side_by_side": true,
        "badge": false,
        "tunnel": true,
        "port": 8443,
        "p12": "/tmp/dev.p12",
        "p12_password_env": "MY_P12_PW",
        "chain": "/tmp/chain.pem",
        "extension_profiles": "/tmp/ext.mobileprovision",
        "url_scheme_include": ["myapp", ""],
        "cert": "",
    }))
    .unwrap();
    let o = o.without_empty_values();
    assert_eq!(o.target, PathBuf::from("/tmp/App.ipa"));
    assert_eq!(o.badge.as_deref(), Some("false"));
    assert_eq!(o.tunnel, "cloudflare");
    assert_eq!(o.port, 8443);
    // Configurable over MCP now (previously hard-coded / dropped).
    assert_eq!(o.p12_password_env, "MY_P12_PW");
    assert_eq!(o.chain, Some(PathBuf::from("/tmp/chain.pem")));
    assert_eq!(
        o.extension_profile,
        vec![PathBuf::from("/tmp/ext.mobileprovision")]
    );
    assert_eq!(o.url_scheme_include, vec!["myapp".to_string()]);
    assert_eq!(o.cert, None);
    // Defaults match the CLI flags.
    let d: OtaOptions = serde_json::from_value(json!({ "target": "x.ipa" })).unwrap();
    assert_eq!(
        (
            d.bundle_id_suffix.as_str(),
            d.tunnel.as_str(),
            d.entitlements.as_str()
        ),
        (".dev", "local", "verify")
    );
    assert_eq!(d.p12_password_env, "XCLOOM_P12_PASSWORD");
    assert!(!d.once);
}

#[tokio::test]
async fn mcp_ota_rejects_out_of_range_ports_instead_of_truncating() {
    let err = run_mcp_ota(&json!({ "target": "/tmp/App.ipa", "port": 70000 }))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("u16"), "{err:#}");
    let err = run_mcp_ota(&json!({ "action": "stop", "port": 65536 }))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("u16"), "{err:#}");
    let err = run_mcp_ota(&json!({ "action": "publish" }))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("unknown variant"), "{err:#}");
    let err = run_mcp_ota(&json!({})).await.unwrap_err();
    assert!(format!("{err:#}").contains("requires `target`"), "{err:#}");
}

#[test]
fn upload_timeout_grows_with_the_file_and_is_capped() {
    assert_eq!(upload_timeout_for(0), Duration::from_secs(60));
    // A 512 MiB IPA gets well over the old fixed 300 s.
    assert!(upload_timeout_for(512 * 1024 * 1024) > Duration::from_secs(30 * 60));
    assert_eq!(
        upload_timeout_for(u64::MAX),
        Duration::from_secs(2 * 60 * 60)
    );
}

#[tokio::test]
async fn relay_uploads_stream_the_file_with_a_content_length() {
    let td = tempfile::tempdir().unwrap();
    let file = td.path().join("app.ipa");
    let payload: Vec<u8> = (0..(600 * 1024u32)).map(|i| (i % 251) as u8).collect();
    fs::write(&file, &payload).unwrap();

    type Received = Option<(Option<String>, Vec<u8>)>;
    let seen: Arc<Mutex<Received>> = Arc::default();
    let seen_w = seen.clone();
    let app = axum::Router::new().route(
        "/up",
        put(move |req: AxumRequest| {
            let seen_w = seen_w.clone();
            async move {
                let len = req
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let body = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                    .await
                    .unwrap();
                *seen_w.lock().unwrap() = Some((len, body.to_vec()));
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let resp = put_file_streaming(
        &format!("http://127.0.0.1:{port}/up"),
        &file,
        "application/octet-stream",
        Some("tok"),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (len, body) = seen.lock().unwrap().take().unwrap();
    assert_eq!(len.as_deref(), Some(payload.len().to_string().as_str()));
    assert_eq!(body, payload);
    srv.abort();
}

/// On the end of MCP input every `ota` and `tunnel` service gets its stop signal and is awaited;
/// one that ignores it is counted as not stopped once the budget runs out, and other kinds are
/// left alone.
#[tokio::test]
async fn mcp_exit_stops_every_ota_and_tunnel_service() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let stopped = std::sync::Arc::new(AtomicUsize::new(0));
    for (kind, id) in [("ota", "exit-ota-1"), ("tunnel", "exit-tunnel-1")] {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let seen = stopped.clone();
        register_mcp_active_service(McpActiveService {
            kind,
            id: id.into(),
            local_port: 0,
            stop_tx: Some(tx),
            task: tokio::spawn(async move {
                let _ = rx.await;
                seen.fetch_add(1, Ordering::SeqCst);
            }),
        });
    }
    // Ignores its stop signal.
    let (tx, _keep_rx) = tokio::sync::oneshot::channel::<()>();
    register_mcp_active_service(McpActiveService {
        kind: "ota",
        id: "exit-stubborn".into(),
        local_port: 0,
        stop_tx: Some(tx),
        task: tokio::spawn(std::future::pending::<()>()),
    });
    // Other tests share the registry, so this one stops only its own services; the production
    // call picks every `ota` and `tunnel` service the same way.
    let unstopped = stop_mcp_services_matching(std::time::Duration::from_millis(200), |s| {
        matches!(s.kind, "ota" | "tunnel") && s.id.starts_with("exit-")
    })
    .await;
    assert_eq!(stopped.load(Ordering::SeqCst), 2);
    assert_eq!(unstopped, 1);
    let left = mcp_active_services()
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.id.starts_with("exit-"))
        .count();
    assert_eq!(left, 0, "every stopped service leaves the registry");
}

type RecordedPartRequest = (u64, Option<String>, Option<String>, Option<String>, usize);

#[derive(Default)]
struct MockMultipartRelayState {
    init_calls: usize,
    init_auth: Option<String>,
    init_body: Option<Value>,
    part_requests: Vec<RecordedPartRequest>,
    parts: BTreeMap<u64, (String, Vec<u8>)>,
    completed_bytes: Option<Vec<u8>>,
    aborted_ids: Vec<(String, Option<String>)>,
    single_put_bytes: Option<Vec<u8>>,
    init_override_status: Option<StatusCode>,
    fail_part_number: Option<u64>,
    on_part_stored: Option<Arc<dyn Fn(u64) + Send + Sync>>,
}

fn build_mock_multipart_relay(state: Arc<Mutex<MockMultipartRelayState>>) -> axum::Router {
    use axum::extract::{Path as AxumPath, State as AxumState};
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::{delete, post};
    use axum::Json;

    const MOCK_UPLOAD_ID: &str = "mpu_test_upload_0123456789abcdef";
    const MOCK_UPLOAD_TOKEN: &str = "mpt_secret_upload_token_do_not_leak_987654";

    axum::Router::new()
        .route(
            "/v1/ota/bundles/{cap}/app.ipa/multipart",
            post(
                |AxumState(st): AxumState<Arc<Mutex<MockMultipartRelayState>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.init_calls += 1;
                    g.init_auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    g.init_body = Some(body.clone());
                    if let Some(code) = g.init_override_status {
                        return (code, Json(json!({ "detail": "not supported" }))).into_response();
                    }
                    let total = body["total_bytes"].as_u64().unwrap();
                    let part_size = body["part_size"].as_u64().unwrap();
                    let part_count = total.div_ceil(part_size);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "upload_id": MOCK_UPLOAD_ID,
                            "upload_token": MOCK_UPLOAD_TOKEN,
                            "part_size": part_size,
                            "part_count": part_count,
                            "expires_at": 1_800_000_000u64,
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/ota/bundles/{cap}/app.ipa/multipart/{upload_id}/parts/{part_num}",
            put(
                |AxumState(st): AxumState<Arc<Mutex<MockMultipartRelayState>>>,
                 AxumPath((cap, _upload_id, part_num)): AxumPath<(String, String, u64)>,
                 req: AxumRequest| async move {
                    let headers = req.headers().clone();
                    let upload_tok = headers
                        .get("x-xcloom-upload-token")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    let cl = headers
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    let body = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                        .await
                        .unwrap();
                    let mut g = st.lock().unwrap();
                    g.part_requests
                        .push((part_num, upload_tok.clone(), auth, cl, body.len()));
                    if g.fail_part_number == Some(part_num) {
                        // Echo both tokens in the error body to verify CLI redaction!
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!(
                                "failed part {part_num} for cap={cap} tok={}",
                                upload_tok.as_deref().unwrap_or("")
                            ),
                        )
                            .into_response();
                    }
                    let etag = format!("\"etag-part-{part_num}-{}\"", body.len());
                    g.parts.insert(part_num, (etag.clone(), body.to_vec()));
                    let hook = g.on_part_stored.clone();
                    drop(g);
                    if let Some(cb) = hook {
                        cb(part_num);
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "part_number": part_num,
                            "etag": etag,
                            "bytes": body.len(),
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/ota/bundles/{cap}/app.ipa/multipart/{upload_id}/complete",
            post(
                |AxumState(st): AxumState<Arc<Mutex<MockMultipartRelayState>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let tok = headers
                        .get("x-xcloom-upload-token")
                        .and_then(|v| v.to_str().ok());
                    if tok != Some(MOCK_UPLOAD_TOKEN) {
                        return (StatusCode::FORBIDDEN, "bad upload token").into_response();
                    }
                    let mut g = st.lock().unwrap();
                    let mut assembled = Vec::new();
                    for item in body["parts"].as_array().unwrap() {
                        let pn = item["part_number"].as_u64().unwrap();
                        let etag = item["etag"].as_str().unwrap();
                        let (stored_etag, bytes) = g.parts.get(&pn).unwrap();
                        assert_eq!(stored_etag, etag);
                        assembled.extend_from_slice(bytes);
                    }
                    g.completed_bytes = Some(assembled);
                    (StatusCode::OK, Json(json!({ "ok": true, "asset": "app.ipa" })))
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/ota/bundles/{cap}/app.ipa/multipart/{upload_id}",
            delete(
                |AxumState(st): AxumState<Arc<Mutex<MockMultipartRelayState>>>,
                 AxumPath((_cap, upload_id)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    let tok = headers
                        .get("x-xcloom-upload-token")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    st.lock().unwrap().aborted_ids.push((upload_id, tok));
                    (StatusCode::OK, Json(json!({ "ok": true, "aborted": true }))).into_response()
                },
            ),
        )
        .route(
            "/v1/ota/bundles/{cap}/{asset}",
            put(
                |AxumState(st): AxumState<Arc<Mutex<MockMultipartRelayState>>>,
                 body: Bytes| async move {
                    st.lock().unwrap().single_put_bytes = Some(body.to_vec());
                    StatusCode::OK
                },
            ),
        )
        .with_state(state)
}

#[tokio::test]
async fn multipart_ota_upload_drives_init_parts_complete_and_reassembles_exact_bytes() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("big.ipa");
    // 256 KiB + 256 KiB + 111 KiB = 623 KiB across 3 parts
    let payload: Vec<u8> = (0..(623 * 1024u32))
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    fs::write(&ipa, &payload).unwrap();

    let state = Arc::new(Mutex::new(MockMultipartRelayState::default()));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = build_mock_multipart_relay(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    upload_ota_ipa_to_relay_with_limits(
        &origin,
        "ota_cap_multipart_happy_01",
        Some("xcloom_tok_test_bearer"),
        &ipa,
        Some(3600),
        256 * 1024,
        256 * 1024,
    )
    .await
    .unwrap();
    srv.abort();

    let g = state.lock().unwrap();
    assert_eq!(g.init_calls, 1);
    assert_eq!(
        g.init_auth.as_deref(),
        Some("Bearer xcloom_tok_test_bearer")
    );
    assert_eq!(g.init_body.as_ref().unwrap()["total_bytes"], payload.len());
    assert_eq!(g.init_body.as_ref().unwrap()["part_size"], 256 * 1024);
    assert_eq!(g.init_body.as_ref().unwrap()["ttl"], 3600);
    assert_eq!(g.part_requests.len(), 3);
    assert_eq!(g.part_requests[0].0, 1);
    assert_eq!(
        g.part_requests[0].2, None,
        "parts must not resend Bearer auth"
    );
    assert_eq!(
        g.part_requests[0].3.as_deref(),
        Some((256 * 1024usize).to_string().as_str())
    );
    assert_eq!(g.part_requests[2].0, 3);
    assert_eq!(
        g.part_requests[2].3.as_deref(),
        Some((111 * 1024usize).to_string().as_str())
    );
    assert_eq!(g.completed_bytes.as_deref(), Some(payload.as_slice()));
    assert!(g.aborted_ids.is_empty());
    assert!(g.single_put_bytes.is_none());
}

#[tokio::test]
async fn multipart_ota_upload_aborts_on_part_failure_and_redacts_secrets() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("fail.ipa");
    let payload = vec![0x42u8; 300 * 1024];
    fs::write(&ipa, &payload).unwrap();

    let cap = "ota_secret_cap_must_not_leak_4242";
    let state = Arc::new(Mutex::new(MockMultipartRelayState {
        fail_part_number: Some(2),
        ..Default::default()
    }));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = build_mock_multipart_relay(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let err = upload_ota_ipa_to_relay_with_limits(
        &origin,
        cap,
        Some("xcloom_tok_test"),
        &ipa,
        None,
        128 * 1024,
        128 * 1024,
    )
    .await
    .unwrap_err();
    srv.abort();

    let msg = format!("{err:#}");
    assert!(!msg.contains(cap), "cap_token leaked in error: {msg}");
    assert!(
        !msg.contains("mpt_secret_upload_token_do_not_leak_987654"),
        "upload_token leaked in error: {msg}"
    );
    assert!(msg.contains("<capability>"), "{msg}");
    assert!(msg.contains("<upload-token>"), "{msg}");
    let status = err
        .chain()
        .find_map(|c| c.downcast_ref::<xcloom_core::edge_tunnel::RelayHttpStatus>())
        .expect("expected RelayHttpStatus in error chain");
    assert_eq!(status.status, 500);

    let g = state.lock().unwrap();
    assert_eq!(
        g.aborted_ids.len(),
        1,
        "failed part must trigger DELETE abort"
    );
    assert_eq!(g.aborted_ids[0].0, "mpu_test_upload_0123456789abcdef");
    assert_eq!(
        g.aborted_ids[0].1.as_deref(),
        Some("mpt_secret_upload_token_do_not_leak_987654")
    );
}

#[tokio::test]
async fn multipart_ota_upload_falls_back_to_single_put_on_404_and_405() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("legacy.ipa");
    let payload: Vec<u8> = (0..(200 * 1024u32)).map(|i| (i % 239) as u8).collect();
    fs::write(&ipa, &payload).unwrap();

    for status in [StatusCode::NOT_FOUND, StatusCode::METHOD_NOT_ALLOWED] {
        let state = Arc::new(Mutex::new(MockMultipartRelayState {
            init_override_status: Some(status),
            ..Default::default()
        }));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = build_mock_multipart_relay(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        upload_ota_ipa_to_relay_with_limits(
            &origin,
            "ota_cap_fallback_001",
            Some("tok"),
            &ipa,
            Some(900),
            64 * 1024,
            64 * 1024,
        )
        .await
        .unwrap();
        srv.abort();

        let g = state.lock().unwrap();
        assert_eq!(g.init_calls, 1);
        assert_eq!(g.single_put_bytes.as_deref(), Some(payload.as_slice()));
        assert!(g.completed_bytes.is_none());
    }
}

#[tokio::test]
async fn ota_upload_at_or_below_threshold_uses_single_put_directly() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("small.ipa");
    let payload = vec![0x7au8; 64 * 1024];
    fs::write(&ipa, &payload).unwrap();

    let state = Arc::new(Mutex::new(MockMultipartRelayState::default()));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = build_mock_multipart_relay(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    upload_ota_ipa_to_relay_with_limits(
        &origin,
        "ota_cap_single_direct_01",
        Some("tok"),
        &ipa,
        None,
        64 * 1024,
        64 * 1024,
    )
    .await
    .unwrap();
    srv.abort();

    let g = state.lock().unwrap();
    assert_eq!(
        g.init_calls, 0,
        "file_len <= threshold must skip /multipart"
    );
    assert_eq!(g.single_put_bytes.as_deref(), Some(payload.as_slice()));
}

#[tokio::test]
async fn proxy_html_413_error_is_summarized_cleanly_without_raw_html() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("huge.ipa");
    fs::write(&ipa, b"PK\x03\x04dummy").unwrap();

    let app = axum::Router::new().route(
        "/v1/ota/bundles/{cap}/{asset}",
        put(|| async {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                "<html><head><title>413 Request Entity Too Large</title></head><body><center><h1>413 Request Entity Too Large</h1></center><hr><center>cloudflare</center></body></html>",
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let err = upload_ota_ipa_to_relay_with_limits(
        &origin,
        "ota_cap_html_413_test",
        Some("tok"),
        &ipa,
        None,
        OTA_MULTIPART_THRESHOLD_BYTES,
        OTA_MULTIPART_PART_BYTES,
    )
    .await
    .unwrap_err();
    srv.abort();

    let msg = format!("{err:#}");
    assert!(!msg.contains("<html"), "raw HTML must not appear: {msg}");
    assert!(
        !msg.contains("<h1>"),
        "raw HTML tags must not appear: {msg}"
    );
    assert!(msg.contains("413 Request Entity Too Large"), "{msg}");
    assert!(msg.contains("multipart"), "{msg}");
    let status = err
        .chain()
        .find_map(|c| c.downcast_ref::<xcloom_core::edge_tunnel::RelayHttpStatus>())
        .expect("expected RelayHttpStatus");
    assert_eq!(status.status, 413);
}

#[tokio::test]
async fn preview_bundle_upload_preserves_relay_http_status_and_redacts_cap_token() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("app.ipa");
    fs::write(&ipa, b"PK\x03\x04small").unwrap();

    let cap = "prv_secret_cap_preserve_status_999";
    let app = axum::Router::new().route(
        "/v1/ota/bundles/{cap}/{asset}",
        put(
            |axum::extract::Path((c, _a)): axum::extract::Path<(String, String)>| async move {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("{{\"detail\":\"bundle {c} exceeds plan limit\"}}"),
                )
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let err = crate::preview_cli::publish_preview_bundle_to_relay(
        &origin,
        cap,
        "xcloom_tok_test",
        &ipa,
        b"<plist/>",
        3600,
        None,
    )
    .await
    .unwrap_err();
    srv.abort();

    let msg = format!("{err:#}");
    assert!(msg.contains("XCLOOM-PREVIEW-RELAY-UNAVAILABLE"), "{msg}");
    assert!(!msg.contains(cap), "cap token leaked: {msg}");
    let status = err
        .chain()
        .find_map(|c| c.downcast_ref::<xcloom_core::edge_tunnel::RelayHttpStatus>())
        .expect("RelayHttpStatus must remain in error chain for --tunnel auto fallback");
    assert_eq!(status.status, 413);
}

#[tokio::test]
async fn multipart_ota_upload_detects_mid_upload_size_change_and_aborts() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("shrinking.ipa");
    let payload = vec![0x55u8; 300 * 1024];
    fs::write(&ipa, &payload).unwrap();

    let ipa_for_hook = ipa.clone();
    let state = Arc::new(Mutex::new(MockMultipartRelayState {
        on_part_stored: Some(Arc::new(move |part_num| {
            if part_num == 1 {
                // Truncate the open inode in-place before part 2 starts.
                fs::OpenOptions::new()
                    .write(true)
                    .open(&ipa_for_hook)
                    .unwrap()
                    .set_len(64 * 1024)
                    .unwrap();
            }
        })),
        ..Default::default()
    }));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = build_mock_multipart_relay(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let err = upload_ota_ipa_to_relay_with_limits(
        &origin,
        "ota_cap_truncate_test_001",
        Some("xcloom_tok_test"),
        &ipa,
        None,
        128 * 1024,
        128 * 1024,
    )
    .await
    .unwrap_err();
    srv.abort();

    let msg = format!("{err:#}");
    assert!(
        msg.contains("size changed mid-upload"),
        "expected mid-upload size change error, got: {msg}"
    );
    let g = state.lock().unwrap();
    assert_eq!(
        g.part_requests.len(),
        1,
        "part 2 must fail before HTTP send"
    );
    assert_eq!(
        g.aborted_ids.len(),
        1,
        "mid-upload file truncation must trigger best-effort DELETE abort"
    );
}

#[tokio::test]
async fn multipart_ota_upload_survives_atomic_rename_by_reading_original_inode() {
    let td = tempfile::tempdir().unwrap();
    let ipa = td.path().join("atomic.ipa");
    let original: Vec<u8> = (0..(300 * 1024u32))
        .map(|i| ((i.wrapping_mul(13) + 7) & 0xff) as u8)
        .collect();
    fs::write(&ipa, &original).unwrap();

    let ipa_for_hook = ipa.clone();
    let replacement = td.path().join("replacement.ipa");
    let state = Arc::new(Mutex::new(MockMultipartRelayState {
        on_part_stored: Some(Arc::new(move |part_num| {
            if part_num == 1 {
                // Atomically replace the path with a completely different file and size.
                fs::write(&replacement, vec![0xffu8; 400 * 1024]).unwrap();
                fs::rename(&replacement, &ipa_for_hook).unwrap();
            }
        })),
        ..Default::default()
    }));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = build_mock_multipart_relay(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    upload_ota_ipa_to_relay_with_limits(
        &origin,
        "ota_cap_atomic_rename_001",
        Some("xcloom_tok_test"),
        &ipa,
        None,
        128 * 1024,
        128 * 1024,
    )
    .await
    .unwrap();
    srv.abort();

    let g = state.lock().unwrap();
    assert_eq!(g.part_requests.len(), 3);
    assert_eq!(
        g.completed_bytes.as_deref(),
        Some(original.as_slice()),
        "all parts must stream from the original open inode, never mixing the renamed file"
    );
    assert!(g.aborted_ids.is_empty());
}
