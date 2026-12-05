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
