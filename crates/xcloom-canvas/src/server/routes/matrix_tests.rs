use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn resolve_matrix_probe_client_probe_token_overrides_env_and_redacts_debug() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let mut captured_headers = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            captured_headers.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let body = br#"{"ok":true,"has_window":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        }
        captured_headers
    });

    let (override_client, fallback_client) = {
        let mut env = xcloom_test_support::EnvGuard::new();
        env.set("XCLOOM_RUNNER_TOKEN", "env-fallback-token-999");

        let req_override: MatrixActRequest = serde_json::from_value(json!({
            "probe_port": port,
            "probe_token": "per-launch-override-secret-42"
        }))
        .expect("deserialize MatrixActRequest with probe_token");
        let dbg = format!("{req_override:?}");
        assert!(
            !dbg.contains("per-launch-override-secret-42"),
            "Debug output must redact probe_token: {dbg}"
        );
        assert!(
            dbg.contains("[REDACTED]"),
            "Debug output should indicate redacted probe_token: {dbg}"
        );

        let c1 = resolve_matrix_probe_client(&req_override, None, None)
            .expect("resolve with explicit probe_token");

        let req_blank: MatrixActRequest = serde_json::from_value(json!({
            "probe_port": port,
            "probe_token": "   \r\n "
        }))
        .expect("deserialize MatrixActRequest with blank probe_token");
        let c2 = resolve_matrix_probe_client(&req_blank, None, None)
            .expect("resolve with blank probe_token falls back to env");
        (c1, c2)
    };

    override_client
        .health()
        .await
        .expect("override client health");
    fallback_client
        .health()
        .await
        .expect("fallback client health");

    let headers = server.await.unwrap();
    assert_eq!(headers.len(), 2);
    assert!(
        headers[0].contains("Authorization: Bearer per-launch-override-secret-42\r\n"),
        "explicit probe_token must override XCLOOM_RUNNER_TOKEN on wire, got:\n{}",
        headers[0]
    );
    assert!(
        headers[0].contains("X-XCLoom-Token: per-launch-override-secret-42\r\n"),
        "explicit probe_token must reach X-XCLoom-Token header, got:\n{}",
        headers[0]
    );
    assert!(
        !headers[0].contains("env-fallback-token-999"),
        "env token must not leak when probe_token is provided, got:\n{}",
        headers[0]
    );
    assert!(
        headers[1].contains("Authorization: Bearer env-fallback-token-999\r\n"),
        "blank probe_token must preserve XCLOOM_RUNNER_TOKEN env fallback, got:\n{}",
        headers[1]
    );
}
