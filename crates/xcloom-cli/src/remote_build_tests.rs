//! The remote build client opens its control-plane connection before the first API call.

use super::*;
use axum::extract::ConnectInfo;
use axum::http::HeaderMap;
use axum::routing::get;
use axum::Router;
use std::net::SocketAddr;
use tokio::sync::mpsc;

#[tokio::test]
async fn warm_up_opens_the_connection_the_first_api_call_reuses() {
    let (tx, mut rx) = mpsc::unbounded_channel::<(String, SocketAddr, bool)>();
    let record = move |path: &'static str| {
        let tx = tx.clone();
        get(
            move |ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap| async move {
                let authed = headers.contains_key(axum::http::header::AUTHORIZATION);
                let _ = tx.send((path.to_string(), peer, authed));
                "ok"
            },
        )
    };
    let app = Router::new()
        .route("/health", record("/health"))
        .route("/v1/ping", record("/v1/ping"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let (client, warm_up) = connect_client(url.clone()).await.unwrap();
    warm_up.await.unwrap();
    let (path, warm_peer, warm_authed) = rx.recv().await.unwrap();
    assert_eq!(path, "/health");
    assert!(!warm_authed, "the warm-up must not send the bearer token");

    let resp = client
        .http()
        .get(format!("{url}/v1/ping"))
        .bearer_auth("tok")
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let (path, api_peer, api_authed) = rx.recv().await.unwrap();
    assert_eq!(path, "/v1/ping");
    assert!(api_authed);
    assert_eq!(
        api_peer, warm_peer,
        "the first API call must reuse the warmed connection"
    );
    srv.abort();
}

#[tokio::test]
async fn warm_up_failure_does_not_fail_the_client() {
    // Nothing listens on this port once the listener is dropped.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let (_client, warm_up) = connect_client(url).await.unwrap();
    warm_up.await.unwrap();
}

#[test]
fn toolchain_drift_warning_emits_only_when_sdk_build_versions_differ() {
    assert_eq!(
        format_toolchain_drift_warning(Some("23C54"), Some("23C54")),
        None
    );
    assert_eq!(format_toolchain_drift_warning(None, Some("23C54")), None);
    assert_eq!(format_toolchain_drift_warning(Some("23C54"), None), None);
    let msg = format_toolchain_drift_warning(Some("23B80"), Some("23C54")).unwrap();
    assert!(msg.contains("23B80") && msg.contains("23C54"), "{msg}");
}
