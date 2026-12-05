use super::*;
use axum::http::StatusCode as AxStatus;
use axum::routing::post;
use axum::Router;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A server answering `/x` with `statuses` in order (the last one repeats); returns its URL and
/// the hit counter.
async fn scripted(statuses: &'static [u16]) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = Router::new().route(
        "/x",
        post(move || {
            let h = h.clone();
            async move {
                let n = h.fetch_add(1, Ordering::SeqCst);
                let code = statuses[n.min(statuses.len() - 1)];
                (AxStatus::from_u16(code).unwrap(), format!("{{\"n\":{n}}}"))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/x", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, hits)
}

fn fast() -> RetryPolicy {
    RetryPolicy {
        attempts: 5,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(2),
    }
}

async fn call(url: &str, replay: Replay) -> (StatusCode, String) {
    let http = xcloom_core::http_client::loopback_client();
    send_with_retry("POST /x", replay, fast(), || http.post(url))
        .await
        .unwrap()
}

#[tokio::test]
async fn safe_calls_retry_cloudflare_and_server_errors() {
    let (url, hits) = scripted(&[503, 524, 429, 200]).await;
    let (status, body) = call(&url, Replay::Safe).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body("POST /x", &body).unwrap()["n"], 3);
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn creating_calls_retry_only_when_the_origin_never_saw_them() {
    let (url, hits) = scripted(&[522, 200]).await;
    assert_eq!(
        call(&url, Replay::OnlyIfUnprocessed).await.0,
        StatusCode::OK
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 502 / 524 can follow a processed request: returned as is, never repeated.
    for code in [&[502u16][..], &[524u16][..]] {
        let (url, hits) = scripted(code).await;
        let (status, _) = call(&url, Replay::OnlyIfUnprocessed).await;
        assert_eq!(status.as_u16(), code[0]);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn retries_stop_at_the_attempt_limit() {
    let (url, hits) = scripted(&[503]).await;
    assert_eq!(call(&url, Replay::Safe).await.0.as_u16(), 503);
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[test]
fn a_proxy_html_page_is_not_an_empty_success() {
    let err = json_body("POST /v1/builds/manifest", "<html>Bad gateway</html>").unwrap_err();
    assert!(
        err.to_string().contains("expected a JSON response"),
        "{err}"
    );
    assert!(err.to_string().contains("/v1/builds/manifest"), "{err}");
}

#[tokio::test]
async fn capacity_unavailable_503_short_circuits_retry_and_preserves_retry_after_header() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = Router::new().route(
        "/x",
        post(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                (
                    AxStatus::SERVICE_UNAVAILABLE,
                    [(axum::http::header::RETRY_AFTER, "37")],
                    r#"{"code":"build_capacity_unavailable","lane":"macos","degraded_hosts":[]}"#,
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/x", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (status, body) = call(&url, Replay::OnlyIfUnprocessed).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "must not retry capacity 503"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["retry_after_secs"], serde_json::json!(37));
}

#[tokio::test]
async fn idempotency_in_progress_409_retries_on_safe_while_payload_mismatch_fails_fast() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = Router::new()
        .route(
            "/inprog",
            post(move || {
                let h = h.clone();
                async move {
                    let n = h.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        (
                            AxStatus::CONFLICT,
                            r#"{"code":"idempotency_in_progress","error":"still running"}"#,
                        )
                    } else {
                        (AxStatus::OK, r#"{"build_id":"b_ok"}"#)
                    }
                }
            }),
        )
        .route(
            "/mismatch",
            post(|| async {
                (
                    AxStatus::CONFLICT,
                    r#"{"code":"idempotency_key_payload_mismatch","error":"payload differs"}"#,
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let zero_delay = RetryPolicy {
        attempts: 5,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
    };
    let http = xcloom_core::http_client::loopback_client();
    let (st, body) = send_with_retry("POST /inprog", Replay::Safe, zero_delay, || {
        http.post(format!("{base}/inprog"))
    })
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        json_body("POST /inprog", &body).unwrap()["build_id"],
        "b_ok"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    let mismatch_hits = Arc::new(AtomicUsize::new(0));
    let mh = mismatch_hits.clone();
    let (st2, _) = send_with_retry("POST /mismatch", Replay::Safe, zero_delay, || {
        mh.fetch_add(1, Ordering::SeqCst);
        http.post(format!("{base}/mismatch"))
    })
    .await
    .unwrap();
    assert_eq!(st2, StatusCode::CONFLICT);
    assert_eq!(mismatch_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn storage_full_507_and_not_implemented_501_fail_fast_even_on_safe_replay() {
    for codes in [&[501u16][..], &[507u16][..]] {
        let (url, hits) = scripted(codes).await;
        let (st, _) = call(&url, Replay::Safe).await;
        assert_eq!(st.as_u16(), codes[0]);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "HTTP {} must fail fast without retrying",
            codes[0]
        );
    }
}
