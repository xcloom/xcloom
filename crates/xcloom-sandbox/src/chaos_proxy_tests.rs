use super::*;
use axum::routing::get;
use proptest::prelude::*;
use std::sync::atomic::AtomicUsize;
use tokio::sync::oneshot;

struct LocalUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl LocalUpstream {
    async fn start(payload: Vec<u8>, sse_chunks: Vec<String>) -> Self {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_payload = Arc::clone(&hits);
        let hits_sse = Arc::clone(&hits);
        let hits_health = Arc::clone(&hits);
        let payload_arc = Arc::new(payload);
        let sse_arc = Arc::new(sse_chunks);

        let app = Router::new()
            .route(
                "/api/data",
                get(move || {
                    let hits = Arc::clone(&hits_payload);
                    let data = Arc::clone(&payload_arc);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, (*data).clone())
                    }
                }),
            )
            .route(
                "/health",
                get(move || {
                    let hits = Arc::clone(&hits_health);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, "ok")
                    }
                }),
            )
            .route(
                "/events",
                get(move || {
                    let hits = Arc::clone(&hits_sse);
                    let chunks = Arc::clone(&sse_arc);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let items: Vec<Result<Bytes, io::Error>> =
                            chunks.iter().map(|c| Ok(Bytes::from(c.clone()))).collect();
                        let body = Body::from_stream(stream::iter(items));
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .header("cache-control", "no-cache")
                            .body(body)
                            .unwrap()
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        Self {
            addr,
            hits,
            shutdown_tx: Some(tx),
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for LocalUpstream {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn loopback_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(xcloom_core::http_client::loopback_client)
        .clone()
}

#[tokio::test]
async fn clean_blackhole_http_fault_and_recovery_lifecycle() {
    let payload = b"hello-from-upstream-payload".to_vec();
    let sse_chunks = vec![
        "data: event-1\n\n".to_string(),
        "data: event-2\n\n".to_string(),
        "data: event-3\n\n".to_string(),
    ];
    let upstream = LocalUpstream::start(payload.clone(), sse_chunks.clone()).await;
    let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::Clean)
        .await
        .unwrap();
    let client = loopback_client();

    // 1. Clean HTTP + SSE passthrough
    let r1 = client
        .get(format!("{}/api/data", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.bytes().await.unwrap().as_ref(), payload.as_slice());

    let r_sse = client
        .get(format!("{}/events", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sse.status(), StatusCode::OK);
    assert_eq!(r_sse.text().await.unwrap(), sse_chunks.concat());
    let hits_before_fault = upstream.hits();
    assert_eq!(hits_before_fault, 2);

    // 2. BlackholeReset aborts TCP connection without HTTP response and never contacts upstream
    proxy.set_profile(NetworkProfile::BlackholeReset);
    let r_bh = client
        .get(format!("{}/api/data", proxy.base_url()))
        .send()
        .await;
    assert!(
        r_bh.is_err(),
        "BlackholeReset must abort TCP connection instead of returning HTTP 503"
    );
    assert_eq!(upstream.hits(), hits_before_fault);

    // 3. HttpFault matches only path_prefix, allowing /health to pass through
    proxy.set_profile(NetworkProfile::HttpFault {
        path_prefix: "/api/".to_string(),
        status_code: 502,
        body: b"upstream-fault-injected".to_vec(),
    });
    let r_fault = client
        .get(format!("{}/api/data", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fault.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        r_fault.bytes().await.unwrap().as_ref(),
        b"upstream-fault-injected"
    );
    assert_eq!(upstream.hits(), hits_before_fault);

    let r_health = client
        .get(format!("{}/health", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_health.status(), StatusCode::OK);
    assert_eq!(r_health.text().await.unwrap(), "ok");
    assert_eq!(upstream.hits(), hits_before_fault + 1);

    // 4. Clean recovery
    proxy.set_profile(NetworkProfile::Clean);
    let r_recover = client
        .get(format!("{}/api/data", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_recover.status(), StatusCode::OK);
    assert_eq!(
        r_recover.bytes().await.unwrap().as_ref(),
        payload.as_slice()
    );

    let stats = proxy.stats();
    assert_eq!(stats.total_requests, 6);
    assert_eq!(stats.blackhole_resets, 1);
    assert_eq!(stats.http_faults, 1);
    assert_eq!(stats.forwarded_requests, 4);

    proxy.shutdown().await;
}

#[tokio::test]
async fn mid_stream_cut_allows_shorter_responses_and_cuts_at_zero_bytes() {
    let short_payload = b"short-10b!".to_vec();
    let upstream = LocalUpstream::start(short_payload.clone(), vec![]).await;
    let proxy = ChaosProxyServer::start(
        upstream.base_url(),
        NetworkProfile::MidStreamCut {
            cut_after_bytes: 32,
        },
    )
    .await
    .unwrap();
    let client = loopback_client();

    // Response shorter than cut_after_bytes completes cleanly with exact bytes.
    let r_short = client
        .get(format!("{}/api/data?q=1", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_short.status(), StatusCode::OK);
    assert_eq!(
        r_short.bytes().await.unwrap().as_ref(),
        short_payload.as_slice()
    );
    assert_eq!(proxy.stats().mid_stream_cuts, 0);

    // cut_after_bytes == 0 delivers 0 bytes and triggers a stream truncation error.
    proxy.set_profile(NetworkProfile::MidStreamCut { cut_after_bytes: 0 });
    let r_zero = client
        .get(format!("{}/api/data", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_zero.status(), StatusCode::OK);
    let mut got = Vec::new();
    let mut saw_err = false;
    let mut stream = r_zero.bytes_stream();
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => got.extend_from_slice(&chunk),
            Err(_) => {
                saw_err = true;
                break;
            }
        }
    }
    assert!(saw_err);
    assert!(got.is_empty());
    assert_eq!(proxy.stats().mid_stream_cuts, 1);

    proxy.shutdown().await;
}

#[tokio::test]
async fn mid_stream_cut_delivers_exact_prefix_and_aborts_sse_stream() {
    let sse_chunks = vec![
        "id: 1\ndata: alpha-payload-001\n\n".to_string(), // 31 bytes
        "id: 2\ndata: beta-payload-002\n\n".to_string(),  // 30 bytes
        "id: 3\ndata: gamma-payload-003\n\n".to_string(), // 31 bytes
    ];
    let full = sse_chunks.concat();
    assert!(full.len() > 32);

    let upstream = LocalUpstream::start(full.as_bytes().to_vec(), sse_chunks).await;
    let proxy = ChaosProxyServer::start(
        upstream.base_url(),
        NetworkProfile::MidStreamCut {
            cut_after_bytes: 32,
        },
    )
    .await
    .unwrap();
    let client = loopback_client();

    let resp = client
        .get(format!("{}/events", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut received = Vec::new();
    let mut saw_stream_error = false;
    let mut body_stream = resp.bytes_stream();
    while let Some(next) = body_stream.next().await {
        match next {
            Ok(chunk) => received.extend_from_slice(&chunk),
            Err(_) => {
                saw_stream_error = true;
                break;
            }
        }
    }

    assert!(
        saw_stream_error,
        "MidStreamCut must abruptly terminate the HTTP/SSE chunked stream with an error"
    );
    assert_eq!(
        received.len(),
        32,
        "MidStreamCut must emit exact cut_after_bytes before dropping stream"
    );
    assert_eq!(received.as_slice(), &full.as_bytes()[..32]);
    assert_eq!(proxy.stats().mid_stream_cuts, 1);

    proxy.shutdown().await;
}

#[tokio::test]
async fn deterministic_drop_matches_exact_schedule_over_http() {
    let upstream = LocalUpstream::start(b"ok-body".to_vec(), vec![]).await;
    let proxy = ChaosProxyServer::start(
        upstream.base_url(),
        NetworkProfile::DeterministicDrop { drop_every_nth: 3 },
    )
    .await
    .unwrap();
    let client = loopback_client();

    let mut statuses = Vec::new();
    for _ in 0..9 {
        let r = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await;
        statuses.push(r.ok().map(|resp| resp.status().as_u16()));
    }
    assert_eq!(
        statuses,
        vec![
            Some(200),
            Some(200),
            None,
            Some(200),
            Some(200),
            None,
            Some(200),
            Some(200),
            None,
        ]
    );
    assert_eq!(upstream.hits(), 6);
    assert_eq!(proxy.stats().deterministic_drops, 3);

    // Switching profile resets the schedule back to index 1
    proxy.set_profile(NetworkProfile::DeterministicDrop { drop_every_nth: 2 });
    let mut statuses2 = Vec::new();
    for _ in 0..4 {
        let r = client
            .get(format!("{}/api/data", proxy.base_url()))
            .send()
            .await;
        statuses2.push(r.ok().map(|resp| resp.status().as_u16()));
    }
    assert_eq!(statuses2, vec![Some(200), None, Some(200), None]);

    proxy.shutdown().await;
}

#[tokio::test]
async fn blackhole_and_deterministic_drop_emit_zero_http_bytes_over_raw_tcp() {
    // 02-11: Verify over raw TCP that BlackholeReset and DeterministicDrop abort/close
    // the connection with zero HTTP bytes (never returning an HTTP 503 response).
    let upstream = LocalUpstream::start(b"ok".to_vec(), vec![]).await;
    let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::BlackholeReset)
        .await
        .unwrap();

    let mut raw = TcpStream::connect(proxy.addr()).await.unwrap();
    let _ = raw
        .write_all(b"GET /api/data HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut buf = Vec::new();
    let read_res = raw.read_to_end(&mut buf).await;
    assert!(
        buf.is_empty(),
        "BlackholeReset must never send an HTTP response; got {:?}",
        String::from_utf8_lossy(&buf)
    );
    assert!(
        read_res.is_err() || matches!(read_res, Ok(0)),
        "expected TCP reset or immediate EOF, got {read_res:?}"
    );
    assert_eq!(upstream.hits(), 0);
    assert_eq!(proxy.stats().blackhole_resets, 1);

    proxy.set_profile(NetworkProfile::DeterministicDrop { drop_every_nth: 1 });
    let mut raw2 = TcpStream::connect(proxy.addr()).await.unwrap();
    let _ = raw2
        .write_all(b"GET /api/data HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut buf2 = Vec::new();
    let _ = raw2.read_to_end(&mut buf2).await;
    assert!(
        buf2.is_empty(),
        "DeterministicDrop must never send HTTP 503; got {:?}",
        String::from_utf8_lossy(&buf2)
    );
    assert_eq!(upstream.hits(), 0);
    assert_eq!(proxy.stats().deterministic_drops, 1);

    proxy.shutdown().await;
}

#[tokio::test]
async fn chaos_proxy_forwards_3xx_redirects_without_following() {
    // 02-11: Upstream 3xx redirect must reach the client intact rather than being followed by reqwest.
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);

    let app = Router::new()
        .route(
            "/old",
            get(|| async {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header("location", "/new-destination")
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .route(
            "/new-destination",
            get(move || {
                let hits = Arc::clone(&target_hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "followed")
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let up_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });

    let proxy = ChaosProxyServer::start(
        format!("http://127.0.0.1:{}", addr.port()),
        NetworkProfile::Clean,
    )
    .await
    .unwrap();

    let client = xcloom_core::http_client::loopback_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .get(format!("{}/old", proxy.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/new-destination")
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "proxy must not follow 3xx redirects on behalf of the client"
    );

    proxy.shutdown().await;
    let _ = tx.send(());
    let _ = up_handle.await;
}

#[tokio::test]
async fn mid_stream_cut_streams_headers_and_first_chunk_immediately_on_slow_sse() {
    // 02-11: Slow SSE upstream emits 13 bytes then waits on a oneshot gate before sending
    // more bytes. Before the fix, MidStreamCut prefetched cut_after_bytes=32 before emitting
    // response headers, deadlocking slow SSE streams.
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let app = Router::new().route(
        "/slow-sse",
        get(move || {
            let rx_holder = Arc::clone(&release_rx);
            async move {
                let rx = rx_holder.lock().await.take();
                let body_stream = stream::unfold((0u8, rx), |(stage, rx)| async move {
                    match stage {
                        0 => Some((
                            Ok::<Bytes, io::Error>(Bytes::from_static(b"data: first\n\n")),
                            (1, rx),
                        )),
                        1 => {
                            if let Some(gate) = rx {
                                let _ = gate.await;
                            }
                            Some((
                                Ok::<Bytes, io::Error>(Bytes::from_static(
                                    b"data: second-event-padding-0123456789\n\n",
                                )),
                                (2, None),
                            ))
                        }
                        _ => None,
                    }
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(body_stream))
                    .unwrap()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let up_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });

    let proxy = ChaosProxyServer::start(
        format!("http://127.0.0.1:{}", addr.port()),
        NetworkProfile::MidStreamCut {
            cut_after_bytes: 32,
        },
    )
    .await
    .unwrap();

    let client = loopback_client();
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.get(format!("{}/slow-sse", proxy.base_url())).send(),
    )
    .await
    .expect(
        "MidStreamCut must emit response headers immediately without waiting for cut_after_bytes",
    )
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body_stream = resp.bytes_stream();
    let first_chunk = tokio::time::timeout(std::time::Duration::from_secs(5), body_stream.next())
        .await
        .expect("first SSE chunk must arrive before upstream sends remaining bytes")
        .unwrap()
        .unwrap();
    assert_eq!(first_chunk.as_ref(), b"data: first\n\n");

    // Now release the second chunk so total exceeds 32 bytes and triggers the cut.
    let _ = release_tx.send(());

    let mut received = first_chunk.to_vec();
    let mut saw_err = false;
    while let Some(item) = body_stream.next().await {
        match item {
            Ok(chunk) => received.extend_from_slice(&chunk),
            Err(_) => {
                saw_err = true;
                break;
            }
        }
    }
    assert!(
        saw_err,
        "MidStreamCut must abort stream once cut_after_bytes is reached"
    );
    assert_eq!(received.len(), 32);
    assert_eq!(proxy.stats().mid_stream_cuts, 1);

    proxy.shutdown().await;
    let _ = tx.send(());
    let _ = up_handle.await;
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_deterministic_drop_exact_count_and_periodicity(
        drop_every_nth in 0usize..=17,
        total_requests in 1u64..=120
    ) {
        let mut dropped = 0u64;
        for idx in 1..=total_requests {
            let d = should_drop_request(idx, drop_every_nth);
            if drop_every_nth == 0 {
                prop_assert!(!d);
            } else {
                prop_assert_eq!(d, idx % (drop_every_nth as u64) == 0);
            }
            if d {
                dropped += 1;
            }
        }
        let expected = if drop_every_nth == 0 {
            0
        } else {
            total_requests / (drop_every_nth as u64)
        };
        prop_assert_eq!(dropped, expected);
    }

    #[test]
    fn prop_mid_stream_cut_exact_byte_truncation(
        payload_len in 16usize..=512,
        cut_ratio in 0usize..=100,
    ) {
        let cut_after_bytes = (payload_len * cut_ratio) / 100;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
            .collect();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result: (Vec<u8>, bool) = rt.block_on(async {
            let upstream = LocalUpstream::start(payload.clone(), vec![]).await;
            let proxy = ChaosProxyServer::start(
                upstream.base_url(),
                NetworkProfile::MidStreamCut { cut_after_bytes },
            )
            .await
            .unwrap();
            let client = loopback_client();
            let resp = client
                .get(format!("{}/api/data", proxy.base_url()))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            let mut got = Vec::new();
            let mut saw_err = false;
            let mut stream = resp.bytes_stream();
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => got.extend_from_slice(&chunk),
                    Err(_) => {
                        saw_err = true;
                        break;
                    }
                }
            }
            proxy.shutdown().await;
            (got, saw_err)
        });

        prop_assert!(result.1, "cut_after_bytes={} <= payload_len={} must error", cut_after_bytes, payload_len);
        prop_assert_eq!(result.0.len(), cut_after_bytes);
        prop_assert_eq!(result.0.as_slice(), &payload[..cut_after_bytes]);
    }
}

#[test]
fn http_fault_body_serializes_utf8_string_and_base64_binary() {
    // UTF-8 body serializes as a plain JSON string, NEVER an integer byte array.
    let utf8_profile = NetworkProfile::HttpFault {
        path_prefix: "/check".to_string(),
        status_code: 503,
        body: br#"{"fault_status":503}"#.to_vec(),
    };
    let v = serde_json::to_value(&utf8_profile).unwrap();
    assert_eq!(
        v["body"].as_str(),
        Some(r#"{"fault_status":503}"#),
        "UTF-8 HttpFault body must serialize as a string, got: {v}"
    );
    let rt: NetworkProfile = serde_json::from_value(v).unwrap();
    assert_eq!(rt, utf8_profile);

    // Non-UTF-8 binary body serializes cleanly as base64 object and round-trips losslessly.
    let bin_profile = NetworkProfile::HttpFault {
        path_prefix: "/bin".to_string(),
        status_code: 502,
        body: vec![0xff, 0x00, 0xfe, 0x80],
    };
    let vb = serde_json::to_value(&bin_profile).unwrap();
    assert_eq!(vb["body"]["encoding"].as_str(), Some("base64"));
    assert!(vb["body"]["data"].as_str().is_some());
    let rtb: NetworkProfile = serde_json::from_value(vb).unwrap();
    assert_eq!(rtb, bin_profile);

    // Legacy integer-array payloads remain deserializable for backwards compatibility.
    let legacy: NetworkProfile = serde_json::from_value(serde_json::json!({
        "profile": "http_fault",
        "path_prefix": "/old",
        "status_code": 500,
        "body": [111, 107]
    }))
    .unwrap();
    assert_eq!(
        legacy,
        NetworkProfile::HttpFault {
            path_prefix: "/old".to_string(),
            status_code: 500,
            body: b"ok".to_vec(),
        }
    );
}

#[tokio::test]
async fn blackhole_stalls_until_client_timeout_and_shuts_down_cleanly() {
    let upstream = LocalUpstream::start(b"ok".to_vec(), vec![]).await;
    let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::Blackhole)
        .await
        .unwrap();

    let client = xcloom_core::http_client::loopback_builder()
        .timeout(std::time::Duration::from_millis(100))
        .build()
        .unwrap();
    let started = std::time::Instant::now();
    let err = client
        .get(format!("{}/api/stall", proxy.base_url()))
        .send()
        .await
        .expect_err("NetworkProfile::Blackhole must stall until client timeout");
    assert!(
        err.is_timeout(),
        "expected client timeout from Blackhole stall (not immediate reset/EOF), got: {err}"
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(80),
        "Blackhole returned too quickly ({:?}); must hold connection open until timeout",
        started.elapsed()
    );
    assert_eq!(upstream.hits(), 0);
    let stats = proxy.stats();
    assert_eq!(stats.blackhole_stalls, 1);
    assert_eq!(stats.blackhole_resets, 0);

    // Open a second raw TCP connection that stays stalled while proxy shuts down:
    // shutdown must cancel the stall task promptly and close the socket cleanly.
    let mut raw = TcpStream::connect(proxy.addr()).await.unwrap();
    raw.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    // A blackhole stall has no deadline of its own: if shutdown did not cancel it, both
    // awaits below would never finish. The limits only turn that hang into a failure.
    tokio::time::timeout(std::time::Duration::from_secs(30), proxy.shutdown())
        .await
        .expect("proxy.shutdown() must cancel stalled blackhole tasks");

    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        raw.read_to_end(&mut buf),
    )
    .await
    .expect("stalled socket must close once proxy shuts down");
    assert!(
        buf.is_empty(),
        "Blackhole must never write HTTP bytes before shutdown"
    );
}
