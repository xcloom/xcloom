use super::*;

#[tokio::test]
async fn tenant_scoped_source_blob_fetch_sends_build_id_lease_and_worker_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let blob_bytes = b"struct ContentView {}\n".to_vec();
    let digest = hex::encode(Sha256::digest(&blob_bytes));
    let mf_json = serde_json::to_vec(&json!([
        { "path": "App/ContentView.swift", "sha256": digest, "size": blob_bytes.len(), "mode": 0o644 }
    ]))
    .unwrap();

    type CapturedHttpRequest = (String, String, HashMap<String, String>, String);
    let captured: Arc<Mutex<Vec<CapturedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap_srv = Arc::clone(&captured);
    let mf_srv = mf_json.clone();
    let blob_srv = blob_bytes.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_c = Arc::clone(&cap_srv);
            let mf_b = mf_srv.clone();
            let bl_b = blob_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut lines = hdr_str.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut hdrs = HashMap::new();
                let mut clen = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim().to_string();
                        if kl == "content-length" {
                            clen = vt.parse::<usize>().unwrap_or(0);
                        }
                        hdrs.insert(kl, vt);
                    }
                }
                let mut body = raw[header_end..].to_vec();
                while body.len() < clen {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(clen);
                let body_str = String::from_utf8_lossy(&body).into_owned();
                cap_c
                    .lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), hdrs, body_str));

                if path.contains("/manifest") {
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        mf_b.len()
                    );
                    let _ = sock.write_all(h.as_bytes()).await;
                    let _ = sock.write_all(&mf_b).await;
                } else if path == "/v1/blobs/fetch-batch" {
                    // Return 404 to force fallback to GET /v1/blobs/:digest?build_id=...
                    // so both endpoints are verified in one test.
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else if path.starts_with("/v1/blobs/") {
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bl_b.len()
                    );
                    let _ = sock.write_all(h.as_bytes()).await;
                    let _ = sock.write_all(&bl_b).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    let td = tempfile::tempdir().unwrap();
    let blob_cache = td.path().join("blobs");
    let dst = td.path().join("src");
    let http = crate::shared_test_http_client();
    let base = format!("http://{addr}");

    let rep = sync_source_from_manifest_logged_with_lease(
        &http,
        &base,
        "wtok",
        "bld_99",
        &blob_cache,
        &dst,
        None,
        Some("lease_abc"),
        Some("worker_m4"),
    )
    .await
    .unwrap();
    assert_eq!(rep.files_written, 1);
    assert_eq!(
        fs::read(dst.join("App/ContentView.swift")).unwrap(),
        blob_bytes
    );

    let reqs = captured.lock().unwrap().clone();
    let batch_req = reqs
        .iter()
        .find(|(m, p, _, _)| m == "POST" && p == "/v1/blobs/fetch-batch")
        .expect("expected POST /v1/blobs/fetch-batch");
    let batch_json: Value = serde_json::from_str(&batch_req.3).unwrap();
    assert_eq!(batch_json["build_id"], json!("bld_99"));
    assert_eq!(batch_json["hashes"], json!([digest]));
    assert_eq!(
        batch_req.2.get("x-xcloom-lease").map(String::as_str),
        Some("lease_abc")
    );
    assert_eq!(
        batch_req.2.get("x-xcloom-worker-id").map(String::as_str),
        Some("worker_m4")
    );

    let single_req = reqs
        .iter()
        .find(|(m, p, _, _)| m == "GET" && p.starts_with(&format!("/v1/blobs/{digest}")))
        .expect("expected GET /v1/blobs/:digest fallback");
    assert_eq!(single_req.1, format!("/v1/blobs/{digest}?build_id=bld_99"));
    assert_eq!(
        single_req.2.get("x-xcloom-lease").map(String::as_str),
        Some("lease_abc")
    );
    assert_eq!(
        single_req.2.get("x-xcloom-worker-id").map(String::as_str),
        Some("worker_m4")
    );

    srv.abort();
}

#[tokio::test]
async fn log_forwarder_heartbeats_report_phase_and_completed_phases_on_transitions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let captured: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let hb_seen = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap_srv = Arc::clone(&captured);
    let notify_srv = Arc::clone(&hb_seen);

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_c = Arc::clone(&cap_srv);
            let notify_c = Arc::clone(&notify_srv);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut lines = hdr_str.lines();
                let first = lines.next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut clen = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        clen = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                let mut body = raw[header_end..].to_vec();
                while body.len() < clen {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(clen);
                if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                    cap_c.lock().unwrap().push((path.clone(), val));
                }
                let resp = r#"{"ok":"1","cancel":false}"#;
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = sock.write_all(http_resp.as_bytes()).await;
                if path.ends_with("/heartbeat") {
                    notify_c.notify_waiters();
                }
            });
        }
    });

    let wait_hb_count =
        |cap: &Arc<Mutex<Vec<(String, Value)>>>, notify: &Arc<tokio::sync::Notify>, want: usize| {
            let cap = Arc::clone(cap);
            let notify = Arc::clone(notify);
            async move {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    let notified = notify.notified();
                    let count = cap
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
                        .count();
                    if count >= want {
                        return;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for heartbeat #{want}");
                    let _ = tokio::time::timeout(rem, notified).await;
                }
            }
        };

    let http = crate::shared_test_http_client();
    let mut fwd = LogForwarder::start(
        http,
        format!("http://{addr}"),
        "wtok".into(),
        "bld_hb_1".into(),
        "mac-worker-1".into(),
    );

    // 1. Entering source_sync promptly emits heartbeat with `phase` and omits empty `phases`.
    fwd.enter_phase("source_sync", "Source sync");
    wait_hb_count(&captured, &hb_seen, 1).await;
    {
        let hbs: Vec<Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
            .map(|(_, v)| v.clone())
            .collect();
        assert_eq!(hbs[0]["worker_id"], json!("mac-worker-1"));
        assert_eq!(hbs[0]["phase"], json!("source_sync"));
        assert!(
            hbs[0].get("phases").is_none(),
            "empty phases must be omitted from heartbeat payload: {}",
            hbs[0]
        );
    }

    // 2. Entering compile closes source_sync as done and emits updated `phase` + `phases`.
    fwd.enter_phase("compile", "Compile & link");
    wait_hb_count(&captured, &hb_seen, 2).await;
    {
        let hbs: Vec<Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
            .map(|(_, v)| v.clone())
            .collect();
        let last = hbs.last().unwrap();
        assert_eq!(last["phase"], json!("compile"));
        let phases = last["phases"].as_array().expect("expected phases array");
        assert_eq!(phases.len(), 1);
        assert_eq!(phases[0]["key"], json!("source_sync"));
        assert_eq!(phases[0]["label"], json!("Source sync"));
        assert_eq!(phases[0]["status"], json!("done"));
        assert!(
            phases[0].get("metered").is_none(),
            "non-metered phase must omit `metered`: {}",
            phases[0]
        );
    }

    // 3. Explicit compile record replaces/closes active compile with metered=true and 3-decimal rounding.
    fwd.record_phase("compile", "Compile & link", 1.23456, "done", true);
    wait_hb_count(&captured, &hb_seen, 3).await;
    {
        let hbs: Vec<Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/v1/workers/jobs/bld_hb_1/heartbeat")
            .map(|(_, v)| v.clone())
            .collect();
        let last = hbs.last().unwrap();
        assert!(
            last.get("phase").is_none(),
            "cleared active phase must omit `phase`: {last}"
        );
        let phases = last["phases"].as_array().unwrap();
        assert_eq!(phases.len(), 2);
        assert_eq!(phases[1]["key"], json!("compile"));
        assert_eq!(phases[1]["seconds"], json!(1.235));
        assert_eq!(phases[1]["status"], json!("done"));
        assert_eq!(phases[1]["metered"], json!(true));
    }

    fwd.close().await;
    srv.abort();
}

#[test]
fn live_phase_state_records_failed_active_phase_and_omits_unmetered_flag() {
    let fwd = LogForwarder::detached();
    fwd.enter_phase("source_sync", "Source sync");
    fwd.record_phase("source_sync", "Source sync", 0.4126, "done", false);
    fwd.enter_phase("compile", "Compile & link");
    fwd.finish_current_phase("failed");

    let snap = fwd.snapshot_phases_json();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0]["key"], json!("source_sync"));
    assert_eq!(snap[0]["seconds"], json!(0.413));
    assert_eq!(snap[0]["status"], json!("done"));
    assert!(snap[0].get("metered").is_none());

    assert_eq!(snap[1]["key"], json!("compile"));
    assert_eq!(snap[1]["label"], json!("Compile & link"));
    assert_eq!(snap[1]["status"], json!("failed"));
    assert_eq!(snap[1]["metered"], json!(true));
}

#[tokio::test]
async fn manifest_rejects_invalid_sha256_and_partial_batch_falls_back_to_single_fetch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use xcloom_core::batch_codec::encode_blob_batch;

    let b1 = b"let a = 1\n".to_vec();
    let b2 = b"let b = 2\n".to_vec();
    let d1 = hex::encode(Sha256::digest(&b1));
    let d2 = hex::encode(Sha256::digest(&b2));
    let partial_batch = encode_blob_batch(&[(d1.clone(), b1.clone())], 1).unwrap();

    let bad_mf = serde_json::to_vec(&json!([
        { "path": "App/Evil.swift", "sha256": "../../etc/passwd", "size": 10, "mode": 0o644 }
    ]))
    .unwrap();
    let good_mf = serde_json::to_vec(&json!([
        { "path": "App/A.swift", "sha256": d1, "size": b1.len(), "mode": 0o644 },
        { "path": "App/B.swift", "sha256": d2, "size": b2.len(), "mode": 0o644 }
    ]))
    .unwrap();

    let single_fetches: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sf_srv = Arc::clone(&single_fetches);
    let d2_srv = d2.clone();
    let b2_srv = b2.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let sf = Arc::clone(&sf_srv);
            let bad_m = bad_mf.clone();
            let good_m = good_mf.clone();
            let pbatch = partial_batch.clone();
            let d2c = d2_srv.clone();
            let b2c = b2_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let path = hdr
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                let (status, ctype, body): (&str, &str, Vec<u8>) =
                    if path.contains("/bld_bad/manifest") {
                        ("200 OK", "application/json", bad_m)
                    } else if path.contains("/bld_partial/manifest") {
                        ("200 OK", "application/json", good_m)
                    } else if path == "/v1/blobs/fetch-batch" {
                        // Return ONLY 1 of 2 requested blobs -> worker must detect partial batch and fetch d2!
                        ("200 OK", "application/octet-stream", pbatch)
                    } else if path.starts_with(&format!("/v1/blobs/{d2c}")) {
                        sf.lock().unwrap().push(path);
                        ("200 OK", "application/octet-stream", b2c)
                    } else {
                        ("404 Not Found", "text/plain", Vec::new())
                    };
                let resp_hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp_hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let td = tempfile::tempdir().unwrap();
    let http = crate::shared_test_http_client();
    let base = format!("http://{addr}");

    // 1. Invalid manifest digest MUST fail immediately.
    let bad_err = sync_source_from_manifest(
        &http,
        &base,
        "wtok",
        "bld_bad",
        &td.path().join("blobs_bad"),
        &td.path().join("dst_bad"),
    )
    .await
    .expect_err("invalid sha256 digest in manifest must be rejected");
    assert!(format!("{bad_err:#}").contains("invalid manifest sha256"));

    // 2. Partial batch response MUST fall back to fetching missing digest individually.
    let dst = td.path().join("dst_partial");
    let rep = sync_source_from_manifest(
        &http,
        &base,
        "wtok",
        "bld_partial",
        &td.path().join("blobs_partial"),
        &dst,
    )
    .await
    .expect("partial batch should fall back cleanly to single fetch");
    assert_eq!(rep.files_written, 2);
    assert_eq!(fs::read(dst.join("App/A.swift")).unwrap(), b1);
    assert_eq!(fs::read(dst.join("App/B.swift")).unwrap(), b2);
    assert_eq!(single_fetches.lock().unwrap().len(), 1);

    srv.abort();
}

#[tokio::test]
async fn chunk_small_blobs_caps_count_and_bytes_and_recovers_from_413() {
    // 1. Byte cap: 5 blobs of 8 MiB each (40 MiB total) must split into 2 chunks (<= 32 MiB).
    let five_big: Vec<(String, u64)> = (0..5)
        .map(|i| (format!("{i:064x}"), 8 * 1024 * 1024))
        .collect();
    let byte_chunks = chunk_small_blobs(
        &five_big,
        MAX_WORKER_FETCH_BATCH_FILES,
        MAX_WORKER_FETCH_BATCH_BYTES,
    );
    assert_eq!(byte_chunks.len(), 2);
    assert_eq!(byte_chunks[0].len(), 4);
    assert_eq!(byte_chunks[1].len(), 1);

    // 2. Count cap: 260 tiny blobs must split into 128 + 128 + 4.
    let many_small: Vec<(String, u64)> = (0..260).map(|i| (format!("{i:064x}"), 128)).collect();
    let count_chunks = chunk_small_blobs(
        &many_small,
        MAX_WORKER_FETCH_BATCH_FILES,
        MAX_WORKER_FETCH_BATCH_BYTES,
    );
    assert_eq!(count_chunks.len(), 3);
    assert_eq!(count_chunks[0].len(), 128);
    assert_eq!(count_chunks[1].len(), 128);
    assert_eq!(count_chunks[2].len(), 4);

    // 3. End-to-end 413 fallback: when POST /v1/blobs/fetch-batch returns 413 Payload Too
    //    Large, worker falls back to individual GET /v1/blobs/:sha256 for every missing blob.
    let b1 = b"alpha-413-fallback".to_vec();
    let b2 = b"beta-413-fallback".to_vec();
    let h1 = hex::encode(Sha256::digest(&b1));
    let h2 = hex::encode(Sha256::digest(&b2));
    let manifest_json = serde_json::to_vec(&json!([
        { "path": "App/One.swift", "sha256": h1, "size": b1.len(), "mode": 0o644 },
        { "path": "App/Two.swift", "sha256": h2, "size": b2.len(), "mode": 0o644 },
    ]))
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let single_fetches: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sf_clone = single_fetches.clone();
    let h1_c = h1.clone();
    let h2_c = h2.clone();
    let b1_c = b1.clone();
    let b2_c = b2.clone();

    let srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let sf = sf_clone.clone();
            let mf = manifest_json.clone();
            let h1 = h1_c.clone();
            let h2 = h2_c.clone();
            let b1 = b1_c.clone();
            let b2 = b2_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let (status, ct, body): (&str, &str, Vec<u8>) = if path.ends_with("/manifest") {
                    ("200 OK", "application/json", mf)
                } else if path == "/v1/blobs/fetch-batch" {
                    (
                        "413 Payload Too Large",
                        "application/json",
                        br#"{"error":"batch response size exceeds limit"}"#.to_vec(),
                    )
                } else if let Some(rest) = path.strip_prefix("/v1/blobs/") {
                    let sha = rest.split('?').next().unwrap_or("");
                    sf.lock().unwrap().push(sha.to_string());
                    if sha == h1 {
                        ("200 OK", "application/octet-stream", b1)
                    } else if sha == h2 {
                        ("200 OK", "application/octet-stream", b2)
                    } else {
                        ("404 Not Found", "application/json", b"{}".to_vec())
                    }
                } else {
                    ("404 Not Found", "application/json", b"{}".to_vec())
                };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let td = tempfile::tempdir().unwrap();
    let http = crate::shared_test_http_client();
    let dst = td.path().join("dst_413");
    let rep = sync_source_from_manifest(
        &http,
        &base,
        "wtok",
        "bld_413",
        &td.path().join("blobs_413"),
        &dst,
    )
    .await
    .expect("worker must recover cleanly from 413 fetch-batch via single GET fallback");
    assert_eq!(rep.files_written, 2);
    assert_eq!(fs::read(dst.join("App/One.swift")).unwrap(), b1);
    assert_eq!(fs::read(dst.join("App/Two.swift")).unwrap(), b2);
    assert_eq!(single_fetches.lock().unwrap().len(), 2);

    srv.abort();
}

#[test]
fn bounded_log_collector_caps_memory_preserving_head_and_tail() {
    let mut small = BoundedLogCollector::new(1024);
    small.push_str("line 1\n");
    small.push_str("line 2\n");
    assert_eq!(small.into_string(), "line 1\nline 2\n");

    let mut big = BoundedLogCollector::new(512);
    big.push_str("HEAD_SENTINEL\n");
    for i in 0..200 {
        big.push_str(&format!("middle noisy log line #{i:04}\n"));
    }
    big.push_str("TAIL_SENTINEL\n");
    let out = big.into_string();
    assert!(out.contains("HEAD_SENTINEL"), "head lost: {out}");
    assert!(out.contains("TAIL_SENTINEL"), "tail lost: {out}");
    assert!(out.contains("omitted"), "expected truncation marker: {out}");
    assert!(
        out.len() <= 768,
        "collector output must stay bounded, got {} bytes",
        out.len()
    );
}

#[cfg(unix)]
#[test]
fn terminate_process_group_sigkills_stubborn_grandchild() {
    use std::os::unix::process::CommandExt;

    let td = tempfile::tempdir().unwrap();
    let pid_file = td.path().join("grandchild.pid");
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        &format!(
            "trap '' TERM; (/bin/sh -c 'trap \"\" TERM; sleep 30' & echo $! > '{}'; wait)",
            pid_file.display()
        ),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .process_group(0);

    let mut child = cmd.spawn().expect("spawn stubborn process group");
    let deadline = Instant::now() + Duration::from_secs(3);
    let grandchild_pid: libc::pid_t = loop {
        if let Ok(txt) = fs::read_to_string(&pid_file)
            && let Ok(p) = txt.trim().parse::<libc::pid_t>()
            && p > 0
        {
            break p;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for grandchild pid"
        );
        std::thread::sleep(Duration::from_millis(15));
    };

    terminate_process_group(&mut child, Duration::from_millis(100));

    // Verify grandchild is actually terminated after SIGKILL to `-pgid`.
    let kill_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
        if !alive {
            break;
        }
        if Instant::now() >= kill_deadline {
            unsafe {
                let _ = libc::kill(grandchild_pid, libc::SIGKILL);
            }
            panic!("grandchild pid {grandchild_pid} survived terminate_process_group");
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}
