use super::*;
use crate::direct_batch::{
    encode_direct_cas_batch, DirectCasBatchItem, DIRECT_CAS_BATCH_CONTENT_TYPE,
};
use crate::direct_remote::{
    DirectCasBlobPutResponse, DirectCasManifest, DirectCasManifestPutResponse,
    DirectCasMissingResponse, DirectCasRef, DirectRemoteCasClient, DirectRemoteCasConfig,
};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;
use tempfile::TempDir;

#[tokio::test]
async fn client_pushes_and_prefetches_20_blobs_via_xcb1_batch_endpoints_against_http_server() {
    let td = TempDir::new().unwrap();
    let mut cfg = DirectCasHttpServerConfig::new(
        td.path().join("batch-store"),
        "127.0.0.1:0".parse().unwrap(),
    );
    cfg.tokens = vec![
        CasAuthToken::pinned("tok-rw", "team-batch", false),
        CasAuthToken::pinned("tok-ro", "team-batch", true),
    ];
    let mut srv = start_direct_cas_http_server(cfg).await.unwrap();

    let cas_a = td.path().join("cas-a");
    let cas_b = td.path().join("cas-b");
    fs::create_dir_all(cas_a.join("clang")).unwrap();
    fs::create_dir_all(cas_a.join("perfile-swift/objs")).unwrap();
    fs::create_dir_all(&cas_b).unwrap();

    let mut expected_files: Vec<(String, PathBuf, Vec<u8>)> = Vec::new();
    for i in 0..10u8 {
        let clang_key = format!("{:02x}{}.o", i, "a1b2c3".repeat(10) + "ab");
        let payload = format!("clang-object-payload-{i:02}-{}", "x".repeat(64)).into_bytes();
        let rel = PathBuf::from("clang").join(&clang_key);
        fs::write(cas_a.join(&rel), &payload).unwrap();
        expected_files.push((clang_key, rel, payload));

        let fp_key = format!("fp-{:02x}{}.o", i, "c3d4e5".repeat(7) + "ffff");
        let fp_payload = format!("swift-fp-object-payload-{i:02}-{}", "y".repeat(64)).into_bytes();
        let fp_rel = PathBuf::from("perfile-swift/objs").join(&fp_key);
        fs::write(cas_a.join(&fp_rel), &fp_payload).unwrap();
        expected_files.push((fp_key, fp_rel, fp_payload));
    }
    assert_eq!(expected_files.len(), 20);

    let scope = "9999999999999999999999999999999999999999999999999999999999999999";
    let mut writer_cfg = DirectRemoteCasConfig::new(srv.base_url.clone());
    writer_cfg.bearer_token = Some("tok-rw".into());
    writer_cfg.zstd_level = 1;
    let writer = DirectRemoteCasClient::new(writer_cfg).unwrap();

    let push_stats = writer
        .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(push_stats.remote_cas_pushed, 20);

    let snap_after_push = srv.metrics_snapshot();
    assert_eq!(
        snap_after_push.blob_batch_puts, 1,
        "all 20 small blobs must upload in 1 XCB1 batch POST"
    );
    assert_eq!(
        snap_after_push.requests_total, 3,
        "expected exactly 3 HTTP requests (missing + blobs/batch + manifest), got {}",
        snap_after_push.requests_total
    );
    assert_eq!(snap_after_push.stored_blobs, 20);

    // Read-only token MUST be blocked from POST /v1/direct-cas/blobs/batch (403 Forbidden),
    // but ALLOWED to read via prefetch_scopes (POST /v1/direct-cas/blobs/fetch-batch).
    let http = xcloom_core::http_client::loopback_client();
    let ro_put = http
        .post(format!("{}/v1/direct-cas/blobs/batch", srv.base_url))
        .bearer_auth("tok-ro")
        .header("content-type", DIRECT_CAS_BATCH_CONTENT_TYPE)
        .body(encode_direct_cas_batch(&[], 1).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(ro_put.status(), StatusCode::FORBIDDEN);

    let mut reader_cfg = DirectRemoteCasConfig::new(srv.base_url.clone());
    reader_cfg.bearer_token = Some("tok-ro".into());
    reader_cfg.read_only = true;
    let reader = DirectRemoteCasClient::new(reader_cfg).unwrap();

    let (pull_stats, manifest_entries) = reader
        .prefetch_scopes(&[scope.to_string()], &cas_b, None)
        .await
        .unwrap();
    assert_eq!(pull_stats.remote_cas_pulled, 20);
    assert_eq!(manifest_entries.len(), 20);

    let snap_after_pull = srv.metrics_snapshot();
    assert_eq!(
        snap_after_pull.blob_batch_fetches, 1,
        "all 20 small blobs must prefetch in 1 XCB1 fetch-batch POST"
    );
    // 3 push + 1 forbidden batch put + 1 manifest GET + 1 fetch-batch POST = 6 total requests
    assert_eq!(
        snap_after_pull.requests_total, 6,
        "expected zero per-blob fallback GET requests, total requests={}",
        snap_after_pull.requests_total
    );

    for (key, rel, expected_bytes) in &expected_files {
        let got = fs::read(cas_b.join(rel))
            .unwrap_or_else(|e| panic!("missing prefetched blob {key} at {}: {e}", rel.display()));
        assert_eq!(
            &got, expected_bytes,
            "prefetched blob {key} must round-trip bit-for-bit"
        );
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn legacy_http_server_404_on_batch_endpoints_falls_back_transparently_to_single_blob_ops() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let blob_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let batch_put_probes = Arc::new(AtomicUsize::new(0));
    let batch_fetch_probes = Arc::new(AtomicUsize::new(0));
    let single_puts = Arc::new(AtomicUsize::new(0));
    let single_gets = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let store_s = Arc::clone(&blob_store);
    let bp_s = Arc::clone(&batch_put_probes);
    let bf_s = Arc::clone(&batch_fetch_probes);
    let sp_s = Arc::clone(&single_puts);
    let sg_s = Arc::clone(&single_gets);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&store_s);
            let bp = Arc::clone(&bp_s);
            let bf = Arc::clone(&bf_s);
            let sp = Arc::clone(&sp_s);
            let sg = Arc::clone(&sg_s);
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
                let first_line = hdr_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").to_string();
                let content_len: usize = hdr_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = raw[header_end..].to_vec();
                while body.len() < content_len {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(content_len);

                let (status, ctype, resp_body) = match (method, path.as_str()) {
                    ("POST", "/v1/direct-cas/blobs/batch") => {
                        bp.fetch_add(1, Ordering::SeqCst);
                        ("404 Not Found", "application/json", b"{}".to_vec())
                    }
                    ("POST", "/v1/direct-cas/blobs/fetch-batch") => {
                        bf.fetch_add(1, Ordering::SeqCst);
                        ("404 Not Found", "application/json", b"{}".to_vec())
                    }
                    ("POST", "/v1/direct-cas/missing") => {
                        let refs: Vec<DirectCasRef> =
                            serde_json::from_slice(&body).unwrap_or_default();
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_vec(&DirectCasMissingResponse { missing: refs })
                                .unwrap(),
                        )
                    }
                    ("PUT", p) if p.starts_with("/v1/direct-cas/blob/") => {
                        sp.fetch_add(1, Ordering::SeqCst);
                        let rest = p.trim_start_matches("/v1/direct-cas/blob/");
                        let (bucket, key) = rest.split_once('/').unwrap_or(("", ""));
                        let sha = hex::encode(Sha256::digest(&body));
                        let sz = body.len() as u64;
                        st.lock().unwrap().insert(p.to_string(), body);
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_vec(&DirectCasBlobPutResponse {
                                ok: true,
                                bucket: bucket.to_string(),
                                key: key.to_string(),
                                size_bytes: sz,
                                blob_sha256: sha,
                            })
                            .unwrap(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/direct-cas/blob/") => {
                        sg.fetch_add(1, Ordering::SeqCst);
                        if let Some(data) = st.lock().unwrap().get(p).cloned() {
                            ("200 OK", DIRECT_CAS_BLOB_CONTENT_TYPE, data)
                        } else {
                            ("404 Not Found", "application/json", b"{}".to_vec())
                        }
                    }
                    ("PUT", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                        let scope = p
                            .trim_start_matches("/v1/direct-cas/manifest/")
                            .split('?')
                            .next()
                            .unwrap_or("");
                        let mf: DirectCasManifest =
                            serde_json::from_slice(&body).unwrap_or_default();
                        let count = mf.entries.len();
                        st.lock().unwrap().insert(p.to_string(), body);
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_vec(&DirectCasManifestPutResponse {
                                ok: true,
                                scope_key: scope.to_string(),
                                entry_count: count,
                            })
                            .unwrap(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                        if let Some(data) = st.lock().unwrap().get(p).cloned() {
                            ("200 OK", "application/json", data)
                        } else {
                            ("404 Not Found", "application/json", b"{}".to_vec())
                        }
                    }
                    _ => ("404 Not Found", "application/json", b"{}".to_vec()),
                };

                let resp_hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(resp_hdr.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });

    let td = TempDir::new().unwrap();
    let cas_a = td.path().join("cas-a");
    let cas_b = td.path().join("cas-b");
    fs::create_dir_all(cas_a.join("clang")).unwrap();
    fs::create_dir_all(&cas_b).unwrap();

    let mut expected = Vec::new();
    for i in 0..5u8 {
        let key = format!("{:02x}{}.o", i, "deadbe".repeat(10) + "ef");
        let payload = format!("legacy-blob-{i}").into_bytes();
        fs::write(cas_a.join("clang").join(&key), &payload).unwrap();
        expected.push((key, payload));
    }
    let scope = "8888888888888888888888888888888888888888888888888888888888888888";

    let cli =
        DirectRemoteCasClient::new(DirectRemoteCasConfig::new(format!("http://{addr}"))).unwrap();
    let pushed = cli
        .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(pushed.remote_cas_pushed, 5);
    assert_eq!(batch_put_probes.load(Ordering::SeqCst), 1);
    assert_eq!(single_puts.load(Ordering::SeqCst), 5);

    let (pulled, _) = cli
        .prefetch_scopes(&[scope.to_string()], &cas_b, None)
        .await
        .unwrap();
    assert_eq!(pulled.remote_cas_pulled, 5);
    assert_eq!(batch_fetch_probes.load(Ordering::SeqCst), 1);
    assert_eq!(single_gets.load(Ordering::SeqCst), 5);

    for (key, payload) in &expected {
        assert_eq!(fs::read(cas_b.join("clang").join(key)).unwrap(), *payload);
    }

    srv.abort();
}

#[tokio::test]
async fn fetch_batch_omitted_refs_fall_back_cleanly_to_single_blob_get() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let blob_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let single_gets = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store_s = Arc::clone(&blob_store);
    let sg_s = Arc::clone(&single_gets);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&store_s);
            let sg = Arc::clone(&sg_s);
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
                let first_line = hdr_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").to_string();
                let content_len: usize = hdr_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = raw[header_end..].to_vec();
                while body.len() < content_len {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(content_len);

                let (status, ctype, resp_body) = match (method, path.as_str()) {
                    ("POST", "/v1/direct-cas/blobs/fetch-batch") => {
                        // Return only the first 2 requested blobs (simulating per-batch byte cap).
                        let refs: Vec<DirectCasRef> =
                            serde_json::from_slice(&body).unwrap_or_default();
                        let g = st.lock().unwrap();
                        let mut items = Vec::new();
                        for r in refs.into_iter().take(2) {
                            let bp = format!("/v1/direct-cas/blob/{}/{}", r.bucket, r.key);
                            if let Some(data) = g.get(&bp) {
                                items.push(DirectCasBatchItem {
                                    bucket: r.bucket,
                                    key: r.key,
                                    payload: data.clone(),
                                });
                            }
                        }
                        let frame = encode_direct_cas_batch(&items, 1).unwrap();
                        ("200 OK", DIRECT_CAS_BATCH_CONTENT_TYPE, frame)
                    }
                    ("GET", p) if p.starts_with("/v1/direct-cas/blob/") => {
                        sg.fetch_add(1, Ordering::SeqCst);
                        if let Some(data) = st.lock().unwrap().get(p).cloned() {
                            ("200 OK", DIRECT_CAS_BLOB_CONTENT_TYPE, data)
                        } else {
                            ("404 Not Found", "application/json", b"{}".to_vec())
                        }
                    }
                    ("GET", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                        if let Some(data) = st.lock().unwrap().get(p).cloned() {
                            ("200 OK", "application/json", data)
                        } else {
                            ("404 Not Found", "application/json", b"{}".to_vec())
                        }
                    }
                    _ => ("404 Not Found", "application/json", b"{}".to_vec()),
                };

                let resp_hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(resp_hdr.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });

    let td = TempDir::new().unwrap();
    let scope = "7777777777777777777777777777777777777777777777777777777777777777";
    let mut mf_entries = Vec::new();
    let mut expected = Vec::new();
    for i in 0..4u8 {
        let key = format!("{:02x}{}.o", i, "face00".repeat(10) + "aa");
        let payload = format!("cap-fallback-blob-{i}").into_bytes();
        let src_f = td.path().join(&key);
        fs::write(&src_f, &payload).unwrap();
        let (wire, sha) =
            crate::direct_remote::pack_direct_cas_entry("clang", &key, &src_f, 1).unwrap();
        blob_store
            .lock()
            .unwrap()
            .insert(format!("/v1/direct-cas/blob/clang/{key}"), wire.clone());
        mf_entries.push(crate::direct_remote::DirectCasManifestEntry {
            bucket: "clang".into(),
            key: key.clone(),
            size_bytes: wire.len() as u64,
            blob_sha256: Some(sha),
        });
        expected.push((key, payload));
    }
    let mf = DirectCasManifest {
        scope_key: scope.into(),
        updated_at: 1,
        entries: mf_entries,
    };
    blob_store.lock().unwrap().insert(
        format!("/v1/direct-cas/manifest/{scope}"),
        serde_json::to_vec(&mf).unwrap(),
    );

    let cas_dst = td.path().join("cas-dst");
    fs::create_dir_all(&cas_dst).unwrap();
    let cli =
        DirectRemoteCasClient::new(DirectRemoteCasConfig::new(format!("http://{addr}"))).unwrap();
    let (pulled, _) = cli
        .prefetch_scopes(&[scope.to_string()], &cas_dst, None)
        .await
        .unwrap();
    assert_eq!(pulled.remote_cas_pulled, 4);
    assert_eq!(
        single_gets.load(Ordering::SeqCst),
        2,
        "2 blobs omitted by fetch-batch cap must fall back to single GET"
    );
    for (key, payload) in &expected {
        assert_eq!(fs::read(cas_dst.join("clang").join(key)).unwrap(), *payload);
    }

    srv.abort();
}
