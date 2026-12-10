use super::*;
use crate::direct_remote::{pack_direct_cas_entry, DirectRemoteCasConfig};
use crate::s3::{sha256_hex_to_base64, S3Client, S3Config};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Mutex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_http_request(
    sock: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => n,
        };
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = hdr_str.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

#[test]
fn presigned_url_validation_enforces_https_and_rejects_credentials_and_link_local() {
    assert!(validate_presigned_cas_url("https://r2.example.com/bucket/obj?sig=1", false).is_ok());
    assert!(validate_presigned_cas_url("http://r2.example.com/bucket/obj", false).is_err());
    assert!(validate_presigned_cas_url("http://127.0.0.1:9000/obj", false).is_err());
    assert!(validate_presigned_cas_url("https://127.0.0.1:9000/obj", false).is_err());
    assert!(validate_presigned_cas_url("https://[::1]:9000/obj", false).is_err());
    assert!(validate_presigned_cas_url("https://[::ffff:127.0.0.1]/obj", false).is_err());
    assert!(validate_presigned_cas_url("http://127.0.0.1:9000/obj", true).is_ok());
    assert!(validate_presigned_cas_url("https://user:pass@r2.example.com/obj", false).is_err());
    assert!(validate_presigned_cas_url("https://169.254.169.254/latest/meta-data", false).is_err());
    assert!(validate_presigned_cas_url("http://169.254.169.254/latest/meta-data", true).is_err());
    assert!(
        validate_presigned_cas_url("https://[::ffff:169.254.169.254]/latest/meta-data", false)
            .is_err()
    );
    assert!(
        validate_presigned_cas_url("http://[::ffff:169.254.169.254]/latest/meta-data", true)
            .is_err()
    );
    assert!(validate_presigned_cas_url("https://[fe80::1]/obj", false).is_err());
    assert!(validate_presigned_cas_url("https://0.0.0.0/obj", false).is_err());
    assert!(validate_presigned_cas_url("http://0.0.0.0/obj", true).is_err());
    assert!(validate_presigned_cas_url("https://[::]/obj", false).is_err());
    assert!(validate_presigned_cas_url("https://[::ffff:0.0.0.0]/obj", false).is_err());
    assert!(base_url_allows_http_loopback("http://127.0.0.1:8080"));
    assert!(!base_url_allows_http_loopback("https://cloud.xcloom.dev"));
}

#[tokio::test]
async fn presigned_client_refuses_302_redirects_and_rejects_corrupt_manifest_cache() {
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sh_srv = Arc::clone(&secret_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let sh = Arc::clone(&sh_srv);
            tokio::spawn(async move {
                let Some((_method, path, _headers, _body)) = read_http_request(&mut sock).await
                else {
                    return;
                };
                if path == "/secret" {
                    sh.fetch_add(1, AtomicOrdering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleak")
                        .await;
                } else {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let http = build_direct_cas_http_client(4).unwrap();
    let desc = DirectCasPresignedUrl {
        bucket: "clang".into(),
        key: "4444444444444444444444444444444444444444444444444444444444444444.o".into(),
        url: format!("http://{addr}/redir"),
        headers: BTreeMap::new(),
        expected_sha256: None,
        max_bytes: Some(1024),
    };
    assert!(
        download_presigned_blob_verified(&http, &desc, None, true)
            .await
            .is_err(),
        "302 redirect on presigned GET must fail closed"
    );
    assert!(
        upload_presigned_blob(&http, &desc, b"payload".to_vec(), true)
            .await
            .is_err(),
        "302 redirect on presigned PUT must fail closed"
    );
    assert_eq!(
        secret_hits.load(AtomicOrdering::SeqCst),
        0,
        "presigned HTTP client must never follow 3xx redirects"
    );

    // Corrupted cached manifest file fails manifest_sha256 verification and is ignored cleanly.
    let td = TempDir::new().unwrap();
    let scope = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let mf = DirectCasManifest {
        scope_key: scope.into(),
        updated_at: 42,
        entries: Vec::new(),
    };
    save_cached_scope_manifest(td.path(), scope, Some("\"etag-1\"".into()), &mf);
    assert!(load_cached_scope_manifest(td.path(), scope).is_some());
    let cache_path = manifest_cache_file(td.path(), scope);
    let tampered = fs::read_to_string(&cache_path)
        .unwrap()
        .replace("\"updated_at\":42", "\"updated_at\":99");
    fs::write(&cache_path, tampered).unwrap();
    assert!(
        load_cached_scope_manifest(td.path(), scope).is_none(),
        "tampered cached manifest must fail manifest_sha256 verification"
    );

    srv.abort();
}

#[tokio::test]
async fn presigned_direct_put_get_roundtrip_and_corrupt_download_rejection() {
    let scope = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let key = "1111111111111111111111111111111111111111111111111111111111111111.o";

    #[derive(Default)]
    struct MockState {
        r2_blobs: HashMap<String, Vec<u8>>,
        manifests: HashMap<String, DirectCasManifest>,
        presigned_put_hits: usize,
        presigned_get_hits: usize,
        proxy_batch_hits: usize,
        commit_hits: usize,
        r2_saw_auth_header: bool,
        corrupt_next_get: bool,
        manifest_etag: String,
        manifest_304_hits: usize,
        manifest_200_hits: usize,
    }

    let state = Arc::new(Mutex::new(MockState {
        manifest_etag: "\"mf-etag-v1\"".to_string(),
        ..Default::default()
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = Arc::clone(&state);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&st_srv);
            tokio::spawn(async move {
                let Some((method, path, headers, body)) = read_http_request(&mut sock).await else {
                    return;
                };
                if path.starts_with("/r2/") {
                    if headers.contains_key("authorization") {
                        st.lock().unwrap().r2_saw_auth_header = true;
                    }
                    match method.as_str() {
                        "PUT" => {
                            {
                                let mut g = st.lock().unwrap();
                                g.presigned_put_hits += 1;
                                g.r2_blobs.insert(path.clone(), body);
                            }
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        "GET" => {
                            let data_opt = {
                                let mut g = st.lock().unwrap();
                                g.presigned_get_hits += 1;
                                let mut data = g.r2_blobs.get(&path).cloned();
                                if g.corrupt_next_get {
                                    g.corrupt_next_get = false;
                                    if let Some(ref mut d) = data
                                        && let Some(first) = d.first_mut()
                                    {
                                        *first ^= 0xff;
                                    }
                                }
                                data
                            };
                            if let Some(data) = data_opt {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                                let _ = sock.write_all(&data).await;
                            } else {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        _ => {}
                    }
                    return;
                }

                match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/direct-cas/missing") => {
                        let refs: Vec<DirectCasRef> = serde_json::from_slice(&body).unwrap();
                        let missing: Vec<DirectCasRef> = {
                            let g = st.lock().unwrap();
                            refs.into_iter()
                                .filter(|r| {
                                    !g.r2_blobs
                                        .contains_key(&format!("/r2/{}/{}", r.bucket, r.key))
                                })
                                .collect()
                        };
                        let payload = serde_json::to_vec(&DirectCasMissingWireResponse {
                            missing,
                            presigned_uploads: Vec::new(),
                            presign_batch: true,
                        })
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("POST", "/v1/direct-cas/presign-batch") => {
                        let req: DirectCasPresignBatchRequest =
                            serde_json::from_slice(&body).unwrap();
                        let mut out = DirectCasPresignBatchResponse::default();
                        for ent in req.entries {
                            let r2_path = format!("/r2/{}/{}", ent.bucket, ent.key);
                            let mut hdrs = BTreeMap::new();
                            if let Some(ref sha) = ent.wire_sha256
                                && let Ok(b64) = sha256_hex_to_base64(sha)
                            {
                                hdrs.insert("x-amz-checksum-sha256".into(), b64);
                            }
                            let desc = DirectCasPresignedUrl {
                                bucket: ent.bucket,
                                key: ent.key,
                                url: format!("http://{addr}{r2_path}"),
                                headers: hdrs,
                                expected_sha256: ent.wire_sha256,
                                max_bytes: Some(1024 * 1024),
                            };
                            match req.op {
                                DirectCasPresignOp::Put => out.presigned_uploads.push(desc),
                                DirectCasPresignOp::Get => out.presigned_downloads.push(desc),
                            }
                        }
                        let payload = serde_json::to_vec(&out).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("POST", "/v1/direct-cas/commit-batch") => {
                        let req: DirectCasCommitBatchRequest =
                            serde_json::from_slice(&body).unwrap();
                        st.lock().unwrap().commit_hits += 1;
                        let payload = serde_json::to_vec(&DirectCasCommitBatchResponse {
                            ok: true,
                            committed: req.entries.len(),
                            committed_entries: req.entries,
                        })
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("POST", "/v1/direct-cas/blobs/batch")
                    | ("POST", "/v1/direct-cas/blobs/fetch-batch") => {
                        st.lock().unwrap().proxy_batch_hits += 1;
                        let _ = sock
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    ("PUT", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                        let sk = p
                            .trim_start_matches("/v1/direct-cas/manifest/")
                            .split('?')
                            .next()
                            .unwrap()
                            .to_string();
                        let mf: DirectCasManifest = serde_json::from_slice(&body).unwrap();
                        let cnt = mf.entries.len();
                        st.lock().unwrap().manifests.insert(sk.clone(), mf);
                        let payload = serde_json::to_vec(&crate::DirectCasManifestPutResponse {
                            ok: true,
                            scope_key: sk,
                            entry_count: cnt,
                        })
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("GET", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                        let sk = p.trim_start_matches("/v1/direct-cas/manifest/").to_string();
                        let (mf_opt, etag, matched) = {
                            let mut g = st.lock().unwrap();
                            let etag = g.manifest_etag.clone();
                            let inm = headers.get("if-none-match").cloned();
                            if inm.as_deref() == Some(etag.as_str())
                                && g.manifests.contains_key(&sk)
                            {
                                g.manifest_304_hits += 1;
                                (None, etag, true)
                            } else {
                                let mf = g.manifests.get(&sk).cloned();
                                if mf.is_some() {
                                    g.manifest_200_hits += 1;
                                }
                                (mf, etag, false)
                            }
                        };
                        if matched {
                            let resp = format!(
                                "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\n{}: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                DIRECT_CAS_PRESIGN_CAPABILITY_HEADER
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else if let Some(mf) = mf_opt {
                            let payload = serde_json::to_vec(&mf).unwrap();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\n{}: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                DIRECT_CAS_PRESIGN_CAPABILITY_HEADER,
                                payload.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&payload).await;
                        } else {
                            let _ = sock
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                    _ => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let td = TempDir::new().unwrap();
    let src_cas = td.path().join("src-cas");
    fs::create_dir_all(src_cas.join("clang")).unwrap();
    fs::write(src_cas.join("clang").join(key), b"compiled-object-bytes").unwrap();

    let mut cfg = DirectRemoteCasConfig::new(format!("http://{addr}"));
    cfg.bearer_token = Some("secret-xcloom-token".into());
    let client = DirectRemoteCasClient::new(cfg).unwrap();

    // 1. Push uses direct presigned PUT (zero proxy batch, zero auth header leaked to R2!) + commit-batch.
    let push_stats = client
        .push_after_build(&src_cas, None, None, Some(scope), None, &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(push_stats.remote_cas_pushed, 1);
    assert_eq!(push_stats.presigned_pushed, 1);
    {
        let g = state.lock().unwrap();
        assert_eq!(g.presigned_put_hits, 1);
        assert_eq!(g.commit_hits, 1);
        assert_eq!(g.proxy_batch_hits, 0);
        assert!(
            !g.r2_saw_auth_header,
            "Bearer token must NEVER leak to presigned R2 URLs"
        );
    }

    // 2. Corrupted presigned download body is rejected by single-pass SHA-256 check with ZERO CAS corruption!
    let corrupt_cas = td.path().join("corrupt-cas");
    state.lock().unwrap().corrupt_next_get = true;
    let err = client
        .prefetch_scopes(&[scope.to_string()], &corrupt_cas, None)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("XCLOOM-DIRECT-CAS-INTEGRITY"),
        "expected integrity failure on corrupted presigned download, got: {err:#}"
    );
    assert!(
        !corrupt_cas.join("clang").join(key).exists(),
        "corrupted presigned download must never be committed into local CAS"
    );

    // 3. Clean presigned download succeeds and commits bit-for-bit verified entry.
    let dst_cas = td.path().join("dst-cas");
    let (pull1, _) = client
        .prefetch_scopes(&[scope.to_string()], &dst_cas, None)
        .await
        .unwrap();
    assert_eq!(pull1.remote_cas_pulled, 1);
    assert_eq!(pull1.presigned_pulled, 1);
    assert_eq!(pull1.manifest_not_modified_hits, 0);
    assert_eq!(
        fs::read(dst_cas.join("clang").join(key)).unwrap(),
        b"compiled-object-bytes"
    );

    // 4. Probe-gated manifest ETag / 304 Not Modified short-circuits on second prefetch:
    //    ZERO manifest body bytes downloaded AND ZERO blob downloads!
    let get_hits_before = state.lock().unwrap().presigned_get_hits;
    let (pull2, _) = client
        .prefetch_scopes(&[scope.to_string()], &dst_cas, None)
        .await
        .unwrap();
    assert_eq!(pull2.manifest_not_modified_hits, 1);
    assert_eq!(pull2.skipped_local, 1);
    assert_eq!(pull2.remote_cas_pulled, 0);
    {
        let g = state.lock().unwrap();
        assert_eq!(g.manifest_304_hits, 1);
        assert_eq!(g.presigned_get_hits, get_hits_before);
    }

    srv.abort();
}

#[tokio::test]
async fn legacy_server_without_presign_endpoints_falls_back_seamlessly_to_proxy() {
    let td = TempDir::new().unwrap();
    let srv_root = td.path().join("srv-cas");
    let mut srv_cfg =
        crate::DirectCasHttpServerConfig::new(srv_root, "127.0.0.1:0".parse().unwrap());
    srv_cfg.tokens = vec![crate::CasAuthToken::pinned(
        "legacy-tok",
        "team-legacy",
        false,
    )];
    let mut srv = crate::start_direct_cas_http_server(srv_cfg).await.unwrap();

    let scope = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let key = "2222222222222222222222222222222222222222222222222222222222222222.o";
    let src_cas = td.path().join("src");
    fs::create_dir_all(src_cas.join("clang")).unwrap();
    fs::write(src_cas.join("clang").join(key), b"legacy-proxy-payload").unwrap();

    let mut client_cfg = DirectRemoteCasConfig::new(srv.base_url.clone());
    client_cfg.bearer_token = Some("legacy-tok".into());
    let client = DirectRemoteCasClient::new(client_cfg).unwrap();
    let pushed = client
        .push_after_build(&src_cas, None, None, Some(scope), None, &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(pushed.remote_cas_pushed, 1);
    assert_eq!(pushed.presigned_pushed, 0);

    let dst_cas = td.path().join("dst");
    let (pulled, _) = client
        .prefetch_scopes(&[scope.to_string()], &dst_cas, None)
        .await
        .unwrap();
    assert_eq!(pulled.remote_cas_pulled, 1);
    assert_eq!(pulled.presigned_pulled, 0);
    assert_eq!(
        fs::read(dst_cas.join("clang").join(key)).unwrap(),
        b"legacy-proxy-payload"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn s3_probe_gated_checksum_head_verification_and_manifest_head_short_circuit() {
    let td = TempDir::new().unwrap();
    let key = "3333333333333333333333333333333333333333333333333333333333333333.o";
    let scope = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let file_path = td.path().join(key);
    fs::write(&file_path, b"s3-verified-payload").unwrap();
    let (wire_bytes, wire_sha) = pack_direct_cas_entry("clang", key, &file_path, 1).unwrap();
    let wire_b64 = sha256_hex_to_base64(&wire_sha).unwrap();

    let mf = DirectCasManifest {
        scope_key: scope.into(),
        updated_at: 10,
        entries: vec![DirectCasManifestEntry {
            bucket: "clang".into(),
            key: key.into(),
            size_bytes: wire_bytes.len() as u64,
            blob_sha256: Some(wire_sha.clone()),
        }],
    };
    let mf_bytes = serde_json::to_vec(&mf).unwrap();

    let head_count = Arc::new(AtomicUsize::new(0));
    let get_mf_count = Arc::new(AtomicUsize::new(0));
    let get_obj_count = Arc::new(AtomicUsize::new(0));
    let reject_bad_checksum = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let hc = Arc::clone(&head_count);
    let gmc = Arc::clone(&get_mf_count);
    let goc = Arc::clone(&get_obj_count);
    let rbc = Arc::clone(&reject_bad_checksum);
    let wb = wire_bytes.clone();
    let wb64 = wire_b64.clone();
    let mfb = mf_bytes.clone();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hc = Arc::clone(&hc);
            let gmc = Arc::clone(&gmc);
            let goc = Arc::clone(&goc);
            let rbc = Arc::clone(&rbc);
            let wb = wb.clone();
            let wb64 = wb64.clone();
            let mfb = mfb.clone();
            tokio::spawn(async move {
                let Some((method, path, headers, body)) = read_http_request(&mut sock).await else {
                    return;
                };
                if path.contains("probe-checksum") {
                    if method == "DELETE" {
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if method == "PUT" {
                        let expected_b64 =
                            sha256_hex_to_base64(&hex::encode(Sha256::digest(&body))).unwrap();
                        let sent = headers
                            .get("x-amz-checksum-sha256")
                            .cloned()
                            .unwrap_or_default();
                        if rbc.load(AtomicOrdering::SeqCst) && sent != expected_b64 {
                            let xml = b"<Error><Code>BadDigest</Code><Message>Checksum mismatch</Message></Error>";
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                xml.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(xml).await;
                        } else {
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        return;
                    }
                }
                if path.contains("manifests/") {
                    match method.as_str() {
                        "HEAD" => {
                            hc.fetch_add(1, AtomicOrdering::SeqCst);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"s3-mf-1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                mfb.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "GET" => {
                            gmc.fetch_add(1, AtomicOrdering::SeqCst);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"s3-mf-1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                mfb.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&mfb).await;
                        }
                        _ => {}
                    }
                    return;
                }
                match method.as_str() {
                    "HEAD" => {
                        hc.fetch_add(1, AtomicOrdering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"obj-1\"\r\nContent-Length: {}\r\nx-amz-checksum-sha256: {wb64}\r\nConnection: close\r\n\r\n",
                            wb.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    "GET" => {
                        goc.fetch_add(1, AtomicOrdering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"obj-1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            wb.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&wb).await;
                    }
                    _ => {}
                }
            });
        }
    });

    let s3_cfg = S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "cas-bkt".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    };
    let s3 = S3Client::new(s3_cfg.clone()).unwrap();

    // 1. Negative self-test confirms endpoint enforces x-amz-checksum-sha256 (returns true).
    assert!(s3
        .probe_checksum_enforcement("probe-checksum")
        .await
        .unwrap());
    // 2. Metadata-only HEAD verification succeeds with ZERO object GET bytes!
    assert!(s3
        .verify_object_sha256_probe_gated(
            "blobs/clang/obj",
            wire_bytes.len() as u64,
            &wire_sha,
            true
        )
        .await
        .unwrap());
    assert_eq!(get_obj_count.load(AtomicOrdering::SeqCst), 0);
    // 3. When endpoint does NOT enforce checksums, probe returns false and verify falls back to streaming GET.
    reject_bad_checksum.store(false, AtomicOrdering::SeqCst);
    assert!(!s3
        .probe_checksum_enforcement("probe-checksum")
        .await
        .unwrap());
    assert!(s3
        .verify_object_sha256_probe_gated(
            "blobs/clang/obj",
            wire_bytes.len() as u64,
            &wire_sha,
            false
        )
        .await
        .unwrap());
    assert_eq!(get_obj_count.load(AtomicOrdering::SeqCst), 1);

    // 4. S3 manifest probe-gated HEAD short-circuits full manifest GET on second prefetch!
    let cas_dir = td.path().join("s3-cas-dir");
    let direct_s3 = DirectRemoteCasClient::new_with_s3(s3_cfg, "team", true, 4).unwrap();
    let (p1, _) = direct_s3
        .prefetch_scopes(&[scope.to_string()], &cas_dir, None)
        .await
        .unwrap();
    assert_eq!(p1.remote_cas_pulled, 1);
    assert_eq!(get_mf_count.load(AtomicOrdering::SeqCst), 1);

    let (p2, _) = direct_s3
        .prefetch_scopes(&[scope.to_string()], &cas_dir, None)
        .await
        .unwrap();
    assert_eq!(p2.manifest_not_modified_hits, 1);
    assert_eq!(p2.skipped_local, 1);
    assert_eq!(
        get_mf_count.load(AtomicOrdering::SeqCst),
        1,
        "HEAD ETag match must skip redundant full manifest GET"
    );

    srv.abort();
}

#[tokio::test]
async fn red_first_p1_3_s3_manifest_merge_never_issues_unconditional_put_after_412s() {
    let scope = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
    let existing_mf = DirectCasManifest {
        scope_key: scope.into(),
        updated_at: 1,
        entries: vec![DirectCasManifestEntry {
            bucket: "spm-mod".into(),
            key: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            size_bytes: 100,
            blob_sha256: Some("aa".repeat(32)),
        }],
    };
    let existing_bytes = serde_json::to_vec(&existing_mf).unwrap();

    #[derive(Default)]
    struct ConflictS3 {
        put_if_matches: Vec<Option<String>>,
    }
    let state = Arc::new(Mutex::new(ConflictS3::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = Arc::clone(&state);
    let eb = existing_bytes.clone();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&st_srv);
            let data = eb.clone();
            tokio::spawn(async move {
                let Some((method, _path, headers, _body)) = read_http_request(&mut sock).await
                else {
                    return;
                };
                match method.as_str() {
                    "GET" => {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"etag-live\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&data).await;
                    }
                    "PUT" => {
                        let if_match = headers.get("if-match").cloned();
                        let count = {
                            let mut g = st.lock().unwrap();
                            g.put_if_matches.push(if_match.clone());
                            g.put_if_matches.len()
                        };
                        let status = if count <= 4 || if_match.is_some() {
                            "412 Precondition Failed"
                        } else {
                            "200 OK"
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    _ => {}
                }
            });
        }
    });

    let cli = DirectRemoteCasClient::new_with_s3(
        S3Config {
            endpoint: format!("http://{addr}"),
            region: "auto".into(),
            bucket: "cas-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        },
        "team",
        false,
        4,
    )
    .unwrap();

    let res = cli
        .put_manifest_with_options(
            scope,
            vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: "2222222222222222222222222222222222222222222222222222222222222222".into(),
                size_bytes: 200,
                blob_sha256: Some("bb".repeat(32)),
            }],
            true,
        )
        .await;

    let seen = state.lock().unwrap().put_if_matches.clone();
    srv.abort();

    assert!(
        res.is_err(),
        "S3 ?merge=1 must return a retryable conflict error instead of clobbering after 412s, got: {res:?}"
    );
    assert!(
        seen.iter().all(|h| h.is_some()),
        "S3 ?merge=1 must NEVER issue an unconditional PUT without If-Match, saw: {seen:?}"
    );
}

#[tokio::test]
async fn red_first_p1_3_cas_merges_preserve_blob_sha256_and_prioritize_incoming_on_overflow() {
    let scope = "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2";
    let key1 = "1111111111111111111111111111111111111111111111111111111111111111";
    let sha1 = "aa".repeat(32);

    // 1. DirectRemoteCasBackend::File ?merge=1 must preserve Some(blob_sha256) & wire size_bytes.
    let td = TempDir::new().unwrap();
    let file_root = td.path().join("file-cas");
    let file_cli = DirectRemoteCasClient::new(DirectRemoteCasConfig {
        base_url: format!("file://{}", file_root.display()),
        ..DirectRemoteCasConfig::default()
    })
    .unwrap();
    file_cli
        .put_manifest_with_options(
            scope,
            vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: key1.into(),
                size_bytes: 100,
                blob_sha256: Some(sha1.clone()),
            }],
            true,
        )
        .await
        .unwrap();
    file_cli
        .put_manifest_with_options(
            scope,
            vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: key1.into(),
                size_bytes: 9999,
                blob_sha256: None,
            }],
            true,
        )
        .await
        .unwrap();
    let got_file = file_cli.get_manifest(scope).await.unwrap().unwrap();
    assert_eq!(got_file.entries.len(), 1);
    assert_eq!(
        got_file.entries[0].blob_sha256.as_deref(),
        Some(sha1.as_str()),
        "file:// ?merge=1 must preserve existing Some(blob_sha256)"
    );
    assert_eq!(
        got_file.entries[0].size_bytes, 100,
        "file:// ?merge=1 must preserve existing wire size_bytes"
    );

    // 2. Open-core http_server ?merge=1 must preserve Some(blob_sha256) & wire size_bytes.
    let srv_root = td.path().join("http-cas");
    let mut srv_cfg =
        crate::DirectCasHttpServerConfig::new(srv_root, "127.0.0.1:0".parse().unwrap());
    srv_cfg.tokens = vec![crate::CasAuthToken::pinned("merge-tok", "team-m", false)];
    let mut srv = crate::start_direct_cas_http_server(srv_cfg).await.unwrap();
    let mut http_cfg = DirectRemoteCasConfig::new(srv.base_url.clone());
    http_cfg.bearer_token = Some("merge-tok".into());
    let http_cli = DirectRemoteCasClient::new(http_cfg).unwrap();

    // Seed blob so http_server.has_live_blob keeps the entry during merge.
    let blob_dir = td.path().join("blob-src");
    fs::create_dir_all(&blob_dir).unwrap();
    let entry_dir = blob_dir.join(key1);
    fs::create_dir_all(&entry_dir).unwrap();
    fs::write(entry_dir.join("M.swiftmodule"), b"spm-module-bytes").unwrap();
    let pushed = http_cli
        .push_blob("spm-mod", key1, &entry_dir)
        .await
        .unwrap();
    http_cli
        .put_manifest_with_options(
            scope,
            vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: key1.into(),
                size_bytes: pushed.size_bytes,
                blob_sha256: Some(pushed.blob_sha256.clone()),
            }],
            true,
        )
        .await
        .unwrap();
    http_cli
        .put_manifest_with_options(
            scope,
            vec![DirectCasManifestEntry {
                bucket: "spm-mod".into(),
                key: key1.into(),
                size_bytes: 9999,
                blob_sha256: None,
            }],
            true,
        )
        .await
        .unwrap();
    let got_http = http_cli.get_manifest(scope).await.unwrap().unwrap();
    assert_eq!(got_http.entries.len(), 1);
    assert_eq!(
        got_http.entries[0].blob_sha256.as_deref(),
        Some(pushed.blob_sha256.as_str()),
        "http_server ?merge=1 must preserve existing Some(blob_sha256)"
    );
    assert_eq!(
        got_http.entries[0].size_bytes, pushed.size_bytes,
        "http_server ?merge=1 must preserve existing wire size_bytes"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn p0_5_older_server_already_present_without_entries_emits_none_sha() {
    let scope = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
    let key = "9999999999999999999999999999999999999999999999999999999999999999.o";
    let published_manifest: Arc<Mutex<Option<DirectCasManifest>>> = Arc::new(Mutex::new(None));
    let pm_srv = Arc::clone(&published_manifest);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let pm = Arc::clone(&pm_srv);
            tokio::spawn(async move {
                let Some((method, path, _headers, body)) = read_http_request(&mut sock).await
                else {
                    return;
                };
                match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/direct-cas/missing") => {
                        let refs: Vec<DirectCasRef> = serde_json::from_slice(&body).unwrap();
                        let payload = serde_json::to_vec(&DirectCasMissingWireResponse {
                            missing: refs,
                            presigned_uploads: Vec::new(),
                            presign_batch: true,
                        })
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("POST", "/v1/direct-cas/presign-batch") => {
                        // Older server returns `already_present` WITHOUT `already_present_entries`.
                        let req: DirectCasPresignBatchRequest =
                            serde_json::from_slice(&body).unwrap();
                        let payload = serde_json::to_vec(&DirectCasPresignBatchResponse {
                            already_present: req
                                .entries
                                .into_iter()
                                .map(|e| DirectCasRef {
                                    bucket: e.bucket,
                                    key: e.key,
                                })
                                .collect(),
                            already_present_entries: Vec::new(),
                            ..Default::default()
                        })
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("PUT", p) if p.starts_with("/v1/direct-cas/manifest/") => {
                        let mf: DirectCasManifest = serde_json::from_slice(&body).unwrap();
                        let cnt = mf.entries.len();
                        let sk = mf.scope_key.clone();
                        *pm.lock().unwrap() = Some(mf);
                        let payload = serde_json::to_vec(&crate::DirectCasManifestPutResponse {
                            ok: true,
                            scope_key: sk,
                            entry_count: cnt,
                        })
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    _ => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let td = TempDir::new().unwrap();
    let src_cas = td.path().join("src");
    fs::create_dir_all(src_cas.join("clang")).unwrap();
    fs::write(src_cas.join("clang").join(key), b"older-server-payload").unwrap();

    let client =
        DirectRemoteCasClient::new(DirectRemoteCasConfig::new(format!("http://{addr}"))).unwrap();
    client
        .push_after_build(&src_cas, None, None, Some(scope), None, &BTreeMap::new())
        .await
        .unwrap();
    srv.abort();

    let mf = published_manifest
        .lock()
        .unwrap()
        .clone()
        .expect("manifest must be published");
    assert_eq!(mf.entries.len(), 1);
    assert_eq!(
        mf.entries[0].blob_sha256, None,
        "when older server omits already_present_entries, client must emit blob_sha256: None instead of unverified local wire SHA"
    );
}

#[tokio::test]
async fn p0_5_probe_checksum_enforcement_two_step_never_sends_if_none_match_and_validates_error_code(
) {
    #[derive(Clone, Copy, PartialEq)]
    enum ProbeMode {
        Deny403,
        BadRequestOther,
        EnforceSha256Mismatch,
        EnforceMinioChecksumMismatch,
    }
    let mode = Arc::new(Mutex::new(ProbeMode::Deny403));
    let saw_if_none_match = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let deletes = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mode_srv = Arc::clone(&mode);
    let inm_srv = Arc::clone(&saw_if_none_match);
    let del_srv = Arc::clone(&deletes);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mode = Arc::clone(&mode_srv);
            let inm = Arc::clone(&inm_srv);
            let del = Arc::clone(&del_srv);
            tokio::spawn(async move {
                let Some((method, _path, headers, body)) = read_http_request(&mut sock).await
                else {
                    return;
                };
                if method == "DELETE" {
                    del.fetch_add(1, AtomicOrdering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
                if headers.contains_key("if-none-match") {
                    inm.store(true, AtomicOrdering::SeqCst);
                }
                let expected_b64 =
                    sha256_hex_to_base64(&hex::encode(Sha256::digest(&body))).unwrap();
                let sent = headers
                    .get("x-amz-checksum-sha256")
                    .cloned()
                    .unwrap_or_default();
                let cur_mode = *mode.lock().unwrap();
                match cur_mode {
                    ProbeMode::Deny403 => {
                        let xml = b"<Error><Code>AccessDenied</Code></Error>";
                        let resp = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            xml.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(xml).await;
                    }
                    ProbeMode::BadRequestOther => {
                        if sent == expected_b64 {
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let xml = b"<Error><Code>InvalidArgument</Code></Error>";
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                xml.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(xml).await;
                        }
                    }
                    ProbeMode::EnforceSha256Mismatch | ProbeMode::EnforceMinioChecksumMismatch => {
                        if sent == expected_b64 {
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let xml: &[u8] = if cur_mode == ProbeMode::EnforceSha256Mismatch {
                                b"<Error><Code>XAmzContentSHA256Mismatch</Code></Error>"
                            } else {
                                // MinIO's code for a wrong x-amz-checksum-* header.
                                b"<Error><Code>XAmzContentChecksumMismatch</Code></Error>"
                            };
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                xml.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(xml).await;
                        }
                    }
                }
            });
        }
    });

    let s3 = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "bkt".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    })
    .unwrap();

    assert!(!s3
        .probe_checksum_enforcement("_xcloom/probe")
        .await
        .unwrap());
    *mode.lock().unwrap() = ProbeMode::BadRequestOther;
    assert!(!s3
        .probe_checksum_enforcement("_xcloom/probe")
        .await
        .unwrap());
    *mode.lock().unwrap() = ProbeMode::EnforceSha256Mismatch;
    assert!(s3
        .probe_checksum_enforcement("_xcloom/probe")
        .await
        .unwrap());
    *mode.lock().unwrap() = ProbeMode::EnforceMinioChecksumMismatch;
    assert!(s3
        .probe_checksum_enforcement("_xcloom/probe")
        .await
        .unwrap());

    assert!(
        !saw_if_none_match.load(AtomicOrdering::SeqCst),
        "probe_checksum_enforcement must NEVER send If-None-Match: *"
    );
    assert_eq!(
        deletes.load(AtomicOrdering::SeqCst),
        3,
        "positive control probe PUT must be cleaned up with DELETE"
    );
    srv.abort();
}

#[tokio::test]
async fn p1_3_file_manifest_merge_uses_advisory_flock_and_overflow_prioritizes_incoming() {
    // 1. Cap overflow prioritizes incoming entries (e.g. swift-wmo) over older lower-sorted entries (clang).
    let existing = vec![
        DirectCasManifestEntry {
            bucket: "clang".into(),
            key: format!("{}.o", "1".repeat(64)),
            size_bytes: 10,
            blob_sha256: Some("a".repeat(64)),
        },
        DirectCasManifestEntry {
            bucket: "clang".into(),
            key: format!("{}.o", "2".repeat(64)),
            size_bytes: 20,
            blob_sha256: Some("b".repeat(64)),
        },
    ];
    let incoming = vec![DirectCasManifestEntry {
        bucket: "swift-wmo".into(),
        key: "3".repeat(64),
        size_bytes: 30,
        blob_sha256: Some("c".repeat(64)),
    }];
    let capped =
        crate::direct_batch::merge_manifest_entries_preserving_metadata(&existing, &incoming, 2);
    assert_eq!(capped.len(), 2);
    assert!(
        capped.iter().any(|e| e.bucket == "swift-wmo"),
        "cap overflow must keep incoming swift-wmo entry over older clang entry"
    );

    // 2. DirectRemoteCasBackend::File ?merge=1 acquires advisory flock on <root>/manifests/<scope>.lock.
    let td = TempDir::new().unwrap();
    let root = td.path().join("file-flock-cas");
    let scope = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";
    let manifests_dir = root.join("manifests");
    fs::create_dir_all(&manifests_dir).unwrap();
    let lock_path = manifests_dir.join(format!("{scope}.lock"));
    let holder = xcloom_core::fs_safe::LockedFile::lock_exclusive(
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap(),
    )
    .unwrap();

    let cli = DirectRemoteCasClient::new(DirectRemoteCasConfig {
        base_url: format!("file://{}", root.display()),
        ..DirectRemoteCasConfig::default()
    })
    .unwrap();
    let cli_bg = cli.clone();
    let writer = tokio::spawn(async move {
        cli_bg
            .put_manifest_with_options(
                scope,
                vec![DirectCasManifestEntry {
                    bucket: "spm-mod".into(),
                    key: "4".repeat(64),
                    size_bytes: 40,
                    blob_sha256: Some("d".repeat(64)),
                }],
                true,
            )
            .await
    });
    // While we hold the exclusive flock, the manifest file must NOT be written yet.
    tokio::task::yield_now().await;
    assert!(
        !manifests_dir.join(format!("{scope}.json")).exists(),
        "file:// ?merge=1 must wait on exclusive flock before writing manifest"
    );
    drop(holder);
    let put_res = writer.await.unwrap().unwrap();
    assert_eq!(put_res.entry_count, 1);

    // Concurrent file:// merges preserve all disjoint entries.
    let mut handles = Vec::new();
    for i in 0..8usize {
        let c = cli.clone();
        let k = format!("{i:064x}");
        handles.push(tokio::spawn(async move {
            c.put_manifest_with_options(
                scope,
                vec![DirectCasManifestEntry {
                    bucket: "spm-mod".into(),
                    key: k,
                    size_bytes: 50,
                    blob_sha256: Some("e".repeat(64)),
                }],
                true,
            )
            .await
            .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let final_mf = cli.get_manifest(scope).await.unwrap().unwrap();
    assert_eq!(
        final_mf.entries.len(),
        9,
        "all concurrent file:// ?merge=1 updates must be preserved under flock"
    );
}

/// A presigned URL carries its signature in the query; transfer errors reach build logs, so
/// they must name the object and never the URL.
#[tokio::test]
async fn presigned_transfer_errors_never_carry_the_signed_url() {
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let desc = DirectCasPresignedUrl {
        bucket: "actool".into(),
        key: "7".repeat(64),
        url: format!(
            "http://127.0.0.1:{closed}/r2/actool/k?X-Amz-Credential=AKID&X-Amz-Signature=s3cr3tsig"
        ),
        headers: BTreeMap::new(),
        expected_sha256: None,
        max_bytes: None,
    };
    let http = build_direct_cas_http_client(4).unwrap();
    let put = upload_presigned_blob_with_precondition(&http, &desc, vec![1, 2, 3], true)
        .await
        .unwrap_err();
    let get = download_presigned_blob_verified_opt(&http, &desc, None, true)
        .await
        .unwrap_err();
    for err in [format!("{put:#}"), format!("{get:#}")] {
        assert!(err.contains("actool/7777"), "{err}");
        assert!(
            !err.contains("s3cr3tsig") && !err.contains("X-Amz"),
            "{err}"
        );
    }
}
