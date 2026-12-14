use super::*;
use crate::s3::S3Config;
use std::fs;
use std::sync::Mutex as StdMutex;
use tempfile::TempDir;

fn make_valid_wire_blob(td: &std::path::Path, bucket: &str, key: &str, bytes: &[u8]) -> Vec<u8> {
    let p = td.join(format!("blob-{bucket}-{key}"));
    fs::write(&p, bytes).unwrap();
    pack_direct_cas_entry(bucket, key, &p, 1).unwrap().0
}

fn compress_raw_frame(raw: &[u8]) -> Vec<u8> {
    let mut enc = zstd::Encoder::new(Vec::new(), 1).unwrap();
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

#[test]
fn xcb1_roundtrip_and_strict_validation_guards() {
    let td = TempDir::new().unwrap();
    let k1 = "1111111111111111111111111111111111111111111111111111111111111111.o";
    let k2 = format!("fp-{}.o", "a1b2c3d4e5f6".repeat(4));
    let w1 = make_valid_wire_blob(td.path(), "clang", k1, b"clang-object-1");
    let w2 = make_valid_wire_blob(td.path(), "perfile-swift-objs", &k2, b"swift-object-2");

    let items = vec![
        DirectCasBatchItem {
            bucket: "clang".into(),
            key: k1.into(),
            payload: w1.clone(),
        },
        DirectCasBatchItem {
            bucket: "perfile-swift-objs".into(),
            key: k2.clone(),
            payload: w2.clone(),
        },
    ];

    // 1. Roundtrip succeeds and matches bit-for-bit.
    let encoded = encode_direct_cas_batch(&items, 1).unwrap();
    let decoded = decode_direct_cas_batch(&encoded).unwrap();
    assert_eq!(decoded, items);

    // 2. Zstd-bomb guard triggers cleanly under tiny decompressed byte limit!
    let bomb_err = decode_direct_cas_batch_with_limits(&encoded, 128, 64).unwrap_err();
    assert!(
        bomb_err.to_string().contains("safety limit"),
        "unexpected zstd-bomb error: {bomb_err:#}"
    );

    // 3. Bad outer magic rejected.
    let mut bad_magic_raw = Vec::new();
    bad_magic_raw.extend_from_slice(b"BAD!");
    bad_magic_raw.extend_from_slice(&0u32.to_le_bytes());
    assert!(decode_direct_cas_batch(&compress_raw_frame(&bad_magic_raw)).is_err());

    // 4. Invalid inner XDC1 magic / non-XDC1 payload rejected.
    let mut bad_payload_raw = Vec::new();
    bad_payload_raw.extend_from_slice(DIRECT_CAS_BATCH_MAGIC);
    bad_payload_raw.extend_from_slice(&1u32.to_le_bytes());
    bad_payload_raw.extend_from_slice(&(5u16).to_le_bytes());
    bad_payload_raw.extend_from_slice(b"clang");
    bad_payload_raw.extend_from_slice(&(k1.len() as u16).to_le_bytes());
    bad_payload_raw.extend_from_slice(k1.as_bytes());
    let bogus = b"not-a-valid-xdc1-envelope";
    bad_payload_raw.extend_from_slice(&(bogus.len() as u64).to_le_bytes());
    bad_payload_raw.extend_from_slice(bogus);
    assert!(decode_direct_cas_batch(&compress_raw_frame(&bad_payload_raw)).is_err());

    // 5. Path traversal bucket or key rejected on both encode and decode.
    assert!(encode_direct_cas_batch(
        &[DirectCasBatchItem {
            bucket: "../etc".into(),
            key: k1.into(),
            payload: w1.clone(),
        }],
        1
    )
    .is_err());
    assert!(encode_direct_cas_batch(
        &[DirectCasBatchItem {
            bucket: "clang".into(),
            key: "../passwd".into(),
            payload: w1.clone(),
        }],
        1
    )
    .is_err());

    let mut trav_raw = Vec::new();
    trav_raw.extend_from_slice(DIRECT_CAS_BATCH_MAGIC);
    trav_raw.extend_from_slice(&1u32.to_le_bytes());
    trav_raw.extend_from_slice(&(6u16).to_le_bytes());
    trav_raw.extend_from_slice(b"../etc");
    trav_raw.extend_from_slice(&(k1.len() as u16).to_le_bytes());
    trav_raw.extend_from_slice(k1.as_bytes());
    trav_raw.extend_from_slice(&(w1.len() as u64).to_le_bytes());
    trav_raw.extend_from_slice(&w1);
    let trav_err = decode_direct_cas_batch(&compress_raw_frame(&trav_raw)).unwrap_err();
    assert!(
        trav_err.to_string().contains("invalid direct-cas bucket"),
        "unexpected traversal error: {trav_err:#}"
    );
}

#[tokio::test]
async fn s3_conditional_manifest_merge_retries_on_412_and_preserves_both_writers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let scope = "abababababababababababababababababababababababababababababababab";
    let initial_ent = DirectCasManifestEntry {
        bucket: "spm-mod".into(),
        key: "1111111111111111111111111111111111111111111111111111111111111111".into(),
        size_bytes: 100,
        blob_sha256: Some("aa".repeat(32)),
    };
    let concurrent_ent = DirectCasManifestEntry {
        bucket: "spm-mod".into(),
        key: "2222222222222222222222222222222222222222222222222222222222222222".into(),
        size_bytes: 200,
        blob_sha256: Some("bb".repeat(32)),
    };
    let our_ent = DirectCasManifestEntry {
        bucket: "spm-mod".into(),
        key: "3333333333333333333333333333333333333333333333333333333333333333".into(),
        size_bytes: 300,
        blob_sha256: Some("cc".repeat(32)),
    };

    struct MockS3State {
        etag: String,
        body: Vec<u8>,
        put_attempts: usize,
        seen_if_matches: Vec<Option<String>>,
        concurrent_injected: bool,
    }

    let initial_mf = DirectCasManifest {
        scope_key: scope.into(),
        updated_at: 1,
        entries: vec![initial_ent.clone()],
    };
    let concurrent_mf = DirectCasManifest {
        scope_key: scope.into(),
        updated_at: 2,
        entries: vec![initial_ent.clone(), concurrent_ent.clone()],
    };
    let concurrent_bytes = serde_json::to_vec(&concurrent_mf).unwrap();

    let state = Arc::new(StdMutex::new(MockS3State {
        etag: "\"etag-1\"".into(),
        body: serde_json::to_vec(&initial_mf).unwrap(),
        put_attempts: 0,
        seen_if_matches: Vec::new(),
        concurrent_injected: false,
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
            let conc_bytes = concurrent_bytes.clone();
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
                let method = first.split_whitespace().next().unwrap_or("");
                let mut content_len = 0usize;
                let mut if_match: Option<String> = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("if-match") {
                            if_match = Some(v.trim().to_string());
                        }
                    }
                }
                let mut body = raw[header_end..].to_vec();
                while body.len() < content_len {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(content_len);

                match method {
                    "GET" => {
                        let (data, etag) = {
                            let g = st.lock().unwrap();
                            (g.body.clone(), g.etag.clone())
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&data).await;
                    }
                    "PUT" => {
                        let status = {
                            let mut g = st.lock().unwrap();
                            g.put_attempts += 1;
                            g.seen_if_matches.push(if_match.clone());
                            // Simulate a concurrent writer committing etag-2 right before our
                            // first PUT lands!
                            if !g.concurrent_injected {
                                g.concurrent_injected = true;
                                g.etag = "\"etag-2\"".into();
                                g.body = conc_bytes;
                            }
                            if if_match.as_deref() == Some(g.etag.as_str()) {
                                g.etag = format!("\"etag-{}\"", g.put_attempts + 2);
                                g.body = body;
                                "200 OK"
                            } else {
                                "412 Precondition Failed"
                            }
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
        .put_manifest_with_options(scope, vec![our_ent.clone()], true)
        .await
        .unwrap();
    assert_eq!(res.entry_count, 3);

    let final_mf = cli.get_manifest(scope).await.unwrap().unwrap();
    let keys: BTreeSet<String> = final_mf.entries.into_iter().map(|e| e.key).collect();
    assert!(keys.contains(&initial_ent.key));
    assert!(
        keys.contains(&concurrent_ent.key),
        "concurrent writer's entry must be preserved after 412 retry"
    );
    assert!(
        keys.contains(&our_ent.key),
        "our writer's entry must be preserved after 412 retry"
    );

    let g = state.lock().unwrap();
    assert_eq!(g.put_attempts, 2);
    assert_eq!(
        g.seen_if_matches,
        vec![Some("\"etag-1\"".into()), Some("\"etag-2\"".into())]
    );

    srv.abort();
}
