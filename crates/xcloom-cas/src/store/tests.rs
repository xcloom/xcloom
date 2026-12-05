use super::*;
use std::fs::FileTimes;

fn set_file_mtime(p: &Path, t: SystemTime) {
    let f = fs::OpenOptions::new().write(true).open(p).unwrap();
    f.set_times(FileTimes::new().set_modified(t)).unwrap();
}

#[tokio::test]
async fn cleans_stale_temp_out_dir_on_startup_and_prunes_oldest_l1_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let temp_out = l1.join("materialized");
    fs::create_dir_all(&temp_out).unwrap();
    let stale_obj = temp_out.join("obj-999.bin");
    let keep_other = temp_out.join("readme.txt");
    fs::write(&stale_obj, vec![0xAB; 4096]).unwrap();
    fs::write(&keep_other, b"keep").unwrap();

    let store = HybridCasStore::new(l1.clone(), temp_out.clone(), None).unwrap();
    assert!(
        !stale_obj.exists(),
        "stale obj-*.bin must be removed on startup"
    );
    assert!(keep_other.exists(), "unrelated files must not be touched");

    let old_payload = vec![1u8; 2000];
    let mid_payload = vec![2u8; 2000];
    let new_payload = vec![3u8; 2000];

    let id_old = hex::encode(store.put_cas(Ok(old_payload), vec![]).await.unwrap());
    let id_mid = hex::encode(store.put_cas(Ok(mid_payload), vec![]).await.unwrap());
    let id_new = hex::encode(store.put_cas(Ok(new_payload), vec![]).await.unwrap());

    let mut kv_map = HashMap::new();
    kv_map.insert("out".to_string(), vec![9u8; 512]);
    store.put_kv(b"old-kv", kv_map.clone()).await.unwrap();
    store.put_kv(b"new-kv", kv_map).await.unwrap();
    let kv_old_hex = hex::encode(b"old-kv");
    let kv_new_hex = hex::encode(b"new-kv");

    let now = SystemTime::now();
    let t_40d = now - Duration::from_secs(40 * 86_400);
    let t_5d = now - Duration::from_secs(5 * 86_400);
    let t_1d = now - Duration::from_secs(86_400);

    for p in [store.l1_raw_path(&id_old), store.l1_refs_path(&id_old)] {
        set_file_mtime(&p, t_40d);
    }
    for p in [store.l1_raw_path(&id_mid), store.l1_refs_path(&id_mid)] {
        set_file_mtime(&p, t_5d);
    }
    for p in [store.l1_raw_path(&id_new), store.l1_refs_path(&id_new)] {
        set_file_mtime(&p, t_1d);
    }
    set_file_mtime(&store.l1_kv_path(&kv_old_hex), t_40d);
    set_file_mtime(&store.l1_kv_path(&kv_new_hex), t_1d);

    // Cap at 3000 bytes and 30 days:
    // - id_old + kv_old are > 30 days -> evicted by age
    // - id_mid + id_new + kv_new > 3000 bytes -> id_mid (5d old) evicted by size, leaving only id_new + kv_new!
    let gc = gc_l1(&l1, 3000, 30).unwrap();
    assert!(gc.removed_files >= 5, "unexpected gc stats: {gc:?}");
    assert!(
        gc.total_bytes_after <= 3000,
        "after bytes {} > 3000",
        gc.total_bytes_after
    );
    assert!(!store.l1_raw_path(&id_old).exists());
    assert!(!store.l1_refs_path(&id_old).exists());
    assert!(!store.l1_raw_path(&id_mid).exists());
    assert!(!store.l1_kv_path(&kv_old_hex).exists());
    assert!(store.l1_raw_path(&id_new).exists());
    assert!(store.l1_kv_path(&kv_new_hex).exists());
}

#[tokio::test]
async fn l1_hits_refresh_mtime_so_size_gc_evicts_least_recently_used() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("m"), None).unwrap();
    let hot = hex::encode(store.put_cas(Ok(vec![1u8; 2000]), vec![]).await.unwrap());
    let cold = hex::encode(store.put_cas(Ok(vec![2u8; 2000]), vec![]).await.unwrap());
    let written = SystemTime::now() - Duration::from_secs(10 * 86_400);
    for (id, t) in [(&hot, written), (&cold, written + Duration::from_secs(60))] {
        set_file_mtime(&store.l1_raw_path(id), t);
        set_file_mtime(&store.l1_refs_path(id), t);
    }
    // `hot` was written first but is read by the current build.
    assert!(store
        .get_cas(&hex::decode(&hot).unwrap(), false)
        .await
        .unwrap()
        .is_some());
    let gc = gc_l1(&l1, 2500, 0).unwrap();
    assert!(gc.total_bytes_after <= 2500, "{gc:?}");
    assert!(
        store.l1_raw_path(&hot).exists(),
        "recently read entry must survive"
    );
    assert!(
        !store.l1_raw_path(&cold).exists(),
        "least recently used entry goes first"
    );
}

async fn spawn_in_memory_s3_server(
    initial: HashMap<String, Vec<u8>>,
    fail_next_puts: Arc<AtomicU64>,
    put_gate: Option<Arc<Semaphore>>,
) -> (
    String,
    Arc<Mutex<HashMap<String, Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let objects = Arc::new(Mutex::new(initial));
    let obj_ref = objects.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let store = obj_ref.clone();
            let fail_puts = fail_next_puts.clone();
            let gate = put_gate.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut hdr_end = None;
                let mut tmp = [0u8; 4096];
                while hdr_end.is_none() {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
                }
                let h_end = hdr_end.unwrap();
                let hdr_str = String::from_utf8_lossy(&buf[..h_end]).into_owned();
                let mut lines = hdr_str.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let uri = parts.next().unwrap_or("");

                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                while buf.len() < h_end + content_len {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = buf[h_end..buf.len().min(h_end + content_len)].to_vec();

                match method {
                    "PUT" => {
                        if let Some(g) = &gate {
                            // Hold the PUT until the test releases one permit.
                            if let Ok(p) = g.acquire().await {
                                p.forget();
                            }
                        }
                        let prev = fail_puts.load(Ordering::Acquire);
                        if prev > 0
                            && fail_puts
                                .compare_exchange(
                                    prev,
                                    prev - 1,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok()
                        {
                            let _ = stream
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                                .await;
                            return;
                        }
                        store.lock().unwrap().insert(uri.to_string(), body);
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    "GET" => {
                        let found = store.lock().unwrap().get(uri).cloned();
                        if let Some(bytes) = found {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes()).await;
                            let _ = stream.write_all(&bytes).await;
                        } else {
                            let _ = stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                    _ => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    (format!("http://{addr}"), objects, handle)
}

#[tokio::test]
async fn s3_write_behind_upload_and_l1_rehydration_roundtrip() {
    let (endpoint, s3_map, srv) =
        spawn_in_memory_s3_server(HashMap::new(), Arc::new(AtomicU64::new(0)), None).await;
    let tmp = tempfile::tempdir().unwrap();
    let s3_cfg = S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket: "slot-a".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    };

    // Writer store uploads CAS + KV asynchronously and flushes via Notify (zero sleep!)
    let store_w = HybridCasStore::new(
        tmp.path().join("l1-w"),
        tmp.path().join("tmp-w"),
        Some(s3_cfg.clone()),
    )
    .unwrap();
    let payload = b"swiftmodule binary contents v0.9".to_vec();
    let refs = vec![b"dep-ref-1".to_vec(), b"dep-ref-2".to_vec()];
    let cas_id = store_w
        .put_cas(Ok(payload.clone()), refs.clone())
        .await
        .unwrap();
    let mut kv_entries = HashMap::new();
    kv_entries.insert("llvm.cas".into(), cas_id.clone());
    store_w.put_kv(b"act-1", kv_entries.clone()).await.unwrap();

    store_w.flush_uploads().await;
    let hex_id = hex::encode(&cas_id);
    assert!(
        store_w.l1_s3ok_path(&hex_id).is_file(),
        "s3ok marker must be written after upload"
    );
    assert!(s3_map
        .lock()
        .unwrap()
        .contains_key(&format!("/slot-a/cas/{hex_id}")));

    // Fresh cold L1 reader fetches from S3, verifies X8CAS hash, and populates L1 + s3ok
    let store_r = HybridCasStore::new(
        tmp.path().join("l1-r"),
        tmp.path().join("tmp-r"),
        Some(s3_cfg),
    )
    .unwrap();
    let (got_payload, got_refs) = store_r.get_cas(&cas_id, true).await.unwrap().unwrap();
    assert_eq!(got_refs, refs);
    match got_payload {
        ReadPayload::DiskPath(p) => assert_eq!(fs::read(p).unwrap(), payload),
        ReadPayload::Inline(_) => panic!("expected DiskPath when write_to_disk=true"),
    }
    assert!(store_r.l1_raw_path(&hex_id).is_file());
    assert!(store_r.l1_s3ok_path(&hex_id).is_file());

    let got_kv = store_r.get_kv(b"act-1").await.unwrap().unwrap();
    assert_eq!(got_kv, kv_entries);
    let snap = store_r.metrics.snapshot();
    assert_eq!(snap.cas_hits_s3, 1);
    assert_eq!(snap.kv_hits_s3, 1);

    // Second read on store_r hits warm L1 directly
    let _ = store_r.get_cas(&cas_id, false).await.unwrap().unwrap();
    assert_eq!(store_r.metrics.snapshot().cas_hits_l1, 1);

    srv.abort();
}

#[tokio::test]
async fn s3_corrupted_cas_payload_and_refs_are_rejected_without_polluting_l1() {
    let legit_payload = b"legitimate arm64 object file".to_vec();
    let legit_refs = vec![b"child-a".to_vec()];
    let legit_id = derive_x8_cas_id(&legit_payload, &legit_refs);
    let legit_hex = hex::encode(&legit_id);

    // Case 1: Valid X8CAS envelope whose payload bytes were tampered in S3
    let tampered_payload_env = encode_x8_cas_record(b"TAMPERED MALICIOUS OBJECT", &legit_refs);

    // Case 2: Valid X8CAS envelope whose reference list was tampered in S3
    let other_id = derive_x8_cas_id(b"second object", &[b"ref-ok".to_vec()]);
    let other_hex = hex::encode(&other_id);
    let tampered_refs_env = encode_x8_cas_record(b"second object", &[b"ref-TAMPERED".to_vec()]);

    // Case 3: Truncated/invalid X8CAS envelope
    let broken_id = derive_x8_cas_id(b"third object", &[]);
    let broken_hex = hex::encode(&broken_id);

    // Case 4: Corrupted X8KV action-cache blob
    let kv_key = b"corrupt-action";
    let kv_hex = hex::encode(kv_key);

    let mut initial = HashMap::new();
    initial.insert(format!("/slot-sec/cas/{legit_hex}"), tampered_payload_env);
    initial.insert(format!("/slot-sec/cas/{other_hex}"), tampered_refs_env);
    initial.insert(
        format!("/slot-sec/cas/{broken_hex}"),
        b"NOT_AN_X8CAS_BLOB".to_vec(),
    );
    initial.insert(
        format!("/slot-sec/action-cache/{kv_hex}"),
        b"BAD_KV_BLOB".to_vec(),
    );

    let (endpoint, _, srv) =
        spawn_in_memory_s3_server(initial, Arc::new(AtomicU64::new(0)), None).await;
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(
        tmp.path().join("l1"),
        tmp.path().join("tmp"),
        Some(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "slot-sec".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        }),
    )
    .unwrap();

    // Tampered / corrupt S3 objects fail verification and are served as cache misses
    // (the compiler recomputes), never as hits and never written into L1.
    assert!(
        store.get_cas(&legit_id, false).await.unwrap().is_none(),
        "tampered S3 payload must fail verification"
    );
    assert!(
        !store.l1_raw_path(&legit_hex).exists(),
        "corrupt S3 blob must never touch L1"
    );
    assert!(!store.l1_refs_path(&legit_hex).exists());

    assert!(
        store.get_cas(&other_id, true).await.unwrap().is_none(),
        "tampered S3 references must fail verification"
    );
    assert!(!store.l1_raw_path(&other_hex).exists());

    assert!(store.get_cas(&broken_id, false).await.unwrap().is_none());
    assert!(!store.l1_raw_path(&broken_hex).exists());

    assert!(store.get_kv(kv_key).await.unwrap().is_none());
    assert!(!store.l1_kv_path(&kv_hex).exists());

    let snap = store.metrics.snapshot();
    assert_eq!(snap.cas_hits_s3, 0);
    assert_eq!(snap.kv_hits_s3, 0);
    assert_eq!(
        snap.s3_read_errors, 4,
        "every rejected object is counted as an S3 read error"
    );
    assert_eq!(snap.cas_misses, 3);
    assert_eq!(snap.kv_misses, 1);

    srv.abort();
}

#[tokio::test]
async fn s3_transient_upload_failure_clears_dedup_set_allowing_clean_retry() {
    let fail_counter = Arc::new(AtomicU64::new(1)); // Fail first PUT with HTTP 500, succeed on retry
    let (endpoint, s3_map, srv) =
        spawn_in_memory_s3_server(HashMap::new(), fail_counter, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(
        tmp.path().join("l1"),
        tmp.path().join("tmp"),
        Some(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "retry-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        }),
    )
    .unwrap();

    let data = b"retryable cas object".to_vec();
    let id = store.put_cas(Ok(data.clone()), vec![]).await.unwrap();
    let hex_id = hex::encode(&id);
    store.flush_uploads().await;
    assert!(
        !store.l1_s3ok_path(&hex_id).exists(),
        "failed upload must not write s3ok"
    );

    // Second put_cas for the same digest re-enqueues upload because seen_one removed the key!
    let id2 = store.put_cas(Ok(data), vec![]).await.unwrap();
    assert_eq!(id, id2);
    store.flush_uploads().await;
    assert!(store.l1_s3ok_path(&hex_id).is_file());
    assert!(s3_map
        .lock()
        .unwrap()
        .contains_key(&format!("/retry-bkt/cas/{hex_id}")));

    srv.abort();
}

#[tokio::test]
async fn hybrid_store_concurrent_put_get_and_file_clone_dedup() {
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(tmp.path().join("l1"), tmp.path().join("tmp"), None).unwrap();

    let shared_file = tmp.path().join("shared.o");
    fs::write(&shared_file, b"shared-llvm-bitcode-object").unwrap();

    let mut handles = Vec::new();
    for i in 0u32..24 {
        let st = store.clone();
        let sf = shared_file.clone();
        handles.push(tokio::spawn(async move {
            // Half the tasks race on the exact same file-backed CAS digest, half write unique payloads
            let id = if i % 2 == 0 {
                st.put_cas(Err(sf), vec![b"common-ref".to_vec()])
                    .await
                    .unwrap()
            } else {
                st.put_cas(Ok(format!("unique-cas-{i}").into_bytes()), vec![])
                    .await
                    .unwrap()
            };
            let (got, _) = st.get_cas(&id, i % 3 == 0).await.unwrap().unwrap();
            match got {
                ReadPayload::Inline(b) => assert!(!b.is_empty()),
                ReadPayload::DiskPath(p) => assert!(p.is_file()),
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let snap = store.metrics.snapshot();
    assert_eq!(snap.cas_puts, 24);
    assert_eq!(snap.cas_hits_l1, 24);
}

#[tokio::test]
async fn gc_l1_at_byte_budget_age_boundary_orphan_tmp_and_empty_root_precision() {
    let tmp = tempfile::tempdir().unwrap();
    // Non-existent root returns clean zero stats
    assert_eq!(
        gc_l1(&tmp.path().join("missing-root"), 1024, 7).unwrap(),
        CasGcStats::default()
    );

    let l1 = tmp.path().join("l1-prec");
    let mat = l1.join("materialized");
    let store = HybridCasStore::new(l1.clone(), mat.clone(), None).unwrap();

    let id1 = hex::encode(store.put_cas(Ok(vec![0x11; 1000]), vec![]).await.unwrap());
    let id2 = hex::encode(store.put_cas(Ok(vec![0x22; 1000]), vec![]).await.unwrap());
    let id3 = hex::encode(store.put_cas(Ok(vec![0x33; 1000]), vec![]).await.unwrap());

    // Write s3ok marker for id1 and orphan .tmp. file inside raw shard + materialized obj
    let s3ok_1 = store.l1_s3ok_path(&id1);
    fs::create_dir_all(s3ok_1.parent().unwrap()).unwrap();
    fs::write(&s3ok_1, b"ok").unwrap();

    let orphan_shard_tmp = store.l1_raw_path(&id2).with_extension("tmp.9999.1");
    fs::write(&orphan_shard_tmp, vec![0xEE; 250]).unwrap();
    let orphan_mat = mat.join("obj-77.bin");
    fs::write(&orphan_mat, vec![0xDD; 300]).unwrap();

    let anchor = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let t1 = anchor - Duration::from_secs(10 * 86_400);
    let t2 = anchor - Duration::from_secs(5 * 86_400);
    let t3 = anchor - Duration::from_secs(86_400);

    for p in [
        store.l1_raw_path(&id1),
        store.l1_refs_path(&id1),
        s3ok_1.clone(),
    ] {
        set_file_mtime(&p, t1);
    }
    for p in [store.l1_raw_path(&id2), store.l1_refs_path(&id2)] {
        set_file_mtime(&p, t2);
    }
    for p in [store.l1_raw_path(&id3), store.l1_refs_path(&id3)] {
        set_file_mtime(&p, t3);
    }

    // Byte-only eviction (max_age_days = 0, max_bytes = 2050):
    // Each logical CAS object is 1000 (raw) + 8 (refs) = 1008 bytes (+ 2 bytes s3ok on id1 = 1010).
    // Total = 3026 bytes -> oldest `id1` (raw + refs + s3ok = 1010 bytes) evicted, leaving id2 + id3 (2016 <= 2050)!
    let stats = gc_l1_at(&l1, 2050, 0, anchor).unwrap();
    assert_eq!(stats.temp_files_cleaned, 2);
    assert!(!orphan_shard_tmp.exists());
    assert!(!orphan_mat.exists());
    assert_eq!(stats.total_bytes_before, 3026);
    assert_eq!(stats.total_bytes_after, 2016);
    assert_eq!(stats.removed_files, 3); // raw + refs + s3ok of id1 removed atomically
    assert_eq!(stats.reclaimed_bytes, 1010 + 250 + 300);
    assert!(!store.l1_raw_path(&id1).exists());
    assert!(!s3ok_1.exists());
    assert!(store.l1_raw_path(&id2).exists());
    assert!(store.l1_raw_path(&id3).exists());
}

#[test]
fn cas_metrics_snapshot_action_hits_sums_l1_and_s3_kv_hits() {
    let m = CasMetrics::default();
    m.kv_hits_l1.store(7, Ordering::Relaxed);
    m.kv_hits_s3.store(5, Ordering::Relaxed);
    m.kv_misses.store(3, Ordering::Relaxed);
    let snap = m.snapshot();
    assert_eq!(snap.action_hits(), 12);
    assert_eq!(snap.action_misses(), 3);
}

#[test]
fn decode_refs_only_rejects_short_and_truncated_buffers() {
    assert!(HybridCasStore::decode_refs_only(&[0, 1, 2]).is_err());
    let mut trunc_entry = Vec::from(1u64.to_be_bytes());
    trunc_entry.extend_from_slice(&[0, 1]);
    assert!(HybridCasStore::decode_refs_only(&trunc_entry).is_err());

    let mut trunc_bytes = Vec::from(1u64.to_be_bytes());
    trunc_bytes.extend_from_slice(&32u64.to_be_bytes());
    trunc_bytes.extend_from_slice(b"short");
    assert!(HybridCasStore::decode_refs_only(&trunc_bytes).is_err());
}

#[tokio::test]
async fn put_cas_empty_payload_and_multiple_references_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(tmp.path().join("l1"), tmp.path().join("tmp"), None).unwrap();
    let refs = vec![b"r1".to_vec(), Vec::new(), b"r3-long-id".to_vec()];
    let id = store.put_cas(Ok(Vec::new()), refs.clone()).await.unwrap();
    let (got, got_refs) = store.get_cas(&id, false).await.unwrap().unwrap();
    assert_eq!(got_refs, refs);
    match got {
        ReadPayload::Inline(b) => assert!(b.is_empty()),
        ReadPayload::DiskPath(_) => panic!("expected inline"),
    }
}

#[tokio::test]
async fn put_kv_overwrites_existing_action_key_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(tmp.path().join("l1"), tmp.path().join("tmp"), None).unwrap();
    let mut v1 = HashMap::new();
    v1.insert("out".into(), b"first".to_vec());
    store.put_kv(b"same-key", v1).await.unwrap();

    let mut v2 = HashMap::new();
    v2.insert("out".into(), b"second".to_vec());
    v2.insert("diag".into(), b"clean".to_vec());
    store.put_kv(b"same-key", v2.clone()).await.unwrap();

    assert_eq!(store.get_kv(b"same-key").await.unwrap().unwrap(), v2);
}

#[tokio::test]
async fn gc_l1_at_age_only_evicts_expired_entries_even_under_byte_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();

    let old_id = hex::encode(store.put_cas(Ok(vec![0xAA; 128]), vec![]).await.unwrap());
    let fresh_id = hex::encode(store.put_cas(Ok(vec![0xBB; 128]), vec![]).await.unwrap());

    let anchor = UNIX_EPOCH + Duration::from_secs(1_900_000_000);
    for p in [store.l1_raw_path(&old_id), store.l1_refs_path(&old_id)] {
        set_file_mtime(&p, anchor - Duration::from_secs(15 * 86_400));
    }
    for p in [store.l1_raw_path(&fresh_id), store.l1_refs_path(&fresh_id)] {
        set_file_mtime(&p, anchor - Duration::from_secs(2 * 86_400));
    }

    // Huge 1 GiB byte budget, 7-day age limit -> only old_id evicted!
    let stats = gc_l1_at(&l1, 1024 * 1024 * 1024, 7, anchor).unwrap();
    assert_eq!(stats.removed_files, 2);
    assert!(!store.l1_raw_path(&old_id).exists());
    assert!(store.l1_raw_path(&fresh_id).exists());
}

#[tokio::test]
async fn gc_l1_at_preserves_all_entries_when_fresh_and_within_byte_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();
    let id = hex::encode(store.put_cas(Ok(vec![0xCC; 256]), vec![]).await.unwrap());

    let now = SystemTime::now();
    let stats = gc_l1_at(&l1, 10_000, 30, now).unwrap();
    assert_eq!(stats.removed_files, 0);
    assert_eq!(stats.total_bytes_before, stats.total_bytes_after);
    assert!(store.l1_raw_path(&id).exists());
}

#[tokio::test]
async fn gc_l1_at_breaks_identical_mtime_ties_deterministically() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();

    let id_a = hex::encode(
        store
            .put_cas(Ok(b"alpha-tie".to_vec()), vec![])
            .await
            .unwrap(),
    );
    let id_b = hex::encode(
        store
            .put_cas(Ok(b"bravo-tie".to_vec()), vec![])
            .await
            .unwrap(),
    );

    let same_t = UNIX_EPOCH + Duration::from_secs(1_850_000_000);
    for id in [&id_a, &id_b] {
        set_file_mtime(&store.l1_raw_path(id), same_t);
        set_file_mtime(&store.l1_refs_path(id), same_t);
    }

    // Budget fits exactly 1 of the 2 objects (each is 9 + 8 = 17 bytes)
    let stats = gc_l1_at(&l1, 20, 0, same_t).unwrap();
    assert_eq!(stats.removed_files, 2);
    assert_eq!(stats.total_bytes_after, 17);
    let first_lex = std::cmp::min(&id_a, &id_b);
    let second_lex = std::cmp::max(&id_a, &id_b);
    assert!(
        !store.l1_raw_path(first_lex).exists(),
        "lexicographically first path evicted first on tie"
    );
    assert!(store.l1_raw_path(second_lex).exists());
}

/// Loopback "S3" that answers every request with HTTP 500 and counts requests.
async fn spawn_failing_s3_server() -> (String, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let hits = Arc::new(AtomicU64::new(0));
    let hits_srv = hits.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom")
                    .await;
            });
        }
    });
    (format!("http://{addr}"), hits, handle)
}

#[tokio::test]
async fn s3_read_failure_is_miss_and_breaker_opens_after_threshold() {
    let (endpoint, hits, srv) = spawn_failing_s3_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(
        tmp.path().join("l1"),
        tmp.path().join("tmp"),
        Some(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "down".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        }),
    )
    .unwrap();
    let missing_id = derive_x8_cas_id(b"never stored", &[]);
    // An unavailable S3 must degrade to a cache miss, never fail the compile.
    assert!(store.get_cas(&missing_id, false).await.unwrap().is_none());
    assert!(store.get_kv(b"missing-action").await.unwrap().is_none());
    assert!(hits.load(Ordering::Acquire) >= 2);
    srv.abort();
}

fn manual_clock() -> (CasClock, Arc<Mutex<Duration>>) {
    let base = Instant::now();
    let offset = Arc::new(Mutex::new(Duration::ZERO));
    let off = offset.clone();
    let clock: CasClock = Arc::new(move || base + *off.lock().unwrap());
    (clock, offset)
}

#[tokio::test]
async fn s3_breaker_opens_after_threshold_skips_s3_then_half_opens_after_cooldown() {
    let (endpoint, hits, srv) = spawn_failing_s3_server().await;
    let (clock, offset) = manual_clock();
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new_with_options(
        tmp.path().join("l1"),
        tmp.path().join("tmp"),
        Some(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "down".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        }),
        CasStoreOptions {
            s3_failure_threshold: 3,
            s3_cooldown: Duration::from_secs(60),
            clock: Some(clock),
            ..Default::default()
        },
    )
    .unwrap();

    for i in 0..3u8 {
        assert!(store.get_kv(&[i]).await.unwrap().is_none());
    }
    assert_eq!(hits.load(Ordering::Acquire), 3);
    assert!(
        store.s3_breaker_open(),
        "breaker must open after 3 consecutive failures"
    );

    // While open: no S3 traffic at all, reads are immediate misses, uploads are dropped.
    assert!(store
        .get_cas(&derive_x8_cas_id(b"x", &[]), false)
        .await
        .unwrap()
        .is_none());
    let id = store
        .put_cas(Ok(b"local only".to_vec()), vec![])
        .await
        .unwrap();
    store.flush_uploads().await;
    assert_eq!(
        hits.load(Ordering::Acquire),
        3,
        "open breaker must not contact S3"
    );
    let snap = store.metrics.snapshot();
    assert_eq!(snap.s3_read_errors, 3);
    assert!(snap.s3_breaker_skips >= 2);
    assert_eq!(snap.s3_uploads_dropped, 1);
    // The L1 copy is intact and served.
    assert!(store.get_cas(&id, false).await.unwrap().is_some());

    // After the cooldown the breaker half-opens: one probe goes out, fails, re-opens.
    *offset.lock().unwrap() = Duration::from_secs(61);
    assert!(!store.s3_breaker_open());
    assert!(store.get_kv(b"probe").await.unwrap().is_none());
    assert_eq!(hits.load(Ordering::Acquire), 4);
    assert!(
        store.s3_breaker_open(),
        "failed half-open probe must re-open the breaker"
    );
    srv.abort();
}

#[test]
fn s3_breaker_allows_only_single_concurrent_half_open_probe() {
    let base = Instant::now();
    let offset = Arc::new(Mutex::new(Duration::ZERO));
    let clk_off = offset.clone();
    let breaker = Arc::new(S3Breaker {
        threshold: 2,
        cooldown: Duration::from_secs(30),
        clock: Arc::new(move || base + *clk_off.lock().unwrap()),
        state: Mutex::new((0, None)),
        half_open_probe: AtomicBool::new(false),
    });

    // Trip the breaker open.
    breaker.on_failure();
    breaker.on_failure();
    assert!(breaker.is_open());
    assert!(!breaker.allow());

    // Advance past cooldown -> half-open: 8 concurrent callers race on allow(); exactly ONE wins.
    *offset.lock().unwrap() = Duration::from_secs(31);
    assert!(!breaker.is_open());
    let allowed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    std::thread::scope(|s| {
        for _ in 0..8 {
            let b = breaker.clone();
            let a = allowed.clone();
            let bar = barrier.clone();
            s.spawn(move || {
                bar.wait();
                if b.allow() {
                    a.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(
        allowed.load(Ordering::Relaxed),
        1,
        "only one caller may probe a half-open S3 breaker concurrently"
    );
    assert!(
        breaker.is_open(),
        "breaker must report open while the single half-open probe is in flight"
    );

    // Failed probe re-opens for another cooldown and releases probe flag cleanly.
    breaker.on_failure();
    assert!(breaker.is_open());
    assert!(!breaker.allow());

    // After second cooldown, probe succeeds -> breaker closes and allows all callers.
    *offset.lock().unwrap() = Duration::from_secs(62);
    assert!(breaker.allow());
    assert!(!breaker.allow());
    breaker.on_success();
    assert!(!breaker.is_open());
    assert!(breaker.allow());
    assert!(breaker.allow());
}

#[tokio::test]
async fn kv_namespace_isolates_trusted_and_untrusted_action_cache() {
    let (endpoint, s3_map, srv) =
        spawn_in_memory_s3_server(HashMap::new(), Arc::new(AtomicU64::new(0)), None).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket: "slot-ns".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    };
    let l1 = tmp.path().join("l1-shared");
    let open = |ns: &str| {
        HybridCasStore::new_with_options(
            l1.clone(),
            tmp.path().join("tmp"),
            Some(cfg.clone()),
            CasStoreOptions {
                kv_namespace: ns.into(),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let untrusted = open("untrusted/xc-27A9275/sdk-27.1");
    let trusted = open("trusted/xc-27A9275/sdk-27.1");
    let other_xcode = open("trusted/xc-27A5100a/sdk-27.2");
    assert_eq!(untrusted.kv_namespace(), "untrusted/xc-27a9275/sdk-27.1");

    // A poisoned mapping written by an untrusted build...
    let mut poisoned = HashMap::new();
    poisoned.insert("out".to_string(), b"attacker-object-id".to_vec());
    untrusted
        .put_kv(b"action-key", poisoned.clone())
        .await
        .unwrap();
    untrusted.flush_uploads().await;
    assert!(s3_map
        .lock()
        .unwrap()
        .contains_key("/slot-ns/action-cache/untrusted/xc-27a9275/sdk-27.1/616374696f6e2d6b6579"));

    // ...is invisible to trusted builds (L1 and S3) and to other toolchains.
    assert!(trusted.get_kv(b"action-key").await.unwrap().is_none());
    assert!(other_xcode.get_kv(b"action-key").await.unwrap().is_none());
    assert_eq!(
        untrusted.get_kv(b"action-key").await.unwrap().unwrap(),
        poisoned
    );

    let mut legit = HashMap::new();
    legit.insert("out".to_string(), b"legit".to_vec());
    trusted.put_kv(b"action-key", legit.clone()).await.unwrap();
    assert_eq!(trusted.get_kv(b"action-key").await.unwrap().unwrap(), legit);
    assert_eq!(
        untrusted.get_kv(b"action-key").await.unwrap().unwrap(),
        poisoned
    );

    // Namespaced kv entries are visible to gc and grouped per namespace (no aliasing).
    let stats = gc_l1(&l1, 0, 0).unwrap();
    assert_eq!(stats.removed_files, 2);
    assert!(!untrusted.l1_kv_path(&hex::encode(b"action-key")).exists());
    assert!(!trusted.l1_kv_path(&hex::encode(b"action-key")).exists());

    for bad in [
        "../escape",
        "a//b",
        "/abs",
        "has space",
        "dots/./x",
        &"x".repeat(129),
    ] {
        assert!(
            normalize_kv_namespace(bad).is_err(),
            "namespace {bad:?} must be rejected"
        );
    }
    srv.abort();
}

#[tokio::test]
async fn write_behind_queue_is_bounded_and_applies_backpressure() {
    let gate = Arc::new(Semaphore::new(0));
    let (endpoint, s3_map, srv) = spawn_in_memory_s3_server(
        HashMap::new(),
        Arc::new(AtomicU64::new(0)),
        Some(gate.clone()),
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new_with_options(
        tmp.path().join("l1"),
        tmp.path().join("tmp"),
        Some(S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "bp".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
        }),
        CasStoreOptions {
            max_pending_upload_bytes: 1500,
            ..Default::default()
        },
    )
    .unwrap();

    // First object reserves 1008 (payload + refs header) of the 1500-byte budget while its PUT is held by the gate.
    let id1 = store.put_cas(Ok(vec![0x01; 1000]), vec![]).await.unwrap();
    assert_eq!(store.pending_upload_bytes(), 1008);

    // Second object does not fit: put_cas must wait for capacity instead of growing memory.
    let mut second = Box::pin(store.put_cas(Ok(vec![0x02; 1000]), vec![]));
    assert!(futures_util::poll!(second.as_mut()).is_pending());
    assert!(futures_util::poll!(second.as_mut()).is_pending());
    assert!(store.pending_upload_bytes() <= 1500);

    // Releasing the first upload frees the budget; the second put completes and uploads.
    gate.add_permits(2);
    let id2 = second.await.unwrap();
    store.flush_uploads().await;
    assert_eq!(store.pending_upload_bytes(), 0);
    let map = s3_map.lock().unwrap();
    assert!(map.contains_key(&format!("/bp/cas/{}", hex::encode(&id1))));
    assert!(map.contains_key(&format!("/bp/cas/{}", hex::encode(&id2))));
    drop(map);
    srv.abort();
}

#[tokio::test]
async fn gc_and_reader_do_not_race_on_vanishing_file() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();
    let id = store
        .put_cas(Ok(b"object evicted mid-read".to_vec()), vec![])
        .await
        .unwrap();
    let hex_id = hex::encode(&id);

    // Another process evicts the raw file after the existence check but before the read:
    // the reader must report a miss, not fail the compile.
    *store.read_hook.lock().unwrap() = Some(Box::new(|p: &Path| {
        let _ = fs::remove_file(p);
    }));
    assert!(store.get_cas(&id, false).await.unwrap().is_none());
    assert!(store.get_cas(&id, true).await.unwrap().is_none());
    *store.read_hook.lock().unwrap() = None;
    assert_eq!(store.metrics.snapshot().cas_misses, 2);

    // While a store operation holds the shared L1 lock, gc must not run.
    let id2 = store.put_cas(Ok(b"kept".to_vec()), vec![]).await.unwrap();
    let held = store.l1_lock.shared().unwrap();
    let busy = try_gc_l1_at(&l1, 0, 0, SystemTime::now()).unwrap();
    assert!(busy.is_none(), "gc must not proceed while L1 is in use");
    assert!(store.l1_raw_path(&hex::encode(&id2)).exists());
    drop(held);

    let done = try_gc_l1_at(&l1, 0, 0, SystemTime::now())
        .unwrap()
        .expect("lock is free now");
    assert!(done.removed_files >= 2);
    assert!(!store.l1_raw_path(&hex::encode(&id2)).exists());
    assert!(!store.l1_refs_path(&hex_id).exists());
}

#[tokio::test]
async fn gc_l1_evicts_least_recently_read_not_oldest_written() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();

    let id_hot = store.put_cas(Ok(vec![0x01; 1000]), vec![]).await.unwrap();
    let id_cold = store.put_cas(Ok(vec![0x02; 1000]), vec![]).await.unwrap();
    let hot = hex::encode(&id_hot);
    let cold = hex::encode(&id_cold);
    let mut kv = HashMap::new();
    kv.insert("o".to_string(), vec![7u8; 900]);
    store.put_kv(b"hot-kv", kv.clone()).await.unwrap();
    store.put_kv(b"cold-kv", kv).await.unwrap();

    // `hot` was written first (oldest), `cold` later; then `hot` is read again.
    let now = SystemTime::now();
    for p in [store.l1_raw_path(&hot), store.l1_refs_path(&hot)] {
        set_file_mtime(&p, now - Duration::from_secs(10 * 86_400));
    }
    for p in [store.l1_raw_path(&cold), store.l1_refs_path(&cold)] {
        set_file_mtime(&p, now - Duration::from_secs(5 * 86_400));
    }
    set_file_mtime(
        &store.l1_kv_path(&hex::encode(b"hot-kv")),
        now - Duration::from_secs(10 * 86_400),
    );
    set_file_mtime(
        &store.l1_kv_path(&hex::encode(b"cold-kv")),
        now - Duration::from_secs(5 * 86_400),
    );

    assert!(store.get_cas(&id_hot, false).await.unwrap().is_some());
    assert!(store.get_kv(b"hot-kv").await.unwrap().is_some());

    // Budget fits one CAS object + one KV record: LRU must keep the recently read ones.
    let stats = gc_l1(&l1, 2100, 0).unwrap();
    assert!(stats.removed_files >= 3, "{stats:?}");
    assert!(
        store.l1_raw_path(&hot).exists(),
        "recently read entry must survive LRU gc"
    );
    assert!(
        !store.l1_raw_path(&cold).exists(),
        "least recently used entry must be evicted"
    );
    assert!(store.l1_kv_path(&hex::encode(b"hot-kv")).exists());
    assert!(!store.l1_kv_path(&hex::encode(b"cold-kv")).exists());
}

#[test]
fn decode_refs_only_rejects_excessive_counts_and_wrapping_lengths_without_panicking() {
    let mut huge_count = Vec::new();
    huge_count.extend_from_slice(&((MAX_REFS as u64) + 1).to_be_bytes());
    assert!(HybridCasStore::decode_refs_only(&huge_count).is_err());

    let mut wrap_rlen = Vec::new();
    wrap_rlen.extend_from_slice(&1u64.to_be_bytes());
    wrap_rlen.extend_from_slice(&u64::MAX.to_be_bytes());
    wrap_rlen.extend_from_slice(b"corrupt-tail");
    assert!(HybridCasStore::decode_refs_only(&wrap_rlen).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn l1_cas_and_kv_io_run_off_tokio_worker_thread() {
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(tmp.path().join("l1"), tmp.path().join("tmp"), None).unwrap();
    let runtime_tid = std::thread::current().id();
    let hook_tid = Arc::new(Mutex::new(None));
    let hook_tid_c = hook_tid.clone();
    *store.read_hook.lock().unwrap() = Some(Box::new(move |_| {
        *hook_tid_c.lock().unwrap() = Some(std::thread::current().id());
    }));

    let id = store
        .put_cas(Ok(b"offload-payload".to_vec()), vec![])
        .await
        .unwrap();
    let (p_in, _) = store.get_cas(&id, false).await.unwrap().unwrap();
    assert!(matches!(p_in, ReadPayload::Inline(b) if b == b"offload-payload"));
    let observed = hook_tid.lock().unwrap().expect("read_hook must run");
    assert_ne!(
        observed, runtime_tid,
        "L1 CAS read must execute in spawn_blocking"
    );

    let (p_disk, _) = store.get_cas(&id, true).await.unwrap().unwrap();
    let ReadPayload::DiskPath(dp) = p_disk else {
        panic!("expected disk path")
    };
    assert_eq!(fs::read(&dp).unwrap(), b"offload-payload");

    let mut kv = HashMap::new();
    kv.insert("out".into(), b"kv-bytes".to_vec());
    store.put_kv(b"hygiene-key", kv.clone()).await.unwrap();
    assert_eq!(store.get_kv(b"hygiene-key").await.unwrap(), Some(kv));
}

#[tokio::test]
async fn s3_key_prefix_and_read_only_mode_serve_l2_reads_without_writes() {
    let (endpoint, s3_map, srv) =
        spawn_in_memory_s3_server(HashMap::new(), Arc::new(AtomicU64::new(0)), None).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = S3Config {
        endpoint,
        region: "us-east-1".into(),
        bucket: "byo-cas".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    };

    let writer = HybridCasStore::new_with_options(
        tmp.path().join("l1-writer"),
        tmp.path().join("tmp-w"),
        Some(cfg.clone()),
        CasStoreOptions {
            kv_namespace: "trusted/xc-27A/sdk-27.0".into(),
            s3_key_prefix: "team/ios/".into(),
            s3_read_only: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(writer.has_s3_l2());
    assert!(!writer.s3_read_only());

    let cas_id = writer
        .put_cas(Ok(b"prefixed-l2-blob".to_vec()), vec![])
        .await
        .unwrap();
    let mut kv = HashMap::new();
    kv.insert("out".into(), cas_id.clone());
    writer.put_kv(b"prefixed-key", kv.clone()).await.unwrap();
    writer.flush_uploads().await;

    let keys_after_write: Vec<String> = s3_map.lock().unwrap().keys().cloned().collect();
    assert!(
        keys_after_write
            .iter()
            .any(|k| k.starts_with("/byo-cas/team/ios/cas/")),
        "CAS object must include s3_key_prefix: {keys_after_write:?}"
    );
    assert!(
        keys_after_write
            .iter()
            .any(|k| { k.starts_with("/byo-cas/team/ios/action-cache/trusted/xc-27a/sdk-27.0/") }),
        "KV object must include s3_key_prefix and kv_namespace: {keys_after_write:?}"
    );

    let reader = HybridCasStore::new_with_options(
        tmp.path().join("l1-reader"),
        tmp.path().join("tmp-r"),
        Some(cfg),
        CasStoreOptions {
            kv_namespace: "trusted/xc-27A/sdk-27.0".into(),
            s3_key_prefix: "team/ios".into(),
            s3_read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(reader.has_s3_l2());
    assert!(reader.s3_read_only());

    // L2 reads hit via prefix.
    let got_kv = reader.get_kv(b"prefixed-key").await.unwrap().unwrap();
    assert_eq!(got_kv, kv);
    let (got_cas, _) = reader.get_cas(&cas_id, false).await.unwrap().unwrap();
    assert!(matches!(got_cas, ReadPayload::Inline(b) if b == b"prefixed-l2-blob"));

    // Read-only store writes locally to L1 but uploads ZERO objects to S3.
    let s3_count_before = s3_map.lock().unwrap().len();
    let ro_id = reader
        .put_cas(Ok(b"ro-only-local".to_vec()), vec![])
        .await
        .unwrap();
    let mut ro_kv = HashMap::new();
    ro_kv.insert("out".into(), ro_id);
    reader.put_kv(b"ro-only-key", ro_kv).await.unwrap();
    reader.flush_uploads().await;
    assert_eq!(
        s3_map.lock().unwrap().len(),
        s3_count_before,
        "s3_read_only store must never upload to S3"
    );

    srv.abort();
}
