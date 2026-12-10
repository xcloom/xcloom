use super::*;

#[test]
fn atomic_write_propagates_rename_error_and_cleans_tmp() {
    let tmp = tempfile::tempdir().unwrap();
    let shard = tmp.path().join("ab");
    fs::create_dir_all(&shard).unwrap();
    // Create a directory at `dest` so `dest.is_file()` is false and `fs::rename` fails with EISDIR.
    let dest = shard.join("ab1234");
    fs::create_dir_all(&dest).unwrap();

    let err = HybridCasStore::atomic_write(&dest, b"payload").unwrap_err();
    assert!(!err.to_string().is_empty());

    let leftovers: Vec<_> = fs::read_dir(&shard)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
}

#[tokio::test]
async fn put_cas_stages_file_atomically_and_propagates_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();

    let src = tmp.path().join("input.o");
    let bytes = b"compiled-object-bytes".to_vec();
    fs::write(&src, &bytes).unwrap();

    // Normal disk-backed put stages via `.tmp.` + rename and leaves zero temp files.
    let id = store.put_cas(Err(src.clone()), vec![]).await.unwrap();
    let hex_id = hex::encode(&id);
    let raw_dest = store.l1_raw_path(&hex_id);
    assert_eq!(fs::read(&raw_dest).unwrap(), bytes);
    let shard_dir = raw_dest.parent().unwrap();
    let tmp_leftovers: Vec<_> = fs::read_dir(shard_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        tmp_leftovers.is_empty(),
        "leftover tmp files: {tmp_leftovers:?}"
    );

    // When `raw_dest` is obstructed by a directory, put_cas must propagate the rename error
    // instead of swallowing it and must clean up the staged temp file.
    let src2 = tmp.path().join("input2.o");
    let bytes2 = b"second-object-bytes".to_vec();
    fs::write(&src2, &bytes2).unwrap();
    let expected_id2 = derive_x8_cas_id(&bytes2, &[]);
    let raw_dest2 = store.l1_raw_path(&hex::encode(&expected_id2));
    fs::create_dir_all(&raw_dest2).unwrap();

    let err = store.put_cas(Err(src2), vec![]).await.unwrap_err();
    assert!(!err.to_string().is_empty());
    let tmp_leftovers2: Vec<_> = fs::read_dir(raw_dest2.parent().unwrap())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        tmp_leftovers2.is_empty(),
        "leftover tmp files: {tmp_leftovers2:?}"
    );
}

#[test]
fn l1_lock_open_propagates_error_instead_of_proceeding_unlocked() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    fs::create_dir_all(l1.join(L1_GC_LOCK_FILENAME)).unwrap();

    let err = match HybridCasStore::new(l1, tmp.path().join("tmp"), None) {
        Ok(_) => panic!("expected L1Lock::open failure when .gc.lock is a directory"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("L1 GC lock"),
        "expected L1 GC lock error, got: {err:#}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn l1_lock_shared_async_does_not_starve_tokio_worker_while_gc_holds_exclusive_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("l1");
    let store = HybridCasStore::new(l1.clone(), tmp.path().join("tmp"), None).unwrap();

    // Hold an exclusive flock on `.gc.lock` (simulating `gc_l1` running in another process/fd).
    let gc_lock =
        xcloom_core::fs_safe::LockedFile::lock_exclusive(open_gc_lock(&l1).unwrap()).unwrap();

    let store_put = store.clone();
    let put_task = tokio::spawn(async move {
        store_put
            .put_cas(Ok(b"waits-for-gc-off-tokio-worker".to_vec()), vec![])
            .await
    });

    // Yield on the single-threaded runtime: if `shared_async` blocked the Tokio thread inside
    // `flock`, this independent async task would deadlock forever.
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = tx.send(42u32);
    });
    assert_eq!(rx.await.unwrap(), 42);

    // Release exclusive GC lock -> `put_cas` completes immediately.
    drop(gc_lock);
    let id = put_task.await.unwrap().unwrap();
    assert!(store.get_cas(&id, false).await.unwrap().is_some());
}

#[test]
fn bounded_seen_set_enforces_capacity_and_evicts_oldest_entries() {
    let mut seen = BoundedSeenSet::new(3);
    assert!(seen.insert("k1".into()));
    assert!(
        !seen.insert("k1".into()),
        "duplicate insert must return false"
    );
    assert!(seen.insert("k2".into()));
    assert!(seen.insert("k3".into()));
    assert_eq!(seen.len(), 3);

    assert!(seen.insert("k4".into()));
    assert_eq!(seen.len(), 3);
    assert!(!seen.contains("k1"), "oldest key k1 must be evicted");
    assert!(seen.contains("k2"));
    assert!(seen.contains("k3"));
    assert!(seen.contains("k4"));

    // Repeated remove + insert compacts `order` so its backing VecDeque stays bounded too.
    for i in 0..20 {
        let key = format!("churn-{i}");
        assert!(seen.insert(key.clone()));
        seen.remove(&key);
    }
    assert!(seen.len() <= 3);
    assert!(seen.order.len() <= 6);
}

#[tokio::test]
async fn flush_uploads_wakes_promptly_when_inflight_drains() {
    let tmp = tempfile::tempdir().unwrap();
    let store = HybridCasStore::new(tmp.path().join("l1"), tmp.path().join("tmp"), None).unwrap();

    store.inflight_uploads.store(1, Ordering::Release);
    let flusher = {
        let st = store.clone();
        tokio::spawn(async move {
            st.flush_uploads().await;
        })
    };

    tokio::task::yield_now().await;
    store.inflight_uploads.store(0, Ordering::Release);
    store.idle_notify.notify_waiters();

    tokio::time::timeout(Duration::from_secs(2), flusher)
        .await
        .expect("flush_uploads timed out")
        .unwrap();
}
