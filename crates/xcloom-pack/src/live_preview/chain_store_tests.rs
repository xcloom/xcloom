use super::*;
use crate::live_preview::sync::SyncPolicy;

fn uuid(n: u8) -> BaselineUuid {
    BaselineUuid::from_bytes([n; 16])
}

#[test]
fn a_chain_survives_a_restart_and_a_new_build_starts_over_without_reusing_generations() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ChainStore::new(tmp.path());
    let (mut chain, last) = store.load(&uuid(1)).unwrap();
    assert_eq!((chain.links.len(), last), (0, 0));

    let bytes = b"\xcf\xfa\xed\xfe patch one".to_vec();
    let meta = chain
        .plan_append(
            4,
            &sha256_hex(&bytes),
            bytes.len() as u64,
            &SyncPolicy::default(),
        )
        .unwrap();
    store
        .put(&meta, &bytes, &serde_json::json!({"additions": []}))
        .unwrap();
    chain.append(&meta, bytes.len() as u64);
    store.save(Some(&chain), 6).unwrap();

    let (again, last) = store.load(&uuid(1)).unwrap();
    assert_eq!(again, chain);
    assert_eq!(last, 6);
    assert_eq!(store.patch(&meta).unwrap(), bytes);
    assert_eq!(
        store.sidecar(4).unwrap(),
        serde_json::json!({"additions": []})
    );

    // A tampered or truncated patch is refused rather than sent.
    fs::write(tmp.path().join("4.dylib"), b"other").unwrap();
    assert!(store.patch(&meta).is_err());
    let mut wrong = meta.clone();
    wrong.patch_sha256 = sha256_hex(b"x");
    assert!(store.put(&wrong, &bytes, &serde_json::Value::Null).is_err());

    // Another build: empty chain, old patches removed, the counter carries on.
    let (fresh, last) = store.load(&uuid(2)).unwrap();
    assert!(fresh.links.is_empty());
    assert_eq!(fresh.baseline_uuid, uuid(2));
    assert_eq!(last, 6);
    assert!(!tmp.path().join("4.dylib").exists());
    assert!(!tmp.path().join("4.json").exists());
    assert!(tmp.path().join("chain.json").exists());
    // A session without a build keeps only the counter.
    store.save(None, 9).unwrap();
    assert_eq!(store.last_gen(), 9);
    assert_eq!(store.load(&uuid(2)).unwrap().1, 9);
}

/// Pruning a generation also deletes the object files its sidecar owns, and nothing else: not a
/// directory, not a symlink's target, not another kind of file, not the files of a generation
/// still in the chain.
#[test]
fn prune_deletes_the_regular_files_a_pruned_generation_owns() {
    let tmp = tempfile::tempdir().unwrap();
    let chain_dir = tmp.path().join("chain");
    let objs = tmp.path().join("hot");
    fs::create_dir_all(&objs).unwrap();
    let store = ChainStore::new(&chain_dir);
    let (mut chain, _) = store.load(&uuid(1)).unwrap();

    let file = |name: &str| {
        let p = objs.join(name);
        fs::write(&p, name).unwrap();
        p
    };
    let dropped_obj = file("a.o");
    let kept_obj = file("b.o");
    let target = file("target.o");
    let link = objs.join("link.o");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let dir_entry = objs.join("dir.o");
    fs::create_dir_all(&dir_entry).unwrap();
    let missing = objs.join("gone.o");
    let not_an_object = file("notes.txt");

    let mut put = |generation: u64, owned: Vec<&Path>| {
        let bytes = format!("patch {generation}").into_bytes();
        let meta = chain
            .plan_append(
                generation,
                &sha256_hex(&bytes),
                bytes.len() as u64,
                &SyncPolicy::default(),
            )
            .unwrap();
        store
            .put(
                &meta,
                &bytes,
                &serde_json::json!({"index_additions": [], "owned_files": owned}),
            )
            .unwrap();
        chain.append(&meta, bytes.len() as u64);
    };
    put(
        1,
        vec![
            dropped_obj.as_path(),
            link.as_path(),
            dir_entry.as_path(),
            missing.as_path(),
            not_an_object.as_path(),
        ],
    );
    put(2, vec![kept_obj.as_path()]);
    store.save(Some(&chain), 2).unwrap();

    // Keep only generation 2.
    let mut keep = chain.clone();
    keep.links.retain(|l| l.generation == 2);
    store.prune(&keep).unwrap();

    assert!(!dropped_obj.exists());
    assert!(!chain_dir.join("1.dylib").exists());
    assert!(!chain_dir.join("1.json").exists());
    assert!(kept_obj.exists());
    assert!(chain_dir.join("2.json").exists());
    assert!(dir_entry.is_dir());
    assert!(target.exists());
    assert!(not_an_object.exists(), "only object files are deleted");
    #[cfg(unix)]
    assert!(fs::symlink_metadata(&link).is_ok());
}
