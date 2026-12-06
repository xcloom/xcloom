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
