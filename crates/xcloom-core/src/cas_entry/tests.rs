use super::gate::{shared, try_exclusive, ReadGuards};
use super::*;

fn dir_entry(root: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let stage = root.join(format!(".stage-{name}"));
    for (rel, bytes) in files {
        let p = stage.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
    stage
}

#[test]
fn published_dir_entry_is_valid_and_a_second_publish_keeps_it() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("actool/k1");
    let stage = dir_entry(
        tmp.path(),
        "a",
        &[("outputs/Assets.car", b"car"), ("p.plist", b"x")],
    );
    assert_eq!(
        publish_dir(&stage, &target, &[], PublishMeta::default()).unwrap(),
        PublishOutcome::Published
    );
    assert_eq!(check(&target), EntryState::Valid);
    assert!(!stage.exists());
    // The seal sits next to the entry, never inside it.
    assert!(seal_path(&target).is_file());
    assert!(!target.join(SEAL_SUFFIX).exists());

    let stage2 = dir_entry(tmp.path(), "b", &[("outputs/Assets.car", b"other")]);
    assert_eq!(
        publish_dir(&stage2, &target, &[], PublishMeta::default()).unwrap(),
        PublishOutcome::KeptExisting
    );
    assert_eq!(fs::read(target.join("outputs/Assets.car")).unwrap(), b"car");
    assert!(!stage2.exists());
}

#[test]
fn damaged_entries_read_invalid_and_publish_replaces_them() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("actool/k1");
    let files: &[(&str, &[u8])] = &[
        ("outputs/Assets.car", b"car"),
        ("GeneratedAssetSymbols.swift", b"enum A {}"),
    ];
    publish_dir(
        &dir_entry(tmp.path(), "a", files),
        &target,
        &[],
        PublishMeta::default(),
    )
    .unwrap();

    // A file removed (half-finished delete) and a file truncated (crash after rename).
    fs::remove_file(target.join("GeneratedAssetSymbols.swift")).unwrap();
    assert!(matches!(check(&target), EntryState::Invalid(r) if r.contains("missing")));
    let out = publish_dir(
        &dir_entry(tmp.path(), "b", files),
        &target,
        &[],
        PublishMeta::default(),
    )
    .unwrap();
    assert!(matches!(out, PublishOutcome::Replaced { .. }), "{out:?}");
    assert_eq!(check(&target), EntryState::Valid);

    fs::write(target.join("outputs/Assets.car"), b"").unwrap();
    assert!(matches!(check(&target), EntryState::Invalid(r) if r.contains("bytes")));
    assert!(!usable_or_quarantine(&target));
    assert_eq!(check(&target), EntryState::Missing);
    assert!(!seal_path(&target).exists());
    // Nothing but the bucket's publish lock is left behind.
    let left: Vec<_> = fs::read_dir(tmp.path().join("actool"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name() != gate::PUBLISH_LOCK_NAME)
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn legacy_unsealed_entries_stay_usable_until_republished() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("link/k");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("bin"), b"old").unwrap();
    assert_eq!(check(&target), EntryState::Unsealed);
    assert!(usable_or_quarantine(&target));
    let stage = dir_entry(tmp.path(), "n", &[("bin", b"new")]);
    let out = publish_dir(&stage, &target, &[], PublishMeta::default()).unwrap();
    assert!(matches!(out, PublishOutcome::Replaced { .. }));
    assert_eq!(fs::read(target.join("bin")).unwrap(), b"new");
    assert_eq!(check(&target), EntryState::Valid);
}

#[test]
fn file_entries_and_corrupt_seals() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("objs/t1-abc.o");
    let stage = tmp.path().join(".stage-o");
    fs::write(&stage, b"object").unwrap();
    assert_eq!(
        publish_file(&stage, &target, PublishMeta::default()).unwrap(),
        PublishOutcome::Published
    );
    assert_eq!(check(&target), EntryState::Valid);
    fs::write(seal_path(&target), b"{not json").unwrap();
    assert!(matches!(check(&target), EntryState::Invalid(r) if r.contains("unreadable")));
    let stage = tmp.path().join(".stage-o2");
    fs::write(&stage, b"object2").unwrap();
    assert!(matches!(
        publish_file(&stage, &target, PublishMeta::default()).unwrap(),
        PublishOutcome::Replaced { .. }
    ));
    assert_eq!(fs::read(&target).unwrap(), b"object2");
}

#[test]
fn materialize_clones_out_of_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("cas/actool/k");
    publish_dir(
        &dir_entry(tmp.path(), "a", &[("Sym.swift", b"x")]),
        &target,
        &[],
        PublishMeta::default(),
    )
    .unwrap();
    let dest = tmp.path().join("work/cas-mat/actool/k/Sym.swift");
    materialize(&target.join("Sym.swift"), &dest).unwrap();
    // Replacing the entry later does not touch the build's copy.
    quarantine(&target, "test").unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"x");
    // Materializing again over an existing copy works.
    fs::write(tmp.path().join("again.swift"), b"y").unwrap();
    materialize(&tmp.path().join("again.swift"), &dest).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"y");
}

#[test]
fn readers_block_the_collector_and_release_on_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("direct-cas");
    let b = tmp.path().join("global-direct-cas");
    let readers = ReadGuards::acquire([a.as_path(), b.as_path(), a.as_path()]);
    assert_eq!(readers.len(), 2);
    assert!(try_exclusive(&a).is_none());
    assert!(try_exclusive(&b).is_none());
    // Readers do not exclude each other.
    assert!(shared(&a).is_some());
    drop(readers);
    let gc = try_exclusive(&a).expect("free after readers leave");
    assert!(try_exclusive(&a).is_none());
    drop(gc);
    assert!(try_exclusive(&a).is_some());
}

#[test]
fn a_failed_quarantine_leaves_the_seal_so_the_entry_stays_invalid() {
    let tmp = tempfile::tempdir().unwrap();
    // A name whose quarantine name is too long for the file system, so the move aside fails.
    let target = tmp.path().join("bucket").join("k".repeat(240));
    let stage = tmp.path().join(".stage-file");
    fs::write(&stage, b"object").unwrap();
    publish_file(&stage, &target, PublishMeta::default()).unwrap();
    fs::write(&target, b"").unwrap();
    assert!(matches!(check(&target), EntryState::Invalid(_)));

    assert!(quarantine(&target, "test").is_err());
    assert!(matches!(check(&target), EntryState::Invalid(_)));
    assert!(!usable_or_quarantine(&target));
}

#[test]
fn a_publish_waits_for_another_publish_of_the_same_key_to_seal_it() {
    let tmp = tempfile::tempdir().unwrap();
    let bucket = tmp.path().join("actool");
    let target = bucket.join("k1");
    fs::create_dir_all(&bucket).unwrap();

    // Build A is between its rename and its seal.
    let lock = gate::publish_lock(&bucket).unwrap();
    let stage_a = dir_entry(tmp.path(), "a", &[("outputs/Assets.car", b"from-a")]);
    let outputs = record_tree(&stage_a).unwrap();
    fs::rename(&stage_a, &target).unwrap();

    let stage_b = dir_entry(tmp.path(), "b", &[("outputs/Assets.car", b"from-b")]);
    let (tx, rx) = std::sync::mpsc::channel();
    let t = target.clone();
    let b = std::thread::spawn(move || {
        tx.send(publish_dir(&stage_b, &t, &[], PublishMeta::default()).unwrap())
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(100))
            .is_err(),
        "build B must not touch the entry while build A holds the lock"
    );
    write_seal(&target, true, outputs, PublishMeta::default()).unwrap();
    drop(lock);

    assert_eq!(rx.recv().unwrap(), PublishOutcome::KeptExisting);
    b.join().unwrap().unwrap();
    assert_eq!(check(&target), EntryState::Valid);
    assert_eq!(
        fs::read(target.join("outputs/Assets.car")).unwrap(),
        b"from-a"
    );
}

/// The producer cost travels in the seal, older seals without it still read as valid, a hit on a
/// costed entry adds its amortized cost to the process totals, and plain `check` (the publish
/// path's own test) counts nothing.
#[test]
fn producer_cost_is_sealed_and_counted_once_per_hit() {
    let tmp = tempfile::tempdir().unwrap();
    let costed = tmp.path().join("clang/costed.o");
    let plain = tmp.path().join("clang/plain.o");
    fs::create_dir_all(costed.parent().unwrap()).unwrap();
    for (target, meta) in [
        (&costed, PublishMeta::measured(900, 3)),
        (&plain, PublishMeta::default()),
    ] {
        let stage = target.with_extension("stage");
        fs::write(&stage, b"obj").unwrap();
        publish_file(&stage, target, meta).unwrap();
    }
    let seal: Seal = serde_json::from_slice(&fs::read(seal_path(&costed)).unwrap()).unwrap();
    assert_eq!(seal.producer_wall_ms, Some(900));
    assert_eq!(seal.producer_outputs, Some(3));
    let raw_plain = String::from_utf8(fs::read(seal_path(&plain)).unwrap()).unwrap();
    assert!(!raw_plain.contains("producer_wall_ms"), "{raw_plain}");

    // Other tests in this binary may record hits concurrently, so compare against the totals
    // this test's own hits must at least add.
    let before = recompute_totals();
    assert_eq!(check(&costed), EntryState::Valid);
    assert!(record_hit(&costed));
    assert!(record_hit(&plain));
    assert!(!record_hit(&tmp.path().join("clang/missing.o")));
    let delta = recompute_totals().since(before);
    assert!(delta.hits_with_cost >= 1, "{delta:?}");
    assert!(delta.saved_recompute_us >= 300_000, "{delta:?}");
    // The hit on `plain` is served but has no cost: the saving is only a lower bound.
    assert!(delta.hits > delta.hits_with_cost, "{delta:?}");
    assert!(delta.is_lower_bound(), "{delta:?}");

    // A copy into another cache root passes the original's cost on; an entry without a cost, a
    // missing one, or one whose outputs no longer match its seal passes none.
    assert_eq!(recorded_meta(&costed), PublishMeta::measured(900, 3));
    assert_eq!(recorded_meta(&plain), PublishMeta::default());
    assert_eq!(
        recorded_meta(&tmp.path().join("clang/missing.o")),
        PublishMeta::default()
    );
    let copy_stage = tmp.path().join("global/costed.stage");
    let copy = tmp.path().join("global/costed.o");
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    fs::copy(&costed, &copy_stage).unwrap();
    publish_file(&copy_stage, &copy, recorded_meta(&costed)).unwrap();
    let before_copy = recompute_totals();
    assert!(record_hit(&copy));
    let copy_delta = recompute_totals().since(before_copy);
    assert!(copy_delta.saved_recompute_us >= 300_000, "{copy_delta:?}");

    // An alias carries the cost of the entry it links to.
    let alias = tmp.path().join("clang/alias.o");
    assert!(alias_file(&costed, &alias).unwrap());
    let seal: Seal = serde_json::from_slice(&fs::read(seal_path(&alias)).unwrap()).unwrap();
    assert_eq!(seal.producer_wall_ms, Some(900));

    // A seal written before the cost fields existed reads the same as before.
    let mut legacy = serde_json::to_value(&seal).unwrap();
    legacy.as_object_mut().unwrap().remove("producer_wall_ms");
    legacy.as_object_mut().unwrap().remove("producer_outputs");
    fs::write(seal_path(&alias), serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert_eq!(check(&alias), EntryState::Valid);
    fs::write(&costed, b"longer object").unwrap();
    assert_eq!(recorded_meta(&costed), PublishMeta::default());
}

#[test]
fn amortized_cost_divides_by_outputs_and_needs_a_wall_time() {
    assert_eq!(PublishMeta::measured(900, 3).amortized_us(), Some(300_000));
    assert_eq!(PublishMeta::measured(5, 0).amortized_us(), Some(5_000));
    assert_eq!(PublishMeta::default().amortized_us(), None);
    let meta = PublishMeta {
        producer_wall_ms: Some(7),
        producer_outputs: None,
    };
    assert_eq!(meta.amortized_us(), Some(7_000));
    let t = RecomputeTotals {
        hits: 3,
        hits_with_cost: 2,
        saved_recompute_us: 2_500,
    };
    assert_eq!(t.saved_recompute_ms(), 2);
    assert!(t.is_lower_bound());
    assert!(!RecomputeTotals { hits: 2, ..t }.is_lower_bound());
    assert_eq!(t.since(t), RecomputeTotals::default());
}
