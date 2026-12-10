use super::*;

#[test]
fn cache_root_precedence_local_then_cache_dir_then_home() {
    let home = Path::new("/home/u");
    assert_eq!(
        cache_root_from_inputs(None, None, home),
        PathBuf::from("/home/u/.cache/xcloom")
    );
    assert_eq!(
        cache_root_from_inputs(None, Some("/srv/big/xcloom-cache"), home),
        PathBuf::from("/srv/big/xcloom-cache")
    );
    assert_eq!(
        cache_root_from_inputs(Some("/tmp/hermetic"), Some("/srv/big/c"), home),
        PathBuf::from("/tmp/hermetic")
    );
    assert_eq!(
        cache_root_from_inputs(Some("  "), Some(" /srv/big/c "), home),
        PathBuf::from("/srv/big/c")
    );
}

#[test]
fn relative_cache_dir_is_made_absolute() {
    let p = cache_root_from_inputs(None, Some("rel/cache"), Path::new("/home/u"));
    assert!(p.is_absolute(), "{p:?}");
    assert!(p.ends_with("rel/cache"), "{p:?}");
}

#[test]
fn min_free_threshold_parsing() {
    assert_eq!(min_free_bytes_from_input(None), 10 * GIB);
    assert_eq!(min_free_bytes_from_input(Some("")), 10 * GIB);
    assert_eq!(min_free_bytes_from_input(Some("abc")), 10 * GIB);
    assert_eq!(min_free_bytes_from_input(Some("-1")), 10 * GIB);
    assert_eq!(min_free_bytes_from_input(Some("0")), 0);
    assert_eq!(min_free_bytes_from_input(Some("2.5")), 5 * GIB / 2);
}

#[test]
fn low_disk_message_only_below_threshold() {
    let root = Path::new("/home/u/.cache/xcloom");
    assert!(low_disk_space_message(root, 20 * GIB, 10 * GIB).is_none());
    assert!(low_disk_space_message(root, 10 * GIB, 10 * GIB).is_none());
    assert!(low_disk_space_message(root, 0, 0).is_none());
    let msg = low_disk_space_message(root, 477 * 1024 * 1024, 10 * GIB).expect("warning");
    assert!(msg.contains("0.5 GiB free"), "{msg}");
    assert!(msg.contains("/home/u/.cache/xcloom"), "{msg}");
    assert!(msg.contains("xcloom disk prune --safe"), "{msg}");
    assert!(msg.contains("XCLOOM_CACHE_DIR"), "{msg}");
    assert!(!msg.contains('\n'));
}

#[test]
fn disk_roots_follow_moved_cache_root_and_keep_home_leftovers() {
    use crate::disk::{DiskCategory, DiskRoots};
    let home = Path::new("/home/u");
    let moved = DiskRoots::from_home(home).with_xcloom_cache_root(PathBuf::from("/srv/big/c"));
    let dd = moved.roots_for_category(DiskCategory::DerivedData);
    for expected in [
        "/home/u/Library/Developer/Xcode/DerivedData",
        "/srv/big/c/derived-data",
        "/srv/big/c/local-dd",
        "/srv/big/c/warm-slots",
        "/home/u/.cache/xcloom/derived-data",
        "/home/u/.cache/xcloom/local-dd",
        "/home/u/.cache/xcloom/warm-slots",
    ] {
        assert!(
            dd.contains(&PathBuf::from(expected)),
            "{expected} in {dd:?}"
        );
    }
    let cas = moved.roots_for_category(DiskCategory::XcloomCas);
    assert!(cas.contains(&PathBuf::from("/srv/big/c/direct-cas")));
    assert!(cas.contains(&PathBuf::from("/home/u/.cache/xcloom/direct-cas")));

    let same = DiskRoots::from_home(home).with_xcloom_cache_root(home_state_dir_in(home));
    assert_eq!(same.home_xcloom_cache_dir, None);
    assert_eq!(same.roots_for_category(DiskCategory::XcloomCas).len(), 4);
}

#[test]
fn free_bytes_walks_up_to_existing_ancestor() {
    let td = tempfile::tempdir().unwrap();
    let missing = td.path().join("a/b/c");
    let free = free_bytes_for_path(&missing).expect("statvfs on tempdir ancestor");
    assert!(free > 0);
}

#[test]
fn disk_audit_and_prune_cover_warm_slots_and_protect_active_locks() {
    use crate::disk::{
        prune_developer_disk, scan_developer_disk, DiskCategory, DiskPruneOptions, DiskRoots,
        DiskScanOptions, PruneSafety,
    };
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let cache = td.path().join("cache");
    let idle_pool = cache.join("warm-slots/repo_idle/slot-0");
    let busy_pool = cache.join("warm-slots/repo_busy/slot-0");
    std::fs::create_dir_all(idle_pool.join("DerivedData")).unwrap();
    std::fs::create_dir_all(busy_pool.join("DerivedData")).unwrap();
    std::fs::write(idle_pool.join("DerivedData/build.db"), vec![b'x'; 2048]).unwrap();
    std::fs::write(busy_pool.join("DerivedData/build.db"), vec![b'y'; 2048]).unwrap();
    std::fs::write(idle_pool.join("slot.lock"), b"{}").unwrap();
    let busy_lock_path = busy_pool.join("slot.lock");
    // A non-`slot-*` subdirectory with a locked `slot.lock` must be ignored by pool lock checks.
    let unrelated_dir = cache.join("warm-slots/repo_idle/notes");
    std::fs::create_dir_all(&unrelated_dir).unwrap();
    let unrelated_lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(unrelated_dir.join("slot.lock"))
        .unwrap();
    assert!(
        crate::fs_safe::try_lock_file_exclusive(&unrelated_lock).unwrap(),
        "locking unrelated notes/slot.lock"
    );
    let busy_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&busy_lock_path)
        .unwrap();
    assert!(
        crate::fs_safe::try_lock_file_exclusive(&busy_file).unwrap(),
        "locking busy_pool slot.lock"
    );

    let roots = DiskRoots::from_home(&home).with_xcloom_cache_root(cache.clone());
    let mut scan = DiskScanOptions::with_roots(roots);
    scan.categories = vec![DiskCategory::DerivedData];
    scan.protect_recent_secs = 0;
    let audit = scan_developer_disk(&scan).unwrap();
    let dd_cat = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::DerivedData)
        .expect("derived_data category");
    let idle_entry = dd_cat
        .entries
        .iter()
        .find(|e| e.name == "repo_idle")
        .expect("idle warm-slot pool reported");
    assert_eq!(idle_entry.safety, PruneSafety::Safe);
    assert_eq!(idle_entry.note.as_deref(), Some("warm build slots pool"));

    let busy_entry = dd_cat
        .entries
        .iter()
        .find(|e| e.name == "repo_busy")
        .expect("busy warm-slot pool reported");
    assert!(
        matches!(busy_entry.safety, PruneSafety::Protected { .. }),
        "locked warm slot must be protected, got {:?}",
        busy_entry.safety
    );

    let prune_rep = prune_developer_disk(&DiskPruneOptions {
        scan,
        dry_run: false,
        safe_only: true,
        categories: vec!["derived_data".to_string()],
        older_than_days: None,
    })
    .unwrap();
    assert!(prune_rep.errors.is_empty(), "{:?}", prune_rep.errors);
    assert!(!cache.join("warm-slots/repo_idle").exists());
    assert!(cache.join("warm-slots/repo_busy").exists());
    assert!(try_lock_warm_slot_pool(&cache.join("warm-slots/repo_busy")).is_none());
    crate::fs_safe::unlock_file(&busy_file);
    drop(busy_file);
    crate::fs_safe::unlock_file(&unrelated_lock);
    drop(unrelated_lock);
    assert!(try_lock_warm_slot_pool(&cache.join("warm-slots/repo_busy")).is_some());
}

#[test]
fn warm_slot_pool_locks_unlock_on_contention_probe_and_guard_drop() {
    let td = tempfile::tempdir().unwrap();
    let pool = td.path().join("warm-slots/repo_multi");
    let slot_locks: Vec<PathBuf> = (0..3)
        .map(|idx| {
            let slot_dir = pool.join(format!("slot-{idx}"));
            std::fs::create_dir_all(&slot_dir).unwrap();
            let lp = slot_dir.join("slot.lock");
            std::fs::write(&lp, b"{}").unwrap();
            lp
        })
        .collect();

    // Verify deterministic sorted lock ordering (`slot-0`, `slot-1`, `slot-2`).
    assert_eq!(collect_warm_slot_lock_paths(&pool), slot_locks);

    let probe_free = |lp: &Path| -> bool {
        let f = std::fs::OpenOptions::new().read(true).open(lp).unwrap();
        let ok = crate::fs_safe::try_lock_file_exclusive(&f).unwrap();
        if ok {
            crate::fs_safe::unlock_file(&f);
        }
        ok
    };

    // 1. Read-only probe must report unlocked and immediately release every probed lock.
    assert!(!warm_slot_pool_is_locked(&pool));
    for lp in &slot_locks {
        assert!(
            probe_free(lp),
            "probe must not leave {} locked",
            lp.display()
        );
    }

    // 2. Deterministic ordered partial-contention rollback: because paths are sorted,
    //    `try_lock_warm_slot_pool` acquires `slot-0` first, hits contention on `slot-1`, and
    //    must unlock `slot-0` before returning `None`.
    let busy_mid = crate::fs_safe::LockedFile::lock_exclusive(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&slot_locks[1])
            .unwrap(),
    )
    .unwrap();
    assert!(warm_slot_pool_is_locked(&pool));
    assert!(try_lock_warm_slot_pool(&pool).is_none());
    assert!(
        probe_free(&slot_locks[0]),
        "slot-0 acquired before hitting busy slot-1 must be unlocked on rollback"
    );
    assert!(
        !probe_free(&slot_locks[1]),
        "slot-1 must remain held by busy_mid"
    );
    assert!(
        probe_free(&slot_locks[2]),
        "slot-2 must remain unlocked after contention on slot-1"
    );
    drop(busy_mid);

    // 3. Guard holds every slot exclusively and explicitly unlocks every slot on Drop, even when
    //    duplicated fds (simulating a forked child pre-exec) outlive the guard.
    let guard = try_lock_warm_slot_pool(&pool).expect("all slots idle");
    assert_eq!(guard.held.len(), 3);
    let inherited_dups: Vec<std::fs::File> = guard
        .held
        .iter()
        .map(|lf| lf.file().try_clone().unwrap())
        .collect();
    for lp in &slot_locks {
        assert!(
            !probe_free(lp),
            "{} must be held while guard lives",
            lp.display()
        );
    }
    drop(guard);
    for lp in &slot_locks {
        assert!(
            probe_free(lp),
            "{} must be explicitly unlocked on guard drop despite duplicated fds",
            lp.display()
        );
    }
    drop(inherited_dups);

    // 4. Fail-closed on symlinked `slot.lock`: O_NOFOLLOW returns ELOOP (not NotFound), so both
    //    `warm_slot_pool_is_locked` and `try_lock_warm_slot_pool` fail closed and roll back slot-0.
    #[cfg(unix)]
    {
        let target = td.path().join("outside.txt");
        std::fs::write(&target, b"secret").unwrap();
        std::fs::remove_file(&slot_locks[1]).unwrap();
        std::os::unix::fs::symlink(&target, &slot_locks[1]).unwrap();

        assert!(
            warm_slot_pool_is_locked(&pool),
            "symlinked slot.lock must fail closed as locked"
        );
        assert!(
            try_lock_warm_slot_pool(&pool).is_none(),
            "symlinked slot.lock must refuse pool lock acquisition"
        );
        assert!(
            probe_free(&slot_locks[0]),
            "slot-0 must be unlocked when slot-1 fails closed on ELOOP"
        );

        // 5. Fail-closed on a FIFO `slot.lock` without hanging (requires `O_NONBLOCK`) and roll
        //    back `slot-0`.
        std::fs::remove_file(&slot_locks[1]).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&slot_locks[1])
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed with {status}");
        let (tx, rx) = std::sync::mpsc::channel();
        let pool_for_fifo = pool.clone();
        std::thread::spawn(move || {
            let is_locked = warm_slot_pool_is_locked(&pool_for_fifo);
            let try_lock_none = try_lock_warm_slot_pool(&pool_for_fifo).is_none();
            let _ = tx.send((is_locked, try_lock_none));
        });
        let (fifo_locked, fifo_refused) = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("FIFO slot.lock must not block open_warm_slot_lock_readonly");
        assert!(fifo_locked, "FIFO slot.lock must fail closed as locked");
        assert!(
            fifo_refused,
            "FIFO slot.lock must refuse pool lock acquisition"
        );
        assert!(
            probe_free(&slot_locks[0]),
            "slot-0 must be unlocked when slot-1 fails closed on FIFO"
        );

        // 6. Fail-closed on a directory `slot.lock` (requires `!file_type().is_file()` check) and
        //    roll back `slot-0`.
        std::fs::remove_file(&slot_locks[1]).unwrap();
        std::fs::create_dir(&slot_locks[1]).unwrap();
        assert!(
            warm_slot_pool_is_locked(&pool),
            "directory slot.lock must fail closed as locked"
        );
        assert!(
            try_lock_warm_slot_pool(&pool).is_none(),
            "directory slot.lock must refuse pool lock acquisition"
        );
        assert!(
            probe_free(&slot_locks[0]),
            "slot-0 must be unlocked when slot-1 fails closed on directory"
        );
    }
}
