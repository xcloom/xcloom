use super::*;

#[test]
fn rapid_same_minute_calls_never_collide() {
    let td = tempfile::tempdir().unwrap();
    let b1 = next_monotonic_build_number_in_cache("unit-test-app", None, td.path());
    let b2 = next_monotonic_build_number_in_cache("unit-test-app", None, td.path());
    let b3 = next_monotonic_build_number_in_cache("unit-test-app", None, td.path());
    let n1: u64 = b1.parse().unwrap();
    let n2: u64 = b2.parse().unwrap();
    let n3: u64 = b3.parse().unwrap();
    assert!(
        n2 == n1 + 1 && n3 == n2 + 1,
        "expected strictly monotonic numbers: {n1}, {n2}, {n3}"
    );
}

#[test]
fn respects_archive_store_dir_existing_high_watermark() {
    let td = tempfile::tempdir().unwrap();
    let archives = td.path().join("archives");
    fs::create_dir_all(archives.join("209912312359")).unwrap();
    fs::create_dir_all(archives.join("not-a-build-num")).unwrap();

    let next = next_monotonic_build_number_in_cache("watermark-app", Some(&archives), td.path());
    let n: u64 = next.parse().unwrap();
    assert_eq!(n, 209912312360);
}

#[test]
fn isolates_independent_scope_keys_and_sanitizes_special_chars() {
    let td = tempfile::tempdir().unwrap();
    let a1 = next_monotonic_build_number_in_cache("com.acme/ios:prod", None, td.path());
    let _a2 = next_monotonic_build_number_in_cache("com.acme/ios:prod", None, td.path());
    let b1 = next_monotonic_build_number_in_cache("com.acme/macos:prod", None, td.path());
    let na1: u64 = a1.parse().unwrap();
    let nb1: u64 = b1.parse().unwrap();
    assert!(nb1 <= na1 + 1);
    assert!(td
        .path()
        .join("build-seq")
        .join("com_acme_ios_prod.seq")
        .is_file());
}

#[test]
fn default_entry_point_stamps_utc_minutes_not_local_time() {
    let td = tempfile::tempdir().unwrap();
    let utc_stamp = |t: chrono::DateTime<chrono::Utc>| -> u64 {
        t.format("%Y%m%d%H%M").to_string().parse().unwrap()
    };
    let before = utc_stamp(chrono::Utc::now());
    let got: u64 = next_monotonic_build_number_in_cache("utc-app", None, td.path())
        .parse()
        .unwrap();
    let after = utc_stamp(chrono::Utc::now());
    assert!(
        (before..=after).contains(&got),
        "fresh build number {got} must be the UTC minute stamp in [{before}, {after}]"
    );
}

#[test]
fn uses_utc_not_local_time() {
    use chrono::TimeZone;
    let td = tempfile::tempdir().unwrap();
    let t = Utc.with_ymd_and_hms(2030, 1, 2, 3, 4, 59).unwrap();
    assert_eq!(
        next_monotonic_build_number_in_cache_at("utc", None, td.path(), t),
        "203001020304"
    );
}

#[test]
fn utc_clock_moving_backwards_never_decreases_build_number() {
    use chrono::TimeZone;
    let td = tempfile::tempdir().unwrap();
    // A sequence file written by an older local-time (UTC+8) build, ahead of the UTC clock.
    let seq_dir = td.path().join("build-seq");
    fs::create_dir_all(&seq_dir).unwrap();
    fs::write(seq_dir.join("tz-app.seq"), "203001021800\n").unwrap();

    let utc_now = Utc.with_ymd_and_hms(2030, 1, 2, 10, 0, 0).unwrap();
    let a: u64 = next_monotonic_build_number_in_cache_at("tz-app", None, td.path(), utc_now)
        .parse()
        .unwrap();
    assert_eq!(a, 203001021801);

    // Clock stepping back an hour (NTP correction) still increases.
    let earlier = Utc.with_ymd_and_hms(2030, 1, 2, 9, 0, 0).unwrap();
    let b: u64 = next_monotonic_build_number_in_cache_at("tz-app", None, td.path(), earlier)
        .parse()
        .unwrap();
    assert_eq!(b, a + 1);

    // Once real UTC time passes the stored high-water mark, the timestamp takes over again.
    let later = Utc.with_ymd_and_hms(2030, 1, 3, 0, 0, 0).unwrap();
    let c: u64 = next_monotonic_build_number_in_cache_at("tz-app", None, td.path(), later)
        .parse()
        .unwrap();
    assert_eq!(c, 203001030000);
}

#[test]
fn empty_scope_key_uses_default_sequence_file() {
    let td = tempfile::tempdir().unwrap();
    let v = next_monotonic_build_number_in_cache("", None, td.path());
    assert!(v.len() >= 12);
    assert!(td.path().join("build-seq").join("default.seq").is_file());
}

#[test]
fn concurrent_threads_produce_unique_strictly_increasing_numbers() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().to_path_buf();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let r = root.clone();
            std::thread::spawn(move || {
                let mut out = Vec::with_capacity(5);
                for _ in 0..5 {
                    let s = next_monotonic_build_number_in_cache("parallel-app", None, &r);
                    out.push(s.parse::<u64>().unwrap());
                }
                out
            })
        })
        .collect();

    let mut all = Vec::new();
    for h in handles {
        all.extend(h.join().unwrap());
    }
    all.sort_unstable();
    let total = all.len();
    all.dedup();
    assert_eq!(
        all.len(),
        total,
        "flock sequence produced duplicate build numbers"
    );
}

#[test]
fn flock_guard_enforces_exclusion_and_unlocks_before_drop() {
    let td = tempfile::tempdir().unwrap();
    let seq_path = td.path().join("guard.seq");
    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&seq_path)
            .unwrap()
    };

    let guard = crate::fs_safe::LockedFile::lock_exclusive(open()).unwrap();
    let dup = guard.file().try_clone().unwrap();

    let probe = open();
    assert!(
        !crate::fs_safe::try_lock_file_exclusive(&probe).unwrap(),
        "LockedFile must hold exclusive lock against competing handles"
    );

    drop(guard);
    assert!(
        crate::fs_safe::try_lock_file_exclusive(&probe).unwrap(),
        "LockedFile::drop must explicitly unlock even if a duplicated fd remains open"
    );
    crate::fs_safe::unlock_file(&probe);
    drop(dup);
}

#[test]
fn try_build_number_propagates_unwritable_cache_root_error() {
    let td = tempfile::tempdir().unwrap();
    let file_as_dir = td.path().join("not-a-dir");
    fs::write(&file_as_dir, b"x").unwrap();
    let err = try_next_monotonic_build_number_in_cache_at("app", None, &file_as_dir, Utc::now())
        .unwrap_err();
    assert!(err.to_string().contains("build-seq"), "{err:#}");
}
