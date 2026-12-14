use super::pool::{open_slot_lock_file, read_slot_metadata_path, write_slot_metadata};
use super::{
    absolutize_xcodebuild_paths, acquire_warm_slot, check_warm_slot_eligibility_with_platform,
    clean_warm_slot_pool, list_warm_slot_pool_status, materialize_slot_products,
    repo_key_for_worktree, rewrite_slot_path_in_line, sync_worktree_to_slot, WarmSlotConfig,
    WarmSlotEligibility, ENV_WARM_SLOTS, ENV_WARM_SLOTS_MAX,
};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

#[test]
fn unchanged_files_preserve_exact_mtime_and_skip_volatile_state_while_keeping_user_schemes() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let slot_src = td.path().join("slot-0/src");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), b"struct App {}\n").unwrap();
    fs::write(repo.join("Sources/Helper.swift"), b"let x = 1\n").unwrap();
    // Ignored directories/files must never be synced.
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(repo.join(".DS_Store"), b"finder").unwrap();
    fs::create_dir_all(repo.join(".build")).unwrap();
    fs::write(repo.join(".build/cache.db"), b"spm-build").unwrap();
    fs::create_dir_all(repo.join("SourcePackages")).unwrap();
    fs::write(repo.join("SourcePackages/pkg.swift"), b"pkg").unwrap();
    // Inside xcuserdata: volatile state is skipped while user schemes are preserved!
    fs::create_dir_all(repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad/xcdebugger")).unwrap();
    fs::write(
        repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad/xcschemes/Dev.xcscheme"),
        b"<Scheme/>",
    )
    .unwrap();
    fs::write(
        repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad/xcdebugger/Breaks.xcbkptlist"),
        b"bp",
    )
    .unwrap();
    fs::write(
        repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad/UserInterfaceState.xcuserstate"),
        b"ui",
    )
    .unwrap();

    let first = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(first.synced_files, 3);
    assert_eq!(first.unchanged_files, 0);
    assert_eq!(first.removed_files, 0);
    // `.git/` directory is never mirrored; instead a constant-path `gitdir: ../gitdir` pointer file
    // provides Run Script git context without per-worktree `GIT_DIR` env overrides.
    assert!(slot_src.join(".git").is_file());
    assert_eq!(
        fs::read_to_string(slot_src.join(".git")).unwrap(),
        "gitdir: ../gitdir\n"
    );
    assert!(!slot_src.join(".DS_Store").exists());
    assert!(!slot_src.join(".build").exists());
    assert!(!slot_src.join("SourcePackages").exists());
    assert!(slot_src
        .join("App.xcodeproj/xcuserdata/dev.xcuserdatad/xcschemes/Dev.xcscheme")
        .is_file());
    assert!(!slot_src
        .join("App.xcodeproj/xcuserdata/dev.xcuserdatad/xcdebugger")
        .exists());
    assert!(!slot_src
        .join("App.xcodeproj/xcuserdata/dev.xcuserdatad/UserInterfaceState.xcuserstate")
        .exists());
    // Manifest must have been written next to `src/`.
    assert!(td.path().join("slot-0/slot.manifest.json").is_file());

    // Set an older fixed mtime on the synced slot file so we can prove a second sync does NOT touch it.
    let old_time = SystemTime::now() - Duration::from_secs(3600);
    let slot_app = slot_src.join("Sources/App.swift");
    OpenOptions::new()
        .write(true)
        .open(&slot_app)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    let pinned_mtime = fs::metadata(&slot_app).unwrap().modified().unwrap();

    // Touch the caller's source file with a different mtime but IDENTICAL bytes.
    let newer_time = SystemTime::now() - Duration::from_secs(60);
    OpenOptions::new()
        .write(true)
        .open(repo.join("Sources/App.swift"))
        .unwrap()
        .set_modified(newer_time)
        .unwrap();

    let second = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(second.synced_files, 0);
    assert_eq!(second.unchanged_files, 3);
    assert_eq!(second.removed_files, 0);
    assert_eq!(
        fs::metadata(&slot_app).unwrap().modified().unwrap(),
        pinned_mtime,
        "unchanged file must preserve exact mtime in warm slot"
    );

    // Third sync with unchanged metadata hits the manifest fast path cleanly.
    let third = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(third.synced_files, 0);
    assert_eq!(third.unchanged_files, 3);
    assert_eq!(
        fs::metadata(&slot_app).unwrap().modified().unwrap(),
        pinned_mtime
    );
}

#[test]
fn changed_file_with_older_source_mtime_and_readonly_0444_or_exec_0755_sync_cleanly() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let slot_src = td.path().join("slot-0/src");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    let src_file = repo.join("Sources/Model.swift");
    fs::write(&src_file, b"let version = 2\n").unwrap();

    // Read-only 0444 file with ancient 2000-01-01 mtime + executable 0755 script.
    let ro_file = repo.join("Sources/ReadOnly.swift");
    fs::write(&ro_file, b"let ro = 1\n").unwrap();
    let script_file = repo.join("Sources/run.sh");
    fs::write(&script_file, b"#!/bin/sh\necho ok\n").unwrap();
    let ancient_2000 = UNIX_EPOCH + Duration::from_secs(946_684_800); // 2000-01-01T00:00:00Z
    OpenOptions::new()
        .write(true)
        .open(&ro_file)
        .unwrap()
        .set_modified(ancient_2000)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&script_file, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let before_first = SystemTime::now() - Duration::from_secs(1);
    let first = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(first.synced_files, 3);
    let ro_slot = slot_src.join("Sources/ReadOnly.swift");
    let ro_mtime = fs::metadata(&ro_slot).unwrap().modified().unwrap();
    assert!(
        ro_mtime >= before_first,
        "0444 file with 2000-01-01 mtime must get bumped to >= now: {ro_mtime:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&ro_slot).unwrap().permissions().mode() & 0o777,
            0o444
        );
        assert_eq!(
            fs::metadata(slot_src.join("Sources/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    // Simulate switching to an older commit on Model.swift: different content AND older mtime.
    fs::write(&src_file, b"let version = 1\n").unwrap();
    let ancient = SystemTime::now() - Duration::from_secs(86_400);
    OpenOptions::new()
        .write(true)
        .open(&src_file)
        .unwrap()
        .set_modified(ancient)
        .unwrap();

    let before_sync = SystemTime::now() - Duration::from_secs(1);
    let second = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(second.synced_files, 1);
    assert_eq!(second.unchanged_files, 2);

    let slot_file = slot_src.join("Sources/Model.swift");
    assert_eq!(fs::read(&slot_file).unwrap(), b"let version = 1\n");
    let synced_mtime = fs::metadata(&slot_file).unwrap().modified().unwrap();
    assert!(
        synced_mtime >= before_sync,
        "changed file with older mtime must have mtime bumped to >= now"
    );
}

#[test]
fn case_only_rename_survives_sync_and_prune_on_case_insensitive_fs() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let slot_src = td.path().join("slot-0/src");
    fs::create_dir_all(repo.join("SubDir")).unwrap();
    fs::write(repo.join("SubDir/Foo.swift"), b"struct Foo {}\n").unwrap();

    let first = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(first.synced_files, 1);

    // Perform case-only rename of both directory and file in `repo` (two-step for APFS).
    fs::rename(repo.join("SubDir/Foo.swift"), repo.join("SubDir/tmp_foo")).unwrap();
    fs::rename(repo.join("SubDir/tmp_foo"), repo.join("SubDir/foo.swift")).unwrap();
    fs::rename(repo.join("SubDir"), repo.join("tmp_subdir")).unwrap();
    fs::rename(repo.join("tmp_subdir"), repo.join("subdir")).unwrap();

    let second = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(
        second.removed_files, 0,
        "case-only rename must not cause prune to delete the renamed file"
    );
    assert_eq!(
        fs::read(slot_src.join("subdir/foo.swift")).unwrap(),
        b"struct Foo {}\n"
    );
    // Verify exact on-disk casing in slot_src.
    let dir_names: Vec<String> = fs::read_dir(&slot_src)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(dir_names.contains(&"subdir".to_string()), "{dir_names:?}");
    let file_names: Vec<String> = fs::read_dir(slot_src.join("subdir"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        file_names.contains(&"foo.swift".to_string()),
        "{file_names:?}"
    );
}

#[test]
fn deleted_files_are_removed_without_touching_sibling_derived_data() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let slot_dir = td.path().join("slot-0");
    let slot_src = slot_dir.join("src");
    let slot_dd = slot_dir.join("DerivedData");
    fs::create_dir_all(repo.join("Sources/OldDir")).unwrap();
    fs::create_dir_all(&slot_dd).unwrap();
    fs::write(slot_dd.join("build.db"), b"keep-derived-data").unwrap();
    fs::write(repo.join("Sources/Keep.swift"), b"struct Keep {}\n").unwrap();
    fs::write(repo.join("Sources/OldDir/Gone.swift"), b"struct Gone {}\n").unwrap();

    let first = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(first.synced_files, 2);

    fs::remove_dir_all(repo.join("Sources/OldDir")).unwrap();
    let second = sync_worktree_to_slot(&repo, &slot_src).unwrap();
    assert_eq!(second.synced_files, 0);
    assert_eq!(second.unchanged_files, 1);
    assert_eq!(second.removed_files, 1);
    assert!(!slot_src.join("Sources/OldDir").exists());
    assert!(slot_src.join("Sources/Keep.swift").is_file());
    assert_eq!(
        fs::read(slot_dd.join("build.db")).unwrap(),
        b"keep-derived-data",
        "slot DerivedData must never be touched by source pruning"
    );
}

#[test]
fn slot_selection_avoids_alternating_worktree_thrashing_and_prefers_affinity_then_unused_then_lru()
{
    let td = TempDir::new().unwrap();
    let pool = td.path().join("pool");
    let wt_a = td.path().join("wt_a");
    let wt_b = td.path().join("wt_b");
    let wt_c = td.path().join("wt_c");
    let wt_d = td.path().join("wt_d");
    for d in [&wt_a, &wt_b, &wt_c, &wt_d] {
        fs::create_dir_all(d).unwrap();
    }

    let cfg = WarmSlotConfig {
        enabled: true,
        max_slots: 3,
        wait_timeout: Duration::from_secs(1),
    };

    // Sequential alternating builds of wt_a (commit AAA) and wt_b (commit BBB) must spread
    // across slot-0 and slot-1 instead of thrashing slot-0!
    {
        let l_a = acquire_warm_slot(&pool, &wt_a, "aaaa1111", &cfg, true)
            .unwrap()
            .expect("wt_a gets slot-0");
        assert_eq!(l_a.slot_index(), 0);
        assert!(!l_a.affinity_hit());
    }
    {
        let l_b = acquire_warm_slot(&pool, &wt_b, "bbbb2222", &cfg, true)
            .unwrap()
            .expect("wt_b gets unused slot-1 instead of evicting wt_a from slot-0");
        assert_eq!(l_b.slot_index(), 1);
        assert!(!l_b.affinity_hit());
    }
    // Alternating back to wt_a hits slot-0 (exact worktree affinity), and wt_b hits slot-1!
    {
        let l_a2 = acquire_warm_slot(&pool, &wt_a, "aaaa9999", &cfg, true)
            .unwrap()
            .expect("wt_a returns to its own slot-0 even after commit change");
        assert_eq!(l_a2.slot_index(), 0);
        assert!(l_a2.affinity_hit());
    }
    {
        let l_b2 = acquire_warm_slot(&pool, &wt_b, "bbbb2222", &cfg, true)
            .unwrap()
            .expect("wt_b returns to slot-1");
        assert_eq!(l_b2.slot_index(), 1);
        assert!(l_b2.affinity_hit());
    }
    // A third worktree wt_c on the SAME git_head as wt_b matches slot-1 via git_head affinity.
    {
        let l_c = acquire_warm_slot(&pool, &wt_c, "bbbb2222", &cfg, true)
            .unwrap()
            .expect("wt_c matches git_head on slot-1");
        assert_eq!(l_c.slot_index(), 1);
        assert!(l_c.affinity_hit());
    }
    // Now fill slot-2 with wt_d (commit dddd), then set deterministic timestamps to verify LRU.
    {
        let l_d = acquire_warm_slot(&pool, &wt_d, "dddd4444", &cfg, true)
            .unwrap()
            .expect("wt_d uses unused slot-2");
        assert_eq!(l_d.slot_index(), 2);
    }
    // Stamp slot-0 = 200, slot-1 = 100 (oldest!), slot-2 = 300; a brand new worktree on a new
    // commit must evict LRU slot-1!
    for (idx, ts) in [(0, 200u64), (1, 100), (2, 300)] {
        let lp = pool.join(format!("slot-{idx}/slot.lock"));
        let mut meta = read_slot_metadata_path(&lp).unwrap();
        meta.last_used_unix_s = ts;
        let mut f = open_slot_lock_file(&lp).unwrap();
        write_slot_metadata(&mut f, &meta).unwrap();
    }
    let wt_e = td.path().join("wt_e");
    fs::create_dir_all(&wt_e).unwrap();
    let l_e = acquire_warm_slot(&pool, &wt_e, "eeee5555", &cfg, true)
        .unwrap()
        .expect("wt_e evicts LRU slot-1");
    assert_eq!(l_e.slot_index(), 1);
    assert!(!l_e.affinity_hit());
}

#[test]
fn exclusive_flock_routes_concurrent_caller_to_second_slot_and_times_out_when_full() {
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE.write().unwrap();
    let td = TempDir::new().unwrap();
    let pool = td.path().join("pool");
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    let wt3 = td.path().join("wt3");
    for d in [&wt1, &wt2, &wt3] {
        fs::create_dir_all(d).unwrap();
    }

    let cfg = WarmSlotConfig {
        enabled: true,
        max_slots: 2,
        wait_timeout: Duration::from_millis(0),
    };

    let lease0 = acquire_warm_slot(&pool, &wt1, "head1", &cfg, true)
        .unwrap()
        .expect("first caller acquires slot-0");
    assert_eq!(lease0.slot_index(), 0);

    let lease1 = acquire_warm_slot(&pool, &wt2, "head1", &cfg, true)
        .unwrap()
        .expect("second caller routes to slot-1");
    assert_eq!(lease1.slot_index(), 1);

    let third = acquire_warm_slot(&pool, &wt3, "head1", &cfg, true).unwrap();
    assert!(third.is_none(), "expected None when all slots are busy");

    drop(lease0);
    let reused = acquire_warm_slot(&pool, &wt3, "head1", &cfg, true)
        .unwrap()
        .expect("slot-0 reusable after drop");
    assert_eq!(reused.slot_index(), 0);
    assert!(reused.affinity_hit());
    drop(lease1);
}

#[test]
fn safe_auto_bypass_catches_cache_overlap_xcconfig_multiline_pbx_xcloom_json_and_symlinks() {
    let td = TempDir::new().unwrap();
    let cache = td.path().join("cache");
    fs::create_dir_all(&cache).unwrap();
    let cfg = WarmSlotConfig::default();

    // 1. Clean self-contained repo is eligible on macOS, bypassed on non-macOS.
    let clean = td.path().join("clean_repo");
    fs::create_dir_all(clean.join("Packages/LocalA")).unwrap();
    fs::write(
        clean.join("Packages/LocalA/Package.swift"),
        r#"// swift-tools-version: 5.9
let package = Package(dependencies: [.package(path: "../LocalB")])"#,
    )
    .unwrap();
    assert_eq!(
        check_warm_slot_eligibility_with_platform(&clean, &cache, None, &cfg, false, false, true),
        WarmSlotEligibility::Eligible,
        "intra-repo ../LocalB inside Packages/LocalA must remain eligible"
    );
    match check_warm_slot_eligibility_with_platform(&clean, &cache, None, &cfg, false, false, false)
    {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("macOS"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("non-macOS must bypass"),
    }

    // 2. Cache directory inside `repo_dir` (e.g. `XCLOOM_CACHE_DIR=.cache`) must bypass!
    let nested_cache = clean.join(".cache");
    match check_warm_slot_eligibility_with_platform(
        &clean,
        &nested_cache,
        None,
        &cfg,
        false,
        false,
        true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("overlaps repo_dir"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("cache inside repo_dir must bypass"),
    }

    // 3. `--workspace-root` pointing outside `repo_dir` triggers bypass.
    match check_warm_slot_eligibility_with_platform(
        &clean,
        &cache,
        Some(td.path()),
        &cfg,
        false,
        false,
        true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("workspace_root"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("external workspace_root must bypass"),
    }

    // 4. `Package@swift-5.9.swift` escaping `repo_dir` triggers bypass.
    let esc_pkg = td.path().join("esc_pkg_repo");
    fs::create_dir_all(&esc_pkg).unwrap();
    fs::write(
        esc_pkg.join("Package@swift-5.9.swift"),
        r#"let package = Package(dependencies: [.package(path: "../ExternalPkg")])"#,
    )
    .unwrap();
    match check_warm_slot_eligibility_with_platform(
        &esc_pkg, &cache, None, &cfg, false, false, true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("Package@swift-5.9.swift"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("escaping Package@swift-*.swift must bypass"),
    }

    // 5. Multi-line `project.pbxproj` array + `$(SOURCE_ROOT)/../Shared` + `${PODS_ROOT}/../..`.
    let esc_pbx = td.path().join("esc_pbx_repo");
    fs::create_dir_all(esc_pbx.join("App.xcodeproj")).unwrap();
    fs::write(
        esc_pbx.join("App.xcodeproj/project.pbxproj"),
        "HEADER_SEARCH_PATHS = (\n  \"$(inherited)\",\n  \"$(SOURCE_ROOT)/../SharedHeaders\",\n);\n",
    )
    .unwrap();
    match check_warm_slot_eligibility_with_platform(
        &esc_pbx, &cache, None, &cfg, false, false, true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("project.pbxproj"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("escaping $(SOURCE_ROOT)/.. must bypass"),
    }

    // 6. `.xcconfig` with `-I../Shared` and `${PODS_ROOT}/../..` both trigger bypass.
    let esc_xcc = td.path().join("esc_xcc_repo");
    fs::create_dir_all(&esc_xcc).unwrap();
    fs::write(
        esc_xcc.join("Debug.xcconfig"),
        "OTHER_CFLAGS = $(inherited) -I../SharedInc\n",
    )
    .unwrap();
    match check_warm_slot_eligibility_with_platform(
        &esc_xcc, &cache, None, &cfg, false, false, true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("Debug.xcconfig"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("escaping xcconfig -I../ must bypass"),
    }
    fs::write(
        esc_xcc.join("Debug.xcconfig"),
        "OTHER_LDFLAGS = -L\"${PODS_ROOT}/../../Vendor\"\n",
    )
    .unwrap();
    match check_warm_slot_eligibility_with_platform(
        &esc_xcc, &cache, None, &cfg, false, false, true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains("Debug.xcconfig"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("unknown ${{PODS_ROOT}}/../.. must fail closed"),
    }

    // 7. `.xcloom.json` referencing `../Other.xcodeproj` triggers bypass.
    let esc_cfg = td.path().join("esc_cfg_repo");
    fs::create_dir_all(&esc_cfg).unwrap();
    fs::write(
        esc_cfg.join(".xcloom.json"),
        r#"{"project":"../Other.xcodeproj"}"#,
    )
    .unwrap();
    match check_warm_slot_eligibility_with_platform(
        &esc_cfg, &cache, None, &cfg, false, false, true,
    ) {
        WarmSlotEligibility::Bypass(r) => assert!(r.contains(".xcloom.json"), "{r}"),
        WarmSlotEligibility::Eligible => panic!("escaping .xcloom.json must bypass"),
    }

    // 8. Escaping symlink bypasses; valid intra-repo absolute symlink is rewritten to relative!
    #[cfg(unix)]
    {
        let outside = td.path().join("outside.swift");
        fs::write(&outside, b"// outside").unwrap();
        let esc_sym = td.path().join("esc_sym_repo");
        fs::create_dir_all(&esc_sym).unwrap();
        std::os::unix::fs::symlink(&outside, esc_sym.join("Escape.swift")).unwrap();
        match check_warm_slot_eligibility_with_platform(
            &esc_sym, &cache, None, &cfg, false, false, true,
        ) {
            WarmSlotEligibility::Bypass(r) => assert!(r.contains("symlink"), "{r}"),
            WarmSlotEligibility::Eligible => panic!("escaping symlink must bypass"),
        }

        let valid_sym = td.path().join("valid_sym_repo");
        fs::create_dir_all(valid_sym.join("Sources/Nested")).unwrap();
        let real_file = valid_sym.join("Sources/Real.swift");
        fs::write(&real_file, b"// real").unwrap();
        let canon_real = fs::canonicalize(&real_file).unwrap();
        std::os::unix::fs::symlink(&canon_real, valid_sym.join("Sources/Nested/AbsLink.swift"))
            .unwrap();
        assert_eq!(
            check_warm_slot_eligibility_with_platform(
                &valid_sym, &cache, None, &cfg, false, false, true
            ),
            WarmSlotEligibility::Eligible
        );
        let slot_src = td.path().join("valid_sym_slot/src");
        sync_worktree_to_slot(&valid_sym, &slot_src).unwrap();
        let link_target = fs::read_link(slot_src.join("Sources/Nested/AbsLink.swift")).unwrap();
        assert!(
            link_target.is_relative(),
            "intra-repo absolute symlink must be rewritten relative inside slot/src, got {link_target:?}"
        );
        assert_eq!(link_target, PathBuf::from("../Real.swift"));
    }
}

#[test]
fn materialize_slot_products_ignores_stale_other_branch_apps_and_picks_fresh_target() {
    let td = TempDir::new().unwrap();
    let slot_dd = td.path().join("slot-0/DerivedData");
    let caller_dd = td.path().join("caller-dd");
    let sub = "Debug-iphonesimulator";
    let slot_prod = slot_dd.join("Build/Products").join(sub);

    // Older `.app` from another branch (alphabetically FIRST!).
    let old_app = slot_prod.join("AlphaOldBranch.app");
    fs::create_dir_all(&old_app).unwrap();
    fs::write(old_app.join("AlphaOldBranch"), b"stale-branch-bin").unwrap();
    let stale_time = SystemTime::now() - Duration::from_secs(600);
    for p in [old_app.join("AlphaOldBranch"), old_app.clone()] {
        if let Ok(f) = OpenOptions::new().write(true).open(&p) {
            let _ = f.set_modified(stale_time);
        }
    }
    let build_started_at = SystemTime::now();

    // Freshly built `.app` for this build (alphabetically AFTER AlphaOldBranch!).
    let fresh_app = slot_prod.join("ZetaTarget.app");
    fs::create_dir_all(&fresh_app).unwrap();
    fs::write(fresh_app.join("ZetaTarget"), b"fresh-macho").unwrap();
    let fresh_dsym = slot_prod.join("ZetaTarget.app.dSYM");
    fs::create_dir_all(&fresh_dsym).unwrap();
    fs::write(fresh_dsym.join("Info.plist"), b"fresh-dsym").unwrap();

    // Seed a stale `.app` inside caller_dd to ensure stale caller products are cleared too.
    let caller_stale = caller_dd
        .join("Build/Products")
        .join(sub)
        .join("OldCaller.app");
    fs::create_dir_all(&caller_stale).unwrap();

    let mat = materialize_slot_products(&slot_dd, &caller_dd, sub, "ZetaTarget", build_started_at)
        .unwrap()
        .expect("materialized fresh app");
    assert_eq!(
        mat,
        caller_dd
            .join("Build/Products")
            .join(sub)
            .join("ZetaTarget.app")
    );
    assert!(
        !caller_dd
            .join("Build/Products")
            .join(sub)
            .join("AlphaOldBranch.app")
            .exists(),
        "stale other-branch .app must NOT be copied into caller products"
    );
    assert!(
        !caller_stale.exists(),
        "stale caller .app must be cleared before materialization"
    );
    assert!(caller_dd
        .join("Build/Products")
        .join(sub)
        .join("ZetaTarget.app.dSYM/Info.plist")
        .is_file());

    // Overwriting the slot's .app later must NOT affect the caller's materialized copy.
    fs::write(fresh_app.join("ZetaTarget"), b"overwritten-in-slot").unwrap();
    assert_eq!(fs::read(mat.join("ZetaTarget")).unwrap(), b"fresh-macho");
}

#[test]
fn monorepo_subdirectories_get_isolated_repo_keys_and_absolutize_paths_works() {
    let td = TempDir::new().unwrap();
    let root = td.path().join("mono");
    let app_a = root.join("apps/AppA");
    let app_b = root.join("apps/AppB");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(&app_a).unwrap();
    fs::create_dir_all(&app_b).unwrap();

    let key_a = repo_key_for_worktree(&app_a);
    let key_b = repo_key_for_worktree(&app_b);
    let key_root = repo_key_for_worktree(&root);
    assert_ne!(
        key_a, key_b,
        "sibling monorepo apps must NOT collide on the same warm-slot pool"
    );
    assert_ne!(key_a, key_root);

    // Relative `--archive-out` and `-xcconfig` / `-resultBundlePath` absolutize against caller cwd.
    let caller_cwd = td.path().join("cwd");
    fs::create_dir_all(&caller_cwd).unwrap();
    fs::write(caller_cwd.join("ci.xcconfig"), b"FOO = 1\n").unwrap();
    let (abs_arch, abs_extra) = absolutize_xcodebuild_paths(
        &caller_cwd,
        &app_a,
        Some(Path::new("./out/Demo.xcarchive")),
        &[
            "-xcconfig".into(),
            "ci.xcconfig".into(),
            "-resultBundlePath".into(),
            "build/res.xcresult".into(),
        ],
    )
    .unwrap();
    assert_eq!(abs_arch, Some(caller_cwd.join("out/Demo.xcarchive")));
    assert_eq!(
        abs_extra[1],
        caller_cwd.join("ci.xcconfig").to_string_lossy()
    );
    assert_eq!(
        abs_extra[3],
        caller_cwd.join("build/res.xcresult").to_string_lossy()
    );

    // Unknown flag carrying relative path fails closed so warm slots bypass safely.
    assert!(absolutize_xcodebuild_paths(
        &caller_cwd,
        &app_a,
        None,
        &["-customFlag".into(), "../outside.plist".into()],
    )
    .is_err());
}

#[test]
fn clean_warm_slot_pool_removes_idle_slots_and_skips_locked_slots() {
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE.write().unwrap();
    let td = TempDir::new().unwrap();
    let pool = td.path().join("pool");
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    fs::create_dir_all(&wt1).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    let cfg = WarmSlotConfig {
        enabled: true,
        max_slots: 2,
        wait_timeout: Duration::from_secs(1),
    };

    let l0 = acquire_warm_slot(&pool, &wt1, "h1", &cfg, true)
        .unwrap()
        .unwrap();
    let l1 = acquire_warm_slot(&pool, &wt2, "h2", &cfg, true)
        .unwrap()
        .unwrap();
    fs::write(l0.derived_data_dir().join("a.db"), vec![b'a'; 1024]).unwrap();
    fs::write(l1.derived_data_dir().join("b.db"), vec![b'b'; 2048]).unwrap();
    // Release slot-1 while keeping slot-0 locked.
    drop(l1);

    let res = clean_warm_slot_pool(&pool, false);
    assert_eq!(res.removed.len(), 1);
    assert!(res.removed[0].0.ends_with("slot-1"));
    assert_eq!(res.skipped_notes.len(), 1);
    assert!(res.skipped_notes[0].contains("slot-0"));
    assert!(pool.join("slot-0").is_dir());
    assert!(!pool.join("slot-1").exists());

    // Release slot-0 and clean again -> whole pool removed.
    drop(l0);
    let res2 = clean_warm_slot_pool(&pool, false);
    assert_eq!(res2.removed.len(), 1);
    assert!(res2.skipped_notes.is_empty());
    assert!(!pool.exists());
}

#[test]
fn diagnostic_line_rewriter_and_config_defaults_work() {
    let slot_src = Path::new("/tmp/cache/warm-slots/abc123/slot-0/src");
    let caller_repo = Path::new("/Users/dev/worktrees/feature-a");
    let raw = "/tmp/cache/warm-slots/abc123/slot-0/src/Sources/App.swift:12:5: error: cannot find 'foo' in scope";
    assert_eq!(
        rewrite_slot_path_in_line(raw, slot_src, caller_repo),
        "/Users/dev/worktrees/feature-a/Sources/App.swift:12:5: error: cannot find 'foo' in scope"
    );

    let c_default = WarmSlotConfig::from_lookup(false, |_| None);
    assert!(c_default.enabled);
    assert_eq!(c_default.max_slots, 3);
    assert_eq!(c_default.wait_timeout, Duration::from_secs(15));

    let c_flag = WarmSlotConfig::from_lookup(true, |_| Some("8".into()));
    assert!(!c_flag.enabled);
    assert_eq!(c_flag.max_slots, 8);

    let c_env_off = WarmSlotConfig::from_lookup(false, |k| match k {
        ENV_WARM_SLOTS => Some("0".into()),
        ENV_WARM_SLOTS_MAX => Some("99".into()),
        _ => None,
    });
    assert!(!c_env_off.enabled);
    assert_eq!(c_env_off.max_slots, 16);
}

#[test]
fn slot_local_gitdir_tracks_worktrees_without_env_overrides_and_mode_chmod_preserves_mtime() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    let wt2 = td.path().join("wt2");
    let slot_dir = td.path().join("slot-0");
    let slot_src = slot_dir.join("src");
    fs::create_dir_all(&repo).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test"]);
    fs::write(repo.join("script.sh"), "#!/bin/sh\necho v1\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "c1"]);
    let sha1 = run_git(&repo, &["rev-parse", "HEAD"]);

    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "branch-b",
            wt2.to_str().unwrap(),
        ],
    );
    fs::write(wt2.join("script.sh"), "#!/bin/sh\necho v2\n").unwrap();
    run_git(&wt2, &["add", "."]);
    run_git(&wt2, &["commit", "-q", "-m", "c2"]);
    let sha2 = run_git(&wt2, &["rev-parse", "HEAD"]);
    assert_ne!(sha1, sha2);

    // Sync worktree 1 -> slot_src: `git rev-parse HEAD` inside slot_src returns sha1 with NO GIT_DIR env.
    sync_worktree_to_slot(&repo, &slot_src).unwrap();
    let slot_sha1 = run_git(&slot_src, &["rev-parse", "HEAD"]);
    assert_eq!(slot_sha1, sha1);

    // Mode-only chmod on unchanged file must update permissions in place WITHOUT bumping mtime/inode!
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dst_script = slot_src.join("script.sh");
        let before = fs::symlink_metadata(&dst_script).unwrap();
        let mut perms = fs::metadata(repo.join("script.sh")).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(repo.join("script.sh"), perms).unwrap();

        let stats = sync_worktree_to_slot(&repo, &slot_src).unwrap();
        assert_eq!(
            stats.synced_files, 0,
            "mode-only chmod should not re-copy file"
        );
        let after = fs::symlink_metadata(&dst_script).unwrap();
        assert_eq!(after.permissions().mode() & 0o777, 0o755);
        assert_eq!(
            after.ino(),
            before.ino(),
            "inode must be preserved on chmod"
        );
        assert_eq!(
            after.modified().unwrap(),
            before.modified().unwrap(),
            "mtime must be preserved on mode-only chmod"
        );
    }

    // Sync worktree 2 into the same slot -> slot-local gitdir updates to sha2 seamlessly.
    sync_worktree_to_slot(&wt2, &slot_src).unwrap();
    let slot_sha2 = run_git(&slot_src, &["rev-parse", "HEAD"]);
    assert_eq!(slot_sha2, sha2);

    // Non-git dir removes stale `.git` pointer cleanly.
    let non_git = td.path().join("plain");
    fs::create_dir_all(&non_git).unwrap();
    fs::write(non_git.join("main.swift"), "print(1)\n").unwrap();
    sync_worktree_to_slot(&non_git, &slot_src).unwrap();
    assert!(!slot_src.join(".git").exists());
    assert!(!slot_dir.join("gitdir").exists());
}

#[test]
fn list_warm_slot_pool_status_reports_locked_and_idle_without_mutating() {
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE.write().unwrap();
    let td = TempDir::new().unwrap();
    let pool = td.path().join("pool");
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    fs::create_dir_all(&wt1).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    let cfg = WarmSlotConfig {
        enabled: true,
        max_slots: 2,
        wait_timeout: Duration::from_secs(1),
    };
    let l0 = acquire_warm_slot(&pool, &wt1, "head-a", &cfg, true)
        .unwrap()
        .unwrap();
    let l1 = acquire_warm_slot(&pool, &wt2, "head-b", &cfg, true)
        .unwrap()
        .unwrap();
    fs::write(l0.derived_data_dir().join("x.dat"), vec![0u8; 512]).unwrap();
    drop(l1);

    let entries = list_warm_slot_pool_status(&pool, 2);
    assert_eq!(entries.len(), 2);
    assert!(entries[0].locked);
    assert_eq!(entries[0].slot_index, 0);
    assert_eq!(entries[0].git_head, "head-a");
    assert!(entries[0].derived_data_bytes >= 512);
    assert!(!entries[1].locked);
    assert_eq!(entries[1].slot_index, 1);
    assert_eq!(entries[1].git_head, "head-b");
    drop(l0);
}

#[cfg(unix)]
#[tokio::test]
async fn xcodebuild_passthrough_rewrites_paths_scrubs_env_and_copies_products() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("app");
    let cache = td.path().join("cache");
    let products_out = td.path().join("products_out");
    let env_capture = td.path().join("env.txt");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "print(\"hi\")\n").unwrap();

    let stub = td.path().join("fake-xcodebuild");
    let stub_body = format!(
        r#"#!/bin/sh
PREV=""
DD=""
for arg in "$@"; do
  if [ "$PREV" = "-derivedDataPath" ]; then DD="$arg"; fi
  PREV="$arg"
done
printf 'PWD=%s\nOLDPWD=%s\nTERM_SESSION_ID=%s\nGIT_DIR=%s\nDD=%s\n' "$PWD" "${{OLDPWD:-}}" "${{TERM_SESSION_ID:-}}" "${{GIT_DIR:-}}" "$DD" > "{}"
if [ -n "$DD" ]; then
  mkdir -p "$DD/Build/Products/Debug-iphonesimulator/Demo.app"
  echo "built" > "$DD/Build/Products/Debug-iphonesimulator/Demo.app/Demo"
fi
echo "$PWD/Sources/App.swift:1:1: warning: demo"
echo "stderr-note: $PWD/Sources/App.swift" >&2
for arg in "$@"; do
  if [ "$arg" = "FAIL_ME" ]; then exit 65; fi
done
exit 0
"#,
        env_capture.display()
    );
    xcloom_test_support::write_cached_stub_script(&stub, &stub_body);

    let out = super::super::xcodebuild_passthrough::run_xcodebuild_passthrough(
        super::super::xcodebuild_passthrough::XcodebuildPassthroughOptions {
            caller_cwd: repo.clone(),
            repo_override: None,
            products_to: Some(products_out.clone()),
            cache_dir_override: Some(cache.clone()),
            xcodebuild_bin_override: Some(stub.clone()),
            no_warm_slots: false,
            enable_cas: false,
            untrusted_pr: false,
            remote_cas_read_only: false,
            remote_cas_url_override: None,
            quiet: true,
            capture_output: true,
            xcodebuild_args: vec!["-scheme".into(), "Demo".into(), "build".into()],
        },
    )
    .await
    .unwrap();

    assert_eq!(out.exit_code, 0);
    #[cfg(target_os = "macos")]
    {
        assert!(out.used_warm_slot);
        assert_eq!(out.slot_index, Some(0));
        let cap = fs::read_to_string(&env_capture).unwrap();
        assert!(cap.contains("OLDPWD=\n"), "OLDPWD must be stripped: {cap}");
        assert!(
            cap.contains("TERM_SESSION_ID=\n"),
            "TERM_SESSION_ID must be stripped: {cap}"
        );
        assert!(
            cap.contains("GIT_DIR=\n"),
            "GIT_DIR must be stripped: {cap}"
        );
        assert!(
            !out.stdout.as_deref().unwrap_or("").contains("warm-slots"),
            "stdout must rewrite slot path back to caller repo: {:?}",
            out.stdout
        );
        assert!(
            !out.stderr.as_deref().unwrap_or("").contains("warm-slots"),
            "stderr must rewrite slot path back to caller repo: {:?}",
            out.stderr
        );
        assert!(products_out
            .join("Debug-iphonesimulator/Demo.app/Demo")
            .is_file());
    }

    // Non-zero exit code must propagate verbatim.
    let fail = super::super::xcodebuild_passthrough::run_xcodebuild_passthrough(
        super::super::xcodebuild_passthrough::XcodebuildPassthroughOptions {
            caller_cwd: repo.clone(),
            repo_override: None,
            products_to: None,
            cache_dir_override: Some(cache.clone()),
            xcodebuild_bin_override: Some(stub.clone()),
            no_warm_slots: false,
            enable_cas: false,
            untrusted_pr: false,
            remote_cas_read_only: false,
            remote_cas_url_override: None,
            quiet: true,
            capture_output: true,
            xcodebuild_args: vec!["-scheme".into(), "Demo".into(), "FAIL_ME".into()],
        },
    )
    .await
    .unwrap();
    assert_eq!(fail.exit_code, 65);

    // Query-only flags must bypass warm slots completely.
    let q = super::super::xcodebuild_passthrough::run_xcodebuild_passthrough(
        super::super::xcodebuild_passthrough::XcodebuildPassthroughOptions {
            caller_cwd: repo.clone(),
            repo_override: None,
            products_to: None,
            cache_dir_override: Some(cache.clone()),
            xcodebuild_bin_override: Some(stub.clone()),
            no_warm_slots: false,
            enable_cas: false,
            untrusted_pr: false,
            remote_cas_read_only: false,
            remote_cas_url_override: None,
            quiet: true,
            capture_output: true,
            xcodebuild_args: vec!["-version".into()],
        },
    )
    .await
    .unwrap();
    assert_eq!(q.exit_code, 0);
    assert!(!q.used_warm_slot);

    // Untrusted PR must skip shared warm slots AND hosted https:// Direct-CAS URL must populate
    // the clear `xcloom build --local --engine auto` notice instead of silently falling back.
    let untrusted = super::super::xcodebuild_passthrough::run_xcodebuild_passthrough(
        super::super::xcodebuild_passthrough::XcodebuildPassthroughOptions {
            caller_cwd: repo,
            repo_override: None,
            products_to: None,
            cache_dir_override: Some(cache),
            xcodebuild_bin_override: Some(stub),
            no_warm_slots: false,
            enable_cas: false,
            untrusted_pr: true,
            remote_cas_read_only: false,
            remote_cas_url_override: Some("https://cloud.xcloom.dev".into()),
            quiet: true,
            capture_output: true,
            xcodebuild_args: vec!["-scheme".into(), "Demo".into(), "build".into()],
        },
    )
    .await
    .unwrap();
    assert_eq!(untrusted.exit_code, 0);
    assert!(
        !untrusted.used_warm_slot,
        "untrusted_pr=true must never reuse shared warm build slots"
    );
    let note = untrusted
        .remote_cas_note
        .as_deref()
        .expect("hosted https:// remote CAS URL must surface explicit notice");
    assert!(
        note.contains("hosted control-plane Direct-CAS")
            && note.contains("xcloom build --local --engine auto"),
        "unexpected remote_cas_note: {note}"
    );
}

#[test]
fn eligibility_allows_dyld_rpaths_with_parent_segments_and_still_catches_real_escapes() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("app");
    let cache = td.path().join("cache");
    fs::create_dir_all(repo.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("Packages/Core")).unwrap();
    fs::write(
        repo.join("App.xcodeproj/project.pbxproj"),
        r#"// !$*UTF8*$!
{
    buildSettings = {
        LD_RUNPATH_SEARCH_PATHS = (
            "$(inherited)",
            "@executable_path/Frameworks",
            "@executable_path/../../Frameworks",
            "@loader_path/../Frameworks",
        );
        OTHER_LDFLAGS = "$(inherited) @executable_path/../../Frameworks";
    };
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Packages/Core/Package.swift"),
        r#"// swift-tools-version: 5.9
let deps = [.package(path: "../OtherPkg")]
"#,
    )
    .unwrap();

    let cfg = WarmSlotConfig::default();
    assert_eq!(
        check_warm_slot_eligibility_with_platform(&repo, &cache, None, &cfg, false, false, true),
        WarmSlotEligibility::Eligible,
        "dyld @executable_path/../../Frameworks and intra-repo Packages/.. must stay eligible"
    );

    // Real escape mixed with `$(inherited)` in the same quoted string must still bypass!
    fs::write(
        repo.join("App.xcodeproj/project.pbxproj"),
        r#"// !$*UTF8*$!
{
    buildSettings = {
        FRAMEWORK_SEARCH_PATHS = "$(inherited) ../ExternalFrameworks";
    };
}
"#,
    )
    .unwrap();
    assert!(matches!(
        check_warm_slot_eligibility_with_platform(&repo, &cache, None, &cfg, false, false, true),
        WarmSlotEligibility::Bypass(_)
    ));
}
