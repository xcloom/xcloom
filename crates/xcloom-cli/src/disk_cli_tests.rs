use super::*;
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn backdate_path(path: &Path, age_secs: u64) {
    let target_ts = SystemTime::now()
        .checked_sub(Duration::from_secs(age_secs))
        .unwrap_or(UNIX_EPOCH);
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let secs = target_ts
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as libc::time_t)
            .unwrap_or(0);
        let tv = [
            libc::timeval {
                tv_sec: secs,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: secs,
                tv_usec: 0,
            },
        ];
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        unsafe {
            let rc = libc::utimes(c_path.as_ptr(), tv.as_ptr());
            assert_eq!(rc, 0, "utimes failed for {}", path.display());
        }
    }
    #[cfg(not(unix))]
    if path.is_file() {
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(target_ts).unwrap();
    }
}

fn seed_temp_disk_home(root: &Path) -> DiskRoots {
    let roots = DiskRoots::from_home(root);
    let sim_cache_item = roots.sim_caches_dir.join("dyld-old");
    fs::create_dir_all(&sim_cache_item).unwrap();
    let cache_file = sim_cache_item.join("cache.bin");
    fs::write(&cache_file, vec![0xAB; 4096]).unwrap();
    // Backdate > 24h so recent-mtime protection never blocks pruning in tests.
    backdate_path(&cache_file, 48 * 3600);
    backdate_path(&sim_cache_item, 48 * 3600);

    let archive_item = roots.archives_dir.join("2026-11-01/Demo.xcarchive");
    fs::create_dir_all(&archive_item).unwrap();
    let plist_p = archive_item.join("Info.plist");
    fs::write(&plist_p, b"<plist/>").unwrap();
    backdate_path(&plist_p, 48 * 3600);
    backdate_path(&archive_item, 48 * 3600);
    backdate_path(&roots.archives_dir.join("2026-11-01"), 48 * 3600);
    roots
}

#[test]
fn mcp_disk_scan_and_prune_default_safe_dry_run_and_apply_deletes_only_safe() {
    let td = tempfile::tempdir().unwrap();
    let roots = seed_temp_disk_home(td.path());

    // 1. Scan reports both sim_caches (safe) and archives (manual_review).
    let scan_json: Value = serde_json::from_str(
        &run_mcp_disk_with_roots(&json!({ "action": "scan" }), roots.clone(), false).unwrap(),
    )
    .unwrap();
    assert!(scan_json["total_items"].as_u64().unwrap_or(0) >= 2);
    assert!(
        scan_json["total_reclaimable_logical_bytes"]
            .as_u64()
            .unwrap_or(0)
            >= 4096
    );

    // 2. Default prune is safe dry-run (never deletes anything).
    let dry_json: Value = serde_json::from_str(
        &run_mcp_disk_with_roots(&json!({ "action": "prune" }), roots.clone(), false).unwrap(),
    )
    .unwrap();
    assert_eq!(dry_json["dry_run"], json!(true));
    assert_eq!(dry_json["safe_only"], json!(true));
    assert_eq!(dry_json["deleted_paths"].as_array().unwrap().len(), 0);
    assert!(
        !dry_json["planned_paths"].as_array().unwrap().is_empty(),
        "expected safe cache to be planned: {dry_json}"
    );
    assert!(roots.sim_caches_dir.join("dyld-old").exists());
    assert!(roots.archives_dir.join("2026-11-01").exists());

    // 3. Apply safe prune deletes sim_caches but preserves ManualReview archives.
    let apply_json: Value = serde_json::from_str(
        &run_mcp_disk_with_roots(
            &json!({ "action": "prune", "apply": true }),
            roots.clone(),
            false,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_json["dry_run"], json!(false));
    assert_eq!(apply_json["deleted_paths"].as_array().unwrap().len(), 1);
    assert!(!roots.sim_caches_dir.join("dyld-old").exists());
    assert!(
        roots.archives_dir.join("2026-11-01").exists(),
        "safe prune must never delete Xcode Archives"
    );
}

#[test]
fn mcp_disk_safe_false_alone_never_deletes_archives_without_unsafe_flag() {
    let td = tempfile::tempdir().unwrap();
    let roots = seed_temp_disk_home(td.path());

    let res: Value = serde_json::from_str(
        &run_mcp_disk_with_roots(
            &json!({
                "action": "prune",
                "apply": true,
                "safe": false,
                "categories": ["archives"]
            }),
            roots.clone(),
            false,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(res["safe_only"], json!(true));
    assert_eq!(res["deleted_paths"].as_array().unwrap().len(), 0);
    assert!(
        roots
            .archives_dir
            .join("2026-11-01/Demo.xcarchive")
            .exists(),
        "`safe: false` without `unsafe_include_archives: true` must never delete Xcode Archives"
    );
}

#[test]
fn mcp_disk_rejects_wrong_json_types_strictly() {
    let td = tempfile::tempdir().unwrap();
    let roots = seed_temp_disk_home(td.path());

    for bad in [
        json!({ "action": "prune", "older_than_days": "30" }),
        json!({ "action": "prune", "older_than_days": -1 }),
        json!({ "action": "prune", "older_than_days": 30.0 }),
        json!({ "action": "prune", "apply": "true" }),
        json!({ "action": "prune", "safe": "false" }),
        json!({ "action": "prune", "unsafe_include_archives": 1 }),
        json!({ "action": "scan", "markdown": "yes" }),
        json!({ "action": "scan", "probe_simctl": "false" }),
        json!({ "action": "scan", "repo_dir": 123 }),
    ] {
        let err = run_mcp_disk_with_roots(&bad, roots.clone(), false)
            .expect_err(&format!("expected strict type rejection for {bad}"));
        assert!(
            format!("{err:#}").contains("must be"),
            "unexpected error for {bad}: {err:#}"
        );
    }
}

#[test]
fn disk_active_worktree_discovery_includes_sibling_git_worktrees() {
    let td = tempfile::tempdir().unwrap();
    let main_repo = td.path().join("MainRepo");
    let sibling_wt = td.path().join("SiblingWt");
    fs::create_dir_all(&main_repo).unwrap();
    assert!(Command::new("git")
        .args([
            "-C",
            main_repo.to_str().unwrap(),
            "-c",
            "core.fsync=none",
            "init",
            "-q",
        ])
        .status()
        .unwrap()
        .success());
    let _ = fs::remove_dir_all(main_repo.join(".git/hooks"));
    fs::write(main_repo.join("README.md"), "hi\n").unwrap();
    assert!(Command::new("git")
        .args([
            "-C",
            main_repo.to_str().unwrap(),
            "-c",
            "core.fsync=none",
            "add",
            ".",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            main_repo.to_str().unwrap(),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.com",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            main_repo.to_str().unwrap(),
            "-c",
            "core.fsync=none",
            "worktree",
            "add",
            "-q",
            "--detach",
            sibling_wt.to_str().unwrap(),
            "HEAD",
        ])
        .status()
        .unwrap()
        .success());

    let discovered = discover_active_worktree_roots(Some(&main_repo), false);
    let canon_main = fs::canonicalize(&main_repo).unwrap();
    let canon_sib = fs::canonicalize(&sibling_wt).unwrap();
    assert!(
        discovered.contains(&canon_main),
        "missing main repo {canon_main:?} in {discovered:?}"
    );
    assert!(
        discovered.contains(&canon_sib),
        "missing sibling worktree {canon_sib:?} in {discovered:?}"
    );
}
