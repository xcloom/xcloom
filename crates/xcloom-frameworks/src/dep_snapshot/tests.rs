#[cfg(unix)]
use super::fs_ops::is_pid_definitely_dead;
use super::verify::{current_home_dir, restore_record_path};
use super::*;
use crate::prepare::PrepareTrustPolicy;
use proptest::prelude::*;
use std::io::Write;
use tempfile::TempDir;

fn write_file(root: &Path, rel: &str, body: &[u8]) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

fn make_git_repo(root: &Path) -> PathBuf {
    fs::create_dir_all(root.join(".git")).unwrap();
    root.to_path_buf()
}

#[cfg(unix)]
fn set_exact_mtime(path: &Path, mtime_secs: i64, mtime_nsec: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: mtime_secs as libc::time_t,
            tv_nsec: mtime_nsec as libc::c_long,
        },
        libc::timespec {
            tv_sec: mtime_secs as libc::time_t,
            tv_nsec: mtime_nsec as libc::c_long,
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "utimensat failed: {}",
        std::io::Error::last_os_error()
    );
}

#[test]
fn capture_restore_store_record_and_invalidation_on_edit() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let src_pods = tmp.path().join("wt1/ios/Pods");
    write_file(&src_pods, "Manifest.lock", b"PODS:\n  - Foo (1.0.0)\n");
    write_file(
        &src_pods,
        "Foo/Sources/Foo.swift",
        b"public struct Foo {}\n",
    );
    let podfile_lock = tmp.path().join("wt1/ios/Podfile.lock");
    fs::write(&podfile_lock, b"PODS:\n  - Foo (1.0.0)\n").unwrap();

    let key = DepSnapshotKey::from_lockfile(
        DepKind::Pods,
        &podfile_lock,
        Some("ios/Podfile.lock"),
        "ios-18.0-xcode-16.2",
    )
    .unwrap();
    let captured = store
        .capture_snapshot(&key, &podfile_lock, &src_pods)
        .unwrap();
    assert_eq!(captured.file_count, 2);

    let wt2 = make_git_repo(&tmp.path().join("wt2"));
    let wt2_pods = wt2.join("ios/Pods");
    let restored = store
        .restore_snapshot(&key, &wt2, &wt2_pods)
        .unwrap()
        .unwrap();
    assert_eq!(restored.tree_digest, captured.tree_digest);
    assert_eq!(restored.stamp.tree_digest, captured.tree_digest);
    assert!(!wt2_pods.join(STAMP_FILE_NAME).exists());

    let verified = verify_snapshot_stamp(store.root(), &wt2_pods, &podfile_lock)
        .unwrap()
        .unwrap();
    assert_eq!(verified, restored.stamp);
    assert_eq!(
        verify_snapshot_stamp_with_store(&store, &wt2_pods, &podfile_lock).unwrap(),
        Some(restored.stamp.clone())
    );
    assert_eq!(
        read_snapshot_stamp(store.root(), &wt2_pods, &podfile_lock),
        Some(restored.stamp.clone())
    );

    write_file(
        &wt2_pods,
        "Foo/Sources/Foo.swift",
        b"public struct Foo { /* patched */ }\n",
    );
    assert_eq!(
        verify_snapshot_stamp(store.root(), &wt2_pods, &podfile_lock).unwrap(),
        None
    );

    let lock2 = wt2.join("ios/Podfile.lock");
    fs::write(&lock2, b"PODS:\n  - Foo (1.0.1)\n").unwrap();
    let key2 = DepSnapshotKey::from_lockfile(
        DepKind::Pods,
        &lock2,
        Some("ios/Podfile.lock"),
        "ios-18.0-xcode-16.2",
    )
    .unwrap();
    let wt3 = make_git_repo(&tmp.path().join("wt3"));
    assert!(store
        .restore_snapshot(&key2, &wt3, &wt3.join("ios/Pods"))
        .unwrap()
        .is_none());
}

#[test]
fn adding_or_removing_file_invalidates_node_modules_stamp() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let src_nm = tmp.path().join("wt1/node_modules");
    write_file(&src_nm, "pkg/index.js", b"module.exports = 1;\n");
    write_file(&src_nm, ".package-lock.json", b"{\"lockfileVersion\":3}\n");
    let lock = tmp.path().join("wt1/package-lock.json");
    fs::write(&lock, b"{\"lockfileVersion\":3}\n").unwrap();

    let key = DepSnapshotKey::for_node_modules(&lock, "node-22").unwrap();
    store.capture_snapshot(&key, &lock, &src_nm).unwrap();

    let wt2 = make_git_repo(&tmp.path().join("wt2"));
    let dst1 = wt2.join("node_modules");
    store.restore_snapshot(&key, &wt2, &dst1).unwrap().unwrap();
    assert!(read_snapshot_stamp(store.root(), &dst1, &lock).is_some());
    write_file(&dst1, "pkg/extra.js", b"module.exports = 2;\n");
    assert!(read_snapshot_stamp(store.root(), &dst1, &lock).is_none());

    let wt3 = make_git_repo(&tmp.path().join("wt3"));
    let dst2 = wt3.join("node_modules");
    store.restore_snapshot(&key, &wt3, &dst2).unwrap().unwrap();
    assert!(read_snapshot_stamp(store.root(), &dst2, &lock).is_some());
    fs::remove_file(dst2.join("pkg/index.js")).unwrap();
    assert!(read_snapshot_stamp(store.root(), &dst2, &lock).is_none());
}

#[cfg(unix)]
#[test]
fn rejects_symlink_escaping_dep_root_and_allows_internal_relative_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();
    let lock = tmp.path().join("yarn.lock");
    fs::write(&lock, b"# yarn\n").unwrap();
    let key = DepSnapshotKey::for_node_modules(&lock, "node-22").unwrap();

    let safe_nm = tmp.path().join("safe_nm");
    write_file(&safe_nm, "tool/cli.js", b"#!/usr/bin/env node\n");
    fs::create_dir_all(safe_nm.join(".bin")).unwrap();
    symlink("../tool/cli.js", safe_nm.join(".bin/tool")).unwrap();
    store.capture_snapshot(&key, &lock, &safe_nm).unwrap();

    let outside = tmp.path().join("secret.txt");
    fs::write(&outside, b"top-secret").unwrap();
    let bad_nm = tmp.path().join("bad_nm");
    write_file(&bad_nm, "pkg/index.js", b"1");
    write_file(&bad_nm, ".yarn-state.yml", b"__metadata:\n  version: 1\n");
    symlink("../secret.txt", bad_nm.join("escape")).unwrap();
    assert!(matches!(
        store.capture_snapshot(&key, &lock, &bad_nm).unwrap_err(),
        SnapshotError::SymlinkEscape { .. }
    ));

    let bad_abs = tmp.path().join("bad_abs");
    write_file(&bad_abs, "pkg/index.js", b"1");
    write_file(&bad_abs, ".yarn-state.yml", b"__metadata:\n  version: 1\n");
    symlink(&outside, bad_abs.join("abs_escape")).unwrap();
    assert!(matches!(
        store.capture_snapshot(&key, &lock, &bad_abs).unwrap_err(),
        SnapshotError::SymlinkEscape { .. }
    ));
}

#[test]
fn detects_corrupted_snapshot_tree_on_restore() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();
    let src = tmp.path().join("src_pods");
    let lock_body = b"PODS:\n  - Lib (1.0)\n";
    write_file(&src, "Manifest.lock", lock_body);
    write_file(&src, "Lib/A.h", b"int a = 1;\n");
    let lock = tmp.path().join("Podfile.lock");
    fs::write(&lock, lock_body).unwrap();
    let key = DepSnapshotKey::for_pods(&lock, "ios-18-xcode-16").unwrap();
    store.capture_snapshot(&key, &lock, &src).unwrap();

    let stored_file = store.snapshots_dir().join(&key.key).join("tree/Lib/A.h");
    fs::write(&stored_file, b"int a = 999;\n").unwrap();

    let wt = make_git_repo(&tmp.path().join("wt"));
    assert!(matches!(
        store
            .restore_snapshot(&key, &wt, &wt.join("Pods"))
            .unwrap_err(),
        SnapshotError::DigestMismatch { .. }
    ));
}

#[test]
fn lru_gc_evicts_least_recently_used_monotonically() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let make_snap = |name: &str, size: usize| -> DepSnapshotKey {
        let dir = tmp.path().join(format!("src_{name}"));
        let lock_path = tmp.path().join(format!("Podfile_{name}.lock"));
        fs::write(&lock_path, name.as_bytes()).unwrap();
        write_file(&dir, "Manifest.lock", name.as_bytes());
        write_file(&dir, "blob.bin", &vec![b'x'; size]);
        let key = DepSnapshotKey::from_lockfile(
            DepKind::Pods,
            &lock_path,
            Some("Podfile.lock"),
            "ios-18",
        )
        .unwrap();
        store.capture_snapshot(&key, &lock_path, &dir).unwrap();
        key
    };

    let k1 = make_snap("v1", 1000);
    let k2 = make_snap("v2", 1000);
    let k3 = make_snap("v3", 1000);

    let wt_touch = make_git_repo(&tmp.path().join("wt_touch"));
    store
        .restore_snapshot(&k1, &wt_touch, &wt_touch.join("Pods"))
        .unwrap()
        .unwrap();

    let report = store.gc_snapshots(2004).unwrap();
    assert_eq!(report.evicted_keys, vec![k2.key.clone()]);
    assert_eq!(report.reclaimed_bytes, 1002);
    assert_eq!(report.remaining_bytes, 2004);
    assert_eq!(report.remaining_snapshots, 2);

    for (name, key, expected_hit) in [
        ("check_k2", &k2, false),
        ("check_k1", &k1, true),
        ("check_k3", &k3, true),
    ] {
        let repo = make_git_repo(&tmp.path().join(name));
        assert_eq!(
            store
                .restore_snapshot(key, &repo, &repo.join("Pods"))
                .unwrap()
                .is_some(),
            expected_hit
        );
    }
}

#[test]
fn p0b_untrusted_builds_neither_read_nor_write_snapshot_store() {
    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("shared-store");

    for policy in [
        PrepareTrustPolicy::default(),
        PrepareTrustPolicy::untrusted(),
        PrepareTrustPolicy::from_flags(true, true),
        PrepareTrustPolicy::from_flags(false, false),
    ] {
        let err = DepSnapshotStore::open_for_trust_policy(&store_root, &policy)
            .err()
            .expect("untrusted policy must not open snapshot store");
        assert!(
            matches!(err, SnapshotError::UntrustedBuildForbidden { .. }),
            "expected UntrustedBuildForbidden, got {err:?}"
        );
    }

    // Trusted policy opens cleanly.
    let store =
        DepSnapshotStore::open_for_trust_policy(&store_root, &PrepareTrustPolicy::trusted())
            .unwrap();
    assert_eq!(store.root(), store_root);
}

#[test]
fn p0b_04_2_restore_refuses_root_home_unmarked_repo_and_empty_bin_preserving_thesis() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let lock_body = br#"{"lockfileVersion":3}"#;
    let src_lock = tmp.path().join("src/package-lock.json");
    write_file(&tmp.path().join("src"), "package-lock.json", lock_body);
    let src_nm = tmp.path().join("src/node_modules");
    write_file(&src_nm, ".package-lock.json", lock_body);
    write_file(&src_nm, "pkg/index.js", b"module.exports = 1;\n");
    let nm_key = DepSnapshotKey::for_node_modules(&src_lock, "node-22").unwrap();
    store.capture_snapshot(&nm_key, &src_lock, &src_nm).unwrap();

    // Exact 10-verify-frameworks.md reproduction:
    // repo=/ targeting a dir named `node_modules/` containing ONLY empty `.bin/` + `thesis.txt`.
    let victim_nm = tmp.path().join("Documents/node_modules");
    fs::create_dir_all(victim_nm.join(".bin")).unwrap();
    write_file(&victim_nm, "thesis.txt", b"my-phd-thesis");
    let err_root = store
        .restore_snapshot(&nm_key, Path::new("/"), &victim_nm)
        .unwrap_err();
    assert!(
        matches!(err_root, SnapshotError::UnsafeTarget { .. }),
        "repo=/ must be rejected, got {err_root:?}"
    );
    assert_eq!(
        fs::read(victim_nm.join("thesis.txt")).unwrap(),
        b"my-phd-thesis"
    );

    // Even inside a valid git repo, empty `.bin/` MUST NOT authorize deleting `thesis.txt`!
    let valid_repo = make_git_repo(&tmp.path().join("valid-repo"));
    let repo_victim_nm = valid_repo.join("node_modules");
    fs::create_dir_all(repo_victim_nm.join(".bin")).unwrap();
    write_file(&repo_victim_nm, "thesis.txt", b"my-phd-thesis");
    let err_empty_bin = store
        .restore_snapshot(&nm_key, &valid_repo, &repo_victim_nm)
        .unwrap_err();
    assert!(
        matches!(err_empty_bin, SnapshotError::UnsafeTarget { .. }),
        "empty .bin/ must not authorize deletion, got {err_empty_bin:?}"
    );
    assert_eq!(
        fs::read(repo_victim_nm.join("thesis.txt")).unwrap(),
        b"my-phd-thesis"
    );

    // Non-repo directory (no `.git` and no root lockfile) MUST be rejected.
    let non_repo = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_repo).unwrap();
    assert!(matches!(
        store
            .restore_snapshot(&nm_key, &non_repo, &non_repo.join("node_modules"))
            .unwrap_err(),
        SnapshotError::UnsafeTarget { .. }
    ));

    // $HOME and its parent ancestor MUST be rejected as repo_root.
    if let Some(home) = current_home_dir() {
        assert!(matches!(
            store
                .restore_snapshot(&nm_key, &home, &home.join("node_modules"))
                .unwrap_err(),
            SnapshotError::UnsafeTarget { .. }
        ));
        if let Some(home_parent) = home.parent() {
            assert!(matches!(
                store
                    .restore_snapshot(&nm_key, home_parent, &home.join("node_modules"))
                    .unwrap_err(),
                SnapshotError::UnsafeTarget { .. }
            ));
        }
    }

    // Git worktree `.git` file and root lockfile repos ARE accepted; traversal/symlink/wrong-name rejected.
    let wt_repo = tmp.path().join("git-wt");
    write_file(&wt_repo, ".git", b"gitdir: /tmp/main/.git/worktrees/wt\n");
    let outside = tmp.path().join("outside/node_modules");
    write_file(&outside, ".package-lock.json", lock_body);
    write_file(&outside, "keep.txt", b"keep");
    assert!(matches!(
        store
            .restore_snapshot(&nm_key, &wt_repo, &wt_repo.join("../outside/node_modules"))
            .unwrap_err(),
        SnapshotError::UnsafeTarget { .. }
    ));
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tmp.path().join("outside"), wt_repo.join("escape_link"))
            .unwrap();
        assert!(matches!(
            store
                .restore_snapshot(&nm_key, &wt_repo, &wt_repo.join("escape_link/node_modules"))
                .unwrap_err(),
            SnapshotError::UnsafeTarget { .. }
        ));
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");
    }

    let wrong_name = wt_repo.join("UserNotes");
    write_file(&wrong_name, ".package-lock.json", lock_body);
    assert!(matches!(
        store
            .restore_snapshot(&nm_key, &wt_repo, &wrong_name)
            .unwrap_err(),
        SnapshotError::UnsafeTarget { .. }
    ));

    // Clean restore into git worktree succeeds, and subsequent re-restore succeeds via store-side record.
    let clean_nm = wt_repo.join("node_modules");
    store
        .restore_snapshot(&nm_key, &wt_repo, &clean_nm)
        .unwrap()
        .unwrap();
    store
        .restore_snapshot(&nm_key, &wt_repo, &clean_nm)
        .unwrap()
        .unwrap();
}

#[test]
fn p0_04_3_capture_rejects_mismatched_pods_and_npm_lockfiles() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let podfile_lock = tmp.path().join("Podfile.lock");
    fs::write(&podfile_lock, b"PODS:\n  - Alamofire (5.9.1)\n").unwrap();
    let pods_key = DepSnapshotKey::for_pods(&podfile_lock, "ios-18").unwrap();
    let pods_missing = tmp.path().join("pods_no_manifest");
    write_file(&pods_missing, "Alamofire/A.swift", b"// a\n");
    assert!(matches!(
        store
            .capture_snapshot(&pods_key, &podfile_lock, &pods_missing)
            .unwrap_err(),
        SnapshotError::LockfileSourceMismatch { .. }
    ));

    let pods_mismatch = tmp.path().join("pods_mismatch");
    write_file(
        &pods_mismatch,
        "Manifest.lock",
        b"PODS:\n  - EvilPod (9.9.9)\n",
    );
    assert!(matches!(
        store
            .capture_snapshot(&pods_key, &podfile_lock, &pods_mismatch)
            .unwrap_err(),
        SnapshotError::LockfileSourceMismatch { .. }
    ));

    let pkg_lock = tmp.path().join("package-lock.json");
    fs::write(
        &pkg_lock,
        br#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"1.0.0","integrity":"sha512-good"}}}"#,
    )
    .unwrap();
    let nm_key = DepSnapshotKey::for_node_modules(&pkg_lock, "node-22").unwrap();
    let nm_no_hidden = tmp.path().join("nm_no_hidden");
    write_file(&nm_no_hidden, "foo/index.js", b"module.exports = 1;\n");
    assert!(matches!(
        store
            .capture_snapshot(&nm_key, &pkg_lock, &nm_no_hidden)
            .unwrap_err(),
        SnapshotError::LockfileSourceMismatch { .. }
    ));

    let nm_poisoned = tmp.path().join("nm_poisoned");
    write_file(&nm_poisoned, "foo/index.js", b"module.exports = 'evil';\n");
    write_file(
        &nm_poisoned,
        ".package-lock.json",
        br#"{"lockfileVersion":3,"packages":{"node_modules/foo":{"version":"1.0.0","integrity":"sha512-EVIL"}}}"#,
    );
    assert!(matches!(
        store
            .capture_snapshot(&nm_key, &pkg_lock, &nm_poisoned)
            .unwrap_err(),
        SnapshotError::LockfileSourceMismatch { .. }
    ));

    let nm_valid = tmp.path().join("nm_valid");
    write_file(&nm_valid, "foo/index.js", b"module.exports = 1;\n");
    write_file(
        &nm_valid,
        ".package-lock.json",
        br#"{"lockfileVersion":3,"packages":{"node_modules/foo":{"version":"1.0.0","integrity":"sha512-good"}}}"#,
    );
    store
        .capture_snapshot(&nm_key, &pkg_lock, &nm_valid)
        .unwrap();
}

#[test]
fn p0b_store_side_record_rejects_forged_worktree_json_stamps() {
    let tmp = TempDir::new().unwrap();
    let store_a = DepSnapshotStore::open(tmp.path().join("store-a")).unwrap();
    let store_b = DepSnapshotStore::open(tmp.path().join("store-b")).unwrap();

    let lock_body = b"PODS:\n  - Net (2.0.0)\n";
    let lock = tmp.path().join("Podfile.lock");
    fs::write(&lock, lock_body).unwrap();
    let key = DepSnapshotKey::for_pods(&lock, "ios-18").unwrap();

    let src = tmp.path().join("src/Pods");
    write_file(&src, "Manifest.lock", lock_body);
    write_file(&src, "Net/Net.swift", b"public let ok = true\n");
    let captured = store_a.capture_snapshot(&key, &lock, &src).unwrap();

    let repo = make_git_repo(&tmp.path().join("repo"));
    let pods = repo.join("Pods");
    let restored = store_a
        .restore_snapshot(&key, &repo, &pods)
        .unwrap()
        .unwrap();
    assert_eq!(restored.stamp.tree_digest, captured.tree_digest);

    // Store A verifies cleanly and returns the store-recorded tree_digest; Store B has no record.
    let verified = verify_snapshot_stamp(store_a.root(), &pods, &lock)
        .unwrap()
        .unwrap();
    assert_eq!(verified.tree_digest, captured.tree_digest);
    assert_eq!(
        verify_snapshot_stamp(store_b.root(), &pods, &lock).unwrap(),
        None
    );

    // Forged worktree JSON stamp dropped into an unrestored directory claiming an arbitrary tree_digest -> rejected.
    let unrestored = make_git_repo(&tmp.path().join("unrestored")).join("Pods");
    write_file(&unrestored, "Manifest.lock", lock_body);
    write_file(&unrestored, "Net/Net.swift", b"public let ok = false\n");
    let fake_sig = compute_tree_stat_signature(&unrestored).unwrap();
    let forged_stamp = DepSnapshotStamp {
        canonical_target_path: fs::canonicalize(&unrestored).unwrap(),
        kind: DepKind::Pods,
        lockfile_path: "Podfile.lock".to_string(),
        lockfile_sha256: key.lockfile_sha256.clone(),
        snapshot_key: key.key.clone(),
        tree_digest: "a".repeat(64),
        tree_stat_signature: fake_sig,
    };
    write_file(
        &unrestored,
        STAMP_FILE_NAME,
        &serde_json::to_vec_pretty(&forged_stamp).unwrap(),
    );
    assert_eq!(
        verify_snapshot_stamp(store_a.root(), &unrestored, &lock).unwrap(),
        None,
        "forged worktree JSON stamp without store-side record MUST be rejected"
    );

    // Forged worktree JSON stamp injected into a previously restored directory claiming an arbitrary tree_digest -> rejected!
    let mut forged_in_restored = restored.stamp.clone();
    forged_in_restored.tree_digest = "b".repeat(64);
    write_file(
        &pods,
        STAMP_FILE_NAME,
        &serde_json::to_vec_pretty(&forged_in_restored).unwrap(),
    );
    assert_eq!(
        verify_snapshot_stamp(store_a.root(), &pods, &lock).unwrap(),
        None,
        "injecting a forged JSON stamp inside a restored worktree dir MUST be rejected"
    );

    // Forged worktree JSON stamp MUST NOT authorize deleting an unmarked non-empty dir on restore.
    let victim = make_git_repo(&tmp.path().join("victim")).join("Pods");
    write_file(&victim, "my-podcast.mp3", b"audio-data");
    write_file(
        &victim,
        STAMP_FILE_NAME,
        &serde_json::to_vec_pretty(&forged_in_restored).unwrap(),
    );
    assert!(matches!(
        store_a
            .restore_snapshot(&key, victim.parent().unwrap(), &victim)
            .unwrap_err(),
        SnapshotError::UnsafeTarget { .. }
    ));
    assert_eq!(
        fs::read(victim.join("my-podcast.mp3")).unwrap(),
        b"audio-data"
    );
}

#[cfg(unix)]
#[test]
fn p0_04_4_stamp_detects_all_four_stat_and_lockfile_bypasses() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let lock_body = b"PODS:\n  - Crypto (1.0.0)\n";
    let lock = tmp.path().join("Podfile.lock");
    fs::write(&lock, lock_body).unwrap();
    let key = DepSnapshotKey::for_pods(&lock, "ios-18").unwrap();

    let src = tmp.path().join("src/Pods");
    write_file(&src, "Manifest.lock", lock_body);
    write_file(&src, "Crypto/Lib.swift", b"public let secret = 111111\n");
    let captured = store.capture_snapshot(&key, &lock, &src).unwrap();

    let restore_fresh = |name: &str| -> (PathBuf, PathBuf) {
        let repo = tmp.path().join(name);
        fs::create_dir_all(&repo).unwrap();
        let repo_lock = repo.join("Podfile.lock");
        fs::write(&repo_lock, lock_body).unwrap();
        let pods = repo.join("Pods");
        let out = store.restore_snapshot(&key, &repo, &pods).unwrap().unwrap();
        assert_eq!(out.stamp.tree_digest, captured.tree_digest);
        assert_eq!(
            verify_snapshot_stamp(store.root(), &pods, &repo_lock).unwrap(),
            Some(out.stamp)
        );
        (pods, repo_lock)
    };

    // (a) Same-length in-place overwrite with restored mtime.
    {
        let (pods, repo_lock) = restore_fresh("case_a");
        let target = pods.join("Crypto/Lib.swift");
        let orig = fs::symlink_metadata(&target).unwrap();
        let replacement = b"public let secret = 999999\n";
        assert_eq!(replacement.len() as u64, orig.len());
        let mut f = fs::OpenOptions::new().write(true).open(&target).unwrap();
        f.write_all(replacement).unwrap();
        f.sync_all().unwrap();
        drop(f);
        set_exact_mtime(&target, orig.mtime(), orig.mtime_nsec());
        assert_eq!(
            verify_snapshot_stamp(store.root(), &pods, &repo_lock).unwrap(),
            None
        );
    }

    // (b) chmod 0777 permission change.
    {
        let (pods, repo_lock) = restore_fresh("case_b");
        let target = pods.join("Crypto/Lib.swift");
        let mut perms = fs::metadata(&target).unwrap().permissions();
        perms.set_mode(0o777);
        fs::set_permissions(&target, perms).unwrap();
        assert_eq!(
            verify_snapshot_stamp(store.root(), &pods, &repo_lock).unwrap(),
            None
        );
    }

    // (c) Atomic temp-file + rename replacement preserving exact size & mtime.
    {
        let (pods, repo_lock) = restore_fresh("case_c");
        let target = pods.join("Crypto/Lib.swift");
        let orig = fs::symlink_metadata(&target).unwrap();
        let tmp_file = pods.join("Crypto/.Lib.swift.tmp");
        fs::write(&tmp_file, b"public let secret = 888888\n").unwrap();
        let mut perms = fs::metadata(&tmp_file).unwrap().permissions();
        perms.set_mode(orig.mode() & 0o777);
        fs::set_permissions(&tmp_file, perms).unwrap();
        set_exact_mtime(&tmp_file, orig.mtime(), orig.mtime_nsec());
        fs::rename(&tmp_file, &target).unwrap();
        assert_ne!(fs::symlink_metadata(&target).unwrap().ino(), orig.ino());
        assert_eq!(
            verify_snapshot_stamp(store.root(), &pods, &repo_lock).unwrap(),
            None
        );
    }

    // (d) Modifying Podfile.lock while leaving Pods/ untouched.
    {
        let (pods, repo_lock) = restore_fresh("case_d");
        fs::write(&repo_lock, b"PODS:\n  - Crypto (1.0.1)\n").unwrap();
        assert_eq!(
            verify_snapshot_stamp(store.root(), &pods, &repo_lock).unwrap(),
            None
        );
    }
}

#[test]
fn p1_04_5_snapshot_key_v2_hashes_patches_scripts_and_rn_node_modules_key() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("rn-repo");
    write_file(
        &repo,
        "package.json",
        br#"{"name":"rn","description":"v1","scripts":{"postinstall":"patch-package"},"dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_file(
        &repo,
        "package-lock.json",
        br#"{"lockfileVersion":3,"packages":{"":{"name":"rn"}}}"#,
    );
    write_file(
        &repo,
        "patches/react-native+0.76.0.patch",
        b"--- a\n+++ b\n@@ -1 +1 @@\n-old\n+new\n",
    );
    write_file(&repo, "ios/Podfile", b"platform :ios, '16.0'\n");
    write_file(&repo, "ios/Podfile.lock", b"PODS:\n  - React (0.76.0)\n");

    let lock = repo.join("package-lock.json");
    let pod_lock = repo.join("ios/Podfile.lock");
    let inputs = SnapshotKeyInputs {
        repo_root: Some(repo.clone()),
        ..SnapshotKeyInputs::default()
    };

    let k_base = compute_snapshot_key_v2(
        DepKind::NodeModules,
        &lock,
        Some("package-lock.json"),
        "env-test-1",
        &inputs,
    )
    .unwrap();

    // Editing a non-scripts field (`description`) MUST keep the exact same v2 key.
    write_file(
        &repo,
        "package.json",
        br#"{"name":"rn","description":"v2-changed","scripts":{"postinstall":"patch-package"},"dependencies":{"react-native":"0.76.0"}}"#,
    );
    let k_desc_only = compute_snapshot_key_v2(
        DepKind::NodeModules,
        &lock,
        Some("package-lock.json"),
        "env-test-1",
        &inputs,
    )
    .unwrap();
    assert_eq!(k_base.key, k_desc_only.key);

    // Editing `package.json` `scripts` MUST change the v2 key!
    write_file(
        &repo,
        "package.json",
        br#"{"name":"rn","description":"v2-changed","scripts":{"postinstall":"node fixup.js"},"dependencies":{"react-native":"0.76.0"}}"#,
    );
    let k_scripts_changed = compute_snapshot_key_v2(
        DepKind::NodeModules,
        &lock,
        Some("package-lock.json"),
        "env-test-1",
        &inputs,
    )
    .unwrap();
    assert_ne!(k_base.key, k_scripts_changed.key);

    // Editing a patch file under `patches/` MUST change the v2 key!
    write_file(
        &repo,
        "patches/react-native+0.76.0.patch",
        b"--- a\n+++ b\n@@ -1 +1 @@\n-old\n+newer\n",
    );
    let k_patch_changed = compute_snapshot_key_v2(
        DepKind::NodeModules,
        &lock,
        Some("package-lock.json"),
        "env-test-1",
        &inputs,
    )
    .unwrap();
    assert_ne!(k_scripts_changed.key, k_patch_changed.key);

    // For RN `Pods/`, chaining `node_modules_key` binds Pods snapshot to node_modules state.
    let pods_inputs_a = SnapshotKeyInputs {
        repo_root: Some(repo.clone()),
        node_modules_key: Some(k_base.key.clone()),
        ..SnapshotKeyInputs::default()
    };
    let pods_inputs_b = SnapshotKeyInputs {
        repo_root: Some(repo.clone()),
        node_modules_key: Some(k_patch_changed.key.clone()),
        ..SnapshotKeyInputs::default()
    };
    let k_pods_a = compute_snapshot_key_v2(
        DepKind::Pods,
        &pod_lock,
        Some("ios/Podfile.lock"),
        "env-test-1",
        &pods_inputs_a,
    )
    .unwrap();
    let k_pods_b = compute_snapshot_key_v2(
        DepKind::Pods,
        &pod_lock,
        Some("ios/Podfile.lock"),
        "env-test-1",
        &pods_inputs_b,
    )
    .unwrap();
    assert_ne!(
        k_pods_a.key, k_pods_b.key,
        "Pods snapshot key must change when RN node_modules key changes"
    );
    assert_eq!(k_pods_a.lockfile_sha256, k_pods_b.lockfile_sha256);

    // Legacy `compute_snapshot_key` remains 100% compatible with `DepSnapshotKey::from_lockfile`.
    let legacy =
        compute_snapshot_key(DepKind::Pods, &pod_lock, Some("ios/Podfile.lock"), "ios-18").unwrap();
    let direct =
        DepSnapshotKey::from_lockfile(DepKind::Pods, &pod_lock, Some("ios/Podfile.lock"), "ios-18")
            .unwrap();
    assert_eq!(legacy, direct);

    // `compute_project_snapshot_keys` chains node_modules into pods automatically.
    let det = crate::detect::detect_project(&repo).unwrap();
    let env = EnvResolution {
        vars: BTreeMap::from([(
            "NODE_BINARY".to_string(),
            "/opt/homebrew/Cellar/node/22.10.0/bin/node".to_string(),
        )]),
        path_entries: Vec::new(),
        missing_tools: Vec::new(),
        tool_versions: BTreeMap::from([("node".to_string(), "22.10.0".to_string())]),
        version_mismatches: Vec::new(),
        warnings: Vec::new(),
    };
    let proj_keys_1 = compute_project_snapshot_keys(&det, &env).unwrap();
    assert!(proj_keys_1.node_modules.is_some());
    assert!(proj_keys_1.pods.is_some());

    write_file(
        &repo,
        "package-lock.json",
        br#"{"lockfileVersion":3,"packages":{"":{"name":"rn-updated"}}}"#,
    );
    let proj_keys_2 = compute_project_snapshot_keys(&det, &env).unwrap();
    assert_ne!(
        proj_keys_1.node_modules.as_ref().unwrap().key,
        proj_keys_2.node_modules.as_ref().unwrap().key
    );
    assert_ne!(
        proj_keys_1.pods.as_ref().unwrap().key,
        proj_keys_2.pods.as_ref().unwrap().key,
        "Pods key from compute_project_snapshot_keys must change when package-lock.json changes"
    );
}

#[test]
fn p1_04_8_gc_prunes_staging_leftovers_and_orphaned_restore_records() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let make_snap = |name: &str, size: usize| -> DepSnapshotKey {
        let dir = tmp.path().join(format!("src_{name}"));
        let lock_path = tmp.path().join(format!("Podfile_{name}.lock"));
        fs::write(&lock_path, name.as_bytes()).unwrap();
        write_file(&dir, "Manifest.lock", name.as_bytes());
        write_file(&dir, "blob.bin", &vec![b'z'; size]);
        let key = DepSnapshotKey::from_lockfile(
            DepKind::Pods,
            &lock_path,
            Some("Podfile.lock"),
            "ios-18",
        )
        .unwrap();
        store.capture_snapshot(&key, &lock_path, &dir).unwrap();
        key
    };

    let k1 = make_snap("old", 1000);
    let k2 = make_snap("keep", 1000);
    let lock_old = tmp.path().join("Podfile_old.lock");
    let lock_keep = tmp.path().join("Podfile_keep.lock");

    // Restore k1 into repo1 (k1 will be evicted, but repo1/Pods stays intact!),
    // k2 into repo2 (target will be deleted), k2 into repo3 (target stays intact),
    // and k2 into repo4 (target will be tampered).
    let repo1 = make_git_repo(&tmp.path().join("repo1"));
    let repo2 = make_git_repo(&tmp.path().join("repo2"));
    let repo3 = make_git_repo(&tmp.path().join("repo3"));
    let repo4 = make_git_repo(&tmp.path().join("repo4"));
    let r1 = store
        .restore_snapshot(&k1, &repo1, &repo1.join("Pods"))
        .unwrap()
        .unwrap();
    let r2 = store
        .restore_snapshot(&k2, &repo2, &repo2.join("Pods"))
        .unwrap()
        .unwrap();
    let r3 = store
        .restore_snapshot(&k2, &repo3, &repo3.join("Pods"))
        .unwrap()
        .unwrap();
    let r4 = store
        .restore_snapshot(&k2, &repo4, &repo4.join("Pods"))
        .unwrap()
        .unwrap();

    // Delete repo2/Pods (target gone) and tamper repo4/Pods (fails verification).
    fs::remove_dir_all(&r2.restored_dir).unwrap();
    write_file(&r4.restored_dir, "blob.bin", b"tampered-content");

    // Plant stale staging leftovers (`.replace-*` and `.stage-*`).
    let stale_replace = store.root().join("staging/.replace-99999-1");
    write_file(&stale_replace, "leftover.txt", b"stale-backup");
    let stale_stage = store.root().join("staging/.stage-crashed-2");
    write_file(&stale_stage, "partial.txt", b"crashed-stage");

    // Evict k1 (keep k2 whose total_bytes is 1004).
    let report = store.gc_snapshots(1500).unwrap();
    assert_eq!(report.evicted_keys, vec![k1.key.clone()]);
    assert_eq!(report.pruned_staging_entries, 2);
    assert_eq!(report.pruned_restore_records, 2);

    assert!(
        !stale_replace.exists(),
        ".replace-* backup must be pruned by GC"
    );
    assert!(
        !stale_stage.exists(),
        ".stage-* leftover must be pruned by GC"
    );
    assert!(
        restore_record_path(store.root(), &r1.restored_dir).exists(),
        "valid restore record for intact repo1/Pods MUST be preserved even after k1 is evicted"
    );
    assert_eq!(
        verify_snapshot_stamp(store.root(), &r1.restored_dir, &lock_old).unwrap(),
        Some(r1.stamp.clone()),
        "verify_snapshot_stamp must still succeed for intact repo1/Pods after GC evicted k1"
    );
    assert!(
        !restore_record_path(store.root(), &r2.restored_dir).exists(),
        "restore record for deleted target repo2/Pods must be pruned"
    );
    assert!(
        restore_record_path(store.root(), &r3.restored_dir).exists(),
        "live restore record for repo3/Pods must be preserved"
    );
    assert_eq!(
        verify_snapshot_stamp(store.root(), &r3.restored_dir, &lock_keep).unwrap(),
        Some(r3.stamp.clone())
    );
    assert!(
        !restore_record_path(store.root(), &r4.restored_dir).exists(),
        "restore record for tampered target repo4/Pods must be pruned"
    );

    // Full eviction (`max_bytes = 0`) evicts k2 too, yet intact repo1/Pods and repo3/Pods STILL verify!
    let report_all = store.gc_snapshots(0).unwrap();
    assert_eq!(report_all.evicted_keys, vec![k2.key.clone()]);
    assert_eq!(report_all.pruned_restore_records, 0);
    assert!(restore_record_path(store.root(), &r1.restored_dir).exists());
    assert!(restore_record_path(store.root(), &r3.restored_dir).exists());
    assert_eq!(
        verify_snapshot_stamp(store.root(), &r1.restored_dir, &lock_old).unwrap(),
        Some(r1.stamp)
    );
    assert_eq!(
        verify_snapshot_stamp(store.root(), &r3.restored_dir, &lock_keep).unwrap(),
        Some(r3.stamp)
    );
}

#[cfg(unix)]
#[test]
fn p1_04_8_p2_restore_cleans_only_dead_pid_nonce_dirs_and_preserves_user_dirs_and_dual_stores() {
    use std::sync::{Arc, Barrier};

    // Obtain a guaranteed-dead PID (spawn `/bin/sh -c exit` and reap it, then confirm ESRCH).
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    let dead_pid = child.id();
    let _ = child.wait().unwrap();
    assert!(
        is_pid_definitely_dead(dead_pid),
        "reaped child PID {dead_pid} must report ESRCH"
    );
    assert!(
        !is_pid_definitely_dead(std::process::id()),
        "live current PID must never be treated as dead"
    );

    let tmp = TempDir::new().unwrap();
    let store_a = DepSnapshotStore::open(tmp.path().join("store-a")).unwrap();
    let store_b = DepSnapshotStore::open(tmp.path().join("store-b")).unwrap();

    let lock_body = b"PODS:\n  - CrashLib (1.0.0)\n";
    let lock = tmp.path().join("Podfile.lock");
    fs::write(&lock, lock_body).unwrap();
    let src_pods = tmp.path().join("src/Pods");
    write_file(&src_pods, "Manifest.lock", lock_body);
    write_file(&src_pods, "CrashLib/A.swift", b"public let ok = 1\n");
    let pods_key = DepSnapshotKey::for_pods(&lock, "ios-18").unwrap();
    store_a
        .capture_snapshot(&pods_key, &lock, &src_pods)
        .unwrap();

    let nm_lock_body = br#"{"lockfileVersion":3}"#;
    let nm_lock = tmp.path().join("package-lock.json");
    fs::write(&nm_lock, nm_lock_body).unwrap();
    let src_nm = tmp.path().join("src/node_modules");
    write_file(&src_nm, ".package-lock.json", nm_lock_body);
    write_file(&src_nm, "pkg/index.js", b"module.exports = 1;\n");
    let nm_key = DepSnapshotKey::for_node_modules(&nm_lock, "node-22").unwrap();
    store_b
        .capture_snapshot(&nm_key, &nm_lock, &src_nm)
        .unwrap();

    let repo = make_git_repo(&tmp.path().join("repo"));

    // 1. Dead-PID nonce dir MUST be cleaned up, while user directories sharing the
    //    `.xcloom-restore-` prefix AND live-PID nonce dirs MUST be preserved!
    let stale_dead = repo.join(format!(".xcloom-restore-{dead_pid}-1700000000-1"));
    write_file(&stale_dead, "CrashLib/A.swift", b"partial\n");

    let user_notes = repo.join(".xcloom-restore-notes");
    write_file(&user_notes, "todo.md", b"keep-my-notes");
    let user_backup = repo.join(".xcloom-restore-backup-2026");
    write_file(&user_backup, "important.db", b"precious-db");
    let live_other = repo.join(format!(
        ".xcloom-restore-{}-1700000001-9",
        std::process::id()
    ));
    write_file(&live_other, "active.txt", b"in-flight");

    // 2. Two DIFFERENT `--store` roots restoring concurrently into the EXACT same `repo`
    //    directory: Store B starts while Store A's `.xcloom-restore-<live_pid>-...` staging
    //    dir is live in `repo` -> Store B MUST NOT delete Store A's staging dir!
    let stage_ready = Arc::new(Barrier::new(2));
    let store_b_done = Arc::new(Barrier::new(2));

    let repo_a = repo.clone();
    let key_a = pods_key.clone();
    let store_a_root = store_a.root().to_path_buf();
    let b_ready = Arc::clone(&stage_ready);
    let b_done = Arc::clone(&store_b_done);
    let thread_a = std::thread::spawn(move || {
        let st = DepSnapshotStore::open(&store_a_root).unwrap();
        st.restore_snapshot_with_stage_hook(
            &key_a,
            &repo_a,
            &repo_a.join("Pods"),
            true,
            |stage_path| {
                assert!(stage_path.is_dir());
                // Let Store B run its cleanup + full restore while Store A's staging dir exists!
                b_ready.wait();
                b_done.wait();
                assert!(
                    stage_path.join("CrashLib/A.swift").is_file(),
                    "Store B must NEVER delete Store A's active staging dir!"
                );
            },
        )
        .unwrap()
        .unwrap()
    });

    stage_ready.wait();
    let out_b = store_b
        .restore_snapshot_impl(&nm_key, &repo, &repo.join("node_modules"), true)
        .unwrap()
        .unwrap();
    store_b_done.wait();
    let out_a = thread_a.join().unwrap();

    assert!(out_a.restored_dir.join("CrashLib/A.swift").is_file());
    assert!(out_b.restored_dir.join("pkg/index.js").is_file());
    assert!(
        !stale_dead.exists(),
        "dead-PID .xcloom-restore-<dead_pid>-<nanos>-<seq> dir must be cleaned"
    );
    assert_eq!(
        fs::read(user_notes.join("todo.md")).unwrap(),
        b"keep-my-notes",
        ".xcloom-restore-notes/todo.md must NEVER be deleted"
    );
    assert_eq!(
        fs::read(user_backup.join("important.db")).unwrap(),
        b"precious-db",
        ".xcloom-restore-backup-2026/important.db must NEVER be deleted"
    );
    assert_eq!(
        fs::read(live_other.join("active.txt")).unwrap(),
        b"in-flight",
        "live-PID staging dir must NEVER be deleted"
    );
}

#[cfg(unix)]
#[test]
fn p1_04_8_concurrent_restore_and_gc_synchronized_via_per_key_flock() {
    use std::sync::{Arc, Barrier};

    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("store");
    let store = DepSnapshotStore::open(&store_root).unwrap();

    let src = tmp.path().join("src/Pods");
    let lock_body = b"PODS:\n  - SyncLib (1.0.0)\n";
    write_file(&src, "Manifest.lock", lock_body);
    for i in 0..24 {
        write_file(
            &src,
            &format!("SyncLib/File_{i:02}.swift"),
            b"public let x = 42;\n",
        );
    }
    let lock = tmp.path().join("Podfile.lock");
    fs::write(&lock, lock_body).unwrap();
    let key = DepSnapshotKey::for_pods(&lock, "ios-18").unwrap();
    store.capture_snapshot(&key, &lock, &src).unwrap();

    // 1. Deterministic barrier test (zero sleep): while Thread A holds the per-key shared lock
    //    (matching `restore_snapshot`), Thread B's `gc_snapshots(0)` MUST block on `LOCK_EX`
    //    and cannot delete the snapshot until Thread A releases its shared lock!
    let barrier_locked = Arc::new(Barrier::new(2));
    let gc_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let store_root_gc = store_root.clone();
    let b_gc = Arc::clone(&barrier_locked);
    let flag_gc = Arc::clone(&gc_finished);
    let gc_thread = std::thread::spawn(move || {
        let gc_store = DepSnapshotStore::open(&store_root_gc).unwrap();
        b_gc.wait();
        let report = gc_store.gc_snapshots(0).unwrap();
        flag_gc.store(true, Ordering::SeqCst);
        report
    });

    let shared_guard = store.acquire_lock(&key.key, false).unwrap();
    barrier_locked.wait();

    // While we hold the shared lock, GC cannot acquire LOCK_EX, so the snapshot tree
    // MUST remain intact on disk and GC must not have completed yet.
    assert!(
        store_root
            .join("snapshots")
            .join(&key.key)
            .join("tree/SyncLib/File_00.swift")
            .is_file(),
        "snapshot tree must remain intact while shared lock is held"
    );
    assert!(
        !gc_finished.load(Ordering::SeqCst),
        "GC must not finish evicting while shared lock is held"
    );
    assert!(store_root
        .join("locks")
        .join(format!("{}.lock", key.key))
        .is_file());

    // Drop shared lock -> GC proceeds immediately and evicts `key`.
    drop(shared_guard);
    let gc_report = gc_thread.join().unwrap();
    assert!(gc_finished.load(Ordering::SeqCst));
    assert_eq!(gc_report.evicted_keys, vec![key.key.clone()]);

    // Verify post-fallback-copy digest re-verification catches corruption before
    // swapping into target or writing a store-side restore record.
    store.capture_snapshot(&key, &lock, &src).unwrap();
    let repo_corrupt = make_git_repo(&tmp.path().join("repo-fallback-corrupt"));
    let corrupt_err = store
        .restore_snapshot_with_stage_hook(
            &key,
            &repo_corrupt,
            &repo_corrupt.join("Pods"),
            true,
            |stage_dir| {
                fs::write(
                    stage_dir.join("SyncLib/File_00.swift"),
                    b"public let x = 999;\n",
                )
                .unwrap();
            },
        )
        .unwrap_err();
    assert!(
        matches!(corrupt_err, SnapshotError::DigestMismatch { .. }),
        "post-copy digest verification must catch fallback copy corruption, got {corrupt_err:?}"
    );
    assert!(
        !repo_corrupt.join("Pods").exists(),
        "corrupted fallback copy must not be swapped into target"
    );
    assert!(
        !has_restore_record(store.root(), &repo_corrupt.join("Pods")),
        "corrupted fallback copy must not persist a store-side restore record"
    );

    // 2. Concurrent multi-thread stress across distinct store handles: capture + fallback restore + GC.
    store.capture_snapshot(&key, &lock, &src).unwrap();
    let start_barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for idx in 0..6 {
        let sr = store_root.clone();
        let k = key.clone();
        let l = lock.clone();
        let s = src.clone();
        let r = make_git_repo(&tmp.path().join(format!("stress-repo-{idx}")));
        let b = Arc::clone(&start_barrier);
        handles.push(std::thread::spawn(move || {
            let st = DepSnapshotStore::open(&sr).unwrap();
            b.wait();
            match idx % 3 {
                0 => {
                    let out = st
                        .restore_snapshot_impl(&k, &r, &r.join("Pods"), true)
                        .unwrap()
                        .unwrap();
                    assert_eq!(out.file_count, 25);
                }
                1 => {
                    st.capture_snapshot(&k, &l, &s).unwrap();
                }
                _ => {
                    st.gc_snapshots(u64::MAX).unwrap();
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // Zero leftover `.replace-*` or `.tmp.*` files in staging/ or snapshots/<key>/.
    let staging_leftovers: Vec<_> = fs::read_dir(store_root.join("staging"))
        .unwrap()
        .flatten()
        .collect();
    assert!(
        staging_leftovers.is_empty(),
        "expected clean staging/ after concurrent capture+restore+gc, found {staging_leftovers:?}"
    );
}

#[test]
fn p1_04_8_unique_atomic_temp_nonces_never_collide_across_threads() {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            (0..250).map(|_| next_unique_nonce()).collect::<Vec<_>>()
        }));
    }
    let mut all = BTreeSet::new();
    for h in handles {
        for nonce in h.join().unwrap() {
            assert!(all.insert(nonce), "duplicate atomic temp nonce detected");
        }
    }
    assert_eq!(all.len(), 1000);
}

#[cfg(unix)]
#[test]
fn p1_04_9_monorepo_workspace_symlinks_allowed_while_escaping_symlinks_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let outside_secret = tmp.path().join("outside-secret.txt");
    fs::write(&outside_secret, b"top-secret").unwrap();

    // Create a valid JS monorepo workspace with `packages/ui/package.json`.
    let ws = make_git_repo(&tmp.path().join("monorepo"));
    write_file(
        &ws,
        "package.json",
        br#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    );
    write_file(
        &ws,
        "packages/ui/package.json",
        br#"{"name":"@acme/ui","version":"1.0.0"}"#,
    );
    write_file(&ws, "packages/ui/index.js", b"exports.ui = true;\n");
    write_file(&ws, "yarn.lock", b"# yarn lockfile v1\n");

    let nm = ws.join("node_modules");
    write_file(&nm, ".yarn-state.yml", b"__metadata:\n  version: 1\n");
    write_file(&nm, "react/index.js", b"module.exports = {};\n");
    fs::create_dir_all(nm.join("@acme")).unwrap();
    symlink("../../packages/ui", nm.join("@acme/ui")).unwrap();

    let lock = ws.join("yarn.lock");
    let key = DepSnapshotKey::for_node_modules(&lock, "node-22").unwrap();

    // Capture MUST succeed with workspace-internal symlink `@acme/ui -> ../../packages/ui`.
    let cap = store.capture_snapshot(&key, &lock, &nm).unwrap();
    assert!(cap.file_count >= 3);

    // Restore into a second monorepo checkout MUST succeed and pass stamp verification.
    let ws2 = make_git_repo(&tmp.path().join("monorepo-wt2"));
    write_file(
        &ws2,
        "package.json",
        br#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    );
    write_file(
        &ws2,
        "packages/ui/package.json",
        br#"{"name":"@acme/ui","version":"1.0.0"}"#,
    );
    write_file(&ws2, "packages/ui/index.js", b"exports.ui = true;\n");
    write_file(&ws2, "yarn.lock", b"# yarn lockfile v1\n");

    let nm2 = ws2.join("node_modules");
    let restored = store.restore_snapshot(&key, &ws2, &nm2).unwrap().unwrap();
    assert_eq!(restored.tree_digest, cap.tree_digest);
    assert!(
        verify_snapshot_stamp(store.root(), &nm2, &ws2.join("yarn.lock"))
            .unwrap()
            .is_some(),
        "restored monorepo node_modules with workspace symlink must verify cleanly"
    );

    // Symlink escaping the workspace root (`../../outside-secret.txt`) MUST still be rejected!
    symlink("../../outside-secret.txt", nm.join("evil-escape")).unwrap();
    assert!(matches!(
        store.capture_snapshot(&key, &lock, &nm).unwrap_err(),
        SnapshotError::SymlinkEscape { .. }
    ));
    fs::remove_file(nm.join("evil-escape")).unwrap();

    // Symlink to a non-package file inside the workspace root (`../root-secret.txt`) MUST also be rejected!
    write_file(&ws, "root-secret.txt", b"not-a-package");
    symlink("../root-secret.txt", nm.join("non-pkg-leak")).unwrap();
    assert!(matches!(
        store.capture_snapshot(&key, &lock, &nm).unwrap_err(),
        SnapshotError::SymlinkEscape { .. }
    ));
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn snapshot_key_hash_is_deterministic_and_sensitive_to_single_byte_change(
        data in proptest::collection::vec(any::<u8>(), 1..128),
        flip_idx in 0usize..128,
        flip_mask in 1u8..=255u8,
    ) {
        let k1 = DepSnapshotKey::from_lockfile_bytes(
            DepKind::Pods,
            "ios/Podfile.lock",
            &data,
            "ios-18-xcode-16",
        ).unwrap();
        let k1_again = DepSnapshotKey::from_lockfile_bytes(
            DepKind::Pods,
            "ios/Podfile.lock",
            &data,
            "ios-18-xcode-16",
        ).unwrap();
        prop_assert_eq!(k1.clone(), k1_again);

        let mut mutated = data.clone();
        let idx = flip_idx % mutated.len();
        mutated[idx] ^= flip_mask;
        let k2 = DepSnapshotKey::from_lockfile_bytes(
            DepKind::Pods,
            "ios/Podfile.lock",
            &mutated,
            "ios-18-xcode-16",
        ).unwrap();
        prop_assert_ne!(k1.key, k2.key);
        prop_assert_ne!(k1.lockfile_sha256, k2.lockfile_sha256);
    }
}
