//! T1 Darwin oracle tests for `xcloom-frameworks`.
//!
//! Exercises real APFS `clonefile(2)` CoW snapshots over realistic >=200-file
//! `Pods/` and `node_modules/` fixtures, real `/bin/sh` + real `node` execution
//! through `execute_prepare`, and real `Command::env_clear()` secret stripping.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use xcloom_frameworks::{
    detect_project, execute_prepare, plan_prepare, read_snapshot_stamp, resolve_build_env,
    verify_snapshot_stamp, DepKind, DepSnapshotKey, DepSnapshotStore, EnvResolverConfig,
    FrameworkKind, PrepareConfig, PrepareError, PrepareExecConfig, PreparePlan, PrepareStep,
    PrepareStepKind, PrepareTrustPolicy, SnapshotError, STAMP_FILE_NAME,
};

fn write_bytes(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, data).unwrap();
}

fn hash_all_regular_files(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel == STAMP_FILE_NAME {
                continue;
            }
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &path, out);
            } else if meta.is_file() {
                let bytes = fs::read(&path).unwrap();
                let digest = hex::encode(Sha256::digest(&bytes));
                out.insert(rel, digest);
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}

#[test]
fn darwin_apfs_clonefile_pods_and_node_modules_200_plus_files_cow_and_miss() {
    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("snapshot-store")).unwrap();

    // 1. Build realistic multi-file Pods/ fixture (>= 210 files + relative Header symlinks).
    let wt1 = tmp.path().join("worktree-1");
    let wt1_pods = wt1.join("ios/Pods");
    let podfile_lock = wt1.join("ios/Podfile.lock");
    let podfile_lock_bytes =
        b"PODS:\n  - Alamofire (5.9.1)\n  - Hermes (0.76.0)\n  - RCT-Folly (2024.01.01)\nSPEC CHECKSUMS:\n  Alamofire: abc123\n";
    write_bytes(&wt1, "ios/Podfile.lock", podfile_lock_bytes);
    write_bytes(&wt1_pods, "Manifest.lock", podfile_lock_bytes);

    let pod_names = [
        "Alamofire",
        "Hermes",
        "RCT-Folly",
        "Yoga",
        "React-Core",
        "DoubleConversion",
        "glog",
        "FlipperKit",
        "SDWebImage",
        "SnapKit",
    ];
    for (p_idx, pod) in pod_names.iter().enumerate() {
        for f_idx in 0..22 {
            let rel = format!("{pod}/Sources/File_{f_idx:02}.swift");
            let body = format!(
                "// {pod} file {f_idx}\npublic let value_{p_idx}_{f_idx}: Int = {};\n",
                p_idx * 100 + f_idx
            );
            write_bytes(&wt1_pods, &rel, body.as_bytes());
        }
        let hdr_rel = format!("{pod}/Headers/{pod}.h");
        write_bytes(
            &wt1_pods,
            &hdr_rel,
            format!("#pragma once\nextern int {p_idx}_init(void);\n").as_bytes(),
        );
        #[cfg(unix)]
        {
            let pub_hdr_dir = wt1_pods.join("Headers/Public").join(pod);
            fs::create_dir_all(&pub_hdr_dir).unwrap();
            std::os::unix::fs::symlink(
                format!("../../../{pod}/Headers/{pod}.h"),
                pub_hdr_dir.join(format!("{pod}.h")),
            )
            .unwrap();
        }
    }

    let expected_pods_hashes = hash_all_regular_files(&wt1_pods);
    assert!(
        expected_pods_hashes.len() >= 220,
        "expected >= 220 Pods files, got {}",
        expected_pods_hashes.len()
    );

    // 2. Build realistic multi-file node_modules/ fixture (>= 210 files + .bin relative symlink).
    let wt1_nm = wt1.join("node_modules");
    let pnpm_lock = wt1.join("pnpm-lock.yaml");
    let pnpm_lock_bytes = b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      react-native:\n        version: 0.76.0\n";
    write_bytes(&wt1, "pnpm-lock.yaml", pnpm_lock_bytes);
    write_bytes(&wt1_nm, ".pnpm/lock.yaml", pnpm_lock_bytes);
    write_bytes(&wt1_nm, ".modules.yaml", b"hoistedDependencies: {}\n");
    for pkg_idx in 0..25 {
        for mod_idx in 0..9 {
            let rel = format!("pkg-{pkg_idx:02}/lib/mod_{mod_idx:02}.js");
            let body = format!(
                "exports.id = 'pkg-{pkg_idx:02}-mod-{mod_idx:02}';\nexports.val = {};\n",
                pkg_idx * 10 + mod_idx
            );
            write_bytes(&wt1_nm, &rel, body.as_bytes());
        }
    }
    #[cfg(unix)]
    {
        fs::create_dir_all(wt1_nm.join(".bin")).unwrap();
        std::os::unix::fs::symlink("../pkg-00/lib/mod_00.js", wt1_nm.join(".bin/pkg-00-cli"))
            .unwrap();
    }
    let expected_nm_hashes = hash_all_regular_files(&wt1_nm);
    assert!(
        expected_nm_hashes.len() >= 225,
        "expected >= 225 node_modules files, got {}",
        expected_nm_hashes.len()
    );

    // 3. Snapshot both Pods/ and node_modules/.
    let pods_key = DepSnapshotKey::from_lockfile(
        DepKind::Pods,
        &podfile_lock,
        Some("ios/Podfile.lock"),
        "ios-18.2-xcode-16.2",
    )
    .unwrap();
    let nm_key = DepSnapshotKey::from_lockfile(
        DepKind::NodeModules,
        &pnpm_lock,
        Some("pnpm-lock.yaml"),
        "node-22",
    )
    .unwrap();

    let pods_cap = store
        .capture_snapshot(&pods_key, &podfile_lock, &wt1_pods)
        .unwrap();
    let nm_cap = store
        .capture_snapshot(&nm_key, &pnpm_lock, &wt1_nm)
        .unwrap();
    assert!(pods_cap.file_count >= 220);
    assert!(nm_cap.file_count >= 225);

    // 4. Restore both into a fresh simulated worktree via real APFS clonefile(2).
    let wt2 = tmp.path().join("worktree-2");
    fs::create_dir_all(wt2.join(".git")).unwrap();
    let wt2_pods = wt2.join("ios/Pods");
    let wt2_nm = wt2.join("node_modules");

    let pods_restore = store
        .restore_snapshot(&pods_key, &wt2, &wt2_pods)
        .unwrap()
        .unwrap();
    let nm_restore = store
        .restore_snapshot(&nm_key, &wt2, &wt2_nm)
        .unwrap()
        .unwrap();

    #[cfg(target_os = "macos")]
    {
        assert!(
            pods_restore.used_apfs_clonefile,
            "expected real APFS clonefile(2) for Pods/ restore on macOS"
        );
        assert!(
            nm_restore.used_apfs_clonefile,
            "expected real APFS clonefile(2) for node_modules/ restore on macOS"
        );
    }

    // 5. Assert exact SHA-256 parity across every file and valid store-side restore records.
    assert_eq!(hash_all_regular_files(&wt2_pods), expected_pods_hashes);
    assert_eq!(hash_all_regular_files(&wt2_nm), expected_nm_hashes);
    assert_eq!(
        verify_snapshot_stamp(store.root(), &wt2_pods, &podfile_lock)
            .unwrap()
            .unwrap(),
        pods_restore.stamp
    );
    assert_eq!(
        read_snapshot_stamp(store.root(), &wt2_nm, &pnpm_lock).unwrap(),
        nm_restore.stamp
    );

    // 6. Copy-on-Write isolation: mutate a file in wt2/ios/Pods/ and prove:
    //    (a) wt2's store-side restore record immediately invalidates,
    //    (b) stored snapshot is untouched and restores into wt3 with exact original SHA-256.
    let target_file = wt2_pods.join("Alamofire/Sources/File_00.swift");
    let mut mutated = fs::read(&target_file).unwrap();
    mutated.extend_from_slice(b"\n// local worktree mutation\n");
    fs::write(&target_file, &mutated).unwrap();

    assert_eq!(
        verify_snapshot_stamp(store.root(), &wt2_pods, &podfile_lock).unwrap(),
        None,
        "mutating restored Pods/ must invalidate store-side restore record immediately"
    );

    let wt3 = tmp.path().join("worktree-3");
    fs::create_dir_all(wt3.join(".git")).unwrap();
    let wt3_pods = wt3.join("ios/Pods");
    let wt3_restore = store
        .restore_snapshot(&pods_key, &wt3, &wt3_pods)
        .unwrap()
        .unwrap();
    assert_eq!(wt3_restore.tree_digest, pods_cap.tree_digest);
    assert_eq!(hash_all_regular_files(&wt3_pods), expected_pods_hashes);

    // 7. Changing 1 byte in Podfile.lock produces a clean snapshot miss.
    let mut lock_1byte = podfile_lock_bytes.to_vec();
    let last = lock_1byte.len() - 2;
    lock_1byte[last] = if lock_1byte[last] == b'3' { b'4' } else { b'3' };
    let mutated_lock = wt2.join("ios/Podfile.lock");
    write_bytes(&wt2, "ios/Podfile.lock", &lock_1byte);
    let pods_key_miss = DepSnapshotKey::from_lockfile(
        DepKind::Pods,
        &mutated_lock,
        Some("ios/Podfile.lock"),
        "ios-18.2-xcode-16.2",
    )
    .unwrap();
    assert_ne!(pods_key.key, pods_key_miss.key);
    let wt4 = tmp.path().join("worktree-4");
    fs::create_dir_all(wt4.join(".git")).unwrap();
    assert!(
        store
            .restore_snapshot(&pods_key_miss, &wt4, &wt4.join("ios/Pods"))
            .unwrap()
            .is_none(),
        "1-byte change in Podfile.lock must produce a clean snapshot miss"
    );
}

#[test]
fn darwin_execute_prepare_env_clear_strips_host_secret_and_preserves_resolved_env() {
    // Inject real host secret into current process env to verify Command::env_clear() blocks it.
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set("XCLOOM_TEST_SECRET", "leaked")
        .set("AWS_SECRET_ACCESS_KEY", "aws-leaked-value");

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("rn-fixture");
    write_bytes(
        &repo,
        "package.json",
        br#"{"name":"oracle-rn","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_bytes(&repo, "package-lock.json", b"{}\n");
    write_bytes(&repo, "ios/Podfile", b"platform :ios, '16.0'\n");
    write_bytes(&repo, "ios/Podfile.lock", b"PODS:\n");
    fs::create_dir_all(repo.join("node_modules")).unwrap();
    fs::create_dir_all(repo.join("ios/Pods")).unwrap();
    write_bytes(&repo, "ios/Pods/Manifest.lock", b"PODS:\n");

    let det = detect_project(&repo).unwrap();
    assert_eq!(det.framework, FrameworkKind::ReactNative);

    // Resolve using real host env (so real `node` on PATH/Homebrew/nvm is found if installed,
    // and ensure a real executable `pod` override if CocoaPods isn't installed on this host).
    let mut cfg = EnvResolverConfig::from_host_env();
    // Provide a real POSIX `/bin/sh` probe script as `pod_override` if `pod` isn't installed,
    // so `env.missing_tools` does not block exercising real `NODE_BINARY` + `env_clear()`.
    let probe_pod = tmp.path().join("bin/pod");
    fs::create_dir_all(probe_pod.parent().unwrap()).unwrap();
    fs::write(&probe_pod, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&probe_pod).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&probe_pod, p).unwrap();
    }
    cfg.pod_override = Some(probe_pod);

    let env = resolve_build_env(&det, &cfg);

    // Ensure host secrets never entered `env.vars`.
    assert!(!env.vars.contains_key("XCLOOM_TEST_SECRET"));
    assert!(!env.vars.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert_eq!(
        env.vars.get("LANG").map(String::as_str),
        Some("en_US.UTF-8")
    );
    assert_eq!(
        env.vars.get("LC_ALL").map(String::as_str),
        Some("en_US.UTF-8")
    );

    // Oracle rule (04-10): missing `node` MUST fail explicitly instead of silently falling back.
    let real_node = require_oracle_node_binary(&env)
        .expect("oracle run requires real `node` binary on host; refusing silent fallback");
    assert!(
        PathBuf::from(&real_node).is_file(),
        "resolved NODE_BINARY must be a real file on disk: {real_node}"
    );

    // Execute real `/bin/sh` and real `node` via `execute_prepare` to verify child env!
    let plan = PreparePlan {
        framework: FrameworkKind::ReactNative,
        steps: vec![
            PrepareStep {
                kind: PrepareStepKind::Custom,
                name: "sh-env-audit".to_string(),
                program: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "printf 'SECRET=%s|AWS=%s|LANG=%s|LC_ALL=%s|NODE=%s\\n' \"$XCLOOM_TEST_SECRET\" \"$AWS_SECRET_ACCESS_KEY\" \"$LANG\" \"$LC_ALL\" \"$NODE_BINARY\""
                        .to_string(),
                ],
                working_dir: repo.clone(),
                reason: "Verify env_clear strips secrets in real /bin/sh".to_string(),
                target_dep_dir: None,
                unlocked_install: false,
            },
            PrepareStep {
                kind: PrepareStepKind::Custom,
                name: "node-env-audit".to_string(),
                program: "node".to_string(),
                args: vec![
                    "-e".to_string(),
                    "console.log(JSON.stringify({secret: process.env.XCLOOM_TEST_SECRET ?? null, aws: process.env.AWS_SECRET_ACCESS_KEY ?? null, lang: process.env.LANG, node: process.env.NODE_BINARY}))"
                        .to_string(),
                ],
                working_dir: repo.clone(),
                reason: "Verify real node child process env isolation".to_string(),
                target_dep_dir: None,
                unlocked_install: false,
            },
        ],
        warnings: Vec::new(),
        redetect_after_prebuild: false,
        snapshot_env_tag: None,
    };

    let outcome = execute_prepare(
        &plan,
        &env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap();
    assert_eq!(outcome.steps.len(), 2);

    let sh_out = outcome.steps[0].stdout_tail.trim();
    assert_eq!(
        sh_out,
        format!("SECRET=|AWS=|LANG=en_US.UTF-8|LC_ALL=en_US.UTF-8|NODE={real_node}"),
        "real /bin/sh observed unexpected env: {sh_out}"
    );

    let node_json: serde_json::Value =
        serde_json::from_str(outcome.steps[1].stdout_tail.trim()).unwrap();
    assert!(node_json["secret"].is_null());
    assert!(node_json["aws"].is_null());
    assert_eq!(node_json["lang"].as_str(), Some("en_US.UTF-8"));
    assert_eq!(node_json["node"].as_str(), Some(real_node.as_str()));

    // Always also verify explicit MissingToolchain failure under a hermetic empty environment
    // when a real prepare plan has steps.
    let rn_missing = tmp.path().join("rn-missing-deps");
    write_bytes(
        &rn_missing,
        "package.json",
        br#"{"name":"missing-deps","dependencies":{"react-native":"0.76.0"}}"#,
    );
    write_bytes(&rn_missing, "package-lock.json", b"{}\n");
    let det_missing = detect_project(&rn_missing).unwrap();
    let plan_missing = plan_prepare(&det_missing, &PrepareConfig::default());
    assert_eq!(plan_missing.steps.len(), 1);
    let empty_env = resolve_build_env(
        &det_missing,
        &EnvResolverConfig::hermetic(tmp.path().join("empty-home"), BTreeMap::new()),
    );
    assert!(
        require_oracle_node_binary(&empty_env).is_err(),
        "oracle helper must fail explicitly when NODE_BINARY is absent"
    );
    let err = execute_prepare(
        &plan_missing,
        &empty_env,
        &PrepareExecConfig::default(),
        &PrepareTrustPolicy::trusted(),
    )
    .unwrap_err();
    assert!(matches!(err, PrepareError::MissingToolchain { .. }));
}

fn require_oracle_node_binary(env: &xcloom_frameworks::EnvResolution) -> Result<String, String> {
    env.vars.get("NODE_BINARY").cloned().ok_or_else(|| {
        format!(
            "required oracle tool `node` is missing (missing_tools={:?})",
            env.missing_tools
        )
    })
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

#[cfg(unix)]
#[test]
fn p0_04_10_darwin_oracle_target_guard_and_stat_tamper_invalidation() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = TempDir::new().unwrap();
    let store = DepSnapshotStore::open(tmp.path().join("store")).unwrap();

    let lock_body = b"PODS:\n  - Alamofire (5.9.1)\n";
    let src_repo = tmp.path().join("src-repo");
    let lock = src_repo.join("ios/Podfile.lock");
    write_bytes(&src_repo, "ios/Podfile.lock", lock_body);
    let src_pods = src_repo.join("ios/Pods");
    write_bytes(&src_pods, "Manifest.lock", lock_body);
    write_bytes(
        &src_pods,
        "Alamofire/Source.swift",
        b"public let version = 100001\n",
    );

    let key = DepSnapshotKey::from_lockfile(
        DepKind::Pods,
        &lock,
        Some("ios/Podfile.lock"),
        "ios-18.2-xcode-16.2",
    )
    .unwrap();
    store.capture_snapshot(&key, &lock, &src_pods).unwrap();

    let repo = tmp.path().join("worktree-oracle");
    fs::create_dir_all(repo.join(".git")).unwrap();

    // Target guard: restoring onto user directory outside repo MUST fail without deleting any file.
    let user_docs = tmp.path().join("UserDocuments");
    write_bytes(&user_docs, "important.txt", b"precious-user-data");
    let guard_err = store.restore_snapshot(&key, &repo, &user_docs).unwrap_err();
    assert!(matches!(guard_err, SnapshotError::UnsafeTarget { .. }));
    assert_eq!(
        fs::read(user_docs.join("important.txt")).unwrap(),
        b"precious-user-data"
    );

    // Restore legitimately via real APFS clonefile(2) into repo/ios/Pods.
    let wt_lock = repo.join("ios/Podfile.lock");
    write_bytes(&repo, "ios/Podfile.lock", lock_body);
    let wt_pods = repo.join("ios/Pods");
    let restored = store
        .restore_snapshot(&key, &repo, &wt_pods)
        .unwrap()
        .unwrap();
    #[cfg(target_os = "macos")]
    assert!(restored.used_apfs_clonefile);
    assert!(verify_snapshot_stamp(store.root(), &wt_pods, &wt_lock)
        .unwrap()
        .is_some());

    // Tamper 1: Same-size in-place overwrite with mtime restored via utimensat.
    let swift_file = wt_pods.join("Alamofire/Source.swift");
    let orig = fs::symlink_metadata(&swift_file).unwrap();
    let payload = b"public let version = 999999\n";
    assert_eq!(payload.len() as u64, orig.len());
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&swift_file)
            .unwrap();
        f.write_all(payload).unwrap();
        f.sync_all().unwrap();
    }
    set_exact_mtime(&swift_file, orig.mtime(), orig.mtime_nsec());
    assert_eq!(
        verify_snapshot_stamp(store.root(), &wt_pods, &wt_lock).unwrap(),
        None,
        "same-size overwrite with preserved mtime must invalidate APFS-cloned stamp"
    );

    // Re-restore clean tree, then Tamper 2: chmod 0777.
    store
        .restore_snapshot(&key, &repo, &wt_pods)
        .unwrap()
        .unwrap();
    let mut perms = fs::metadata(&swift_file).unwrap().permissions();
    perms.set_mode(0o777);
    fs::set_permissions(&swift_file, perms).unwrap();
    assert_eq!(
        verify_snapshot_stamp(store.root(), &wt_pods, &wt_lock).unwrap(),
        None,
        "chmod 0777 must invalidate APFS-cloned stamp"
    );

    // Re-restore clean tree, then Tamper 3: lockfile change without touching Pods/.
    store
        .restore_snapshot(&key, &repo, &wt_pods)
        .unwrap()
        .unwrap();
    fs::write(&wt_lock, b"PODS:\n  - Alamofire (5.9.2)\n").unwrap();
    assert_eq!(
        verify_snapshot_stamp(store.root(), &wt_pods, &wt_lock).unwrap(),
        None,
        "lockfile change must invalidate APFS-cloned stamp"
    );
}
