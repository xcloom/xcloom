use super::*;
use crate::Cli;
use clap::Parser;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Duration;
use tempfile::TempDir;
use xcloom_branches::sha256_hex;

#[test]
fn regression_05_7_branch_keygen_0600_key_file_permissions_and_env_var() {
    let td = TempDir::new().unwrap();
    let key_path = td.path().join("branch.key");

    // CLI parses keygen, --key-file, and pack/unpack without --key-hex.
    assert!(
        Cli::try_parse_from(["xcloom", "branch", "keygen", "--out", "k.hex", "--json"]).is_ok()
    );
    assert!(Cli::try_parse_from([
        "xcloom",
        "branch",
        "pack",
        "--input-dir",
        "in",
        "--out",
        "out.xcbr",
        "--key-file",
        "k.hex",
        "--sequence",
        "1",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "branch",
        "unpack",
        "--bundle",
        "out.xcbr",
        "--out-dir",
        "out",
        "--branch",
        "feat/x",
        "--commit",
        "abc",
    ])
    .is_ok());
    // Unpack must name the branch and commit it expects (bound into the bundle AAD).
    assert!(Cli::try_parse_from([
        "xcloom",
        "branch",
        "unpack",
        "--bundle",
        "out.xcbr",
        "--out-dir",
        "out",
    ])
    .is_err());

    let kg = execute_keygen(Some(&key_path), false).unwrap();
    assert_eq!(kg["ok"], true);
    assert!(kg.get("key_hex").is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "branch keygen must create 0600 key file");
    }

    // Pack/unpack round-trip via MCP using key_file instead of key_hex.
    let pkg_dir = td.path().join("pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let manifest = BranchManifest {
        branch_name: "feat/keyfile-test".to_string(),
        base_commit: "1111111".to_string(),
        head_commit: "2222222".to_string(),
        switch_gear: SwitchGear::InProcessDylib,
        api_base_override: None,
        agent_session_id: None,
        dylib_bytes: vec![0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3, 4],
        assets_car_bytes: None,
        before_after_preview_hashes: BeforeAfterPreviewHashes {
            before_sha256: "a".repeat(64),
            after_sha256: "b".repeat(64),
            route_previews: BTreeMap::new(),
        },
    };
    fs::write(
        pkg_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let xcbr_path = td.path().join("bundle.xcbr");
    let pack_out: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "pack",
            "input_dir": pkg_dir,
            "out": xcbr_path,
            "key_file": key_path,
            "sequence": 1,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pack_out["ok"], true);

    let unpacked_dir = td.path().join("unpacked");
    let unpack_out: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "unpack",
            "bundle": xcbr_path,
            "out_dir": unpacked_dir,
            "key_file": key_path,
            "branch": manifest.branch_name,
            "commit": manifest.head_commit,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unpack_out["branch_name"], "feat/keyfile-test");

    // Insecure 0644 key file must be refused on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_key = td.path().join("bad.key");
        fs::copy(&key_path, &bad_key).unwrap();
        fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o644)).unwrap();
        let err = run_mcp_branch(&json!({
            "action": "unpack",
            "bundle": xcbr_path,
            "out_dir": td.path().join("unpacked_bad"),
            "key_file": bad_key,
            "branch": manifest.branch_name,
            "commit": manifest.head_commit,
        }))
        .unwrap_err();
        assert!(
            err.to_string().contains("0600"),
            "expected 0600 permission error, got: {err}"
        );
    }

    // Env var lookup works via BRANCH_KEY_ENV mechanism.
    let key_hex = fs::read_to_string(&key_path).unwrap();
    let unique_env = "XCLOOM_TEST_BRANCH_KEY_HEX_05_7";
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set(unique_env, key_hex.trim());
    let resolved = resolve_key_32(None, None, unique_env).unwrap();
    drop(env);
    assert_eq!(hex::encode(resolved), key_hex.trim());
}

#[test]
fn regression_05_8_branch_pack_fails_when_switch_gear_missing() {
    let td = TempDir::new().unwrap();
    let pkg_dir = td.path().join("no_gear");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("branch.dylib"), [0xCA, 0xFE, 0xBA, 0xBE, 1, 2]).unwrap();
    fs::write(
        pkg_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&json!({
            "branch_name": "feat/missing-gear",
            "base_commit": "1111111",
            "head_commit": "2222222",
            "before_after_preview_hashes": {
                "before_sha256": "a".repeat(64),
                "after_sha256": "b".repeat(64),
                "route_previews": {}
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let key = XcbrKey::generate();
    let out_xcbr = td.path().join("should_not_exist.xcbr");
    let err = execute_pack(&pkg_dir, &out_xcbr, &key, 1, None).unwrap_err();
    assert!(
        err.to_string().contains("switch_gear"),
        "expected explicit missing switch_gear error, got: {err}"
    );
    assert!(!out_xcbr.exists());
}

#[test]
fn regression_05_9_branch_classify_detects_xcassets_png_and_objc_ivar_and_broken_swift() {
    let td = TempDir::new().unwrap();
    let base_dir = td.path().join("base");
    let target_dir = td.path().join("target");

    // 1. Only a binary PNG inside Assets.xcassets changed -> files_changed == 1, gear == incremental_ota!
    fs::create_dir_all(base_dir.join("Assets.xcassets/Icon.imageset")).unwrap();
    fs::create_dir_all(target_dir.join("Assets.xcassets/Icon.imageset")).unwrap();
    fs::write(
        base_dir.join("Assets.xcassets/Icon.imageset/icon.png"),
        [
            0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0xFF,
        ],
    )
    .unwrap();
    fs::write(
        target_dir.join("Assets.xcassets/Icon.imageset/icon.png"),
        [
            0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x02, 0xFE,
        ],
    )
    .unwrap();

    let report = execute_classify(&base_dir, &target_dir).unwrap();
    assert_eq!(report["files_changed"], 1);
    assert_eq!(report["switch_gear"]["gear"], "incremental_ota");

    // 2. Unrecognized extension (.foo), Package.swift, Info.plist, project.pbxproj, and main.jsbundle
    //    each fail closed to incremental_ota when classified via directory diff.
    for (rel, old_txt, new_txt) in [
        ("Notes/custom.foo", "a\n", "b\n"),
        ("Package.swift", "// v1\n", "// v2\n"),
        ("Podfile", "pod 'A'\n", "pod 'B'\n"),
        (
            "App.xcodeproj/project.pbxproj",
            "SWIFT_VERSION = 5.9;\n",
            "SWIFT_VERSION = 6.0;\n",
        ),
        (
            "App/Info.plist",
            "<plist><dict><key>CFBundleShortVersionString</key><string>1.0</string></dict></plist>",
            "<plist><dict><key>CFBundleShortVersionString</key><string>1.1</string></dict></plist>",
        ),
        ("main.jsbundle", "var a = 1;\n", "var a = 2;\n"),
    ] {
        let b = td
            .path()
            .join(format!("b_{}", rel.replace(['/', '.'], "_")));
        let t = td
            .path()
            .join(format!("t_{}", rel.replace(['/', '.'], "_")));
        let bp = b.join(rel);
        let tp = t.join(rel);
        fs::create_dir_all(bp.parent().unwrap()).unwrap();
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        fs::write(&bp, old_txt).unwrap();
        fs::write(&tp, new_txt).unwrap();
        let rep = execute_classify(&b, &t).unwrap();
        assert_eq!(
            rep["switch_gear"]["gear"], "incremental_ota",
            "CLI classify for `{rel}` must fail closed to incremental_ota, got: {rep}"
        );
    }
}

#[test]
fn regression_p2_classify_skips_build_and_target_only_at_root() {
    let td = TempDir::new().unwrap();
    let base_dir = td.path().join("base");
    let target_dir = td.path().join("target_tree");
    for root in [&base_dir, &target_dir] {
        fs::create_dir_all(root.join("build")).unwrap();
        fs::create_dir_all(root.join("Sources/build")).unwrap();
        fs::create_dir_all(root.join("Sources/target")).unwrap();
    }
    // Root build output differences are ignored.
    fs::write(base_dir.join("build/out.o"), "a").unwrap();
    fs::write(target_dir.join("build/out.o"), "b").unwrap();
    let rep = execute_classify(&base_dir, &target_dir).unwrap();
    assert_eq!(rep["files_changed"], 0, "{rep}");

    // A nested source directory named `build` or `target` is compared.
    for nested in ["Sources/build/Layout.swift", "Sources/target/Layout.swift"] {
        fs::write(base_dir.join(nested), "struct Layout { let a: Int }\n").unwrap();
        fs::write(
            target_dir.join(nested),
            "struct Layout { let a: Int\n let b: Int }\n",
        )
        .unwrap();
    }
    let rep = execute_classify(&base_dir, &target_dir).unwrap();
    assert_eq!(rep["files_changed"], 2, "{rep}");
    assert_eq!(rep["switch_gear"]["gear"], "incremental_ota", "{rep}");
}

#[test]
fn regression_05_11_branch_sandbox_init_rejects_nested_root_and_seed() {
    let td = TempDir::new().unwrap();
    let seed_dir = td.path().join("seed");
    fs::create_dir_all(&seed_dir).unwrap();
    fs::write(seed_dir.join("data.txt"), b"seed-data").unwrap();

    // root inside seed (non-existent nested path) must fail cleanly without recursion or creating dirs.
    let nested_root = seed_dir.join("child_sandbox_root");
    let err1 = execute_sandbox(
        &nested_root,
        BranchSandboxSub::Init {
            seed: seed_dir.clone(),
        },
    )
    .unwrap_err();
    assert!(
        err1.to_string().contains("inside"),
        "expected nested containment error, got: {err1}"
    );
    assert!(!nested_root.exists());

    // seed inside root must also be rejected.
    let err2 = execute_sandbox(
        td.path(),
        BranchSandboxSub::Init {
            seed: seed_dir.clone(),
        },
    )
    .unwrap_err();
    assert!(
        err2.to_string().contains("inside"),
        "expected seed-inside-root error, got: {err2}"
    );
}

#[test]
fn regression_branch_keygen_refuses_overwrite_without_force_and_preserves_original_key() {
    let td = TempDir::new().unwrap();
    let key_path = td.path().join("existing_branch.key");

    run_mcp_branch(&json!({"action": "keygen", "out": key_path})).unwrap();
    let original = fs::read_to_string(&key_path).unwrap();

    let err = run_mcp_branch(&json!({"action": "keygen", "out": key_path})).unwrap_err();
    assert!(
        err.to_string().contains("force") || err.to_string().contains("exist"),
        "expected overwrite refusal mentioning --force, got: {err}"
    );
    assert_eq!(fs::read_to_string(&key_path).unwrap(), original);

    assert!(
        Cli::try_parse_from(["xcloom", "branch", "keygen", "--out", "k.hex", "--force"]).is_ok()
    );
    run_mcp_branch(&json!({"action": "keygen", "out": key_path, "force": true})).unwrap();
    let replaced = fs::read_to_string(&key_path).unwrap();
    assert_ne!(replaced, original);
}

#[test]
fn branch_build_runtime_and_switch_sim_cli_parsing_and_fail_closed_validation() {
    // Both `xcloom branch` and alias `xcloom branches` parse cleanly.
    assert!(Cli::try_parse_from([
        "xcloom",
        "branches",
        "build-runtime",
        "--platform",
        "ios-simulator",
        "--out",
        "libXCLoomBranchRuntime.dylib",
        "--json",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "branch",
        "switch-sim",
        "--udid",
        "00000000-1111-2222-3333-444444444444",
        "--bundle-id",
        "dev.xcloom.sample",
        "--branch",
        "branch-alpha",
        "--preserve-state=false",
        "--timeout-secs",
        "20",
        "--json",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "branches",
        "switch-sim",
        "--udid",
        "00000000-1111-2222-3333-444444444444",
        "--bundle-id",
        "dev.xcloom.sample",
        "--branch",
        "branch-alpha",
        "--preserve-state",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "branches",
        "switch-sim",
        "--udid",
        "00000000-1111-2222-3333-444444444444",
        "--bundle-id",
        "dev.xcloom.sample",
        "--recover",
        "--json",
    ])
    .is_ok());

    // Unsupported build-runtime platform fails closed with XCLOOM-BRANCH-PLATFORM-UNSUPPORTED.
    let td = TempDir::new().unwrap();
    let err_plat = execute_build_runtime(&td.path().join("rt.dylib"), "watchos").unwrap_err();
    assert!(
        err_plat
            .to_string()
            .contains("XCLOOM-BRANCH-PLATFORM-UNSUPPORTED"),
        "unexpected platform error: {err_plat}"
    );

    // `booted` alias is refused on a shared machine.
    let err_booted = execute_switch_sim(&SwitchSimRequest {
        udid: "booted".to_string(),
        bundle_id: "dev.xcloom.sample".to_string(),
        branch: "branch-alpha".to_string(),
        store: None,
        runtime_dylib: None,
        patch_dylib: None,
        backend_url: None,
        api_rewrite_hosts: Vec::new(),
        preserve_state: true,
        timeout_secs: 10,
        recover: false,
    })
    .unwrap_err();
    assert!(
        err_booted.to_string().contains("booted"),
        "expected explicit refusal of 'booted' alias, got: {err_booted}"
    );

    // Traversal and malformed branch IDs fail closed.
    for bad_branch in [
        "../escape",
        "/abs",
        "a//b",
        "feat/",
        ".hidden",
        "feat/.hidden",
        "a\\b",
        "",
    ] {
        let err = execute_switch_sim(&SwitchSimRequest {
            udid: "00000000-1111-2222-3333-444444444444".to_string(),
            bundle_id: "dev.xcloom.sample".to_string(),
            branch: bad_branch.to_string(),
            store: None,
            runtime_dylib: None,
            patch_dylib: None,
            backend_url: None,
            api_rewrite_hosts: Vec::new(),
            preserve_state: true,
            timeout_secs: 10,
            recover: false,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("invalid branch_id"),
            "expected invalid branch_id for '{bad_branch}', got: {err}"
        );
    }

    // Zero timeout fails closed.
    let err_to = execute_switch_sim(&SwitchSimRequest {
        udid: "00000000-1111-2222-3333-444444444444".to_string(),
        bundle_id: "dev.xcloom.sample".to_string(),
        branch: "branch-alpha".to_string(),
        store: None,
        runtime_dylib: None,
        patch_dylib: None,
        backend_url: None,
        api_rewrite_hosts: Vec::new(),
        preserve_state: true,
        timeout_secs: 0,
        recover: false,
    })
    .unwrap_err();
    assert!(err_to.to_string().contains("timeout-secs"));

    // PID parser handles standard simctl launch output and rejects garbage.
    assert_eq!(
        parse_simctl_launch_pid("dev.xcloom.sample: 42195\n", "dev.xcloom.sample").unwrap(),
        42195
    );
    assert!(parse_simctl_launch_pid("not a pid output", "dev.xcloom.sample").is_err());
}

#[test]
fn full_container_replacement_isolates_app_support_caches_tmp_and_preserves_apple_metadata() {
    let td = TempDir::new().unwrap();
    let container = td.path().join("container");
    let snap_alpha = td.path().join("snap_alpha");
    let snap_beta = td.path().join("snap_beta");

    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Application Support")).unwrap();
    fs::create_dir_all(container.join("Library/Caches")).unwrap();
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();
    fs::create_dir_all(container.join("tmp/xcloom-branch")).unwrap();
    // Immutable Apple container metadata at root must stay untouched.
    fs::write(
        container.join(".com.apple.mobile_container_manager.metadata.plist"),
        b"apple-meta",
    )
    .unwrap();

    // Populate alpha state across Documents, Application Support, Caches, Preferences, and tmp.
    fs::write(container.join("Documents/doc.txt"), b"alpha-doc").unwrap();
    fs::write(
        container.join("Library/Application Support/xcl-alpha.db"),
        b"alpha-only-db",
    )
    .unwrap();
    fs::write(
        container.join("Library/Application Support/xcl-shared.db"),
        b"alpha-shared-db",
    )
    .unwrap();
    fs::write(container.join("Library/Caches/alpha.cache"), b"alpha-cache").unwrap();
    fs::write(container.join("tmp/app-scratch.tmp"), b"alpha-tmp").unwrap();
    fs::write(
        container.join("tmp/xcloom-branch/old-staging.jsonl"),
        b"stale-staging",
    )
    .unwrap();

    snapshot_container_atomic(&container, &snap_alpha).unwrap();
    // Staging subdir tmp/xcloom-branch/ must NOT be captured into branch snapshots.
    assert!(!snap_alpha.join("tmp/xcloom-branch").exists());
    assert_eq!(
        fs::read(snap_alpha.join("Library/Application Support/xcl-alpha.db")).unwrap(),
        b"alpha-only-db"
    );

    // Mutate live container into beta state (replacing files and adding beta-only DB).
    fs::remove_file(container.join("Library/Application Support/xcl-alpha.db")).unwrap();
    fs::remove_file(container.join("Library/Caches/alpha.cache")).unwrap();
    fs::write(container.join("Documents/doc.txt"), b"beta-doc").unwrap();
    fs::write(
        container.join("Library/Application Support/xcl-beta.db"),
        b"beta-only-db",
    )
    .unwrap();
    fs::write(
        container.join("Library/Application Support/xcl-shared.db"),
        b"beta-shared-db",
    )
    .unwrap();
    fs::write(container.join("tmp/app-scratch.tmp"), b"beta-tmp").unwrap();
    snapshot_container_atomic(&container, &snap_beta).unwrap();

    // Full replacement back to alpha: beta-only DB must vanish and alpha files must return intact!
    let counts = replace_container_from_snapshot(&snap_alpha, &container).unwrap();
    assert!(counts.files_hydrated >= 5);
    assert!(
        !container
            .join("Library/Application Support/xcl-beta.db")
            .exists(),
        "beta DB leaked into alpha!"
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/xcl-alpha.db")).unwrap(),
        b"alpha-only-db"
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/xcl-shared.db")).unwrap(),
        b"alpha-shared-db"
    );
    assert_eq!(
        fs::read(container.join("Library/Caches/alpha.cache")).unwrap(),
        b"alpha-cache"
    );
    assert_eq!(
        fs::read(container.join("tmp/app-scratch.tmp")).unwrap(),
        b"alpha-tmp"
    );
    assert!(
        !container
            .join("tmp/xcloom-branch/old-staging.jsonl")
            .exists(),
        "stale tmp/xcloom-branch entry was not cleaned!"
    );
    assert_eq!(
        fs::read(container.join(".com.apple.mobile_container_manager.metadata.plist")).unwrap(),
        b"apple-meta"
    );

    // Full replacement to beta: alpha-only DB & cache must vanish!
    replace_container_from_snapshot(&snap_beta, &container).unwrap();
    assert!(
        !container
            .join("Library/Application Support/xcl-alpha.db")
            .exists(),
        "alpha DB leaked into beta!"
    );
    assert!(!container.join("Library/Caches/alpha.cache").exists());
    assert_eq!(
        fs::read(container.join("Library/Application Support/xcl-beta.db")).unwrap(),
        b"beta-only-db"
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/xcl-shared.db")).unwrap(),
        b"beta-shared-db"
    );
}

#[test]
fn switching_transaction_rollback_recovers_from_branch_and_active_state() {
    let td = TempDir::new().unwrap();
    let container = td.path().join("container");
    let store = td.path().join("store");
    let seed_dir = store.join("seed");
    let branches_root = store.join("branches");
    let state_file = store.join("active_branch.json");

    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Application Support")).unwrap();
    fs::write(container.join("Documents/state.txt"), b"seed").unwrap();
    snapshot_container_atomic(&container, &seed_dir).unwrap();

    // Save alpha snapshot.
    fs::write(container.join("Documents/state.txt"), b"alpha-secret").unwrap();
    fs::write(
        container.join("Library/Application Support/xcl-alpha.db"),
        b"alpha-sqlite-bytes",
    )
    .unwrap();
    snapshot_container_atomic(&container, &branches_root.join("branch-alpha")).unwrap();

    // Simulate mid-switch failure: state marked `switching` and container polluted with gamma.
    write_branch_store_state(
        &state_file,
        &BranchStoreState::Switching {
            from_branch: Some("branch-alpha".to_string()),
            to_branch: "branch-gamma".to_string(),
            started_at_ms: 12345,
            udid: Some("00000000-1111-2222-3333-444444444444".to_string()),
            bundle_id: Some("dev.xcloom.test".to_string()),
        },
    )
    .unwrap();
    fs::write(container.join("Documents/state.txt"), b"gamma-partial").unwrap();
    fs::remove_file(container.join("Library/Application Support/xcl-alpha.db")).unwrap();
    fs::write(
        container.join("Library/Application Support/xcl-gamma.db"),
        b"gamma-garbage",
    )
    .unwrap();

    assert!(matches!(
        read_branch_store_state(&state_file),
        Some(BranchStoreState::Switching {
            from_branch: Some(ref f),
            ref to_branch,
            ..
        }) if f == "branch-alpha" && to_branch == "branch-gamma"
    ));

    // Rollback restores alpha byte-for-byte and flips active_branch.json back to Active(branch-alpha).
    let harness = InProcessSwitchHarness::new(
        container.clone(),
        td.path().join("rt.dylib"),
        td.path().join("locks"),
    );
    let store_paths = BranchStorePaths {
        root: td.path().to_path_buf(),
        seed_dir: seed_dir.clone(),
        branches_root: branches_root.clone(),
        state_file: state_file.clone(),
    };
    restore_container_rollback(
        &harness,
        "00000000-1111-2222-3333-444444444444",
        "dev.xcloom.test",
        &container,
        &store_paths,
        Some("branch-alpha"),
    )
    .unwrap();

    assert_eq!(
        fs::read(container.join("Documents/state.txt")).unwrap(),
        b"alpha-secret"
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/xcl-alpha.db")).unwrap(),
        b"alpha-sqlite-bytes"
    );
    assert!(!container
        .join("Library/Application Support/xcl-gamma.db")
        .exists());
    assert!(matches!(
        read_branch_store_state(&state_file),
        Some(BranchStoreState::Active { ref branch_id, .. }) if branch_id == "branch-alpha"
    ));
}

#[test]
fn patch_branch_identity_verification_enforces_exact_match_mandatory_sidecar_sha_and_rejects_unlabeled(
) {
    let td = TempDir::new().unwrap();

    // 1. Embedded tag matches -> ok; mismatched branch -> Err.
    let tagged = td.path().join("libAlpha.dylib");
    fs::write(
        &tagged,
        b"\xCF\xFA\xED\xFEprefix\0XCLOOM_PATCH_BRANCH_ID=branch-alpha\0tail",
    )
    .unwrap();
    assert_eq!(
        verify_patch_dylib_branch_identity(&tagged, "branch-alpha").unwrap(),
        "embedded_tag"
    );
    let err_mismatch = verify_patch_dylib_branch_identity(&tagged, "branch-beta").unwrap_err();
    assert!(err_mismatch.to_string().contains("branch-alpha"));

    // 2. Sidecar WITHOUT sha256 (even if branch_id matches) MUST fail closed!
    let unlabeled_with_sidecar = td.path().join("libAlphaNoTag.dylib");
    fs::write(
        &unlabeled_with_sidecar,
        b"\xCF\xFA\xED\xFEalpha-payload-bytes\0",
    )
    .unwrap();
    let no_sha_sidecar = patch_sidecar_manifest_path(&unlabeled_with_sidecar);
    fs::write(
        &no_sha_sidecar,
        serde_json::to_vec(&json!({
            "branch_id": "branch-beta",
        }))
        .unwrap(),
    )
    .unwrap();
    let err_missing_sha =
        verify_patch_dylib_branch_identity(&unlabeled_with_sidecar, "branch-beta").unwrap_err();
    assert!(
        err_missing_sha
            .to_string()
            .contains("missing required `sha256`"),
        "sidecar without sha256 must fail closed, got: {err_missing_sha}"
    );

    // Malformed non-64-hex sha256 fails closed.
    fs::write(
        &no_sha_sidecar,
        serde_json::to_vec(&json!({
            "branch_id": "branch-beta",
            "sha256": "deadbeef",
        }))
        .unwrap(),
    )
    .unwrap();
    let err_bad_sha =
        verify_patch_dylib_branch_identity(&unlabeled_with_sidecar, "branch-beta").unwrap_err();
    assert!(
        err_bad_sha.to_string().contains("invalid `sha256`"),
        "malformed sha256 must fail closed, got: {err_bad_sha}"
    );

    // 3. Sidecar sha256 mismatch -> Err.
    let sidecar = patch_sidecar_manifest_path(&tagged);
    fs::write(
        &sidecar,
        serde_json::to_vec(&json!({
            "branch_id": "branch-alpha",
            "sha256": "0".repeat(64),
        }))
        .unwrap(),
    )
    .unwrap();
    let err_sha = verify_patch_dylib_branch_identity(&tagged, "branch-alpha").unwrap_err();
    assert!(err_sha.to_string().contains("sha256 mismatch"));

    // Matching sidecar sha256 succeeds.
    let real_sha = sha256_hex(&fs::read(&tagged).unwrap());
    fs::write(
        &sidecar,
        serde_json::to_vec(&json!({
            "branch_id": "branch-alpha",
            "sha256": real_sha,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_patch_dylib_branch_identity(&tagged, "branch-alpha").unwrap(),
        "sidecar+embedded_tag"
    );

    // 4. Unlabeled dylib without tag or valid sha256-pinned sidecar -> Err.
    let unlabeled = td.path().join("libUnlabeled.dylib");
    fs::write(&unlabeled, b"\xCF\xFA\xED\xFEno-branch-identity-here\0").unwrap();
    let err_unlabeled = verify_patch_dylib_branch_identity(&unlabeled, "branch-alpha").unwrap_err();
    assert!(err_unlabeled
        .to_string()
        .contains("no host-verifiable pre-launch branch identity"));
}

struct InProcessSwitchHarness {
    container_path: PathBuf,
    runtime_dylib: PathBuf,
    lock_dir_path: PathBuf,
    app_groups: Mutex<AppGroupsInspection>,
    fail_launch_on_branch: Mutex<Option<String>>,
    fail_launch_before_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    simulate_readback_mismatch: Mutex<Option<String>>,
    cfprefsd_domains: Mutex<BTreeMap<String, Vec<u8>>>,
    next_pid: AtomicU64,
    terminate_count: AtomicU64,
    patch_applied_symbols: AtomicU64,
}

impl InProcessSwitchHarness {
    fn new(container_path: PathBuf, runtime_dylib: PathBuf, lock_dir_path: PathBuf) -> Self {
        if !runtime_dylib.exists() {
            fs::write(&runtime_dylib, b"stub-runtime-bytes").unwrap();
        }
        Self {
            container_path,
            runtime_dylib,
            lock_dir_path,
            app_groups: Mutex::new(AppGroupsInspection::Known(Vec::new())),
            fail_launch_on_branch: Mutex::new(None),
            fail_launch_before_hook: Mutex::new(None),
            simulate_readback_mismatch: Mutex::new(None),
            cfprefsd_domains: Mutex::new(BTreeMap::new()),
            next_pid: AtomicU64::new(50_000),
            terminate_count: AtomicU64::new(0),
            patch_applied_symbols: AtomicU64::new(1),
        }
    }

    fn terminate_count(&self) -> u64 {
        self.terminate_count.load(Ordering::SeqCst)
    }

    fn set_live_domain(&self, domain: &str, bytes: Option<Vec<u8>>) {
        let mut map = self.cfprefsd_domains.lock().unwrap();
        if let Some(b) = bytes {
            map.insert(domain.to_string(), b);
        } else {
            map.remove(domain);
        }
    }

    fn live_domain(&self, domain: &str) -> Option<Vec<u8>> {
        self.cfprefsd_domains.lock().unwrap().get(domain).cloned()
    }

    fn apply_snapshot_sync_internal(
        &self,
        bundle_id: &str,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<Vec<String>> {
        let snap_domains: BTreeSet<String> =
            list_preferences_dir_domains(snapshot_prefs_dir, None)?
                .into_iter()
                .collect();
        let mut map = self.cfprefsd_domains.lock().unwrap();
        let mut to_delete: BTreeSet<String> = existing_domains.iter().cloned().collect();
        to_delete.insert(bundle_id.to_string());
        to_delete.extend(map.keys().cloned());
        for d in &snap_domains {
            to_delete.remove(d);
        }
        for d in &to_delete {
            map.remove(d);
        }
        let mut imported = Vec::new();
        for d in &snap_domains {
            let src = snapshot_prefs_dir.join(format!("{d}.plist"));
            map.insert(d.clone(), fs::read(&src)?);
            imported.push(d.clone());
        }
        Ok(imported)
    }
}

impl SimSwitchOps for InProcessSwitchHarness {
    fn lock_dir(&self) -> PathBuf {
        self.lock_dir_path.clone()
    }

    fn validate_input_dylibs(
        &self,
        runtime_dylib: Option<&Path>,
        patch_dylib: Option<&Path>,
        expected_branch: &str,
    ) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<String>)> {
        let rt = runtime_dylib.map(Path::to_path_buf);
        let (patch, id) = match patch_dylib {
            Some(p) => (
                Some(p.to_path_buf()),
                Some(verify_patch_dylib_branch_identity(p, expected_branch)?),
            ),
            None => (None, None),
        };
        Ok((rt, patch, id))
    }

    fn validate_booted_and_container(&self, _udid: &str, _bundle_id: &str) -> Result<PathBuf> {
        Ok(self.container_path.clone())
    }

    fn read_app_groups(&self, _udid: &str, _bundle_id: &str) -> AppGroupsInspection {
        self.app_groups.lock().unwrap().clone()
    }

    fn terminate_app(&self, _udid: &str, _bundle_id: &str) {
        self.terminate_count.fetch_add(1, Ordering::SeqCst);
    }

    fn export_all_user_defaults(
        &self,
        _udid: &str,
        bundle_id: &str,
        _container_path: &Path,
        snapshot_prefs_dir: &Path,
        extra_domains: &[String],
    ) -> Result<Vec<String>> {
        let map = self.cfprefsd_domains.lock().unwrap();
        let mut domains: BTreeSet<String> = extra_domains.iter().cloned().collect();
        domains.insert(bundle_id.to_string());
        domains.extend(map.keys().cloned());
        let mut exported = Vec::new();
        for domain in domains {
            let out_plist = snapshot_prefs_dir.join(format!("{domain}.plist"));
            if let Some(bytes) = map.get(&domain) {
                fs::create_dir_all(snapshot_prefs_dir)?;
                fs::write(&out_plist, bytes)?;
                exported.push(domain);
            } else if out_plist.exists() {
                fs::remove_file(&out_plist)?;
            }
        }
        Ok(exported)
    }

    fn sync_all_user_defaults_from_snapshot(
        &self,
        _udid: &str,
        bundle_id: &str,
        _container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<Vec<String>> {
        let imported =
            self.apply_snapshot_sync_internal(bundle_id, snapshot_prefs_dir, existing_domains)?;
        if let Some(ref mismatch) = *self.simulate_readback_mismatch.lock().unwrap() {
            bail!("{mismatch}");
        }
        Ok(imported)
    }

    fn sync_all_user_defaults_from_snapshot_lenient(
        &self,
        _udid: &str,
        bundle_id: &str,
        _container_path: &Path,
        snapshot_prefs_dir: &Path,
        existing_domains: &[String],
    ) -> Result<(Vec<String>, Vec<String>)> {
        let imported =
            self.apply_snapshot_sync_internal(bundle_id, snapshot_prefs_dir, existing_domains)?;
        let mut warnings = Vec::new();
        if let Some(ref mismatch) = *self.simulate_readback_mismatch.lock().unwrap() {
            warnings.push(mismatch.clone());
        }
        Ok((imported, warnings))
    }

    fn ensure_runtime_dylib(
        &self,
        _store_root: &Path,
        _udid: &str,
        _bundle_id: &str,
        explicit: Option<PathBuf>,
    ) -> Result<PathBuf> {
        Ok(explicit.unwrap_or_else(|| self.runtime_dylib.clone()))
    }

    fn launch_and_wait_ready(
        &self,
        _udid: &str,
        _bundle_id: &str,
        branch: &str,
        _container_path: &Path,
        _staged_runtime: &Path,
        staged_patch: Option<&Path>,
        backend_url: Option<&str>,
        api_rewrite_hosts: &[String],
        evidence_log: &Path,
        _timeout: Duration,
        _cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<SimLaunchOutcome> {
        let should_fail = self.fail_launch_on_branch.lock().unwrap().as_deref() == Some(branch);
        if should_fail {
            if let Some(hook) = self.fail_launch_before_hook.lock().unwrap().as_ref() {
                hook();
            }
            bail!("simulated dlopen failure for branch '{branch}'");
        }
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed) as u32;
        let init_ev = json!({
            "event": "branch_runtime_init",
            "branch_id": branch,
            "pid": pid,
            "dlopen_status": if staged_patch.is_some() { "ok" } else { "skipped" },
            "patch_branch_id": if staged_patch.is_some() { Value::String(branch.to_string()) } else { Value::Null },
            "backend_url": backend_url,
            "api_rewrite_hosts": api_rewrite_hosts,
            "applied_swift": if staged_patch.is_some() { self.patch_applied_symbols.load(Ordering::SeqCst) } else { 0 },
            "applied_objc": 0,
        });
        let ready_ev = json!({
            "event": "branch_ready",
            "branch_id": branch,
            "pid": pid,
            "ready_source": "cf_runloop_before_waiting",
        });
        fs::write(evidence_log, format!("{init_ev}\n{ready_ev}\n"))?;
        Ok(SimLaunchOutcome {
            pid,
            runtime_evidence: init_ev,
            ready_evidence: ready_ev,
        })
    }
}

#[test]
fn execute_switch_sim_with_ops_rolls_back_recovers_crash_enforces_flock_and_syncs_all_pref_domains()
{
    let td = TempDir::new().unwrap();
    let container = td.path().join("container");
    let store = td.path().join("store");
    let runtime = td.path().join("libXCLoomBranchRuntime.dylib");
    let lock_dir = td.path().join("locks");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Application Support")).unwrap();
    fs::create_dir_all(container.join("tmp")).unwrap();
    fs::write(container.join("Documents/seed.txt"), b"seed-doc").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hosts", container.join("Documents/ignored-link")).unwrap();
    }

    let harness = InProcessSwitchHarness::new(container.clone(), runtime.clone(), lock_dir.clone());
    *harness.app_groups.lock().unwrap() =
        AppGroupsInspection::Known(vec!["group.dev.xcloom.unit".to_string()]);
    let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let bundle_id = "dev.xcloom.unit.branch";
    let suite_domain = "dev.xcloom.unit.branch.suite";

    let make_req = |branch: &str| SwitchSimRequest {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        branch: branch.to_string(),
        store: Some(store.clone()),
        runtime_dylib: Some(runtime.clone()),
        patch_dylib: None,
        backend_url: None,
        api_rewrite_hosts: Vec::new(),
        preserve_state: true,
        timeout_secs: 5,
        recover: false,
    };

    // 1. Initial switch to branch-alpha writes store + snapshot markers, reports symlink warning
    //    and shared_not_isolated.app_groups.
    let r1 = execute_switch_sim_with_ops(&make_req("branch-alpha"), None, &harness).unwrap();
    assert_eq!(r1["ok"], true);
    assert_eq!(r1["recovered_from_interrupted_switch"], false);
    assert_eq!(r1["shared_not_isolated"]["app_groups_status"], "known");
    assert_eq!(
        r1["shared_not_isolated"]["app_groups"],
        json!(["group.dev.xcloom.unit"])
    );
    assert!(validate_store_root_marker(&store).is_ok());
    assert!(validate_snapshot_marker(&store.join("seed"), "seed", None, udid, bundle_id).is_ok());
    assert!(validate_snapshot_marker(
        &store.join("branches/branch-alpha"),
        "branch",
        Some("branch-alpha"),
        udid,
        bundle_id
    )
    .is_ok());
    let warns = r1["warnings"].as_array().unwrap();
    assert!(
        warns
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("group.dev.xcloom.unit")),
        "expected App Group shared_not_isolated warning, got: {warns:?}"
    );
    #[cfg(unix)]
    {
        assert!(
            warns
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("Documents/ignored-link")),
            "expected skipped symlink warning in switch-sim output, got: {warns:?}"
        );
    }

    // Write alpha state + in-memory cfprefsd standard AND suite UserDefaults (NOT flushed to disk!).
    fs::write(container.join("Documents/alpha.txt"), b"alpha-secret-42").unwrap();
    harness.set_live_domain(bundle_id, Some(b"ALPHA_STD_PLIST".to_vec()));
    harness.set_live_domain(suite_domain, Some(b"ALPHA_SUITE_PLIST".to_vec()));

    // 2. Mutation Guard C (hydrate cfprefsd import + multi-domain suite isolation):
    //    Switch alpha -> beta: live cfprefsd MUST be cleared of alpha's standard AND suite prefs!
    let r_beta = execute_switch_sim_with_ops(&make_req("branch-beta"), None, &harness).unwrap();
    assert_eq!(r_beta["ok"], true);
    assert_eq!(
        harness.live_domain(bundle_id),
        None,
        "alpha standard prefs leaked into fresh branch-beta!"
    );
    assert_eq!(
        harness.live_domain(suite_domain),
        None,
        "alpha suite prefs leaked into fresh branch-beta!"
    );

    // Write distinct beta prefs, then switch beta -> alpha and assert live cfprefsd holds
    // alpha's exact imported standard + suite prefs (and NOT beta's)!
    harness.set_live_domain(bundle_id, Some(b"BETA_STD_PLIST".to_vec()));
    harness.set_live_domain(suite_domain, Some(b"BETA_SUITE_PLIST".to_vec()));
    let r_alpha2 = execute_switch_sim_with_ops(&make_req("branch-alpha"), None, &harness).unwrap();
    assert_eq!(r_alpha2["ok"], true);
    assert_eq!(
        harness.live_domain(bundle_id).as_deref(),
        Some(b"ALPHA_STD_PLIST".as_slice()),
        "hydrate failed to import alpha standard prefs into live cfprefsd!"
    );
    assert_eq!(
        harness.live_domain(suite_domain).as_deref(),
        Some(b"ALPHA_SUITE_PLIST".as_slice()),
        "hydrate failed to import alpha suite prefs into live cfprefsd!"
    );

    // 3. Switch alpha -> gamma fails mid-launch; production rollback MUST restore alpha container,
    //    alpha standard + suite cfprefsd prefs, active_branch.json = Active(branch-alpha, pid: 0),
    //    AND include explicit rollback summary in the returned error.
    *harness.fail_launch_on_branch.lock().unwrap() = Some("branch-gamma".to_string());
    let err_gamma =
        execute_switch_sim_with_ops(&make_req("branch-gamma"), None, &harness).unwrap_err();
    let err_gamma_str = err_gamma.to_string();
    assert!(err_gamma_str.contains("simulated dlopen failure"));
    assert!(
        err_gamma_str.contains("rolled back to branch-alpha; app stopped (pid: 0)"),
        "missing explicit rollback summary in error: {err_gamma_str}"
    );
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"alpha-secret-42"
    );
    assert_eq!(
        harness.live_domain(bundle_id).as_deref(),
        Some(b"ALPHA_STD_PLIST".as_slice())
    );
    assert_eq!(
        harness.live_domain(suite_domain).as_deref(),
        Some(b"ALPHA_SUITE_PLIST".as_slice())
    );
    assert!(matches!(
        read_branch_store_state(&store.join("active_branch.json")),
        Some(BranchStoreState::Active { ref branch_id, pid: 0, .. }) if branch_id == "branch-alpha"
    ));

    // 4. Startup crash recovery: simulate process crash mid-switch (`state: "switching"`,
    //    container + cfprefsd polluted). Next switch MUST recover alpha before proceeding.
    *harness.fail_launch_on_branch.lock().unwrap() = None;
    write_branch_store_state(
        &store.join("active_branch.json"),
        &BranchStoreState::Switching {
            from_branch: Some("branch-alpha".to_string()),
            to_branch: "branch-gamma".to_string(),
            started_at_ms: 999,
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )
    .unwrap();
    fs::write(container.join("Documents/alpha.txt"), b"corrupted-by-crash").unwrap();
    harness.set_live_domain(bundle_id, Some(b"CORRUPTED_DEFAULTS".to_vec()));
    harness.set_live_domain(suite_domain, Some(b"CORRUPTED_SUITE".to_vec()));

    let r_rec = execute_switch_sim_with_ops(&make_req("branch-alpha"), None, &harness).unwrap();
    assert_eq!(r_rec["recovered_from_interrupted_switch"], true);
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"alpha-secret-42"
    );
    assert_eq!(
        harness.live_domain(bundle_id).as_deref(),
        Some(b"ALPHA_STD_PLIST".as_slice())
    );
    assert_eq!(
        harness.live_domain(suite_domain).as_deref(),
        Some(b"ALPHA_SUITE_PLIST".as_slice())
    );

    // 5. REQUIRED #5 (flock mutual exclusion): while lock is held for (udid, bundle_id),
    //    BOTH switch-sim AND clean-store fail immediately with zero container/state mutation.
    {
        let _held_lock = BranchSimProcessLock::try_acquire(&lock_dir, udid, bundle_id).unwrap();
        let before_state = fs::read(store.join("active_branch.json")).unwrap();
        let err_sw_lock =
            execute_switch_sim_with_ops(&make_req("branch-beta"), None, &harness).unwrap_err();
        assert!(
            err_sw_lock.to_string().contains("already in progress"),
            "expected flock contention error for switch-sim, got: {err_sw_lock}"
        );
        assert_eq!(
            fs::read(store.join("active_branch.json")).unwrap(),
            before_state
        );
        assert_eq!(
            fs::read(container.join("Documents/alpha.txt")).unwrap(),
            b"alpha-secret-42"
        );

        let err_cl_lock = execute_clean_store_with_lock_dir(
            &CleanStoreRequest {
                store: Some(store.clone()),
                udid: None,
                bundle_id: None,
                branch: Some("branch-beta".to_string()),
                dry_run: false,
                discard_baseline: false,
            },
            &lock_dir,
        )
        .unwrap_err();
        assert!(
            err_cl_lock.to_string().contains("already in progress"),
            "expected flock contention error for clean-store, got: {err_cl_lock}"
        );
        assert!(store.join("branches/branch-beta").is_dir());
    }

    // 6. Rollback failure (`chmod 000` when non-root, or injected snapshot symlink when running
    //    as uid 0 in a root container where CAP_DAC_OVERRIDE bypasses chmod 000) MUST NEVER be
    //    swallowed AND Mutation Guard A: pre-existing container files MUST REMAIN INTACT.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let running_as_root = unsafe { libc::geteuid() == 0 };
        let alpha_snap = store.join("branches/branch-alpha");
        let alpha_snap_for_hook = alpha_snap.clone();
        let container_for_hook = container.clone();
        let root_symlink = alpha_snap.join("Documents/rollback-blocker-link");
        let root_symlink_for_hook = root_symlink.clone();
        *harness.fail_launch_on_branch.lock().unwrap() = Some("branch-delta".to_string());
        *harness.fail_launch_before_hook.lock().unwrap() = Some(Box::new(move || {
            fs::write(
                container_for_hook.join("Documents/delta-in-flight.txt"),
                b"must-survive-failed-rollback",
            )
            .unwrap();
            if running_as_root {
                let _ = std::os::unix::fs::symlink("/etc/hosts", &root_symlink_for_hook);
            } else {
                let _ =
                    fs::set_permissions(&alpha_snap_for_hook, fs::Permissions::from_mode(0o000));
            }
        }));

        let compound_res = execute_switch_sim_with_ops(&make_req("branch-delta"), None, &harness);
        // Restore permissions / remove symlink immediately so TempDir cleanup always succeeds.
        if running_as_root {
            let _ = fs::remove_file(&root_symlink);
        } else {
            let _ = fs::set_permissions(&alpha_snap, fs::Permissions::from_mode(0o755));
        }
        *harness.fail_launch_before_hook.lock().unwrap() = None;
        *harness.fail_launch_on_branch.lock().unwrap() = None;

        let msg = compound_res.unwrap_err().to_string();
        assert!(
            msg.contains("original switch error:") && msg.contains("simulated dlopen failure"),
            "missing original switch error in compound error: {msg}"
        );
        assert!(
            msg.contains("rollback error:"),
            "missing rollback error in compound error: {msg}"
        );
        assert!(
            msg.contains("branch-delta"),
            "missing target branch container state in compound error: {msg}"
        );
        assert!(
            msg.contains(&alpha_snap.display().to_string()),
            "missing preserved source snapshot path in compound error: {msg}"
        );
        assert!(
            msg.contains("xcloom branches switch-sim --udid")
                && msg.contains("--branch branch-alpha"),
            "missing recovery command in compound error: {msg}"
        );
        // Mutation Guard A: container must NOT have been wiped when snapshot read_dir failed!
        assert_eq!(
            fs::read(container.join("Documents/delta-in-flight.txt")).unwrap(),
            b"must-survive-failed-rollback",
            "PermissionDenied pre-check failed: live container was wiped before rollback error!"
        );
        assert_eq!(
            fs::read(container.join("Documents/seed.txt")).unwrap(),
            b"seed-doc",
            "PermissionDenied pre-check failed: seed.txt was wiped from live container!"
        );
        assert!(matches!(
            read_branch_store_state(&store.join("active_branch.json")),
            Some(BranchStoreState::Switching { .. })
        ));
    }

    // 7. `--recover` escape hatch: when store is stuck in `switching` AND strict cfprefsd
    //    readback fails (e.g. a cfprefsd anomaly), normal switch refuses with a `--recover`
    //    hint, while `--recover` restores container + runs lenient sync reporting the mismatch
    //    as a warning and resets active_branch.json to Active(branch-alpha, pid: 0).
    fs::write(container.join("Documents/alpha.txt"), b"stuck-in-switching").unwrap();
    write_branch_store_state(
        &store.join("active_branch.json"),
        &BranchStoreState::Switching {
            from_branch: Some("branch-alpha".to_string()),
            to_branch: "branch-delta".to_string(),
            started_at_ms: 1111,
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )
    .unwrap();
    *harness.simulate_readback_mismatch.lock().unwrap() = Some(
        "cfprefsd readback content mismatch for domain 'dev.xcloom.unit.branch': key 'k'"
            .to_string(),
    );

    let err_stuck =
        execute_switch_sim_with_ops(&make_req("branch-beta"), None, &harness).unwrap_err();
    assert!(
        err_stuck.to_string().contains("--recover"),
        "expected --recover hint when strict crash recovery fails, got: {err_stuck}"
    );
    assert!(matches!(
        read_branch_store_state(&store.join("active_branch.json")),
        Some(BranchStoreState::Switching { .. })
    ));

    let recover_req = SwitchSimRequest {
        udid: udid.to_string(),
        bundle_id: bundle_id.to_string(),
        branch: String::new(),
        store: Some(store.clone()),
        runtime_dylib: None,
        patch_dylib: None,
        backend_url: None,
        api_rewrite_hosts: Vec::new(),
        preserve_state: true,
        timeout_secs: 5,
        recover: true,
    };
    let rec_out = execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap();
    assert_eq!(rec_out["ok"], true);
    assert_eq!(rec_out["switch_mode"], "recover");
    assert_eq!(rec_out["recovered"], true);
    assert_eq!(rec_out["branch_id"], "branch-alpha");
    assert_eq!(rec_out["pid"], 0);
    let rec_warns = rec_out["warnings"].as_array().unwrap();
    assert!(
        rec_warns.iter().any(|w| w
            .as_str()
            .unwrap_or("")
            .contains("readback content mismatch")),
        "expected readback mismatch surfaced in --recover warnings, got: {rec_warns:?}"
    );
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"alpha-secret-42"
    );
    assert!(matches!(
        read_branch_store_state(&store.join("active_branch.json")),
        Some(BranchStoreState::Active { ref branch_id, pid: 0, .. }) if branch_id == "branch-alpha"
    ));
    *harness.simulate_readback_mismatch.lock().unwrap() = None;

    // 7b. REQUIRED #2 (`--recover` on `active` store): MUST refuse cleanly WITHOUT
    //     terminating the running app or modifying container / active_branch.json!
    let active_pid_before = 51_234u32;
    write_branch_store_state(
        &store.join("active_branch.json"),
        &BranchStoreState::Active {
            branch_id: "branch-alpha".to_string(),
            pid: active_pid_before,
            updated_at_ms: 2222,
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )
    .unwrap();
    let active_state_bytes_before = fs::read(store.join("active_branch.json")).unwrap();
    let term_before_active_recover = harness.terminate_count();
    let err_active_recover = execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap_err();
    assert!(
        err_active_recover
            .to_string()
            .contains("not in switching state; no recovery needed"),
        "expected 'not in switching state; no recovery needed' error, got: {err_active_recover}"
    );
    assert_eq!(
        harness.terminate_count(),
        term_before_active_recover,
        "--recover on an active store MUST NOT terminate the running app!"
    );
    assert_eq!(
        fs::read(store.join("active_branch.json")).unwrap(),
        active_state_bytes_before,
        "--recover on an active store must not modify active_branch.json"
    );
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"alpha-secret-42"
    );

    // 7c. REQUIRED #1 (`--recover` store root marker validation):
    //     (a) Missing `.xcloom-branch-store.json` MUST fail closed with ZERO container/app mutation.
    //     (b) Mismatched `(bundle_id / udid)` in `.xcloom-branch-store.json` MUST fail closed with ZERO mutation.
    //     (c) Holding per-app flock MUST also block `--recover` immediately.
    write_branch_store_state(
        &store.join("active_branch.json"),
        &BranchStoreState::Switching {
            from_branch: Some("branch-alpha".to_string()),
            to_branch: "branch-beta".to_string(),
            started_at_ms: 3333,
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )
    .unwrap();
    fs::write(container.join("Documents/alpha.txt"), b"probex-untouched").unwrap();

    // (a) Missing root marker -> refused, container & app untouched.
    let marker_backup = fs::read(store.join(STORE_MARKER_FILENAME)).unwrap();
    fs::remove_file(store.join(STORE_MARKER_FILENAME)).unwrap();
    let term_before_missing = harness.terminate_count();
    let err_missing_marker = execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap_err();
    assert!(
        format!("{err_missing_marker:#}").contains(STORE_MARKER_FILENAME),
        "expected missing store root marker error for --recover, got: {err_missing_marker:#}"
    );
    assert_eq!(harness.terminate_count(), term_before_missing);
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"probex-untouched",
        "--recover mutated container despite missing store root marker!"
    );

    // (b) Mismatched bundle_id in root marker -> refused, container & app untouched.
    write_store_root_marker(&store, udid, "dev.xcloom.other.app").unwrap();
    let term_before_mismatch = harness.terminate_count();
    let err_mismatch_marker =
        execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap_err();
    assert!(
        format!("{err_mismatch_marker:#}").contains("dev.xcloom.other.app"),
        "expected mismatched bundle_id error for --recover, got: {err_mismatch_marker:#}"
    );
    assert_eq!(harness.terminate_count(), term_before_mismatch);
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"probex-untouched",
        "--recover mutated container despite mismatched store root marker!"
    );

    // (c) Mismatched udid in root marker -> refused, container & app untouched.
    fs::remove_file(store.join(STORE_MARKER_FILENAME)).unwrap();
    write_store_root_marker(&store, "11111111-2222-3333-4444-555555555555", bundle_id).unwrap();
    let term_before_udid_mismatch = harness.terminate_count();
    let err_udid_mismatch = execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap_err();
    assert!(
        format!("{err_udid_mismatch:#}").contains("11111111-2222-3333-4444-555555555555"),
        "expected mismatched udid error for --recover, got: {err_udid_mismatch:#}"
    );
    assert_eq!(harness.terminate_count(), term_before_udid_mismatch);
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"probex-untouched"
    );

    // Restore valid marker and verify `--recover` respects per-app flock contention.
    fs::write(store.join(STORE_MARKER_FILENAME), &marker_backup).unwrap();
    {
        let _held_lock = BranchSimProcessLock::try_acquire(&lock_dir, udid, bundle_id).unwrap();
        let err_rec_lock = execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap_err();
        assert!(
            err_rec_lock.to_string().contains("already in progress"),
            "expected flock contention error for --recover, got: {err_rec_lock}"
        );
        assert_eq!(
            fs::read(container.join("Documents/alpha.txt")).unwrap(),
            b"probex-untouched"
        );
    }
    // Complete recovery cleanly back to active alpha before check #8.
    let rec_clean = execute_switch_sim_with_ops(&recover_req, None, &harness).unwrap();
    assert_eq!(rec_clean["recovered"], true);
    assert_eq!(
        fs::read(container.join("Documents/alpha.txt")).unwrap(),
        b"alpha-secret-42"
    );

    // 8. Unknown App Group inspection must NEVER silently report empty known groups.
    *harness.app_groups.lock().unwrap() = AppGroupsInspection::Unknown {
        reason: "codesign failed and Mach-O missing".to_string(),
    };
    let r_unknown = execute_switch_sim_with_ops(&make_req("branch-alpha"), None, &harness).unwrap();
    assert_eq!(
        r_unknown["shared_not_isolated"]["app_groups_status"],
        "unknown"
    );
    assert!(r_unknown["shared_not_isolated"]["app_groups"].is_null());
    assert!(r_unknown["shared_not_isolated"]["app_groups_reason"]
        .as_str()
        .unwrap_or("")
        .contains("codesign failed"));
    assert!(
        r_unknown["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap_or("")
            .contains("app_groups_status='unknown'")),
        "expected unknown app_groups warning, got: {:?}",
        r_unknown["warnings"]
    );
}

#[test]
fn clean_store_enforces_strict_markers_switching_guard_active_guard_and_preserves_unrecognized() {
    assert!(Cli::try_parse_from([
        "xcloom",
        "branches",
        "clean-store",
        "--store",
        "/tmp/example-store",
        "--branch",
        "branch-alpha",
        "--dry-run",
        "--json",
    ])
    .is_ok());

    let td = TempDir::new().unwrap();
    let lock_dir = td.path().join("locks");
    let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let bundle_id = "dev.xcloom.clean.test";

    // REQUIRED #1(a): User project dir containing `runtime/`, `src/main.rs`, `README.md` with
    // NO `.xcloom-branch-store.json` marker MUST be refused and completely untouched!
    let user_project = td.path().join("user-project");
    fs::create_dir_all(user_project.join("runtime")).unwrap();
    fs::create_dir_all(user_project.join("src")).unwrap();
    fs::write(user_project.join("runtime/engine.rs"), b"fn main() {}").unwrap();
    fs::write(user_project.join("src/main.rs"), b"fn main() {}").unwrap();
    fs::write(user_project.join("README.md"), b"# Project\n").unwrap();
    let err_proj = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(user_project.clone()),
            udid: None,
            bundle_id: None,
            branch: None,
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap_err();
    assert!(
        err_proj.to_string().contains(STORE_MARKER_FILENAME),
        "expected missing store marker refusal, got: {err_proj}"
    );
    assert!(user_project.join("runtime/engine.rs").is_file());
    assert!(user_project.join("src/main.rs").is_file());
    assert!(user_project.join("README.md").is_file());

    // Build a valid schema-marked store.
    let store = td.path().join("sim-store");
    fs::create_dir_all(store.join("seed/Documents")).unwrap();
    fs::create_dir_all(store.join("branches/branch-alpha/Documents")).unwrap();
    fs::create_dir_all(store.join("branches/branch-beta/Documents")).unwrap();
    write_store_root_marker(&store, udid, bundle_id).unwrap();
    write_snapshot_marker(&store.join("seed"), "seed", None, udid, bundle_id).unwrap();
    write_snapshot_marker(
        &store.join("branches/branch-alpha"),
        "branch",
        Some("branch-alpha"),
        udid,
        bundle_id,
    )
    .unwrap();
    write_snapshot_marker(
        &store.join("branches/branch-beta"),
        "branch",
        Some("branch-beta"),
        udid,
        bundle_id,
    )
    .unwrap();
    fs::write(store.join("seed/Documents/base.txt"), b"seed").unwrap();
    fs::write(
        store.join("branches/branch-alpha/Documents/a.txt"),
        b"alpha-123456",
    )
    .unwrap();
    fs::write(
        store.join("branches/branch-beta/Documents/b.txt"),
        b"beta-99999999",
    )
    .unwrap();

    // REQUIRED #2 + Mutation Guard B: While `active_branch.json` is `switching`, BOTH
    // `--branch` AND whole-store `clean-store` (CLI + MCP) MUST fail and delete NOTHING!
    write_branch_store_state(
        &store.join("active_branch.json"),
        &BranchStoreState::Switching {
            from_branch: Some("branch-alpha".to_string()),
            to_branch: "branch-beta".to_string(),
            started_at_ms: 42,
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )
    .unwrap();

    let err_sw_branch = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: Some("branch-alpha".to_string()),
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap_err();
    assert!(
        err_sw_branch.to_string().contains("switching"),
        "expected switching refusal for --branch, got: {err_sw_branch}"
    );
    assert!(store
        .join("branches/branch-alpha/Documents/a.txt")
        .is_file());

    let err_sw_whole = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: None,
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap_err();
    assert!(
        err_sw_whole.to_string().contains("switching"),
        "expected switching refusal for whole-store clean-store, got: {err_sw_whole}"
    );
    assert!(store
        .join("branches/branch-alpha/Documents/a.txt")
        .is_file());

    let err_sw_mcp = run_mcp_branch(&json!({
        "action": "clean_store",
        "store": store,
    }))
    .unwrap_err();
    assert!(
        err_sw_mcp.to_string().contains("switching"),
        "expected switching refusal via MCP clean_store, got: {err_sw_mcp}"
    );

    // Switch state to Active(branch-alpha): deleting active branch via --branch MUST fail.
    write_branch_store_state(
        &store.join("active_branch.json"),
        &BranchStoreState::Active {
            branch_id: "branch-alpha".to_string(),
            pid: 123,
            updated_at_ms: 1,
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )
    .unwrap();
    let err_active = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: Some("branch-alpha".to_string()),
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap_err();
    assert!(
        err_active.to_string().contains("currently active branch"),
        "expected active branch refusal, got: {err_active}"
    );
    assert!(store
        .join("branches/branch-alpha/Documents/a.txt")
        .is_file());

    // Dry-run single inactive branch reports exact files/bytes and deletes nothing.
    let dry_beta: Value = serde_json::from_str(
        &run_mcp_branch(&json!({
            "action": "clean_store",
            "store": store,
            "branch": "branch-beta",
            "dry_run": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(dry_beta["ok"], true);
    assert_eq!(dry_beta["dry_run"], true);
    assert!(dry_beta["files_to_remove"].as_u64().unwrap() >= 2);
    assert_eq!(dry_beta["removed_files"], 0);
    assert!(store.join("branches/branch-beta/Documents/b.txt").is_file());

    // Real single-branch cleanup removes only branch-beta.
    let clean_beta = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: Some("branch-beta".to_string()),
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap();
    assert!(clean_beta["removed_files"].as_u64().unwrap() >= 2);
    assert!(!store.join("branches/branch-beta").exists());
    assert!(store
        .join("branches/branch-alpha/Documents/a.txt")
        .is_file());

    // REQUIRED #1(b): An unmarked `runtime/` directory placed INSIDE a valid store MUST remain
    // untouched after whole-store `clean-store`, be listed in `skipped_unrecognized`, and keep
    // the store root directory intact!
    fs::create_dir_all(store.join("runtime")).unwrap();
    fs::write(store.join("runtime/user-keep.rs"), b"do-not-delete").unwrap();
    let clean_partial = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: None,
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap();
    assert_eq!(clean_partial["ok"], true);
    assert!(
        store.join("runtime/user-keep.rs").is_file(),
        "unmarked runtime/ inside valid store was deleted!"
    );
    assert!(
        store.join("active_branch.json").is_file(),
        "active_branch.json must be preserved when skipped_unrecognized is non-empty!"
    );
    assert!(
        store.is_dir(),
        "store root must stay when skipped_unrecognized is non-empty"
    );
    assert!(
        store.join("seed").is_dir(),
        "the seed is the only baseline copy while branch-alpha is active"
    );
    assert!(!store.join("branches/branch-alpha").exists());
    let skipped = clean_partial["skipped_unrecognized"].as_array().unwrap();
    assert!(
        skipped
            .iter()
            .any(|p| p.as_str().unwrap_or("").ends_with("/runtime")),
        "expected unmarked runtime/ in skipped_unrecognized, got: {skipped:?}"
    );

    // Forged store root marker for a DIFFERENT bundle_id MUST preserve active_branch.json
    // belonging to the real bundle_id and list active_branch.json in skipped_unrecognized!
    fs::remove_dir_all(store.join("runtime")).unwrap();
    fs::remove_file(store.join(STORE_MARKER_FILENAME)).unwrap();
    write_store_root_marker(&store, udid, "dev.xcloom.forged.other").unwrap();
    let clean_forged = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: None,
            dry_run: false,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap();
    assert_eq!(clean_forged["ok"], true);
    assert!(
        store.join("active_branch.json").is_file(),
        "active_branch.json belonging to another bundle was deleted under forged store marker!"
    );
    assert!(
        clean_forged["skipped_unrecognized"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap_or("").ends_with("/active_branch.json")),
        "expected mismatched active_branch.json in skipped_unrecognized, got: {:?}",
        clean_forged["skipped_unrecognized"]
    );

    // Restore real store root marker; with --discard-baseline whole-store cleanup removes the
    // store root, seed included.
    fs::remove_file(store.join(STORE_MARKER_FILENAME)).unwrap();
    write_store_root_marker(&store, udid, bundle_id).unwrap();
    let clean_final = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(store.clone()),
            udid: None,
            bundle_id: None,
            branch: None,
            dry_run: false,
            discard_baseline: true,
        },
        &lock_dir,
    )
    .unwrap();
    assert_eq!(clean_final["ok"], true);
    assert!(clean_final["skipped_unrecognized"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!store.exists());

    // Refuses '/' root path.
    let err_root = execute_clean_store_with_lock_dir(
        &CleanStoreRequest {
            store: Some(PathBuf::from("/")),
            udid: None,
            bundle_id: None,
            branch: None,
            dry_run: true,
            discard_baseline: false,
        },
        &lock_dir,
    )
    .unwrap_err();
    assert!(err_root.to_string().contains("filesystem root"));
}

#[test]
fn branch_pack_help_states_dylib_is_required() {
    use clap::CommandFactory;
    let mut cmd = crate::Cli::command();
    let branch_cmd = cmd
        .find_subcommand_mut("branch")
        .expect("branch subcommand");
    let pack_cmd = branch_cmd
        .find_subcommand_mut("pack")
        .expect("branch pack subcommand");
    let help = pack_cmd.render_long_help().to_string();
    assert!(
        help.contains("required branch `.dylib`"),
        "branch pack --help must truthfully state .dylib is required: {help}"
    );
    assert!(
        !help.contains("optional `annotations.json` / `.dylib`"),
        "branch pack --help must not claim .dylib is optional: {help}"
    );
}

#[test]
fn branch_pack_confines_paths_rejects_symlinks_and_parses_documented_manifest() {
    let td = TempDir::new().unwrap();
    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);
    let key = XcbrKey::from_bytes([0x42u8; 32]);

    let write_manifest = |dir: &Path, extra: &str| {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("manifest.json"),
            format!(
                r#"{{
  "branch_name": "feat-demo",
  "base_commit": "0123456789abcdef",
  "head_commit": "fedcba9876543210",
  "switch_gear": {{"gear": "in_process_dylib"}},
  "before_after_preview_hashes": {{
    "before_sha256": "{sha_a}",
    "after_sha256": "{sha_b}"
  }}{extra}
}}"#
            ),
        )
        .unwrap();
    };

    // 1. Exact documented `manifest.json` snippet (`{"gear": "in_process_dylib"}` + 64-hex hashes)
    //    with a regular `branch.dylib` packs cleanly.
    let ok_dir = td.path().join("ok_pkg");
    write_manifest(&ok_dir, "");
    fs::write(ok_dir.join("branch.dylib"), b"fake-dylib-bytes").unwrap();
    let out_bundle = td.path().join("ok.xcbr");
    let packed = execute_pack(&ok_dir, &out_bundle, &key, 1, None).unwrap();
    assert_eq!(packed["ok"], true);

    // Both gear shapes deserialize; the removed `module_shadow` gear parses as the cold gear.
    for gear_json in [
        r#"{"gear": "module_shadow", "changed_types": ["HeroView"]}"#,
        r#"{"gear": "incremental_ota", "reasons": ["Info.plist modified"]}"#,
    ] {
        let g: xcloom_branches::SwitchGear = serde_json::from_str(gear_json).unwrap();
        let _ = g;
    }

    // 2. Absolute `dylib_path: "/etc/hosts"` is rejected.
    let abs_dir = td.path().join("abs_pkg");
    write_manifest(&abs_dir, r#", "dylib_path": "/etc/hosts""#);
    let err_abs = execute_pack(&abs_dir, &td.path().join("abs.xcbr"), &key, 1, None).unwrap_err();
    assert!(
        format!("{err_abs:#}").contains("strictly relative"),
        "{err_abs:#}"
    );

    // 3. Traversal `dylib_path: "../escape.dylib"` is rejected.
    fs::write(td.path().join("escape.dylib"), b"outside").unwrap();
    let trav_dir = td.path().join("trav_pkg");
    write_manifest(&trav_dir, r#", "dylib_path": "../escape.dylib""#);
    let err_trav =
        execute_pack(&trav_dir, &td.path().join("trav.xcbr"), &key, 1, None).unwrap_err();
    assert!(
        format!("{err_trav:#}").contains("strictly relative"),
        "{err_trav:#}"
    );

    // 4. Non-string `"dylib_path": 123` fails closed instead of falling back to `branch.dylib`.
    let nonstr_dir = td.path().join("nonstr_pkg");
    write_manifest(&nonstr_dir, r#", "dylib_path": 123"#);
    fs::write(nonstr_dir.join("branch.dylib"), b"should-not-fallback").unwrap();
    let err_nonstr =
        execute_pack(&nonstr_dir, &td.path().join("nonstr.xcbr"), &key, 1, None).unwrap_err();
    assert!(
        format!("{err_nonstr:#}").contains("must be a string"),
        "{err_nonstr:#}"
    );

    // 5. Symlinked `branch.dylib` and symlinked `annotations.json` fail closed.
    let outside_secret = td.path().join("outside_file");
    fs::write(&outside_secret, b"outside-data").unwrap();
    let sym_dylib_dir = td.path().join("sym_dylib_pkg");
    write_manifest(&sym_dylib_dir, "");
    std::os::unix::fs::symlink(&outside_secret, sym_dylib_dir.join("branch.dylib")).unwrap();
    let err_sym_d =
        execute_pack(&sym_dylib_dir, &td.path().join("sym_d.xcbr"), &key, 1, None).unwrap_err();
    assert!(
        format!("{err_sym_d:#}").contains("symlink"),
        "{err_sym_d:#}"
    );

    let sym_ann_dir = td.path().join("sym_ann_pkg");
    write_manifest(&sym_ann_dir, "");
    fs::write(sym_ann_dir.join("branch.dylib"), b"ok-dylib").unwrap();
    std::os::unix::fs::symlink(&outside_secret, sym_ann_dir.join("annotations.json")).unwrap();
    let err_sym_a =
        execute_pack(&sym_ann_dir, &td.path().join("sym_a.xcbr"), &key, 1, None).unwrap_err();
    assert!(
        format!("{err_sym_a:#}").contains("symlink"),
        "{err_sym_a:#}"
    );
}

fn switch_sim_test_req(
    store: &Path,
    runtime: &Path,
    branch: &str,
    patch: Option<PathBuf>,
) -> SwitchSimRequest {
    SwitchSimRequest {
        udid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".to_string(),
        bundle_id: "dev.xcloom.unit.code".to_string(),
        branch: branch.to_string(),
        store: Some(store.to_path_buf()),
        runtime_dylib: Some(runtime.to_path_buf()),
        patch_dylib: patch,
        backend_url: None,
        api_rewrite_hosts: Vec::new(),
        preserve_state: true,
        timeout_secs: 5,
        recover: false,
    }
}

fn switch_sim_test_container(td: &Path) -> PathBuf {
    let container = td.join("container");
    for sub in ["Documents", "Library/Preferences", "tmp"] {
        fs::create_dir_all(container.join(sub)).unwrap();
    }
    container
}

#[test]
fn regression_b14_switch_sim_reports_baseline_code_without_patch() {
    let td = TempDir::new().unwrap();
    let container = switch_sim_test_container(td.path());
    let runtime = td.path().join("libXCLoomBranchRuntime.dylib");
    let harness = InProcessSwitchHarness::new(container, runtime.clone(), td.path().join("locks"));
    let store = td.path().join("store");
    let r = execute_switch_sim_with_ops(
        &switch_sim_test_req(&store, &runtime, "data-only", None),
        None,
        &harness,
    )
    .unwrap();
    assert_eq!(r["code_source"], "baseline", "{r}");

    let patch = td.path().join("patch.dylib");
    fs::write(&patch, b"\0XCLOOM_PATCH_BRANCH_ID=with-code\0").unwrap();
    let r = execute_switch_sim_with_ops(
        &switch_sim_test_req(&store, &runtime, "with-code", Some(patch)),
        None,
        &harness,
    )
    .unwrap();
    assert_eq!(r["code_source"], "patch_dylib", "{r}");
}

#[test]
fn regression_b9_switch_sim_patch_rebinding_zero_symbols_fails_and_rolls_back() {
    let td = TempDir::new().unwrap();
    let container = switch_sim_test_container(td.path());
    fs::write(container.join("Documents/seed.txt"), b"seed").unwrap();
    let runtime = td.path().join("libXCLoomBranchRuntime.dylib");
    let harness =
        InProcessSwitchHarness::new(container.clone(), runtime.clone(), td.path().join("locks"));
    harness.patch_applied_symbols.store(0, Ordering::SeqCst);
    let patch = td.path().join("patch.dylib");
    fs::write(&patch, b"\0XCLOOM_PATCH_BRANCH_ID=empty-patch\0").unwrap();
    let store = td.path().join("store");
    let err = execute_switch_sim_with_ops(
        &switch_sim_test_req(&store, &runtime, "empty-patch", Some(patch)),
        None,
        &harness,
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("rebound 0 Swift"), "{msg}");
    assert!(msg.contains("rolled back"), "{msg}");
    assert_eq!(
        fs::read(container.join("Documents/seed.txt")).unwrap(),
        b"seed"
    );
}

#[test]
fn regression_b13_clean_store_keeps_seed_while_a_branch_is_active() {
    let td = TempDir::new().unwrap();
    let container = switch_sim_test_container(td.path());
    let runtime = td.path().join("libXCLoomBranchRuntime.dylib");
    let lock_dir = td.path().join("locks");
    let harness = InProcessSwitchHarness::new(container, runtime.clone(), lock_dir.clone());
    let store = td.path().join("store");
    execute_switch_sim_with_ops(
        &switch_sim_test_req(&store, &runtime, "feature-a", None),
        None,
        &harness,
    )
    .unwrap();
    assert!(store.join("seed").is_dir());

    let req = CleanStoreRequest {
        store: Some(store.clone()),
        ..Default::default()
    };
    let report = execute_clean_store_with_lock_dir(&req, &lock_dir).unwrap();
    assert_eq!(report["kept_active_seed"], true, "{report}");
    assert!(
        store.join("seed").is_dir(),
        "the only baseline copy must survive"
    );
    assert!(store.join("active_branch.json").is_file());
    let warns = report["warnings"].to_string();
    assert!(warns.contains("kept seed baseline"), "{warns}");
}

#[test]
fn typed_requests_deserialize_from_mcp_arguments() {
    let sim: SwitchSimRequest = serde_json::from_value(json!({
        "action": "switch_sim", "udid": "U", "bundle_id": "b", "branch_id": "x", "backend_url": ""
    }))
    .unwrap();
    let sim = sim.normalized();
    assert_eq!(sim.branch, "x");
    assert!(sim.preserve_state);
    assert_eq!(sim.timeout_secs, 15);
    assert_eq!(sim.backend_url, None);

    let clean: CleanStoreRequest =
        serde_json::from_value(json!({"action": "clean_store", "udid": "", "dry_run": true}))
            .unwrap();
    let clean = clean.normalized();
    assert_eq!(clean.udid, None);
    assert!(clean.dry_run);

    let classify: ClassifyRequest =
        serde_json::from_value(json!({"action": "classify", "base": "a", "target": "b"})).unwrap();
    assert_eq!(classify.base, PathBuf::from("a"));

    let dev: SwitchDeviceRequest = serde_json::from_value(json!({
        "action": "switch_device", "room_id": "rm_1", "branch": "feat", "gear": "incremental_ota"
    }))
    .unwrap();
    assert_eq!(dev.gear, Some(GearChoice::IncrementalOta));
    assert_eq!(dev.ack_timeout_secs, 30);
}

#[test]
fn switch_sim_threads_api_rewrite_hosts_and_erase_opaque_supports_source_tags() {
    let td = TempDir::new().unwrap();
    let container = switch_sim_test_container(td.path());
    let runtime = td.path().join("libXCLoomBranchRuntime.dylib");
    let harness = InProcessSwitchHarness::new(container, runtime.clone(), td.path().join("locks"));
    let store = td.path().join("store");

    // 1. `--api-rewrite-hosts` without `--backend-url` fails closed.
    let mut missing_backend = switch_sim_test_req(&store, &runtime, "feat-api", None);
    missing_backend.api_rewrite_hosts = vec!["api.example.com".to_string()];
    let err = execute_switch_sim_with_ops(&missing_backend, None, &harness).unwrap_err();
    assert!(format!("{err:#}").contains("--backend-url"), "{err:#}");

    // 2. With `--backend-url`, normalized rewrite hosts are forwarded to launch_and_wait_ready and reported.
    let mut with_hosts = switch_sim_test_req(&store, &runtime, "feat-api", None);
    with_hosts.backend_url = Some("https://pr-42.preview.example.com".to_string());
    with_hosts.api_rewrite_hosts = vec!["API.Example.com, *.svc.example.com".to_string()];
    let report = execute_switch_sim_with_ops(&with_hosts, None, &harness).unwrap();
    assert_eq!(
        report["api_rewrite_hosts"],
        json!(["api.example.com", "*.svc.example.com"])
    );
    assert_eq!(
        report["runtime_evidence"]["api_rewrite_hosts"],
        json!(["api.example.com", "*.svc.example.com"])
    );

    // 3. `branch erase-opaque --source-tags` wires `stage_swift_with_dev_source_tags`.
    let src_swift = td.path().join("CheckoutView.swift");
    let out_swift = td.path().join("staged/CheckoutView.swift");
    fs::write(
        &src_swift,
        "import SwiftUI\nstruct CheckoutView: View {\n    var body: some View {\n        Text(\"Pay\")\n    }\n}\n",
    )
    .unwrap();
    let tagged = execute_erase_opaque(&src_swift, Some(&out_swift), true).unwrap();
    assert_eq!(tagged["ok"], true);
    assert_eq!(tagged["source_tags"], true);
    assert_eq!(tagged["rewritten_count"], 1);
    assert_eq!(tagged["tagged_sites"][0]["view_type"], "CheckoutView");
    assert_eq!(tagged["tagged_sites"][0]["file_id"], "CheckoutView.swift");
    let staged_src = fs::read_to_string(&out_swift).unwrap();
    assert!(staged_src.contains("_xcloomSourceTagOverlay"));
    assert!(staged_src.contains("xcloom.src:"));
    // Original source file must never be mutated.
    assert!(!fs::read_to_string(&src_swift)
        .unwrap()
        .contains("XCLoomSourceTag"));
}
