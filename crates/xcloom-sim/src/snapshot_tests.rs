use super::*;
use anyhow::bail;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn write_bytes(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, bytes).unwrap();
}

fn build_realistic_app_container(base: &Path) -> (PathBuf, PathBuf) {
    let container = base.join("container");
    let keychain = base.join("Keychains");
    fs::create_dir_all(&container).unwrap();
    fs::create_dir_all(&keychain).unwrap();

    write_bytes(&container, "Documents/notes.txt", b"logged-in-user=alice\n");
    write_bytes(
        &container,
        "Documents/sub/avatar.bin",
        &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A],
    );
    write_bytes(
        &container,
        "Library/Preferences/com.example.app.plist",
        b"<?xml version=\"1.0\"?><plist><dict><key>onboarded</key><true/></dict></plist>",
    );
    write_bytes(
        &container,
        "Library/Application Support/state.sqlite",
        b"SQLite format 3\0snapshot-state-payload-v1",
    );
    write_bytes(&container, "tmp/scratch.tmp", b"volatile-ephemeral-scratch");

    write_bytes(
        &keychain,
        "keychain-2-debug.db",
        b"SQLite format 3\0kc-main-v1",
    );
    write_bytes(&keychain, "keychain-2-debug.db-wal", b"kc-wal-frame-1");
    write_bytes(&keychain, "keychain-2-debug.db-shm", b"kc-shm-page-1");

    (container, keychain)
}

#[test]
fn validates_snapshot_names_strictly() {
    for ok in [
        "logged-in",
        "seed_v1.2",
        "A",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        assert!(
            validate_snapshot_name(ok).is_ok(),
            "expected valid snapshot name '{ok}'"
        );
    }

    let too_long = "a".repeat(MAX_SNAPSHOT_NAME_LEN + 1);
    for bad in [
        "",
        ".",
        "..",
        ".hidden",
        "foo..bar",
        "a/b",
        r"a\b",
        "has space",
        "tab\there",
        "newline\nname",
        "nul\0byte",
        "ctrl\x07bell",
        "emoji🔥",
        "colon:bad",
        too_long.as_str(),
    ] {
        assert!(
            validate_snapshot_name(bad).is_err(),
            "expected invalid snapshot name '{bad:?}'"
        );
    }
}

#[test]
fn derives_keychain_dir_from_validated_coresimulator_container() {
    let device_data = PathBuf::from(
        "/tmp/sim-fixture/CoreSimulator/Devices/11111111-2222-3333-4444-555555555555/data",
    );
    let container =
        device_data.join("Containers/Data/Application/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
    let expected_kc = device_data.join("Library").join("Keychains");
    assert_eq!(
        sim_keychain_dir_from_container(&container),
        Some(expected_kc)
    );
    assert_eq!(
        sim_keychain_dir_from_container(Path::new("/tmp/not-coresim/app")),
        None
    );
}

#[test]
fn full_round_trip_save_mutate_restore_preserves_bytes_excludes_tmp_and_restores_keychain() {
    let td = TempDir::new().unwrap();
    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, keychain) = build_realistic_app_container(td.path());

    let meta = save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "logged-in-v1".to_string(),
            bundle_id: "com.example.app".to_string(),
            container_path: container.clone(),
            source_udid: Some("11111111-2222-3333-4444-555555555555".to_string()),
            keychain_dir: Some(keychain.clone()),
            include_keychain: true,
            include_tmp: false,
            overwrite: false,
            note: Some("Signed-in onboarding complete".to_string()),
            created_at_unix: Some(1_700_000_100),
        },
    )
    .unwrap();

    assert_eq!(meta.name, "logged-in-v1");
    assert_eq!(meta.bundle_id, "com.example.app");
    assert!(meta.includes_keychain);
    // 4 container files (tmp/scratch.tmp excluded) + 3 keychain files = 7
    assert_eq!(meta.file_count, 7);
    assert!(meta.container_bytes > 0);
    assert_eq!(meta.digest_sha256.len(), 64);
    assert!(!store.data_dir("logged-in-v1").unwrap().join("tmp").exists());
    assert!(store.manifest_path("logged-in-v1").unwrap().is_file());

    #[cfg(target_os = "macos")]
    assert!(
        meta.clonefile_used,
        "expected APFS clonefile(2) to succeed on macOS tempdir"
    );

    // Mutate, add stray files, and delete data in live container + keychain.
    fs::remove_file(container.join("Documents/notes.txt")).unwrap();
    write_bytes(
        &container,
        "Library/Application Support/state.sqlite",
        b"CORRUPTED-MUTATED-STATE",
    );
    write_bytes(&container, "Documents/stray.txt", b"should-vanish");
    write_bytes(&keychain, "keychain-2-debug.db", b"MUTATED-KEYCHAIN");
    fs::remove_file(keychain.join("keychain-2-debug.db-wal")).unwrap();

    // Restore snapshot.
    let report = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "logged-in-v1".to_string(),
            container_path: container.clone(),
            expected_bundle_id: Some("com.example.app".to_string()),
            keychain_dir: Some(keychain.clone()),
            restore_keychain: true,
        },
    )
    .unwrap();

    assert_eq!(report.name, "logged-in-v1");
    assert_eq!(report.bundle_id, "com.example.app");
    assert_eq!(report.restored_files, 7);
    assert_eq!(report.digest_sha256, meta.digest_sha256);
    assert!(report.restored_keychain);

    #[cfg(target_os = "macos")]
    assert!(
        report.clonefile_used,
        "expected APFS clonefile(2) to succeed on restore on macOS tempdir"
    );

    // Verify exact byte-for-byte restoration of container and keychain, with stray and tmp gone.
    assert_eq!(
        fs::read(container.join("Documents/notes.txt")).unwrap(),
        b"logged-in-user=alice\n"
    );
    assert_eq!(
        fs::read(container.join("Documents/sub/avatar.bin")).unwrap(),
        &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A]
    );
    assert_eq!(
        fs::read(container.join("Library/Preferences/com.example.app.plist")).unwrap(),
        b"<?xml version=\"1.0\"?><plist><dict><key>onboarded</key><true/></dict></plist>"
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/state.sqlite")).unwrap(),
        b"SQLite format 3\0snapshot-state-payload-v1"
    );
    assert!(!container.join("Documents/stray.txt").exists());
    assert!(
        container.join("tmp").is_dir(),
        "restored container must recreate empty tmp/ for NSTemporaryDirectory"
    );
    assert_eq!(
        fs::read_dir(container.join("tmp")).unwrap().count(),
        0,
        "recreated tmp/ must be empty"
    );
    assert!(!container.join("tmp/scratch.tmp").exists());

    assert_eq!(
        fs::read(keychain.join("keychain-2-debug.db")).unwrap(),
        b"SQLite format 3\0kc-main-v1"
    );
    assert_eq!(
        fs::read(keychain.join("keychain-2-debug.db-wal")).unwrap(),
        b"kc-wal-frame-1"
    );
    assert_eq!(
        fs::read(keychain.join("keychain-2-debug.db-shm")).unwrap(),
        b"kc-shm-page-1"
    );
}

#[test]
fn lists_newest_first_filters_by_bundle_id_renders_table_and_deletes() {
    let td = TempDir::new().unwrap();
    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, _) = build_realistic_app_container(td.path());

    assert!(list_app_snapshots(&store, None).unwrap().is_empty());
    assert_eq!(
        render_snapshot_list_table(&[]),
        "No simulator app snapshots found.\n"
    );

    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "older-a".to_string(),
            bundle_id: "com.example.alpha".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: Some("first".to_string()),
            created_at_unix: Some(1_700_000_001),
        },
    )
    .unwrap();

    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "newer-b".to_string(),
            bundle_id: "com.example.beta".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_050),
        },
    )
    .unwrap();

    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "newest-a".to_string(),
            bundle_id: "com.example.alpha".to_string(),
            container_path: container,
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: Some("latest".to_string()),
            created_at_unix: Some(1_700_000_099),
        },
    )
    .unwrap();

    let all = list_app_snapshots(&store, None).unwrap();
    let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["newest-a", "newer-b", "older-a"]);

    let alpha_only = list_app_snapshots(&store, Some("com.example.alpha")).unwrap();
    let alpha_names: Vec<&str> = alpha_only.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(alpha_names, vec!["newest-a", "older-a"]);

    let table = render_snapshot_list_table(&all);
    assert!(table.contains("NAME"));
    assert!(table.contains("BUNDLE_ID"));
    assert!(table.contains("newest-a"));
    assert!(table.contains("com.example.beta"));

    assert!(delete_app_snapshot(&store, "newer-b").unwrap());
    assert!(!delete_app_snapshot(&store, "newer-b").unwrap());

    let remaining = list_app_snapshots(&store, None).unwrap();
    assert_eq!(remaining.len(), 2);
}

#[test]
fn missing_snapshot_and_bundle_id_mismatch_and_tampering_fail_clearly() {
    let td = TempDir::new().unwrap();
    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, _) = build_realistic_app_container(td.path());

    let err = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "does-not-exist".to_string(),
            container_path: container.clone(),
            expected_bundle_id: None,
            keychain_dir: None,
            restore_keychain: false,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("not found"),
        "expected clear not-found error, got: {err:#}"
    );

    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "saved-ok".to_string(),
            bundle_id: "com.example.one".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_200),
        },
    )
    .unwrap();

    let mismatch_err = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "saved-ok".to_string(),
            container_path: container.clone(),
            expected_bundle_id: Some("com.example.two".to_string()),
            keychain_dir: None,
            restore_keychain: false,
        },
    )
    .unwrap_err();
    assert!(
        mismatch_err.to_string().contains("belongs to bundle"),
        "expected bundle mismatch error, got: {mismatch_err:#}"
    );

    // Tamper with stored data file -> digest mismatch refuses restore before touching live container.
    fs::write(
        store
            .data_dir("saved-ok")
            .unwrap()
            .join("Documents/notes.txt"),
        b"tampered!",
    )
    .unwrap();
    let tamper_err = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "saved-ok".to_string(),
            container_path: container,
            expected_bundle_id: Some("com.example.one".to_string()),
            keychain_dir: None,
            restore_keychain: false,
        },
    )
    .unwrap_err();
    assert!(
        tamper_err.to_string().contains("integrity verification"),
        "expected digest error, got: {tamper_err:#}"
    );
}

#[cfg(unix)]
#[test]
fn refuses_symlink_escapes_on_save_restore_and_delete() {
    use std::os::unix::fs::symlink;

    let td = TempDir::new().unwrap();
    let outside = td.path().join("outside-secret.txt");
    fs::write(&outside, b"top-secret").unwrap();
    let outside_dir = td.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("keep.txt"), b"must-not-delete").unwrap();

    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, _) = build_realistic_app_container(td.path());

    // 1. Symlink inside live container -> save refuses.
    symlink(&outside, container.join("Documents/escape.txt")).unwrap();
    let save_err = save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "evil-save".to_string(),
            bundle_id: "com.example.app".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_300),
        },
    )
    .unwrap_err();
    assert!(
        save_err.to_string().contains("symlink"),
        "expected symlink refusal on save, got: {save_err:#}"
    );
    fs::remove_file(container.join("Documents/escape.txt")).unwrap();

    // 2. Save clean snapshot, then inject symlink into stored data -> restore refuses.
    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "clean-snap".to_string(),
            bundle_id: "com.example.app".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_301),
        },
    )
    .unwrap();
    symlink(
        &outside,
        store
            .data_dir("clean-snap")
            .unwrap()
            .join("Documents/sneaky-link"),
    )
    .unwrap();
    let restore_err = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "clean-snap".to_string(),
            container_path: container,
            expected_bundle_id: None,
            keychain_dir: None,
            restore_keychain: false,
        },
    )
    .unwrap_err();
    assert!(
        restore_err.to_string().contains("symlink"),
        "expected symlink refusal on restore, got: {restore_err:#}"
    );

    // 3. Symlink at `<store_root>/<name>` -> delete refuses and never touches target dir.
    symlink(&outside_dir, store.root().join("linked-snap")).unwrap();
    let del_err = delete_app_snapshot(&store, "linked-snap").unwrap_err();
    assert!(
        del_err.to_string().contains("symlink"),
        "expected symlink refusal on delete, got: {del_err:#}"
    );
    assert!(outside_dir.join("keep.txt").is_file());
}

#[test]
fn rollback_preserves_live_container_on_swap_or_keychain_failure() {
    let td = TempDir::new().unwrap();
    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, keychain) = build_realistic_app_container(td.path());

    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "rollback-snap".to_string(),
            bundle_id: "com.example.app".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: Some(keychain.clone()),
            include_keychain: true,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_400),
        },
    )
    .unwrap();

    // Write sentinel live state that must survive any failed restore intact.
    write_bytes(&container, "Documents/notes.txt", b"LIVE-MUST-SURVIVE");
    write_bytes(&container, "Documents/live-only.txt", b"KEEP-ME");

    // Case A: Mid-swap failure rolls back live container cleanly.
    let swap_err = restore_container_snapshot_with_swap(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "rollback-snap".to_string(),
            container_path: container.clone(),
            expected_bundle_id: Some("com.example.app".to_string()),
            keychain_dir: None,
            restore_keychain: false,
        },
        |_staging, _live| bail!("injected atomic swap failure"),
    )
    .unwrap_err();
    assert!(
        swap_err.to_string().contains("rolled back"),
        "expected rollback context, got: {swap_err:#}"
    );
    assert_eq!(
        fs::read(container.join("Documents/notes.txt")).unwrap(),
        b"LIVE-MUST-SURVIVE"
    );
    assert_eq!(
        fs::read(container.join("Documents/live-only.txt")).unwrap(),
        b"KEEP-ME"
    );

    // Case B: Keychain restore failure (directory obstacle at keychain-2-debug.db) rolls back
    // the already-swapped live container cleanly too.
    let broken_kc = td.path().join("broken-kc");
    fs::create_dir_all(broken_kc.join("keychain-2-debug.db")).unwrap();
    let kc_err = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "rollback-snap".to_string(),
            container_path: container.clone(),
            expected_bundle_id: Some("com.example.app".to_string()),
            keychain_dir: Some(broken_kc),
            restore_keychain: true,
        },
    )
    .unwrap_err();
    assert!(
        kc_err.to_string().contains("rolled back"),
        "expected container rollback on keychain failure, got: {kc_err:#}"
    );
    assert_eq!(
        fs::read(container.join("Documents/notes.txt")).unwrap(),
        b"LIVE-MUST-SURVIVE"
    );
    assert_eq!(
        fs::read(container.join("Documents/live-only.txt")).unwrap(),
        b"KEEP-ME"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn apfs_clonefile_succeeds_on_target_volume_or_tempdir() {
    let td = match std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from) {
        Some(base_root) if base_root.is_dir() => TempDir::new_in(base_root).unwrap(),
        _ => TempDir::new().unwrap(),
    };
    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, _) = build_realistic_app_container(td.path());

    let meta = save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "apfs-vol-check".to_string(),
            bundle_id: "com.example.apfs".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_500),
        },
    )
    .unwrap();
    assert!(
        meta.clonefile_used,
        "expected clonefile_used == true on APFS"
    );

    let report = restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "apfs-vol-check".to_string(),
            container_path: container,
            expected_bundle_id: Some("com.example.apfs".to_string()),
            keychain_dir: None,
            restore_keychain: false,
        },
    )
    .unwrap();
    assert!(
        report.clonefile_used,
        "expected clonefile_used == true on APFS restore"
    );
}

#[test]
fn restores_empty_tmp_preserves_live_mcm_metadata_skips_corrupt_manifest_and_enforces_safety() {
    let td = TempDir::new().unwrap();
    let store = SimSnapshotStore::new(td.path().join("snapshots"));
    let (container, _) = build_realistic_app_container(td.path());
    write_bytes(
        &container,
        ".com.apple.mobile_container_manager.metadata.plist",
        b"SOURCE-DEVICE-IDENTITY",
    );

    // 1. Save excludes tmp/, restore recreates empty tmp/ and preserves live container's MCM plist.
    save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "seed-state".to_string(),
            bundle_id: "com.example.app".to_string(),
            container_path: container.clone(),
            source_udid: Some("11111111-2222-3333-4444-555555555555".to_string()),
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_600),
        },
    )
    .unwrap();

    let target_container = td.path().join("target-container");
    fs::create_dir_all(target_container.join("tmp")).unwrap();
    write_bytes(
        &target_container,
        ".com.apple.mobile_container_manager.metadata.plist",
        b"LIVE-TARGET-IDENTITY",
    );
    restore_container_snapshot(
        &store,
        &RestoreContainerSnapshotOptions {
            name: "seed-state".to_string(),
            container_path: target_container.clone(),
            expected_bundle_id: Some("com.example.app".to_string()),
            keychain_dir: None,
            restore_keychain: false,
        },
    )
    .unwrap();
    assert!(target_container.join("tmp").is_dir());
    assert_eq!(
        fs::read_dir(target_container.join("tmp")).unwrap().count(),
        0
    );
    assert_eq!(
        fs::read(target_container.join(".com.apple.mobile_container_manager.metadata.plist"))
            .unwrap(),
        b"LIVE-TARGET-IDENTITY"
    );

    // 2. apply_seed_snapshot defaults restore_keychain to false.
    let seed_opts = seed_snapshot_restore_options("seed-state");
    assert_eq!(seed_opts.name, "seed-state");
    assert!(!seed_opts.restore_keychain);
    assert!(!RestoreSimSnapshotOptions::default().restore_keychain);

    // 3. Corrupt manifest in store is skipped cleanly without breaking list_app_snapshots.
    let corrupt_dir = store.root().join("corrupt-entry");
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join(SNAPSHOT_MANIFEST_FILENAME), b"{not-json").unwrap();
    let listed = list_app_snapshots(&store, None).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "seed-state");

    // 4. Keychain Shutdown guard refuses Booted/Booting/Unknown and permits Shutdown.
    let sample_devices = br#"{
      "devices": {
        "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
          {"udid": "11111111-2222-3333-4444-555555555555", "name": "iPhone A", "state": "Booted"},
          {"udid": "22222222-3333-4444-5555-666666666666", "name": "iPhone B", "state": "Shutdown"}
        ]
      }
    }"#;
    let state_a =
        parse_sim_device_state_from_json(sample_devices, "11111111-2222-3333-4444-555555555555")
            .unwrap();
    let state_b =
        parse_sim_device_state_from_json(sample_devices, "22222222-3333-4444-5555-666666666666")
            .unwrap();
    assert_eq!(state_a.as_deref(), Some("Booted"));
    assert_eq!(state_b.as_deref(), Some("Shutdown"));
    assert!(ensure_sim_shutdown_for_keychain(
        "11111111-2222-3333-4444-555555555555",
        state_a.as_deref(),
        "restore"
    )
    .is_err());
    assert!(ensure_sim_shutdown_for_keychain(
        "22222222-3333-4444-5555-666666666666",
        state_b.as_deref(),
        "restore"
    )
    .is_ok());
    assert!(
        ensure_sim_shutdown_for_keychain("33333333-4444-5555-6666-777777777777", None, "save")
            .is_err()
    );

    // 5. Terminate failure classifier ignores not-running/Shutdown and surfaces real errors.
    assert!(is_ignorable_terminate_failure(
        Some(3),
        "found nothing to terminate"
    ));
    assert!(is_ignorable_terminate_failure(
        Some(149),
        "Invalid device state: Shutdown"
    ));
    assert!(is_ignorable_terminate_failure(
        Some(1),
        "No matching processes belonging to you were found"
    ));
    assert!(!is_ignorable_terminate_failure(
        Some(1),
        "CoreSimulatorService connection interrupted"
    ));

    // 6. Leading `-` UDID and leading `-` bundle ID are rejected.
    assert!(save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "bad-udid".to_string(),
            bundle_id: "com.example.app".to_string(),
            container_path: container.clone(),
            source_udid: Some("-abcdef01".to_string()),
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_601),
        },
    )
    .is_err());
    assert!(save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "bad-bundle".to_string(),
            bundle_id: "-com.example.app".to_string(),
            container_path: container,
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: false,
            note: None,
            created_at_unix: Some(1_700_000_602),
        },
    )
    .is_err());
    assert!(save_sim_app_snapshot(
        &store,
        "booted",
        "com.example.app",
        &SaveSimSnapshotOptions {
            name: "booted-refused".to_string(),
            ..SaveSimSnapshotOptions::default()
        }
    )
    .is_err());
    assert!(restore_sim_app_snapshot(
        &store,
        "-11111111-2222-3333-4444-555555555555",
        "com.example.app",
        &RestoreSimSnapshotOptions {
            name: "seed-state".to_string(),
            restore_keychain: false,
        }
    )
    .is_err());
}

#[test]
fn cow_snapshot_store_relocates_cross_volume_uses_apfs_same_volume_and_wraps_list_json() {
    let td = TempDir::new().unwrap();
    let container = td.path().join("app-container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/state.json"), b"{\"step\":1}").unwrap();

    // 1. Same-volume resolution keeps preferred_dir and performs real APFS clonefile on macOS.
    let preferred = td.path().join("out/.cow-snapshots");
    let fallback_root = td.path().join("cache/ux-cow-snapshots");
    let same_res = resolve_cow_snapshot_store_dir(
        &preferred,
        Some(&container),
        Some(&fallback_root),
        "explore:test-same",
    );
    assert!(!same_res.relocated_for_cow);
    assert!(same_res.same_volume_as_anchor);
    assert_eq!(same_res.store_dir, preferred);
    assert!(same_res.note.is_none());

    let store = SimSnapshotStore::new(&same_res.store_dir);
    let meta = save_container_snapshot(
        &store,
        &SaveContainerSnapshotOptions {
            name: "ux_n0".to_string(),
            bundle_id: "com.example.demo".to_string(),
            container_path: container.clone(),
            source_udid: None,
            keychain_dir: None,
            include_keychain: false,
            include_tmp: false,
            overwrite: true,
            note: None,
            created_at_unix: Some(1_700_000_700),
        },
    )
    .unwrap();
    assert_eq!(meta.name, "ux_n0");
    assert!(meta.file_count >= 1);
    #[cfg(target_os = "macos")]
    assert!(
        meta.clonefile_used,
        "same-volume APFS snapshot save must report clonefile_used=true"
    );

    // 1b. Non-existent relative `--out` path resolves its real cwd `st_dev` on Unix, and
    //     missing `anchor_dev` reports `same_volume_as_anchor == false` honestly.
    #[cfg(unix)]
    {
        let cwd = std::env::current_dir().unwrap();
        let cwd_dev = filesystem_device_id_for_path(&cwd);
        let rel_dev =
            filesystem_device_id_for_path(Path::new("nonexistent-rel-out/.cow-snapshots"));
        assert!(cwd_dev.is_some());
        assert_eq!(
            rel_dev, cwd_dev,
            "non-existent relative path must resolve to cwd's filesystem device id"
        );
        assert_eq!(filesystem_device_id_for_path(Path::new("")), cwd_dev);
    }
    let no_anchor = resolve_cow_snapshot_store_dir_with_devs(
        &preferred,
        Some(1),
        None,
        Some(&fallback_root),
        Some(1),
        "explore:no-anchor",
    );
    assert!(!no_anchor.relocated_for_cow);
    assert!(
        !no_anchor.same_volume_as_anchor,
        "missing anchor_dev must not falsely report same_volume_as_anchor=true"
    );

    // 2. Cross-volume preferred dir relocates onto anchor's volume when fallback matches anchor,
    //    using distinct `ux-explore-*` / `ux-session-*` prefixes.
    let ext_preferred = Path::new("/mnt/external-disk/out/.cow-snapshots");
    let reloc = resolve_cow_snapshot_store_dir_with_devs(
        ext_preferred,
        Some(99),
        Some(1),
        Some(&fallback_root),
        Some(1),
        "explore:ext-run",
    );
    assert!(reloc.relocated_for_cow);
    assert!(reloc.same_volume_as_anchor);
    assert!(reloc.store_dir.starts_with(&fallback_root));
    assert!(reloc
        .store_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("ux-explore-")));
    assert!(reloc
        .note
        .as_deref()
        .unwrap_or("")
        .contains("relocated CoW working snapshots"));

    let sess_reloc = resolve_cow_snapshot_store_dir_with_devs(
        ext_preferred,
        Some(99),
        Some(1),
        Some(&fallback_root),
        Some(1),
        "session:/mnt/external-disk/sess",
    );
    assert!(sess_reloc
        .store_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("ux-session-")));

    // 3. When no fallback shares anchor's volume, reports cross-volume EXDEV note honestly.
    let no_match = resolve_cow_snapshot_store_dir_with_devs(
        ext_preferred,
        Some(99),
        Some(1),
        Some(&fallback_root),
        Some(77),
        "explore:no-match",
    );
    assert!(!no_match.relocated_for_cow);
    assert!(!no_match.same_volume_as_anchor);
    assert_eq!(no_match.store_dir, ext_preferred);
    assert!(no_match.note.as_deref().unwrap_or("").contains("EXDEV"));

    // 3b. Orphan sweep deletes dead-PID `ux-explore-*` dirs while preserving live explores,
    //     `ux-session-*` dirs, and symlinked entries.
    let sweep_root = td.path().join("cow-sweep");
    fs::create_dir_all(&sweep_root).unwrap();
    let dead_explore = sweep_root.join("ux-explore-dead000011112222");
    let live_explore = sweep_root.join("ux-explore-live000011112222");
    let sess_dir = sweep_root.join("ux-session-aaaa000011112222");
    write_cow_owner_pid(&dead_explore, 999_991).unwrap();
    write_cow_owner_pid(&live_explore, std::process::id()).unwrap();
    write_cow_owner_pid(&sess_dir, 999_991).unwrap();
    #[cfg(unix)]
    {
        let outside = td.path().join("outside-keep");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join(COW_OWNER_PID_FILENAME), "999991\n").unwrap();
        std::os::unix::fs::symlink(&outside, sweep_root.join("ux-explore-symlinked")).unwrap();
    }
    let swept = sweep_dead_ux_explore_cow_dirs_with(&sweep_root, |pid| pid == 999_991);
    assert_eq!(swept, 1, "only dead ux-explore-* dir should be swept");
    assert!(!dead_explore.exists());
    assert!(live_explore.is_dir());
    assert!(sess_dir.is_dir(), "ux-session-* must never be swept");
    #[cfg(unix)]
    assert!(
        td.path().join("outside-keep").is_dir(),
        "symlinked ux-explore-* target must never be deleted"
    );

    // 4. `SimSnapshotListReport` serializes structured `{ ok, store, count, snapshots }`.
    let snaps = list_app_snapshots(&store, None).unwrap();
    let report = SimSnapshotListReport::new(store.root(), snaps);
    let val = serde_json::to_value(&report).unwrap();
    assert_eq!(val["ok"], serde_json::json!(true));
    assert_eq!(val["count"], serde_json::json!(1));
    assert_eq!(
        val["store"].as_str(),
        Some(store.root().to_string_lossy().as_ref())
    );
    assert_eq!(val["snapshots"].as_array().map(Vec::len), Some(1));
    assert_eq!(val["snapshots"][0]["name"], serde_json::json!("ux_n0"));
}

#[test]
fn compute_snapshot_tree_stats_bounds_depth_and_hashes_deep_tree_on_small_stack() {
    let td = tempfile::tempdir().unwrap();
    let deep_root = td.path().join("deep");
    fs::create_dir_all(&deep_root).unwrap();

    let payload = b"snapshot-leaf-payload-across-64-levels";
    let leaf_hex = xcloom_core::sha256_reader_hex(&payload[..]).unwrap();

    // Build `MAX_SNAPSHOT_TREE_DEPTH - 1` nested subdirectories so the leaf file is hashed at
    // depth `MAX_SNAPSHOT_TREE_DEPTH - 1` (the deepest allowed level).
    let mut cur = deep_root.clone();
    let mut expected_hasher = Sha256::new();
    let mut rel_parts = Vec::new();
    for lvl in 0..(MAX_SNAPSHOT_TREE_DEPTH - 1) {
        let name = format!("d{lvl:02}");
        cur = cur.join(&name);
        fs::create_dir(&cur).unwrap();
        rel_parts.push(name);
        let norm = rel_parts.join("/");
        expected_hasher.update(b"D\0data/");
        expected_hasher.update(norm.as_bytes());
        expected_hasher.update(b"\n");
    }
    let leaf_path = cur.join("leaf.bin");
    fs::write(&leaf_path, payload).unwrap();
    rel_parts.push("leaf.bin".to_string());
    let leaf_norm = rel_parts.join("/");
    expected_hasher.update(b"F\0data/");
    expected_hasher.update(leaf_norm.as_bytes());
    expected_hasher.update(b"\0");
    expected_hasher.update(payload.len().to_string().as_bytes());
    expected_hasher.update(b"\0");
    expected_hasher.update(leaf_hex.as_bytes());
    expected_hasher.update(b"\n");
    let expected_digest = hex::encode(expected_hasher.finalize());

    // Verify both the 64-directory depth cap and matching digest on a 2 MiB stack thread
    // (confirming heap-buffered SHA-256 works cleanly across MAX_SNAPSHOT_TREE_DEPTH frames).
    let deep_for_ok = deep_root.clone();
    let stats = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || compute_snapshot_tree_stats(&deep_for_ok, None))
        .unwrap()
        .join()
        .unwrap()
        .expect("depth MAX_SNAPSHOT_TREE_DEPTH - 1 must succeed");
    assert_eq!(stats.file_count, 1);
    assert_eq!(stats.total_bytes, payload.len() as u64);
    assert_eq!(stats.digest_sha256, expected_digest);

    // One more nested directory crosses `MAX_SNAPSHOT_TREE_DEPTH` and must fail closed.
    let too_deep = cur.join("too_deep");
    fs::create_dir(&too_deep).unwrap();
    let deep_for_err = deep_root.clone();
    let err = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || compute_snapshot_tree_stats(&deep_for_err, None))
        .unwrap()
        .join()
        .unwrap()
        .err()
        .expect("depth >= MAX_SNAPSHOT_TREE_DEPTH must fail closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!(
            "nested deeper than {MAX_SNAPSHOT_TREE_DEPTH} directories"
        )),
        "expected depth-cap error, got: {msg}"
    );
}
