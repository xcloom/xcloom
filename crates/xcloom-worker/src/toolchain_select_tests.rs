use super::*;

#[test]
fn baked_toolchain_probe_hydrates_golden_image_schema_without_live_scan() {
    let td = tempfile::tempdir().unwrap();
    let probe_path = td.path().join("toolchain-probe.json");

    // Exact JSON schema the golden VM image build emits,
    // pointing to a non-existent synthetic Xcode path to prove zero `/Applications` scan or
    // `swiftc --version` subprocess occurred.
    let baked_json = json!({
        "schema_version": 1,
        "developer_dir": "/Applications/Xcode-99.9.app/Contents/Developer",
        "xcode_version": "99.9",
        "xcode_build": "99A1234z",
        "xcode_is_beta": false,
        "swift_version": "6.3.1",
        "swiftc_version_raw": "Apple Swift version 6.3.1 (swiftlang-6.3.1.0)",
        "installed_xcodes": [
            {
                "version": "99.9",
                "build": "99A1234z",
                "is_beta": false,
                "developer_dir": "/Applications/Xcode-99.9.app/Contents/Developer"
            },
            {
                "version": "99.10",
                "build": "99B5000a",
                "is_beta": true,
                "developer_dir": "/Applications/Xcode-99.10-beta.app/Contents/Developer"
            }
        ],
        "sdks": [
            {
                "canonical_name": "iphonesimulator99.9",
                "display_name": "Simulator - iOS 99.9",
                "platform": "iphonesimulator",
                "sdk_version": "99.9",
                "sdk_path": "/Applications/Xcode-99.9.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator99.9.sdk"
            }
        ],
        "probed_at": 1_795_900_000u64
    });
    fs::write(&probe_path, serde_json::to_vec_pretty(&baked_json).unwrap()).unwrap();

    // 1. Direct loader parses all golden-image fields cleanly.
    let parsed = load_baked_toolchain_probe(&probe_path).expect("valid baked probe");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.sdks.len(), 1);
    assert_eq!(parsed.sdks[0].canonical_name, "iphonesimulator99.9");
    assert_eq!(parsed.installed_xcodes.len(), 2);

    // 2. When XCLOOM_EPHEMERAL_VM=1, hydrates WorkerToolchainMetadata directly from baked JSON.
    let meta = probe_worker_toolchain_metadata_with_baked_env(
        None,
        false,
        WorkerRole::Auto,
        Some("1"),
        Some(&probe_path),
    );
    assert_eq!(
        meta.developer_dir,
        "/Applications/Xcode-99.9.app/Contents/Developer"
    );
    assert_eq!(meta.xcode_version, "99.9");
    assert_eq!(meta.xcode_build, "99A1234z");
    assert!(!meta.xcode_is_beta);
    assert_eq!(meta.swift_version, "6.3.1");
    assert_eq!(meta.installed_xcodes.len(), 2);
    assert_eq!(meta.installed_xcodes[0]["version"], json!("99.9"));
    assert_eq!(meta.installed_xcodes[0]["build"], json!("99A1234z"));
    assert_eq!(meta.installed_xcodes[0]["is_beta"], json!(false));
    assert_eq!(meta.installed_xcodes[1]["is_beta"], json!(true));

    // 3. When swift_version is omitted/empty, parses swift version from swiftc_version_raw.
    let raw_only_path = td.path().join("raw-only-probe.json");
    let raw_only = json!({
        "schema_version": 1,
        "developer_dir": "/Applications/Xcode-98.0.app/Contents/Developer",
        "xcode_version": "98.0",
        "xcode_build": "98A100",
        "xcode_is_beta": false,
        "swift_version": "",
        "swiftc_version_raw": "Apple Swift version 6.2.4 (swiftlang-6.2.4.1.2)",
        "installed_xcodes": [],
        "sdks": [],
        "probed_at": 1_795_900_001u64
    });
    fs::write(&raw_only_path, serde_json::to_vec(&raw_only).unwrap()).unwrap();
    let meta_raw = probe_worker_toolchain_metadata_with_baked_env(
        None,
        false,
        WorkerRole::CompileOnly,
        Some("1"),
        Some(&raw_only_path),
    );
    assert_eq!(meta_raw.swift_version, "6.2.4");
    assert_eq!(meta_raw.xcode_version, "98.0");
}

#[test]
fn baked_toolchain_probe_falls_back_on_non_ephemeral_missing_or_corrupt_json() {
    let td = tempfile::tempdir().unwrap();
    let valid_path = td.path().join("valid-probe.json");
    fs::write(
        &valid_path,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "developer_dir": "/Applications/Xcode-99.9.app/Contents/Developer",
            "xcode_version": "99.9",
            "xcode_build": "99A1234z",
            "xcode_is_beta": false,
            "swift_version": "6.3.1",
            "swiftc_version_raw": "Apple Swift version 6.3.1",
            "installed_xcodes": [],
            "sdks": [],
            "probed_at": 1_795_900_000u64
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. XCLOOM_EPHEMERAL_VM != 1 must NEVER hydrate from the synthetic baked probe.
    for non_ephemeral in [None, Some("0"), Some("false"), Some("")] {
        let meta = probe_worker_toolchain_metadata_with_baked_env(
            None,
            false,
            WorkerRole::Auto,
            non_ephemeral,
            Some(&valid_path),
        );
        assert_ne!(
            meta.xcode_version, "99.9",
            "non-ephemeral mode ({non_ephemeral:?}) must fall back to live probing"
        );
    }

    // 2. Missing probe file returns None and falls back cleanly.
    let missing_path = td.path().join("does-not-exist.json");
    assert!(load_baked_toolchain_probe(&missing_path).is_none());
    let meta_missing = probe_worker_toolchain_metadata_with_baked_env(
        None,
        false,
        WorkerRole::Auto,
        Some("1"),
        Some(&missing_path),
    );
    assert_ne!(meta_missing.xcode_version, "99.9");

    // 3. Corrupt JSON returns None and falls back cleanly.
    let corrupt_path = td.path().join("corrupt.json");
    fs::write(&corrupt_path, b"{ not valid json !!!").unwrap();
    assert!(load_baked_toolchain_probe(&corrupt_path).is_none());
    let meta_corrupt = probe_worker_toolchain_metadata_with_baked_env(
        None,
        false,
        WorkerRole::Auto,
        Some("1"),
        Some(&corrupt_path),
    );
    assert_ne!(meta_corrupt.xcode_version, "99.9");

    // 4. Unsupported schema_version, empty metadata, or traversal developer_dir rejected.
    let bad_schema = td.path().join("bad-schema.json");
    fs::write(
        &bad_schema,
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "developer_dir": "/Applications/Xcode-99.9.app/Contents/Developer",
            "xcode_version": "99.9",
            "swift_version": "6.3.1"
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(load_baked_toolchain_probe(&bad_schema).is_none());

    let empty_doc = td.path().join("empty-doc.json");
    fs::write(&empty_doc, br#"{"schema_version": 1}"#).unwrap();
    assert!(load_baked_toolchain_probe(&empty_doc).is_none());

    let traversal_doc = td.path().join("traversal.json");
    fs::write(
        &traversal_doc,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "developer_dir": "/Applications/Xcode.app/../../etc",
            "xcode_version": "99.9",
            "swift_version": "6.3.1"
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(load_baked_toolchain_probe(&traversal_doc).is_none());
}

#[test]
fn baked_toolchain_probe_hydrates_for_ephemeral_vm_flag_and_worker_env_when_legacy_env_unset() {
    let td = tempfile::tempdir().unwrap();
    let probe_path = td.path().join("toolchain-probe.json");
    let synthetic_dev = "/Applications/Xcode-97.5.app/Contents/Developer";
    let baked_json = json!({
        "schema_version": 1,
        "developer_dir": synthetic_dev,
        "xcode_version": "97.5",
        "xcode_build": "97E500a",
        "xcode_is_beta": false,
        "swift_version": "99.4.2",
        "swiftc_version_raw": "Apple Swift version 99.4.2 (swiftlang-99.4.2.0)",
        "installed_xcodes": [
            {
                "version": "97.5",
                "build": "97E500a",
                "is_beta": false,
                "developer_dir": synthetic_dev
            }
        ],
        "sdks": [],
        "probed_at": 1_795_900_123u64
    });
    fs::write(&probe_path, serde_json::to_vec_pretty(&baked_json).unwrap()).unwrap();

    // 1. `--ephemeral-vm` flag (`opts.ephemeral_vm == true`) hydrates even when BOTH
    //    `XCLOOM_EPHEMERAL_VM` and `XCLOOM_WORKER_EPHEMERAL_VM` are unset.
    let via_flag = probe_worker_toolchain_metadata_with_baked_options(
        None,
        false,
        WorkerRole::CompileOnly,
        true,
        None,
        None,
        Some(&probe_path),
    );
    assert_eq!(via_flag.developer_dir, synthetic_dev);
    assert_eq!(via_flag.xcode_version, "97.5");
    assert_eq!(via_flag.xcode_build, "97E500a");
    assert_eq!(via_flag.swift_version, "99.4.2");

    // 2. `XCLOOM_WORKER_EPHEMERAL_VM=1` and `=true` also hydrate when `XCLOOM_EPHEMERAL_VM` is unset.
    for val in ["1", "true"] {
        let via_worker_env = probe_worker_toolchain_metadata_with_baked_options(
            None,
            false,
            WorkerRole::CompileOnly,
            false,
            None,
            Some(val),
            Some(&probe_path),
        );
        assert_eq!(via_worker_env.xcode_version, "97.5");
        assert_eq!(via_worker_env.swift_version, "99.4.2");
    }

    // 3. `probe_swift_version_for_dev_dir_with_baked_env` honors `ephemeral_vm_flag` and
    //    `XCLOOM_WORKER_EPHEMERAL_VM` when `XCLOOM_EPHEMERAL_VM` is unset.
    assert_eq!(
        probe_swift_version_for_dev_dir_with_baked_env(
            Some(Path::new(synthetic_dev)),
            true,
            None,
            None,
            Some(&probe_path),
        ),
        "99.4.2"
    );
    assert_eq!(
        probe_swift_version_for_dev_dir_with_baked_env(
            Some(Path::new(synthetic_dev)),
            false,
            None,
            Some("1"),
            Some(&probe_path),
        ),
        "99.4.2"
    );
    // When ephemeral is completely off, must not return synthetic baked Swift version.
    assert_ne!(
        probe_swift_version_for_dev_dir_with_baked_env(
            Some(Path::new(synthetic_dev)),
            false,
            None,
            None,
            Some(&probe_path),
        ),
        "99.4.2"
    );
}
