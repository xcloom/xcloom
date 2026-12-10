use super::*;
use plist::Dictionary;
use std::io::Read;
use xcloom_core::macho::{parse_macho_dylib_loads, PLATFORM_IOSSIMULATOR};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_test_support::PlistWriteNoSyncExt;

const TEST_SOURCE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Synthesize a minimal valid 64-bit arm64 Mach-O binary (`filetype`: 2 = MH_EXECUTE, 6 = MH_DYLIB)
/// with `LC_SEGMENT_64(__TEXT)`, `LC_SEGMENT_64(__LINKEDIT)`, and optional `LC_BUILD_VERSION`.
fn synth_arm64_macho(filetype: u32, build_ver: Option<(u32, u16, u8)>, tag: u32) -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    let ncmds = if build_ver.is_some() { 3u32 } else { 2u32 };
    let sizeofcmds = if build_ver.is_some() {
        152u32 + 72 + 24
    } else {
        152u32 + 72
    };
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    bin[12..16].copy_from_slice(&filetype.to_le_bytes());
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // LC_SEGMENT_64(__TEXT) + 1 section (__text)
    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&8u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    bin[0x1004..0x1008].copy_from_slice(&tag.to_le_bytes());

    // LC_SEGMENT_64(__LINKEDIT)
    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    if let Some((platform_id, minos_major, minos_minor)) = build_ver {
        let c2 = 256usize;
        let packed_minos = ((minos_major as u32) << 16) | ((minos_minor as u32) << 8);
        let packed_sdk = (27u32 << 16) | (2u32 << 8);
        bin[c2..c2 + 4].copy_from_slice(&0x32u32.to_le_bytes());
        bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[c2 + 8..c2 + 12].copy_from_slice(&platform_id.to_le_bytes());
        bin[c2 + 12..c2 + 16].copy_from_slice(&packed_minos.to_le_bytes());
        bin[c2 + 16..c2 + 20].copy_from_slice(&packed_sdk.to_le_bytes());
        bin[c2 + 20..c2 + 24].copy_from_slice(&0u32.to_le_bytes());
    }
    bin
}

fn make_ios_app(
    dir: &Path,
    name: &str,
    min_os_plist: Option<&str>,
    macho_minos: Option<(u16, u8)>,
) -> PathBuf {
    let app = dir.join(format!("{name}.app"));
    fs::create_dir_all(&app).unwrap();
    let mut dict = Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        Value::String(format!("com.example.{name}")),
    );
    dict.insert("CFBundleExecutable".into(), Value::String(name.to_string()));
    dict.insert("CFBundleName".into(), Value::String(name.to_string()));
    dict.insert(
        "CFBundleDisplayName".into(),
        Value::String(name.to_string()),
    );
    dict.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0".into()),
    );
    dict.insert("CFBundleVersion".into(), Value::String("1".into()));
    if let Some(min_os) = min_os_plist {
        dict.insert("MinimumOSVersion".into(), Value::String(min_os.to_string()));
    }
    Value::Dictionary(dict)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    fs::write(
        app.join(name),
        synth_arm64_macho(
            2,
            macho_minos.map(|(maj, min)| (PLATFORM_IOS, maj, min)),
            0x1111_2222,
        ),
    )
    .unwrap();
    app
}

fn write_prebuilt_dir_with_bytes(
    dir: &Path,
    kernel_bytes: &[u8],
    overlay_bytes: &[u8],
    min_ios: &str,
    source_sha: &str,
) -> PrebuiltIosRuntimeManifest {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(HOT_KERNEL_DYLIB_NAME), kernel_bytes).unwrap();
    fs::write(dir.join(DEV_OVERLAY_DYLIB_NAME), overlay_bytes).unwrap();
    let manifest = PrebuiltIosRuntimeManifest {
        schema_version: PREBUILT_RUNTIME_MANIFEST_VERSION,
        swift_version: "6.4.2".into(),
        sdk_version: "27.2".into(),
        sdk_build_version: Some("24B8118".into()),
        source_sha256: source_sha.into(),
        min_ios: min_ios.into(),
        arch: "arm64".into(),
        kernel: PrebuiltDylibEntry {
            filename: HOT_KERNEL_DYLIB_NAME.into(),
            sha256: hex::encode(Sha256::digest(kernel_bytes)),
            bytes: kernel_bytes.len() as u64,
        },
        overlay: PrebuiltDylibEntry {
            filename: DEV_OVERLAY_DYLIB_NAME.into(),
            sha256: hex::encode(Sha256::digest(overlay_bytes)),
            bytes: overlay_bytes.len() as u64,
        },
    };
    write_prebuilt_ios_runtime_manifest(dir, &manifest).unwrap();
    manifest
}

fn make_valid_prebuilt_dir(dir: &Path) -> PrebuiltIosRuntimeManifest {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join(HOT_KERNEL_DYLIB_NAME),
        synth_arm64_macho(MH_DYLIB, Some((PLATFORM_IOS, 17, 0)), 0xAAAA_0001),
    )
    .unwrap();
    fs::write(
        dir.join(DEV_OVERLAY_DYLIB_NAME),
        synth_arm64_macho(MH_DYLIB, Some((PLATFORM_IOS, 17, 0)), 0xBBBB_0002),
    )
    .unwrap();
    let manifest = build_prebuilt_ios_runtime_manifest_from_dir(
        dir,
        &PrebuiltManifestMetadata {
            swift_version: "6.4.2",
            sdk_version: "27.2",
            sdk_build_version: Some("24B8118"),
            source_sha256: TEST_SOURCE_SHA,
            min_ios: RUNTIME_MIN_IOS_VERSION,
        },
    )
    .unwrap();
    write_prebuilt_ios_runtime_manifest(dir, &manifest).unwrap();
    manifest
}

#[test]
fn min_os_bump_preserves_ios15_16_preview_on_ios17_devices_and_rejects_old_target_device() {
    let td = tempfile::tempdir().unwrap();
    let prebuilt_dir = td.path().join("prebuilt");
    make_valid_prebuilt_dir(&prebuilt_dir);

    // 1. iOS 16.4 app previewed for iOS 17+ test phones (no old target_device_os):
    //    succeeds, raises the .dev copy's Info.plist MinimumOSVersion to 17.0, emits warning
    //    with --no-runtime hint, and leaves the source app untouched!
    let app_16_4 = make_ios_app(td.path(), "App164", Some("16.4"), Some((16, 4)));
    let stage_16_4 = td.path().join("stage-16-4");
    let out_16_4 = td.path().join("out-16-4.ipa");
    let res_16_4 = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &app_16_4,
        out_ipa: &out_16_4,
        stage_dir: Some(&stage_16_4),
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir.clone()),
            include_overlay: true,
            expected_source_sha256: Some(TEST_SOURCE_SHA.into()),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: None,
        require_device_installable: false,
    })
    .expect(
        "iOS 16.4 app should repackage for iOS 17+ test devices by bumping .dev MinimumOSVersion",
    );
    assert!(res_16_4.side_by_side.injected_runtime_dylib);
    assert!(
        res_16_4
            .side_by_side
            .warnings
            .iter()
            .any(|w| w.contains("16.4") && w.contains("17.0") && w.contains("--no-runtime")),
        "expected bump warning with --no-runtime hint, got: {:?}",
        res_16_4.side_by_side.warnings
    );
    let (dev_plist, _) =
        read_plist_preserving_format(&res_16_4.staged_app_path.unwrap().join("Info.plist"))
            .unwrap();
    assert_eq!(
        dev_plist.get("MinimumOSVersion").and_then(Value::as_string),
        Some("17.0"),
        ".dev copy MinimumOSVersion must be raised to max(16.4, 17.0) = 17.0"
    );
    let (src_plist, _) = read_plist_preserving_format(&app_16_4.join("Info.plist")).unwrap();
    assert_eq!(
        src_plist.get("MinimumOSVersion").and_then(Value::as_string),
        Some("16.4"),
        "source app Info.plist must remain untouched"
    );

    // 2. Explicit target_device_os = 16.4 with runtime injection -> fails closed with --no-runtime hint!
    let out_old_dev = td.path().join("out-old-dev.ipa");
    let err_old_dev = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &app_16_4,
        out_ipa: &out_old_dev,
        stage_dir: None,
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir.clone()),
            include_overlay: true,
            expected_source_sha256: Some(TEST_SOURCE_SHA.into()),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: Some("16.4".into()),
        require_device_installable: false,
    })
    .unwrap_err()
    .to_string();
    assert!(
        err_old_dev.contains(CODE_RUNTIME_MIN_IOS)
            && err_old_dev.contains("16.4")
            && err_old_dev.contains("--no-runtime"),
        "{err_old_dev}"
    );
    assert!(
        !out_old_dev.exists(),
        "must fail closed before writing output IPA"
    );

    // 3. 17.0, 17.5, 26.0 -> accepted with original MinimumOSVersion preserved and zero bump warning.
    for (label, ver, tuple) in [
        ("App170", "17.0", (17, 0)),
        ("App175", "17.5", (17, 5)),
        ("App260", "26.0", (26, 0)),
    ] {
        let app = make_ios_app(td.path(), label, Some(ver), Some(tuple));
        let stage = td.path().join(format!("stage-{label}"));
        let out_ipa = td.path().join(format!("{label}.ipa"));
        let res = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
            src_app: &app,
            out_ipa: &out_ipa,
            stage_dir: Some(&stage),
            side_by_side: SideBySideOptions {
                badge_icons: false,
                ..SideBySideOptions::default()
            },
            runtime_mode: MaclessRuntimeMode::Prebuilt {
                runtime_dir: Some(prebuilt_dir.clone()),
                include_overlay: true,
                expected_source_sha256: Some(TEST_SOURCE_SHA.into()),
            },
            signing_material: &SigningMaterial::AdHoc,
            target_device_os: Some(ver.into()),
            require_device_installable: false,
        })
        .unwrap_or_else(|e| panic!("expected MinimumOSVersion {ver} to succeed, got: {e:#}"));
        assert!(res.side_by_side.injected_runtime_dylib);
        assert!(
            res.side_by_side.warnings.is_empty(),
            "{:?}",
            res.side_by_side.warnings
        );
        let (pl, _) =
            read_plist_preserving_format(&res.staged_app_path.unwrap().join("Info.plist")).unwrap();
        assert_eq!(
            pl.get("MinimumOSVersion").and_then(Value::as_string),
            Some(ver)
        );
    }

    // 4. --no-runtime on 15.0 (even for an iOS 15.0 device!) -> accepted with MinimumOSVersion untouched.
    let app_15_0 = make_ios_app(td.path(), "App150", Some("15.0"), Some((15, 0)));
    let stage_15_0 = td.path().join("stage-15-0");
    let out_15_0 = td.path().join("App150.ipa");
    let res_15_0 = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &app_15_0,
        out_ipa: &out_15_0,
        stage_dir: Some(&stage_15_0),
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::NoRuntime,
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: Some("15.0".into()),
        require_device_installable: false,
    })
    .expect("15.0 with --no-runtime must succeed");
    assert!(!res_15_0.side_by_side.injected_runtime_dylib);
    let (pl_15, _) =
        read_plist_preserving_format(&res_15_0.staged_app_path.unwrap().join("Info.plist"))
            .unwrap();
    assert_eq!(
        pl_15.get("MinimumOSVersion").and_then(Value::as_string),
        Some("15.0")
    );
}

#[test]
fn min_os_preflight_fails_closed_on_malformed_or_missing_metadata_and_reads_macho_fallback() {
    let td = tempfile::tempdir().unwrap();

    // Malformed MinimumOSVersion fails closed.
    let app_bad = make_ios_app(td.path(), "BadVer", Some("not-a-version"), Some((17, 0)));
    let err_bad = preflight_ios_runtime_min_os(&app_bad, RUNTIME_MIN_IOS_VERSION, None, true)
        .unwrap_err()
        .to_string();
    assert!(err_bad.contains(CODE_RUNTIME_MIN_IOS), "{err_bad}");

    // Empty MinimumOSVersion fails closed.
    let app_empty = make_ios_app(td.path(), "EmptyVer", Some(""), Some((17, 0)));
    let err_empty = preflight_ios_runtime_min_os(&app_empty, RUNTIME_MIN_IOS_VERSION, None, true)
        .unwrap_err()
        .to_string();
    assert!(err_empty.contains(CODE_RUNTIME_MIN_IOS), "{err_empty}");

    // Omitted MinimumOSVersion AND no executable PLATFORM_IOS LC_BUILD_VERSION fails closed!
    let app_unknown = make_ios_app(td.path(), "UnknownVer", None, None);
    let err_unknown =
        preflight_ios_runtime_min_os(&app_unknown, RUNTIME_MIN_IOS_VERSION, None, true)
            .unwrap_err()
            .to_string();
    assert!(err_unknown.contains(CODE_RUNTIME_MIN_IOS), "{err_unknown}");

    // Omitted MinimumOSVersion WITH executable PLATFORM_IOS minos 16.4 bumps to 17.0 with warning.
    let app_macho_16 = make_ios_app(td.path(), "Macho16", None, Some((16, 4)));
    let pf_16 =
        preflight_ios_runtime_min_os(&app_macho_16, RUNTIME_MIN_IOS_VERSION, None, true).unwrap();
    assert_eq!(pf_16.app_min_ios.as_deref(), Some("16.4"));
    assert_eq!(pf_16.bumped_dev_min_ios.as_deref(), Some("17.0"));
    assert!(pf_16.warning.as_deref().unwrap().contains("--no-runtime"));

    // Omitted MinimumOSVersion WITH executable PLATFORM_IOS minos 17.0 passes without bump.
    let app_macho_17 = make_ios_app(td.path(), "Macho17", None, Some((17, 0)));
    let pf_17 =
        preflight_ios_runtime_min_os(&app_macho_17, RUNTIME_MIN_IOS_VERSION, None, true).unwrap();
    assert_eq!(pf_17.app_min_ios.as_deref(), Some("17.0"));
    assert_eq!(pf_17.bumped_dev_min_ios, None);
}

#[test]
fn prebuilt_runtime_loader_rejects_mh_execute_simulator_higher_minos_stale_source_and_tamper() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("rt");
    let manifest = make_valid_prebuilt_dir(&dir);

    // Valid load: full pair vs kernel-only (with matching source_sha256).
    let full = load_verified_prebuilt_ios_runtime(&dir, true, Some(TEST_SOURCE_SHA)).unwrap();
    assert_eq!(full.manifest, manifest);
    assert_eq!(full.verified_dylibs.len(), 2);
    assert_eq!(
        full.verified_dylibs[0].bundle_filename,
        HOT_KERNEL_DYLIB_NAME
    );
    assert_eq!(
        full.verified_dylibs[1].bundle_filename,
        DEV_OVERLAY_DYLIB_NAME
    );

    let kernel_only =
        load_verified_prebuilt_ios_runtime(&dir, false, Some(TEST_SOURCE_SHA)).unwrap();
    assert_eq!(kernel_only.verified_dylibs.len(), 1);

    // Stale source_sha256 mismatch -> fails closed!
    let stale_err = load_verified_prebuilt_ios_runtime(&dir, true, Some(&"b".repeat(64)))
        .unwrap_err()
        .to_string();
    assert!(
        stale_err.contains(CODE_PREBUILT_RUNTIME_INVALID) && stale_err.contains("source_sha256"),
        "{stale_err}"
    );

    // Tamper 1 byte in libXCLoomDevOverlay.dylib (identical length) -> fails closed!
    let overlay_path = dir.join(DEV_OVERLAY_DYLIB_NAME);
    let orig_overlay = fs::read(&overlay_path).unwrap();
    let mut tampered = orig_overlay.clone();
    tampered[0x1004] ^= 0xFF;
    fs::write(&overlay_path, &tampered).unwrap();
    let sha_err = load_verified_prebuilt_ios_runtime(&dir, true, Some(TEST_SOURCE_SHA))
        .unwrap_err()
        .to_string();
    assert!(
        sha_err.contains(CODE_PREBUILT_RUNTIME_INVALID) && sha_err.contains("SHA-256 mismatch"),
        "{sha_err}"
    );
    assert!(load_verified_prebuilt_ios_runtime(&dir, false, Some(TEST_SOURCE_SHA)).is_err());
    fs::write(&overlay_path, &orig_overlay).unwrap();

    // MH_EXECUTE (filetype == 2) masquerading as dylib -> REJECTED!
    let exec_dir = td.path().join("bad-mh-execute");
    let valid_dylib = synth_arm64_macho(MH_DYLIB, Some((PLATFORM_IOS, 17, 0)), 1);
    let exec_bin = synth_arm64_macho(2, Some((PLATFORM_IOS, 17, 0)), 2);
    write_prebuilt_dir_with_bytes(&exec_dir, &exec_bin, &valid_dylib, "17.0", TEST_SOURCE_SHA);
    let exec_err = load_verified_prebuilt_ios_runtime(&exec_dir, true, Some(TEST_SOURCE_SHA))
        .unwrap_err()
        .to_string();
    assert!(
        exec_err.contains(CODE_PREBUILT_RUNTIME_INVALID) && exec_err.contains("MH_DYLIB"),
        "{exec_err}"
    );

    // PLATFORM_IOSSIMULATOR masquerading as iOS device dylib -> REJECTED!
    let sim_dir = td.path().join("bad-sim-platform");
    let sim_dylib = synth_arm64_macho(MH_DYLIB, Some((PLATFORM_IOSSIMULATOR, 17, 0)), 3);
    write_prebuilt_dir_with_bytes(&sim_dir, &sim_dylib, &valid_dylib, "17.0", TEST_SOURCE_SHA);
    let sim_err = load_verified_prebuilt_ios_runtime(&sim_dir, true, Some(TEST_SOURCE_SHA))
        .unwrap_err()
        .to_string();
    assert!(
        sim_err.contains(CODE_PREBUILT_RUNTIME_INVALID) && sim_err.contains("PLATFORM_IOS"),
        "{sim_err}"
    );

    // Dylib minos (18.0) > manifest.min_ios (17.0) -> REJECTED!
    let hi_dir = td.path().join("bad-minos-gt-manifest");
    let hi_dylib = synth_arm64_macho(MH_DYLIB, Some((PLATFORM_IOS, 18, 0)), 4);
    write_prebuilt_dir_with_bytes(&hi_dir, &valid_dylib, &hi_dylib, "17.0", TEST_SOURCE_SHA);
    let hi_err = load_verified_prebuilt_ios_runtime(&hi_dir, true, Some(TEST_SOURCE_SHA))
        .unwrap_err()
        .to_string();
    assert!(
        hi_err.contains(CODE_PREBUILT_RUNTIME_INVALID)
            && hi_err.contains("exceeds manifest min_ios"),
        "{hi_err}"
    );

    // Static archive (`!<arch>\n`) masquerading as dylib -> REJECTED!
    let ar_dir = td.path().join("bad-archive");
    write_prebuilt_dir_with_bytes(&ar_dir, b"!<arch>\n", &valid_dylib, "17.0", TEST_SOURCE_SHA);
    assert!(load_verified_prebuilt_ios_runtime(&ar_dir, true, Some(TEST_SOURCE_SHA)).is_err());

    // Symlinked dylib inside prebuilt dir -> REJECTED!
    #[cfg(unix)]
    {
        let sym_dir = td.path().join("sym-rt");
        fs::create_dir_all(&sym_dir).unwrap();
        fs::copy(
            dir.join(PREBUILT_RUNTIME_MANIFEST_FILENAME),
            sym_dir.join(PREBUILT_RUNTIME_MANIFEST_FILENAME),
        )
        .unwrap();
        fs::copy(
            dir.join(HOT_KERNEL_DYLIB_NAME),
            sym_dir.join(HOT_KERNEL_DYLIB_NAME),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            dir.join(DEV_OVERLAY_DYLIB_NAME),
            sym_dir.join(DEV_OVERLAY_DYLIB_NAME),
        )
        .unwrap();
        assert!(load_verified_prebuilt_ios_runtime(&sym_dir, true, Some(TEST_SOURCE_SHA)).is_err());
    }
}

#[test]
fn prebuilt_runtime_discovery_handles_homebrew_symlink_and_fails_closed_on_bad_explicit() {
    let td = tempfile::tempdir().unwrap();
    let explicit = td.path().join("explicit");
    let env_dir = td.path().join("env");
    let cellar_bin = td.path().join("Cellar/xcloom/0.11.2/bin/xcloom");
    let cellar_share = td
        .path()
        .join("Cellar/xcloom/0.11.2/share/xcloom/runtime/ios");
    let brew_bin = td.path().join("homebrew/bin/xcloom");
    let exe_bundled = td.path().join("Cellar/xcloom/0.11.2/bin/runtime/ios");

    fs::create_dir_all(cellar_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(brew_bin.parent().unwrap()).unwrap();
    fs::write(&cellar_bin, b"stub").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&cellar_bin, &brew_bin).unwrap();
    make_valid_prebuilt_dir(&explicit);
    make_valid_prebuilt_dir(&env_dir);
    make_valid_prebuilt_dir(&exe_bundled);
    make_valid_prebuilt_dir(&cellar_share);

    assert_eq!(
        discover_prebuilt_ios_runtime_dir_with(
            Some(&explicit),
            Some(env_dir.to_str().unwrap()),
            Some(&brew_bin),
        )
        .unwrap(),
        Some(explicit)
    );
    assert_eq!(
        discover_prebuilt_ios_runtime_dir_with(
            None,
            Some(env_dir.to_str().unwrap()),
            Some(&brew_bin),
        )
        .unwrap(),
        Some(env_dir)
    );
    // Symlinked Homebrew bin/xcloom resolves through Cellar to find bin/runtime/ios, then share/xcloom/runtime/ios!
    #[cfg(unix)]
    {
        let found1 = discover_prebuilt_ios_runtime_dir_with(None, None, Some(&brew_bin))
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::canonicalize(&found1).unwrap(),
            fs::canonicalize(&exe_bundled).unwrap()
        );
        fs::remove_dir_all(&exe_bundled).unwrap();
        let found2 = discover_prebuilt_ios_runtime_dir_with(None, None, Some(&brew_bin))
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::canonicalize(&found2).unwrap(),
            fs::canonicalize(&cellar_share).unwrap()
        );
    }

    let missing = td.path().join("missing");
    assert!(discover_prebuilt_ios_runtime_dir_with(Some(&missing), None, Some(&brew_bin)).is_err());
    assert!(discover_prebuilt_ios_runtime_dir_with(
        None,
        Some(missing.to_str().unwrap()),
        Some(&brew_bin)
    )
    .is_err());
}

#[test]
fn macless_repackage_rejects_symlink_stage_aliasing_nested_source_and_stale_payload_siblings() {
    let td = tempfile::tempdir().unwrap();
    let src_app = make_ios_app(td.path(), "GuardApp", Some("17.0"), Some((17, 0)));
    let out_ipa = td.path().join("GuardApp.ipa");
    let run_req = |src: &Path, stage: &Path| {
        repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
            src_app: src,
            out_ipa: &out_ipa,
            stage_dir: Some(stage),
            side_by_side: SideBySideOptions {
                badge_icons: false,
                ..SideBySideOptions::default()
            },
            runtime_mode: MaclessRuntimeMode::NoRuntime,
            signing_material: &SigningMaterial::AdHoc,
            target_device_os: None,
            require_device_installable: false,
        })
    };

    // 1. Symlinked stage_dir -> REJECTED!
    #[cfg(unix)]
    {
        let real_stage = td.path().join("real-stage");
        fs::create_dir_all(&real_stage).unwrap();
        let sym_stage = td.path().join("sym-stage");
        std::os::unix::fs::symlink(&real_stage, &sym_stage).unwrap();
        assert!(run_req(&src_app, &sym_stage).is_err());

        // 2. Symlinked Payload -> REJECTED!
        let stage_sym_payload = td.path().join("stage-sym-payload");
        fs::create_dir_all(&stage_sym_payload).unwrap();
        let other_dir = td.path().join("other-payload");
        fs::create_dir_all(&other_dir).unwrap();
        std::os::unix::fs::symlink(&other_dir, stage_sym_payload.join("Payload")).unwrap();
        assert!(run_req(&src_app, &stage_sym_payload).is_err());
    }

    // 3. src_app inside stage_dir/Payload (aliasing dst_app or nested inside Payload/) -> REJECTED!
    let alias_stage = td.path().join("alias-stage");
    let nested_src = make_ios_app(
        &alias_stage.join("Payload"),
        "GuardApp",
        Some("17.0"),
        Some((17, 0)),
    );
    assert!(run_req(&nested_src, &alias_stage).is_err());

    // 4. Stale sibling entry inside stage_dir/Payload -> REJECTED!
    let stale_stage = td.path().join("stale-stage");
    fs::create_dir_all(stale_stage.join("Payload")).unwrap();
    fs::write(stale_stage.join("Payload/StaleLeftover.txt"), b"stale").unwrap();
    let stale_err = run_req(&src_app, &stale_stage).unwrap_err().to_string();
    assert!(stale_err.contains("stale sibling"), "{stale_err}");

    // 5. Non-directory file at stage_dir/Payload/GuardApp.app -> REJECTED!
    let file_dst_stage = td.path().join("file-dst-stage");
    fs::create_dir_all(file_dst_stage.join("Payload")).unwrap();
    fs::write(file_dst_stage.join("Payload/GuardApp.app"), b"not-a-dir").unwrap();
    assert!(run_req(&src_app, &file_dst_stage).is_err());

    // 6. Reverse nesting: stage_dir inside src_app -> REJECTED without mutating src_app!
    let nested_stage = src_app.join("nested-stage");
    let reverse_err = run_req(&src_app, &nested_stage).unwrap_err().to_string();
    assert!(
        reverse_err.contains("located inside source .app"),
        "{reverse_err}"
    );
    assert!(
        !nested_stage.exists(),
        "rejected reverse-nested stage_dir must not be created inside src_app"
    );
}

#[test]
fn macless_repackage_injects_verified_in_memory_dylibs_signs_and_packs_ipa() {
    let td = tempfile::tempdir().unwrap();
    let prebuilt_dir = td.path().join("prebuilt");
    let manifest = make_valid_prebuilt_dir(&prebuilt_dir);
    let src_app = make_ios_app(td.path(), "CloudDemo", Some("17.0"), Some((17, 0)));
    let stage_dir = td.path().join("stage");
    let out_ipa = td.path().join("CloudDemo-dev.ipa");

    let res = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &out_ipa,
        stage_dir: Some(&stage_dir),
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir),
            include_overlay: true,
            expected_source_sha256: Some(TEST_SOURCE_SHA.into()),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: None,
        require_device_installable: false,
    })
    .unwrap();

    assert_eq!(res.prebuilt_manifest.as_ref(), Some(&manifest));
    assert!(res.ipa_bytes > 0);
    assert_eq!(res.ipa_sha256.len(), 64);

    let staged_app = res.staged_app_path.as_ref().unwrap();
    let loads = parse_macho_dylib_loads(&staged_app.join("CloudDemo")).unwrap();
    assert!(loads
        .iter()
        .any(|d| d.path == format!("@executable_path/Frameworks/{HOT_KERNEL_DYLIB_NAME}")));
    assert!(loads
        .iter()
        .any(|d| d.path == format!("@executable_path/Frameworks/{DEV_OVERLAY_DYLIB_NAME}")));
    assert!(verify_signature_pure(staged_app).unwrap().valid);
    assert!(
        verify_signature_pure(&staged_app.join("Frameworks").join(HOT_KERNEL_DYLIB_NAME))
            .unwrap()
            .valid
    );
    assert!(
        verify_signature_pure(&staged_app.join("Frameworks").join(DEV_OVERLAY_DYLIB_NAME))
            .unwrap()
            .valid
    );

    let ipa_file = fs::File::open(&out_ipa).unwrap();
    let mut zip = zip::ZipArchive::new(ipa_file).unwrap();
    let mut names = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).unwrap();
        let entry_name = entry.name().unwrap().into_owned();
        let mut buf = Vec::new();
        if entry_name.ends_with("Info.plist") {
            entry.read_to_end(&mut buf).unwrap();
            assert!(!buf.is_empty());
        }
        names.push(entry_name);
    }
    assert!(names.contains(&format!(
        "Payload/CloudDemo.app/Frameworks/{HOT_KERNEL_DYLIB_NAME}"
    )));
    assert!(names.contains(&format!(
        "Payload/CloudDemo.app/Frameworks/{DEV_OVERLAY_DYLIB_NAME}"
    )));
}
