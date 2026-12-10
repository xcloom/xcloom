use super::*;
use std::time::{Duration, UNIX_EPOCH};
use xcloom_pack::ota::prebuilt_runtime::{
    build_prebuilt_ios_runtime_manifest_from_dir, write_prebuilt_ios_runtime_manifest,
    PrebuiltManifestMetadata, RUNTIME_MIN_IOS_VERSION,
};

fn sample_toolchain() -> IosRuntimeToolchainVersions {
    IosRuntimeToolchainVersions {
        swift_version: "Apple Swift version 6.4.2 (swiftlang-6.4.2.1.9)".to_string(),
        clang_version: "Apple clang version 21.0.0 (clang-2100.4.1.1)".to_string(),
        sdk_version: "27.2".to_string(),
        sdk_build_version: "24B8118".to_string(),
    }
}

fn base_inputs<'a>(
    tc: &'a IosRuntimeToolchainVersions,
    crash_c: &'a str,
    repro_sha: Option<&'a str>,
) -> HotKernelCacheKeyInputs<'a> {
    HotKernelCacheKeyInputs {
        hot_kernel_swift: xcloom_sim::XCLOOM_HOT_KERNEL_SWIFT,
        bootstrap_c: xcloom_sim::XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C,
        crash_recorder_c: crash_c,
        branch_runtime_c: XCLOOM_BRANCH_RUNTIME_C,
        toolchain: tc,
        repro_staticlib_sha256: repro_sha,
    }
}

#[test]
fn cache_key_changes_when_crash_recorder_c_changes() {
    let tc = sample_toolchain();
    let baseline =
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc, XCLOOM_CRASH_RECORDER_C, None));
    let mutated_crash = format!("{XCLOOM_CRASH_RECORDER_C}\n/* sentinel mutation */\n");
    let after = compute_ios_hot_kernel_cache_key(&base_inputs(&tc, &mutated_crash, None));

    assert_ne!(
        baseline, after,
        "mutating xcloom_crash_recorder.c MUST invalidate libXCLoomHotKernel.dylib cache key"
    );
    assert_ne!(
        cached_ios_dev_overlay_source_hash(&baseline),
        cached_ios_dev_overlay_source_hash(&after),
        "overlay cache key must transitively invalidate when kernel hash changes"
    );
}

#[test]
fn cache_key_changes_when_compiler_or_sdk_version_changes() {
    let tc_base = sample_toolchain();
    let h_base =
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc_base, XCLOOM_CRASH_RECORDER_C, None));

    let mut tc_swift = tc_base.clone();
    tc_swift.swift_version = "Apple Swift version 6.5.0".into();
    assert_ne!(
        h_base,
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc_swift, XCLOOM_CRASH_RECORDER_C, None)),
        "Swift version change must change runtime cache key"
    );

    let mut tc_clang = tc_base.clone();
    tc_clang.clang_version = "Apple clang version 22.0.0".into();
    assert_ne!(
        h_base,
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc_clang, XCLOOM_CRASH_RECORDER_C, None)),
        "Clang version change must change runtime cache key"
    );

    let mut tc_sdk = tc_base.clone();
    tc_sdk.sdk_version = "27.3".into();
    assert_ne!(
        h_base,
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc_sdk, XCLOOM_CRASH_RECORDER_C, None)),
        "iPhoneOS SDK version change must change runtime cache key"
    );

    let mut tc_sdk_build = tc_base.clone();
    tc_sdk_build.sdk_build_version = "24B9999".into();
    assert_ne!(
        h_base,
        compute_ios_hot_kernel_cache_key(&base_inputs(
            &tc_sdk_build,
            XCLOOM_CRASH_RECORDER_C,
            None
        )),
        "iPhoneOS SDK build version change must change runtime cache key"
    );
}

#[test]
fn cache_key_repro_staticlib_hashes_content_even_with_identical_length_and_mtime() {
    let td = tempfile::tempdir().unwrap();
    let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    let lib_a = td.path().join("librepro_a.a");
    let lib_b = td.path().join("librepro_b.a");
    let lib_a_copy = td.path().join("librepro_a_copy.a");

    let bytes_a = b"!<arch>\nREPRO_CONTENT_AAAA_0001";
    let bytes_b = b"!<arch>\nREPRO_CONTENT_BBBB_0002";
    assert_eq!(bytes_a.len(), bytes_b.len());

    for (path, data) in [(&lib_a, bytes_a), (&lib_b, bytes_b), (&lib_a_copy, bytes_a)] {
        fs::write(path, data).unwrap();
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(fixed_mtime).unwrap();
    }

    let meta_a = fs::metadata(&lib_a).unwrap();
    let meta_b = fs::metadata(&lib_b).unwrap();
    assert_eq!(meta_a.len(), meta_b.len());
    assert_eq!(meta_a.modified().unwrap(), meta_b.modified().unwrap());

    let sha_a = sha256_regular_file_bounded(&lib_a, MAX_REPRO_STATICLIB_BYTES).unwrap();
    let sha_b = sha256_regular_file_bounded(&lib_b, MAX_REPRO_STATICLIB_BYTES).unwrap();
    let sha_a_copy = sha256_regular_file_bounded(&lib_a_copy, MAX_REPRO_STATICLIB_BYTES).unwrap();

    assert_ne!(
        sha_a, sha_b,
        "different repro archive contents with identical length and mtime must produce different SHA-256"
    );
    assert_eq!(
        sha_a, sha_a_copy,
        "identical repro archive contents at different paths must produce identical SHA-256"
    );

    let tc = sample_toolchain();
    let key_none =
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc, XCLOOM_CRASH_RECORDER_C, None));
    let key_a =
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc, XCLOOM_CRASH_RECORDER_C, Some(&sha_a)));
    let key_b =
        compute_ios_hot_kernel_cache_key(&base_inputs(&tc, XCLOOM_CRASH_RECORDER_C, Some(&sha_b)));
    let key_a_copy = compute_ios_hot_kernel_cache_key(&base_inputs(
        &tc,
        XCLOOM_CRASH_RECORDER_C,
        Some(&sha_a_copy),
    ));

    assert_ne!(key_none, key_a);
    assert_ne!(key_a, key_b);
    assert_eq!(key_a, key_a_copy);

    #[cfg(unix)]
    {
        let sym = td.path().join("librepro_sym.a");
        std::os::unix::fs::symlink(&lib_a, &sym).unwrap();
        assert!(sha256_regular_file_bounded(&sym, MAX_REPRO_STATICLIB_BYTES).is_err());
    }
}

/// Build a minimal valid arm64 `PLATFORM_IOS` `MH_DYLIB` fixture on top of the shared
/// `synth_test_macho_arm64()` helper without duplicating Mach-O segment construction.
fn synth_ios_arm64_dylib(tag: u32) -> Vec<u8> {
    let mut bin = crate::preview_cli::tests::synth_test_macho_arm64();
    bin[12..16].copy_from_slice(&6u32.to_le_bytes()); // MH_DYLIB
    bin[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
    bin[20..24].copy_from_slice(&(152u32 + 72 + 24).to_le_bytes());
    bin[0x1004..0x1008].copy_from_slice(&tag.to_le_bytes());
    let c2 = 256usize;
    bin[c2..c2 + 4].copy_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
    bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c2 + 8..c2 + 12].copy_from_slice(&xcloom_core::macho::PLATFORM_IOS.to_le_bytes());
    bin[c2 + 12..c2 + 16].copy_from_slice(&(17u32 << 16).to_le_bytes());
    bin[c2 + 16..c2 + 20].copy_from_slice(&((27u32 << 16) | (2u32 << 8)).to_le_bytes());
    bin
}

fn write_synth_prebuilt_dir(dir: &Path, source_sha256: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(HOT_KERNEL_DYLIB_NAME), synth_ios_arm64_dylib(0x11)).unwrap();
    fs::write(
        dir.join(DEV_OVERLAY_DYLIB_NAME),
        synth_ios_arm64_dylib(0x22),
    )
    .unwrap();
    let manifest = build_prebuilt_ios_runtime_manifest_from_dir(
        dir,
        &PrebuiltManifestMetadata {
            swift_version: "6.4.2",
            sdk_version: "27.2",
            sdk_build_version: Some("24B8118"),
            source_sha256,
            min_ios: RUNTIME_MIN_IOS_VERSION,
        },
    )
    .unwrap();
    write_prebuilt_ios_runtime_manifest(dir, &manifest).unwrap();
}

#[test]
fn resolve_prebuilt_only_loads_verified_pair_and_rejects_tamper_and_stale_source() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("prebuilt");
    let src_sha = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);
    write_synth_prebuilt_dir(&dir, &src_sha);

    let both = resolve_ios_hot_runtime_dylibs_prebuilt_only(Some(&dir), true).unwrap();
    assert_eq!(both.len(), 2);
    assert!(runtime_includes_overlay(&both));
    assert_eq!(both[0].bundle_filename, HOT_KERNEL_DYLIB_NAME);
    assert_eq!(both[1].bundle_filename, DEV_OVERLAY_DYLIB_NAME);

    let kernel_only = resolve_ios_hot_runtime_dylibs_prebuilt_only(Some(&dir), false).unwrap();
    assert_eq!(kernel_only.len(), 1);
    assert!(!runtime_includes_overlay(&kernel_only));

    // Stale source_sha256 must fail closed in prebuilt-only mode (never inject stale ABI dylibs).
    let stale_dir = td.path().join("prebuilt-stale");
    write_synth_prebuilt_dir(&stale_dir, &"a".repeat(64));
    let stale_err = resolve_ios_hot_runtime_dylibs_prebuilt_only(Some(&stale_dir), true)
        .unwrap_err()
        .to_string();
    assert!(
        stale_err.contains(CODE_PREBUILT_RUNTIME_INVALID) && stale_err.contains("source_sha256"),
        "{stale_err}"
    );

    // Tamper 1 byte -> must fail closed.
    let kpath = dir.join(HOT_KERNEL_DYLIB_NAME);
    let mut bytes = fs::read(&kpath).unwrap();
    bytes[0x1004] ^= 0x01;
    fs::write(&kpath, &bytes).unwrap();
    let err = resolve_ios_hot_runtime_dylibs_prebuilt_only(Some(&dir), true)
        .unwrap_err()
        .to_string();
    assert!(err.contains(CODE_PREBUILT_RUNTIME_INVALID), "{err}");
}

#[test]
fn repro_staticlib_conflicts_with_prebuilt_only_mode() {
    check_repro_prebuilt_conflict(false, false).unwrap();
    check_repro_prebuilt_conflict(true, false).unwrap();
    check_repro_prebuilt_conflict(false, true).unwrap();
    let err = check_repro_prebuilt_conflict(true, true)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(CODE_PREBUILT_RUNTIME_INVALID) && err.contains("XCLOOM_REPRO_IOS_STATICLIB"),
        "{err}"
    );
}

#[test]
fn macos_bundled_runtime_corrupt_fails_closed_and_stale_returns_none() {
    let td = tempfile::tempdir().unwrap();
    let src_sha = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);

    let fresh_dir = td.path().join("fresh");
    write_synth_prebuilt_dir(&fresh_dir, &src_sha);
    let loaded = resolve_bundled_runtime_on_macos(&fresh_dir, true, &src_sha)
        .unwrap()
        .expect("matching bundled runtime must load");
    assert_eq!(loaded.verified_dylibs.len(), 2);

    // Intact but stale bundled runtime returns None so macOS source builds compile fresh dylibs.
    let stale_dir = td.path().join("stale");
    write_synth_prebuilt_dir(&stale_dir, &"b".repeat(64));
    assert!(resolve_bundled_runtime_on_macos(&stale_dir, true, &src_sha)
        .unwrap()
        .is_none());

    // Corrupted bundled runtime ALWAYS fails closed instead of silently compiling around tamper.
    let kpath = fresh_dir.join(HOT_KERNEL_DYLIB_NAME);
    let mut bytes = fs::read(&kpath).unwrap();
    bytes[0x1004] ^= 0xFF;
    fs::write(&kpath, &bytes).unwrap();
    let corrupt_err = resolve_bundled_runtime_on_macos(&fresh_dir, true, &src_sha)
        .unwrap_err()
        .to_string();
    assert!(
        corrupt_err.contains(CODE_PREBUILT_RUNTIME_INVALID),
        "{corrupt_err}"
    );
}

#[test]
fn build_prebuilt_runtime_script_source_sha256_matches_rust_canonical_digest() {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/build-prebuilt-runtime.sh");
    assert!(script.is_file(), "missing {}", script.display());
    let out = std::process::Command::new("/bin/bash")
        .arg(&script)
        .arg("--print-source-sha256")
        .output()
        .expect("run scripts/build-prebuilt-runtime.sh --print-source-sha256");
    assert!(
        out.status.success(),
        "build-prebuilt-runtime.sh --print-source-sha256 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let script_sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let rust_sha = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);
    assert_eq!(
        script_sha, rust_sha,
        "scripts/build-prebuilt-runtime.sh source_sha256 drifted from Rust ios_runtime_sources_sha256"
    );
}

/// Real end-to-end T1 oracle:
/// 1. Invokes the single-source Rust builder `xcloom branch build-runtime --platform ios-bundle`
///    to compile paired `libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib` with
///    `-file-prefix-map`, ad-hoc sign both via `xcloom-sign`, and write/verify `manifest.json`.
/// 2. Scans both compiled dylibs with `/usr/bin/strings -a` and asserts ZERO build-host paths
///    (`/Users/`, `/Volumes/`, `/var/folders/`, temp dir, host nodename), and confirms
///    `scripts/build-prebuilt-runtime.sh --verify-only` agrees on schema, SHA-256, and
///    `source_sha256`.
/// 3. Drives the Mac-less prebuilt loader path (zero `swiftc` invocation during repackage!) to
///    inject BOTH split dylibs into a real arm64 iOS 17.0 `.app`, sign with `xcloom-sign`, and
///    pack an `.ipa`.
/// 4. Unpacks the `.ipa` and verifies it with BOTH `xcloom_sign::verify_signature_pure` AND real
///    `/usr/bin/codesign --verify --deep --strict` + `/usr/bin/otool -L`.
/// 5. Exercises real-iOS deployment target behavior and fail-closed gates:
///    - `MinimumOSVersion = 16.4` without explicit `< 17.0` device OS raises `.dev` copy's
///      `MinimumOSVersion` to `17.0` (leaving source at `16.4`), emits warning, and passes
///      `verify_signature_pure` + `/usr/bin/codesign --verify --deep --strict`.
///    - Explicit `target_device_os = Some("16.4")` fails closed with `XCLOOM-RUNTIME-MIN-IOS`
///      and `--no-runtime` hint.
///    - `--no-runtime` on `MinimumOSVersion = 15.0` (even for iOS `15.0` device) keeps `15.0`
///      and passes `verify_signature_pure` + `codesign`.
///    - Stale `source_sha256` and 1-byte tamper both fail closed with
///      `XCLOOM-PREBUILT-RUNTIME-INVALID`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn macless_prebuilt_split_runtime_repackage_strings_codesign_and_otool_oracle() {
    use std::process::Command;
    use xcloom_core::plist_ext::read_plist_preserving_format;
    use xcloom_pack::ota::prebuilt_runtime::{
        repackage_app_to_dev_ipa_macless, MaclessRepackageRequest, MaclessRuntimeMode,
        CODE_RUNTIME_MIN_IOS,
    };
    use xcloom_sign::{verify_signature_pure, SigningMaterial};

    let td = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let prebuilt_dir = root.join("prebuilt-runtime-ios");

    // 1. Build paired prebuilt runtime bundle via the single-source Rust `ios-bundle` builder.
    let build_report = crate::branches_cli::execute_build_runtime(&prebuilt_dir, "ios-bundle")
        .expect("execute_build_runtime(ios-bundle)");
    assert_eq!(build_report["ok"], true);
    assert_eq!(build_report["platform"], "ios-bundle");
    assert_eq!(build_report["kernel"]["adhoc_signed"], true);
    assert_eq!(build_report["overlay"]["adhoc_signed"], true);

    let kernel_out = prebuilt_dir.join(HOT_KERNEL_DYLIB_NAME);
    let overlay_out = prebuilt_dir.join(DEV_OVERLAY_DYLIB_NAME);
    let src_sha = ios_runtime_sources_sha256(XCLOOM_BRANCH_RUNTIME_C);
    assert_eq!(
        build_report["source_sha256"].as_str(),
        Some(src_sha.as_str())
    );

    // 2. Verify `/usr/bin/strings -a` contains ZERO workstation/host paths on BOTH dylibs.
    let hostname = Command::new("/bin/hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let td_raw_str = td.path().display().to_string();
    let td_canon_str = root.display().to_string();
    for dylib in [&kernel_out, &overlay_out] {
        let out = Command::new("/usr/bin/strings")
            .args(["-a"])
            .arg(dylib)
            .output()
            .expect("run /usr/bin/strings -a");
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            for forbidden in [
                "/Users/",
                "/Volumes/",
                "/var/folders/",
                "/private/var/folders/",
                td_raw_str.as_str(),
                td_canon_str.as_str(),
            ] {
                assert!(
                    !line.contains(forbidden),
                    "compiled {} leaked host path `{forbidden}` in string: {line}",
                    dylib.display()
                );
            }
            if let Some(ref host) = hostname {
                assert!(
                    !line.contains(host.as_str()),
                    "compiled {} leaked hostname `{host}` in string: {line}",
                    dylib.display()
                );
            }
        }
    }

    // Confirm the standalone shell verifier agrees on schema, SHA-256, and source_sha256.
    let prebuild_script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/build-prebuilt-runtime.sh");
    assert!(
        prebuild_script.is_file(),
        "missing {}",
        prebuild_script.display()
    );
    let verify_script = Command::new("/bin/bash")
        .arg(&prebuild_script)
        .arg("--verify-only")
        .arg(&prebuilt_dir)
        .output()
        .expect("run scripts/build-prebuilt-runtime.sh --verify-only");
    assert!(
        verify_script.status.success(),
        "build-prebuilt-runtime.sh --verify-only failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&verify_script.stdout),
        String::from_utf8_lossy(&verify_script.stderr)
    );

    // 3. Compile a real arm64 iOS 17.0 app executable via clang so Apple `codesign --verify --deep --strict`
    //    exercises real Mach-O headers, real LC_LOAD_DYLIB injection, and real Frameworks signing.
    let src_app = root.join("MaclessOracle.app");
    fs::create_dir_all(&src_app).unwrap();
    let app_c = root.join("main.c");
    fs::write(&app_c, "int main(void) { return 0; }\n").unwrap();
    let cc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphoneos",
            "clang",
            "-target",
            "arm64-apple-ios17.0",
            "-O2",
            "-Wl,-headerpad_max_install_names",
            "-o",
        ])
        .arg(src_app.join("MaclessOracle"))
        .arg(&app_c)
        .output()
        .expect("compile real arm64 iOS 17.0 test executable");
    assert!(
        cc.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let write_plist = |app_dir: &Path, min_os: &str| {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.xcloom.oracle.macless".into()),
        );
        dict.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("MaclessOracle".into()),
        );
        dict.insert(
            "CFBundleName".into(),
            plist::Value::String("MaclessOracle".into()),
        );
        dict.insert(
            "CFBundleDisplayName".into(),
            plist::Value::String("MaclessOracle".into()),
        );
        dict.insert(
            "CFBundlePackageType".into(),
            plist::Value::String("APPL".into()),
        );
        dict.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.0".into()),
        );
        dict.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
        dict.insert(
            "MinimumOSVersion".into(),
            plist::Value::String(min_os.into()),
        );
        use xcloom_test_support::PlistWriteNoSyncExt;
        plist::Value::Dictionary(dict)
            .write_xml_nosync(app_dir.join("Info.plist"))
            .unwrap();
    };
    write_plist(&src_app, "17.0");

    // 4. Verify CLI prebuilt-only resolver loads the real verified pair without invoking swiftc.
    let cli_verified =
        resolve_ios_hot_runtime_dylibs_prebuilt_only_verified(Some(&prebuilt_dir), true)
            .expect("resolve prebuilt runtime pair");
    assert_eq!(cli_verified.injections.len(), 2);
    assert_eq!(cli_verified.verified_dylibs.len(), 2);
    assert!(runtime_includes_overlay(&cli_verified.injections));

    // 5. Run the Mac-less prebuilt repackage/sign/IPA pipeline (zero swiftc invocation!).
    let out_ipa = root.join("MaclessOracle-dev.ipa");
    let res = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &out_ipa,
        stage_dir: None,
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir.clone()),
            include_overlay: true,
            expected_source_sha256: Some(src_sha.clone()),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: None,
        require_device_installable: false,
    })
    .expect("Mac-less prebuilt repackage/sign/IPA");
    assert!(res.side_by_side.injected_runtime_dylib);
    assert_eq!(
        res.side_by_side.injected_runtime_dylib_names,
        vec![HOT_KERNEL_DYLIB_NAME, DEV_OVERLAY_DYLIB_NAME]
    );
    assert!(out_ipa.is_file() && res.ipa_bytes > 0);

    // 6. Unpack the produced .ipa via `/usr/bin/ditto -xk` and verify with BOTH `verify_signature_pure`
    //    AND Apple `/usr/bin/codesign --verify --deep --strict` + `/usr/bin/otool -L`!
    let unpack_dir = root.join("unpacked");
    fs::create_dir_all(&unpack_dir).unwrap();
    let ditto = Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(&out_ipa)
        .arg(&unpack_dir)
        .output()
        .expect("ditto unpack .ipa");
    assert!(
        ditto.status.success(),
        "ditto failed: {}",
        String::from_utf8_lossy(&ditto.stderr)
    );
    let extracted_app = unpack_dir.join("Payload/MaclessOracle.app");
    let extracted_exe = extracted_app.join("MaclessOracle");
    let extracted_kernel = extracted_app.join("Frameworks").join(HOT_KERNEL_DYLIB_NAME);
    let extracted_overlay = extracted_app
        .join("Frameworks")
        .join(DEV_OVERLAY_DYLIB_NAME);

    assert!(verify_signature_pure(&extracted_app).unwrap().valid);
    assert!(verify_signature_pure(&extracted_kernel).unwrap().valid);
    assert!(verify_signature_pure(&extracted_overlay).unwrap().valid);

    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "--verbose=4"])
        .arg(&extracted_app)
        .output()
        .expect("run /usr/bin/codesign --verify --deep --strict");
    assert!(
        cs.status.success(),
        "Apple codesign --verify --deep --strict failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cs.stdout),
        String::from_utf8_lossy(&cs.stderr)
    );

    let otool_exe = Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(&extracted_exe)
        .output()
        .expect("otool -L main executable");
    assert!(otool_exe.status.success());
    let exe_deps = String::from_utf8_lossy(&otool_exe.stdout);
    assert!(
        exe_deps.contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"),
        "main executable missing HotKernel load command:\n{exe_deps}"
    );
    assert!(
        exe_deps.contains("@executable_path/Frameworks/libXCLoomDevOverlay.dylib"),
        "main executable missing DevOverlay load command:\n{exe_deps}"
    );

    let otool_ov = Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(&extracted_overlay)
        .output()
        .expect("otool -L DevOverlay");
    assert!(otool_ov.status.success());
    let ov_deps = String::from_utf8_lossy(&otool_ov.stdout);
    assert!(
        ov_deps.contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"),
        "DevOverlay must dynamically link HotKernel:\n{ov_deps}"
    );

    // 7. iOS 16.4 app for an iOS 17+ test phone: raises .dev copy's MinimumOSVersion to 17.0,
    //    leaves source app at 16.4, warns about --no-runtime, and passes codesign!
    write_plist(&src_app, "16.4");
    let stage_16_4 = root.join("stage-16-4");
    let ipa_16_4 = root.join("MaclessOracle-16-4-bumped.ipa");
    let res_16_4 = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &ipa_16_4,
        stage_dir: Some(&stage_16_4),
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir.clone()),
            include_overlay: true,
            expected_source_sha256: Some(src_sha.clone()),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: None,
        require_device_installable: false,
    })
    .expect("iOS 16.4 app must repackage for iOS 17+ devices by bumping .dev MinimumOSVersion");
    assert!(
        res_16_4
            .side_by_side
            .warnings
            .iter()
            .any(|w| w.contains("16.4") && w.contains("17.0") && w.contains("--no-runtime")),
        "expected bump warning: {:?}",
        res_16_4.side_by_side.warnings
    );
    let bumped_app = res_16_4.staged_app_path.unwrap();
    let (bumped_plist, _) = read_plist_preserving_format(&bumped_app.join("Info.plist")).unwrap();
    assert_eq!(
        bumped_plist
            .get("MinimumOSVersion")
            .and_then(|v| v.as_string()),
        Some("17.0")
    );
    let (src_plist, _) = read_plist_preserving_format(&src_app.join("Info.plist")).unwrap();
    assert_eq!(
        src_plist
            .get("MinimumOSVersion")
            .and_then(|v| v.as_string()),
        Some("16.4")
    );
    assert!(verify_signature_pure(&bumped_app).unwrap().valid);
    let cs_16_4 = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&bumped_app)
        .output()
        .expect("codesign verify bumped 16.4 app");
    assert!(
        cs_16_4.status.success(),
        "codesign failed on bumped 16.4 app: {}",
        String::from_utf8_lossy(&cs_16_4.stderr)
    );

    // 8. Explicit target device running iOS 16.4 -> fails closed with XCLOOM-RUNTIME-MIN-IOS!
    let err_dev_16_4 = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &root.join("should-not-exist-16-4.ipa"),
        stage_dir: None,
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir.clone()),
            include_overlay: true,
            expected_source_sha256: Some(src_sha.clone()),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: Some("16.4".into()),
        require_device_installable: false,
    })
    .unwrap_err()
    .to_string();
    assert!(
        err_dev_16_4.contains(CODE_RUNTIME_MIN_IOS) && err_dev_16_4.contains("--no-runtime"),
        "{err_dev_16_4}"
    );

    // 9. iOS 15.0 + NoRuntime (even for an iOS 15.0 device!) succeeds, keeps 15.0, passes codesign.
    write_plist(&src_app, "15.0");
    let no_rt_stage = root.join("stage-15-0");
    let no_rt_ipa = root.join("MaclessOracle-15-0-nort.ipa");
    let no_rt_res = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &no_rt_ipa,
        stage_dir: Some(&no_rt_stage),
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::NoRuntime,
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: Some("15.0".into()),
        require_device_installable: false,
    })
    .expect("iOS 15.0 with NoRuntime must succeed");
    assert!(!no_rt_res.side_by_side.injected_runtime_dylib);
    let no_rt_app = no_rt_res.staged_app_path.unwrap();
    let (nort_plist, _) = read_plist_preserving_format(&no_rt_app.join("Info.plist")).unwrap();
    assert_eq!(
        nort_plist
            .get("MinimumOSVersion")
            .and_then(|v| v.as_string()),
        Some("15.0")
    );
    assert!(verify_signature_pure(&no_rt_app).unwrap().valid);
    let cs_nort = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&no_rt_app)
        .output()
        .expect("codesign verify NoRuntime app");
    assert!(
        cs_nort.status.success(),
        "codesign failed on NoRuntime app: {}",
        String::from_utf8_lossy(&cs_nort.stderr)
    );

    // 10. Negative check: stale expected_source_sha256 fails closed!
    write_plist(&src_app, "17.0");
    let stale_err = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &root.join("should-not-exist-stale.ipa"),
        stage_dir: None,
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir.clone()),
            include_overlay: true,
            expected_source_sha256: Some("0".repeat(64)),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: None,
        require_device_installable: false,
    })
    .unwrap_err()
    .to_string();
    assert!(
        stale_err.contains(CODE_PREBUILT_RUNTIME_INVALID) && stale_err.contains("source_sha256"),
        "{stale_err}"
    );

    // 11. Negative check: tampering 1 byte in libXCLoomDevOverlay.dylib fails closed!
    let mut ov_bytes = fs::read(&overlay_out).unwrap();
    let last = ov_bytes.len() - 1;
    ov_bytes[last] ^= 0x5A;
    fs::write(&overlay_out, &ov_bytes).unwrap();
    let tamper_err = repackage_app_to_dev_ipa_macless(&MaclessRepackageRequest {
        src_app: &src_app,
        out_ipa: &root.join("should-not-exist-tampered.ipa"),
        stage_dir: None,
        side_by_side: SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        runtime_mode: MaclessRuntimeMode::Prebuilt {
            runtime_dir: Some(prebuilt_dir),
            include_overlay: true,
            expected_source_sha256: Some(src_sha),
        },
        signing_material: &SigningMaterial::AdHoc,
        target_device_os: None,
        require_device_installable: false,
    })
    .unwrap_err()
    .to_string();
    assert!(
        tamper_err.contains(CODE_PREBUILT_RUNTIME_INVALID)
            && tamper_err.contains("SHA-256 mismatch"),
        "{tamper_err}"
    );
}
