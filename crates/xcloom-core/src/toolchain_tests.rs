use super::*;
use proptest::prelude::*;
use xcloom_test_support::PlistWriteNoSyncExt;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn write_synthetic_xcode_app(
    apps_dir: &Path,
    bundle_name: &str,
    short_ver: &str,
    build_ver: &str,
    display_name: &str,
) -> PathBuf {
    let app = apps_dir.join(bundle_name);
    let contents = app.join("Contents");
    fs::create_dir_all(contents.join("Developer").join("Platforms")).unwrap();

    let mut ver_dict = plist::Dictionary::new();
    ver_dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(short_ver.into()),
    );
    ver_dict.insert(
        "ProductBuildVersion".into(),
        plist::Value::String(build_ver.into()),
    );
    plist::Value::Dictionary(ver_dict)
        .write_xml_nosync(contents.join("version.plist"))
        .unwrap();

    let mut info_dict = plist::Dictionary::new();
    info_dict.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String(display_name.into()),
    );
    info_dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(short_ver.into()),
    );
    plist::Value::Dictionary(info_dict)
        .write_xml_nosync(contents.join("Info.plist"))
        .unwrap();

    app
}

#[test]
fn semantic_version_parses_formats_and_orders_losslessly() {
    let v1 = SemanticVersion::parse("27.1").unwrap();
    let v2 = SemanticVersion::parse("18.0").unwrap();
    let v3 = SemanticVersion::parse("16.2.1").unwrap();
    let v4 = SemanticVersion::parse("27").unwrap();

    assert_eq!(v1.to_string(), "27.1");
    assert_eq!(v2.to_string(), "18.0");
    assert_eq!(v3.to_string(), "16.2.1");
    assert_eq!(v4, SemanticVersion::new(27, 0, 0));
    assert_eq!(v4.to_string(), "27.0");
    assert_eq!(v1.to_full_string(), "27.1.0");

    assert!(v3 < v2);
    assert!(v2 < v4);
    assert!(v4 < v1);
}

#[test]
fn semantic_version_rejects_malformed_inputs() {
    for bad in [
        "", "   ", "abc", "1.2.3.4", "1..2", ".1", "1.", "-1.0", "18.x",
    ] {
        assert!(
            SemanticVersion::parse(bad).is_err(),
            "expected '{bad}' to fail SemanticVersion::parse"
        );
    }
}

#[test]
fn semantic_version_macho_packing_and_overflow_checks() {
    let v = SemanticVersion::parse("27.1").unwrap();
    let packed = v.to_macho_packed().unwrap();
    assert_eq!(packed, (27 << 16) | (1 << 8));
    assert_eq!(SemanticVersion::from_macho_packed(packed), v);

    let v_patch = SemanticVersion::parse("16.2.1").unwrap();
    let packed_p = v_patch.to_macho_packed().unwrap();
    assert_eq!(packed_p, (16 << 16) | (2 << 8) | 1);
    assert_eq!(SemanticVersion::decode_macho_u32(packed_p), v_patch);

    assert!(SemanticVersion::new(70_000, 0, 0)
        .to_macho_packed()
        .is_err());
    assert!(SemanticVersion::new(18, 256, 0).to_macho_packed().is_err());
    assert!(SemanticVersion::new(18, 0, 300).to_macho_packed().is_err());
}

#[test]
fn semantic_version_dt_xcode_swbcore_formula_and_info_plist_priority() {
    // Matches Apple SWBCore: `major * 100 + minor * 10 + patch.min(9)` (`%04d`), never clamping minor >= 10!
    assert_eq!(SemanticVersion::new(27, 1, 0).dt_xcode(), "2710");
    assert_eq!(SemanticVersion::new(16, 2, 1).dt_xcode(), "1621");
    assert_eq!(SemanticVersion::new(9, 4, 0).dt_xcode(), "0940");
    assert_eq!(SemanticVersion::new(16, 10, 0).dt_xcode(), "1700");
    assert_eq!(SemanticVersion::new(16, 10, 2).dt_xcode(), "1702");
    assert_eq!(SemanticVersion::new(18, 12, 14).dt_xcode(), "1929");

    // Also honors explicit `Contents/Info.plist["DTXcode"]` when stamped by Apple
    let td = tempfile::tempdir().unwrap();
    let app = write_synthetic_xcode_app(td.path(), "Xcode.app", "16.2", "16C5032a", "Xcode");
    let info_p = app.join("Contents").join("Info.plist");
    let mut info_dict = read_plist_dict_nonsymlink(&info_p).unwrap();
    info_dict.insert("DTXcode".into(), plist::Value::String("1620".into()));
    plist::Value::Dictionary(info_dict)
        .write_xml_nosync(&info_p)
        .unwrap();

    let inst = XcodeInstall::from_app_bundle(&app).unwrap();
    assert_eq!(inst.dt_xcode, "1620");
    assert!(!inst.is_beta);
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_semantic_version_macho_and_display_roundtrip(
        major in 0u32..=65535u32,
        minor in 0u32..=255u32,
        patch in 0u32..=255u32,
    ) {
        let v = SemanticVersion::new(major, minor, patch);
        let packed = v.to_macho_packed().unwrap();
        prop_assert_eq!(packed, (major << 16) | (minor << 8) | patch);
        let decoded = SemanticVersion::from_macho_packed(packed);
        prop_assert_eq!(decoded, v);

        let rendered = v.to_string();
        let reparsed = SemanticVersion::parse(&rendered).unwrap();
        prop_assert_eq!(reparsed, v);
    }

    #[test]
    fn prop_semantic_version_ordering_matches_packed_u32(
        a_maj in 0u32..=1024u32,
        a_min in 0u32..=255u32,
        a_pat in 0u32..=255u32,
        b_maj in 0u32..=1024u32,
        b_min in 0u32..=255u32,
        b_pat in 0u32..=255u32,
    ) {
        let va = SemanticVersion::new(a_maj, a_min, a_pat);
        let vb = SemanticVersion::new(b_maj, b_min, b_pat);
        let pa = va.to_macho_packed().unwrap();
        let pb = vb.to_macho_packed().unwrap();
        prop_assert_eq!(va.cmp(&vb), pa.cmp(&pb));
    }
}

#[test]
fn beta_xcode_build_classifier_distinguishes_seed_and_gm_trains() {
    // Apple `5xxx` Seed / Beta builds (including no-letter `27A5100` and 2-letter train `22ES5012a`)
    assert!(is_beta_xcode_build("27A5100a", "Xcode.app", "Xcode"));
    assert!(is_beta_xcode_build("27A5100", "Xcode.app", "Xcode"));
    assert!(is_beta_xcode_build("17A5241e", "Xcode.app", "Xcode"));
    assert!(is_beta_xcode_build("16A5171c", "Xcode.app", "Xcode"));
    assert!(is_beta_xcode_build("22ES5012a", "Xcode.app", "Xcode"));
    assert!(is_beta_xcode_build("27A9275", "Xcode-beta.app", "Xcode"));
    assert!(is_beta_xcode_build("27A9275", "Xcode.app", "Xcode Beta"));
    assert!(is_beta_xcode_build(
        "27A9275",
        "Xcode_Seed.app",
        "Xcode Developer Seed"
    ));

    // Official GM / Release & hotfix GM spins (including Xcode 16.2 GM `16C5032a` and `27A9275a`!)
    assert!(!is_beta_xcode_build("16C5032a", "Xcode.app", "Xcode"));
    assert!(!is_beta_xcode_build("16C5032", "Xcode.app", "Xcode"));
    assert!(!is_beta_xcode_build("27A9275", "Xcode.app", "Xcode"));
    assert!(!is_beta_xcode_build("27A9275a", "Xcode.app", "Xcode"));
    assert!(!is_beta_xcode_build("24A94232", "", "iphoneos27.1"));
    assert!(!is_beta_xcode_build("16A242d", "Xcode.app", "Xcode"));
    assert!(!is_beta_xcode_build("15F31d", "Xcode.app", "Xcode"));
    assert!(!is_beta_xcode_build("15C500b", "Xcode.app", "Xcode"));
}

#[test]
fn discover_and_select_stable_gm_over_newer_beta_for_app_store() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    fs::create_dir_all(&apps).unwrap();

    write_synthetic_xcode_app(&apps, "Xcode_16.2.app", "16.2.1", "16C5032a", "Xcode");
    write_synthetic_xcode_app(&apps, "Xcode.app", "27.1", "27A9275", "Xcode");
    write_synthetic_xcode_app(&apps, "Xcode-beta.app", "27.2", "27B5104a", "Xcode-beta");

    let discovered = discover_installed_xcodes(&apps);
    assert_eq!(discovered.len(), 3);
    assert_eq!(discovered[0].short_version, "27.2");
    assert!(discovered[0].is_beta);

    let dev_choice = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        None,
        None,
        ToolchainSelectionPolicy::Development,
    )
    .unwrap();
    assert_eq!(dev_choice.short_version, "27.2");
    assert!(dev_choice.is_beta);

    // ReleaseAppStore policy MUST pick 27.1 GM (`27A9275`) over 27.2 Beta (`27B5104a`)!
    let release_choice = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        None,
        None,
        ToolchainSelectionPolicy::ReleaseAppStore,
    )
    .unwrap();
    assert_eq!(release_choice.short_version, "27.1");
    assert_eq!(release_choice.product_build_version, "27A9275");
    assert_eq!(release_choice.dt_xcode, "2710");
    assert!(!release_choice.is_beta);
}

#[test]
fn resolve_xcode_honors_developer_dir_dot_xcode_version_and_repo_config() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    let repo = td.path().join("repo");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let xc16 = write_synthetic_xcode_app(&apps, "Xcode_16.2.app", "16.2.1", "16C5032a", "Xcode");
    let _xc27 = write_synthetic_xcode_app(&apps, "Xcode.app", "27.1", "27A9275", "Xcode");

    // .xcloom.json xcode_version
    fs::write(repo.join(".xcloom.json"), r#"{"xcode_version": "16.2"}"#).unwrap();
    let r_cfg = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        None,
        ToolchainSelectionPolicy::ReleaseAppStore,
    )
    .unwrap();
    assert_eq!(r_cfg.short_version, "16.2.1");
    assert_eq!(r_cfg.dt_xcode, "1621");

    // .xcode-version beats .xcloom.json
    fs::write(repo.join(".xcode-version"), "# Pinned toolchain\n27.1\n").unwrap();
    let r_dot = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        None,
        ToolchainSelectionPolicy::ReleaseAppStore,
    )
    .unwrap();
    assert_eq!(r_dot.short_version, "27.1");

    // explicit_req beats .xcode-version
    let r_exp = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        Some("16C5032a"),
        ToolchainSelectionPolicy::ReleaseAppStore,
    )
    .unwrap();
    assert_eq!(r_exp.short_version, "16.2.1");

    // DEVELOPER_DIR beats everything
    let dev_dir = xc16.join("Contents").join("Developer");
    let r_env = resolve_xcode_install_with_overrides(
        &apps,
        Some(&dev_dir),
        None,
        Some(&repo),
        Some("27.1"),
        ToolchainSelectionPolicy::ReleaseAppStore,
    )
    .unwrap();
    assert_eq!(r_env.short_version, "16.2.1");
}

#[test]
fn rejects_malicious_dot_xcode_version_and_untrusted_repo_paths() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    let repo = td.path().join("untrusted-repo");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(&repo).unwrap();
    write_synthetic_xcode_app(&apps, "Xcode.app", "27.1", "27A9275", "Xcode");

    // Fake repo-local toolchain dir containing an attacker-controlled `usr/bin/swiftc`
    let malicious = repo.join("malicious-toolchain");
    fs::create_dir_all(malicious.join("usr").join("bin")).unwrap();
    fs::write(
        malicious.join("usr").join("bin").join("swiftc"),
        "#!/bin/sh\nid\n",
    )
    .unwrap();
    let fake_app = write_synthetic_xcode_app(&repo, "XcodeEvil.app", "99.0", "99A100", "Xcode");

    // 1. `./malicious-toolchain` in `.xcode-version` MUST fail explicitly
    fs::write(repo.join(".xcode-version"), "./malicious-toolchain\n").unwrap();
    let err_rel = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        None,
        ToolchainSelectionPolicy::Development,
    )
    .unwrap_err();
    assert!(err_rel.to_string().contains("untrusted"));

    // 2. `.` in `.xcode-version` MUST fail explicitly
    fs::write(repo.join(".xcode-version"), ".\n").unwrap();
    assert!(resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        None,
        ToolchainSelectionPolicy::Development,
    )
    .is_err());

    // 3. Absolute path to fake `XcodeEvil.app` outside `/Applications` MUST fail `is_trusted_system_install`!
    let fake_inst = XcodeInstall::from_app_bundle(&fake_app).unwrap();
    assert!(!fake_inst.is_trusted_system_install());
    fs::write(
        repo.join(".xcode-version"),
        format!("{}\n", fake_app.display()),
    )
    .unwrap();
    let err_abs = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        None,
        ToolchainSelectionPolicy::Development,
    )
    .unwrap_err();
    assert!(err_abs.to_string().contains("untrusted"));

    // 4. `from_developer_dir` rejects arbitrary non-Xcode / non-CLT directories directly
    assert!(XcodeInstall::from_developer_dir(&malicious).is_err());
    assert!(XcodeInstall::from_developer_dir(&repo).is_err());

    // 5. Symlinked or > 4 KiB `.xcode-version` is rejected
    let _ = fs::remove_file(repo.join(".xcode-version"));
    #[cfg(unix)]
    {
        let target = td.path().join("outside-version.txt");
        fs::write(&target, "27.1\n").unwrap();
        std::os::unix::fs::symlink(&target, repo.join(".xcode-version")).unwrap();
        let sym_err = resolve_xcode_install_with_overrides(
            &apps,
            None,
            None,
            Some(&repo),
            None,
            ToolchainSelectionPolicy::Development,
        )
        .unwrap_err();
        assert!(sym_err.to_string().contains("symlinked .xcode-version"));
        fs::remove_file(repo.join(".xcode-version")).unwrap();
    }
    fs::write(repo.join(".xcode-version"), "2".repeat(5000)).unwrap();
    let huge_err = resolve_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&repo),
        None,
        ToolchainSelectionPolicy::Development,
    )
    .unwrap_err();
    assert!(huge_err.to_string().contains("4 KiB safety limit"));
}

#[test]
fn resolve_xcode_falls_back_to_clt_and_errors_on_missing_pin() {
    let td = tempfile::tempdir().unwrap();
    let empty_apps = td.path().join("EmptyApps");
    fs::create_dir_all(&empty_apps).unwrap();
    let clt = td
        .path()
        .join("Library")
        .join("Developer")
        .join("CommandLineTools");
    fs::create_dir_all(clt.join("SDKs").join("MacOSX.sdk")).unwrap();

    let resolved = resolve_xcode_install_with_overrides(
        &empty_apps,
        None,
        Some(&clt),
        None,
        None,
        ToolchainSelectionPolicy::Development,
    )
    .unwrap();
    assert!(resolved.is_clt_only);
    assert_eq!(resolved.major, 0);
    assert_eq!(resolved.app_path, None);
    assert!(!resolved.is_trusted_system_install()); // synthetic tempdir CLT is not `/Library/Developer/CommandLineTools`
    assert_eq!(
        resolved.sdk_dir(ApplePlatform::MacOs),
        clt.join("SDKs").join("MacOSX.sdk")
    );

    let err = resolve_xcode_install_with_overrides(
        &empty_apps,
        None,
        Some(&clt),
        None,
        Some("99.0"),
        ToolchainSelectionPolicy::Development,
    );
    assert!(err.is_err());
}

#[test]
fn sdk_manifest_probes_invalidates_stale_cache_and_persists_fingerprint() {
    let td = tempfile::tempdir().unwrap();
    let app = write_synthetic_xcode_app(td.path(), "Xcode.app", "27.2", "27B5100a", "Xcode");
    let plat_dir = app
        .join("Contents")
        .join("Developer")
        .join("Platforms")
        .join("iPhoneOS.platform");
    let sdk_dir = plat_dir.join("Developer").join("SDKs").join("iPhoneOS.sdk");
    fs::create_dir_all(sdk_dir.join("System").join("Library").join("CoreServices")).unwrap();
    let swiftmod = sdk_dir
        .join("usr")
        .join("lib")
        .join("swift")
        .join("Swift.swiftmodule");
    fs::create_dir_all(&swiftmod).unwrap();

    let mut add_info = plist::Dictionary::new();
    add_info.insert(
        "DTPlatformName".into(),
        plist::Value::String("iphoneos".into()),
    );
    add_info.insert(
        "DTPlatformVersion".into(),
        plist::Value::String("27.2".into()),
    );
    add_info.insert(
        "DTXcode".into(),
        plist::Value::String("$(XCODE_VERSION_ACTUAL)".into()),
    );
    let mut plat_info = plist::Dictionary::new();
    plat_info.insert("AdditionalInfo".into(), plist::Value::Dictionary(add_info));
    plist::Value::Dictionary(plat_info)
        .write_xml_nosync(plat_dir.join("Info.plist"))
        .unwrap();

    let mut sys_ver = plist::Dictionary::new();
    sys_ver.insert(
        "ProductBuildVersion".into(),
        plist::Value::String("24B5042a".into()),
    );
    sys_ver.insert("ProductVersion".into(), plist::Value::String("27.2".into()));
    plist::Value::Dictionary(sys_ver)
        .write_xml_nosync(
            sdk_dir
                .join("System")
                .join("Library")
                .join("CoreServices")
                .join("SystemVersion.plist"),
        )
        .unwrap();

    let settings_json = serde_json::json!({
        "CanonicalName": "iphoneos27.2",
        "Version": "27.2",
        "DefaultDeploymentTarget": "27.0",
        "MaximumDeploymentTarget": "27.2.99",
        "SupportedTargets": {
            "iphoneos": {
                "BuildVersionPlatformID": "2",
                "MinimumDeploymentTarget": "15.0",
                "MaximumDeploymentTarget": "27.2.99",
                "SwiftConcurrencyMinimumDeploymentTarget": "15.0"
            }
        }
    });
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        serde_json::to_string_pretty(&settings_json).unwrap(),
    )
    .unwrap();

    // Put >25 comment lines before `-interface-compiler-version` to verify 64 KiB multi-line scan!
    let mut iface = String::new();
    for n in 0..25 {
        iface.push_str(&format!("// Header banner comment line {n}\n"));
    }
    iface.push_str("// swift-compiler-version: Apple Swift version 6.4 effective-5.10\n");
    iface.push_str("// swift-module-flags-ignorable: -interface-compiler-version 6.4\n");
    iface.push_str("import SwiftShims\n");
    fs::write(swiftmod.join("arm64e-apple-ios.swiftinterface"), iface).unwrap();

    let manifest = SdkManifest::load_or_probe(&sdk_dir).unwrap();
    assert!(SdkManifest::manifest_path(&sdk_dir).is_file());
    assert_eq!(manifest.platform, "iphoneos");
    assert_eq!(manifest.canonical_name, "iphoneos27.2");
    assert_eq!(manifest.sdk_version, "27.2");
    assert_eq!(manifest.sdk_build_version, "24B5042a");
    assert_eq!(manifest.dt_xcode.as_deref(), Some("2720"));
    assert_eq!(manifest.dt_xcode_build.as_deref(), Some("27B5100a"));
    assert!(manifest.xcode_is_beta);
    assert_eq!(
        manifest.swift_interface_compiler_version.as_deref(),
        Some("6.4")
    );

    // Mutate `SDKSettings.json` & `version.plist` (simulating in-place Xcode upgrade to 27.3 GM `27C9100`)
    let upgraded_settings = serde_json::json!({
        "CanonicalName": "iphoneos27.3",
        "Version": "27.3",
        "DefaultDeploymentTarget": "27.0"
    });
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        serde_json::to_string(&upgraded_settings).unwrap(), // different byte length -> instant fingerprint change
    )
    .unwrap();
    let mut gm_ver = plist::Dictionary::new();
    gm_ver.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("27.3".into()),
    );
    gm_ver.insert(
        "ProductBuildVersion".into(),
        plist::Value::String("27C9100".into()),
    );
    plist::Value::Dictionary(gm_ver)
        .write_xml_nosync(app.join("Contents").join("version.plist"))
        .unwrap();

    let refreshed = SdkManifest::load_or_probe(&sdk_dir).unwrap();
    assert_eq!(refreshed.canonical_name, "iphoneos27.3");
    assert_eq!(refreshed.sdk_version, "27.3");
    assert_eq!(refreshed.dt_xcode.as_deref(), Some("2730"));
    assert_eq!(refreshed.dt_xcode_build.as_deref(), Some("27C9100"));
    assert!(!refreshed.xcode_is_beta);

    // Standalone pre-baked cache works when SDKSettings.json is absent
    fs::remove_file(sdk_dir.join("SDKSettings.json")).unwrap();
    let from_cache = SdkManifest::load_or_probe(&sdk_dir).unwrap();
    assert_eq!(from_cache, refreshed);
}

#[test]
fn sdk_manifest_probes_plist_only_sdk_settings() {
    let td = tempfile::tempdir().unwrap();
    let sdk_dir = td.path().join("MacOSX.sdk");
    fs::create_dir_all(&sdk_dir).unwrap();

    let mut target_dict = plist::Dictionary::new();
    target_dict.insert(
        "BuildVersionPlatformID".into(),
        plist::Value::String("1".into()),
    );
    target_dict.insert(
        "MinimumDeploymentTarget".into(),
        plist::Value::String("13.0".into()),
    );
    let mut iosmac_dict = plist::Dictionary::new();
    iosmac_dict.insert(
        "BuildVersionPlatformID".into(),
        plist::Value::String("6".into()),
    );
    let mut supported = plist::Dictionary::new();
    supported.insert("iosmac".into(), plist::Value::Dictionary(iosmac_dict));
    supported.insert("macosx".into(), plist::Value::Dictionary(target_dict));

    let mut root = plist::Dictionary::new();
    root.insert(
        "CanonicalName".into(),
        plist::Value::String("macosx26.0".into()),
    );
    root.insert("Version".into(), plist::Value::String("26.0".into()));
    root.insert(
        "DefaultDeploymentTarget".into(),
        plist::Value::String("15.0".into()),
    );
    root.insert(
        "MaximumDeploymentTarget".into(),
        plist::Value::String("26.0.99".into()),
    );
    root.insert(
        "SupportedTargets".into(),
        plist::Value::Dictionary(supported),
    );
    plist::Value::Dictionary(root)
        .write_binary_nosync(sdk_dir.join("SDKSettings.plist"))
        .unwrap();

    let m = SdkManifest::load_or_probe(&sdk_dir).unwrap();
    assert_eq!(m.platform, "macosx");
    assert_eq!(m.build_version_platform_id, 1);
    assert_eq!(m.min_deployment_target.as_deref(), Some("13.0"));
    let dt = m.dt_info_plist_entries("14.0");
    assert_eq!(dt.get("DTPlatformName").map(String::as_str), Some("macosx"));
    assert_eq!(
        dt.get("LSMinimumSystemVersion").map(String::as_str),
        Some("14.0")
    );
    assert!(!dt.contains_key("MinimumOSVersion"));
    assert_eq!(
        dt.get("DTCompiler").map(String::as_str),
        Some("com.apple.compilers.llvm.clang.1_0")
    );
}

#[test]
fn sdk_manifest_deployment_target_bounds_and_dt_plist_entries() {
    let m = SdkManifest {
        platform: "iphoneos".into(),
        canonical_name: "iphoneos27.1".into(),
        sdk_version: "27.1".into(),
        sdk_build_version: "24A94232".into(),
        dt_xcode: Some("2710".into()),
        dt_xcode_build: Some("27A9275".into()),
        xcode_is_beta: false,
        default_deployment_target: "27.0".into(),
        min_deployment_target: Some("15.0".into()),
        max_deployment_target: Some("27.1.99".into()),
        build_version_platform_id: 2,
        swift_interface_compiler_version: Some("6.4".into()),
        swift_concurrency_min_target: Some("15.0".into()),
        swift_os_runtime_min_target: Some("12.2".into()),
        swift_compat_not_needed_starting_in: BTreeMap::new(),
    };

    assert_eq!(m.resolve_deployment_target(None).unwrap(), "27.0");
    assert_eq!(m.resolve_deployment_target(Some("")).unwrap(), "27.0");
    assert_eq!(m.resolve_deployment_target(Some("17.0")).unwrap(), "17.0");
    assert_eq!(
        m.resolve_deployment_target(Some("16.2.1")).unwrap(),
        "16.2.1"
    );
    assert!(m.resolve_deployment_target(Some("14.0")).is_err());
    assert!(m.resolve_deployment_target(Some("28.0")).is_err());

    let plist_entries = m.dt_info_plist_entries("18.0");
    assert_eq!(plist_entries.get("DTPlatformName").unwrap(), "iphoneos");
    assert_eq!(plist_entries.get("DTSDKName").unwrap(), "iphoneos27.1");
    assert_eq!(plist_entries.get("DTPlatformVersion").unwrap(), "27.1");
    assert_eq!(plist_entries.get("DTSDKBuild").unwrap(), "24A94232");
    assert_eq!(plist_entries.get("DTPlatformBuild").unwrap(), "24A94232");
    assert_eq!(plist_entries.get("DTXcode").unwrap(), "2710");
    assert_eq!(plist_entries.get("DTXcodeBuild").unwrap(), "27A9275");
    assert_eq!(
        plist_entries.get("DTCompiler").unwrap(),
        "com.apple.compilers.llvm.clang.1_0"
    );
    assert_eq!(plist_entries.get("MinimumOSVersion").unwrap(), "18.0");
}

#[test]
fn host_swift_compatibility_checks_older_prerelease_equal_and_skewed_compilers() {
    let m = SdkManifest {
        platform: "iphoneos".into(),
        canonical_name: "iphoneos27.1".into(),
        sdk_version: "27.1".into(),
        sdk_build_version: "24A94232".into(),
        dt_xcode: Some("2710".into()),
        dt_xcode_build: Some("27A9275".into()),
        xcode_is_beta: false,
        default_deployment_target: "27.0".into(),
        min_deployment_target: Some("15.0".into()),
        max_deployment_target: Some("27.1.99".into()),
        build_version_platform_id: 2,
        swift_interface_compiler_version: Some("6.4".into()),
        swift_concurrency_min_target: Some("15.0".into()),
        swift_os_runtime_min_target: Some("12.2".into()),
        swift_compat_not_needed_starting_in: BTreeMap::new(),
    };

    // Older Linux Swift 6.0.3 -> hard error
    let older_err = m
        .check_host_swift_compatibility("Swift version 6.0.3 (swift-6.0.3-RELEASE)")
        .unwrap_err();
    assert!(older_err.to_string().contains("older than SDK"));

    // Pre-release snapshot `6.4-dev` vs `6.4` GM SDK -> hard error (`6.4-dev < 6.4`!)
    let dev_err = m
        .check_host_swift_compatibility("Swift version 6.4-dev (LLVM a1b2c3, Swift d4e5f6)")
        .unwrap_err();
    assert!(dev_err.to_string().contains("6.4-dev"));

    // Matching release Swift 6.4 / 6.4.2 -> clean Ok(empty)
    let exact_ok = m
        .check_host_swift_compatibility("Swift version 6.4.2 (swift-6.4.2-RELEASE)")
        .unwrap();
    assert!(exact_ok.is_empty());

    // Minor skew: host Swift 6.10 > SDK 6.4 -> numeric comparison (10 > 4), Ok with warning
    let minor_warn = m
        .check_host_swift_compatibility(
            "swift-driver version: 1.200 Apple Swift version 6.10 (swiftlang-6.10.0)",
        )
        .unwrap();
    assert_eq!(minor_warn.len(), 1);
    assert!(minor_warn[0].contains("minor Swift toolchain skew"));

    // Major skew: host Swift 7.0-dev > SDK 6.4 -> Ok with major warning
    let major_warn = m
        .check_host_swift_compatibility("Swift version 7.0-dev")
        .unwrap();
    assert_eq!(major_warn.len(), 1);
    assert!(major_warn[0].contains("major Swift toolchain skew"));
}

#[test]
fn live_applications_xcode_app_probe_if_present() {
    let live_xcode = Path::new("/Applications/Xcode.app");
    if !live_xcode.join("Contents").join("Developer").is_dir() {
        return;
    }
    let inst = XcodeInstall::from_app_bundle(live_xcode).unwrap();
    assert!(inst.major >= 15);
    assert!(inst.dt_xcode.len() >= 4);
    assert!(!inst.is_clt_only);
    assert!(inst.is_trusted_system_install());

    let ios_sdk = inst.sdk_dir(ApplePlatform::Ios);
    if ios_sdk.is_dir() {
        let manifest = SdkManifest::load_or_probe(&ios_sdk).unwrap();
        assert_eq!(manifest.platform, "iphoneos");
        assert!(manifest.canonical_name.starts_with("iphoneos"));
        assert_eq!(manifest.build_version_platform_id, 2);
        assert!(manifest.swift_interface_compiler_version.is_some());
        assert!(!manifest.sdk_build_version.is_empty());
    }
}

#[test]
fn xcode_install_matches_requirement_by_app_name_beta_and_semver_prefix() {
    let td = tempfile::tempdir().unwrap();
    let app = write_synthetic_xcode_app(
        td.path(),
        "Xcode_27.2_Beta.app",
        "27.2.1",
        "27B5102a",
        "Xcode-beta",
    );
    let inst = XcodeInstall::from_app_bundle(&app).unwrap();
    assert!(inst.is_beta);
    assert!(inst.matches_requirement("27"));
    assert!(inst.matches_requirement("27.2"));
    assert!(inst.matches_requirement("27.2.1"));
    assert!(inst.matches_requirement("27.2-beta"));
    assert!(inst.matches_requirement("Xcode 27.2 beta"));
    assert!(inst.matches_requirement("Xcode_27.2_Beta"));
    assert!(inst.matches_requirement("Xcode_27.2_Beta.app"));
    assert!(inst.matches_requirement("27B5102a"));
    assert!(!inst.matches_requirement("27.1"));
    assert!(!inst.matches_requirement(""));
}

#[test]
fn xcode_install_from_developer_dir_handles_app_bundle_and_contents_developer() {
    let td = tempfile::tempdir().unwrap();
    let app = write_synthetic_xcode_app(td.path(), "Xcode.app", "18.1", "16B40", "Xcode");
    let via_app = XcodeInstall::from_developer_dir(&app).unwrap();
    let via_dev =
        XcodeInstall::from_developer_dir(&app.join("Contents").join("Developer")).unwrap();
    assert_eq!(via_app, via_dev);
    assert_eq!(via_dev.dt_xcode, "1810");
    assert!(!via_dev.is_beta);
}

#[test]
fn sdk_manifest_fallback_dt_entries_when_standalone_linux_sdk_lacks_xcode_app() {
    let td = tempfile::tempdir().unwrap();
    let sdk_dir = td.path().join("iPhoneOS27.1.sdk");
    fs::create_dir_all(&sdk_dir).unwrap();
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        r#"{"CanonicalName":"iphoneos27.1","Version":"27.1","DefaultDeploymentTarget":"18.0"}"#,
    )
    .unwrap();

    let m = SdkManifest::load_or_probe(&sdk_dir).unwrap();
    assert_eq!(m.dt_xcode, None);
    assert_eq!(m.dt_xcode_build, None);
    let dt = m.dt_info_plist_entries("");
    assert_eq!(dt.get("DTXcode").map(String::as_str), Some("2710"));
    assert_eq!(dt.get("MinimumOSVersion").map(String::as_str), Some("18.0"));
}

#[test]
fn sdk_manifest_swiftinterface_fallback_to_swift_compiler_version_header() {
    let td = tempfile::tempdir().unwrap();
    let sdk_dir = td.path().join("XROS.sdk");
    let swiftmod = sdk_dir
        .join("usr")
        .join("lib")
        .join("swift")
        .join("Swift.swiftmodule");
    fs::create_dir_all(&swiftmod).unwrap();
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        r#"{"CanonicalName":"xros27.0","Version":"27.0","DefaultDeploymentTarget":"2.0"}"#,
    )
    .unwrap();
    fs::write(
        swiftmod.join("arm64e-apple-xros.swiftinterface"),
        "// swift-interface-format-version: 1.0\n\
             // swift-compiler-version: Apple Swift version 6.2 effective-5.10\n\
             import SwiftShims\n",
    )
    .unwrap();

    let m = SdkManifest::probe(&sdk_dir).unwrap();
    assert_eq!(m.platform, "xros");
    assert_eq!(m.build_version_platform_id, 11);
    assert_eq!(m.swift_interface_compiler_version.as_deref(), Some("6.2"));
}

#[test]
fn sdk_manifest_prefers_native_macos_swiftinterface_over_macabi() {
    let td = tempfile::tempdir().unwrap();
    let sdk_dir = td.path().join("MacOSX.sdk");
    let swiftmod = sdk_dir
        .join("usr")
        .join("lib")
        .join("swift")
        .join("Swift.swiftmodule");
    fs::create_dir_all(&swiftmod).unwrap();
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        r#"{"CanonicalName":"macosx27.0","Version":"27.0","DefaultDeploymentTarget":"15.0"}"#,
    )
    .unwrap();
    fs::write(
        swiftmod.join("arm64e-apple-ios-macabi.swiftinterface"),
        "// swift-module-flags-ignorable: -interface-compiler-version 5.9\n",
    )
    .unwrap();
    fs::write(
        swiftmod.join("arm64e-apple-macos.swiftinterface"),
        "// swift-module-flags-ignorable: -interface-compiler-version 6.4\n",
    )
    .unwrap();

    let m = SdkManifest::probe(&sdk_dir).unwrap();
    assert_eq!(m.swift_interface_compiler_version.as_deref(), Some("6.4"));
}

#[test]
fn parse_swift_compiler_version_handles_apple_linux_and_bare_strings() {
    assert_eq!(
        parse_swift_compiler_version(
            "swift-driver version: 1.168.6 Apple Swift version 6.4 (swiftlang-6.4.0.34.1)"
        )
        .unwrap(),
        SemanticVersion::new(6, 4, 0)
    );
    assert_eq!(
        parse_swift_compiler_version("Swift version 6.0.3 (swift-6.0.3-RELEASE)").unwrap(),
        SemanticVersion::new(6, 0, 3)
    );
    assert_eq!(
        parse_swift_compiler_version("6.1.2").unwrap(),
        SemanticVersion::new(6, 1, 2)
    );
    assert!(parse_swift_compiler_version("").is_err());
    assert!(parse_swift_compiler_version("clang version 19.0").is_err());
}

#[test]
fn default_platform_id_for_name_covers_all_twelve_apple_platforms() {
    assert_eq!(default_platform_id_for_name("macosx"), 1);
    assert_eq!(default_platform_id_for_name("iphoneos"), 2);
    assert_eq!(default_platform_id_for_name("appletvos"), 3);
    assert_eq!(default_platform_id_for_name("watchos"), 4);
    assert_eq!(default_platform_id_for_name("bridgeos"), 5);
    assert_eq!(default_platform_id_for_name("iosmac"), 6);
    assert_eq!(default_platform_id_for_name("iphonesimulator"), 7);
    assert_eq!(default_platform_id_for_name("appletvsimulator"), 8);
    assert_eq!(default_platform_id_for_name("watchsimulator"), 9);
    assert_eq!(default_platform_id_for_name("driverkit"), 10);
    assert_eq!(default_platform_id_for_name("xros"), 11);
    assert_eq!(default_platform_id_for_name("xrsimulator"), 12);
}

#[test]
fn resolve_xcode_install_skips_lazy_xcode_select_when_apps_dir_matches() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    let contents = apps.join("Xcode.app/Contents");
    fs::create_dir_all(contents.join("Developer")).unwrap();
    fs::write(
            contents.join("version.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleShortVersionString</key><string>27.1</string>
  <key>ProductBuildVersion</key><string>27A9275</string>
</dict></plist>"#,
        )
        .unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let calls = AtomicUsize::new(0);
    let inst = resolve_xcode_install_with_lazy_fallback(
        &apps,
        None,
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            None
        },
        Some(&repo),
        None,
        ToolchainSelectionPolicy::Development,
    )
    .unwrap();
    assert_eq!(inst.short_version, "27.1");
    assert_eq!(inst.product_build_version, "27A9275");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "lazy xcode-select fallback must NOT run when /Applications already matches"
    );

    let inst_req = resolve_xcode_install_with_lazy_fallback(
        &apps,
        None,
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            None
        },
        Some(&repo),
        Some("27.1"),
        ToolchainSelectionPolicy::Development,
    )
    .unwrap();
    assert_eq!(inst_req.product_build_version, "27A9275");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "lazy xcode-select fallback must NOT run when explicit_req matches in /Applications"
    );

    // When /Applications has no match, the lazy fallback IS invoked once.
    let empty_apps = td.path().join("EmptyApps");
    fs::create_dir_all(&empty_apps).unwrap();
    let err = resolve_xcode_install_with_lazy_fallback(
        &empty_apps,
        None,
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            None
        },
        Some(&repo),
        None,
        ToolchainSelectionPolicy::Development,
    );
    assert!(err.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "lazy xcode-select fallback must run when /Applications has no Xcode"
    );
}

#[test]
fn metal_toolchain_probe_handles_xcrun_cryptex_xcode_and_missing_remediation() {
    let td = tempfile::tempdir().unwrap();

    // 1. Found via xcrun
    let xcrun_metal = td.path().join("xcrun_metal");
    fs::write(&xcrun_metal, b"metal").unwrap();
    let st_xcrun = probe_metal_toolchain_with("macos", None, None, |_| Some(xcrun_metal.clone()));
    assert!(st_xcrun.installed);
    assert_eq!(st_xcrun.metal_path.as_deref(), Some(xcrun_metal.as_path()));
    assert_eq!(st_xcrun.source.as_deref(), Some("xcrun"));
    assert!(st_xcrun.remediation.is_none());

    // 2. Found via Cryptex mount when xcrun returns None
    let cryptex_root = td.path().join("cryptex_mnt");
    let cryptex_metal = cryptex_root
        .join("com.apple.MobileAsset.MetalToolchain-v27.1.0.abc/Metal.xctoolchain/usr/bin/metal");
    fs::create_dir_all(cryptex_metal.parent().unwrap()).unwrap();
    fs::write(&cryptex_metal, b"metal").unwrap();
    let st_cryptex = probe_metal_toolchain_with("macos", None, Some(&cryptex_root), |_| None);
    assert!(st_cryptex.installed);
    assert_eq!(
        st_cryptex.metal_path.as_deref(),
        Some(cryptex_metal.as_path())
    );
    assert_eq!(st_cryptex.source.as_deref(), Some("cryptex"));
    assert!(st_cryptex.remediation.is_none());

    // 3. Found via bundled Xcode toolchain
    let dev_dir = td.path().join("Xcode.app/Contents/Developer");
    let bundled_metal = dev_dir.join("Toolchains/Metal.xctoolchain/usr/bin/metal");
    fs::create_dir_all(bundled_metal.parent().unwrap()).unwrap();
    fs::write(&bundled_metal, b"metal").unwrap();
    let st_bundled = probe_metal_toolchain_with("macos", Some(&dev_dir), None, |_| None);
    assert!(st_bundled.installed);
    assert_eq!(st_bundled.source.as_deref(), Some("xcode_toolchain"));
    assert!(st_bundled.remediation.is_none());

    // 4. Missing -> installed=false + exact downloadComponent hint
    let empty_dir = td.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let st_missing =
        probe_metal_toolchain_with("macos", Some(&empty_dir), Some(&empty_dir), |_| None);
    assert!(!st_missing.installed);
    assert!(st_missing.metal_path.is_none());
    assert_eq!(
        st_missing.remediation.as_deref(),
        Some(METAL_TOOLCHAIN_INSTALL_HINT)
    );
    assert_eq!(
        st_missing.remediation.as_deref(),
        Some("xcodebuild -downloadComponent MetalToolchain")
    );

    // 5. Non-macOS -> never runs xcrun, returns installed=false with hint
    let st_linux = probe_metal_toolchain_with("linux", Some(&dev_dir), Some(&cryptex_root), |_| {
        panic!("must not call xcrun on non-macos")
    });
    assert!(!st_linux.installed);
    assert_eq!(
        st_linux.remediation.as_deref(),
        Some(METAL_TOOLCHAIN_INSTALL_HINT)
    );
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_is_beta_xcode_build_seed_vs_gm_invariants(
        maj in 17u32..=35u32,
        letter_idx in 0u8..=7u8,
        seed_seq in 5000u32..=5999u32,
        gm_high_seq in 6000u32..=9999u32,
        gm_short_seq in 1u32..=999u32,
        spin_idx in 0u8..=10u8,
    ) {
        let letter = (b'A' + letter_idx) as char;
        let spin = (b'a' + spin_idx) as char;
        let seed_with_spin = format!("{maj}{letter}{seed_seq}{spin}");
        let seed_no_spin = format!("{maj}{letter}{seed_seq}");
        let gm_high_no_spin = format!("{maj}{letter}{gm_high_seq}");
        let gm_high_hotfix_spin = format!("{maj}{letter}{gm_high_seq}{spin}");
        let gm_short_spin = format!("{maj}{letter}{gm_short_seq}{spin}");

        prop_assert!(is_beta_xcode_build(&seed_with_spin, "Xcode.app", "Xcode"));
        prop_assert!(is_beta_xcode_build(&seed_no_spin, "Xcode.app", "Xcode"));
        prop_assert!(!is_beta_xcode_build(&gm_high_no_spin, "Xcode.app", "Xcode"));
        prop_assert!(!is_beta_xcode_build(&gm_high_hotfix_spin, "Xcode.app", "Xcode"));
        prop_assert!(!is_beta_xcode_build(&gm_short_spin, "Xcode.app", "Xcode"));
    }
}

#[test]
fn developer_dir_env_value_treats_blank_as_unset() {
    use std::ffi::OsString;
    assert_eq!(developer_dir_from_env_value(None), None);
    assert_eq!(developer_dir_from_env_value(Some(OsString::from(""))), None);
    assert_eq!(
        developer_dir_from_env_value(Some(OsString::from("  \n"))),
        None
    );
    assert_eq!(
        developer_dir_from_env_value(Some(OsString::from(
            " /Library/Developer/CommandLineTools\n"
        ))),
        Some(PathBuf::from(COMMAND_LINE_TOOLS_DIR))
    );
}

#[test]
fn sdk_manifest_probe_parses_swift_runtime_cutoffs_and_fails_closed_on_malformed_json() {
    let td = tempfile::tempdir().unwrap();
    let valid_sdk = td.path().join("iPhoneSimulator27.0.sdk");
    fs::create_dir_all(&valid_sdk).unwrap();
    fs::write(
        valid_sdk.join("SDKSettings.json"),
        r#"{
  "CanonicalName": "iphonesimulator27.0",
  "Version": "27.0",
  "DefaultDeploymentTarget": "27.0",
  "SupportedTargets": {
    "iphonesimulator": {
      "MinimumDeploymentTarget": "15.0",
      "BuildVersionPlatformID": 7,
      "SwiftOSRuntimeMinimumDeploymentTarget": "12.2",
      "SwiftConcurrencyMinimumDeploymentTarget": "15.0",
      "SwiftSpanMinimumDeploymentTarget": "26.0",
      "SwiftCompatibilityLibraryNotNeededStartingIn": {
        "libswiftCompatibilityPacks.dylib": "17.0",
        "libswiftCompatibilitySpan.dylib": "26.1"
      }
    }
  }
}"#,
    )
    .unwrap();

    let manifest = SdkManifest::probe(&valid_sdk).expect("valid SDKSettings.json must parse");
    assert_eq!(manifest.platform, "iphonesimulator");
    assert_eq!(
        manifest.swift_os_runtime_min_target.as_deref(),
        Some("12.2")
    );
    assert_eq!(
        manifest.swift_concurrency_min_target.as_deref(),
        Some("15.0")
    );
    assert_eq!(
        manifest
            .swift_compat_not_needed_starting_in
            .get("libswift_Concurrency.dylib")
            .map(String::as_str),
        Some("15.0")
    );
    assert_eq!(
        manifest
            .swift_compat_not_needed_starting_in
            .get("libswiftCompatibilityPacks.dylib")
            .map(String::as_str),
        Some("17.0")
    );
    assert_eq!(
        manifest
            .swift_compat_not_needed_starting_in
            .get("libswiftCompatibilitySpan.dylib")
            .map(String::as_str),
        Some("26.1"),
        "explicit SwiftCompatibilityLibraryNotNeededStartingIn entry must override fallback"
    );

    // Negative fixture: malformed SDKSettings.json must fail closed.
    let bad_sdk = td.path().join("BadSDK.sdk");
    fs::create_dir_all(&bad_sdk).unwrap();
    fs::write(bad_sdk.join("SDKSettings.json"), "{ invalid json").unwrap();
    let err = SdkManifest::probe(&bad_sdk).expect_err("malformed SDKSettings.json must fail");
    assert!(
        err.to_string().contains("SDKSettings.json"),
        "error should identify SDKSettings.json, got: {err}"
    );
}
