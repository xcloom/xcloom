use super::*;

#[test]
fn macos_app_uses_standard_contents_hierarchy_and_ios_stays_flat() {
    let app = Path::new("/tmp/Demo.app");

    let mac = AppBundleLayout::new(app, "Demo", ApplePlatform::MacOs);
    assert!(mac.is_macos);
    assert_eq!(mac.contents_root, app.join("Contents"));
    assert_eq!(mac.exec_path, app.join("Contents/MacOS/Demo"));
    assert_eq!(mac.resources_dir, app.join("Contents/Resources"));
    assert_eq!(mac.frameworks_dir, app.join("Contents/Frameworks"));
    assert_eq!(mac.frameworks_key_prefix, "Contents/Frameworks");
    assert_eq!(mac.info_plist_path, app.join("Contents/Info.plist"));
    assert_eq!(mac.pkg_info_path, app.join("Contents/PkgInfo"));
    assert_eq!(
        mac.code_resources_path,
        app.join("Contents/_CodeSignature/CodeResources")
    );

    let ios = AppBundleLayout::new(app, "Demo", ApplePlatform::Ios);
    assert!(!ios.is_macos);
    assert_eq!(ios.contents_root, app);
    assert_eq!(ios.exec_path, app.join("Demo"));
    assert_eq!(ios.resources_dir, app);
    assert_eq!(ios.frameworks_dir, app.join("Frameworks"));
    assert_eq!(ios.frameworks_key_prefix, "Frameworks");
    assert_eq!(ios.info_plist_path, app.join("Info.plist"));
    assert_eq!(ios.pkg_info_path, app.join("PkgInfo"));
    assert_eq!(
        ios.code_resources_path,
        app.join("_CodeSignature/CodeResources")
    );
}

#[test]
fn embedded_bundle_disk_path_and_pruning_handle_macos_contents_subdirs() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("MacDemo.app");
    let res = app.join("Contents/Resources");
    fs::create_dir_all(app.join("Contents/Frameworks/Old.framework")).unwrap();
    fs::create_dir_all(app.join("Contents/PlugIns/OldExt.appex")).unwrap();
    fs::create_dir_all(res.join("OldPkg_Core.bundle")).unwrap();
    fs::create_dir_all(res.join("OldCompanion.bundle")).unwrap();

    assert_eq!(
        embedded_bundle_disk_path(&app, &res, "Contents/Frameworks/Old.framework"),
        Some(app.join("Contents/Frameworks/Old.framework"))
    );
    assert_eq!(
        embedded_bundle_disk_path(&app, &res, "XCFrameworks/SDK.framework"),
        Some(app.join("Contents/Frameworks/SDK.framework"))
    );
    assert_eq!(
        embedded_bundle_disk_path(&app, &res, "XCFrameworkBundles/OldCompanion.bundle"),
        Some(res.join("OldCompanion.bundle"))
    );
    assert_eq!(
        embedded_bundle_disk_path(&app, &res, "OldPkg_Core.bundle"),
        Some(res.join("OldPkg_Core.bundle"))
    );

    let prev = BTreeMap::from([
        ("Contents/Frameworks/Old.framework".to_string(), "a".into()),
        ("Contents/PlugIns/OldExt.appex".to_string(), "b".into()),
        ("OldPkg_Core.bundle".to_string(), "c".into()),
        (
            "XCFrameworkBundles/OldCompanion.bundle".to_string(),
            "d".into(),
        ),
    ]);
    let next = BTreeMap::new();
    assert!(prune_stale_embedded_bundles(&app, &res, &prev, &next));
    assert!(!app.join("Contents/Frameworks/Old.framework").exists());
    assert!(!app.join("Contents/PlugIns/OldExt.appex").exists());
    assert!(!res.join("OldPkg_Core.bundle").exists());
    assert!(!res.join("OldCompanion.bundle").exists());
}

#[test]
fn codeless_framework_stub_triple_reads_info_plist_minimum_os_across_platforms() {
    use super::nested_embed::{codeless_framework_stub_triple, replace_triple_os_version};
    assert_eq!(
        replace_triple_os_version("arm64-apple-ios17.0-simulator", "100.0"),
        "arm64-apple-ios100.0-simulator"
    );
    assert_eq!(
        replace_triple_os_version("arm64-apple-ios18.0", "15.0"),
        "arm64-apple-ios15.0"
    );
    assert_eq!(
        replace_triple_os_version("arm64-apple-macos15.0", "13.5"),
        "arm64-apple-macos13.5"
    );
    assert_eq!(
        replace_triple_os_version("arm64-apple-ios17.0-simulator", "not-a-version"),
        "arm64-apple-ios17.0-simulator"
    );
    assert_eq!(
        replace_triple_os_version("arm64-apple-ios17.0-simulator", ""),
        "arm64-apple-ios17.0-simulator"
    );

    let td = tempfile::tempdir().unwrap();

    // iOS shallow framework with MinimumOSVersion = 100.0 (e.g. Sentry / Libass / FirebaseAnalytics).
    let ios_fw = td.path().join("Sentry.framework");
    fs::create_dir_all(&ios_fw).unwrap();
    fs::write(
        ios_fw.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.sentry.Sentry</string>
  <key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
  <key>MinimumOSVersion</key><string>100.0</string>
</dict></plist>"#,
    )
    .unwrap();
    assert_eq!(
        codeless_framework_stub_triple(&ios_fw, "arm64-apple-ios16.0-simulator"),
        "arm64-apple-ios100.0-simulator"
    );
    assert_eq!(
        codeless_framework_stub_triple(&ios_fw, "arm64-apple-ios16.0-macabi"),
        "arm64-apple-ios100.0-macabi"
    );

    // Without CFBundleSupportedPlatforms, Xcode falls back to the host target triple.
    let no_plat_fw = td.path().join("NoPlat.framework");
    fs::create_dir_all(&no_plat_fw).unwrap();
    fs::write(
        no_plat_fw.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>MinimumOSVersion</key><string>100.0</string>
</dict></plist>"#,
    )
    .unwrap();
    assert_eq!(
        codeless_framework_stub_triple(&no_plat_fw, "arm64-apple-ios17.0-simulator"),
        "arm64-apple-ios17.0-simulator"
    );

    // macOS deep versioned framework uses LSMinimumSystemVersion under Versions/Current/Resources.
    let mac_fw = td.path().join("DeepMac.framework");
    fs::create_dir_all(mac_fw.join("Versions/A/Resources")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("A", mac_fw.join("Versions/Current")).unwrap();
    fs::write(
        mac_fw.join("Versions/A/Resources/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>"#,
    )
    .unwrap();
    assert_eq!(
        codeless_framework_stub_triple(&mac_fw, "arm64-apple-macos15.0"),
        "arm64-apple-macos13.0"
    );

    // DriverKit uses OSMinimumDriverKitVersion.
    let dk_fw = td.path().join("Driver.framework");
    fs::create_dir_all(&dk_fw).unwrap();
    fs::write(
        dk_fw.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleSupportedPlatforms</key><array><string>DriverKit</string></array>
  <key>OSMinimumDriverKitVersion</key><string>22.0</string>
</dict></plist>"#,
    )
    .unwrap();
    assert_eq!(
        codeless_framework_stub_triple(&dk_fw, "arm64-apple-driverkit24.0"),
        "arm64-apple-driverkit22.0"
    );

    // Missing or malformed MinimumOSVersion falls back cleanly to host_triple.
    let missing_fw = td.path().join("NoMinOs.framework");
    fs::create_dir_all(&missing_fw).unwrap();
    fs::write(
        missing_fw.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>x</string></dict></plist>"#,
    )
    .unwrap();
    assert_eq!(
        codeless_framework_stub_triple(&missing_fw, "arm64-apple-ios17.0-simulator"),
        "arm64-apple-ios17.0-simulator"
    );
}
