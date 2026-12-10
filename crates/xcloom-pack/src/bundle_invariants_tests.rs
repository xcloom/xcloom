use super::*;
use xcloom_core::macho::{
    MachoOrderedDylibLoad, MachoSectionDescriptor, MH_DYLIB, MH_EXECUTE, PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR, PLATFORM_WATCHOSSIMULATOR,
};

fn dict_from(pairs: &[(&str, PlistValue)]) -> Dictionary {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).to_string(), v.clone());
    }
    d
}

fn s(v: &str) -> PlistValue {
    PlistValue::String(v.to_string())
}

fn arr_s(vals: &[&str]) -> PlistValue {
    PlistValue::Array(vals.iter().map(|v| s(v)).collect())
}

fn arr_i(vals: &[i64]) -> PlistValue {
    PlistValue::Array(
        vals.iter()
            .map(|v| PlistValue::Integer((*v).into()))
            .collect(),
    )
}

fn healthy_slice(
    filetype: u32,
    rpaths: Vec<String>,
    dylib_loads: Vec<MachoOrderedDylibLoad>,
    has_code_signature: bool,
) -> MachoSliceStructure {
    MachoSliceStructure {
        arch: "arm64".into(),
        filetype,
        flags: 0,
        id_dylib: None,
        dylib_loads,
        rpaths,
        has_lc_main: filetype == MH_EXECUTE,
        has_code_signature,
        sections: vec![MachoSectionDescriptor {
            segment: "__TEXT".into(),
            section: "__text".into(),
            flags: 0,
        }],
    }
}

fn healthy_snapshot() -> BundleTreeSnapshot {
    let root = InspectedBundle {
        rel_path: String::new(),
        kind: BundleKind::App,
        parent_bundle_rel: None,
        enclosing_exec_bundle_rel: None,
        inside_framework: false,
        info_plist: Some(dict_from(&[
            ("CFBundleIdentifier", s("com.example.demo")),
            ("CFBundleExecutable", s("Demo")),
            ("CFBundleSupportedPlatforms", arr_s(&["iPhoneSimulator"])),
            ("UIDeviceFamily", arr_i(&[1, 2])),
            (
                "UISupportedInterfaceOrientations~ipad",
                arr_s(&["UIInterfaceOrientationPortrait"]),
            ),
        ])),
        info_plist_error: None,
        exec_rel_path: Some("Demo".into()),
        exec_exists: true,
        exec_not_macho: false,
        exec_build_versions: Some(Ok(vec![MachoBuildVersion {
            arch: "arm64".into(),
            platform_id: PLATFORM_IOSSIMULATOR,
            minos: "17.0".into(),
            sdk: "27.2".into(),
        }])),
        exec_structure: Some(Ok(vec![healthy_slice(
            MH_EXECUTE,
            vec!["@executable_path/Frameworks".into()],
            vec![
                MachoOrderedDylibLoad {
                    kind: MachoDylibLoadKind::Load,
                    path: "@rpath/Kit.framework/Kit".into(),
                },
                MachoOrderedDylibLoad {
                    kind: MachoDylibLoadKind::Load,
                    path: "@rpath/libswift_Concurrency.dylib".into(),
                },
                MachoOrderedDylibLoad {
                    kind: MachoDylibLoadKind::Load,
                    path: "/System/Library/Frameworks/Foundation.framework/Foundation".into(),
                },
            ],
            true,
        )])),
        exec_entitlements: None,
        has_code_signature_dir: true,
    };

    let kit = InspectedBundle {
        rel_path: "Frameworks/Kit.framework".into(),
        kind: BundleKind::Framework,
        parent_bundle_rel: Some(String::new()),
        enclosing_exec_bundle_rel: Some(String::new()),
        inside_framework: false,
        info_plist: Some(dict_from(&[
            ("CFBundleIdentifier", s("com.example.kit")),
            ("CFBundleExecutable", s("Kit")),
            ("CFBundleSupportedPlatforms", arr_s(&["iPhoneSimulator"])),
        ])),
        info_plist_error: None,
        exec_rel_path: Some("Frameworks/Kit.framework/Kit".into()),
        exec_exists: true,
        exec_not_macho: false,
        exec_build_versions: Some(Ok(vec![MachoBuildVersion {
            arch: "arm64".into(),
            platform_id: PLATFORM_IOSSIMULATOR,
            minos: "17.0".into(),
            sdk: "27.2".into(),
        }])),
        exec_structure: Some(Ok(vec![healthy_slice(
            MH_DYLIB,
            vec!["@loader_path/Frameworks".into()],
            vec![],
            true,
        )])),
        exec_entitlements: None,
        has_code_signature_dir: true,
    };

    let widget = InspectedBundle {
        rel_path: "PlugIns/Widgets.appex".into(),
        kind: BundleKind::AppEx,
        parent_bundle_rel: Some(String::new()),
        enclosing_exec_bundle_rel: Some(String::new()),
        inside_framework: false,
        info_plist: Some(dict_from(&[
            ("CFBundleIdentifier", s("com.example.demo.widgets")),
            ("CFBundleExecutable", s("Widgets")),
            ("CFBundleSupportedPlatforms", arr_s(&["iPhoneSimulator"])),
            (
                "NSExtension",
                PlistValue::Dictionary(dict_from(&[(
                    "NSExtensionPointIdentifier",
                    s("com.apple.widgetkit-extension"),
                )])),
            ),
        ])),
        info_plist_error: None,
        exec_rel_path: Some("PlugIns/Widgets.appex/Widgets".into()),
        exec_exists: true,
        exec_not_macho: false,
        exec_build_versions: Some(Ok(vec![MachoBuildVersion {
            arch: "arm64".into(),
            platform_id: PLATFORM_IOSSIMULATOR,
            minos: "17.0".into(),
            sdk: "27.2".into(),
        }])),
        exec_structure: Some(Ok(vec![healthy_slice(
            MH_EXECUTE,
            vec!["@executable_path/../../Frameworks".into()],
            vec![MachoOrderedDylibLoad {
                kind: MachoDylibLoadKind::Load,
                path: "@rpath/Kit.framework/Kit".into(),
            }],
            true,
        )])),
        exec_entitlements: None,
        has_code_signature_dir: true,
    };

    let watch = InspectedBundle {
        rel_path: "Watch/DemoWatch.app".into(),
        kind: BundleKind::WatchApp,
        parent_bundle_rel: Some(String::new()),
        enclosing_exec_bundle_rel: Some(String::new()),
        inside_framework: false,
        info_plist: Some(dict_from(&[
            ("CFBundleIdentifier", s("com.example.demo.watch")),
            ("CFBundleExecutable", s("DemoWatch")),
            ("CFBundleSupportedPlatforms", arr_s(&["WatchSimulator"])),
            ("WKCompanionAppBundleIdentifier", s("com.example.demo")),
            ("WKApplication", PlistValue::Boolean(true)),
            ("MinimumOSVersion~ipad", s("9.0")),
            ("UIDeviceFamily", arr_i(&[4])),
        ])),
        info_plist_error: None,
        exec_rel_path: Some("Watch/DemoWatch.app/DemoWatch".into()),
        exec_exists: true,
        exec_not_macho: false,
        exec_build_versions: Some(Ok(vec![MachoBuildVersion {
            arch: "arm64".into(),
            platform_id: PLATFORM_WATCHOSSIMULATOR,
            minos: "10.0".into(),
            sdk: "27.2".into(),
        }])),
        exec_structure: Some(Ok(vec![healthy_slice(MH_EXECUTE, vec![], vec![], true)])),
        exec_entitlements: None,
        has_code_signature_dir: true,
    };

    let mut existing_files = BTreeSet::new();
    for f in [
        "Demo",
        "Info.plist",
        "Frameworks/Kit.framework/Kit",
        "PlugIns/Widgets.appex/Widgets",
        "Watch/DemoWatch.app/DemoWatch",
    ] {
        existing_files.insert(f.to_string());
    }

    BundleTreeSnapshot {
        root_is_signed: true,
        root_has_code_signature_dir: true,
        bundles: vec![root, kit, widget, watch],
        existing_files,
        symlinks: BTreeMap::new(),
    }
}

fn assert_rule_fails(snap: &BundleTreeSnapshot, expected_rule: &str) {
    let rep = evaluate_bundle_invariants(snap);
    assert!(
        !rep.ok && rep.violations.iter().any(|v| v.rule_id == expected_rule),
        "expected rule {expected_rule} to fail, got {rep:?}"
    );
}

#[test]
fn healthy_bundle_tree_passes_all_invariants() {
    let snap = healthy_snapshot();
    let rep = evaluate_bundle_invariants(&snap);
    assert!(rep.ok, "healthy snapshot must pass: {rep:?}");
    assert_eq!(rep.bundles_checked, 4);
    assert!(rep.violations.is_empty());
}

#[test]
fn every_invariant_rule_has_a_failing_negative_case() {
    // INV-001: missing executable file
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0].exec_exists = false;
        assert_rule_fails(&snap, "INV-001");
    }
    // INV-002: child bundle ID does not start with parent bundle ID prefix
    {
        let mut snap = healthy_snapshot();
        snap.bundles[2]
            .info_plist
            .as_mut()
            .unwrap()
            .insert("CFBundleIdentifier".into(), s("com.other.widgets"));
        assert_rule_fails(&snap, "INV-002");
    }
    // INV-003: WKCompanionAppBundleIdentifier mismatch
    {
        let mut snap = healthy_snapshot();
        snap.bundles[3].info_plist.as_mut().unwrap().insert(
            "WKCompanionAppBundleIdentifier".into(),
            s("com.other.companion"),
        );
        assert_rule_fails(&snap, "INV-003");
    }
    // INV-004: watchOS single-target missing WKApplication (hand-written watch Info.plists may
    // legitimately omit MinimumOSVersion~ipad in real xcodebuild, so only WKApplication is required).
    {
        let mut snap = healthy_snapshot();
        snap.bundles[3]
            .info_plist
            .as_mut()
            .unwrap()
            .remove("WKApplication");
        assert_rule_fails(&snap, "INV-004");
    }
    // INV-007 also catches unexpanded $(CFBundleIdentifier) and parse failures inside __TEXT,__entitlements.
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0].exec_entitlements = Some(Ok(dict_from(&[(
            "com.apple.developer.ubiquity-kvstore-identifier",
            s("TEAM1.$(CFBundleIdentifier)"),
        )])));
        assert_rule_fails(&snap, "INV-007");
    }
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0].exec_entitlements = Some(Err("corrupt XML plist".into()));
        assert_rule_fails(&snap, "INV-007");
    }
    // INV-001 also catches 0-byte / non-Mach-O main executable (closed fail-open seam).
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0].exec_not_macho = true;
        assert_rule_fails(&snap, "INV-001");
    }
    // INV-010 rejects build-host absolute dylib paths while allowing Apple system paths.
    {
        let mut snap = healthy_snapshot();
        if let Some(Ok(ref mut slices)) = snap.bundles[0].exec_structure {
            slices[0].dylib_loads.push(MachoOrderedDylibLoad {
                kind: MachoDylibLoadKind::Load,
                path: "/Users/dev/build/libFoo.dylib".into(),
            });
        }
        assert_rule_fails(&snap, "INV-010");
    }
    // INV-011 rejects missing nested _CodeSignature when root has _CodeSignature (even if arm64
    // linker emitted an ad-hoc LC_CODE_SIGNATURE).
    {
        let mut snap = healthy_snapshot();
        snap.bundles[1].has_code_signature_dir = false;
        assert_rule_fails(&snap, "INV-011");
    }
    // INV-005: platform mismatch between CFBundleSupportedPlatforms and Mach-O LC_BUILD_VERSION
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0].exec_build_versions = Some(Ok(vec![MachoBuildVersion {
            arch: "arm64".into(),
            platform_id: PLATFORM_IOS,
            minos: "17.0".into(),
            sdk: "27.2".into(),
        }]));
        assert_rule_fails(&snap, "INV-005");
    }
    // INV-006: appex missing NSExtension / EXAppExtensionAttributes
    {
        let mut snap = healthy_snapshot();
        snap.bundles[2]
            .info_plist
            .as_mut()
            .unwrap()
            .remove("NSExtension");
        assert_rule_fails(&snap, "INV-006");
    }
    // INV-007: unexpanded $(...) build-setting macro in Info.plist
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0]
            .info_plist
            .as_mut()
            .unwrap()
            .insert("CFBundleDisplayName".into(), s("$(PRODUCT_NAME)"));
        assert_rule_fails(&snap, "INV-007");
    }
    // INV-008: duplicate CFBundleIdentifier across two executable bundles
    {
        let mut snap = healthy_snapshot();
        let mut dup = snap.bundles[2].clone();
        dup.rel_path = "Watch/DemoWatch.app/PlugIns/Widgets.appex".into();
        dup.parent_bundle_rel = Some("Watch/DemoWatch.app".into());
        snap.bundles.push(dup);
        assert_rule_fails(&snap, "INV-008");
    }
    // INV-009: scalar UIRequiredDeviceCapabilities and unmapped _iPad orientation key
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0]
            .info_plist
            .as_mut()
            .unwrap()
            .insert("UIRequiredDeviceCapabilities".into(), s("arm64"));
        assert_rule_fails(&snap, "INV-009");
    }
    {
        let mut snap = healthy_snapshot();
        snap.bundles[0].info_plist.as_mut().unwrap().insert(
            "UISupportedInterfaceOrientations_iPad".into(),
            arr_s(&["UIInterfaceOrientationPortrait"]),
        );
        assert_rule_fails(&snap, "INV-009");
    }
    // INV-010: unresolved @rpath dependency
    {
        let mut snap = healthy_snapshot();
        snap.existing_files.remove("Frameworks/Kit.framework/Kit");
        assert_rule_fails(&snap, "INV-010");
    }
    // INV-011: signed root with unsigned nested bundle Mach-O
    {
        let mut snap = healthy_snapshot();
        snap.bundles[1].exec_structure =
            Some(Ok(vec![healthy_slice(MH_DYLIB, vec![], vec![], false)]));
        assert_rule_fails(&snap, "INV-011");
    }
}

fn minimal_arm64_macho_header(filetype: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(&0xfeedfacfu32.to_le_bytes()); // MH_MAGIC_64
    buf.extend_from_slice(&0x0100000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    buf.extend_from_slice(&filetype.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // ncmds (LC_CODE_SIGNATURE)
    buf.extend_from_slice(&16u32.to_le_bytes()); // sizeofcmds
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
                                                // LC_CODE_SIGNATURE (0x1d, cmdsize=16, dataoff=48, datasize=0)
    buf.extend_from_slice(&0x1du32.to_le_bytes());
    buf.extend_from_slice(&16u32.to_le_bytes());
    buf.extend_from_slice(&48u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf
}

#[test]
fn check_bundle_invariants_on_disk_reads_nested_bundles_and_catches_bad_plist_and_corrupt_exec() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Demo.app");
    let watch = app.join("Watch/DemoWatch.app");
    fs::create_dir_all(&watch).unwrap();
    fs::write(app.join("Demo"), minimal_arm64_macho_header(MH_EXECUTE)).unwrap();
    fs::write(
        watch.join("DemoWatch"),
        minimal_arm64_macho_header(MH_EXECUTE),
    )
    .unwrap();
    fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.demo</string>
  <key>CFBundleExecutable</key><string>Demo</string>
</dict></plist>"#,
    )
    .unwrap();
    // Watch app missing WKApplication -> must fail INV-004!
    fs::write(
        watch.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.demo.watch</string>
  <key>CFBundleExecutable</key><string>DemoWatch</string>
  <key>WKCompanionAppBundleIdentifier</key><string>com.example.demo</string>
</dict></plist>"#,
    )
    .unwrap();

    let rep = check_bundle_invariants(&app).unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.bundles_checked, 2);
    assert!(
        rep.violations.iter().any(|v| v.rule_id == "INV-004"),
        "expected INV-004 violation on disk, got {rep:?}"
    );
    assert!(
        !rep.violations.iter().any(|v| v.rule_id == "INV-001"),
        "valid Mach-O headers should not trigger INV-001, got {rep:?}"
    );

    // Truncated / 0-byte main executable must trigger INV-001 on disk.
    fs::write(app.join("Demo"), b"").unwrap();
    let corrupt_rep = check_bundle_invariants(&app).unwrap();
    assert!(
        corrupt_rep
            .violations
            .iter()
            .any(|v| v.rule_id == "INV-001" && v.detail.contains("not a valid Mach-O")),
        "0-byte executable must trigger INV-001, got {corrupt_rep:?}"
    );
}

#[test]
fn macos_sparkle_framework_xpc_and_versioned_symlinks_pass_invariants() {
    use xcloom_core::macho::PLATFORM_MACOS;

    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("CoolApp.app");
    let macos_dir = app.join("Contents/MacOS");
    let sparkle_v = app.join("Contents/Frameworks/Sparkle.framework/Versions/B");
    let sparkle_xpc = sparkle_v.join("XPCServices/Downloader.xpc");
    fs::create_dir_all(&macos_dir).unwrap();
    fs::create_dir_all(app.join("Contents/_CodeSignature")).unwrap();
    fs::create_dir_all(sparkle_v.join("Resources")).unwrap();
    fs::create_dir_all(sparkle_v.join("_CodeSignature")).unwrap();
    fs::create_dir_all(sparkle_xpc.join("Contents/MacOS")).unwrap();
    fs::create_dir_all(sparkle_xpc.join("Contents/_CodeSignature")).unwrap();
    fs::write(
        macos_dir.join("CoolApp"),
        minimal_arm64_macho_header(MH_EXECUTE),
    )
    .unwrap();
    fs::write(
        sparkle_v.join("Sparkle"),
        minimal_arm64_macho_header(MH_DYLIB),
    )
    .unwrap();
    fs::write(
        sparkle_xpc.join("Contents/MacOS/Downloader"),
        minimal_arm64_macho_header(MH_EXECUTE),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let fw = app.join("Contents/Frameworks/Sparkle.framework");
        symlink("B", fw.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Sparkle", fw.join("Sparkle")).unwrap();
        symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
    }
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.vendor.coolapp</string>
  <key>CFBundleExecutable</key><string>CoolApp</string>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        sparkle_v.join("Resources/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.sparkle-project.Sparkle</string>
  <key>CFBundleExecutable</key><string>Sparkle</string>
</dict></plist>"#,
    )
    .unwrap();
    // Third-party XPC inside Sparkle.framework legitimately carries org.sparkle-project.* ID.
    fs::write(
        sparkle_xpc.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.sparkle-project.Downloader</string>
  <key>CFBundleExecutable</key><string>Downloader</string>
</dict></plist>"#,
    )
    .unwrap();

    let rep = check_bundle_invariants(&app).unwrap();
    assert!(
        rep.ok,
        "valid macOS app with Sparkle.framework XPC must pass without false positives: {rep:?}"
    );
    assert_eq!(rep.bundles_checked, 3);

    // Also verify pure snapshot symlink resolution (`Versions/Current/Sparkle` -> `Versions/B/Sparkle`)
    // and macOS `#!` launcher script allowance.
    let mut snap = BundleTreeSnapshot {
        root_is_signed: true,
        root_has_code_signature_dir: true,
        bundles: vec![InspectedBundle {
            rel_path: String::new(),
            kind: BundleKind::App,
            parent_bundle_rel: None,
            enclosing_exec_bundle_rel: None,
            inside_framework: false,
            info_plist: Some(dict_from(&[
                ("CFBundleIdentifier", s("com.vendor.coolapp")),
                ("CFBundleExecutable", s("CoolApp")),
                ("CFBundleSupportedPlatforms", arr_s(&["MacOSX"])),
            ])),
            info_plist_error: None,
            exec_rel_path: Some("Contents/MacOS/CoolApp".into()),
            exec_exists: true,
            exec_not_macho: false,
            exec_build_versions: Some(Ok(vec![MachoBuildVersion {
                arch: "arm64".into(),
                platform_id: PLATFORM_MACOS,
                minos: "14.0".into(),
                sdk: "27.2".into(),
            }])),
            exec_structure: Some(Ok(vec![healthy_slice(
                MH_EXECUTE,
                vec!["@executable_path/../Frameworks".into()],
                vec![MachoOrderedDylibLoad {
                    kind: MachoDylibLoadKind::Load,
                    path: "@rpath/Sparkle.framework/Versions/Current/Sparkle".into(),
                }],
                true,
            )])),
            exec_entitlements: None,
            has_code_signature_dir: true,
        }],
        existing_files: BTreeSet::from([
            "Contents/MacOS/CoolApp".to_string(),
            "Contents/Frameworks/Sparkle.framework/Versions/B/Sparkle".to_string(),
        ]),
        symlinks: BTreeMap::from([(
            "Contents/Frameworks/Sparkle.framework/Versions/Current".to_string(),
            "Contents/Frameworks/Sparkle.framework/Versions/B".to_string(),
        )]),
    };
    let snap_rep = evaluate_bundle_invariants(&snap);
    assert!(
        snap_rep.ok,
        "versioned symlink @rpath must resolve: {snap_rep:?}"
    );

    // Removing the symlink breaks @rpath resolution (non-vacuous check).
    snap.symlinks.clear();
    assert_rule_fails(&snap, "INV-010");
}

#[test]
fn inv010_expands_inherited_host_loader_path_relative_to_declaring_image() {
    use xcloom_core::macho::PLATFORM_MACOS;

    // Exact dyld semantics: macOS host executable declares `@loader_path/../Frameworks`; embedded
    // `A.framework` has NO rpaths of its own and loads `@rpath/B.framework/Versions/A/B`. dyld
    // expands `@loader_path` against `Contents/MacOS` (the image that declared the rpath), NOT
    // `Contents/Frameworks/A.framework/Versions/A`.
    let mut snap = BundleTreeSnapshot {
        root_is_signed: true,
        root_has_code_signature_dir: true,
        bundles: vec![
            InspectedBundle {
                rel_path: String::new(),
                kind: BundleKind::App,
                parent_bundle_rel: None,
                enclosing_exec_bundle_rel: None,
                inside_framework: false,
                info_plist: Some(dict_from(&[
                    ("CFBundleIdentifier", s("com.example.demo")),
                    ("CFBundleExecutable", s("Demo")),
                    ("CFBundleSupportedPlatforms", arr_s(&["MacOSX"])),
                ])),
                info_plist_error: None,
                exec_rel_path: Some("Contents/MacOS/Demo".into()),
                exec_exists: true,
                exec_not_macho: false,
                exec_build_versions: Some(Ok(vec![MachoBuildVersion {
                    arch: "arm64".into(),
                    platform_id: PLATFORM_MACOS,
                    minos: "14.0".into(),
                    sdk: "27.2".into(),
                }])),
                exec_structure: Some(Ok(vec![healthy_slice(
                    MH_EXECUTE,
                    vec!["@loader_path/../Frameworks".into()],
                    vec![MachoOrderedDylibLoad {
                        kind: MachoDylibLoadKind::Load,
                        path: "@rpath/A.framework/Versions/A/A".into(),
                    }],
                    true,
                )])),
                exec_entitlements: None,
                has_code_signature_dir: true,
            },
            InspectedBundle {
                rel_path: "Contents/Frameworks/A.framework".into(),
                kind: BundleKind::Framework,
                parent_bundle_rel: Some(String::new()),
                enclosing_exec_bundle_rel: Some(String::new()),
                inside_framework: false,
                info_plist: Some(dict_from(&[
                    ("CFBundleIdentifier", s("com.example.A")),
                    ("CFBundleExecutable", s("A")),
                ])),
                info_plist_error: None,
                exec_rel_path: Some("Contents/Frameworks/A.framework/Versions/A/A".into()),
                exec_exists: true,
                exec_not_macho: false,
                exec_build_versions: Some(Ok(vec![MachoBuildVersion {
                    arch: "arm64".into(),
                    platform_id: PLATFORM_MACOS,
                    minos: "14.0".into(),
                    sdk: "27.2".into(),
                }])),
                exec_structure: Some(Ok(vec![healthy_slice(
                    MH_DYLIB,
                    vec![], // Inherits `@loader_path/../Frameworks` from `Contents/MacOS/Demo`
                    vec![MachoOrderedDylibLoad {
                        kind: MachoDylibLoadKind::Load,
                        path: "@rpath/B.framework/Versions/A/B".into(),
                    }],
                    true,
                )])),
                exec_entitlements: None,
                has_code_signature_dir: true,
            },
        ],
        existing_files: BTreeSet::from([
            "Contents/MacOS/Demo".to_string(),
            "Contents/Frameworks/A.framework/Versions/A/A".to_string(),
            "Contents/Frameworks/B.framework/Versions/A/B".to_string(),
        ]),
        symlinks: BTreeMap::new(),
    };
    let ok_rep = evaluate_bundle_invariants(&snap);
    assert!(
        ok_rep.ok,
        "inherited host @loader_path/../Frameworks must expand relative to Contents/MacOS: {ok_rep:?}"
    );

    // Non-vacuous check: removing B.framework makes INV-010 fail.
    snap.existing_files
        .remove("Contents/Frameworks/B.framework/Versions/A/B");
    assert_rule_fails(&snap, "INV-010");
}

#[test]
fn inv001_allows_macos_contents_macos_shebang_launcher_and_rejects_ios_script() {
    let td = tempfile::tempdir().unwrap();

    // 1. macOS app with `#!/bin/sh` launcher under `Contents/MacOS/` passes INV-001.
    let mac_app = td.path().join("Scripted.app");
    fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
    fs::write(
        mac_app.join("Contents/MacOS/Scripted"),
        b"#!/bin/sh\nexec /usr/bin/true\n",
    )
    .unwrap();
    fs::write(
        mac_app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.scripted</string>
  <key>CFBundleExecutable</key><string>Scripted</string>
</dict></plist>"#,
    )
    .unwrap();
    let mac_rep = check_bundle_invariants(&mac_app).unwrap();
    assert!(
        mac_rep.ok,
        "macOS Contents/MacOS shebang launcher must pass INV-001: {mac_rep:?}"
    );

    // 2. Non-macOS (flat iOS bundle) `#!` script executable must fail INV-001.
    let ios_app = td.path().join("FlatScript.app");
    fs::create_dir_all(&ios_app).unwrap();
    fs::write(ios_app.join("FlatScript"), b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        ios_app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.flatscript</string>
  <key>CFBundleExecutable</key><string>FlatScript</string>
</dict></plist>"#,
    )
    .unwrap();
    let ios_rep = check_bundle_invariants(&ios_app).unwrap();
    assert!(
        ios_rep
            .violations
            .iter()
            .any(|v| v.rule_id == "INV-001" && v.detail.contains("not a valid Mach-O")),
        "flat iOS bundle shebang script must fail INV-001, got {ios_rep:?}"
    );
}
