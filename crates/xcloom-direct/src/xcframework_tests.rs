use super::*;
use xcloom_test_support::PlistWriteNoSyncExt;

/// The `macho_xray` fuzz target also drives these two entry points; its regression inputs
/// must not panic here either.
#[test]
fn fuzz_regressions_macho_xray_do_not_panic_in_slice_helpers() {
    for data in [
        &include_bytes!(
            "../../../fuzz/regressions/macho_xray/timeout-symtab-segment-nsects-u32max"
        )[..],
        &include_bytes!(
            "../../../fuzz/regressions/macho_xray/timeout-reachability-segment-nsects-huge"
        )[..],
        &include_bytes!("../../../fuzz/regressions/macho_xray/overflow-const-rodata-bytes-sum")[..],
        &include_bytes!("../../../fuzz/regressions/macho_xray/overflow-sections-map-sum")[..],
    ] {
        let _ = classify_binary_linkage_bytes(data, true, "arm64");
        let _ = extract_thin_macho_slice_bytes(data, "arm64");
    }
}
use plist::Dictionary;
use proptest::prelude::*;
use std::collections::BTreeMap;
use xcloom_sign::{sign_app_tree_pure, verify_signature_pure, SigningMaterial};

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn make_signable_arm64_macho(filetype: u32, cputype: u32, cpusubtype: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 0x8000];
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
    buf[12..16].copy_from_slice(&filetype.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&144u32.to_le_bytes());
    buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    buf[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c0 + 4..c0 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    buf[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    buf[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());

    let c1 = 104usize;
    buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    buf[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    buf[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    buf[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    buf[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    buf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    buf
}

fn make_fat32_binary(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cur_off = 8 + slices.len() * 20;
    let mut offsets = Vec::new();
    for (_, _, data) in slices {
        cur_off = (cur_off + 0x3fff) & !0x3fff;
        offsets.push(cur_off);
        cur_off += data.len();
    }
    for ((cputype, cpusubtype, data), &off) in slices.iter().zip(&offsets) {
        out.extend_from_slice(&cputype.to_be_bytes());
        out.extend_from_slice(&cpusubtype.to_be_bytes());
        out.extend_from_slice(&(off as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes());
    }
    for (&off, (_, _, data)) in offsets.iter().zip(slices) {
        out.resize(off, 0);
        out.extend_from_slice(data);
    }
    out
}

fn write_xcf_info_plist(xcf_dir: &Path, libs: Vec<Dictionary>) {
    let mut root = Dictionary::new();
    root.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("XFWK".into()),
    );
    root.insert(
        "XCFrameworkFormatVersion".into(),
        PlistValue::String("1.0".into()),
    );
    root.insert(
        "AvailableLibraries".into(),
        PlistValue::Array(libs.into_iter().map(PlistValue::Dictionary).collect()),
    );
    PlistValue::Dictionary(root)
        .write_xml_nosync(xcf_dir.join("Info.plist"))
        .unwrap();
}

fn slice_dict(
    id: &str,
    lib_path: &str,
    platform: &str,
    variant: Option<&str>,
    archs: &[&str],
    headers: Option<&str>,
) -> Dictionary {
    let mut d = Dictionary::new();
    d.insert("LibraryIdentifier".into(), PlistValue::String(id.into()));
    d.insert("LibraryPath".into(), PlistValue::String(lib_path.into()));
    d.insert(
        "SupportedPlatform".into(),
        PlistValue::String(platform.into()),
    );
    if let Some(v) = variant {
        d.insert(
            "SupportedPlatformVariant".into(),
            PlistValue::String(v.into()),
        );
    }
    d.insert(
        "SupportedArchitectures".into(),
        PlistValue::Array(
            archs
                .iter()
                .map(|a| PlistValue::String((*a).into()))
                .collect(),
        ),
    );
    if let Some(h) = headers {
        d.insert("HeadersPath".into(), PlistValue::String(h.into()));
    }
    d
}

#[test]
fn resolves_dynamic_xcframework_strips_headers_modules_bcsymbolmaps_thins_fat_and_signs_inner_first(
) {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("AnalyticsKit.xcframework");

    // Simulator slice (must NOT be picked for ApplePlatform::Ios device build!)
    let sim_fw = xcf.join("ios-arm64_x86_64-simulator/AnalyticsKit.framework");
    fs::create_dir_all(&sim_fw).unwrap();
    fs::write(
        sim_fw.join("AnalyticsKit"),
        make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
    )
    .unwrap();

    // Physical iOS slice with fat (arm64 + arm64e) dylib, Headers, PrivateHeaders, Modules, and .bcsymbolmap
    let dev_fw = xcf.join("ios-arm64_arm64e/AnalyticsKit.framework");
    fs::create_dir_all(dev_fw.join("Headers")).unwrap();
    fs::create_dir_all(dev_fw.join("PrivateHeaders")).unwrap();
    fs::create_dir_all(dev_fw.join("Modules")).unwrap();
    fs::write(dev_fw.join("Headers/AnalyticsKit.h"), b"// header\n").unwrap();
    fs::write(dev_fw.join("PrivateHeaders/Internal.h"), b"// priv\n").unwrap();
    fs::write(
        dev_fw.join("Modules/module.modulemap"),
        b"framework module AnalyticsKit {}\n",
    )
    .unwrap();
    fs::write(dev_fw.join("UUID123.bcsymbolmap"), b"bitcode-map").unwrap();

    let mut fw_info = Dictionary::new();
    fw_info.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("AnalyticsKit".into()),
    );
    fw_info.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.vendor.AnalyticsKit".into()),
    );
    fw_info.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("FMWK".into()),
    );
    fw_info.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String("1.0".into()),
    );
    fw_info.insert("CFBundleVersion".into(), PlistValue::String("1".into()));
    PlistValue::Dictionary(fw_info)
        .write_xml_nosync(dev_fw.join("Info.plist"))
        .unwrap();

    let arm64_dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
    let arm64e_dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 2);
    let fat_dylib = make_fat32_binary(&[
        (0x0100_000c, 0, &arm64_dylib),
        (0x0100_000c, 2, &arm64e_dylib),
    ]);
    fs::write(dev_fw.join("AnalyticsKit"), &fat_dylib).unwrap();

    write_xcf_info_plist(
        &xcf,
        vec![
            slice_dict(
                "ios-arm64_x86_64-simulator",
                "AnalyticsKit.framework",
                "ios",
                Some("simulator"),
                &["arm64", "x86_64"],
                None,
            ),
            slice_dict(
                "ios-arm64_arm64e",
                "AnalyticsKit.framework",
                "ios",
                None,
                &["arm64", "arm64e"],
                None,
            ),
        ],
    );

    let resolved = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
    assert_eq!(resolved.info.library_identifier, "ios-arm64_arm64e");
    assert_eq!(resolved.linkage, XcFrameworkLinkage::DynamicFramework);

    let app_link = resolved.linker_flags(false);
    assert!(app_link.contains(&"-F".to_string()));
    assert!(app_link.contains(&"-framework".to_string()));
    assert!(app_link.contains(&"AnalyticsKit".to_string()));
    assert!(app_link.contains(&"@executable_path/Frameworks".to_string()));

    let appex_link = resolved.linker_flags(true);
    assert!(appex_link.contains(&"@executable_path/../../Frameworks".to_string()));

    // Stage into host App.app and verify stripping + fat thinning + inner-first signing
    let app_dir = td.path().join("HostApp.app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        app_dir.join("HostApp"),
        make_signable_arm64_macho(2, 0x0100_000c, 0),
    )
    .unwrap();
    let mut app_info = Dictionary::new();
    app_info.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("HostApp".into()),
    );
    app_info.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.acme.host".into()),
    );
    app_info.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("APPL".into()),
    );
    PlistValue::Dictionary(app_info)
        .write_xml_nosync(app_dir.join("Info.plist"))
        .unwrap();

    let staged_fw = stage_dynamic_xcframework_into_app(&resolved, &app_dir, "arm64").unwrap();
    assert!(!staged_fw.join("Headers").exists());
    assert!(!staged_fw.join("PrivateHeaders").exists());
    assert!(!staged_fw.join("Modules").exists());
    assert!(!staged_fw.join("UUID123.bcsymbolmap").exists());

    // Staged binary must now be thin 64-bit Mach-O (`MH_MAGIC_64`), NOT `FAT_MAGIC`!
    let staged_bytes = fs::read(staged_fw.join("AnalyticsKit")).unwrap();
    assert_eq!(
        u32::from_le_bytes(staged_bytes[0..4].try_into().unwrap()),
        MH_MAGIC_64
    );

    let signed_count = sign_app_tree_pure(
        &app_dir,
        "TEAM123",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
    )
    .unwrap();
    assert_eq!(signed_count, 2); // AnalyticsKit.framework signed first, then HostApp.app!
    assert!(verify_signature_pure(&staged_fw).unwrap().valid);
    assert!(verify_signature_pure(&app_dir).unwrap().valid);
}

#[test]
fn resolves_static_archive_and_static_framework_copies_bundles_and_never_embeds_frameworks() {
    let td = tempfile::tempdir().unwrap();

    // 1. Static `.a` xcframework with `Headers/` + `module.modulemap` + companion `CryptoResources.bundle`
    let static_a_xcf = td.path().join("CryptoCore.xcframework");
    let a_slice = static_a_xcf.join("ios-arm64");
    fs::create_dir_all(a_slice.join("Headers")).unwrap();
    fs::create_dir_all(a_slice.join("CryptoResources.bundle")).unwrap();
    fs::write(a_slice.join("libCryptoCore.a"), b"!<arch>\nfake-ar-body").unwrap();
    fs::write(
        a_slice.join("Headers/crypto.h"),
        b"int crypto_init(void);\n",
    )
    .unwrap();
    fs::write(
        a_slice.join("Headers/module.modulemap"),
        b"module CryptoCore { header \"crypto.h\" export * }\n",
    )
    .unwrap();
    fs::write(
        a_slice.join("CryptoResources.bundle/roots.pem"),
        b"CERTDATA",
    )
    .unwrap();
    write_xcf_info_plist(
        &static_a_xcf,
        vec![slice_dict(
            "ios-arm64",
            "libCryptoCore.a",
            "ios",
            None,
            &["arm64"],
            Some("Headers"),
        )],
    );

    let res_a = resolve_xcframework_slice(&static_a_xcf, ApplePlatform::Ios, "arm64").unwrap();
    assert_eq!(res_a.linkage, XcFrameworkLinkage::StaticLibrary);
    assert!(res_a.linkage.is_static());
    assert_eq!(res_a.companion_bundles.len(), 1);
    let swift_flags = res_a.compiler_flags_swiftc();
    assert!(swift_flags
        .iter()
        .any(|f| f.starts_with("-fmodule-map-file=")));
    assert_eq!(
        res_a.linker_flags(false),
        vec![res_a.binary_path.display().to_string()]
    );

    // Must refuse embedding into App.app/Frameworks!
    let app_dir = td.path().join("App.app");
    fs::create_dir_all(&app_dir).unwrap();
    assert!(stage_dynamic_xcframework_into_app(&res_a, &app_dir, "arm64").is_err());
    assert!(!app_dir.join("Frameworks").exists());

    let copied_bundles = stage_xcframework_companion_bundles(&res_a, &app_dir).unwrap();
    assert_eq!(copied_bundles.len(), 1);
    assert!(app_dir.join("CryptoResources.bundle/roots.pem").is_file());

    // 2. Static `.framework` (`MH_OBJECT` inside `FirebaseStatic.framework/FirebaseStatic`)
    let static_fw_xcf = td.path().join("FirebaseStatic.xcframework");
    let sfw_dir = static_fw_xcf.join("ios-arm64/FirebaseStatic.framework");
    fs::create_dir_all(sfw_dir.join("Headers")).unwrap();
    fs::write(
        sfw_dir.join("FirebaseStatic"),
        make_signable_arm64_macho(MH_OBJECT, 0x0100_000c, 0),
    )
    .unwrap();
    write_xcf_info_plist(
        &static_fw_xcf,
        vec![slice_dict(
            "ios-arm64",
            "FirebaseStatic.framework",
            "ios",
            None,
            &["arm64"],
            None,
        )],
    );
    let res_sfw = resolve_xcframework_slice(&static_fw_xcf, ApplePlatform::Ios, "arm64").unwrap();
    assert_eq!(res_sfw.linkage, XcFrameworkLinkage::StaticFramework);
    assert!(res_sfw.compiler_flags_swiftc().contains(&"-F".to_string()));
    assert!(stage_dynamic_xcframework_into_app(&res_sfw, &app_dir, "arm64").is_err());
    assert!(!app_dir.join("Frameworks").exists());
}

#[test]
fn rejects_traversal_and_escaping_symlinks_in_xcframework_paths() {
    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("outside_secret.a");
    fs::write(&outside, b"!<arch>\nSECRET").unwrap();

    for (bad_id, bad_lib) in [
        ("../escape", "libFoo.a"),
        ("ios-arm64", "../../outside_secret.a"),
        ("/etc", "passwd"),
        ("ios-arm64\\evil", "libFoo.a"),
    ] {
        let xcf = td.path().join("Evil.xcframework");
        fs::create_dir_all(&xcf).unwrap();
        write_xcf_info_plist(
            &xcf,
            vec![slice_dict(bad_id, bad_lib, "ios", None, &["arm64"], None)],
        );
        assert!(resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").is_err());
        fs::remove_dir_all(&xcf).unwrap();
    }

    #[cfg(unix)]
    {
        let xcf = td.path().join("SymlinkEvil.xcframework");
        fs::create_dir_all(xcf.join("ios-arm64")).unwrap();
        std::os::unix::fs::symlink(&outside, xcf.join("ios-arm64/libLeak.a")).unwrap();
        write_xcf_info_plist(
            &xcf,
            vec![slice_dict(
                "ios-arm64",
                "libLeak.a",
                "ios",
                None,
                &["arm64"],
                None,
            )],
        );
        assert!(resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").is_err());
    }
}

#[test]
fn variant_matching_distinguishes_ios_simulator_catalyst_macos_and_visionos() {
    let slice_dicts = vec![
        slice_dict("ios-arm64", "A.framework", "ios", None, &["arm64"], None),
        slice_dict(
            "ios-arm64_x86_64-simulator",
            "A.framework",
            "ios",
            Some("simulator"),
            &["arm64", "x86_64"],
            None,
        ),
        slice_dict(
            "ios-arm64_x86_64-maccatalyst",
            "A.framework",
            "ios",
            Some("maccatalyst"),
            &["arm64", "x86_64"],
            None,
        ),
        slice_dict(
            "macos-arm64",
            "A.framework",
            "macos",
            None,
            &["arm64"],
            None,
        ),
        slice_dict("xros-arm64", "A.framework", "xros", None, &["arm64"], None),
    ];
    let mut root = Dictionary::new();
    root.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("XFWK".into()),
    );
    root.insert(
        "AvailableLibraries".into(),
        PlistValue::Array(
            slice_dicts
                .into_iter()
                .map(PlistValue::Dictionary)
                .collect(),
        ),
    );
    let mut xml = Vec::new();
    PlistValue::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();
    let slices = parse_xcframework_info_plist_bytes(&xml).unwrap();

    assert_eq!(
        select_matching_xcframework_slice(&slices, ApplePlatform::Ios, "arm64")
            .unwrap()
            .library_identifier,
        "ios-arm64"
    );
    assert_eq!(
        select_matching_xcframework_slice(&slices, ApplePlatform::IosSimulator, "x86_64")
            .unwrap()
            .library_identifier,
        "ios-arm64_x86_64-simulator"
    );
    assert_eq!(
        select_matching_xcframework_slice(&slices, ApplePlatform::MacOs, "arm64")
            .unwrap()
            .library_identifier,
        "macos-arm64"
    );
    assert_eq!(
        select_matching_xcframework_slice(&slices, ApplePlatform::VisionOs, "arm64")
            .unwrap()
            .library_identifier,
        "xros-arm64"
    );
    assert!(select_matching_xcframework_slice(&slices, ApplePlatform::WatchOs, "arm64").is_none());
}

fn make_fat64_binary(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cur_off = 8 + slices.len() * 32;
    let mut offsets = Vec::new();
    for (_, _, data) in slices {
        cur_off = (cur_off + 0xff) & !0xff;
        offsets.push(cur_off);
        cur_off += data.len();
    }
    for ((cputype, cpusubtype, data), &off) in slices.iter().zip(&offsets) {
        out.extend_from_slice(&cputype.to_be_bytes());
        out.extend_from_slice(&cpusubtype.to_be_bytes());
        out.extend_from_slice(&(off as u64).to_be_bytes());
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(&8u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // reserved
    }
    for (&off, (_, _, data)) in offsets.iter().zip(slices) {
        out.resize(off, 0);
        out.extend_from_slice(data);
    }
    out
}

#[test]
fn classifies_fat64_macho_dylib_and_thins_target_architecture_slice() {
    let arm64 = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
    let x86_64 = make_signable_arm64_macho(MH_DYLIB, 0x0100_0007, 3);
    let fat64 = make_fat64_binary(&[(0x0100_0007, 3, &x86_64), (0x0100_000c, 0, &arm64)]);

    assert_eq!(
        classify_binary_linkage_bytes(&fat64, true, "arm64").unwrap(),
        XcFrameworkLinkage::DynamicFramework
    );
    let thinned = extract_thin_macho_slice_bytes(&fat64, "arm64")
        .unwrap()
        .unwrap();
    assert_eq!(thinned, arm64);

    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("Lib");
    fs::write(&p, &fat64).unwrap();
    assert!(thin_fat_macho_if_needed(&p, "arm64").unwrap());
    assert_eq!(fs::read(&p).unwrap(), arm64);
    // Second call on already-thin Mach-O returns Ok(false)
    assert!(!thin_fat_macho_if_needed(&p, "arm64").unwrap());
}

#[test]
fn classifies_fat_archive_of_static_libraries_as_static() {
    let ar_a = b"!<arch>\narm64_member____";
    let ar_b = b"!<arch>\nx86_64_member___";
    let fat_ar = make_fat32_binary(&[(0x0100_000c, 0, ar_a), (0x0100_0007, 3, ar_b)]);
    assert_eq!(
        classify_binary_linkage_bytes(&fat_ar, false, "arm64").unwrap(),
        XcFrameworkLinkage::StaticLibrary
    );
    assert_eq!(
        classify_binary_linkage_bytes(&fat_ar, true, "arm64").unwrap(),
        XcFrameworkLinkage::StaticFramework
    );
}

#[test]
fn classifies_macho_object_relocatable_as_static_framework() {
    let obj = make_signable_arm64_macho(MH_OBJECT, 0x0100_000c, 0);
    assert_eq!(
        classify_binary_linkage_bytes(&obj, true, "arm64").unwrap(),
        XcFrameworkLinkage::StaticFramework
    );
    assert_eq!(
        classify_binary_linkage_bytes(&obj, false, "arm64").unwrap(),
        XcFrameworkLinkage::StaticLibrary
    );
}

#[test]
fn rejects_unknown_or_truncated_binary_magic_in_xcframework() {
    assert!(classify_binary_linkage_bytes(b"tiny", true, "arm64").is_err());
    assert!(classify_binary_linkage_bytes(&[0xde; 64], true, "arm64").is_err());
}

#[test]
fn rejects_wrong_cfbundle_package_type_in_xcframework_info_plist() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>AvailableLibraries</key><array/>
</dict></plist>"#;
    assert!(parse_xcframework_info_plist_bytes(xml).is_err());
}

#[test]
fn rejects_missing_available_libraries_in_xcframework_info_plist() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>XFWK</string>
</dict></plist>"#;
    assert!(parse_xcframework_info_plist_bytes(xml).is_err());
}

#[test]
fn reports_available_slices_when_requested_arch_or_platform_missing() {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("SimOnly.xcframework");
    fs::create_dir_all(xcf.join("ios-x86_64-simulator")).unwrap();
    fs::write(xcf.join("ios-x86_64-simulator/libSim.a"), b"!<arch>\n").unwrap();
    write_xcf_info_plist(
        &xcf,
        vec![slice_dict(
            "ios-x86_64-simulator",
            "libSim.a",
            "ios",
            Some("simulator"),
            &["x86_64"],
            None,
        )],
    );
    let err = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap_err();
    assert!(err.to_string().contains("ios-x86_64-simulator"));
}

#[test]
fn resolves_explicit_binary_path_and_headers_path_in_slice_dict() {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("CustomSub.xcframework");
    let fw = xcf.join("ios-arm64/CustomSub.framework");
    let hdrs = xcf.join("ios-arm64/Include");
    fs::create_dir_all(fw.join("Sub")).unwrap();
    fs::create_dir_all(&hdrs).unwrap();
    fs::write(
        fw.join("Sub/CustomBin"),
        make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
    )
    .unwrap();
    fs::write(hdrs.join("CustomSub.h"), b"int custom(void);\n").unwrap();

    let mut d = slice_dict(
        "ios-arm64",
        "CustomSub.framework",
        "ios",
        None,
        &["arm64"],
        Some("Include"),
    );
    d.insert(
        "BinaryPath".into(),
        PlistValue::String("CustomSub.framework/Sub/CustomBin".into()),
    );
    write_xcf_info_plist(&xcf, vec![d]);

    let res = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
    assert_eq!(res.linkage, XcFrameworkLinkage::DynamicFramework);
    assert!(res
        .binary_path
        .ends_with("CustomSub.framework/Sub/CustomBin"));
    assert_eq!(res.headers_dir.as_deref(), Some(hdrs.as_path()));
}

#[test]
fn resolves_versioned_macos_framework_layout_versions_a_binary() {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("MacKit.xcframework");
    let ver_a = xcf.join("macos-arm64/MacKit.framework/Versions/A");
    fs::create_dir_all(&ver_a).unwrap();
    fs::write(
        ver_a.join("MacKit"),
        make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
    )
    .unwrap();
    write_xcf_info_plist(
        &xcf,
        vec![slice_dict(
            "macos-arm64",
            "MacKit.framework",
            "macos",
            None,
            &["arm64"],
            None,
        )],
    );

    let res = resolve_xcframework_slice(&xcf, ApplePlatform::MacOs, "arm64").unwrap();
    assert_eq!(res.linkage, XcFrameworkLinkage::DynamicFramework);
    assert!(res.binary_path.ends_with("Versions/A/MacKit"));
}

#[test]
fn compiler_and_linker_flags_distinguish_app_and_appex_rpaths() {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("FlagKit.xcframework");
    let fw = xcf.join("ios-arm64/FlagKit.framework");
    fs::create_dir_all(fw.join("Headers")).unwrap();
    fs::create_dir_all(fw.join("Modules")).unwrap();
    fs::write(fw.join("Headers/FlagKit.h"), b"// h\n").unwrap();
    fs::write(
        fw.join("Modules/module.modulemap"),
        b"framework module FlagKit {}\n",
    )
    .unwrap();
    fs::write(xcf.join("ios-arm64/FlagKit.swiftmodule"), b"SM").unwrap();
    fs::write(
        fw.join("FlagKit"),
        make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
    )
    .unwrap();
    write_xcf_info_plist(
        &xcf,
        vec![slice_dict(
            "ios-arm64",
            "FlagKit.framework",
            "ios",
            None,
            &["arm64"],
            None,
        )],
    );

    let res = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
    let cflags = res.compiler_flags_clang();
    assert!(cflags.contains(&"-F".to_string()));
    assert!(cflags.contains(&"-I".to_string()));
    let sflags = res.compiler_flags_swiftc();
    assert!(sflags.contains(&"-F".to_string()));
    assert!(sflags.contains(&"-I".to_string()));

    assert!(res
        .linker_flags(false)
        .contains(&"@executable_path/Frameworks".to_string()));
    assert!(res
        .linker_flags(true)
        .contains(&"@executable_path/../../Frameworks".to_string()));
}

#[test]
fn rejects_standalone_dylib_not_wrapped_in_framework_for_ios() {
    let dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
    assert!(classify_binary_linkage_bytes(&dylib, false, "arm64").is_err());
}

#[test]
fn strips_nested_bcsymbolmaps_and_existing_codesignature_on_stage() {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("StripKit.xcframework");
    let fw = xcf.join("ios-arm64/StripKit.framework");
    fs::create_dir_all(fw.join("_CodeSignature")).unwrap();
    fs::create_dir_all(fw.join("BCSymbolMaps")).unwrap();
    fs::write(fw.join("_CodeSignature/CodeResources"), b"old").unwrap();
    fs::write(fw.join("BCSymbolMaps/A.bcsymbolmap"), b"bc").unwrap();
    fs::write(
        fw.join("StripKit"),
        make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
    )
    .unwrap();
    write_xcf_info_plist(
        &xcf,
        vec![slice_dict(
            "ios-arm64",
            "StripKit.framework",
            "ios",
            None,
            &["arm64"],
            None,
        )],
    );

    let res = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
    let app = td.path().join("App.app");
    let staged = stage_dynamic_xcframework_into_app(&res, &app, "arm64").unwrap();
    assert!(!staged.join("_CodeSignature").exists());
    assert!(!staged.join("BCSymbolMaps").exists());
}

#[test]
fn tvos_and_watchos_simulator_variants_select_accurate_slices() {
    let slice_dicts = vec![
        slice_dict(
            "tvos-arm64-simulator",
            "T.framework",
            "tvos",
            Some("simulator"),
            &["arm64"],
            None,
        ),
        slice_dict("tvos-arm64", "T.framework", "tvos", None, &["arm64"], None),
        slice_dict(
            "watchos-arm64-simulator",
            "T.framework",
            "watchos",
            Some("simulator"),
            &["arm64"],
            None,
        ),
        slice_dict(
            "watchos-arm64_32",
            "T.framework",
            "watchos",
            None,
            &["arm64_32", "arm64"],
            None,
        ),
        slice_dict(
            "visionos-arm64",
            "T.framework",
            "visionos",
            None,
            &["arm64"],
            None,
        ),
    ];
    let mut root = Dictionary::new();
    root.insert(
        "CFBundlePackageType".into(),
        PlistValue::String("XFWK".into()),
    );
    root.insert(
        "AvailableLibraries".into(),
        PlistValue::Array(
            slice_dicts
                .into_iter()
                .map(PlistValue::Dictionary)
                .collect(),
        ),
    );
    let mut xml = Vec::new();
    PlistValue::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();
    let parsed = parse_xcframework_info_plist_bytes(&xml).unwrap();

    assert_eq!(
        select_matching_xcframework_slice(&parsed, ApplePlatform::TvOs, "arm64")
            .unwrap()
            .library_identifier,
        "tvos-arm64"
    );
    assert_eq!(
        select_matching_xcframework_slice(&parsed, ApplePlatform::WatchOs, "arm64_32")
            .unwrap()
            .library_identifier,
        "watchos-arm64_32"
    );
    assert_eq!(
        select_matching_xcframework_slice(&parsed, ApplePlatform::VisionOs, "arm64")
            .unwrap()
            .library_identifier,
        "visionos-arm64"
    );
}

#[test]
fn thin_tmp_paths_include_pid_and_unique_nonce() {
    let p = Path::new("/tmp/App.app/Frameworks/SDK.framework/SDK");
    let a = unique_thin_tmp_path(p);
    let b = unique_thin_tmp_path(p);
    assert_ne!(a, b);
    assert_eq!(a.parent(), p.parent());
    let name = a.file_name().unwrap().to_string_lossy();
    assert!(name.contains(&std::process::id().to_string()));
    assert!(name.ends_with(".xcloom-thin.tmp"));
}

#[test]
fn info_plist_refuses_escaping_symlink_oversized_and_missing_slice_is_typed() {
    let td = tempfile::tempdir().unwrap();
    let valid_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key>
  <array><dict>
<key>BinaryPath</key><string>Sparkle.framework/Sparkle</string>
<key>LibraryIdentifier</key><string>macos-arm64</string>
<key>LibraryPath</key><string>Sparkle.framework</string>
<key>SupportedArchitectures</key><array><string>arm64</string></array>
<key>SupportedPlatform</key><string>macos</string>
  </dict></array>
</dict></plist>"#;

    // 1. Escaping symlinked Info.plist must be refused before reading.
    #[cfg(unix)]
    {
        let outside_plist = td.path().join("outside-Info.plist");
        fs::write(&outside_plist, valid_plist).unwrap();
        let sym_xcf = td.path().join("Symlink.xcframework");
        fs::create_dir_all(sym_xcf.join("macos-arm64/Sparkle.framework")).unwrap();
        fs::write(
            sym_xcf.join("macos-arm64/Sparkle.framework/Sparkle"),
            b"\xCF\xFA\xED\xFE",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_plist, sym_xcf.join("Info.plist")).unwrap();
        let err = preflight_check_xcframework_slice(&sym_xcf, ApplePlatform::MacOs, "arm64")
            .expect_err("symlinked Info.plist must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("symlinked .xcframework Info.plist"),
            "expected symlink refusal, got: {msg}"
        );
        assert!(
            crate::unsupported::DirectUnsupportedError::find(&err).is_none(),
            "symlink refusal is a security error, not DirectUnsupportedError"
        );
    }

    // 2. Oversized Info.plist (> 2 MiB) must be refused before allocation.
    let big_xcf = td.path().join("Oversized.xcframework");
    fs::create_dir_all(&big_xcf).unwrap();
    let over_limit = vec![b' '; (MAX_XCFRAMEWORK_INFO_PLIST_BYTES as usize) + 1];
    fs::write(big_xcf.join("Info.plist"), &over_limit).unwrap();
    let big_err = preflight_check_xcframework_slice(&big_xcf, ApplePlatform::MacOs, "arm64")
        .expect_err("oversized Info.plist must be refused");
    let big_msg = format!("{big_err:#}");
    assert!(
        big_msg.contains("oversized .xcframework Info.plist"),
        "expected oversized refusal, got: {big_msg}"
    );

    // 3. Missing compatible slice returns typed DirectUnsupportedError.
    let mac_only = td.path().join("Sparkle.xcframework");
    fs::create_dir_all(mac_only.join("macos-arm64/Sparkle.framework")).unwrap();
    fs::write(
        mac_only.join("macos-arm64/Sparkle.framework/Sparkle"),
        b"\xCF\xFA\xED\xFE",
    )
    .unwrap();
    fs::write(mac_only.join("Info.plist"), valid_plist).unwrap();
    let slice_err = resolve_xcframework_slice(&mac_only, ApplePlatform::IosSimulator, "arm64")
        .expect_err("macOS-only xcframework must fail on iOS Simulator");
    let typed = crate::unsupported::DirectUnsupportedError::find(&slice_err)
        .expect("missing slice error must carry typed DirectUnsupportedError");
    assert!(typed.reason().contains("no compatible slice"));
    assert!(typed.reason().contains("Sparkle.xcframework"));
}

#[cfg(unix)]
#[test]
fn info_plist_refuses_unix_fifo_without_blocking() {
    let td = tempfile::tempdir().unwrap();
    let fifo_xcf = td.path().join("Fifo.xcframework");
    fs::create_dir_all(&fifo_xcf).unwrap();
    xcloom_test_support::mkfifo(&fifo_xcf.join("Info.plist"));

    let xcf_for_thread = fifo_xcf.clone();
    let err = xcloom_test_support::hang_guard(
        std::time::Duration::from_secs(30),
        "xcframework Info.plist FIFO refusal",
        move || {
            preflight_check_xcframework_slice(&xcf_for_thread, ApplePlatform::MacOs, "arm64")
                .expect_err("FIFO Info.plist must be refused without blocking")
        },
    );
    let msg = format!("{err:#}");
    assert!(
        msg.contains("non-regular .xcframework Info.plist"),
        "expected non-regular refusal, got: {msg}"
    );
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_validate_xcframework_subpath_never_allows_traversal_or_escape(
        raw in "[a-zA-Z0-9_./\\\\\0-]{0,128}"
    ) {
        if let Ok(clean) = validate_xcframework_relative_subpath(&raw, "prop") {
            prop_assert!(!clean.is_absolute());
            for comp in clean.components() {
                let Component::Normal(os) = comp else {
                    prop_assert!(false, "non-normal component in {clean:?}");
                    unreachable!();
                };
                let s = os.to_string_lossy();
                prop_assert!(s != "." && s != ".." && !s.contains('\\') && !s.contains('\0'));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn stage_dynamic_xcframework_preserves_vendor_file_mode_on_thin_and_fat_macho() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("VendorLib.xcframework");
    let fw_dir = xcf.join("ios-arm64_x86_64-simulator/VendorLib.framework");
    fs::create_dir_all(&fw_dir).unwrap();
    let bin = fw_dir.join("VendorLib");
    // Construct a minimal 64-bit MH_DYLIB Mach-O header (filetype = 6) with mode 0o644.
    let mut macho64 = vec![0u8; 64];
    macho64[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho64[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    macho64[12..16].copy_from_slice(&6u32.to_le_bytes()); // MH_DYLIB
    fs::write(&bin, &macho64).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(
        xcf.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key><array><dict>
    <key>LibraryIdentifier</key><string>ios-arm64_x86_64-simulator</string>
    <key>LibraryPath</key><string>VendorLib.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string><string>x86_64</string></array>
    <key>SupportedPlatform</key><string>ios</string>
    <key>SupportedPlatformVariant</key><string>simulator</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();

    let slice = resolve_xcframework_slice(&xcf, ApplePlatform::IosSimulator, "arm64").unwrap();
    assert_eq!(slice.linkage, XcFrameworkLinkage::DynamicFramework);
    let app_dir = td.path().join("App.app");
    fs::create_dir_all(&app_dir).unwrap();
    let staged = stage_dynamic_xcframework_into_app(&slice, &app_dir, "arm64").unwrap();
    let staged_mode = fs::metadata(staged.join("VendorLib"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        staged_mode, 0o644,
        "staging a 0o644 vendor dynamic xcframework must preserve 0o644 instead of forcing 0o755"
    );

    // Executable 0o755 vendor binary must also preserve 0o755.
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let app_dir_exec = td.path().join("AppExec.app");
    fs::create_dir_all(&app_dir_exec).unwrap();
    let staged_exec = stage_dynamic_xcframework_into_app(&slice, &app_dir_exec, "arm64").unwrap();
    let exec_mode = fs::metadata(staged_exec.join("VendorLib"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(exec_mode, 0o755);
}

#[test]
fn resolve_xcframework_slice_selects_watch_simulator_and_rejects_device_only() {
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("WatchKitDep.xcframework");
    let dev_fw = xcf.join("watchos-arm64/WatchKitDep.framework");
    let sim_fw = xcf.join("watchos-arm64-simulator/WatchKitDep.framework");
    fs::create_dir_all(&dev_fw).unwrap();
    fs::create_dir_all(&sim_fw).unwrap();
    let mut macho64 = vec![0u8; 64];
    macho64[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho64[12..16].copy_from_slice(&6u32.to_le_bytes());
    fs::write(dev_fw.join("WatchKitDep"), &macho64).unwrap();
    fs::write(sim_fw.join("WatchKitDep"), &macho64).unwrap();
    fs::write(
        xcf.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key><array>
    <dict>
      <key>LibraryIdentifier</key><string>watchos-arm64</string>
      <key>LibraryPath</key><string>WatchKitDep.framework</string>
      <key>SupportedArchitectures</key><array><string>arm64</string></array>
      <key>SupportedPlatform</key><string>watchos</string>
    </dict>
    <dict>
      <key>LibraryIdentifier</key><string>watchos-arm64-simulator</string>
      <key>LibraryPath</key><string>WatchKitDep.framework</string>
      <key>SupportedArchitectures</key><array><string>arm64</string></array>
      <key>SupportedPlatform</key><string>watchos</string>
      <key>SupportedPlatformVariant</key><string>simulator</string>
    </dict>
  </array>
</dict></plist>"#,
    )
    .unwrap();

    let sim_slice = resolve_xcframework_slice_for_target(
        &xcf,
        xcloom_core::config::SdkTarget::watch_simulator(),
        "arm64",
    )
    .unwrap();
    assert_eq!(sim_slice.info.library_identifier, "watchos-arm64-simulator");

    // Negative fixture: device-only watchOS xcframework must fail closed for watch simulator.
    let dev_only = td.path().join("WatchDevOnly.xcframework");
    fs::create_dir_all(dev_only.join("watchos-arm64/WatchDevOnly.framework")).unwrap();
    fs::write(
        dev_only.join("watchos-arm64/WatchDevOnly.framework/WatchDevOnly"),
        &macho64,
    )
    .unwrap();
    fs::write(
        dev_only.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key><array><dict>
    <key>LibraryIdentifier</key><string>watchos-arm64</string>
    <key>LibraryPath</key><string>WatchDevOnly.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>watchos</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();
    let err = resolve_xcframework_slice_for_target(
        &dev_only,
        xcloom_core::config::SdkTarget::watch_simulator(),
        "arm64",
    )
    .expect_err("device-only watchOS xcframework must be rejected for watch simulator");
    assert!(
        crate::unsupported::DirectUnsupportedError::find(&err).is_some(),
        "expected typed DirectUnsupportedError, got {err:#}"
    );
}

#[cfg(unix)]
#[test]
fn stage_static_xcframework_stub_strips_build_artifacts_and_rejects_dynamic_slice() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("Libass.xcframework");
    let fw_dir = xcf.join("ios-arm64-simulator/Libass.framework");
    fs::create_dir_all(fw_dir.join("Headers")).unwrap();
    fs::create_dir_all(fw_dir.join("Modules")).unwrap();
    fs::write(fw_dir.join("Headers/ass.h"), "// header\n").unwrap();
    fs::write(
        fw_dir.join("Modules/module.modulemap"),
        "framework module Libass {}\n",
    )
    .unwrap();
    fs::write(fw_dir.join("Libass.tbd"), "--- !tapi-tbd\n").unwrap();
    fs::write(fw_dir.join("Info.plist"), b"plist").unwrap();
    // Static archive magic (`!<arch>\n`) classifies this slice as StaticFramework.
    fs::write(fw_dir.join("Libass"), b"!<arch>\nstatic-payload").unwrap();
    fs::write(
        xcf.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key><array><dict>
    <key>LibraryIdentifier</key><string>ios-arm64-simulator</string>
    <key>LibraryPath</key><string>Libass.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>ios</string>
    <key>SupportedPlatformVariant</key><string>simulator</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();

    let slice = resolve_xcframework_slice(&xcf, ApplePlatform::IosSimulator, "arm64").unwrap();
    assert_eq!(slice.linkage, XcFrameworkLinkage::StaticFramework);

    let stub_bin = td.path().join("stub_Libass");
    fs::write(&stub_bin, b"stub-macho-bytes").unwrap();
    let app_dir = td.path().join("Yattee.app");
    fs::create_dir_all(&app_dir).unwrap();
    let staged = stage_static_xcframework_stub_into_app(&slice, &app_dir, &stub_bin).unwrap();
    assert!(staged.join("Info.plist").is_file());
    assert!(!staged.join("Headers").exists());
    assert!(!staged.join("Modules").exists());
    assert!(!staged.join("Libass.tbd").exists());
    assert_eq!(
        fs::read(staged.join("Libass")).unwrap(),
        b"stub-macho-bytes"
    );
    let mode = fs::metadata(staged.join("Libass"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755);

    // Negative fixture: passing a non-StaticFramework slice must fail closed.
    let mut non_static = slice;
    non_static.linkage = XcFrameworkLinkage::DynamicFramework;
    assert!(
        stage_static_xcframework_stub_into_app(&non_static, &app_dir, &stub_bin).is_err(),
        "stage_static_xcframework_stub_into_app must reject DynamicFramework slices"
    );
}

#[cfg(unix)]
#[test]
fn macos_versioned_framework_symlinks_stage_thin_and_stub_without_breaking_symlinks() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();

    // 1. Dynamic macOS versioned framework with `Foo -> Versions/Current/Foo`,
    //    `Versions/Current -> A`, `Resources -> Versions/Current/Resources`, and universal fat
    //    (arm64 + x86_64) Mach-O dylib at `Versions/A/MacDyn`.
    let dyn_xcf = td.path().join("MacDyn.xcframework");
    let dyn_fw = dyn_xcf.join("macos-arm64_x86_64/MacDyn.framework");
    fs::create_dir_all(dyn_fw.join("Versions/A/Resources")).unwrap();
    fs::write(
        dyn_fw.join("Versions/A/Resources/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>MacDyn</string></dict></plist>"#,
    )
    .unwrap();
    let arm64_dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
    let x86_dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_0007, 3);
    let fat_dylib =
        make_fat32_binary(&[(0x0100_000c, 0, &arm64_dylib), (0x0100_0007, 3, &x86_dylib)]);
    fs::write(dyn_fw.join("Versions/A/MacDyn"), &fat_dylib).unwrap();
    symlink("A", dyn_fw.join("Versions/Current")).unwrap();
    symlink("Versions/Current/MacDyn", dyn_fw.join("MacDyn")).unwrap();
    symlink("Versions/Current/Resources", dyn_fw.join("Resources")).unwrap();
    fs::write(
        dyn_xcf.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key><array><dict>
    <key>LibraryIdentifier</key><string>macos-arm64_x86_64</string>
    <key>LibraryPath</key><string>MacDyn.framework</string>
    <key>BinaryPath</key><string>MacDyn.framework/MacDyn</string>
    <key>SupportedArchitectures</key><array><string>arm64</string><string>x86_64</string></array>
    <key>SupportedPlatform</key><string>macos</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();

    let dyn_slice = resolve_xcframework_slice(&dyn_xcf, ApplePlatform::MacOs, "arm64")
        .expect("versioned macOS dynamic xcframework must resolve");
    assert_eq!(dyn_slice.linkage, XcFrameworkLinkage::DynamicFramework);
    let app_contents = td.path().join("Demo.app/Contents");
    fs::create_dir_all(&app_contents).unwrap();
    let staged_dyn = stage_dynamic_xcframework_into_app(&dyn_slice, &app_contents, "arm64").expect(
        "staging + thinning versioned macOS dynamic framework via top-level symlink must succeed",
    );
    assert!(
        fs::symlink_metadata(staged_dyn.join("MacDyn"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "top-level MacDyn -> Versions/Current/MacDyn symlink must be preserved"
    );
    assert!(
        fs::symlink_metadata(staged_dyn.join("Versions/Current"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "Versions/Current -> A symlink must be preserved"
    );
    assert_eq!(
        fs::read(staged_dyn.join("Versions/A/MacDyn")).unwrap(),
        arm64_dylib,
        "Versions/A/MacDyn must be thinned to arm64 in place"
    );

    // 2. Static macOS versioned framework (without explicit BinaryPath -> exercises
    //    `resolve_framework_executable_path` symlink handling AND `stage_static_xcframework_stub_into_app`).
    let stat_xcf = td.path().join("MacStat.xcframework");
    let stat_fw = stat_xcf.join("macos-arm64/MacStat.framework");
    fs::create_dir_all(stat_fw.join("Versions/A/Resources")).unwrap();
    fs::write(
        stat_fw.join("Versions/A/Resources/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>MacStat</string></dict></plist>"#,
    )
    .unwrap();
    fs::write(stat_fw.join("Versions/A/MacStat"), b"!<arch>\nstatic-macos").unwrap();
    symlink("A", stat_fw.join("Versions/Current")).unwrap();
    symlink("Versions/Current/MacStat", stat_fw.join("MacStat")).unwrap();
    symlink("Versions/Current/Resources", stat_fw.join("Resources")).unwrap();
    fs::write(
        stat_xcf.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key><array><dict>
    <key>LibraryIdentifier</key><string>macos-arm64</string>
    <key>LibraryPath</key><string>MacStat.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>macos</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();

    let stat_slice = resolve_xcframework_slice(&stat_xcf, ApplePlatform::MacOs, "arm64")
        .expect("versioned macOS static xcframework must resolve");
    assert_eq!(stat_slice.linkage, XcFrameworkLinkage::StaticFramework);
    assert_eq!(
        stat_slice.binary_rel_in_framework.as_deref(),
        Some(Path::new("Versions/A/MacStat")),
        "resolve_framework_executable_path must resolve past symlink to regular Versions/A/MacStat"
    );
    let stub_bin = td.path().join("stub_MacStat");
    fs::write(&stub_bin, b"macos-stub-bytes").unwrap();
    let staged_stat = stage_static_xcframework_stub_into_app(&stat_slice, &app_contents, &stub_bin)
        .expect("staging codeless stub into versioned macOS static framework must succeed");
    assert!(
        fs::symlink_metadata(staged_stat.join("MacStat"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "top-level MacStat symlink must remain intact after codeless stub replacement"
    );
    assert_eq!(
        fs::read(staged_stat.join("Versions/A/MacStat")).unwrap(),
        b"macos-stub-bytes",
        "Versions/A/MacStat must contain the codeless stub bytes"
    );
}
