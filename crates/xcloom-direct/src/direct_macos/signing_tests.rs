use super::direct_keychain_hint_target;
use xcloom_test_support::PlistWriteNoSyncExt;

#[test]
fn hardened_runtime_is_signed_only_on_macos_with_a_real_identity() {
    use super::target_sign_settings;
    use xcloom_sign::SigningMaterial;
    let on: std::collections::BTreeMap<String, String> =
        [("ENABLE_HARDENED_RUNTIME".to_string(), "YES".to_string())].into();
    // Ad-hoc "Sign to Run Locally": xcodebuild 27.2 passes no `-o runtime`.
    assert!(
        !target_sign_settings(&on, ApplePlatform::MacOs, &SigningMaterial::AdHoc).hardened_runtime
    );
    assert!(
        !target_sign_settings(
            &Default::default(),
            ApplePlatform::MacOs,
            &SigningMaterial::AdHoc
        )
        .hardened_runtime
    );
    assert!(
        !target_sign_settings(&on, ApplePlatform::Ios, &SigningMaterial::AdHoc).hardened_runtime
    );
}
use xcloom_asc::IdentityScope;
use xcloom_core::config::ApplePlatform;

#[test]
fn direct_keychain_hint_target_scopes_platform_and_simulator_alternative() {
    let ios_dev = direct_keychain_hint_target(ApplePlatform::Ios, false);
    assert_eq!(ios_dev.platform, Some(ApplePlatform::Ios));
    assert!(ios_dev.simulator_alternative);
    assert!(
        !IdentityScope::MacOsDeveloperId.fits(ios_dev.platform),
        "Direct iOS build must never suggest importing a macOS Developer ID cert"
    );
    assert!(IdentityScope::AnyPlatform.fits(ios_dev.platform));

    let ios_archive = direct_keychain_hint_target(ApplePlatform::Ios, true);
    assert_eq!(ios_archive.platform, Some(ApplePlatform::Ios));
    assert!(!ios_archive.simulator_alternative);
    assert!(!IdentityScope::MacOsDeveloperId.fits(ios_archive.platform));

    let mac_build = direct_keychain_hint_target(ApplePlatform::MacOs, false);
    assert_eq!(mac_build.platform, Some(ApplePlatform::MacOs));
    assert!(!mac_build.simulator_alternative);
    assert!(IdentityScope::MacOsDeveloperId.fits(mac_build.platform));
}

fn minimal_arm64_macho_exec() -> Vec<u8> {
    let mut macho = vec![0u8; 0x8000];
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    macho[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
    macho[20..24].copy_from_slice(&144u32.to_le_bytes()); // sizeofcmds
    macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // LC_SEGMENT_64 __TEXT
    macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    macho[36..40].copy_from_slice(&72u32.to_le_bytes());
    macho[40..46].copy_from_slice(b"__TEXT");
    macho[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[80..88].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[88..92].copy_from_slice(&5u32.to_le_bytes());
    macho[92..96].copy_from_slice(&5u32.to_le_bytes());

    // LC_SEGMENT_64 __LINKEDIT
    macho[104..108].copy_from_slice(&0x19u32.to_le_bytes());
    macho[108..112].copy_from_slice(&72u32.to_le_bytes());
    macho[112..122].copy_from_slice(b"__LINKEDIT");
    macho[128..136].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    macho[136..144].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[144..152].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[152..160].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[160..164].copy_from_slice(&1u32.to_le_bytes());
    macho[164..168].copy_from_slice(&1u32.to_le_bytes());
    macho
}

fn write_test_plist(path: &std::path::Path, entries: &[(&str, &str)]) {
    let mut dict = plist::Dictionary::new();
    for (k, v) in entries {
        dict.insert((*k).to_string(), plist::Value::String((*v).to_string()));
    }
    plist::Value::Dictionary(dict)
        .write_xml_nosync(path)
        .unwrap();
}

#[test]
fn sign_bundle_discovers_and_signs_extensions_and_plugins_appex_before_host_app() {
    use super::{bundle_signed_artifacts_present, sign_bundle, BundleSignMode};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::fs;
    use xcloom_sign::{
        code_items, read_embedded_entitlements, verify_signature_pure, SigningMaterial,
    };

    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("SampleCapture.app");
    let extkit_dir = app_dir.join("Extensions/SampleCaptureExt.appex");
    let plugin_dir = app_dir.join("PlugIns/ClassicWidget.appex");
    fs::create_dir_all(&extkit_dir).unwrap();
    fs::create_dir_all(&plugin_dir).unwrap();

    let unsigned_macho = minimal_arm64_macho_exec();
    let unsigned_hash: [u8; 32] = Sha256::digest(&unsigned_macho).into();

    fs::write(app_dir.join("SampleCapture"), &unsigned_macho).unwrap();
    write_test_plist(
        &app_dir.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.samplecapture"),
            ("CFBundleExecutable", "SampleCapture"),
            ("CFBundlePackageType", "APPL"),
        ],
    );

    fs::write(extkit_dir.join("SampleCaptureExt"), &unsigned_macho).unwrap();
    write_test_plist(
        &extkit_dir.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.samplecapture.capture"),
            ("CFBundleExecutable", "SampleCaptureExt"),
            ("CFBundlePackageType", "XPC!"),
        ],
    );

    fs::write(plugin_dir.join("ClassicWidget"), &unsigned_macho).unwrap();
    write_test_plist(
        &plugin_dir.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.samplecapture.widget"),
            ("CFBundleExecutable", "ClassicWidget"),
            ("CFBundlePackageType", "XPC!"),
        ],
    );

    let executables = [
        app_dir.join("SampleCapture"),
        extkit_dir.join("SampleCaptureExt"),
        plugin_dir.join("ClassicWidget"),
    ];
    for executable in &executables {
        super::super::link::set_exec_permissions(executable).unwrap();
    }

    // Bundle walk must discover BOTH Extensions/*.appex and PlugIns/*.appex alongside host .app.
    let discovered = code_items(&app_dir);
    assert!(
        discovered.contains(&extkit_dir),
        "code_items must discover Extensions/SampleCaptureExt.appex: {discovered:?}"
    );
    assert!(
        discovered.contains(&plugin_dir),
        "code_items must discover PlugIns/ClassicWidget.appex: {discovered:?}"
    );
    assert!(discovered.contains(&app_dir));

    let mk_ent = |group: &str| {
        let mut d = plist::Dictionary::new();
        d.insert(
            "com.apple.security.application-groups".into(),
            plist::Value::Array(vec![plist::Value::String(group.into())]),
        );
        d
    };
    let app_ent = mk_ent("group.com.example.samplecapture.host");
    let extkit_ent = mk_ent("group.com.example.samplecapture.capture");
    let plugin_ent = mk_ent("group.com.example.samplecapture.widget");

    let mut ent_map = BTreeMap::new();
    ent_map.insert(app_dir.clone(), app_ent.clone());
    ent_map.insert(extkit_dir.clone(), extkit_ent.clone());
    ent_map.insert(plugin_dir.clone(), plugin_ent.clone());

    let out = sign_bundle(
        &app_dir,
        true,
        "",
        &SigningMaterial::AdHoc,
        &xcloom_sign::SignSettings::default(),
        BundleSignMode::HostAppIncremental {
            already_signed: false,
            nested_changed: true,
            resources_changed: true,
            info_changed: true,
            binary_changed: true,
            scripts_mutated_non_exec: false,
            prev_signed_digest: "",
            all_appex_presigned: false,
            staged_dynamic_xcf: false,
            presigned_appex_touched: false,
            unsigned_nested_items: vec![extkit_dir.clone(), plugin_dir.clone()],
            unsigned_copies: Vec::new(),
            app_entitlements: Some(app_ent.clone()),
            entitlements_map: &ent_map,
            cas_root: None,
            bundle_digest: "",
            bundle_leaf: "SampleCapture.app",
            counters: None,
        },
    )
    .expect("full-tree signing with Extensions/ and PlugIns/ must succeed");
    assert!(out.signed);
    assert_eq!(out.path_label, "full-tree");

    // Verify nested bundles and host bundle all pass signature verification and preserve entitlements.
    verify_signature_pure(&extkit_dir).expect("Extensions/SampleCaptureExt.appex must verify");
    verify_signature_pure(&plugin_dir).expect("PlugIns/ClassicWidget.appex must verify");
    verify_signature_pure(&app_dir).expect("host SampleCapture.app must verify");
    assert_eq!(read_embedded_entitlements(&extkit_dir), Some(extkit_ent));
    assert_eq!(read_embedded_entitlements(&plugin_dir), Some(plugin_ent));
    assert_eq!(read_embedded_entitlements(&app_dir), Some(app_ent));

    // Prove inner-before-outer signing order: host CodeResources must seal the POST-SIGN
    // executable hash and _CodeSignature/CodeResources hash of BOTH Extensions/ and PlugIns/!
    let outer_cr: plist::Value =
        plist::from_file(app_dir.join("_CodeSignature/CodeResources")).unwrap();
    let files2 = outer_cr
        .as_dictionary()
        .unwrap()
        .get("files2")
        .unwrap()
        .as_dictionary()
        .unwrap();
    for (rel_exec, rel_cr) in [
        (
            "Extensions/SampleCaptureExt.appex/SampleCaptureExt",
            "Extensions/SampleCaptureExt.appex/_CodeSignature/CodeResources",
        ),
        (
            "PlugIns/ClassicWidget.appex/ClassicWidget",
            "PlugIns/ClassicWidget.appex/_CodeSignature/CodeResources",
        ),
    ] {
        let signed_exec_bytes = fs::read(app_dir.join(rel_exec)).unwrap();
        let signed_exec_hash: [u8; 32] = Sha256::digest(&signed_exec_bytes).into();
        assert_ne!(
            signed_exec_hash, unsigned_hash,
            "{rel_exec} must be mutated by embedded LC_CODE_SIGNATURE"
        );
        let sealed_exec_hash = files2
            .get(rel_exec)
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("hash2"))
            .and_then(|v| v.as_data())
            .unwrap_or_else(|| panic!("outer CodeResources must seal {rel_exec}"));
        assert_eq!(
            sealed_exec_hash,
            signed_exec_hash.as_slice(),
            "outer CodeResources must seal POST-SIGN {rel_exec} (inner signed before outer)"
        );

        let inner_cr_bytes = fs::read(app_dir.join(rel_cr)).unwrap();
        let inner_cr_hash: [u8; 32] = Sha256::digest(&inner_cr_bytes).into();
        let sealed_cr_hash = files2
            .get(rel_cr)
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("hash2"))
            .and_then(|v| v.as_data())
            .unwrap_or_else(|| panic!("outer CodeResources must seal {rel_cr}"));
        assert_eq!(
            sealed_cr_hash,
            inner_cr_hash.as_slice(),
            "outer CodeResources must seal inner {rel_cr} (inner signed before outer)"
        );
    }

    // Direct Engine artifact completeness check must verify Extensions/*.appex recursively.
    assert!(bundle_signed_artifacts_present(&app_dir, None));
    #[cfg(unix)]
    for executable in &executables {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(executable, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!bundle_signed_artifacts_present(&app_dir, None));
        assert!(!bundle_signed_artifacts_present(
            &app_dir,
            Some("SampleCapture")
        ));
        super::super::link::set_exec_permissions(executable).unwrap();
        assert!(bundle_signed_artifacts_present(&app_dir, None));
    }
    fs::remove_file(extkit_dir.join("_CodeSignature/CodeResources")).unwrap();
    assert!(
        !bundle_signed_artifacts_present(&app_dir, None),
        "missing Extensions/*.appex CodeResources must invalidate bundle_signed_artifacts_present"
    );
}
