use super::*;
use xcloom_sign::{sign_macho_bytes, sign_single_item_pure, PureSignOptions, SigningMaterial};

fn synth_arm64_exec() -> Vec<u8> {
    let mut bin = vec![0u8; 0x4000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes());
    bin[16..20].copy_from_slice(&2u32.to_le_bytes());
    bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_0800u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x800u32.to_le_bytes());
    bin[0x800..0x804].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_2000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
    bin
}

#[test]
fn discover_executable_bundles_sorts_deepest_nested_bundles_first() {
    let tmp = tempfile::tempdir().unwrap();
    let apps_root = tmp.path().join("Applications");
    let app = apps_root.join("Main.app");
    let appex = app.join("PlugIns/Share.appex");
    let xpc = app.join("XPCServices/Worker.xpc");
    let fw = app.join("Frameworks/CoreKit.framework");
    let watch_app = app.join("Watch/WatchComp.app");
    let watch_ext = watch_app.join("PlugIns/WatchExt.appex");
    let ignored_sc = app.join("SC_Info/Fake.appex");
    for dir in [&app, &appex, &xpc, &fw, &watch_app, &watch_ext, &ignored_sc] {
        fs::create_dir_all(dir).unwrap();
        let mut d = Dictionary::new();
        d.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.test.x".into()),
        );
        write_plist_with_format(&dir.join("Info.plist"), &d, PlistFormat::Xml).unwrap();
    }

    let found = discover_executable_bundles(&apps_root);
    assert_eq!(found.len(), 6);
    // Deepest item (`Watch/WatchComp.app/PlugIns/WatchExt.appex`) MUST appear first, and root `Main.app` MUST appear last!
    assert_eq!(found.first().unwrap(), &watch_ext);
    assert_eq!(found.last().unwrap(), &app);
    assert!(!found.contains(&ignored_sc));
}

#[test]
fn bundle_executable_resolves_flat_ios_macos_contents_and_versioned_framework() {
    let tmp = tempfile::tempdir().unwrap();

    // 1) Flat iOS `.app`
    let ios = tmp.path().join("IosApp.app");
    fs::create_dir_all(&ios).unwrap();
    fs::write(ios.join("IosBin"), b"macho").unwrap();
    let mut d1 = Dictionary::new();
    d1.insert("CFBundleExecutable".into(), Value::String("IosBin".into()));
    write_plist_with_format(&ios.join("Info.plist"), &d1, PlistFormat::Xml).unwrap();
    assert_eq!(bundle_executable(&ios).unwrap(), ios.join("IosBin"));

    // 2) macOS `Contents/MacOS/` `.app`
    let mac = tmp.path().join("MacApp.app");
    fs::create_dir_all(mac.join("Contents/MacOS")).unwrap();
    fs::write(mac.join("Contents/MacOS/MacBin"), b"macho").unwrap();
    let mut d2 = Dictionary::new();
    d2.insert("CFBundleExecutable".into(), Value::String("MacBin".into()));
    write_plist_with_format(&mac.join("Contents/Info.plist"), &d2, PlistFormat::Xml).unwrap();
    assert_eq!(
        bundle_executable(&mac).unwrap(),
        mac.join("Contents/MacOS/MacBin")
    );

    // 3) Versioned `.framework` fallback via stem when `Info.plist` is absent
    let fw = tmp.path().join("Engine.framework");
    fs::create_dir_all(fw.join("Versions/Current")).unwrap();
    fs::write(fw.join("Versions/Current/Engine"), b"macho").unwrap();
    assert_eq!(
        bundle_executable(&fw).unwrap(),
        fw.join("Versions/Current/Engine")
    );

    // 4) Empty directory returns None
    let empty = tmp.path().join("Empty.app");
    fs::create_dir_all(&empty).unwrap();
    assert!(bundle_executable(&empty).is_none());
}

#[test]
fn read_codesign_meta_and_archived_entitlements_extract_from_pure_rust_superblob() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Signed.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Signed"), synth_arm64_exec()).unwrap();
    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("Signed".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.signed".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    let mut ent = Dictionary::new();
    ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.acme.shared".into())]),
    );
    let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert =
        xcloom_sign::der_cms::build_self_signed_x509_cert_der(&key, "Archive Test Cert", "US")
            .unwrap();
    let cert_mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();

    sign_single_item_pure(&app, "TEAMARCH1", Some(ent), &cert_mat).unwrap();

    let (_, team) = read_codesign_meta(&app);
    assert_eq!(team, "TEAMARCH1");

    let extracted = read_archived_entitlements(&app);
    assert_eq!(
        extracted.get("aps-environment").and_then(|v| v.as_string()),
        Some("development")
    );
    let groups = extracted
        .get("com.apple.security.application-groups")
        .and_then(|v| v.as_array())
        .unwrap();
    assert_eq!(groups[0].as_string(), Some("group.com.acme.shared"));

    // Also test Universal Fat Mach-O slice extraction in `extract_superblob_entitlements_and_team`
    let mut ent2 = Dictionary::new();
    ent2.insert("get-task-allow".into(), Value::Boolean(true));
    let signed_slice = sign_macho_bytes(
        &synth_arm64_exec(),
        &PureSignOptions {
            identifier: "com.acme.fat".into(),
            team_id: "TEAMFAT2".into(),
            entitlements: Some(ent2),
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: cert_mat,
        },
    )
    .unwrap();
    let off0 = 0x1000usize;
    let mut fat = vec![0u8; off0 + signed_slice.len()];
    fat[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
    fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat[16..20].copy_from_slice(&(off0 as u32).to_be_bytes());
    fat[20..24].copy_from_slice(&(signed_slice.len() as u32).to_be_bytes());
    fat[off0..].copy_from_slice(&signed_slice);
    let fat_p = tmp.path().join("FatExec");
    fs::write(&fat_p, &fat).unwrap();
    let (fat_ent, fat_team) = extract_superblob_entitlements_and_team(&fat_p).unwrap();
    assert_eq!(fat_team, "TEAMFAT2");
    assert_eq!(
        fat_ent
            .unwrap()
            .get("get-task-allow")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );

    // Multi-slice FAT: slice 0 unsigned x86_64 + slice 1 signed arm64 -> must find arm64 slice 1!
    let mut unsigned_x86 = synth_arm64_exec();
    unsigned_x86[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    let s0_off = 0x1000usize;
    let s1_off = (s0_off + unsigned_x86.len() + 0xfff) & !0xfff;
    let mut fat_multi = vec![0u8; s1_off + signed_slice.len()];
    fat_multi[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
    fat_multi[4..8].copy_from_slice(&2u32.to_be_bytes());
    fat_multi[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat_multi[16..20].copy_from_slice(&(s0_off as u32).to_be_bytes());
    fat_multi[20..24].copy_from_slice(&(unsigned_x86.len() as u32).to_be_bytes());
    fat_multi[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat_multi[36..40].copy_from_slice(&(s1_off as u32).to_be_bytes());
    fat_multi[40..44].copy_from_slice(&(signed_slice.len() as u32).to_be_bytes());
    fat_multi[s0_off..s0_off + unsigned_x86.len()].copy_from_slice(&unsigned_x86);
    fat_multi[s1_off..s1_off + signed_slice.len()].copy_from_slice(&signed_slice);
    let fat_multi_p = tmp.path().join("FatMultiSlice");
    fs::write(&fat_multi_p, &fat_multi).unwrap();
    let (m_ent, m_team) = extract_superblob_entitlements_and_team(&fat_multi_p).unwrap();
    assert_eq!(m_team, "TEAMFAT2");
    assert_eq!(
        m_ent
            .unwrap()
            .get("get-task-allow")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
}

#[test]
fn has_background_assets_extension_detects_ex_and_ns_extension_points() {
    let tmp = tempfile::tempdir().unwrap();
    let app1 = tmp.path().join("Normal.app");
    let wid = app1.join("PlugIns/Widget.appex");
    fs::create_dir_all(&wid).unwrap();
    let mut ns_w = Dictionary::new();
    ns_w.insert(
        "NSExtensionPointIdentifier".into(),
        Value::String("com.apple.widgetkit-extension".into()),
    );
    let mut d_w = Dictionary::new();
    d_w.insert("NSExtension".into(), Value::Dictionary(ns_w));
    write_plist_with_format(&wid.join("Info.plist"), &d_w, PlistFormat::Xml).unwrap();
    assert!(!has_background_assets_extension(&app1));

    let app2 = tmp.path().join("BAApp.app");
    let ba = app2.join("Extensions/Downloader.appex");
    fs::create_dir_all(&ba).unwrap();
    let mut ex = Dictionary::new();
    ex.insert(
        "EXExtensionPointIdentifier".into(),
        Value::String("com.apple.background-asset-downloader-extension".into()),
    );
    let mut d_ba = Dictionary::new();
    d_ba.insert("EXAppExtensionAttributes".into(), Value::Dictionary(ex));
    write_plist_with_format(&ba.join("Info.plist"), &d_ba, PlistFormat::Xml).unwrap();
    assert!(has_background_assets_extension(&app2));
}

#[test]
fn stamp_existing_xcarchive_updates_cfbundleversion_and_build_commit_across_nested_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Stamp.xcarchive");
    let app = xc.join("Products/Applications/Stamp.app");
    let ext = app.join("PlugIns/Ext.appex");
    fs::create_dir_all(&ext).unwrap();

    let mut app_props = Dictionary::new();
    app_props.insert("CFBundleVersion".into(), Value::String("1".into()));
    let mut arch_pl = Dictionary::new();
    arch_pl.insert("ApplicationProperties".into(), Value::Dictionary(app_props));
    write_plist_with_format(&xc.join("Info.plist"), &arch_pl, PlistFormat::Xml).unwrap();

    let mut app_pl = Dictionary::new();
    app_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.stamp".into()),
    );
    app_pl.insert("CFBundleVersion".into(), Value::String("1".into()));
    app_pl.insert("XCLoomBuildCommit".into(), Value::String("old".into()));
    write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Binary).unwrap();

    let mut ext_pl = Dictionary::new();
    ext_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.stamp.ext".into()),
    );
    ext_pl.insert("CFBundleVersion".into(), Value::String("1".into()));
    ext_pl.insert("WidgetBuildCommit".into(), Value::String("old".into()));
    write_plist_with_format(&ext.join("Info.plist"), &ext_pl, PlistFormat::Xml).unwrap();

    let res = assemble_and_stamp_archive(&AssembleArchiveOptions {
        archive_path: xc.clone(),
        build_number: "777".into(),
        commit_sha: "deadbeef42".into(),
        resign_identity: String::new(),
        assemble_from_derived_data: None,
        configuration: "Release".into(),
        scheme: "Stamp".into(),
        platform: ApplePlatform::Ios,
        allow_async_dsym: false,
        skip_resign: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(res.stamped_bundles, 2);

    let (arch_after, _) = read_plist_preserving_format(&xc.join("Info.plist")).unwrap();
    assert_eq!(
        arch_after
            .get("ApplicationProperties")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("CFBundleVersion"))
            .and_then(|v| v.as_string()),
        Some("777")
    );

    let (app_after, app_fmt) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    assert_eq!(
        app_fmt,
        PlistFormat::Binary,
        "binary plist format must be preserved"
    );
    assert_eq!(
        app_after.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("777")
    );
    assert_eq!(
        app_after
            .get("XCLoomBuildCommit")
            .and_then(|v| v.as_string()),
        Some("deadbeef42")
    );

    let (ext_after, _) = read_plist_preserving_format(&ext.join("Info.plist")).unwrap();
    assert_eq!(
        ext_after.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("777")
    );
    assert_eq!(
        ext_after
            .get("WidgetBuildCommit")
            .and_then(|v| v.as_string()),
        Some("deadbeef42")
    );
}

#[test]
fn extra_app_info_plist_defaults_fills_only_missing_or_placeholder_keys_on_root_app() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Defaults.xcarchive");
    let app = xc.join("Products/Applications/Defaults.app");
    let ext = app.join("PlugIns/Widget.appex");
    fs::create_dir_all(&ext).unwrap();

    let mut app_pl = Dictionary::new();
    app_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.defaults".into()),
    );
    app_pl.insert("CFBundleVersion".into(), Value::String("10".into()));
    app_pl.insert("DTXcodeBuild".into(), Value::String("KEEP_ME".into()));
    app_pl.insert("DTSDKBuild".into(), Value::String("$(SDK_BUILD)".into()));
    write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

    let mut ext_pl = Dictionary::new();
    ext_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.defaults.widget".into()),
    );
    ext_pl.insert("CFBundleVersion".into(), Value::String("10".into()));
    write_plist_with_format(&ext.join("Info.plist"), &ext_pl, PlistFormat::Xml).unwrap();

    let mut defaults = BTreeMap::new();
    defaults.insert("DTPlatformVersion".into(), "27.1".into());
    defaults.insert("DTXcodeBuild".into(), "OVERWRITE_ATTEMPT".into());
    defaults.insert("DTSDKBuild".into(), "24A94232".into());

    assemble_and_stamp_archive(&AssembleArchiveOptions {
        archive_path: xc.clone(),
        build_number: "10".into(),
        commit_sha: String::new(),
        resign_identity: String::new(),
        assemble_from_derived_data: None,
        configuration: "Release".into(),
        scheme: "Defaults".into(),
        platform: ApplePlatform::Ios,
        allow_async_dsym: false,
        skip_resign: true,
        extra_app_info_plist_defaults: defaults,
        ..Default::default()
    })
    .unwrap();

    let (app_after, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    assert_eq!(
        app_after
            .get("DTPlatformVersion")
            .and_then(|v| v.as_string()),
        Some("27.1")
    );
    assert_eq!(
        app_after.get("DTXcodeBuild").and_then(|v| v.as_string()),
        Some("KEEP_ME")
    );
    assert_eq!(
        app_after.get("DTSDKBuild").and_then(|v| v.as_string()),
        Some("24A94232")
    );

    let (ext_after, _) = read_plist_preserving_format(&ext.join("Info.plist")).unwrap();
    assert_eq!(ext_after.get("DTPlatformVersion"), None);
}

#[test]
fn prepare_archive_out_dir_refuses_arbitrary_or_non_xcloom_dirs_and_replaces_sentinel_with_overwrite(
) {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Non-.xcarchive directory is refused even with overwrite=true and untouched.
    let victim = tmp.path().join("victim");
    fs::create_dir_all(victim.join("keep")).unwrap();
    fs::write(victim.join("README.txt"), b"important").unwrap();
    fs::write(victim.join("keep/notes.txt"), b"precious").unwrap();
    assert!(prepare_archive_out_dir(&victim, false).is_err());
    assert!(prepare_archive_out_dir(&victim, true).is_err());
    assert_eq!(fs::read(victim.join("README.txt")).unwrap(), b"important");
    assert_eq!(
        fs::read(victim.join("keep/notes.txt")).unwrap(),
        b"precious"
    );

    // 2. Existing non-empty `.xcarchive` without `.xcloom-archive` sentinel is refused
    // both without AND with `--overwrite`, leaving its contents untouched.
    let foreign_arch = tmp.path().join("Foreign.xcarchive");
    fs::create_dir_all(foreign_arch.join("Products")).unwrap();
    fs::write(foreign_arch.join("Info.plist"), b"hand-kept").unwrap();
    assert!(prepare_archive_out_dir(&foreign_arch, false).is_err());
    assert!(prepare_archive_out_dir(&foreign_arch, true).is_err());
    assert_eq!(
        fs::read(foreign_arch.join("Info.plist")).unwrap(),
        b"hand-kept"
    );

    // 3. Forged sentinel ("x") with empty Products/ and user notes is refused even with `--overwrite`.
    let forged_arch = tmp.path().join("Forged.xcarchive");
    fs::create_dir_all(forged_arch.join("Products")).unwrap();
    fs::create_dir_all(forged_arch.join("MyNotes")).unwrap();
    fs::write(forged_arch.join(XCLOOM_ARCHIVE_SENTINEL), b"x").unwrap();
    fs::write(forged_arch.join("MyNotes/thesis.txt"), b"do not delete").unwrap();
    assert!(prepare_archive_out_dir(&forged_arch, true).is_err());
    assert_eq!(
        fs::read(forged_arch.join("MyNotes/thesis.txt")).unwrap(),
        b"do not delete"
    );

    // 4. Valid JSON sentinel + unexpected user file inside `.xcarchive` is STILL refused with `--overwrite`!
    let tainted_arch = tmp.path().join("Tainted.xcarchive");
    fs::create_dir_all(tainted_arch.join("Products/Applications")).unwrap();
    fs::write(tainted_arch.join("Info.plist"), b"old").unwrap();
    write_xcloom_archive_sentinel(&tainted_arch).unwrap();
    fs::write(tainted_arch.join("notes.txt"), b"user-added-note").unwrap();
    assert!(prepare_archive_out_dir(&tainted_arch, true).is_err());
    assert_eq!(
        fs::read(tainted_arch.join("notes.txt")).unwrap(),
        b"user-added-note"
    );

    // 5. Valid XCLoom `.xcarchive` (structured JSON sentinel + standard archive entries):
    // - refused without `--overwrite` (contents untouched)
    // - `prepare_archive_out_dir(&xcloom_arch, true)` succeeds WITHOUT deleting it yet (so a
    //   failed build leaves the previous archive completely intact!)
    // - `commit_staged_archive_to_target` atomically swaps the new staged archive in!
    let xcloom_arch = tmp.path().join("Owned.xcarchive");
    fs::create_dir_all(xcloom_arch.join("Products/Applications/Owned.app")).unwrap();
    fs::write(xcloom_arch.join("Info.plist"), b"old-build").unwrap();
    write_xcloom_archive_sentinel(&xcloom_arch).unwrap();
    assert!(prepare_archive_out_dir(&xcloom_arch, false).is_err());
    assert_eq!(
        fs::read(xcloom_arch.join("Info.plist")).unwrap(),
        b"old-build"
    );

    prepare_archive_out_dir(&xcloom_arch, true).unwrap();
    assert_eq!(
        fs::read(xcloom_arch.join("Info.plist")).unwrap(),
        b"old-build",
        "prepare_archive_out_dir must NOT delete existing archive before build succeeds"
    );

    let staged = tmp.path().join(".xcloom-stage-test.xcarchive");
    fs::create_dir_all(staged.join("Products/Applications/Owned.app")).unwrap();
    fs::write(staged.join("Info.plist"), b"new-build").unwrap();
    write_xcloom_archive_sentinel(&staged).unwrap();
    commit_staged_archive_to_target(&staged, &xcloom_arch, true).unwrap();
    assert!(!staged.exists(), "staged dir must be moved into target");
    assert_eq!(
        fs::read(xcloom_arch.join("Info.plist")).unwrap(),
        b"new-build"
    );
    let parsed = validate_xcloom_archive_for_overwrite(&xcloom_arch).unwrap();
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.product_name, "Owned");
}

/// Build a synthetic arm64 Mach-O with LC_UUID and an optional `LC_LOAD_DYLIB` load command.
fn synth_arm64_exec_with_uuid_and_dylib(dylib_load: Option<&str>) -> Vec<u8> {
    let mut exec = synth_arm64_exec();
    let mut ncmds = 3u32;
    let mut sizeofcmds = 152u32 + 72u32 + 24u32;
    let c2 = 256usize;
    exec[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
    exec[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    exec[c2 + 8..c2 + 24].copy_from_slice(&[0x55u8; 16]);
    if let Some(dpath) = dylib_load {
        let mut str_bytes = dpath.as_bytes().to_vec();
        str_bytes.push(0);
        let raw_len = 24usize + str_bytes.len();
        let cmdsize = (raw_len + 7) & !7;
        let c3 = c2 + 24;
        exec[c3..c3 + 4].copy_from_slice(&0x0cu32.to_le_bytes()); // LC_LOAD_DYLIB
        exec[c3 + 4..c3 + 8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
        exec[c3 + 8..c3 + 12].copy_from_slice(&24u32.to_le_bytes()); // name offset
        exec[c3 + 24..c3 + 24 + str_bytes.len()].copy_from_slice(&str_bytes);
        ncmds += 1;
        sizeofcmds += cmdsize as u32;
    }
    exec[16..20].copy_from_slice(&ncmds.to_le_bytes());
    exec[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    exec
}

#[test]
fn assemble_excludes_preview_and_debug_dylibs_from_xcarchive() {
    let tmp = tempfile::tempdir().unwrap();
    let dd = tmp.path().join("dd");
    let app = dd.join("Build/Products/Debug-iphoneos/Demo.app");
    let fw = app.join("Frameworks/Kit.framework");
    fs::create_dir_all(&fw).unwrap();
    let exec = synth_arm64_exec_with_uuid_and_dylib(None);
    fs::write(app.join("Demo"), &exec).unwrap();
    let dsym_dwarf =
        dd.join("Build/Products/Debug-iphoneos/Demo.app.dSYM/Contents/Resources/DWARF");
    fs::create_dir_all(&dsym_dwarf).unwrap();
    fs::write(dsym_dwarf.join("Demo"), &exec).unwrap();
    fs::write(app.join("__preview.dylib"), b"preview-stub").unwrap();
    fs::write(app.join("Demo.debug.dylib"), b"debug-stub").unwrap();
    fs::write(fw.join("Kit"), &exec).unwrap();
    fs::write(fw.join("Kit.debug.dylib"), b"fw-debug-stub").unwrap();
    fs::write(app.join("Frameworks/libreal.dylib"), b"real-dylib").unwrap();

    let mut pl = Dictionary::new();
    pl.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
    pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.demo".into()),
    );
    pl.insert("CFBundleVersion".into(), Value::String("1".into()));
    write_plist_with_format(&app.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let mut fpl = Dictionary::new();
    fpl.insert("CFBundleExecutable".into(), Value::String("Kit".into()));
    fpl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.kit".into()),
    );
    write_plist_with_format(&fw.join("Info.plist"), &fpl, PlistFormat::Xml).unwrap();

    let out_arch = tmp.path().join("Demo.xcarchive");
    let res = assemble_and_stamp_archive(&AssembleArchiveOptions {
        archive_path: out_arch.clone(),
        build_number: "99".into(),
        commit_sha: "abc123456".into(),
        resign_identity: String::new(),
        assemble_from_derived_data: Some(dd),
        configuration: "Debug".into(),
        scheme: "Demo".into(),
        platform: ApplePlatform::Ios,
        allow_async_dsym: true,
        skip_resign: true,
        ..Default::default()
    })
    .unwrap();
    if let Some(h) = res.async_dsym_handle {
        let _ = h.join();
    }

    let dst_app = out_arch.join("Products/Applications/Demo.app");
    assert!(
        !dst_app.join("__preview.dylib").exists(),
        "unreferenced __preview.dylib must be stripped"
    );
    assert!(
        !dst_app.join("Demo.debug.dylib").exists(),
        "unreferenced *.debug.dylib must be stripped"
    );
    assert!(
        !dst_app
            .join("Frameworks/Kit.framework/Kit.debug.dylib")
            .exists(),
        "unreferenced nested *.debug.dylib must be stripped"
    );
    assert!(
        dst_app.join("Frameworks/libreal.dylib").is_file(),
        "real dylib must be preserved"
    );
    assert!(
        out_arch.join(XCLOOM_ARCHIVE_SENTINEL).is_file(),
        "sentinel must be written"
    );
    validate_xcloom_archive_for_overwrite(&out_arch).expect("sentinel JSON must be valid");
}

#[test]
fn assemble_preserves_debug_dylib_when_linked_via_lc_load_dylib_and_rejects_broken_links() {
    let tmp = tempfile::tempdir().unwrap();
    let dd = tmp.path().join("dd");
    let app = dd.join("Build/Products/Debug-iphoneos/LinkedDemo.app");
    fs::create_dir_all(&app).unwrap();

    // Main executable links `@rpath/LinkedDemo.debug.dylib` via real Mach-O LC_LOAD_DYLIB!
    let linked_exec = synth_arm64_exec_with_uuid_and_dylib(Some("@rpath/LinkedDemo.debug.dylib"));
    let plain_dylib = synth_arm64_exec_with_uuid_and_dylib(None);
    fs::write(app.join("LinkedDemo"), &linked_exec).unwrap();
    let dsym_dwarf =
        dd.join("Build/Products/Debug-iphoneos/LinkedDemo.app.dSYM/Contents/Resources/DWARF");
    fs::create_dir_all(&dsym_dwarf).unwrap();
    fs::write(dsym_dwarf.join("LinkedDemo"), &linked_exec).unwrap();
    fs::write(app.join("LinkedDemo.debug.dylib"), &plain_dylib).unwrap();
    // Unreferenced artifacts must still be removed.
    fs::write(app.join("__preview.dylib"), b"unused-preview").unwrap();
    fs::write(app.join("Unused.debug.dylib"), b"unused-debug").unwrap();

    let mut pl = Dictionary::new();
    pl.insert(
        "CFBundleExecutable".into(),
        Value::String("LinkedDemo".into()),
    );
    pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.linkeddemo".into()),
    );
    pl.insert("CFBundleVersion".into(), Value::String("1".into()));
    write_plist_with_format(&app.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let out_arch = tmp.path().join("LinkedDemo.xcarchive");
    let res = assemble_and_stamp_archive(&AssembleArchiveOptions {
        archive_path: out_arch.clone(),
        build_number: "100".into(),
        commit_sha: "abc123456".into(),
        resign_identity: String::new(),
        assemble_from_derived_data: Some(dd),
        configuration: "Debug".into(),
        scheme: "LinkedDemo".into(),
        platform: ApplePlatform::Ios,
        allow_async_dsym: true,
        skip_resign: true,
        ..Default::default()
    })
    .unwrap();
    if let Some(h) = res.async_dsym_handle {
        let _ = h.join();
    }

    let dst_app = out_arch.join("Products/Applications/LinkedDemo.app");
    assert!(
        dst_app.join("LinkedDemo.debug.dylib").is_file(),
        "LC_LOAD_DYLIB-referenced LinkedDemo.debug.dylib MUST be preserved so the app launches"
    );
    assert!(
        !dst_app.join("__preview.dylib").exists(),
        "unreferenced __preview.dylib must be stripped"
    );
    assert!(
        !dst_app.join("Unused.debug.dylib").exists(),
        "unreferenced Unused.debug.dylib must be stripped"
    );
    verify_bundle_local_debug_dylib_loads(&dst_app)
        .expect("all bundle-local LC_LOAD_DYLIBs must resolve");

    // Removing the linked debug dylib must be caught immediately by `verify_bundle_local_debug_dylib_loads`.
    fs::remove_file(dst_app.join("LinkedDemo.debug.dylib")).unwrap();
    let broken = verify_bundle_local_debug_dylib_loads(&dst_app).unwrap_err();
    assert!(
        broken.to_string().contains("LinkedDemo.debug.dylib"),
        "expected unresolved LC_LOAD_DYLIB error, got: {broken}"
    );
}

#[test]
fn extract_superblob_entitlements_handles_corrupt_or_unsigned_macho_without_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let p_short = tmp.path().join("short");
    fs::write(&p_short, b"tiny").unwrap();
    assert!(extract_superblob_entitlements_and_team(&p_short).is_none());

    let p_unsigned = tmp.path().join("unsigned");
    fs::write(&p_unsigned, synth_arm64_exec()).unwrap();
    assert!(extract_superblob_entitlements_and_team(&p_unsigned).is_none());
}

#[test]
fn strip_appintents_ssu_yaml_removes_build_only_yaml_and_empty_metadata_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Demo.app");
    let meta = app.join("Metadata.appintents");
    let nested_meta = app.join("PlugIns/Ext.appex/Metadata.appintents");
    fs::create_dir_all(&meta).unwrap();
    fs::create_dir_all(&nested_meta).unwrap();
    fs::write(meta.join("root.ssu.yaml"), b"ssu: 1\n").unwrap();
    fs::write(meta.join("extract.actionsdata"), b"{}").unwrap();
    fs::write(nested_meta.join("ext.ssu.yaml"), b"ssu: 2\n").unwrap();

    strip_appintents_ssu_yaml(&app);
    assert!(!meta.join("root.ssu.yaml").exists());
    assert!(
        meta.join("extract.actionsdata").exists(),
        "non-yaml appintents metadata preserved"
    );
    assert!(
        !nested_meta.exists(),
        "empty Metadata.appintents directory pruned"
    );
}

fn write_info(path: &Path, entries: &[(&str, &str)]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut d = Dictionary::new();
    for (k, v) in entries {
        d.insert((*k).into(), Value::String((*v).into()));
    }
    write_plist_with_format(path, &d, PlistFormat::Xml).unwrap();
}

fn plist_string(path: &Path, key: &str) -> Option<String> {
    read_plist_preserving_format(path)
        .ok()
        .and_then(|(d, _)| d.get(key).and_then(|v| v.as_string()).map(str::to_string))
}

fn assemble_opts(archive: &Path, dd: &Path) -> AssembleArchiveOptions {
    AssembleArchiveOptions {
        archive_path: archive.to_path_buf(),
        build_number: "42".into(),
        commit_sha: "cafef00d".into(),
        resign_identity: String::new(),
        assemble_from_derived_data: Some(dd.to_path_buf()),
        configuration: "Release".into(),
        scheme: "App".into(),
        platform: ApplePlatform::Ios,
        allow_async_dsym: false,
        skip_resign: true,
        ..Default::default()
    }
}

fn staging_leftovers(parent: &Path) -> Vec<String> {
    fs::read_dir(parent)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".xcloom-"))
        .collect()
}

#[test]
fn assemble_from_refuses_non_xcarchive_targets_and_leaves_them_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let dd = tmp.path().join("DD");
    write_info(
        &dd.join("Build/Products/Release-iphoneos/App.app/Info.plist"),
        &[("CFBundleExecutable", "App")],
    );

    // 1) A user directory whose name does not end in `.xcarchive`.
    let docs = tmp.path().join("Documents");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("precious.txt"), b"keep me").unwrap();
    let err = assemble_and_stamp_archive(&assemble_opts(&docs, &dd))
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains(".xcarchive"), "{err:#}");
    assert_eq!(fs::read(docs.join("precious.txt")).unwrap(), b"keep me");

    // 2) Named `.xcarchive` but holding unrelated user files.
    let fake = tmp.path().join("Notes.xcarchive");
    fs::create_dir_all(&fake).unwrap();
    fs::write(fake.join("precious.txt"), b"keep me too").unwrap();
    let err = assemble_and_stamp_archive(&assemble_opts(&fake, &dd))
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains("not an .xcarchive"), "{err:#}");
    assert_eq!(fs::read(fake.join("precious.txt")).unwrap(), b"keep me too");

    // 3) A plain file named `.xcarchive`.
    let file_target = tmp.path().join("File.xcarchive");
    fs::write(&file_target, b"file").unwrap();
    assert!(assemble_and_stamp_archive(&assemble_opts(&file_target, &dd)).is_err());
    assert_eq!(fs::read(&file_target).unwrap(), b"file");

    // 4) A symlink named `.xcarchive` pointing at a user directory.
    #[cfg(unix)]
    {
        let link = tmp.path().join("Link.xcarchive");
        std::os::unix::fs::symlink(&docs, &link).unwrap();
        assert!(assemble_and_stamp_archive(&assemble_opts(&link, &dd)).is_err());
        assert!(docs.join("precious.txt").is_file());
    }
    assert!(staging_leftovers(tmp.path()).is_empty());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn failed_assembly_keeps_existing_xcarchive_intact_and_cleans_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("App.xcarchive");
    let mut meta = Dictionary::new();
    meta.insert("ArchiveVersion".into(), Value::Integer(2.into()));
    write_plist_with_format(
        &archive.join("Info.plist"),
        &{
            fs::create_dir_all(&archive).unwrap();
            meta
        },
        PlistFormat::Xml,
    )
    .unwrap();
    let old_app_plist = archive.join("Products/Applications/Old.app/Info.plist");
    write_info(&old_app_plist, &[("CFBundleVersion", "7")]);

    // DerivedData app whose executable is not a Mach-O: assembly fails after copying.
    let app = tmp
        .path()
        .join("DD/Build/Products/Release-iphoneos/App.app");
    write_info(&app.join("Info.plist"), &[("CFBundleExecutable", "App")]);
    fs::write(app.join("App"), b"definitely not a mach-o").unwrap();

    let res = assemble_and_stamp_archive(&assemble_opts(&archive, &tmp.path().join("DD")));
    assert!(res.is_err());
    assert_eq!(
        plist_string(&old_app_plist, "CFBundleVersion").as_deref(),
        Some("7")
    );
    assert!(archive.join("Info.plist").is_file());
    assert!(
        staging_leftovers(tmp.path()).is_empty(),
        "staging left behind: {:?}",
        staging_leftovers(tmp.path())
    );
}

#[test]
fn stamp_covers_macos_contents_versioned_frameworks_nested_watch_and_dsym_plists() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Mac.xcarchive");
    let mut app_props = Dictionary::new();
    app_props.insert("CFBundleVersion".into(), Value::String("1".into()));
    let mut arch_pl = Dictionary::new();
    arch_pl.insert("ApplicationProperties".into(), Value::Dictionary(app_props));
    fs::create_dir_all(&xc).unwrap();
    write_plist_with_format(&xc.join("Info.plist"), &arch_pl, PlistFormat::Xml).unwrap();

    let apps = xc.join("Products/Applications");
    let mac = apps.join("Mac.app");
    let mac_pl = mac.join("Contents/Info.plist");
    let appex_pl = mac.join("Contents/PlugIns/Share.appex/Contents/Info.plist");
    let xpc_pl = mac.join("Contents/XPCServices/Helper.xpc/Contents/Info.plist");
    let fw = mac.join("Contents/Frameworks/Kit.framework");
    let fw_pl = fw.join("Versions/A/Resources/Info.plist");
    let ios = apps.join("Phone.app");
    let ios_pl = ios.join("Info.plist");
    let watch_pl = ios.join("Watch/Wrist.app/Info.plist");
    let watch_ext_pl = ios.join("Watch/Wrist.app/PlugIns/WristExt.appex/Info.plist");
    let dsym_pl = xc.join("dSYMs/Mac.app.dSYM/Contents/Info.plist");
    for pl in [
        &mac_pl,
        &appex_pl,
        &xpc_pl,
        &fw_pl,
        &ios_pl,
        &watch_pl,
        &watch_ext_pl,
        &dsym_pl,
    ] {
        write_info(pl, &[("CFBundleVersion", "1"), ("AppBuildCommit", "old")]);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("A", fw.join("Versions/Current")).unwrap();
        std::os::unix::fs::symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
    }

    assemble_and_stamp_archive(&AssembleArchiveOptions {
        archive_path: xc.clone(),
        build_number: "913".into(),
        commit_sha: "abc123".into(),
        resign_identity: String::new(),
        assemble_from_derived_data: None,
        configuration: "Release".into(),
        scheme: "Mac".into(),
        platform: ApplePlatform::MacOs,
        allow_async_dsym: false,
        skip_resign: true,
        ..Default::default()
    })
    .unwrap();

    for pl in [
        &mac_pl,
        &appex_pl,
        &xpc_pl,
        &fw_pl,
        &ios_pl,
        &watch_pl,
        &watch_ext_pl,
        &dsym_pl,
    ] {
        assert_eq!(
            plist_string(pl, "CFBundleVersion").as_deref(),
            Some("913"),
            "{} not stamped",
            pl.display()
        );
        assert_eq!(
            plist_string(pl, "AppBuildCommit").as_deref(),
            Some("abc123")
        );
    }
}

/// Real toolchain fixtures (macOS): a linked executable plus its `dsymutil` dSYM, built once.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod apple_toolchain {
    use super::*;
    use std::sync::OnceLock;

    pub struct ToolFixture {
        _dir: tempfile::TempDir,
        pub exe: PathBuf,
        pub dsym: PathBuf,
    }

    pub fn fixture() -> &'static ToolFixture {
        static FIX: OnceLock<ToolFixture> = OnceLock::new();
        FIX.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let src = dir.path().join("main.c");
            fs::write(&src, "int main(void) { return 0; }\n").unwrap();
            let obj = dir.path().join("main.o");
            let exe = dir.path().join("App");
            let dsym = dir.path().join("App.app.dSYM");
            for args in [
                vec![
                    "clang".into(),
                    "-g".into(),
                    "-c".into(),
                    src.display().to_string(),
                    "-o".into(),
                    obj.display().to_string(),
                ],
                vec![
                    "clang".into(),
                    obj.display().to_string(),
                    "-o".into(),
                    exe.display().to_string(),
                ],
                vec![
                    "dsymutil".into(),
                    exe.display().to_string(),
                    "-o".into(),
                    dsym.display().to_string(),
                ],
            ] {
                let st = Command::new("/usr/bin/xcrun").args(&args).status().unwrap();
                assert!(st.success(), "xcrun {args:?}");
            }
            ToolFixture {
                _dir: dir,
                exe,
                dsym,
            }
        })
    }

    #[test]
    fn successful_assembly_replaces_existing_xcarchive_and_stamps_dsym() {
        let fix = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let products = tmp.path().join("DD/Build/Products/Release-iphoneos");
        let app = products.join("App.app");
        write_info(
            &app.join("Info.plist"),
            &[
                ("CFBundleExecutable", "App"),
                ("CFBundleIdentifier", "com.example.app"),
                ("CFBundleVersion", "1"),
            ],
        );
        fs::copy(&fix.exe, app.join("App")).unwrap();
        let dsym_dst = products.join("App.app.dSYM");
        let st = Command::new("/bin/cp")
            .arg("-R")
            .arg(&fix.dsym)
            .arg(&dsym_dst)
            .status()
            .unwrap();
        assert!(st.success());

        let archive = tmp.path().join("App.xcarchive");
        let mut meta = Dictionary::new();
        meta.insert("ArchiveVersion".into(), Value::Integer(2.into()));
        fs::create_dir_all(&archive).unwrap();
        write_plist_with_format(&archive.join("Info.plist"), &meta, PlistFormat::Xml).unwrap();
        fs::write(archive.join("stale-marker"), b"old").unwrap();

        let res =
            assemble_and_stamp_archive(&assemble_opts(&archive, &tmp.path().join("DD"))).unwrap();
        assert!(res.async_dsym_handle.is_none());
        assert!(
            !archive.join("stale-marker").exists(),
            "old archive replaced"
        );
        let new_app_pl = archive.join("Products/Applications/App.app/Info.plist");
        assert_eq!(
            plist_string(&new_app_pl, "CFBundleVersion").as_deref(),
            Some("42")
        );
        assert_eq!(
            plist_string(
                &archive.join("dSYMs/App.app.dSYM/Contents/Info.plist"),
                "CFBundleVersion"
            )
            .as_deref(),
            Some("42")
        );
        assert!(staging_leftovers(tmp.path()).is_empty());
    }

    fn codesign_ok(args: &[&str], target: &Path) {
        let out = Command::new("/usr/bin/codesign")
            .args(args)
            .arg(target)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "codesign {args:?} {}: {}",
            target.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// DerivedData products of a signed iOS-layout app embedding a signed framework whose
    /// binary still has local symbols (what `xcodebuild build` leaves), like the swap stage.
    fn signed_products(dd: &Path) -> PathBuf {
        let fix = fixture();
        let products = dd.join("Build/Products/Release-iphoneos");
        let app = products.join("App.app");
        let fw = app.join("Frameworks/Kit.framework");
        write_info(
            &app.join("Info.plist"),
            &[
                ("CFBundleExecutable", "App"),
                ("CFBundleIdentifier", "com.example.app"),
                ("CFBundleVersion", "5"),
            ],
        );
        write_info(
            &fw.join("Info.plist"),
            &[
                ("CFBundleExecutable", "Kit"),
                ("CFBundleIdentifier", "com.example.kit"),
                ("CFBundleVersion", "5"),
            ],
        );
        fs::copy(&fix.exe, app.join("App")).unwrap();
        fs::copy(&fix.exe, fw.join("Kit")).unwrap();
        let st = Command::new("/bin/cp")
            .arg("-R")
            .arg(&fix.dsym)
            .arg(products.join("App.app.dSYM"))
            .status()
            .unwrap();
        assert!(st.success());
        codesign_ok(&["--force", "--sign", "-", "--timestamp=none"], &fw);
        codesign_ok(&["--force", "--sign", "-", "--timestamp=none"], &app);
        app
    }

    #[test]
    fn skip_resign_assembly_keeps_signed_products_byte_identical_and_valid() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().join("DD");
        let src_app = signed_products(&dd);
        let archive = tmp.path().join("App.xcarchive");
        let mut opts = assemble_opts(&archive, &dd);
        opts.build_number = "5".into();
        opts.resign_identity = "Apple Development".into();
        assemble_and_stamp_archive(&opts).unwrap();
        let app = archive.join("Products/Applications/App.app");
        codesign_ok(&["--verify", "--deep", "--strict"], &app);
        for rel in ["App", "Frameworks/Kit.framework/Kit", "Info.plist"] {
            assert_eq!(
                fs::read(app.join(rel)).unwrap(),
                fs::read(src_app.join(rel)).unwrap(),
                "--skip-resign must not modify sealed {rel}"
            );
        }
        assert_eq!(
            plist_string(&archive.join("Info.plist"), "Name").as_deref(),
            Some("App")
        );
    }

    #[test]
    fn skip_resign_refuses_to_restamp_sealed_bundles_and_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().join("DD");
        signed_products(&dd);
        let archive = tmp.path().join("App.xcarchive");
        let mut opts = assemble_opts(&archive, &dd);
        opts.build_number = "6".into();
        let err = format!(
            "{:#}",
            assemble_and_stamp_archive(&opts).expect_err("must be refused")
        );
        assert!(
            err.contains("--skip-resign") && err.contains("Kit.framework"),
            "{err}"
        );
        assert!(
            !archive.exists(),
            "a refused assembly must not create the archive"
        );
        assert!(staging_leftovers(tmp.path()).is_empty());

        // Stamp-only mode on an existing archive with signed bundles: refused before any write.
        opts.build_number = "5".into();
        assemble_and_stamp_archive(&opts).unwrap();
        let app = archive.join("Products/Applications/App.app");
        let before_archive_plist = fs::read(archive.join("Info.plist")).unwrap();
        let mut stamp_only = opts.clone();
        stamp_only.assemble_from_derived_data = None;
        stamp_only.build_number = "6".into();
        let err = format!(
            "{:#}",
            assemble_and_stamp_archive(&stamp_only).expect_err("must be refused")
        );
        assert!(err.contains("--skip-resign"), "{err}");
        assert_eq!(
            fs::read(archive.join("Info.plist")).unwrap(),
            before_archive_plist
        );
        assert_eq!(
            plist_string(&app.join("Info.plist"), "CFBundleVersion").as_deref(),
            Some("5")
        );
        codesign_ok(&["--verify", "--deep", "--strict"], &app);
    }

    #[test]
    fn stamp_then_adhoc_resign_keeps_macos_bundle_signature_valid() {
        let fix = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Mac.xcarchive");
        let app = xc.join("Products/Applications/Mac.app");
        let exe_dir = app.join("Contents/MacOS");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::copy(&fix.exe, exe_dir.join("Mac")).unwrap();
        let info = app.join("Contents/Info.plist");
        write_info(
            &info,
            &[
                ("CFBundleExecutable", "Mac"),
                ("CFBundleIdentifier", "com.example.mac"),
                ("CFBundlePackageType", "APPL"),
                ("CFBundleVersion", "1"),
            ],
        );
        let sign = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&app)
            .output()
            .unwrap();
        assert!(
            sign.status.success(),
            "{}",
            String::from_utf8_lossy(&sign.stderr)
        );

        assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: xc.clone(),
            build_number: "77".into(),
            commit_sha: "abc".into(),
            resign_identity: "-".into(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "Mac".into(),
            platform: ApplePlatform::MacOs,
            allow_async_dsym: false,
            skip_resign: false,
            ..Default::default()
        })
        .unwrap();

        assert_eq!(
            plist_string(&info, "CFBundleVersion").as_deref(),
            Some("77")
        );
        // The signature must seal the stamped Info.plist (stamp happened before re-sign).
        let verify = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&app)
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "{}",
            String::from_utf8_lossy(&verify.stderr)
        );
    }

    #[test]
    fn extra_app_info_plist_defaults_applied_before_signing_keeps_signature_valid() {
        let fix = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("SdkMeta.xcarchive");
        let app = xc.join("Products/Applications/SdkMeta.app");
        let exe_dir = app.join("Contents/MacOS");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::copy(&fix.exe, exe_dir.join("SdkMeta")).unwrap();
        let info = app.join("Contents/Info.plist");
        write_info(
            &info,
            &[
                ("CFBundleExecutable", "SdkMeta"),
                ("CFBundleIdentifier", "com.example.sdkmeta"),
                ("CFBundlePackageType", "APPL"),
                ("CFBundleVersion", "1"),
                ("DTXcodeBuild", "EXISTING"),
            ],
        );
        let sign = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&app)
            .output()
            .unwrap();
        assert!(
            sign.status.success(),
            "{}",
            String::from_utf8_lossy(&sign.stderr)
        );

        let mut dt_defaults = BTreeMap::new();
        dt_defaults.insert("DTPlatformVersion".into(), "27.1".into());
        dt_defaults.insert("DTXcodeBuild".into(), "SHOULD_NOT_OVERWRITE".into());

        // With skip_resign=true, filling missing DT keys on a sealed bundle must be refused
        // before writing anything (never silently breaking the signature).
        let err = assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: xc.clone(),
            build_number: "1".into(),
            commit_sha: String::new(),
            resign_identity: "-".into(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "SdkMeta".into(),
            platform: ApplePlatform::MacOs,
            allow_async_dsym: false,
            skip_resign: true,
            extra_app_info_plist_defaults: dt_defaults.clone(),
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.to_string().contains("--skip-resign"), "got: {err}");
        assert_eq!(plist_string(&info, "DTPlatformVersion"), None);

        // With skip_resign=false, missing DTPlatformVersion is written BEFORE codesign seals
        // the bundle, existing DTXcodeBuild is preserved, and `codesign --verify` passes.
        assemble_and_stamp_archive(&AssembleArchiveOptions {
            archive_path: xc.clone(),
            build_number: "1".into(),
            commit_sha: String::new(),
            resign_identity: "-".into(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "SdkMeta".into(),
            platform: ApplePlatform::MacOs,
            allow_async_dsym: false,
            skip_resign: false,
            extra_app_info_plist_defaults: dt_defaults,
            ..Default::default()
        })
        .unwrap();

        assert_eq!(
            plist_string(&info, "DTPlatformVersion").as_deref(),
            Some("27.1")
        );
        assert_eq!(
            plist_string(&info, "DTXcodeBuild").as_deref(),
            Some("EXISTING")
        );
        let verify = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&app)
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "codesign --verify must pass after extra_app_info_plist_defaults: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
    }
}

#[test]
fn direct_archive_info_plist_uses_whole_second_rfc3339_date_and_preserves_scheme_name() {
    let tmp = tempfile::tempdir().unwrap();
    let products = tmp.path().join("Products/Release-iphonesimulator");
    let app = products.join("TwoFold.app");
    fs::create_dir_all(&app).unwrap();
    let mut minimal_macho = Vec::with_capacity(56);
    minimal_macho.extend_from_slice(&0xfeed_facf_u32.to_le_bytes()); // MH_MAGIC_64
    minimal_macho.extend_from_slice(&0x0100_000c_u32.to_le_bytes()); // CPU_TYPE_ARM64
    minimal_macho.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    minimal_macho.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    minimal_macho.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1 (LC_UUID)
    minimal_macho.extend_from_slice(&24u32.to_le_bytes()); // sizeofcmds
    minimal_macho.extend_from_slice(&0u32.to_le_bytes()); // flags
    minimal_macho.extend_from_slice(&0u32.to_le_bytes()); // reserved
    minimal_macho.extend_from_slice(&0x1b_u32.to_le_bytes()); // LC_UUID
    minimal_macho.extend_from_slice(&24u32.to_le_bytes()); // cmdsize
    minimal_macho.extend_from_slice(&[0x11u8; 16]); // uuid
    fs::write(app.join("TwoFold"), &minimal_macho).unwrap();
    let dsym_dwarf = products.join("TwoFold.app.dSYM/Contents/Resources/DWARF");
    fs::create_dir_all(&dsym_dwarf).unwrap();
    fs::write(dsym_dwarf.join("TwoFold"), &minimal_macho).unwrap();
    write_info(
        &products.join("TwoFold.app.dSYM/Contents/Info.plist"),
        &[(
            "CFBundleIdentifier",
            "com.apple.xcode.dsym.io.xcloom.twofold",
        )],
    );

    let mut app_pl = Dictionary::new();
    app_pl.insert("CFBundleExecutable".into(), Value::String("TwoFold".into()));
    app_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("io.xcloom.twofold".into()),
    );
    app_pl.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0".into()),
    );
    app_pl.insert("CFBundleVersion".into(), Value::String("42".into()));
    write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

    let archive_path = tmp.path().join("Halves.xcarchive");
    assemble_and_stamp_archive_from_products(
        &AssembleArchiveOptions {
            archive_path: archive_path.clone(),
            build_number: "42".into(),
            commit_sha: "abc123def".into(),
            resign_identity: String::new(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "Halves".into(),
            platform: ApplePlatform::IosSimulator,
            allow_async_dsym: false,
            skip_resign: true,
            ..Default::default()
        },
        &products,
        None,
    )
    .unwrap();

    let info_plist = archive_path.join("Info.plist");
    let xml = fs::read_to_string(&info_plist).unwrap();
    let date_start = xml
        .find("<date>")
        .expect("Info.plist must contain <date> element")
        + "<date>".len();
    let date_end = date_start
        + xml[date_start..]
            .find("</date>")
            .expect("Info.plist must close </date>");
    let date_str = &xml[date_start..date_end];
    assert!(
        !date_str.contains('.'),
        "Apple XML plist <date> MUST NOT contain fractional seconds: got '{date_str}'"
    );
    assert!(
        date_str.ends_with('Z') && date_str.len() == 20,
        "expected strict RFC3339 whole-second UTC timestamp YYYY-MM-DDTHH:MM:SSZ, got '{date_str}'"
    );

    let parsed = Value::from_file(&info_plist).expect("Info.plist must parse via plist crate");
    let dict = parsed.as_dictionary().expect("root plist dictionary");
    assert_eq!(
        dict.get("SchemeName").and_then(Value::as_string),
        Some("Halves"),
        "SchemeName must record the resolved scheme ('Halves'), not target/product name ('TwoFold')"
    );
    assert_eq!(dict.get("Name").and_then(Value::as_string), Some("Halves"));

    #[cfg(target_os = "macos")]
    {
        let lint = Command::new("/usr/bin/plutil")
            .args(["-lint"])
            .arg(&info_plist)
            .output()
            .expect("running /usr/bin/plutil -lint");
        assert!(
            lint.status.success(),
            "plutil -lint rejected {}: {}\n{}",
            info_plist.display(),
            String::from_utf8_lossy(&lint.stdout),
            String::from_utf8_lossy(&lint.stderr)
        );
    }
}

#[test]
fn assemble_and_stamp_archive_stamps_custom_commit_plist_key() {
    let tmp = tempfile::tempdir().unwrap();
    let products = tmp.path().join("Build/Products/Release-iphoneos");
    let app = products.join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    let mut app_pl = plist::Dictionary::new();
    app_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.demo".into()),
    );
    app_pl.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
    app_pl.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0".into()),
    );
    app_pl.insert("CFBundleVersion".into(), Value::String("1".into()));
    write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

    let archive_path = tmp.path().join("Demo.xcarchive");
    assemble_and_stamp_archive_from_products(
        &AssembleArchiveOptions {
            archive_path: archive_path.clone(),
            build_number: "99".into(),
            commit_sha: "deadbeef1234567890".into(),
            configuration: "Release".into(),
            scheme: "Demo".into(),
            platform: ApplePlatform::Ios,
            skip_resign: true,
            commit_plist_key: Some("XCLoomCommitSHA".into()),
            ..Default::default()
        },
        &products,
        None,
    )
    .unwrap();

    let stamped =
        Value::from_file(archive_path.join("Products/Applications/Demo.app/Info.plist")).unwrap();
    let dict = stamped.as_dictionary().unwrap();
    assert_eq!(
        dict.get("CFBundleVersion").and_then(Value::as_string),
        Some("99")
    );
    assert_eq!(
        dict.get("XCLoomCommitSHA").and_then(Value::as_string),
        Some("deadbeef1234567890"),
        "custom commit_plist_key must be stamped with commit SHA"
    );
}
