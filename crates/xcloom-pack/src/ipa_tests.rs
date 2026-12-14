use super::*;
use std::time::Duration;
use std::time::SystemTime;
use xcloom_core::zip_read::ZipArchiveReader;
// Only the T1 `pack_ipa_*` tests (real `codesign` oracle) use these.
#[cfg(feature = "oracle-tests")]
use {
    xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS,
    xcloom_sign::der_cms::{
        build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, CodeSignPrivateKey,
    },
};

fn make_arm64_macho_exec() -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    bin[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
    bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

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
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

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
    bin
}

#[allow(clippy::too_many_arguments)]
fn build_cms_mobileprovision(
    team_id: &str,
    app_id_pattern: &str,
    devices: Option<Vec<&str>>,
    enterprise: bool,
    get_task_allow: bool,
    beta_active: bool,
    creation_offset_secs: i64,
    exp_offset_secs: i64,
) -> Vec<u8> {
    let now = SystemTime::now();
    let mk_time = |off: i64| -> SystemTime {
        if off >= 0 {
            now + Duration::from_secs(off as u64)
        } else {
            now - Duration::from_secs((-off) as u64)
        }
    };
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(app_id_pattern.into()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team_id.into()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(get_task_allow));
    if beta_active {
        ent.insert("beta-reports-active".into(), Value::Boolean(true));
    }
    let mut pl = Dictionary::new();
    pl.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String(team_id.into())]),
    );
    pl.insert("Entitlements".into(), Value::Dictionary(ent));
    if let Some(devs) = devices {
        pl.insert(
            "ProvisionedDevices".into(),
            Value::Array(devs.into_iter().map(|s| Value::String(s.into())).collect()),
        );
    }
    if enterprise {
        pl.insert("ProvisionsAllDevices".into(), Value::Boolean(true));
    }
    pl.insert(
        "CreationDate".into(),
        Value::Date(plist::Date::from(mk_time(creation_offset_secs))),
    );
    pl.insert(
        "ExpirationDate".into(),
        Value::Date(plist::Date::from(mk_time(exp_offset_secs))),
    );
    let mut xml = Vec::new();
    Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

#[cfg(feature = "oracle-tests")]
fn cached_p12_fixture() -> Vec<u8> {
    static P12: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    P12.get_or_init(|| {
        let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
        let ca = CodeSignPrivateKey::test_fixture_rsa_2048(1);
        let leaf = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let subj = build_x500_name_cn("Apple Distribution: Fixture Team", "US");
        let spki = leaf.public_key_spki_der().unwrap();
        let cert =
            build_x509_certificate_der(501, &wwdr.subject_tlv, &subj, &spki, &ca, false).unwrap();
        xcloom_sign::der_cms::export_pkcs12_bundle(&leaf, &[cert], "pw123", "dist").unwrap()
    })
    .clone()
}

#[test]
fn strip_xattrs_recursive_deletes_appledouble_00051607_sidecars_and_keeps_other_dot_underscore_files(
) {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Stage.app/Nested");
    fs::create_dir_all(&app).unwrap();
    let apple_double = app.join("._Icon.png");
    fs::write(&apple_double, b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X").unwrap();
    let non_apple_double = app.join("._keep_me.txt");
    fs::write(&non_apple_double, b"regular-file-not-appledouble").unwrap();
    let normal = app.join("Icon.png");
    fs::write(&normal, b"png-bytes").unwrap();

    strip_xattrs_recursive(&tmp.path().join("Stage.app"));

    assert!(
        !apple_double.exists(),
        "0x00051607 AppleDouble sidecar must be removed"
    );
    assert!(
        non_apple_double.is_file(),
        "non-AppleDouble ._* file must NOT be deleted"
    );
    assert!(normal.is_file());
}

#[test]
fn load_and_match_profile_distinguishes_appstore_adhoc_dev_enterprise_wildcard_and_expired() {
    let tmp = tempfile::tempdir().unwrap();
    let pdir = tmp.path().join("profiles");
    fs::create_dir_all(&pdir).unwrap();

    // 1) Expired exact AppStore profile -> must be skipped!
    fs::write(
        pdir.join("expired_store.mobileprovision"),
        build_cms_mobileprovision(
            "T1",
            "T1.com.acme.app",
            None,
            false,
            false,
            true,
            -7200,
            -60,
        ),
    )
    .unwrap();
    // 2) Wildcard AppStore profile (older)
    fs::write(
        pdir.join("wild_store.mobileprovision"),
        build_cms_mobileprovision("T1", "T1.*", None, false, false, true, -3600, 86400),
    )
    .unwrap();
    // 3) Exact AppStore profile (newer) -> beats wildcard!
    fs::write(
        pdir.join("exact_store.mobileprovision"),
        build_cms_mobileprovision(
            "T1",
            "T1.com.acme.app",
            None,
            false,
            false,
            true,
            -60,
            86400,
        ),
    )
    .unwrap();
    // 4) AdHoc profile (`ProvisionedDevices` + `!get_task_allow` + `!beta`)
    fs::write(
        pdir.join("adhoc.mobileprovision"),
        build_cms_mobileprovision(
            "T1",
            "T1.com.acme.app",
            Some(vec!["00008110-0001"]),
            false,
            false,
            false,
            -60,
            86400,
        ),
    )
    .unwrap();
    // 5) Development profile (`ProvisionedDevices` + `get_task_allow`)
    fs::write(
        pdir.join("dev.mobileprovision"),
        build_cms_mobileprovision(
            "T1",
            "T1.com.acme.app",
            Some(vec!["00008110-0001"]),
            false,
            true,
            false,
            -60,
            86400,
        ),
    )
    .unwrap();
    // 6) Enterprise profile (`ProvisionsAllDevices = true`)
    fs::write(
        pdir.join("ent.provisionprofile"),
        build_cms_mobileprovision("T1", "T1.*", None, true, false, false, -60, 86400),
    )
    .unwrap();

    let loaded = load_profiles(&[pdir]);
    assert_eq!(loaded.len(), 6);

    // Exact AppStore beats wildcard AppStore, while wildcard still matches extension `com.acme.app.widget`!
    let m_store =
        match_profile(&loaded, "T1", "com.acme.app", ExportMethod::AppStore, true).unwrap();
    assert_eq!(m_store.profile_channel, ProfileChannel::AppStore);
    assert_eq!(m_store.app_id_pattern, "T1.com.acme.app");

    let m_wild = match_profile(
        &loaded,
        "T1",
        "com.acme.app.widget",
        ExportMethod::AppStore,
        true,
    )
    .unwrap();
    assert_eq!(m_wild.app_id_pattern, "T1.*");

    let m_adhoc = match_profile(&loaded, "T1", "com.acme.app", ExportMethod::AdHoc, true).unwrap();
    assert_eq!(m_adhoc.profile_channel, ProfileChannel::AdHoc);

    let m_dev = match_profile(
        &loaded,
        "T1",
        "com.acme.app",
        ExportMethod::Development,
        true,
    )
    .unwrap();
    assert_eq!(m_dev.profile_channel, ProfileChannel::Development);

    let m_ent = match_profile(
        &loaded,
        "T1",
        "com.acme.app",
        ExportMethod::Enterprise,
        true,
    )
    .unwrap();
    assert_eq!(m_ent.profile_channel, ProfileChannel::Enterprise);

    assert!(match_profile(
        &loaded,
        "OTHER",
        "com.acme.app",
        ExportMethod::AppStore,
        true
    )
    .is_none());
}

#[test]
fn synthesize_entitlements_rewrites_keychain_groups_and_flips_production_env_for_ios_and_macos() {
    let mut archived = Dictionary::new();
    archived.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );
    archived.insert(
        "com.apple.developer.icloud-container-environment".into(),
        Value::String("Development".into()),
    );
    archived.insert(
        "keychain-access-groups".into(),
        Value::Array(vec![
            Value::String("$(AppIdentifierPrefix)com.acme.app".into()),
            Value::String("OLDTEAM.com.acme.shared".into()),
        ]),
    );

    // iOS AppStore with distribution cert
    let ios_store = synthesize_entitlements(
        &archived,
        None,
        "NEWTEAM",
        "com.acme.app",
        ExportMethod::AppStore,
        true,
        false,
    );
    assert_eq!(
        ios_store
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("NEWTEAM.com.acme.app")
    );
    assert_eq!(
        ios_store.get("get-task-allow").and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert_eq!(
        ios_store
            .get("beta-reports-active")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        ios_store.get("aps-environment").and_then(|v| v.as_string()),
        Some("production")
    );
    assert_eq!(
        ios_store
            .get("com.apple.developer.icloud-container-environment")
            .and_then(|v| v.as_string()),
        Some("Production")
    );
    let kc: Vec<&str> = ios_store
        .get("keychain-access-groups")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(kc, vec!["NEWTEAM.com.acme.app", "NEWTEAM.com.acme.shared"]);

    // iOS AdHoc removes `beta-reports-active`
    let ios_adhoc = synthesize_entitlements(
        &ios_store,
        None,
        "NEWTEAM",
        "com.acme.app",
        ExportMethod::AdHoc,
        true,
        false,
    );
    assert!(!ios_adhoc.contains_key("beta-reports-active"));

    // macOS AppStore uses `com.apple.application-identifier` and `com.apple.security.get-task-allow`
    let mac_store = synthesize_entitlements(
        &archived,
        None,
        "NEWTEAM",
        "com.acme.mac",
        ExportMethod::AppStore,
        true,
        true,
    );
    assert_eq!(
        mac_store
            .get("com.apple.application-identifier")
            .and_then(|v| v.as_string()),
        Some("NEWTEAM.com.acme.mac")
    );
    assert_eq!(
        mac_store
            .get("com.apple.security.get-task-allow")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert!(!mac_store.contains_key("beta-reports-active"));
}

#[test]
fn discover_all_signable_bundles_classifies_app_appex_framework_bundle_and_dylib_deepest_first() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Root.app");
    let appex = app.join("PlugIns/Share.appex");
    let fw = app.join("Frameworks/Net.framework");
    let bndl = app.join("Assets.bundle");
    let dylib = app.join("Frameworks/libSwiftShim.dylib");
    for d in [&app, &appex, &fw, &bndl] {
        fs::create_dir_all(d).unwrap();
        let mut pl = Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.x".into()),
        );
        write_plist_with_format(&d.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();
    }
    fs::write(&dylib, b"dylib").unwrap();

    let signables = discover_all_signable_bundles(&app);
    assert_eq!(signables.len(), 5);
    assert_eq!(
        signables.last().unwrap(),
        &(app, SignableKind::AppOrExtension)
    );
    assert!(signables.contains(&(appex, SignableKind::AppOrExtension)));
    assert!(signables.contains(&(fw, SignableKind::Framework)));
    assert!(signables.contains(&(bndl, SignableKind::ResourceBundle)));
    assert!(signables.contains(&(dylib, SignableKind::StandaloneDylib)));
}

#[cfg(feature = "oracle-tests")]
#[test]
fn pack_ipa_pure_rust_adhoc_development_and_appstore_adhoc_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Dev.xcarchive");
    let app = xc.join("Products/Applications/Dev.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Dev"), make_arm64_macho_exec()).unwrap();
    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("Dev".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.dev".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    // 1) AdHoc + AppStore export MUST fail cleanly with actionable error
    let bad = pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc.clone(),
        output_ipa: tmp.path().join("Bad.ipa"),
        signing_identity: "-".into(),
        export_method: ExportMethod::AppStore,
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    });
    assert!(bad.is_err());

    // 2) AdHoc + Development export succeeds in pure Rust with zero Keychain/ASC dependencies!
    let out_ipa = tmp.path().join("Dev.ipa");
    let ok = pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc,
        output_ipa: out_ipa.clone(),
        team_id: "TEAMDEV".into(),
        signing_identity: "-".into(),
        export_method: ExportMethod::Development,
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    })
    .unwrap();
    assert_eq!(ok.method, PackMethod::PureRustKeychainlessPack);
    let zr = ZipArchiveReader::open(&out_ipa).unwrap();
    assert!(zr.entries().iter().any(|e| e.name == "Payload/Dev.app/Dev"));
}

#[cfg(feature = "oracle-tests")]
#[test]
fn pack_ipa_pure_rust_p12_appstore_sets_tf_internal_testing_only_and_embeds_extension_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Multi.xcarchive");
    let app = xc.join("Products/Applications/Multi.app");
    let ext = app.join("PlugIns/Share.appex");
    fs::create_dir_all(&ext).unwrap();
    fs::write(app.join("Multi"), make_arm64_macho_exec()).unwrap();
    fs::write(ext.join("Share"), make_arm64_macho_exec()).unwrap();

    let mut app_pl = Dictionary::new();
    app_pl.insert("CFBundleExecutable".into(), Value::String("Multi".into()));
    app_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.multi".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

    let mut ext_pl = Dictionary::new();
    ext_pl.insert("CFBundleExecutable".into(), Value::String("Share".into()));
    ext_pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.multi.share".into()),
    );
    write_plist_with_format(&ext.join("Info.plist"), &ext_pl, PlistFormat::Xml).unwrap();

    let pdir = tmp.path().join("pdir");
    fs::create_dir_all(&pdir).unwrap();
    fs::write(
        pdir.join("app.mobileprovision"),
        build_cms_mobileprovision(
            "TMP12",
            "TMP12.com.acme.multi",
            None,
            false,
            false,
            true,
            -60,
            86400,
        ),
    )
    .unwrap();
    fs::write(
        pdir.join("ext.mobileprovision"),
        build_cms_mobileprovision(
            "TMP12",
            "TMP12.com.acme.multi.share",
            None,
            false,
            false,
            true,
            -60,
            86400,
        ),
    )
    .unwrap();

    let p12_path = tmp.path().join("dist.p12");
    fs::write(&p12_path, cached_p12_fixture()).unwrap();

    let ipa_internal = tmp.path().join("Internal.ipa");
    pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc.clone(),
        output_ipa: ipa_internal.clone(),
        team_id: "TMP12".into(),
        signing_identity: "Apple Distribution".into(),
        export_method: ExportMethod::AppStore,
        internal_only: true,
        profile_dirs: vec![pdir.clone()],
        p12_path: Some(p12_path.clone()),
        p12_password: "pw123".into(),
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    })
    .unwrap();

    let mut zr = ZipArchiveReader::open(&ipa_internal).unwrap();
    let entries = zr.entries().to_vec();
    assert!(entries
        .iter()
        .any(|e| e.name == "Payload/Multi.app/PlugIns/Share.appex/embedded.mobileprovision"));
    let info_meta = entries
        .iter()
        .find(|e| e.name == "Payload/Multi.app/Info.plist")
        .unwrap();
    let info_pl: Value = plist::from_bytes(&zr.read_member_bytes(info_meta).unwrap()).unwrap();
    assert_eq!(
        info_pl
            .as_dictionary()
            .unwrap()
            .get("TFInternalTestingOnly")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn pack_ipa_macos_archive_outputs_top_level_app_zip_without_payload_wrapper() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("MacDesk.xcarchive");
    let app = xc.join("Products/Applications/MacDesk.app");
    let contents = app.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(contents.join("Resources")).unwrap();
    fs::write(contents.join("MacOS/MacDesk"), make_arm64_macho_exec()).unwrap();
    fs::write(contents.join("Resources/note.txt"), b"hello mac").unwrap();

    let mut pl = Dictionary::new();
    pl.insert("CFBundleExecutable".into(), Value::String("MacDesk".into()));
    pl.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.macdesk".into()),
    );
    write_plist_with_format(&contents.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

    let pdir = tmp.path().join("mac-pdir");
    fs::create_dir_all(&pdir).unwrap();
    fs::write(
        pdir.join("mac.provisionprofile"),
        build_cms_mobileprovision(
            "TMMAC",
            "TMMAC.com.acme.macdesk",
            None,
            false,
            false,
            false,
            -60,
            86400,
        ),
    )
    .unwrap();
    let p12_path = tmp.path().join("mac.p12");
    fs::write(&p12_path, cached_p12_fixture()).unwrap();

    let out_zip = tmp.path().join("MacDesk.zip");
    let res = pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc,
        output_ipa: out_zip.clone(),
        team_id: "TMMAC".into(),
        signing_identity: "3rd Party Mac Developer Application".into(),
        export_method: ExportMethod::AppStore,
        profile_dirs: vec![pdir],
        p12_path: Some(p12_path),
        p12_password: "pw123".into(),
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    })
    .unwrap();
    assert_eq!(res.method, PackMethod::PureRustKeychainlessPack);

    let zr = ZipArchiveReader::open(&out_zip).unwrap();
    assert!(zr
        .entries()
        .iter()
        .any(|e| e.name == "MacDesk.app/Contents/embedded.provisionprofile"));
    assert!(!zr.entries().iter().any(|e| e.name.starts_with("Payload/")));
}

#[test]
fn profile_filename_and_stream_hash_file_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let ios_b = tmp.path().join("Ios.app");
    fs::create_dir_all(&ios_b).unwrap();
    fs::write(ios_b.join("Info.plist"), b"xml").unwrap();
    assert_eq!(
        profile_filename_for_bundle(&ios_b),
        "embedded.mobileprovision"
    );

    let mac_b = tmp.path().join("Mac.app");
    fs::create_dir_all(mac_b.join("Contents")).unwrap();
    fs::write(mac_b.join("Contents/Info.plist"), b"xml").unwrap();
    assert_eq!(
        profile_filename_for_bundle(&mac_b),
        "Contents/embedded.provisionprofile"
    );

    let big_p = tmp.path().join("big.bin");
    let payload = vec![0x3cu8; 100_000]; // spans >1 64 KiB read chunk
    fs::write(&big_p, &payload).unwrap();
    let (sz, md5_h, sha_h) = stream_hash_file(&big_p).unwrap();
    assert_eq!(sz, 100_000);
    assert_eq!(md5_h.len(), 32);
    assert_eq!(sha_h.len(), 64);
}

#[cfg(unix)]
#[test]
fn cleanup_xcode_dist_pipeline_dirs_removes_only_matching_newer_scratch() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::UNIX_EPOCH;

    fn set_mtime(path: &Path, t: SystemTime) {
        let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as libc::time_t;
        let tv = [
            libc::timeval {
                tv_sec: secs,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: secs,
                tv_usec: 0,
            },
        ];
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        unsafe {
            assert_eq!(libc::utimes(c.as_ptr(), tv.as_ptr()), 0);
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let now = SystemTime::now();
    let t_old = now.checked_sub(Duration::from_secs(120)).unwrap_or(now);
    let t_marker = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
    let t_new = now;

    let old_dir = tmp.path().join("XcodeDistPipeline.OLD");
    fs::create_dir_all(old_dir.join("Root")).unwrap();
    fs::write(old_dir.join("Root/SamplePhone.ipa"), b"old").unwrap();
    set_mtime(&old_dir, t_old);

    let marker = tmp.path().join("export-began");
    fs::write(&marker, b"").unwrap();
    set_mtime(&marker, t_marker);

    let match_dir = tmp.path().join("XcodeDistPipeline.NEW1");
    fs::create_dir_all(match_dir.join("Root/Sub")).unwrap();
    fs::write(match_dir.join("Root/Sub/SamplePhone.ipa"), b"new").unwrap();
    set_mtime(&match_dir, t_new);

    let other_app_dir = tmp.path().join("XcodeDistPipeline.OTHER");
    fs::create_dir_all(other_app_dir.join("Root")).unwrap();
    fs::write(other_app_dir.join("Root/OtherApp.ipa"), b"other").unwrap();
    set_mtime(&other_app_dir, t_new);

    let unrelated = tmp.path().join("SomeOtherDir");
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(unrelated.join("SamplePhone.ipa"), b"keep").unwrap();
    set_mtime(&unrelated, t_new);

    let removed = cleanup_xcode_dist_pipeline_dirs(tmp.path(), &marker, "SamplePhone.ipa");
    assert_eq!(removed, 1);
    assert!(
        !match_dir.exists(),
        "matching newer XcodeDistPipeline dir must be removed"
    );
    assert!(
        old_dir.exists(),
        "older XcodeDistPipeline dir must be preserved"
    );
    assert!(
        other_app_dir.exists(),
        "other app's XcodeDistPipeline dir must be preserved"
    );
    assert!(unrelated.exists(), "unrelated dir must be preserved");
}

#[test]
fn installer_identity_parser_filters_cn_team_id_and_cssmerr_and_macos_codesign_uses_hardened_runtime(
) {
    let security_out = "\
  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \"3rd Party Mac Developer Installer: Alpha Inc (TEAMAAA111)\" (CSSMERR_TP_CERT_EXPIRED)
  2) BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB \"3rd Party Mac Developer Installer: Beta Inc (TEAMBBB222)\"
  3) CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC \"Developer ID Installer: Gamma LLC (TEAMCCC333)\"
     3 valid identities found
";
    assert_eq!(
        parse_installer_identity_from_security_output(
            security_out,
            "3rd Party Mac Developer Installer",
            "TEAMAAA111"
        ),
        None,
        "CSSMERR_ expired identity must be skipped"
    );
    assert_eq!(
        parse_installer_identity_from_security_output(
            security_out,
            "3rd Party Mac Developer Installer",
            "TEAMBBB222"
        )
        .as_deref(),
        Some("3rd Party Mac Developer Installer: Beta Inc (TEAMBBB222)")
    );
    assert_eq!(
        parse_installer_identity_from_security_output(
            security_out,
            "Developer ID Installer",
            "TEAMCCC333"
        )
        .as_deref(),
        Some("Developer ID Installer: Gamma LLC (TEAMCCC333)")
    );
    assert_eq!(
        parse_installer_identity_from_security_output(
            security_out,
            "Developer ID Installer",
            "WRONGTEAM9"
        ),
        None
    );

    assert_eq!(
        build_codesign_base_args("Developer ID Application", true, true),
        vec![
            "--force",
            "--sign",
            "Developer ID Application",
            "--options",
            "runtime",
            "--timestamp"
        ]
    );
    assert_eq!(
        build_codesign_base_args("Apple Distribution", false, true),
        vec![
            "--force",
            "--sign",
            "Apple Distribution",
            "--timestamp=none"
        ]
    );
    assert_eq!(
        build_codesign_base_args("-", true, false),
        vec!["--force", "--sign", "-", "--timestamp=none"]
    );
}

#[test]
fn resolve_ipa_profile_search_dirs_includes_xcode_managed_dirs_when_no_override() {
    let tmp = tempfile::tempdir().unwrap();
    let prov_cache = tmp.path().join("xcloom-prov");
    let xcode_mobile = tmp
        .path()
        .join("Library/MobileDevice/Provisioning Profiles");
    let xcode_userdata = tmp
        .path()
        .join("Library/Developer/Xcode/UserData/Provisioning Profiles");
    fs::create_dir_all(&prov_cache).unwrap();
    fs::create_dir_all(&xcode_mobile).unwrap();
    fs::create_dir_all(&xcode_userdata).unwrap();

    let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        91,
        "Apple Distribution: Xcode Managed (TEAMXC9999)",
        "TEAMXC9999",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String("TEAMXC9999.com.example.xcodemanaged".into()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String("TEAMXC9999".into()),
    );
    ent.insert("beta-reports-active".into(), Value::Boolean(true));
    let mut root = Dictionary::new();
    root.insert(
        "UUID".into(),
        Value::String("99999999-2222-3333-4444-555555555555".into()),
    );
    root.insert(
        "Name".into(),
        Value::String("Xcode Managed AppStore".into()),
    );
    root.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String("TEAMXC9999".into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        Value::Array(vec![Value::String("TEAMXC9999".into())]),
    );
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        Value::Date(plist::Date::from(
            std::time::SystemTime::now() + std::time::Duration::from_secs(90 * 86_400),
        )),
    );
    root.insert(
        "DeveloperCertificates".into(),
        Value::Array(vec![Value::Data(cert)]),
    );
    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
    let prof_cms = xcloom_test_support::cms_signed_data(&xml);
    fs::write(
        xcode_mobile.join("xcode-managed.mobileprovision"),
        &prof_cms,
    )
    .unwrap();

    let opts = PackIpaOptions {
        provisioning_cache_dir: None,
        ..PackIpaOptions::default()
    };
    let dirs = super::resolve_ipa_profile_search_dirs_with(
        &opts,
        false,
        || {
            vec![
                prov_cache.clone(),
                xcode_mobile.clone(),
                xcode_userdata.clone(),
            ]
        },
        || prov_cache.clone(),
    );
    assert!(dirs.contains(&prov_cache));
    assert!(dirs.contains(&xcode_mobile));
    assert!(dirs.contains(&xcode_userdata));

    let loaded = super::load_profiles(&dirs);
    assert!(
            super::match_profile(
                &loaded,
                "TEAMXC9999",
                "com.example.xcodemanaged",
                ExportMethod::AppStore,
                true,
            )
            .is_some(),
            "profile stored in Xcode-managed directory must still be found when provisioning_cache_dir is None"
        );
}

#[test]
fn finish_ipa_pack_reloads_profiles_when_resolver_writes_into_existing_profile_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Reload.xcarchive");
    let app = xc.join("Products/Applications/Reload.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Reload"), make_arm64_macho_exec()).unwrap();
    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("Reload".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.reload".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    // The team profile directory is ALREADY present in `profile_dirs` before planning,
    // and initially empty (no profile on disk yet).
    let team_dir = tmp.path().join("cache/TEAMRLD123");
    fs::create_dir_all(&team_dir).unwrap();

    let out_ipa = tmp.path().join("Reload.ipa");
    let opts = PackIpaOptions {
        archive_path: xc,
        output_ipa: out_ipa.clone(),
        team_id: "TEAMRLD123".into(),
        signing_identity: "Apple Distribution".into(),
        export_method: ExportMethod::AppStore,
        profile_dirs: vec![team_dir.clone()],
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    };

    let plan = plan_ipa_signing(&opts, &[]).unwrap();
    match &plan {
        IpaSigningPlan::Prepared(prep) => {
            assert!(
                prep.needs().missing_any_profile,
                "plan must observe the profile is initially missing"
            );
            assert!(
                prep.pdirs.contains(&team_dir),
                "team_dir must already be in prep.pdirs before resolver runs"
            );
        }
        IpaSigningPlan::ForceXcodebuildExport { .. } => panic!("unexpected forced export"),
    }

    // Simulate external ASC provisioning writing a brand-new profile into the EXISTING
    // `team_dir` and returning `extra_profile_dirs: vec![team_dir]`.
    let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert_der = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        77,
        "Apple Distribution: Reload Test (TEAMRLD123)",
        "TEAMRLD123",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let material = SigningMaterial::from_der_and_key(vec![cert_der.clone()], key).unwrap();

    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String("TEAMRLD123.com.acme.reload".into()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String("TEAMRLD123".into()),
    );
    ent.insert("beta-reports-active".into(), Value::Boolean(true));
    let mut prof_pl = Dictionary::new();
    prof_pl.insert(
        "UUID".into(),
        Value::String("11111111-2222-3333-4444-555555555555".into()),
    );
    prof_pl.insert("Name".into(), Value::String("Reload AppStore".into()));
    prof_pl.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String("TEAMRLD123".into())]),
    );
    prof_pl.insert("Entitlements".into(), Value::Dictionary(ent));
    prof_pl.insert(
        "ExpirationDate".into(),
        Value::Date(plist::Date::from(
            SystemTime::now() + Duration::from_secs(90 * 86_400),
        )),
    );
    prof_pl.insert(
        "DeveloperCertificates".into(),
        Value::Array(vec![Value::Data(cert_der)]),
    );
    let mut xml = Vec::new();
    Value::Dictionary(prof_pl).to_writer_xml(&mut xml).unwrap();
    let prof_cms = xcloom_test_support::cms_signed_data(&xml);
    fs::write(team_dir.join("new-from-asc.mobileprovision"), &prof_cms).unwrap();

    let resolved = ResolvedSigning {
        team_id: Some("TEAMRLD123".into()),
        signing_material: Some(material),
        extra_profile_dirs: vec![team_dir],
    };
    let packed = finish_ipa_pack(&opts, plan, Some(resolved), true, || {})
        .expect("finish_ipa_pack must reload profiles from existing dir and embed the new profile");
    assert_eq!(packed.method, PackMethod::PureRustKeychainlessPack);
    let zr = ZipArchiveReader::open(&out_ipa).unwrap();
    assert!(
        zr.entries()
            .iter()
            .any(|e| e.name == "Payload/Reload.app/embedded.mobileprovision"),
        "newly provisioned profile must be embedded in the packaged IPA"
    );
}

#[test]
fn pure_rust_sign_fails_closed_when_explicit_identity_lacks_material_but_allows_explicit_adhoc() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("FailClosed.xcarchive");
    let app = xc.join("Products/Applications/FailClosed.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("FailClosed"), make_arm64_macho_exec()).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("FailClosed".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.failclosed".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    // 1. Explicit real Development identity with --rust-sign and no cert/key must fail closed.
    let dev_real_err = pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc.clone(),
        output_ipa: tmp.path().join("DevReal.ipa"),
        team_id: "TEAMFC1234".into(),
        signing_identity: "Apple Development: Alice (TEAMFC1234)".into(),
        export_method: ExportMethod::Development,
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    })
    .unwrap_err()
    .to_string();
    assert!(
        dev_real_err.contains("refusing to fall back to ad-hoc signing")
            && dev_real_err.contains("Apple Development: Alice (TEAMFC1234)"),
        "expected fail-closed error for explicit dev identity, got: {dev_real_err}"
    );

    // 2. Explicit real Distribution identity with --method ad-hoc and no cert/key must fail closed.
    let adhoc_real_err = pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc.clone(),
        output_ipa: tmp.path().join("AdHocReal.ipa"),
        team_id: "TEAMFC1234".into(),
        signing_identity: "iPhone Distribution: Acme Corp (TEAMFC1234)".into(),
        export_method: ExportMethod::AdHoc,
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    })
    .unwrap_err()
    .to_string();
    assert!(
        adhoc_real_err.contains("refusing to fall back to ad-hoc signing"),
        "expected fail-closed error for explicit distribution identity, got: {adhoc_real_err}"
    );

    // 3. Distribution method (Enterprise / AdHoc) with empty identity and no cert/key must fail closed.
    let ent_err = pack_ipa_from_archive(&PackIpaOptions {
        archive_path: xc.clone(),
        output_ipa: tmp.path().join("Enterprise.ipa"),
        team_id: "TEAMFC1234".into(),
        signing_identity: String::new(),
        export_method: ExportMethod::Enterprise,
        pure_rust_sign: true,
        ..PackIpaOptions::default()
    })
    .unwrap_err()
    .to_string();
    assert!(
        ent_err.contains("refusing to fall back to ad-hoc signing"),
        "expected fail-closed error for distribution method without cert/key, got: {ent_err}"
    );

    // 4. Explicit ad-hoc ("-") and default empty identity on Development still succeed.
    for (label, ident) in [("ExplicitAdHoc.ipa", "-"), ("DefaultDevAdHoc.ipa", "")] {
        let out = tmp.path().join(label);
        let ok = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xc.clone(),
            output_ipa: out.clone(),
            team_id: "TEAMFC1234".into(),
            signing_identity: ident.into(),
            export_method: ExportMethod::Development,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap_or_else(|e| panic!("expected {label} (ident={ident:?}) to succeed: {e:#}"));
        assert_eq!(ok.method, PackMethod::PureRustKeychainlessPack);
        assert!(out.is_file());
    }
}
