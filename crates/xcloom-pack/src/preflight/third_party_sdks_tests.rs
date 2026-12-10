use super::third_party_sdks::{
    audit_third_party_sdk_requirements, audit_third_party_sdk_requirements_with_limits,
    audit_xcarchive_sdk_signatures, audit_xcframework_wrapper, match_listed_third_party_sdk,
};
use super::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use xcloom_core::config::ExportMethod;
use xcloom_core::macho::{PLATFORM_IOS, PLATFORM_IOSSIMULATOR, PLATFORM_MACOS};
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
use xcloom_sign::{sign_app_tree_pure, sign_single_item_pure, SigningMaterial};
use xcloom_test_support::PlistWriteNoSyncExt;

const VALID_PRIVACY_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyTracking</key>
    <false/>
    <key>NSPrivacyAccessedAPITypes</key>
    <array/>
</dict>
</plist>
"#;

const fn pack_ver(major: u16, minor: u8, patch: u8) -> u32 {
    ((major as u32) << 16) | ((minor as u32) << 8) | (patch as u32)
}

fn minimal_macho(filetype: u32, platform_id: u32) -> Vec<u8> {
    let mut macho = vec![0u8; 0x8000];
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // arm64
    macho[12..16].copy_from_slice(&filetype.to_le_bytes());
    macho[16..20].copy_from_slice(&3u32.to_le_bytes());
    macho[20..24].copy_from_slice(&168u32.to_le_bytes());
    macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // __TEXT
    macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    macho[36..40].copy_from_slice(&72u32.to_le_bytes());
    macho[40..46].copy_from_slice(b"__TEXT");
    macho[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[80..88].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[88..92].copy_from_slice(&5u32.to_le_bytes());
    macho[92..96].copy_from_slice(&5u32.to_le_bytes());

    // __LINKEDIT
    macho[104..108].copy_from_slice(&0x19u32.to_le_bytes());
    macho[108..112].copy_from_slice(&72u32.to_le_bytes());
    macho[112..122].copy_from_slice(b"__LINKEDIT");
    macho[128..136].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    macho[136..144].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[144..152].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[152..160].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[160..164].copy_from_slice(&1u32.to_le_bytes());
    macho[164..168].copy_from_slice(&1u32.to_le_bytes());

    // LC_BUILD_VERSION
    macho[176..180].copy_from_slice(&0x32u32.to_le_bytes());
    macho[180..184].copy_from_slice(&24u32.to_le_bytes());
    macho[184..188].copy_from_slice(&platform_id.to_le_bytes());
    macho[188..192].copy_from_slice(&pack_ver(18, 0, 0).to_le_bytes());
    macho[192..196].copy_from_slice(&pack_ver(18, 5, 0).to_le_bytes());
    macho
}

fn write_exec(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn write_plist(path: &Path, entries: &[(&str, &str)]) {
    let mut dict = plist::Dictionary::new();
    for &(k, v) in entries {
        dict.insert(k.into(), plist::Value::String(v.into()));
    }
    plist::Value::Dictionary(dict)
        .write_xml_nosync(path)
        .unwrap();
}

fn create_host_ios_app(root: &Path, short_ver: &str, build_ver: &str, platform_id: u32) -> PathBuf {
    let app = root.join("HostApp.app");
    fs::create_dir_all(&app).unwrap();
    write_exec(&app.join("HostApp"), &minimal_macho(2, platform_id));
    fs::write(app.join("PrivacyInfo.xcprivacy"), VALID_PRIVACY_PLIST).unwrap();
    write_plist(
        &app.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host"),
            ("CFBundleExecutable", "HostApp"),
            ("CFBundleShortVersionString", short_ver),
            ("CFBundleVersion", build_ver),
            ("MinimumOSVersion", "18.0"),
            ("DTXcode", "1640"),
            ("DTXcodeBuild", "16F6"),
            ("DTSDKName", "iphoneos18.5"),
            ("DTSDKBuild", "22F76"),
            ("DTPlatformBuild", "22F76"),
            ("DTPlatformVersion", "18.5"),
        ],
    );
    app
}

fn self_signed_vendor_material() -> SigningMaterial {
    let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let cert = build_self_signed_x509_cert_der(&key, "Vendor Self-Signed SDK", "US").unwrap();
    SigningMaterial::Certificate {
        certs_der: vec![cert],
        private_key: key,
        is_apple_issued: false,
    }
}

#[test]
fn official_apple_sdk_registry_matching_handles_aliases_and_underscore_swiftpm_bundles() {
    assert_eq!(
        match_listed_third_party_sdk("Alamofire").map(|s| s.canonical_name),
        Some("Alamofire")
    );
    assert_eq!(
        match_listed_third_party_sdk("absl").map(|s| s.canonical_name),
        Some("Abseil")
    );
    assert_eq!(
        match_listed_third_party_sdk("openssl_grpc").map(|s| s.canonical_name),
        Some("BoringSSL / openssl_grpc")
    );
    assert_eq!(
        match_listed_third_party_sdk("Alamofire_Alamofire").map(|s| s.canonical_name),
        Some("Alamofire")
    );
    assert_eq!(
        match_listed_third_party_sdk("FirebaseCore_Privacy").map(|s| s.canonical_name),
        Some("FirebaseCore")
    );
    assert_eq!(
        match_listed_third_party_sdk("Privacy_SDWebImage").map(|s| s.canonical_name),
        Some("SDWebImage")
    );
    // SwiftPM `<Target>_<Target>.bundle` where the listed SDK name itself contains underscores.
    assert_eq!(
        match_listed_third_party_sdk("FBSDKCoreKit_Basics_FBSDKCoreKit_Basics")
            .map(|s| s.canonical_name),
        Some("FBSDKCoreKit_Basics")
    );
    assert_eq!(
        match_listed_third_party_sdk("connectivity_plus_connectivity_plus")
            .map(|s| s.canonical_name),
        Some("connectivity_plus")
    );
    assert_eq!(
        match_listed_third_party_sdk("device_info_plus_device_info_plus").map(|s| s.canonical_name),
        Some("device_info_plus")
    );
    assert!(match_listed_third_party_sdk("MyInternalFeatureKit").is_none());
    assert!(match_listed_third_party_sdk("FBSDKCoreKit_Basics_Other").is_none());
}

#[test]
fn nested_appex_version_consistency_matches_flags_mismatches_and_gates_by_method() {
    let td = tempfile::tempdir().unwrap();
    let app = create_host_ios_app(td.path(), "2.4.0", "108", PLATFORM_IOS);

    let appex = app.join("PlugIns/Widget.appex");
    fs::create_dir_all(&appex).unwrap();
    write_exec(&appex.join("Widget"), &minimal_macho(2, PLATFORM_IOS));

    // 1. Exact version + build match -> zero ITMS-90473 issues.
    write_plist(
        &appex.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.widget"),
            ("CFBundleExecutable", "Widget"),
            ("CFBundleShortVersionString", "2.4.0"),
            ("CFBundleVersion", "108"),
            ("MinimumOSVersion", "18.0"),
        ],
    );
    let rep_ok = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        !rep_ok.issues.iter().any(|i| i.code == "ITMS-90473"),
        "matching appex versions should not emit ITMS-90473: {:?}",
        rep_ok.issues
    );

    // 2. Build + short-version mismatch in .appex -> ITMS-90473 warning on both app-store and dev
    //    (matching Apple App Store Connect's WARNING ITMS-90473 email behavior for extensions).
    write_plist(
        &appex.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.widget"),
            ("CFBundleExecutable", "Widget"),
            ("CFBundleShortVersionString", "1.0.0"),
            ("CFBundleVersion", "1"),
            ("MinimumOSVersion", "18.0"),
        ],
    );
    let rep_bad = preflight_artifact(&app, "app-store").unwrap();
    let build_warn = rep_bad
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-90473"
                && i.message.contains("CFBundleVersion Mismatch")
                && i.message.contains("PlugIns/Widget.appex")
        })
        .unwrap_or_else(|| panic!("expected ITMS-90473 build mismatch: {:?}", rep_bad.issues));
    assert_eq!(build_warn.severity, "warning");

    let short_warn = rep_bad
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-90473"
                && i.message.contains("CFBundleShortVersionString Mismatch")
                && i.message.contains("PlugIns/Widget.appex")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected ITMS-90473 short-version mismatch: {:?}",
                rep_bad.issues
            )
        });
    assert_eq!(short_warn.severity, "warning");

    let rep_dev = preflight_artifact(&app, "development").unwrap();
    let dev_build = rep_dev
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-90473"
                && i.message.contains("CFBundleVersion Mismatch")
                && i.message.contains("PlugIns/Widget.appex")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected ITMS-90473 build warning on dev: {:?}",
                rep_dev.issues
            )
        });
    assert_eq!(
        dev_build.severity, "warning",
        "non-app-store builds should warn on ITMS-90473"
    );

    // 3. Missing version keys in appex -> reported as ITMS-90473 warning.
    write_plist(
        &appex.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.widget"),
            ("CFBundleExecutable", "Widget"),
            ("MinimumOSVersion", "18.0"),
        ],
    );
    let rep_missing = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        rep_missing.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "warning"
            && i.message.contains("missing CFBundleVersion")),
        "missing appex CFBundleVersion should emit ITMS-90473 warning: {:?}",
        rep_missing.issues
    );
}

#[test]
fn nested_watch_app_and_watch_extension_version_consistency() {
    let td = tempfile::tempdir().unwrap();
    let app = create_host_ios_app(td.path(), "3.1.0", "55", PLATFORM_IOS);

    let watch_app = app.join("Watch/Companion.app");
    let watch_ext = watch_app.join("PlugIns/WatchWidget.appex");
    fs::create_dir_all(&watch_ext).unwrap();

    // 1. Matching Watch app + Watch extension versions -> zero ITMS-90473 / ITMS-90347 issues.
    write_plist(
        &watch_app.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.watchkitapp"),
            ("CFBundleExecutable", "Companion"),
            ("CFBundleShortVersionString", "3.1.0"),
            ("CFBundleVersion", "55"),
        ],
    );
    write_plist(
        &watch_ext.join("Info.plist"),
        &[
            (
                "CFBundleIdentifier",
                "com.example.host.watchkitapp.watchwidget",
            ),
            ("CFBundleExecutable", "WatchWidget"),
            ("CFBundleShortVersionString", "3.1.0"),
            ("CFBundleVersion", "55"),
        ],
    );
    let rep_ok = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        !rep_ok
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90473" || i.code == "ITMS-90347"),
        "matching Watch app and extension should pass: {:?}",
        rep_ok.issues
    );

    // 2. Mismatched Watch app build + short version + bad bundle ID prefix, plus Watch extension build mismatch.
    write_plist(
        &watch_app.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.other.watchkitapp"),
            ("CFBundleExecutable", "Companion"),
            ("CFBundleShortVersionString", "3.0.0"),
            ("CFBundleVersion", "54"),
        ],
    );
    write_plist(
        &watch_ext.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.other.watchkitapp.watchwidget"),
            ("CFBundleExecutable", "WatchWidget"),
            ("CFBundleShortVersionString", "3.1.0"),
            ("CFBundleVersion", "1"),
        ],
    );

    let rep_appstore = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        rep_appstore.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "error"
            && i.message.contains("Watch/Companion.app")
            && i.message.contains("CFBundleVersion Mismatch")),
        "Watch build mismatch should be ITMS-90473 error: {:?}",
        rep_appstore.issues
    );
    assert!(
        rep_appstore.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "error"
            && i.message.contains("Watch/Companion.app")
            && i.message.contains("CFBundleShortVersionString Mismatch")),
        "Watch short-version mismatch should be ITMS-90473 error on app-store: {:?}",
        rep_appstore.issues
    );
    assert!(
        rep_appstore.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "warning"
            && i.message
                .contains("Watch/Companion.app/PlugIns/WatchWidget.appex")
            && i.message.contains("CFBundleVersion Mismatch")),
        "nested Watch extension build mismatch should be ITMS-90473 warning: {:?}",
        rep_appstore.issues
    );
    assert!(
        rep_appstore.issues.iter().any(|i| i.code == "ITMS-90347"
            && i.severity == "error"
            && i.message.contains("Watch/Companion.app")),
        "Watch app bundle ID prefix mismatch should be ITMS-90347 error: {:?}",
        rep_appstore.issues
    );

    // Non-App-Store method downgrades Watch version mismatches to warnings.
    let rep_dev = preflight_artifact(&app, "development").unwrap();
    assert!(
        rep_dev.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "warning"
            && i.message.contains("Watch/Companion.app")
            && i.message.contains("CFBundleShortVersionString Mismatch")),
        "Watch short-version mismatch should be warning outside app-store: {:?}",
        rep_dev.issues
    );
    assert!(
        rep_dev
            .issues
            .iter()
            .filter(|i| i.code == "ITMS-90473")
            .all(|i| i.severity == "warning"),
        "all ITMS-90473 findings outside app-store should be warnings: {:?}",
        rep_dev.issues
    );

    // 3. Empty host + empty watch CFBundleIdentifier never emits "must start with '.'".
    write_plist(
        &app.join("Info.plist"),
        &[
            ("CFBundleExecutable", "HostApp"),
            ("CFBundleShortVersionString", "3.1.0"),
            ("CFBundleVersion", "55"),
            ("MinimumOSVersion", "18.0"),
        ],
    );
    write_plist(
        &watch_app.join("Info.plist"),
        &[
            ("CFBundleExecutable", "Companion"),
            ("CFBundleShortVersionString", "3.1.0"),
            ("CFBundleVersion", "55"),
        ],
    );
    let rep_empty_bids = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        !rep_empty_bids
            .issues
            .iter()
            .any(|i| i.message.contains("must start with '.'")),
        "empty host and Watch bundle IDs must not emit a bogus '.' prefix error: {:?}",
        rep_empty_bids.issues
    );
}

#[test]
fn nested_app_clips_bundle_id_and_version_consistency() {
    let td = tempfile::tempdir().unwrap();
    let app = create_host_ios_app(td.path(), "4.0.0", "200", PLATFORM_IOS);

    let clip = app.join("AppClips/InstantOrder.app");
    fs::create_dir_all(&clip).unwrap();

    // 1. Matching App Clip bundle ID prefix and versions -> zero ITMS-90347 / ITMS-90473.
    write_plist(
        &clip.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.Clip"),
            ("CFBundleExecutable", "InstantOrder"),
            ("CFBundleShortVersionString", "4.0.0"),
            ("CFBundleVersion", "200"),
        ],
    );
    let rep_ok = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        !rep_ok
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90347" || i.code == "ITMS-90473"),
        "matching App Clip should pass: {:?}",
        rep_ok.issues
    );

    // 2. Bad prefix + mismatched versions -> ITMS-90347 error and ITMS-90473 build + short errors.
    write_plist(
        &clip.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.other.Clip"),
            ("CFBundleExecutable", "InstantOrder"),
            ("CFBundleShortVersionString", "3.9.0"),
            ("CFBundleVersion", "199"),
        ],
    );
    let rep_bad = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        rep_bad.issues.iter().any(|i| i.code == "ITMS-90347"
            && i.severity == "error"
            && i.message.contains("AppClips/InstantOrder.app")),
        "App Clip bad prefix should emit ITMS-90347 error: {:?}",
        rep_bad.issues
    );
    assert!(
        rep_bad.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "error"
            && i.message.contains("AppClips/InstantOrder.app")
            && i.message.contains("CFBundleVersion Mismatch")),
        "App Clip build mismatch should emit ITMS-90473 error: {:?}",
        rep_bad.issues
    );
    assert!(
        rep_bad.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "error"
            && i.message.contains("AppClips/InstantOrder.app")
            && i.message.contains("CFBundleShortVersionString Mismatch")),
        "App Clip short-version mismatch should emit ITMS-90473 error on app-store: {:?}",
        rep_bad.issues
    );

    let rep_dev = preflight_artifact(&app, "development").unwrap();
    assert!(
        rep_dev
            .issues
            .iter()
            .filter(|i| i.code == "ITMS-90473")
            .all(|i| i.severity == "warning"),
        "App Clip ITMS-90473 findings should downgrade to warnings outside app-store: {:?}",
        rep_dev.issues
    );
}

#[test]
fn third_party_sdk_app_bundle_checks_itms_91061_and_reports_itms_91065_unchecked() {
    let td = tempfile::tempdir().unwrap();
    let app = create_host_ios_app(td.path(), "1.0.0", "1", PLATFORM_IOS);

    // 1. Listed SDK framework (`Alamofire.framework`) with no PrivacyInfo.xcprivacy.
    let alamofire = app.join("Frameworks/Alamofire.framework");
    fs::create_dir_all(&alamofire).unwrap();
    write_exec(
        &alamofire.join("Alamofire"),
        &minimal_macho(6, PLATFORM_IOS),
    );
    write_plist(
        &alamofire.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "org.alamofire.Alamofire"),
            ("CFBundleExecutable", "Alamofire"),
            ("CFBundlePackageType", "FMWK"),
        ],
    );

    // 2. Non-listed private framework (`MyCustomKit.framework`) -> ignored by SDK registry.
    let custom = app.join("Frameworks/MyCustomKit.framework");
    fs::create_dir_all(&custom).unwrap();
    write_exec(&custom.join("MyCustomKit"), &minimal_macho(6, PLATFORM_IOS));
    write_plist(
        &custom.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.MyCustomKit"),
            ("CFBundleExecutable", "MyCustomKit"),
            ("CFBundlePackageType", "FMWK"),
        ],
    );

    let issues = audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, false);
    assert!(
        issues.iter().any(|i| i.code == "ITMS-91061"
            && i.severity == "error"
            && i.message.contains("Frameworks/Alamofire.framework")
            && i.message.contains("Alamofire")),
        "expected ITMS-91061 error for Alamofire without manifest: {issues:?}"
    );
    assert!(
        !issues.iter().any(|i| i.code == "ITMS-91065"),
        ".app bundle scan must not check re-signed embedded frameworks for ITMS-91065: {issues:?}"
    );
    assert!(
        !issues
            .iter()
            .any(|i| i.message.contains("MyCustomKit.framework")),
        "unlisted framework should not trigger ITMS-91061: {issues:?}"
    );

    // 3. 0-byte PrivacyInfo.xcprivacy does not satisfy ITMS-91061.
    fs::write(alamofire.join("PrivacyInfo.xcprivacy"), b"").unwrap();
    let empty_manifest_issues =
        audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, false);
    assert!(
        empty_manifest_issues
            .iter()
            .any(|i| i.code == "ITMS-91061" && i.message.contains("Alamofire.framework")),
        "0-byte PrivacyInfo.xcprivacy must still fail ITMS-91061: {empty_manifest_issues:?}"
    );

    // 4. Valid PrivacyInfo.xcprivacy clears ITMS-91061 (even with ad-hoc signature on .app framework).
    fs::write(alamofire.join("PrivacyInfo.xcprivacy"), VALID_PRIVACY_PLIST).unwrap();
    sign_app_tree_pure(&alamofire, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
    let after_manifest = audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, false);
    assert!(
        after_manifest.is_empty(),
        "valid manifest clears ITMS-91061 and .app scan does not emit ITMS-91065: {after_manifest:?}"
    );

    // 5. Full preflight report on .app explicitly surfaces both unchecked boundaries in JSON & text.
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        rep.unchecked_boundaries
            .iter()
            .any(|b| b == THIRD_PARTY_SDK_STATIC_LINK_BOUNDARY),
        "static-link boundary must appear in unchecked_boundaries: {:?}",
        rep.unchecked_boundaries
    );
    assert!(
        rep.unchecked_boundaries
            .iter()
            .any(|b| b == ITMS_91065_UNCHECKED_BOUNDARY),
        "ITMS-91065 boundary must appear on .app preflight: {:?}",
        rep.unchecked_boundaries
    );
    let human = format_preflight_human(&rep);
    assert!(
        human.contains("  unchecked: ITMS-91065"),
        "human output must show ITMS-91065 unchecked boundary:\n{human}"
    );

    // 6. Development method & macOS bundles downgrade ITMS-91061 to warnings.
    fs::remove_file(alamofire.join("PrivacyInfo.xcprivacy")).unwrap();
    let dev_issues = audit_third_party_sdk_requirements(&app, ExportMethod::Development, false);
    assert_eq!(dev_issues.len(), 1, "{dev_issues:?}");
    assert_eq!(dev_issues[0].code, "ITMS-91061");
    assert_eq!(dev_issues[0].severity, "warning");

    let mac_app = td.path().join("MacApp.app");
    let mac_fw = mac_app.join("Contents/Frameworks/Kingfisher.framework");
    fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
    fs::create_dir_all(&mac_fw).unwrap();
    write_exec(
        &mac_fw.join("Kingfisher"),
        &minimal_macho(6, PLATFORM_MACOS),
    );
    let mac_issues = audit_third_party_sdk_requirements(&mac_app, ExportMethod::AppStore, true);
    assert_eq!(mac_issues.len(), 1, "{mac_issues:?}");
    assert_eq!(mac_issues[0].code, "ITMS-91061");
    assert_eq!(mac_issues[0].severity, "warning");
}

#[test]
fn third_party_sdk_resource_bundles_including_underscore_swiftpm_names_and_traversal_cap() {
    let td = tempfile::tempdir().unwrap();
    let app = create_host_ios_app(td.path(), "1.0.0", "1", PLATFORM_IOS);

    // 1. Dynamic framework carrying its PrivacyInfo.xcprivacy inside a nested `<SDK>_Privacy.bundle`.
    let fw = app.join("Frameworks/FirebaseCore.framework");
    let nested_priv = fw.join("FirebaseCore_Privacy.bundle");
    fs::create_dir_all(&nested_priv).unwrap();
    write_exec(&fw.join("FirebaseCore"), &minimal_macho(6, PLATFORM_IOS));
    fs::write(
        nested_priv.join("PrivacyInfo.xcprivacy"),
        VALID_PRIVACY_PLIST,
    )
    .unwrap();

    // 2. Underscore SwiftPM resource bundles missing PrivacyInfo.xcprivacy.
    let fbsdk_bundle = app.join("FBSDKCoreKit_Basics_FBSDKCoreKit_Basics.bundle");
    fs::create_dir_all(&fbsdk_bundle).unwrap();
    fs::write(fbsdk_bundle.join("asset.txt"), b"x").unwrap();

    let conn_bundle = app.join("connectivity_plus_connectivity_plus.bundle");
    fs::create_dir_all(&conn_bundle).unwrap();
    fs::write(conn_bundle.join("asset.txt"), b"x").unwrap();

    let issues = audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, false);
    assert!(
        !issues
            .iter()
            .any(|i| i.code == "ITMS-91061" && i.message.contains("FirebaseCore")),
        "nested resource bundle manifest should satisfy ITMS-91061: {issues:?}"
    );
    assert!(
        issues.iter().any(|i| i.code == "ITMS-91061"
            && i.message
                .contains("FBSDKCoreKit_Basics_FBSDKCoreKit_Basics.bundle")),
        "underscore SwiftPM bundle FBSDKCoreKit_Basics should emit ITMS-91061: {issues:?}"
    );
    assert!(
        issues.iter().any(|i| i.code == "ITMS-91061"
            && i.message
                .contains("connectivity_plus_connectivity_plus.bundle")),
        "underscore SwiftPM bundle connectivity_plus should emit ITMS-91061: {issues:?}"
    );

    // 3. Adding sibling `<SDK>_Privacy.bundle` satisfies ITMS-91061 for `connectivity_plus`.
    let conn_priv = app.join("connectivity_plus_Privacy.bundle");
    fs::create_dir_all(&conn_priv).unwrap();
    fs::write(conn_priv.join("PrivacyInfo.xcprivacy"), VALID_PRIVACY_PLIST).unwrap();
    let issues_after = audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, false);
    assert!(
        !issues_after
            .iter()
            .any(|i| i.code == "ITMS-91061" && i.message.contains("connectivity_plus")),
        "sibling connectivity_plus_Privacy.bundle should satisfy ITMS-91061: {issues_after:?}"
    );

    // 4. Hitting traversal cap emits a fail-closed ITMS-91061 issue instead of silently passing.
    let capped = audit_third_party_sdk_requirements_with_limits(
        &app,
        ExportMethod::AppStore,
        false,
        MAX_252_WALK_DEPTH,
        2,
    );
    assert!(
        capped.iter().any(|i| i.code == "ITMS-91061"
            && i.severity == "error"
            && i.message.contains("scan incomplete")),
        "traversal cap hit must fail closed with ITMS-91061: {capped:?}"
    );
}

#[test]
fn xcarchive_signatures_directory_verifies_itms_91065_and_clears_unchecked_boundary() {
    let td = tempfile::tempdir().unwrap();
    let archive = td.path().join("Release.xcarchive");
    let apps_dir = archive.join("Products/Applications");
    fs::create_dir_all(&apps_dir).unwrap();
    let _app = create_host_ios_app(&apps_dir, "1.0.0", "1", PLATFORM_IOS);

    // 1. Archive WITHOUT Signatures/ -> ITMS-91065 explicitly reported in unchecked_boundaries.
    let rep_no_sigs = preflight_artifact(&archive, "app-store").unwrap();
    assert!(
        rep_no_sigs
            .unchecked_boundaries
            .iter()
            .any(|b| b == ITMS_91065_UNCHECKED_BOUNDARY),
        "xcarchive without Signatures/ must report ITMS-91065 as unchecked: {:?}",
        rep_no_sigs.unchecked_boundaries
    );

    // 2. Empty Signatures/ directory -> ITMS-91065 MUST remain in unchecked_boundaries.
    let sigs = archive.join("Signatures");
    fs::create_dir_all(&sigs).unwrap();
    let rep_empty_sigs = preflight_artifact(&archive, "app-store").unwrap();
    assert!(
        rep_empty_sigs
            .unchecked_boundaries
            .iter()
            .any(|b| b == ITMS_91065_UNCHECKED_BOUNDARY),
        "empty Signatures/ dir must keep ITMS-91065 in unchecked_boundaries: {:?}",
        rep_empty_sigs.unchecked_boundaries
    );

    // 3. Archive WITH real Xcode 27.2 signature records: unsigned, ad-hoc, missing/unknown
    //    signatureType, valid SelfSigned (warning), and valid AppleDeveloperProgram (pass).
    let write_sig_plist = |fname: &str, dict: plist::Dictionary| {
        plist::Value::Dictionary(dict)
            .write_binary_nosync(sigs.join(fname))
            .unwrap();
    };

    // Unsigned SDWebImage (exact Xcode 27.2 schema)
    let mut unsigned_meta = plist::Dictionary::new();
    unsigned_meta.insert(
        "library".into(),
        plist::Value::String("SDWebImage.framework".into()),
    );
    unsigned_meta.insert("platform".into(), plist::Value::String("ios".into()));
    let mut unsigned_sig = plist::Dictionary::new();
    unsigned_sig.insert("isSecureTimestamp".into(), plist::Value::Boolean(false));
    unsigned_sig.insert("metadata".into(), plist::Value::Dictionary(unsigned_meta));
    unsigned_sig.insert("signed".into(), plist::Value::Boolean(false));
    write_sig_plist("SDWebImage.xcframework-ios.signature", unsigned_sig);

    // Ad-hoc Alamofire (exact Xcode 27.2 schema: signed=true, no signatureType/certificates)
    let mut adhoc_meta = plist::Dictionary::new();
    adhoc_meta.insert(
        "library".into(),
        plist::Value::String("Alamofire.framework".into()),
    );
    adhoc_meta.insert("platform".into(), plist::Value::String("ios".into()));
    let mut adhoc_sig = plist::Dictionary::new();
    adhoc_sig.insert("signed".into(), plist::Value::Boolean(true));
    adhoc_sig.insert("source".into(), plist::Value::String("embedded".into()));
    adhoc_sig.insert("metadata".into(), plist::Value::Dictionary(adhoc_meta));
    write_sig_plist("Alamofire.xcframework-ios.signature", adhoc_sig);

    // Missing signatureType (signed=true + certificates present, but signatureType omitted) -> error
    let mut missing_type_meta = plist::Dictionary::new();
    missing_type_meta.insert(
        "library".into(),
        plist::Value::String("SnapKit.framework".into()),
    );
    let mut missing_type_sig = plist::Dictionary::new();
    missing_type_sig.insert("signed".into(), plist::Value::Boolean(true));
    missing_type_sig.insert(
        "certificates".into(),
        plist::Value::Array(vec![plist::Value::Data(vec![0x30, 0x82, 0x01])]),
    );
    missing_type_sig.insert(
        "metadata".into(),
        plist::Value::Dictionary(missing_type_meta),
    );
    write_sig_plist("SnapKit.xcframework-ios.signature", missing_type_sig);

    // Unrecognized signatureType -> fail closed as error
    let mut bogus_type_meta = plist::Dictionary::new();
    bogus_type_meta.insert(
        "library".into(),
        plist::Value::String("RxSwift.framework".into()),
    );
    let mut bogus_type_sig = plist::Dictionary::new();
    bogus_type_sig.insert("signed".into(), plist::Value::Boolean(true));
    bogus_type_sig.insert(
        "signatureType".into(),
        plist::Value::String("BogusType".into()),
    );
    bogus_type_sig.insert(
        "certificates".into(),
        plist::Value::Array(vec![plist::Value::Data(vec![0x30, 0x82, 0x01])]),
    );
    bogus_type_sig.insert("metadata".into(), plist::Value::Dictionary(bogus_type_meta));
    write_sig_plist("RxSwift.xcframework-ios.signature", bogus_type_sig);

    // Self-signed Lottie (exact Xcode 27.2 schema -> warning, since Apple accepts valid self-signed)
    let mut self_meta = plist::Dictionary::new();
    self_meta.insert(
        "library".into(),
        plist::Value::String("Lottie.framework".into()),
    );
    self_meta.insert("platform".into(), plist::Value::String("ios".into()));
    let mut self_sig = plist::Dictionary::new();
    self_sig.insert("signed".into(), plist::Value::Boolean(true));
    self_sig.insert(
        "signatureType".into(),
        plist::Value::String("SelfSigned".into()),
    );
    self_sig.insert(
        "certificates".into(),
        plist::Value::Array(vec![plist::Value::Data(vec![1, 2, 3])]),
    );
    self_sig.insert("metadata".into(), plist::Value::Dictionary(self_meta));
    write_sig_plist("Lottie.xcframework-ios.signature", self_sig);

    // Valid AppleDeveloperProgram Kingfisher -> passes with zero issues
    let mut ok_meta = plist::Dictionary::new();
    ok_meta.insert(
        "library".into(),
        plist::Value::String("Kingfisher.framework".into()),
    );
    let mut ok_sig = plist::Dictionary::new();
    ok_sig.insert("signed".into(), plist::Value::Boolean(true));
    ok_sig.insert(
        "signatureType".into(),
        plist::Value::String("AppleDeveloperProgram".into()),
    );
    ok_sig.insert(
        "certificates".into(),
        plist::Value::Array(vec![plist::Value::Data(vec![0x30, 0x82, 0x01])]),
    );
    ok_sig.insert("metadata".into(), plist::Value::Dictionary(ok_meta));
    write_sig_plist("Kingfisher.xcframework-ios.signature", ok_sig);

    let rep = preflight_artifact(&archive, "app-store").unwrap();
    assert!(
        !rep.unchecked_boundaries
            .iter()
            .any(|b| b == ITMS_91065_UNCHECKED_BOUNDARY),
        "xcarchive with inspected Signatures/*.signature records should clear unchecked boundary: {:?}",
        rep.unchecked_boundaries
    );
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("SDWebImage")
            && i.message.contains("signed=false")),
        "expected ITMS-91065 error for unsigned SDWebImage: {:?}",
        rep.issues
    );
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("Alamofire")
            && i.message.contains("ad-hoc")),
        "expected ITMS-91065 error for ad-hoc Alamofire: {:?}",
        rep.issues
    );
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("SnapKit")
            && i.message.contains("omits signatureType")),
        "expected ITMS-91065 error for missing signatureType on SnapKit: {:?}",
        rep.issues
    );
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("RxSwift")
            && i.message.contains("unrecognized signatureType")),
        "expected ITMS-91065 error for unknown signatureType on RxSwift: {:?}",
        rep.issues
    );
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "warning"
            && i.message.contains("Lottie")
            && i.message.contains("SelfSigned")),
        "expected ITMS-91065 warning (not error) for valid SelfSigned Lottie: {:?}",
        rep.issues
    );
    assert!(
        !rep.issues
            .iter()
            .any(|i| i.code == "ITMS-91065" && i.message.contains("Kingfisher")),
        "valid AppleDeveloperProgram Kingfisher signature must pass: {:?}",
        rep.issues
    );
}

#[test]
fn standalone_xcframework_preflight_verifies_signatures_cryptographically() {
    let td = tempfile::tempdir().unwrap();
    let xcfw = td.path().join("Alamofire.xcframework");
    let slice_fw = xcfw.join("ios-arm64/Alamofire.framework");
    fs::create_dir_all(&slice_fw).unwrap();
    write_plist(
        &xcfw.join("Info.plist"),
        &[
            ("CFBundlePackageType", "XFWK"),
            ("XCFrameworkFormatVersion", "1.0"),
        ],
    );

    // 1. Unsigned and missing PrivacyInfo.xcprivacy -> both ITMS-91065 and ITMS-91061 errors.
    let rep_unsigned = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(!rep_unsigned.ok);
    assert!(rep_unsigned
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "error"));
    assert!(rep_unsigned
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91061" && i.severity == "error"));

    // 2. Forged/garbage _CodeSignature files must fail closed with ITMS-91065 error.
    let cs = xcfw.join("_CodeSignature");
    fs::create_dir_all(&cs).unwrap();
    let mut fake_cd = vec![0u8; 64];
    let fake_len = fake_cd.len() as u32;
    fake_cd[0..4].copy_from_slice(&0xfade_0c02u32.to_be_bytes());
    fake_cd[4..8].copy_from_slice(&fake_len.to_be_bytes());
    fake_cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    fs::write(cs.join("CodeDirectory"), &fake_cd).unwrap();
    fs::write(cs.join("CodeSignature"), b"\x30\x82\x01\x00cms-blob").unwrap();
    fs::write(slice_fw.join("PrivacyInfo.xcprivacy"), VALID_PRIVACY_PLIST).unwrap();

    let rep_forged = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(
        !rep_forged.ok,
        "forged CodeDirectory + garbage CMS blob must fail verification: {:?}",
        rep_forged.issues
    );
    assert!(rep_forged
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "error"));
    assert!(!rep_forged.issues.iter().any(|i| i.code == "ITMS-91061"));

    // 3. Real ad-hoc signature -> fails ITMS-91065 error (ad-hoc with no vendor CMS).
    fs::remove_dir_all(&cs).unwrap();
    sign_single_item_pure(&xcfw, "", None, &SigningMaterial::AdHoc).unwrap();
    let rep_adhoc = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(!rep_adhoc.ok);
    assert!(rep_adhoc
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "error" && i.message.contains("ad-hoc")));

    // 4. Real self-signed CMS signature + slice PrivacyInfo.xcprivacy -> ok=true with ITMS-91065 warning.
    let vendor_mat = self_signed_vendor_material();
    sign_single_item_pure(&xcfw, "", None, &vendor_mat).unwrap();
    let rep_self_signed = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(
        rep_self_signed.ok,
        "valid self-signed vendor xcframework with manifest should pass with warning: {:?}",
        rep_self_signed.issues
    );
    assert!(
        rep_self_signed
            .issues
            .iter()
            .any(|i| i.code == "ITMS-91065" && i.severity == "warning"),
        "valid self-signed xcframework should emit ITMS-91065 warning: {:?}",
        rep_self_signed.issues
    );
    assert!(
        !rep_self_signed.issues.iter().any(|i| i.severity == "error"),
        "valid self-signed xcframework should emit no errors: {:?}",
        rep_self_signed.issues
    );

    // 5. Tampering Info.plist after real signing -> fails closed with ITMS-91065 error.
    write_plist(
        &xcfw.join("Info.plist"),
        &[
            ("CFBundlePackageType", "XFWK"),
            ("XCFrameworkFormatVersion", "1.0"),
            ("TamperedKey", "mutated"),
        ],
    );
    let rep_tampered = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(
        !rep_tampered.ok,
        "tampered signed xcframework must fail cryptographic verification: {:?}",
        rep_tampered.issues
    );
    assert!(rep_tampered
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "error"));

    // 6. macOS-only xcframework downgrades unsigned ITMS-91065 to warning even under app-store.
    let mac_xcfw = td.path().join("Kingfisher.xcframework");
    fs::create_dir_all(mac_xcfw.join("macos-arm64/Kingfisher.framework")).unwrap();
    let mut mac_lib = plist::Dictionary::new();
    mac_lib.insert(
        "SupportedPlatform".into(),
        plist::Value::String("macos".into()),
    );
    mac_lib.insert(
        "LibraryPath".into(),
        plist::Value::String("Kingfisher.framework".into()),
    );
    let mut mac_info = plist::Dictionary::new();
    mac_info.insert(
        "CFBundlePackageType".into(),
        plist::Value::String("XFWK".into()),
    );
    mac_info.insert(
        "AvailableLibraries".into(),
        plist::Value::Array(vec![plist::Value::Dictionary(mac_lib)]),
    );
    plist::Value::Dictionary(mac_info)
        .write_xml_nosync(mac_xcfw.join("Info.plist"))
        .unwrap();
    let rep_mac = preflight_artifact(&mac_xcfw, "app-store").unwrap();
    assert!(
        rep_mac.ok,
        "macOS-only xcframework should warn rather than error on ITMS-91065/91061: {:?}",
        rep_mac.issues
    );
    assert!(rep_mac
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "warning"));
}

#[test]
fn simulator_precheck_keeps_itms_90473_and_91061_as_errors_and_surfaces_itms_91065_unchecked() {
    let td = tempfile::tempdir().unwrap();
    let app = create_host_ios_app(td.path(), "2.0.0", "10", PLATFORM_IOSSIMULATOR);

    let appex = app.join("PlugIns/Share.appex");
    fs::create_dir_all(&appex).unwrap();
    write_exec(
        &appex.join("Share"),
        &minimal_macho(2, PLATFORM_IOSSIMULATOR),
    );
    write_plist(
        &appex.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.share"),
            ("CFBundleExecutable", "Share"),
            ("CFBundleShortVersionString", "2.0.0"),
            ("CFBundleVersion", "1"),
            ("MinimumOSVersion", "18.0"),
        ],
    );

    let watch_app = app.join("Watch/Companion.app");
    fs::create_dir_all(&watch_app).unwrap();
    write_plist(
        &watch_app.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.host.watchkitapp"),
            ("CFBundleExecutable", "Companion"),
            ("CFBundleShortVersionString", "2.0.0"),
            ("CFBundleVersion", "1"),
        ],
    );

    let lottie = app.join("Frameworks/Lottie.framework");
    fs::create_dir_all(&lottie).unwrap();
    write_exec(
        &lottie.join("Lottie"),
        &minimal_macho(6, PLATFORM_IOSSIMULATOR),
    );

    let rep = preflight_artifact_with_options(
        &app,
        "app-store",
        PreflightOptions {
            simulator_precheck: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!rep.ok);
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "error"
            && i.message.contains("Watch/Companion.app")),
        "Watch ITMS-90473 build mismatch should remain error under --simulator-precheck: {:?}",
        rep.issues
    );
    assert!(
        rep.issues.iter().any(|i| i.code == "ITMS-90473"
            && i.severity == "warning"
            && i.message.contains("PlugIns/Share.appex")),
        ".appex ITMS-90473 build mismatch should remain warning under --simulator-precheck: {:?}",
        rep.issues
    );
    assert!(
        rep.issues
            .iter()
            .any(|i| i.code == "ITMS-91061" && i.severity == "error"),
        "ITMS-91061 missing SDK manifest should remain error under --simulator-precheck: {:?}",
        rep.issues
    );
    assert!(
        !rep.issues.iter().any(|i| i.code == "ITMS-91065"),
        ".app simulator precheck should not emit misleading ITMS-91065 on re-signed frameworks: {:?}",
        rep.issues
    );
    assert!(
        rep.unchecked_boundaries
            .iter()
            .any(|b| b == ITMS_91065_UNCHECKED_BOUNDARY),
        "ITMS-91065 unchecked boundary should be reported on simulator .app precheck: {:?}",
        rep.unchecked_boundaries
    );
}

#[cfg(unix)]
#[test]
fn escaping_framework_info_plist_symlink_is_ignored_during_sdk_audit() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let outside_plist = td.path().join("outside-Info.plist");
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("Alamofire".into()),
    );
    dict.insert(
        "CFBundleName".into(),
        plist::Value::String("Alamofire".into()),
    );
    plist::Value::Dictionary(dict)
        .write_xml_nosync(&outside_plist)
        .unwrap();

    let app = td.path().join("Demo.app");
    let fw = app.join("Frameworks/CustomUnlisted.framework");
    fs::create_dir_all(&fw).unwrap();
    symlink(&outside_plist, fw.join("Info.plist")).unwrap();

    let issues = audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, false);
    assert!(
        issues.is_empty(),
        "escaping Info.plist symlink outside framework must not be read: {issues:?}"
    );
}

#[cfg(unix)]
#[test]
fn match_framework_sdk_info_plist_table_covers_ios_macos_versioned_and_oversized() {
    use std::os::unix::fs::symlink;

    enum Layout {
        IosFlat,
        MacosVersioned,
        IosOversized,
    }
    struct Case {
        name: &'static str,
        fw_name: &'static str,
        sdk_key: &'static str,
        sdk_val: &'static str,
        is_macos: bool,
        layout: Layout,
        expect_severity: Option<&'static str>,
        expect_canonical: Option<&'static str>,
    }

    let cases = [
        Case {
            name: "renamed-ios-flat-info-plist",
            fw_name: "RenamedNet.framework",
            sdk_key: "CFBundleExecutable",
            sdk_val: "Alamofire",
            is_macos: false,
            layout: Layout::IosFlat,
            expect_severity: Some("error"),
            expect_canonical: Some("Alamofire"),
        },
        Case {
            name: "renamed-macos-versioned-info-plist",
            fw_name: "RenamedKF.framework",
            sdk_key: "CFBundleName",
            sdk_val: "Kingfisher",
            is_macos: true,
            layout: Layout::MacosVersioned,
            expect_severity: Some("warning"),
            expect_canonical: Some("Kingfisher"),
        },
        Case {
            name: "oversized-over-4mib-info-plist",
            fw_name: "RenamedBig.framework",
            sdk_key: "CFBundleExecutable",
            sdk_val: "Alamofire",
            is_macos: false,
            layout: Layout::IosOversized,
            expect_severity: None,
            expect_canonical: None,
        },
    ];

    for case in cases {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("Demo.app");
        let fw = if case.is_macos {
            app.join("Contents/Frameworks").join(case.fw_name)
        } else {
            app.join("Frameworks").join(case.fw_name)
        };

        let mut dict = plist::Dictionary::new();
        dict.insert(
            case.sdk_key.into(),
            plist::Value::String(case.sdk_val.into()),
        );

        match case.layout {
            Layout::IosFlat => {
                fs::create_dir_all(&fw).unwrap();
                plist::Value::Dictionary(dict)
                    .write_xml_nosync(fw.join("Info.plist"))
                    .unwrap();
            }
            Layout::MacosVersioned => {
                let res_a = fw.join("Versions/A/Resources");
                fs::create_dir_all(&res_a).unwrap();
                plist::Value::Dictionary(dict)
                    .write_xml_nosync(res_a.join("Info.plist"))
                    .unwrap();
                symlink("A", fw.join("Versions/Current")).unwrap();
                symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
            }
            Layout::IosOversized => {
                fs::create_dir_all(&fw).unwrap();
                let pad = "a".repeat(4 * 1024 * 1024 + 1024);
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                     <plist version=\"1.0\"><dict><key>{}</key><string>{}</string></dict></plist>\n\
                     <!-- {pad} -->\n",
                    case.sdk_key, case.sdk_val
                );
                fs::write(fw.join("Info.plist"), xml).unwrap();
            }
        }

        let issues =
            audit_third_party_sdk_requirements(&app, ExportMethod::AppStore, case.is_macos);
        match (case.expect_severity, case.expect_canonical) {
            (Some(sev), Some(canon)) => {
                assert!(
                    issues.iter().any(|i| {
                        i.code == "ITMS-91061" && i.severity == sev && i.message.contains(canon)
                    }),
                    "case '{}': expected ITMS-91061 ({sev}) mentioning {canon}, got: {issues:?}",
                    case.name
                );
            }
            _ => {
                assert!(
                    issues.is_empty(),
                    "case '{}': expected oversized Info.plist to be ignored cleanly, got: {issues:?}",
                    case.name
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn audit_xcframework_wrapper_fifo_info_plist_fails_closed_without_hanging() {
    use std::time::Duration;

    let td = tempfile::tempdir().unwrap();
    let xcfw = td.path().join("Vendor.xcframework");
    fs::create_dir_all(&xcfw).unwrap();
    xcloom_test_support::mkfifo(&xcfw.join("Info.plist"));

    let xcfw_for_thread = xcfw.clone();
    let (issues, _passed) = xcloom_test_support::hang_guard(
        Duration::from_secs(30),
        "audit_xcframework_wrapper on FIFO Info.plist",
        move || audit_xcframework_wrapper(&xcfw_for_thread, ExportMethod::AppStore),
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code == "ITMS-90056" && i.severity == "error"),
        "FIFO Info.plist must fail closed with ITMS-90056 without hanging: {issues:?}"
    );

    // Oversized (> 4 MiB) archive `.signature` record containing an otherwise valid signed XML
    // plist must still fail closed at the bounded-read cap rather than parsing past 4 MiB.
    let archive = td.path().join("Demo.xcarchive");
    let sigs = archive.join("Signatures");
    fs::create_dir_all(&sigs).unwrap();
    let big_sig = sigs.join("Alamofire.xcframework-ios.signature");
    let pad = "x".repeat(4 * 1024 * 1024 + 1024);
    let big_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <plist version=\"1.0\"><dict>\
         <key>signed</key><true/>\
         <key>signatureType</key><string>AppleDeveloperProgram</string>\
         <key>certificates</key><array><string>Apple Development</string></array>\
         </dict></plist>\n\
         <!-- {pad} -->\n"
    );
    assert!(
        matches!(
            plist::Value::from_reader(std::io::Cursor::new(big_xml.as_bytes())),
            Ok(plist::Value::Dictionary(_))
        ),
        "fixture must parse as a valid XML plist dictionary when unbounded so removing the 4 MiB cap fails this test"
    );
    fs::write(&big_sig, &big_xml).unwrap();
    let (sig_issues, sig_passed, verified) =
        audit_xcarchive_sdk_signatures(&archive, ExportMethod::AppStore, false);
    assert!(verified);
    assert_eq!(
        sig_passed, 0,
        "oversized .signature record must not pass signature validation"
    );
    assert!(
        sig_issues.iter().any(|i| {
            i.code == "ITMS-91065"
                && i.severity == "error"
                && i.message
                    .contains("could not parse archive signature record")
        }),
        "oversized .signature record must fail closed at the 4 MiB read cap with a parse error: {sig_issues:?}"
    );
}
