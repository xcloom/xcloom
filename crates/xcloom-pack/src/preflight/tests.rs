use super::itms_rules::{
    parse_png_ihdr_dimensions, scan_bundle_for_illegal_symlinks, symlink_target_escapes_root,
};
use super::*;
use crate::zip_parallel::pack_directory_to_ipa_zip;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use xcloom_car::{compile_xcassets_multi, CompileXcassetsOptions};
use xcloom_core::macho::{PLATFORM_IOS, PLATFORM_IOSSIMULATOR};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::verify_signature_pure;
use xcloom_sign::{sign_app_tree_pure, sign_single_item_pure, SigningMaterial};
use xcloom_test_support::PlistWriteNoSyncExt;

pub(super) const fn pack_apple_ver(major: u16, minor: u8, patch: u8) -> u32 {
    ((major as u32) << 16) | ((minor as u32) << 8) | (patch as u32)
}

fn build_macho_64_with_bv(
    cputype: u32,
    filetype: u32,
    platform_id: Option<u32>,
    minos_packed: u32,
    sdk_packed: u32,
) -> Vec<u8> {
    let mut macho = vec![0u8; 0x8000];
    let has_bv = platform_id.is_some();
    let ncmds: u32 = if has_bv { 3 } else { 2 };
    let sizeofcmds: u32 = if has_bv { 168 } else { 144 };

    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&cputype.to_le_bytes());
    macho[8..12].copy_from_slice(&0u32.to_le_bytes());
    macho[12..16].copy_from_slice(&filetype.to_le_bytes());
    macho[16..20].copy_from_slice(&ncmds.to_le_bytes());
    macho[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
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

    // LC_BUILD_VERSION (cmd = 0x32, cmdsize = 24)
    if let Some(pid) = platform_id {
        macho[176..180].copy_from_slice(&0x32u32.to_le_bytes());
        macho[180..184].copy_from_slice(&24u32.to_le_bytes());
        macho[184..188].copy_from_slice(&pid.to_le_bytes());
        macho[188..192].copy_from_slice(&minos_packed.to_le_bytes());
        macho[192..196].copy_from_slice(&sdk_packed.to_le_bytes());
        macho[196..200].copy_from_slice(&0u32.to_le_bytes());
    }

    macho
}

fn build_macho_64_with_text_section(
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
    sectname: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut macho = vec![0u8; 0x8000];
    // LC_SEGMENT_64 __TEXT with 1 section_64 (72 + 80 = 152) + LC_SEGMENT_64 __LINKEDIT (72) + LC_BUILD_VERSION (24) = 248
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&cputype.to_le_bytes());
    macho[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
    macho[12..16].copy_from_slice(&filetype.to_le_bytes());
    macho[16..20].copy_from_slice(&3u32.to_le_bytes());
    macho[20..24].copy_from_slice(&248u32.to_le_bytes());
    macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // LC_SEGMENT_64 __TEXT (cmdsize = 152, nsects = 1)
    macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    macho[36..40].copy_from_slice(&152u32.to_le_bytes());
    macho[40..46].copy_from_slice(b"__TEXT");
    macho[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[80..88].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[88..92].copy_from_slice(&5u32.to_le_bytes());
    macho[92..96].copy_from_slice(&5u32.to_le_bytes());
    macho[96..100].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1

    // section_64 @ offset 104 (80 bytes)
    let s = 104usize;
    let slen = sectname.len().min(16);
    macho[s..s + slen].copy_from_slice(&sectname[..slen]);
    macho[s + 16..s + 22].copy_from_slice(b"__TEXT");
    macho[s + 32..s + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    macho[s + 40..s + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    macho[s + 48..s + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    macho[0x1000..0x1000 + payload.len()].copy_from_slice(payload);

    // LC_SEGMENT_64 __LINKEDIT @ 184 (72 bytes)
    let l = 184usize;
    macho[l..l + 4].copy_from_slice(&0x19u32.to_le_bytes());
    macho[l + 4..l + 8].copy_from_slice(&72u32.to_le_bytes());
    macho[l + 8..l + 18].copy_from_slice(b"__LINKEDIT");
    macho[l + 24..l + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    macho[l + 32..l + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[l + 40..l + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[l + 48..l + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[l + 56..l + 60].copy_from_slice(&1u32.to_le_bytes());
    macho[l + 60..l + 64].copy_from_slice(&1u32.to_le_bytes());

    // LC_BUILD_VERSION @ 256 (24 bytes)
    let bv = 256usize;
    macho[bv..bv + 4].copy_from_slice(&0x32u32.to_le_bytes());
    macho[bv + 4..bv + 8].copy_from_slice(&24u32.to_le_bytes());
    macho[bv + 8..bv + 12].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
    macho[bv + 12..bv + 16].copy_from_slice(&pack_apple_ver(18, 0, 0).to_le_bytes());
    macho[bv + 16..bv + 20].copy_from_slice(&pack_apple_ver(18, 5, 0).to_le_bytes());
    macho
}

fn build_fat_macho(slices: &[(u32, &[u8])]) -> Vec<u8> {
    build_fat_macho_with_subtypes(
        &slices
            .iter()
            .map(|&(cpu, data)| (cpu, 0u32, data))
            .collect::<Vec<_>>(),
    )
}

fn build_fat_macho_with_subtypes(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cur_off = 0x4000u32;
    let mut offsets = Vec::new();
    for &(cputype, cpusubtype, data) in slices {
        offsets.push(cur_off);
        out.extend_from_slice(&cputype.to_be_bytes());
        out.extend_from_slice(&cpusubtype.to_be_bytes());
        out.extend_from_slice(&cur_off.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes());
        cur_off = ((cur_off + data.len() as u32) + 0x3FFF) & !0x3FFF;
    }
    for (&(_, _, data), &off) in slices.iter().zip(offsets.iter()) {
        out.resize(off as usize, 0);
        out.extend_from_slice(data);
    }
    out
}

fn cached_appicon_car_bytes() -> &'static [u8] {
    static CAR: OnceLock<Vec<u8>> = OnceLock::new();
    CAR.get_or_init(|| {
        const TINY_PNG: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00,
            0x00, 0xFD, 0xD4, 0x9A, 0x73, 0x00, 0x00, 0x00, 0x10, b'I', b'D', b'A', b'T', 0x78,
            0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x44, 0x0C, 0x10, 0x0A, 0x00, 0x1F, 0xEE, 0x03,
            0xFD, 0x8B, 0x5F, 0x14, 0xD4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
            0x42, 0x60, 0x82,
        ];
        let td = tempfile::tempdir().unwrap();
        let iconset = td.path().join("Assets.xcassets/AppIcon.appiconset");
        fs::create_dir_all(&iconset).unwrap();
        fs::write(iconset.join("icon.png"), TINY_PNG).unwrap();
        fs::write(
            iconset.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"icon.png"}],"info":{"version":1,"author":"xcode"}}"#,
        )
        .unwrap();
        let out_dir = td.path().join("out");
        let compiled = compile_xcassets_multi(
            &[td.path().join("Assets.xcassets")],
            &out_dir,
            &CompileXcassetsOptions {
                platform: "ios".into(),
                minimum_deployment_target: "18.0".into(),
                app_icon_name: Some("AppIcon".into()),
            },
        )
        .unwrap();
        compiled.car_bytes
    })
}

pub(super) fn write_exec_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// Offline fixtures cannot carry an Apple certificate, so they are signed ad-hoc and device
/// preflight always reports that one `ITMS-90035`. These helpers assert it is reported and return
/// everything else, so "passes" assertions still cover every other check.
pub(super) fn issues_beyond_adhoc_fixture(rep: &PreflightReport) -> Vec<PreflightIssue> {
    let is_adhoc = |i: &PreflightIssue| {
        i.code == "ITMS-90035"
            && i.message
                .starts_with("ad-hoc signature (no signing certificate)")
    };
    assert!(
        rep.issues.iter().any(is_adhoc),
        "ad-hoc fixture must report its ad-hoc signature: {:?}",
        rep.issues
    );
    rep.issues
        .iter()
        .filter(|i| !is_adhoc(i))
        .cloned()
        .collect()
}

pub(super) fn errors_beyond_adhoc_fixture(rep: &PreflightReport) -> Vec<PreflightIssue> {
    issues_beyond_adhoc_fixture(rep)
        .into_iter()
        .filter(|i| i.severity == "error")
        .collect()
}

/// Unsigned CMS-shaped `embedded.mobileprovision` expiring in 2099; preflight reads only its
/// presence and `ExpirationDate`.
pub(super) fn write_fixture_profile(bundle: &Path) {
    fs::write(
        bundle.join("embedded.mobileprovision"),
        xcloom_test_support::cms_signed_data(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date></dict></plist>"),
    )
    .unwrap();
}

fn sign_appstore_app_dir(
    app: &Path,
    team_id: &str,
    get_task_allow: bool,
    beta_reports_active: bool,
) {
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "get-task-allow".into(),
        plist::Value::Boolean(get_task_allow),
    );
    if beta_reports_active {
        ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    }
    if !team_id.is_empty() {
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            plist::Value::String(team_id.into()),
        );
        ent.insert(
            "application-identifier".into(),
            plist::Value::String(format!("{team_id}.com.example.valid")),
        );
    }
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.to_path_buf(), ent);
    sign_app_tree_pure(app, team_id, &ent_map, &SigningMaterial::AdHoc).unwrap();
}

fn cached_signed_valid_appstore_app() -> &'static [(PathBuf, Vec<u8>, u32)] {
    static TEMPLATE: OnceLock<Vec<(PathBuf, Vec<u8>, u32)>> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        fn collect(base: &Path, cur: &Path, out: &mut Vec<(PathBuf, Vec<u8>, u32)>) {
            for ent in fs::read_dir(cur).unwrap() {
                let ent = ent.unwrap();
                let p = ent.path();
                let meta = fs::symlink_metadata(&p).unwrap();
                if meta.is_dir() {
                    collect(base, &p, out);
                } else {
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        meta.permissions().mode() & 0o777
                    };
                    #[cfg(not(unix))]
                    let mode = 0o644;
                    out.push((
                        p.strip_prefix(base).unwrap().to_path_buf(),
                        fs::read(&p).unwrap(),
                        mode,
                    ));
                }
            }
        }
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("ValidApp.app");
        fs::create_dir_all(&app).unwrap();

        let macho = build_macho_64_with_bv(
            0x0100_000C,
            2,
            Some(PLATFORM_IOS),
            pack_apple_ver(18, 0, 0),
            pack_apple_ver(18, 5, 0),
        );
        write_exec_file(&app.join("ValidApp"), &macho);
        fs::write(app.join("Assets.car"), cached_appicon_car_bytes()).unwrap();
        fs::write(
            app.join("PrivacyInfo.xcprivacy"),
            r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>NSPrivacyTracking</key><false/></dict></plist>"#,
        )
        .unwrap();

        let mut pl = plist::Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.example.valid".into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("ValidApp".into()),
        );
        pl.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.2.0".into()),
        );
        pl.insert("CFBundleVersion".into(), plist::Value::String("42".into()));
        pl.insert(
            "MinimumOSVersion".into(),
            plist::Value::String("18.0".into()),
        );
        pl.insert("DTXcode".into(), plist::Value::String("1640".into()));
        pl.insert("DTXcodeBuild".into(), plist::Value::String("16F6".into()));
        pl.insert(
            "DTSDKName".into(),
            plist::Value::String("iphoneos18.5".into()),
        );
        pl.insert("DTSDKBuild".into(), plist::Value::String("22F76".into()));
        pl.insert(
            "DTPlatformBuild".into(),
            plist::Value::String("22F76".into()),
        );
        pl.insert(
            "DTPlatformVersion".into(),
            plist::Value::String("18.5".into()),
        );
        plist::Value::Dictionary(pl)
            .write_xml_nosync(app.join("Info.plist"))
            .unwrap();

        write_fixture_profile(&app);
        sign_appstore_app_dir(&app, "TEAM123456", false, true);
        let mut files = Vec::new();
        collect(&app, &app, &mut files);
        files
    })
}

pub(crate) fn make_valid_appstore_app(parent: &Path, name: &str) -> PathBuf {
    let app = parent.join(format!("{name}.app"));
    fs::create_dir_all(&app).unwrap();
    for (rel, bytes, mode) in cached_signed_valid_appstore_app() {
        let dst = app.join(rel);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&dst, bytes).unwrap();
        #[cfg(unix)]
        if (*mode & 0o111) != 0 {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(*mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
    app
}

fn assert_preflight_has_code(rep: &PreflightReport, expected_code: &str) {
    assert!(
        !rep.ok,
        "expected preflight failure for {expected_code}, got PASS"
    );
    assert!(
        rep.issues
            .iter()
            .any(|i| i.code == expected_code && i.severity == "error"),
        "expected error {expected_code}, got issues: {:?}",
        rep.issues
    );
}

#[test]
fn preflight_itms_90022_missing_icons_and_assets_car_fails_app_store() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Iconless.app");
    fs::create_dir_all(&app).unwrap();
    let macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("Iconless"), &macho);

    let mut pl = plist::Dictionary::new();
    pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.iconless".into()),
    );
    pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("Iconless".into()),
    );
    pl.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0".into()),
    );
    pl.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
    pl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    let mut icons = plist::Dictionary::new();
    icons.insert(
        "CFBundlePrimaryIcon".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    pl.insert("CFBundleIcons".into(), plist::Value::Dictionary(icons));
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();

    let mut ent = plist::Dictionary::new();
    ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    sign_single_item_pure(&app, "TEAM123456", Some(ent), &SigningMaterial::AdHoc).unwrap();

    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(!rep.ok);
    assert_preflight_has_code(&rep, "ITMS-90022");
}

#[test]
fn preflight_valid_appstore_bundle_passes_zero_issues() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "CleanApp");
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep).is_empty(),
        "expected valid app-store bundle to pass: {:?}",
        rep.issues
    );
    assert!(
        issues_beyond_adhoc_fixture(&rep).is_empty(),
        "unexpected warnings/errors: {:?}",
        rep.issues
    );
    assert!(rep.checks_passed >= 10);
}

#[test]
fn preflight_itms_90056_missing_root_info_plist() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("NoPlist.app");
    fs::create_dir_all(&app).unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90056");
}

#[test]
fn preflight_itms_90057_invalid_or_unexpanded_bundle_id() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "BadBid");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("$(PRODUCT_BUNDLE_IDENTIFIER)".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90057");
}

#[test]
fn preflight_itms_90059_invalid_or_missing_versions() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "BadVer");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.insert(
        "CFBundleVersion".into(),
        plist::Value::String("1.0-alpha".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90059");
}

#[test]
fn preflight_itms_90086_missing_executable_binary() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "MissingBin");
    fs::remove_file(app.join("ValidApp")).unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90086");
}

#[cfg(unix)]
#[test]
fn preflight_itms_90086_missing_unix_executable_permission() {
    use std::os::unix::fs::PermissionsExt;
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "NoExecPerm");
    fs::set_permissions(app.join("ValidApp"), fs::Permissions::from_mode(0o644)).unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90086");
}

#[test]
fn preflight_itms_90086_x86_64_only_binary_lacks_arm64() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "IntelOnly");
    let x86 = build_macho_64_with_bv(
        0x0100_0007,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &x86);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90086");
}

#[test]
fn preflight_itms_90087_fat_ios_binary_with_x86_64_sim_slice() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "FatSim");
    let arm = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let x86 = build_macho_64_with_bv(
        0x0100_0007,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let fat = build_fat_macho(&[(0x0100_000C, &arm), (0x0100_0007, &x86)]);
    write_exec_file(&app.join("ValidApp"), &fat);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90087");
}

#[test]
fn preflight_itms_90035_tampered_signature_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "Tampered");
    fs::write(
        app.join("PrivacyInfo.xcprivacy"),
        b"corrupted-after-signing",
    )
    .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90035");
}

#[test]
fn preflight_itms_90046_get_task_allow_true_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "DebugEnt");
    sign_appstore_app_dir(&app, "TEAM123456", true, true);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90046");
    assert_preflight_has_code(&rep, "XCLOOM-252-ENT");
}

#[test]
fn preflight_itms_90047_missing_beta_reports_active_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "NoBetaEnt");
    sign_appstore_app_dir(&app, "TEAM123456", false, false);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90047");
}

#[test]
fn preflight_itms_90713_corrupt_assets_car_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "CorruptCar");
    fs::write(app.join("Assets.car"), b"NOT_A_VALID_BOMSTORE_HEADER").unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90713");
}

#[test]
fn preflight_itms_90023_undersized_or_corrupt_loose_icon_png_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "TinyIcon");
    fs::remove_file(app.join("Assets.car")).unwrap();
    let mut tiny_ihdr = Vec::new();
    tiny_ihdr.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    tiny_ihdr.extend_from_slice(&13u32.to_be_bytes());
    tiny_ihdr.extend_from_slice(b"IHDR");
    tiny_ihdr.extend_from_slice(&60u32.to_be_bytes());
    tiny_ihdr.extend_from_slice(&60u32.to_be_bytes());
    tiny_ihdr.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    fs::write(app.join("AppIcon60x60@2x.png"), &tiny_ihdr).unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90023");
}

#[test]
fn preflight_itms_90111_missing_dtxcode_metadata_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "NoDtXcode");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.remove("DTXcode");
    pl.remove("DTXcodeBuild");
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90111");
}

#[test]
fn preflight_itms_90111_beta_xcode_build_seed_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "BetaXcode");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.insert(
        "DTXcodeBuild".into(),
        plist::Value::String("17A5241e".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90111");
}

#[test]
fn preflight_itms_90725_missing_dtsdk_metadata_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "NoDtSdk");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.remove("DTSDKName");
    pl.remove("DTSDKBuild");
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90725");
}

#[test]
fn preflight_itms_90208_info_plist_minos_mismatches_lc_build_version() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "MinOsMismatch");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("17.0".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90208");
}

#[test]
fn preflight_itms_90208_simulator_platform_in_lc_build_version_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SimPlatBin");
    let sim_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &sim_macho);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90208");
}

#[test]
fn preflight_itms_90208_framework_or_appex_minos_exceeds_host() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "ExtMinOs");
    let fw_dir = app.join("Frameworks/NewerKit.framework");
    fs::create_dir_all(&fw_dir).unwrap();
    let fw_macho = build_macho_64_with_bv(
        0x0100_000C,
        6,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 4, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&fw_dir.join("NewerKit"), &fw_macho);
    let mut fw_pl = plist::Dictionary::new();
    fw_pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.newerkit".into()),
    );
    fw_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("NewerKit".into()),
    );
    plist::Value::Dictionary(fw_pl)
        .write_xml_nosync(fw_dir.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90208");
}

#[test]
fn preflight_itms_90171_static_archive_in_frameworks_severity_by_method_and_fat_ar_no_252_false_positive(
) {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "StaticFw");
    let fw_dir = app.join("Frameworks/StaticLib.framework");
    fs::create_dir_all(&fw_dir).unwrap();
    let thin_ar =
        b"!<arch>\n/               0           0     0     0       4         `\n\x00\x00\x00\x00";
    // Universal FAT archive wrapping two valid BSD `ar` slices (`0xCAFEBABE` -> `!<arch>\n`)
    let fat_ar = build_fat_macho(&[(0x0100_000C, thin_ar), (0x0100_0007, thin_ar)]);
    fs::write(fw_dir.join("StaticLib"), &fat_ar).unwrap();
    let mut fw_pl = plist::Dictionary::new();
    fw_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("StaticLib".into()),
    );
    plist::Value::Dictionary(fw_pl)
        .write_xml_nosync(fw_dir.join("Info.plist"))
        .unwrap();

    // App Store: ITMS-90171 must be an `error`, and FAT `ar` must NOT trigger `XCLOOM-252-MACHO`.
    let rep_as = preflight_artifact(&app, "app-store").unwrap();
    let iss_as = rep_as
        .issues
        .iter()
        .find(|i| i.code == "ITMS-90171")
        .expect("app-store preflight must emit ITMS-90171 for static archive framework");
    assert_eq!(iss_as.severity, "error");
    assert!(
        iss_as.message.contains("Invalid Bundle Structure"),
        "unexpected message: {}",
        iss_as.message
    );
    assert!(
        !rep_as.issues.iter().any(|i| i.code == "XCLOOM-252-MACHO"),
        "universal FAT ar archive must not trigger false XCLOOM-252-MACHO: {:?}",
        rep_as.issues
    );

    // Non-App-Store methods (development / ad-hoc / enterprise): ITMS-90171 downgraded to `warning`.
    for method in ["development", "ad-hoc", "enterprise"] {
        let rep = preflight_artifact(&app, method).unwrap();
        let iss = rep
            .issues
            .iter()
            .find(|i| i.code == "ITMS-90171")
            .unwrap_or_else(|| panic!("{method} preflight must emit ITMS-90171"));
        assert_eq!(
            iss.severity, "warning",
            "{method} static framework ITMS-90171 must be warning, got {}",
            iss.severity
        );
        assert!(
            iss.message.contains("dyld does not load static archives")
                && iss.message.contains("unverified"),
            "unexpected message: {}",
            iss.message
        );
        assert!(
            !rep.issues.iter().any(|i| i.code == "XCLOOM-252-MACHO"),
            "{method}: FAT ar archive must not trigger false XCLOOM-252-MACHO"
        );
    }

    // Mixed FAT file (valid Mach-O slice + `!<arch>\n` slice) is NOT a pure static archive and
    // MUST still fail closed in the 2.5.2 Mach-O scanner!
    let mixed_app = make_valid_appstore_app(td.path(), "MixedFat");
    let real_macho = build_macho_64_with_bv(
        0x0100_000C,
        6,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let mixed_fat = build_fat_macho(&[(0x0100_000C, &real_macho), (0x0100_0007, thin_ar)]);
    fs::write(mixed_app.join("MixedBinary"), &mixed_fat).unwrap();
    let err_mixed = enforce_appstore_252_hard_gate(&mixed_app).unwrap_err();
    assert!(
        err_mixed.to_string().contains("XCLOOM-252-MACHO"),
        "mixed Mach-O/ar FAT file must still fail closed with XCLOOM-252-MACHO, got: {err_mixed:#}"
    );
}

#[test]
fn preflight_itms_90205_leftover_headers_and_modules_in_frameworks_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "DirtyFw");
    let fw_dir = app.join("Frameworks/FeatureKit.framework");
    fs::create_dir_all(fw_dir.join("Headers")).unwrap();
    fs::create_dir_all(fw_dir.join("Modules")).unwrap();
    fs::write(fw_dir.join("Headers/FeatureKit.h"), "// header\n").unwrap();
    let fw_macho = build_macho_64_with_bv(
        0x0100_000C,
        6,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&fw_dir.join("FeatureKit"), &fw_macho);
    let mut fw_pl = plist::Dictionary::new();
    fw_pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.featurekit".into()),
    );
    fw_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("FeatureKit".into()),
    );
    plist::Value::Dictionary(fw_pl)
        .write_xml_nosync(fw_dir.join("Info.plist"))
        .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90205");
}

#[cfg(feature = "oracle-tests")]
#[test]
fn preflight_itms_90347_appex_bundle_id_prefix_and_team_mismatch() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "BadAppex");
    let appex = app.join("PlugIns/ShareExt.appex");
    fs::create_dir_all(&appex).unwrap();
    let ext_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&appex.join("ShareExt"), &ext_macho);
    let mut epl = plist::Dictionary::new();
    epl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.other.shareext".into()),
    );
    epl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("ShareExt".into()),
    );
    epl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    plist::Value::Dictionary(epl)
        .write_xml_nosync(appex.join("Info.plist"))
        .unwrap();
    sign_appstore_app_dir(&app, "TEAM123456", false, true);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90347");
}

#[test]
fn preflight_itms_90165_expired_mobileprovision_rejected() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "ExpiredProv");
    let expired_cms = xcloom_test_support::cms_signed_data(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
<plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2020-01-01T00:00:00Z</date></dict></plist>");
    fs::write(app.join("embedded.mobileprovision"), expired_cms).unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90165");
}

#[test]
fn preflight_zip_traversal_member_rejected_in_ipa() {
    let td = tempfile::tempdir().unwrap();
    let evil_ipa = td.path().join("evil.ipa");
    let fname = b"../escape.txt";
    let data = b"pwn";
    let mut zip_bytes = Vec::new();
    zip_bytes.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(fname);
    zip_bytes.extend_from_slice(data);
    let cd_off = zip_bytes.len() as u32;
    zip_bytes.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(fname);
    let cd_len = (zip_bytes.len() as u32) - cd_off;
    zip_bytes.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_len.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_off.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    fs::write(&evil_ipa, &zip_bytes).unwrap();

    let err = preflight_artifact(&evil_ipa, "app-store").unwrap_err();
    assert!(err.to_string().contains("unsafe member path"));
}

#[test]
fn preflight_itms_90111_xcode_16_2_gm_16c5032a_passes_while_5xxx_seeds_fail() {
    let td = tempfile::tempdir().unwrap();
    let gm_app = make_valid_appstore_app(td.path(), "Gm162");
    let (mut pl, _) = read_plist_preserving_format(&gm_app.join("Info.plist")).unwrap();
    pl.insert("DTXcode".into(), plist::Value::String("1620".into()));
    pl.insert(
        "DTXcodeBuild".into(),
        plist::Value::String("16C5032a".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(gm_app.join("Info.plist"))
        .unwrap();
    sign_appstore_app_dir(&gm_app, "TEAM123456", false, true);
    let rep = preflight_artifact(&gm_app, "app-store").unwrap();
    assert!(
        issues_beyond_adhoc_fixture(&rep).is_empty(),
        "got: {:?}",
        rep.issues
    );

    for seed_build in ["27A5100", "22ES5012a"] {
        let seed_app = make_valid_appstore_app(td.path(), &format!("Seed_{seed_build}"));
        let (mut spl, _) = read_plist_preserving_format(&seed_app.join("Info.plist")).unwrap();
        spl.insert(
            "DTXcodeBuild".into(),
            plist::Value::String(seed_build.into()),
        );
        plist::Value::Dictionary(spl)
            .write_xml_nosync(seed_app.join("Info.plist"))
            .unwrap();
        let srep = preflight_artifact(&seed_app, "app-store").unwrap();
        assert_preflight_has_code(&srep, "ITMS-90111");
    }
}

#[cfg(unix)]
#[test]
fn preflight_rejects_cfbundleexecutable_traversal_and_directory_symlinks() {
    let td = tempfile::tempdir().unwrap();

    let app_trav = make_valid_appstore_app(td.path(), "ExecTrav");
    let (mut pl, _) = read_plist_preserving_format(&app_trav.join("Info.plist")).unwrap();
    pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("../Outside".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app_trav.join("Info.plist"))
        .unwrap();
    let rep_trav = preflight_artifact(&app_trav, "development").unwrap();
    assert_preflight_has_code(&rep_trav, "ITMS-90086");

    let app_sym = make_valid_appstore_app(td.path(), "DirSym");
    fs::create_dir_all(app_sym.join("RealSub")).unwrap();
    std::os::unix::fs::symlink("RealSub", app_sym.join("SymSub")).unwrap();
    let rep_sym = preflight_artifact(&app_sym, "development").unwrap();
    assert_preflight_has_code(&rep_sym, "ITMS-90035");
}

#[test]
fn preflight_fat_multi_slice_catches_second_slice_minos_mismatch_and_mh_object() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "MultiSlice");
    let arm64_ok = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let mut arm64e_bad = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(19, 0, 0),
        pack_apple_ver(19, 0, 0),
    );
    arm64e_bad[8..12].copy_from_slice(&2u32.to_le_bytes());

    let fat = build_fat_macho_with_subtypes(&[
        (0x0100_000C, 0, &arm64_ok),
        (0x0100_000C, 2, &arm64e_bad),
    ]);
    write_exec_file(&app.join("ValidApp"), &fat);

    let dylib_ok = build_macho_64_with_bv(
        0x0100_000C,
        6,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let mh_obj = build_macho_64_with_bv(
        0x0100_0007,
        1,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let fat_fw = build_fat_macho(&[(0x0100_000C, &dylib_ok), (0x0100_0007, &mh_obj)]);
    let fw_dir = app.join("Frameworks/SneakyObj.framework");
    fs::create_dir_all(&fw_dir).unwrap();
    write_exec_file(&fw_dir.join("SneakyObj"), &fat_fw);
    let mut fw_pl = plist::Dictionary::new();
    fw_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("SneakyObj".into()),
    );
    plist::Value::Dictionary(fw_pl)
        .write_xml_nosync(fw_dir.join("Info.plist"))
        .unwrap();

    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&rep, "ITMS-90208");
    assert_preflight_has_code(&rep, "ITMS-90171");
}

#[test]
fn appstore_252_fails_closed_on_malformed_macho_fat_plist_and_corrupt_entitlements() {
    let td = tempfile::tempdir().unwrap();

    // 1. Truncated thin Mach-O -> fail closed (`XCLOOM-252-MACHO`)
    let app_trunc = make_valid_appstore_app(td.path(), "TruncMacho");
    fs::write(
        app_trunc.join("SneakyTrunc"),
        [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0xAA, 0xBB],
    )
    .unwrap();
    let err1 = enforce_appstore_252_hard_gate(&app_trunc).unwrap_err();
    assert!(
        err1.to_string().contains("XCLOOM-252-MACHO"),
        "got: {err1:#}"
    );

    // 2. 2-slice `0xCAFEBABE` FAT with dirty Slice 0 + out-of-bounds Slice 1 -> fail closed (`XCLOOM-252-MACHO`)
    let app_bad_fat = make_valid_appstore_app(td.path(), "BadFat");
    let dirty_slice =
        build_macho_64_with_text_section(0x0100_000C, 0, 6, b"__cstring", b"XCLoomHotAgent\0");
    let mut corrupt_fat = Vec::new();
    corrupt_fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    corrupt_fat.extend_from_slice(&2u32.to_be_bytes());
    // Slice 0 valid
    corrupt_fat.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
    corrupt_fat.extend_from_slice(&0u32.to_be_bytes());
    corrupt_fat.extend_from_slice(&0x1000u32.to_be_bytes());
    corrupt_fat.extend_from_slice(&(dirty_slice.len() as u32).to_be_bytes());
    corrupt_fat.extend_from_slice(&14u32.to_be_bytes());
    // Slice 1 out-of-bounds offset 0x9999_0000 -> previously failed open!
    corrupt_fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    corrupt_fat.extend_from_slice(&0u32.to_be_bytes());
    corrupt_fat.extend_from_slice(&0x9999_0000u32.to_be_bytes());
    corrupt_fat.extend_from_slice(&0x8000u32.to_be_bytes());
    corrupt_fat.extend_from_slice(&14u32.to_be_bytes());
    corrupt_fat.resize(0x1000, 0);
    corrupt_fat.extend_from_slice(&dirty_slice);
    fs::write(app_bad_fat.join("SmuggledFat"), &corrupt_fat).unwrap();
    let err2 = enforce_appstore_252_hard_gate(&app_bad_fat).unwrap_err();
    assert!(
        err2.to_string().contains("XCLOOM-252-MACHO"),
        "got: {err2:#}"
    );

    // 3. Malformed nested Info.plist / .xcent -> fail closed (`XCLOOM-252-PLIST` / `XCLOOM-252-ENT`)
    let app_bad_plist = make_valid_appstore_app(td.path(), "BadPlist");
    fs::write(app_bad_plist.join("ExtraConfig.plist"), b"<<<NOT-VALID-XML").unwrap();
    fs::write(
        app_bad_plist.join("archived-expanded-entitlements.xcent"),
        b"<<<CORRUPT-XCENT",
    )
    .unwrap();
    let issues3 = collect_appstore_252_issues(&app_bad_plist, &app_bad_plist).unwrap();
    let codes3: BTreeSet<&str> = issues3.iter().map(|i| i.code.as_str()).collect();
    assert!(codes3.contains("XCLOOM-252-PLIST"), "got: {issues3:?}");
    assert!(codes3.contains("XCLOOM-252-ENT"), "got: {issues3:?}");

    // 4. Corrupt `0xfade7171` embedded entitlements inside signed Mach-O -> fail closed (`XCLOOM-252-ENT`)
    let app_corrupt_ent = make_valid_appstore_app(td.path(), "CorruptEntBlob");
    let mut bin_bytes = fs::read(app_corrupt_ent.join("ValidApp")).unwrap();
    let ent_magic = 0xFADE_7171u32.to_be_bytes();
    let pos = bin_bytes
        .windows(4)
        .position(|w| w == ent_magic)
        .expect("signed binary contains 0xfade7171 entitlements slot");
    bin_bytes[pos + 8..pos + 24].copy_from_slice(b"<<<BROKEN-PLIST!");
    write_exec_file(&app_corrupt_ent.join("ValidApp"), &bin_bytes);
    let err4 = enforce_appstore_252_hard_gate(&app_corrupt_ent).unwrap_err();
    assert!(err4.to_string().contains("XCLOOM-252-ENT"), "got: {err4:#}");

    // 4b. Split-brain / corrupt `0xfade7172` ASN.1 DER entitlements (`CSSLOT_DER_ENTITLEMENTS`) with clean `0xfade7171` XML
    //     and recomputed CodeDirectory slot -7 SHA-256 -> BOTH `enforce_appstore_252_hard_gate` & `enforce_appstore_preflight` fail closed!
    {
        use sha2::{Digest, Sha256};
        use xcloom_sign::der_cms::encode_entitlements_der;

        let rewrite_der_slot_and_cd_hash = |bin: &mut [u8], new_der_body: &[u8]| {
            let der_magic = 0xFADE_7172u32.to_be_bytes();
            let der_pos = bin
                .windows(4)
                .position(|w| w == der_magic)
                .expect("signed binary contains 0xfade7172 DER slot");
            let old_slen =
                u32::from_be_bytes(bin[der_pos + 4..der_pos + 8].try_into().unwrap()) as usize;
            assert!(
                8 + new_der_body.len() <= old_slen,
                "replacement DER body ({}) must fit inside reserved slot ({})",
                8 + new_der_body.len(),
                old_slen
            );
            let old_blob_hash: [u8; 32] = Sha256::digest(&bin[der_pos..der_pos + old_slen]).into();
            let new_slen = 8 + new_der_body.len();
            bin[der_pos + 4..der_pos + 8].copy_from_slice(&(new_slen as u32).to_be_bytes());
            bin[der_pos + 8..der_pos + new_slen].copy_from_slice(new_der_body);
            for b in &mut bin[der_pos + new_slen..der_pos + old_slen] {
                *b = 0;
            }
            let new_blob_hash: [u8; 32] = Sha256::digest(&bin[der_pos..der_pos + new_slen]).into();
            let hash_pos = bin
                .windows(32)
                .position(|w| w == old_blob_hash)
                .expect("CodeDirectory slot -7 SHA-256 present");
            bin[hash_pos..hash_pos + 32].copy_from_slice(&new_blob_hash);
        };

        // Start with generous XML+DER slot space so mutated DER payloads fit cleanly in-place
        let app_der_gta = make_valid_appstore_app(td.path(), "SplitDerGta");
        let mut pad_ent = plist::Dictionary::new();
        pad_ent.insert(
            "application-identifier".into(),
            plist::Value::String("TEAM123456.com.example.valid".into()),
        );
        pad_ent.insert(
            "com.example.der-padding".into(),
            plist::Value::String("SplitDerGta.padding.space.for.der.test".into()),
        );
        pad_ent.insert(
            "com.apple.developer.team-identifier".into(),
            plist::Value::String("TEAM123456".into()),
        );
        pad_ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
        let mut ent_map = std::collections::BTreeMap::new();
        ent_map.insert(app_der_gta.clone(), pad_ent);
        sign_app_tree_pure(
            &app_der_gta,
            "TEAM123456",
            &ent_map,
            &SigningMaterial::AdHoc,
        )
        .unwrap();
        enforce_appstore_252_hard_gate(&app_der_gta).expect("baseline app passes the 2.5.2 gate");
        let baseline = preflight_artifact(&app_der_gta, "app-store").unwrap();
        assert!(
            errors_beyond_adhoc_fixture(&baseline).is_empty(),
            "baseline app passes preflight: {:?}",
            baseline.issues
        );

        let base_bin = fs::read(app_der_gta.join("ValidApp")).unwrap();

        // Case A: DER slot carries `get-task-allow = true` while XML slot has no `get-task-allow`
        let mut evil_der_dict = plist::Dictionary::new();
        evil_der_dict.insert("beta-reports-active".into(), plist::Value::Boolean(true));
        evil_der_dict.insert("get-task-allow".into(), plist::Value::Boolean(true));
        let evil_der = encode_entitlements_der(&evil_der_dict);
        let mut bin_gta = base_bin.clone();
        rewrite_der_slot_and_cd_hash(&mut bin_gta, &evil_der);
        write_exec_file(&app_der_gta.join("ValidApp"), &bin_gta);
        assert!(verify_signature_pure(&app_der_gta).unwrap().valid);
        assert!(enforce_appstore_252_hard_gate(&app_der_gta).is_err());
        assert!(enforce_appstore_preflight(&app_der_gta).is_err());

        // Case B: DER slot carries forbidden `XCLoomTunnelURL` while XML slot is clean
        let mut tunnel_der_dict = plist::Dictionary::new();
        tunnel_der_dict.insert("beta-reports-active".into(), plist::Value::Boolean(true));
        tunnel_der_dict.insert(
            "XCLoomTunnelURL".into(),
            plist::Value::String("https://edge.example.com".into()),
        );
        let tunnel_der = encode_entitlements_der(&tunnel_der_dict);
        let mut bin_tun = base_bin.clone();
        rewrite_der_slot_and_cd_hash(&mut bin_tun, &tunnel_der);
        write_exec_file(&app_der_gta.join("ValidApp"), &bin_tun);
        assert!(verify_signature_pure(&app_der_gta).unwrap().valid);
        assert!(enforce_appstore_252_hard_gate(&app_der_gta).is_err());
        assert!(enforce_appstore_preflight(&app_der_gta).is_err());

        // Case C: Malformed ASN.1 bytes inside `0xfade7172` with valid CodeDirectory SHA-256
        let mut bin_bad_der = base_bin;
        rewrite_der_slot_and_cd_hash(&mut bin_bad_der, &[0x70, 0x08, 0x02, 0x01, 0x01, 0xff]);
        write_exec_file(&app_der_gta.join("ValidApp"), &bin_bad_der);
        assert!(verify_signature_pure(&app_der_gta).unwrap().valid);
        assert!(enforce_appstore_252_hard_gate(&app_der_gta).is_err());
        assert!(enforce_appstore_preflight(&app_der_gta).is_err());
    }

    // 5. Genuine Java `.class` resource (`0xCAFEBABE`, Java 17 major=61, cp_count=2, UTF8 tag=1) passes cleanly!
    let app_java = make_valid_appstore_app(td.path(), "JavaRes");
    let java_class = [
        0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 61, 0x00, 0x02, 0x01, 0x00, 0x02, b'O', b'K',
    ];
    fs::write(app_java.join("Sample.class"), java_class).unwrap();
    enforce_appstore_252_hard_gate(&app_java)
        .expect("genuine Java .class resource must not trigger false-positive 2.5.2 error");
}

#[test]
fn appstore_252_bfs_catches_zzzz_nested_binary_and_fails_closed_on_depth_and_visited_caps() {
    let td = tempfile::tempdir().unwrap();

    // 1. Wide/deep `AAAA/` sibling tree + `ZZZZ/Nested/Sub/SneakyTunnelBin` -> caught via BFS!
    let app_bfs = make_valid_appstore_app(td.path(), "BfsScan");
    for i in 0..40 {
        let sub = app_bfs.join(format!("AAAA/branch_{i:02}/leaf"));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("asset.txt"), b"benign").unwrap();
    }
    let zzzz_dir = app_bfs.join("ZZZZ/Nested/Sub");
    fs::create_dir_all(&zzzz_dir).unwrap();
    let sneaky_bin = build_macho_64_with_text_section(
        0x0100_000C,
        0,
        6,
        b"__swift5_replace",
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    );
    fs::write(zzzz_dir.join("SneakyPatch"), &sneaky_bin).unwrap();
    let err_bfs = enforce_appstore_252_hard_gate(&app_bfs).unwrap_err();
    assert!(
        err_bfs.to_string().contains("XCLOOM-252-SYM")
            && err_bfs.to_string().contains("ZZZZ/Nested/Sub/SneakyPatch"),
        "expected BFS to catch ZZZZ nested binary, got: {err_bfs:#}"
    );

    // 2. Exceeding `visited` cap fails CLOSED (`XCLOOM-252-LIMIT`), never silently skipping!
    let issues_vis = collect_appstore_252_issues_with_limits(&app_bfs, &app_bfs, 24, 25).unwrap();
    assert!(
        issues_vis.iter().any(|i| i.code == "XCLOOM-252-LIMIT"),
        "expected XCLOOM-252-LIMIT on visited cap breach, got: {issues_vis:?}"
    );

    // 3. Exceeding `depth > 24` fails CLOSED (`XCLOOM-252-LIMIT`) on `enforce_appstore_252_hard_gate`!
    let app_deep = make_valid_appstore_app(td.path(), "TooDeep");
    let mut deep_cur = app_deep.clone();
    for d in 0..26 {
        deep_cur = deep_cur.join(format!("d{d}"));
    }
    fs::create_dir_all(&deep_cur).unwrap();
    let err_deep = enforce_appstore_252_hard_gate(&app_deep).unwrap_err();
    assert!(
        err_deep.to_string().contains("XCLOOM-252-LIMIT"),
        "expected XCLOOM-252-LIMIT on depth > 24, got: {err_deep:#}"
    );
}

#[test]
fn appstore_252_scans_all_apps_in_multi_app_payload_and_xcarchive_dsyms() {
    let td = tempfile::tempdir().unwrap();

    // 1. Multi-app `.ipa` where `Payload/AlphaClean.app` is clean and `Payload/ZuluDirty.app` is tainted
    let ipa_stage = td.path().join("multi_stage");
    let payload_dir = ipa_stage.join("Payload");
    fs::create_dir_all(&payload_dir).unwrap();
    let _clean = make_valid_appstore_app(&payload_dir, "AlphaClean");
    let dirty = make_valid_appstore_app(&payload_dir, "ZuluDirty");
    let (mut dpl, _) = read_plist_preserving_format(&dirty.join("Info.plist")).unwrap();
    dpl.insert(
        "XCLoomTunnelEndpoint".into(),
        plist::Value::String("https://relay.example.com".into()),
    );
    plist::Value::Dictionary(dpl)
        .write_xml_nosync(dirty.join("Info.plist"))
        .unwrap();

    let multi_ipa = td.path().join("MultiApp.ipa");
    pack_directory_to_ipa_zip(&ipa_stage, &["Payload"], &multi_ipa).unwrap();

    let err_multi = enforce_appstore_252_hard_gate(&multi_ipa).unwrap_err();
    assert!(
        err_multi.to_string().contains("ZuluDirty.app")
            && err_multi.to_string().contains("XCLOOM-252-PLIST"),
        "got: {err_multi:#}"
    );
    let rep_multi = preflight_artifact(&multi_ipa, "app-store").unwrap();
    assert_preflight_has_code(&rep_multi, "XCLOOM-252-PLIST");

    // 2. `.xcarchive` with clean `Products/Applications/AlphaClean.app` + tainted `dSYMs/AlphaClean.app.dSYM`
    let arch = td.path().join("TaintedDsym.xcarchive");
    let arch_apps = arch.join("Products/Applications");
    fs::create_dir_all(&arch_apps).unwrap();
    let _arch_clean = make_valid_appstore_app(&arch_apps, "AlphaClean");
    let dwarf_dir = arch.join("dSYMs/AlphaClean.app.dSYM/Contents/Resources/DWARF");
    fs::create_dir_all(&dwarf_dir).unwrap();
    let tainted_dwarf = build_macho_64_with_text_section(
        0x0100_000C,
        0,
        0x0A, // MH_DSYM
        b"__cstring",
        b"XCLoomEdgeTunnelClient\0",
    );
    fs::write(dwarf_dir.join("AlphaClean"), &tainted_dwarf).unwrap();

    let err_arch = enforce_appstore_252_hard_gate(&arch).unwrap_err();
    assert!(
        err_arch.to_string().contains("XCLOOM-252-SYM")
            && err_arch.to_string().contains("dSYMs/AlphaClean.app.dSYM"),
        "got: {err_arch:#}"
    );
    let err_dsym_only = enforce_archive_dsyms_252_hard_gate(&arch).unwrap_err();
    assert!(err_dsym_only.to_string().contains("XCLOOM-252-SYM"));
}

#[test]
fn appstore_252_multi_slice_fat_catches_clean_slice0_and_dirty_slice1_markers_and_entitlements() {
    let td = tempfile::tempdir().unwrap();

    // Case A: Slice 0 (`arm64`) clean + Slice 1 (`arm64e`) contains `xcloom-e2ee-v1` marker
    let app_sym = make_valid_appstore_app(td.path(), "Slice1Marker");
    let slice0_clean = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let slice1_dirty = build_macho_64_with_text_section(
        0x0100_000C,
        2, // arm64e
        2,
        b"__cstring",
        b"xcloom-e2ee-v1\0",
    );
    let fat_marker = build_fat_macho_with_subtypes(&[
        (0x0100_000C, 0, &slice0_clean),
        (0x0100_000C, 2, &slice1_dirty),
    ]);
    write_exec_file(&app_sym.join("ValidApp"), &fat_marker);

    let err_sym = enforce_appstore_252_hard_gate(&app_sym).unwrap_err();
    assert!(
        err_sym.to_string().contains("XCLOOM-252-SYM"),
        "expected Slice 1 2.5.2 marker caught, got: {err_sym:#}"
    );

    // Case B: Slice 0 (`arm64`) bundle-signed with `get-task-allow = false` + Slice 1 (`arm64e`) bundle-signed with `get-task-allow = true`
    let s0_dir = td.path().join("s0");
    let s1_dir = td.path().join("s1");
    fs::create_dir_all(&s0_dir).unwrap();
    fs::create_dir_all(&s1_dir).unwrap();
    let app_ent = make_valid_appstore_app(&s0_dir, "Slice1Ent");
    let app_s1 = make_valid_appstore_app(&s1_dir, "Slice1Ent");
    let mut raw_arm64e = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    raw_arm64e[8..12].copy_from_slice(&2u32.to_le_bytes());
    write_exec_file(&app_s1.join("ValidApp"), &raw_arm64e);
    sign_appstore_app_dir(&app_s1, "TEAM123456", true, true);

    let s0_signed = fs::read(app_ent.join("ValidApp")).unwrap();
    let s1_signed = fs::read(app_s1.join("ValidApp")).unwrap();
    let fat_mixed_ent = build_fat_macho_with_subtypes(&[
        (0x0100_000C, 0, &s0_signed),
        (0x0100_000C, 2, &s1_signed),
    ]);
    write_exec_file(&app_ent.join("ValidApp"), &fat_mixed_ent);
    assert!(
        verify_signature_pure(&app_ent).unwrap().valid,
        "both slices carry valid bundle CodeDirectory seals"
    );

    let err_ent = enforce_appstore_252_hard_gate(&app_ent).unwrap_err();
    assert!(
        err_ent.to_string().contains("XCLOOM-252-ENT"),
        "expected Slice 1 get-task-allow=true caught by 2.5.2 gate, got: {err_ent:#}"
    );
    let rep_ent = preflight_artifact(&app_ent, "app-store").unwrap();
    assert_preflight_has_code(&rep_ent, "ITMS-90046");
    assert_preflight_has_code(&rep_ent, "XCLOOM-252-ENT");
}

#[test]
fn preflight_xcloom_duo_001_always_warns_on_iphone_uirequiresfullscreen() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "DuoLetterbox");
    let (mut pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    pl.insert("UIRequiresFullScreen".into(), plist::Value::Boolean(true));
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    sign_appstore_app_dir(&app, "TEAM123456", false, true);

    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep).is_empty(),
        "XCLOOM-DUO-001 must remain a non-blocking warning under app-store: {:?}",
        rep.issues
    );
    let duo_issue = rep
        .issues
        .iter()
        .find(|i| i.code == "XCLOOM-DUO-001")
        .expect("expected XCLOOM-DUO-001 warning");
    assert_eq!(duo_issue.severity, "warning");
    assert!(duo_issue.message.contains(
        "UIRequiresFullScreen=YES disables resizable/adaptive multitasking layouts on foldable and iPadOS displays"
    ));
    assert!(duo_issue.message.contains("UIApplicationSceneManifest"));
    assert!(duo_issue.message.contains("NavigationSplitView"));
    assert!(!duo_issue.message.contains("27.1"));
    assert!(!duo_issue.message.contains("951x669"));
    assert!(!duo_issue.message.contains("iPhone Duo"));

    // Even under strict mode, XCLOOM-DUO-001 stays a non-blocking warning (App Store Connect accepts the key)
    let rep_strict = preflight_artifact(&app, "app-store-strict").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep_strict).is_empty(),
        "XCLOOM-DUO-001 must stay a non-blocking warning even under app-store-strict: {:?}",
        rep_strict.issues
    );
    assert!(rep_strict
        .issues
        .iter()
        .any(|i| i.code == "XCLOOM-DUO-001" && i.severity == "warning"));
    assert!(!rep_strict
        .issues
        .iter()
        .any(|i| i.code == "XCLOOM-DUO-001" && i.severity == "error"));

    // iPad-only bundle (`UIDeviceFamily = [2]`) does not emit XCLOOM-DUO-001
    let ipad_app = make_valid_appstore_app(td.path(), "IpadOnly");
    let (mut ipl, _) = read_plist_preserving_format(&ipad_app.join("Info.plist")).unwrap();
    ipl.insert("UIRequiresFullScreen".into(), plist::Value::Boolean(true));
    ipl.insert(
        "UIDeviceFamily".into(),
        plist::Value::Array(vec![plist::Value::Integer(2.into())]),
    );
    plist::Value::Dictionary(ipl)
        .write_xml_nosync(ipad_app.join("Info.plist"))
        .unwrap();
    sign_appstore_app_dir(&ipad_app, "TEAM123456", false, true);
    let rep_ipad = preflight_artifact(&ipad_app, "app-store").unwrap();
    assert!(errors_beyond_adhoc_fixture(&rep_ipad).is_empty());
    assert!(!rep_ipad.issues.iter().any(|i| i.code == "XCLOOM-DUO-001"));
}

/// Complete 120x120 `AppIcon60x60@2x.png` as emitted by `xcrun pngcrush -iphone` (Apple CgBI
/// variant: a `CgBI` chunk precedes `IHDR`), the form Xcode copies into device builds.
const PNGCRUSH_IPHONE_CGBI_120: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x04, 0x43, 0x67, 0x42, 0x49,
    0x30, 0x00, 0x20, 0x06, 0x17, 0x9e, 0x80, 0x65, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x78, 0x08, 0x06, 0x00, 0x00, 0x00, 0x39, 0x64, 0x36,
    0xd2, 0x00, 0x00, 0x00, 0x1c, 0x69, 0x44, 0x4f, 0x54, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00,
    0x3c, 0x00, 0x00, 0x00, 0xa1, 0x9a, 0xe2, 0x81, 0xfc, 0x00, 0x00, 0x00, 0x6d, 0x49, 0x44, 0x41,
    0x54, 0xec, 0xd1, 0x01, 0x01, 0x00, 0x30, 0x04, 0x00, 0xb0, 0x6b, 0xf2, 0xa8, 0xa2, 0x6a, 0x42,
    0x0f, 0xb6, 0x0a, 0x8b, 0xca, 0xdf, 0x8f, 0xb5, 0x42, 0xb0, 0x60, 0x04, 0x23, 0x18, 0xc1, 0x08,
    0x46, 0x30, 0x82, 0x05, 0x23, 0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x11, 0x2c, 0x18, 0xc1, 0x08,
    0x46, 0x30, 0x82, 0x11, 0x8c, 0x60, 0x04, 0x0b, 0x46, 0x30, 0x82, 0x11, 0x8c, 0x60, 0x04, 0x23,
    0x58, 0x30, 0x82, 0x11, 0x8c, 0x60, 0x04, 0x23, 0x18, 0xc1, 0x82, 0x11, 0x8c, 0x60, 0x04, 0x23,
    0x18, 0xc1, 0x08, 0x46, 0xb0, 0x60, 0x04, 0x23, 0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x05, 0x23,
    0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x11, 0x7c, 0xdd, 0x00, 0x00, 0x00, 0xff, 0xff, 0xb5, 0x5b,
    0x27, 0xbf, 0x00, 0x00, 0x00, 0x69, 0x49, 0x44, 0x41, 0x54, 0xed, 0xd1, 0x01, 0x01, 0x00, 0x30,
    0x04, 0x00, 0xb0, 0x6b, 0xf2, 0xa8, 0xa2, 0x6a, 0x42, 0x0f, 0xb6, 0x0a, 0x8b, 0xca, 0xdf, 0x8f,
    0xb5, 0x42, 0xb0, 0x60, 0x04, 0x23, 0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x05, 0x23, 0x18, 0xc1,
    0x08, 0x46, 0x30, 0x82, 0x11, 0x2c, 0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x11, 0x8c, 0x60, 0x04,
    0x0b, 0x46, 0x30, 0x82, 0x11, 0x8c, 0x60, 0x04, 0x23, 0x58, 0x30, 0x82, 0x11, 0x8c, 0x60, 0x04,
    0x23, 0x18, 0xc1, 0x82, 0x11, 0x8c, 0x60, 0x04, 0x23, 0x18, 0xc1, 0x08, 0x46, 0xb0, 0x60, 0x04,
    0x23, 0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x05, 0x23, 0x18, 0xc1, 0x08, 0x46, 0x30, 0x82, 0x11,
    0x7c, 0xdd, 0x00, 0xba, 0xd8, 0xc7, 0xca, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

#[test]
fn preflight_itms_90023_accepts_cgbi_icon_from_xcode_device_build() {
    assert_eq!(PNGCRUSH_IPHONE_CGBI_120.len(), 339);
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "CgbiIcon");
    fs::write(app.join("AppIcon60x60@2x.png"), PNGCRUSH_IPHONE_CGBI_120).unwrap();
    assert_eq!(
        parse_png_ihdr_dimensions(&app.join("AppIcon60x60@2x.png")),
        Some((120, 120))
    );
    sign_appstore_app_dir(&app, "TEAM123456", false, true);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep).is_empty(),
        "CgBI icon rejected: {:?}",
        rep.issues
    );
    assert!(!rep.issues.iter().any(|i| i.code == "ITMS-90023"));

    // A chunk other than `CgBI` ahead of `IHDR` is still a corrupt header.
    let mut bogus = PNGCRUSH_IPHONE_CGBI_120.to_vec();
    bogus[12..16].copy_from_slice(b"tEXt");
    fs::write(app.join("AppIcon60x60@2x.png"), &bogus).unwrap();
    assert_eq!(
        parse_png_ihdr_dimensions(&app.join("AppIcon60x60@2x.png")),
        None
    );
}

/// Differential check against Apple's own `pngcrush -iphone`: crush a freshly encoded PNG and
/// read its dimensions back.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn png_ihdr_parser_reads_live_xcrun_pngcrush_iphone_output() {
    use std::io::Write;
    static CRUSHED: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    let (_td, crushed) = CRUSHED.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let (w, h) = (152u32, 152u32);
        let row: Vec<u8> = std::iter::once(0u8)
            .chain((0..w).flat_map(|_| [0x10u8, 0x90, 0xf0]))
            .collect();
        let raw = row.repeat(h as usize);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(&raw).unwrap();
        let idat = z.finish().unwrap();
        let chunk = |out: &mut Vec<u8>, ty: &[u8], data: &[u8]| {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(ty);
            out.extend_from_slice(data);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(ty);
            hasher.update(data);
            out.extend_from_slice(&hasher.finalize().to_be_bytes());
        };
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        chunk(&mut png, b"IHDR", &ihdr);
        chunk(&mut png, b"IDAT", &idat);
        chunk(&mut png, b"IEND", &[]);
        let src = td.path().join("src.png");
        fs::write(&src, &png).unwrap();
        let out = td.path().join("AppIcon76x76@2x.png");
        let st = std::process::Command::new("xcrun")
            .args(["pngcrush", "-q", "-iphone"])
            .arg(&src)
            .arg(&out)
            .status()
            .expect("xcrun pngcrush is part of Xcode");
        assert!(st.success(), "xcrun pngcrush -iphone failed");
        (td, out)
    });
    let bytes = fs::read(crushed).unwrap();
    assert_eq!(
        &bytes[12..16],
        b"CgBI",
        "pngcrush -iphone output must be CgBI"
    );
    assert_eq!(parse_png_ihdr_dimensions(crushed), Some((152, 152)));
}

#[test]
fn appstore_252_default_caps_admit_app_store_sized_bundles() {
    // Policy: the default caps must admit what App Store Connect accepts (4 GB uncompressed,
    // hundreds of thousands of files). A live >16k-file tree is not built here because creating
    // that many files takes over a second, beyond the per-test budget.
    const APP_STORE_MAX_UNCOMPRESSED: u64 = 4 * 1024 * 1024 * 1024;
    const {
        assert!(MAX_PREFLIGHT_TOTAL_EXTRACTED_BYTES >= APP_STORE_MAX_UNCOMPRESSED);
        assert!(MAX_PREFLIGHT_SINGLE_ENTRY_BYTES >= APP_STORE_MAX_UNCOMPRESSED);
        assert!(MAX_PREFLIGHT_IPA_ENTRIES >= 500_000);
        assert!(MAX_252_WALK_VISITED >= 2 * MAX_PREFLIGHT_IPA_ENTRIES);
    }

    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "ManyAssets");
    let assets_root = app.join("assets");
    fs::create_dir_all(&assets_root).unwrap();
    let seed_dat = assets_root.join(".seed.dat");
    fs::File::create(&seed_dat).unwrap();
    for d in 0..4 {
        let dir = assets_root.join(format!("pack_{d:03}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..15 {
            let p = dir.join(format!("a{f:03}.dat"));
            if fs::hard_link(&seed_dat, &p).is_err() {
                fs::File::create(&p).unwrap();
            }
        }
    }
    let _ = fs::remove_file(&seed_dat);
    // A Mach-O hidden at the end of the walk is still scanned (fail-closed, nothing skipped).
    let tail = app.join("assets/pack_003/zzz_hidden");
    fs::write(
        &tail,
        build_macho_64_with_text_section(0x0100_000C, 0, 6, b"__cstring", b"XCLoomHotAgent\0"),
    )
    .unwrap();
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    assert!(
        !issues.iter().any(|i| i.code == "XCLOOM-252-LIMIT"),
        "legitimate large bundle hit the cap: {issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code == "XCLOOM-252-SYM" && i.message.contains("zzz_hidden")),
        "Mach-O after 1,000 resources must still be scanned: {issues:?}"
    );
}

/// Minimal raw ZIP writer: `(name, method, payload, declared_uncompressed, crc32)`; local header
/// offsets may be overridden to forge overlapping members.
fn build_test_zip(
    members: &[(&str, u16, &[u8], u32, u32)],
    overlap_all_onto_first: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    let mut first_off = None;
    for &(name, method, data, usize_decl, crc) in members {
        let off = out.len() as u32;
        let first = *first_off.get_or_insert(off);
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0]);
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&usize_decl.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 3, 20, 0, 0, 0]);
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&usize_decl.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        let lho = if overlap_all_onto_first { first } else { off };
        cd.extend_from_slice(&lho.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]);
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn preflight_streaming_unpacker_enforces_bomb_guards_without_buffering_members() {
    use std::io::Write;
    let td = tempfile::tempdir().unwrap();
    let crc = |b: &[u8]| {
        let mut h = crc32fast::Hasher::new();
        h.update(b);
        h.finalize()
    };
    let zeros = vec![0u8; 256 * 1024];
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&zeros).unwrap();
    let deflated = enc.finish().unwrap();
    let unpack = |name: &str, bytes: &[u8], total: u64| {
        let ipa = td.path().join(format!("{name}.ipa"));
        fs::write(&ipa, bytes).unwrap();
        unpack_ipa_streaming_for_preflight(&ipa, &td.path().join(name), 1000, total, total)
    };

    // Honest members extract byte-for-byte.
    let ok = build_test_zip(
        &[
            (
                "Payload/A.app/zeros.bin",
                8,
                &deflated,
                zeros.len() as u32,
                crc(&zeros),
            ),
            ("Payload/A.app/x.txt", 0, b"hello", 5, crc(b"hello")),
        ],
        false,
    );
    unpack("ok", &ok, 1 << 20).unwrap();
    assert_eq!(
        fs::read(td.path().join("ok/Payload/A.app/zeros.bin")).unwrap(),
        zeros
    );
    assert_eq!(
        fs::read(td.path().join("ok/Payload/A.app/x.txt")).unwrap(),
        b"hello"
    );

    // Total budget is enforced on declared and actual sizes, with Apple's 4 GB limit hint.
    let err = unpack("budget", &ok, 128 * 1024).unwrap_err().to_string();
    assert!(err.contains("extraction budget"), "{err}");
    assert!(
        err.contains("Apple's maximum uncompressed build size is 4 GB"),
        "preflight budget error must restore Apple's 4 GB hint: {err}"
    );

    // Overlapped-file bomb: many entries sharing one compressed stream.
    let overlap = build_test_zip(
        &[
            (
                "Payload/A.app/1.bin",
                8,
                &deflated,
                zeros.len() as u32,
                crc(&zeros),
            ),
            (
                "Payload/A.app/2.bin",
                8,
                &deflated,
                zeros.len() as u32,
                crc(&zeros),
            ),
        ],
        true,
    );
    let err = unpack("overlap", &overlap, 1 << 30)
        .unwrap_err()
        .to_string();
    assert!(err.contains("overlapping members"), "{err}");

    // Declared expansion beyond DEFLATE's 1032:1 maximum is a forged header.
    let forged = build_test_zip(
        &[(
            "Payload/A.app/f.bin",
            8,
            &deflated[..8],
            64 * 1024 * 1024,
            0,
        )],
        false,
    );
    let err = unpack("forged", &forged, 1 << 30).unwrap_err().to_string();
    assert!(err.contains("expansion ratio"), "{err}");

    // Under-declared size (inflates past the central directory) and CRC mismatches fail.
    let liar = build_test_zip(
        &[("Payload/A.app/l.bin", 8, &deflated, 1024, crc(&zeros))],
        false,
    );
    let err = unpack("liar", &liar, 1 << 30).unwrap_err().to_string();
    assert!(err.contains("inflates past"), "{err}");
    let bad_crc = build_test_zip(
        &[("Payload/A.app/c.txt", 0, b"hello", 5, crc(b"hellO"))],
        false,
    );
    let err = unpack("crc", &bad_crc, 1 << 30).unwrap_err().to_string();
    assert!(err.contains("CRC-32"), "{err}");
}

#[test]
fn appstore_252_resource_plists_with_non_dictionary_roots_are_legal() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "PlistRoots");
    plist::Value::Array(vec![plist::Value::String("level1".into())])
        .write_xml_nosync(app.join("Levels.plist"))
        .unwrap();
    plist::Value::Array(vec![plist::Value::Integer(7.into())])
        .write_binary_nosync(app.join("Scores.plist"))
        .unwrap();
    fs::write(app.join("Empty.plist"), b"").unwrap();
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    assert!(
        issues.is_empty(),
        "legal resource plists flagged: {issues:?}"
    );

    // Forbidden keys nested inside an array-rooted resource plist are still found.
    plist::Value::Array(vec![plist::Value::Dictionary(
        [(
            "XCLoomTunnelEndpoint".to_string(),
            plist::Value::String("x".into()),
        )]
        .into_iter()
        .collect(),
    )])
    .write_xml_nosync(app.join("Levels.plist"))
    .unwrap();
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    assert!(
        issues.iter().any(|i| i.code == "XCLOOM-252-PLIST"),
        "{issues:?}"
    );

    // A nested Info.plist or entitlements file still needs a dictionary root.
    let td2 = tempfile::tempdir().unwrap();
    let app2 = make_valid_appstore_app(td2.path(), "PlistRoots2");
    fs::create_dir_all(app2.join("PlugIns/W.appex")).unwrap();
    plist::Value::Array(vec![])
        .write_xml_nosync(app2.join("PlugIns/W.appex/Info.plist"))
        .unwrap();
    plist::Value::Array(vec![])
        .write_xml_nosync(app2.join("Extra.entitlements"))
        .unwrap();
    let issues = collect_appstore_252_issues(&app2, &app2).unwrap();
    assert!(
        issues
            .iter()
            .any(|i| i.code == "XCLOOM-252-PLIST" && i.message.contains("W.appex/Info.plist")),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code == "XCLOOM-252-ENT" && i.message.contains("Extra.entitlements")),
        "{issues:?}"
    );
}

#[cfg(unix)]
#[test]
fn appstore_252_symlinks_are_judged_by_path_components_not_substrings() {
    use std::os::unix::fs::symlink;
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "Links");
    fs::write(app.join("a..b.txt"), b"x").unwrap();
    symlink("a..b.txt", app.join("alias.txt")).unwrap();
    fs::create_dir_all(app.join("Sub")).unwrap();
    symlink("../a..b.txt", app.join("Sub/up.txt")).unwrap();
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    assert!(
        !issues.iter().any(|i| i.code == "XCLOOM-252-SYMLINK"),
        "in-bundle links flagged: {issues:?}"
    );
    assert!(scan_bundle_for_illegal_symlinks(&app, false).is_empty());

    fs::write(td.path().join("outside.txt"), b"secret").unwrap();
    symlink("../outside.txt", app.join("escape.txt")).unwrap();
    symlink("Sub/../../outside.txt", app.join("escape2.txt")).unwrap();
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    for name in ["escape.txt", "escape2.txt"] {
        assert!(
            issues
                .iter()
                .any(|i| i.code == "XCLOOM-252-SYMLINK" && i.message.contains(name)),
            "{name} must be rejected: {issues:?}"
        );
    }
    assert_eq!(scan_bundle_for_illegal_symlinks(&app, false).len(), 2);

    assert!(!symlink_target_escapes_root(
        Path::new("a/b/l"),
        Path::new("../../x")
    ));
    assert!(symlink_target_escapes_root(
        Path::new("a/b/l"),
        Path::new("../../../x")
    ));
    assert!(symlink_target_escapes_root(
        Path::new("l"),
        Path::new("/etc/passwd")
    ));
    assert!(!symlink_target_escapes_root(
        Path::new("l"),
        Path::new("x..y/..z")
    ));
}

#[test]
fn preflight_device_methods_reject_adhoc_signature_missing_profile_and_app_id() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "AdhocInspect");
    fs::remove_file(app.join("embedded.mobileprovision")).unwrap();
    sign_appstore_app_dir(&app, "", false, false);
    for method in ["development", "ad-hoc", "enterprise", "app-store"] {
        let rep = preflight_artifact(&app, method).unwrap();
        assert!(!rep.ok, "{method}: {:?}", rep.issues);
        for (code, needle) in [
            ("ITMS-90035", "ad-hoc signature"),
            ("ITMS-90174", "no embedded.mobileprovision"),
            ("ITMS-90046", "application-identifier"),
        ] {
            assert!(
                rep.issues
                    .iter()
                    .any(|i| i.code == code && i.severity == "error" && i.message.contains(needle)),
                "{method}: missing {code}: {:?}",
                rep.issues
            );
        }
    }

    // A certificate signature with a profile and application-identifier clears all three.
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Fake", "US").unwrap();
    let mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.example.valid".into()),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.clone(), ent);
    write_fixture_profile(&app);
    sign_app_tree_pure(&app, "TEAM123456", &ent_map, &mat).unwrap();
    let rep = preflight_artifact(&app, "development").unwrap();
    assert!(rep.ok, "{:?}", rep.issues);
}

#[test]
fn preflight_app_store_rejects_cms_signature_not_chained_to_apple_root() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SelfSignedStore");
    let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let cert = build_self_signed_x509_cert_der(&key, "Apple Distribution: Fake", "US").unwrap();
    let mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
    let mut ent = plist::Dictionary::new();
    ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.clone(), ent);
    sign_app_tree_pure(&app, "TEAM123456", &ent_map, &mat).unwrap();

    let vr = verify_signature_pure(&app).unwrap();
    assert!(vr.valid && vr.has_cms && !vr.apple_chain_trusted);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        rep.issues.iter().any(
            |i| i.code == "ITMS-90035" && i.message.contains("does not chain to an Apple root")
        ),
        "{:?}",
        rep.issues
    );
    let rep_dev = preflight_artifact(&app, "development").unwrap();
    assert!(
        !rep_dev.issues.iter().any(|i| i.code == "ITMS-90035"),
        "{:?}",
        rep_dev.issues
    );
}

#[test]
fn appstore_252_generic_hotpatch_dylib_names_pass_and_xcloom_agent_names_fail() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "Names");
    fs::create_dir_all(app.join("Frameworks")).unwrap();
    let clean_dylib = build_macho_64_with_text_section(0x0100_000C, 0, 6, b"__cstring", b"ok\0");
    for name in [
        "libHotPatchKit.dylib",
        "libgame_hot_patch.dylib",
        "libHotAgentSDK.dylib",
    ] {
        fs::write(app.join("Frameworks").join(name), &clean_dylib).unwrap();
    }
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    assert!(
        !issues.iter().any(|i| i.code == "XCLOOM-252-DYLIB"),
        "generic library names flagged: {issues:?}"
    );
    fs::write(app.join("Frameworks/libXCLoomHotAgent.dylib"), &clean_dylib).unwrap();
    let issues = collect_appstore_252_issues(&app, &app).unwrap();
    assert!(
        issues
            .iter()
            .any(|i| i.code == "XCLOOM-252-DYLIB" && i.message.contains("libXCLoomHotAgent")),
        "{issues:?}"
    );
}

fn build_macho_64_with_dylib_loads(dylib_paths: &[&str]) -> Vec<u8> {
    const LC_LOAD_DYLIB: u32 = 0x0c;
    let mut load_cmds = Vec::new();
    for path in dylib_paths {
        let mut pbytes = path.as_bytes().to_vec();
        pbytes.push(0);
        let cmdsize = (24 + pbytes.len() + 7) & !7;
        let mut c = Vec::with_capacity(cmdsize);
        c.extend_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
        c.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        c.extend_from_slice(&24u32.to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        c.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        c.extend_from_slice(&pbytes);
        c.resize(cmdsize, 0);
        load_cmds.extend_from_slice(&c);
    }
    let mut bin = Vec::with_capacity(32 + load_cmds.len());
    bin.extend_from_slice(&0xFEED_FACFu32.to_le_bytes());
    bin.extend_from_slice(&0x0100_000Cu32.to_le_bytes()); // arm64
    bin.extend_from_slice(&0u32.to_le_bytes());
    bin.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    bin.extend_from_slice(&(dylib_paths.len() as u32).to_le_bytes());
    bin.extend_from_slice(&(load_cmds.len() as u32).to_le_bytes());
    bin.extend_from_slice(&0u32.to_le_bytes());
    bin.extend_from_slice(&0u32.to_le_bytes());
    bin.extend_from_slice(&load_cmds);
    bin
}

#[test]
fn appstore_252_preflight_catches_feel_probe_and_virtual_peripherals_linked_and_embedded() {
    let td = tempfile::tempdir().unwrap();

    // 1. `.app` whose main binary links `libXCLoomFeelProbe.dylib` and `libXCLoomVirtualPeripherals.dylib`.
    let app_linked = make_valid_appstore_app(td.path(), "LinkedProbes");
    let linked_bin = build_macho_64_with_dylib_loads(&[
        "/usr/lib/libSystem.B.dylib",
        "@rpath/libXCLoomFeelProbe.dylib",
        "@rpath/libXCLoomVirtualPeripherals.dylib",
    ]);
    fs::write(app_linked.join("ValidApp"), &linked_bin).unwrap();
    let issues = collect_appstore_252_issues(&app_linked, &app_linked).unwrap();
    assert!(
        issues.iter().any(|i| {
            i.code == "XCLOOM-252-DYLIB" && i.message.contains("libXCLoomFeelProbe.dylib")
        }),
        "expected XCLOOM-252-DYLIB for linked libXCLoomFeelProbe.dylib, got: {issues:?}"
    );
    assert!(
        issues.iter().any(|i| {
            i.code == "XCLOOM-252-DYLIB" && i.message.contains("libXCLoomVirtualPeripherals.dylib")
        }),
        "expected XCLOOM-252-DYLIB for linked libXCLoomVirtualPeripherals.dylib, got: {issues:?}"
    );
    let gate_err = enforce_appstore_252_hard_gate(&app_linked).unwrap_err();
    assert!(
        gate_err.to_string().contains("XCLOOM-252-DYLIB"),
        "hard gate must reject linked dev probes, got: {gate_err:#}"
    );

    // 2. `.app` embedding clean-content dylibs named after every XCLoom dev probe/runtime.
    let app_embedded = make_valid_appstore_app(td.path(), "EmbeddedProbes");
    fs::create_dir_all(app_embedded.join("Frameworks")).unwrap();
    let clean_dylib = build_macho_64_with_text_section(0x0100_000C, 0, 6, b"__cstring", b"ok\0");
    let embedded_names = [
        "libXCLoomFeelProbe.dylib",
        "libXCLoomVirtualPeripherals.dylib",
        "libXCLoomReproShim.dylib",
        "libXCLoomBranchRuntime.dylib",
        "libXCLoomSqliteTrace.dylib",
    ];
    for name in embedded_names {
        fs::write(app_embedded.join("Frameworks").join(name), &clean_dylib).unwrap();
    }
    let emb_issues = collect_appstore_252_issues(&app_embedded, &app_embedded).unwrap();
    for name in embedded_names {
        assert!(
            emb_issues
                .iter()
                .any(|i| i.code == "XCLOOM-252-DYLIB" && i.message.contains(name)),
            "expected XCLOOM-252-DYLIB for embedded {name}, got: {emb_issues:?}"
        );
    }
}

/// Release-shaped universal macOS app (versioned framework with its standard directory
/// symlinks, extension-less helper), signed inside-out by Apple's codesign: clang output cached
/// once per test binary.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod macos_universal {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::process::Command;

    fn universal_bins() -> &'static (Vec<u8>, Vec<u8>) {
        static BINS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        BINS.get_or_init(|| {
            let td = tempfile::tempdir().unwrap();
            let build = |name: &str, body: &str, extra: &[&str]| {
                let src = td.path().join(format!("{name}.c"));
                fs::write(&src, body).unwrap();
                let out = td.path().join(name);
                let st = Command::new("/usr/bin/xcrun")
                    .args([
                        "clang",
                        "-arch",
                        "x86_64",
                        "-arch",
                        "arm64",
                        "-mmacosx-version-min=14.0",
                    ])
                    .args(extra)
                    .arg(&src)
                    .arg("-o")
                    .arg(&out)
                    .output()
                    .expect("xcrun clang must exist on macOS");
                assert!(
                    st.status.success(),
                    "{}",
                    String::from_utf8_lossy(&st.stderr)
                );
                fs::read(out).unwrap()
            };
            (
                build("Mac", "int main(void) { return 0; }\n", &[]),
                build(
                    "Kit",
                    "int kit(void) { return 1; }\n",
                    &[
                        "-dynamiclib",
                        "-install_name",
                        "@rpath/Kit.framework/Versions/A/Kit",
                    ],
                ),
            )
        })
    }

    fn put(p: &Path, bytes: &[u8], mode: u32) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn info(p: &Path, pairs: &[(&str, &str)]) {
        let mut d = plist::Dictionary::new();
        for (k, v) in pairs {
            d.insert((*k).into(), plist::Value::String((*v).into()));
        }
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        plist::Value::Dictionary(d).write_xml_nosync(p).unwrap();
    }

    fn codesign(target: &Path) {
        let out = Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "--sign",
                "-",
                "--timestamp=none",
                "--options",
                "runtime",
            ])
            .arg(target)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn signed_universal_archive(parent: &Path) -> PathBuf {
        let (exe, dylib) = universal_bins();
        let archive = parent.join("Mac.xcarchive");
        let app = archive.join("Products/Applications/Mac.app");
        let c = app.join("Contents");
        put(&c.join("MacOS/Mac"), exe, 0o755);
        info(
            &c.join("Info.plist"),
            &[
                ("CFBundleExecutable", "Mac"),
                ("CFBundleIdentifier", "com.example.mac"),
                ("CFBundlePackageType", "APPL"),
                ("CFBundleShortVersionString", "1.0"),
                ("CFBundleVersion", "1"),
                ("LSMinimumSystemVersion", "14.0"),
            ],
        );
        put(&c.join("Helpers/agent"), exe, 0o755);
        let fw = c.join("Frameworks/Kit.framework");
        put(&fw.join("Versions/A/Kit"), dylib, 0o755);
        info(
            &fw.join("Versions/A/Resources/Info.plist"),
            &[
                ("CFBundleExecutable", "Kit"),
                ("CFBundleIdentifier", "com.example.mac.kit"),
                ("CFBundlePackageType", "FMWK"),
                ("CFBundleShortVersionString", "1.0"),
                ("CFBundleVersion", "1"),
            ],
        );
        symlink("A", fw.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Kit", fw.join("Kit")).unwrap();
        symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
        codesign(&c.join("Helpers/agent"));
        codesign(&fw);
        codesign(&app);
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
        info(&archive.join("Info.plist"), &[("Name", "Mac")]);
        archive
    }

    #[test]
    fn codesign_valid_universal_macos_archive_has_no_symlink_or_nested_cdhash_errors() {
        let td = tempfile::tempdir().unwrap();
        let archive = signed_universal_archive(td.path());
        let app = archive.join("Products/Applications/Mac.app");
        for target in [&archive, &app] {
            let rep = preflight_artifact(target, "app-store").unwrap();
            let false_positives: Vec<&PreflightIssue> = rep
                .issues
                .iter()
                .filter(|i| {
                    i.severity == "error"
                        && (i.message.contains("symbolic link")
                            || i.message.contains("nested code")
                            || i.message.contains("code signature verification failed"))
                })
                .collect();
            assert!(
                false_positives.is_empty(),
                "{}: codesign accepts this bundle, preflight must too: {false_positives:?}",
                target.display()
            );
        }
    }

    #[test]
    fn archive_scan_still_rejects_directory_symlinks_outside_macos_frameworks() {
        let td = tempfile::tempdir().unwrap();
        let archive = signed_universal_archive(td.path());
        // A directory symlink in an iOS-layout app of an archive, and one in a macOS app
        // outside any framework, are still rejected.
        let ios = archive.join("Products/Applications/Phone.app");
        fs::create_dir_all(ios.join("Frameworks/F.framework/Versions/A")).unwrap();
        symlink("A", ios.join("Frameworks/F.framework/Versions/Current")).unwrap();
        let mac_res = archive.join("Products/Applications/Mac.app/Contents/Resources");
        fs::create_dir_all(mac_res.join("Real")).unwrap();
        symlink("Real", mac_res.join("Alias")).unwrap();
        let errs = scan_bundle_for_illegal_symlinks(&archive, false);
        assert!(
            errs.iter()
                .any(|e| e.contains("Phone.app/Frameworks/F.framework/Versions/Current")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("Contents/Resources/Alias")),
            "{errs:?}"
        );
        assert!(
            !errs.iter().any(|e| e.contains("Kit.framework")),
            "{errs:?}"
        );
    }
}

#[test]
fn appstore_252_cov_rejects_sanitizer_coverage_and_llvm_profile_binaries() {
    let build_macho_64_with_symtab = |sym_name: &[u8]| -> Vec<u8> {
        let mut macho = vec![0u8; 0x8000];
        macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        macho[8..12].copy_from_slice(&0u32.to_le_bytes());
        macho[12..16].copy_from_slice(&2u32.to_le_bytes());
        macho[16..20].copy_from_slice(&4u32.to_le_bytes());
        macho[20..24].copy_from_slice(&192u32.to_le_bytes());
        macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        // LC_SEGMENT_64 __TEXT @ 32
        macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        macho[36..40].copy_from_slice(&72u32.to_le_bytes());
        macho[40..46].copy_from_slice(b"__TEXT");
        macho[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        macho[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[80..88].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[88..92].copy_from_slice(&5u32.to_le_bytes());
        macho[92..96].copy_from_slice(&5u32.to_le_bytes());

        // LC_SEGMENT_64 __LINKEDIT @ 104
        macho[104..108].copy_from_slice(&0x19u32.to_le_bytes());
        macho[108..112].copy_from_slice(&72u32.to_le_bytes());
        macho[112..122].copy_from_slice(b"__LINKEDIT");
        macho[128..136].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        macho[136..144].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[144..152].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[152..160].copy_from_slice(&0x4000u64.to_le_bytes());
        macho[160..164].copy_from_slice(&1u32.to_le_bytes());
        macho[164..168].copy_from_slice(&1u32.to_le_bytes());

        // LC_BUILD_VERSION @ 176
        macho[176..180].copy_from_slice(&0x32u32.to_le_bytes());
        macho[180..184].copy_from_slice(&24u32.to_le_bytes());
        macho[184..188].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
        macho[188..192].copy_from_slice(&pack_apple_ver(18, 0, 0).to_le_bytes());
        macho[192..196].copy_from_slice(&pack_apple_ver(18, 5, 0).to_le_bytes());

        // LC_SYMTAB @ 200
        let strsize = (1 + sym_name.len() + 1) as u32;
        macho[200..204].copy_from_slice(&0x02u32.to_le_bytes());
        macho[204..208].copy_from_slice(&24u32.to_le_bytes());
        macho[208..212].copy_from_slice(&0x4000u32.to_le_bytes());
        macho[212..216].copy_from_slice(&1u32.to_le_bytes());
        macho[216..220].copy_from_slice(&0x4010u32.to_le_bytes());
        macho[220..224].copy_from_slice(&strsize.to_le_bytes());

        macho[0x4000..0x4004].copy_from_slice(&1u32.to_le_bytes());
        macho[0x4004] = 0x01;
        macho[0x4011..0x4011 + sym_name.len()].copy_from_slice(sym_name);
        macho
    };

    let td = tempfile::tempdir().unwrap();

    let sancov_app = make_valid_appstore_app(td.path(), "SancovApp");
    let sancov_bin = build_macho_64_with_symtab(b"___sanitizer_cov_trace_pc_guard");
    write_exec_file(&sancov_app.join("ValidApp"), &sancov_bin);

    let rep_appstore = preflight_artifact(&sancov_app, "app-store").unwrap();
    assert!(!rep_appstore.ok);
    assert_preflight_has_code(&rep_appstore, "XCLOOM-252-COV");
    assert!(enforce_appstore_preflight(&sancov_app)
        .unwrap_err()
        .to_string()
        .contains("XCLOOM-252-COV"));

    let rep_dev = preflight_artifact(&sancov_app, "development").unwrap();
    assert!(
        !rep_dev.issues.iter().any(|i| i.code == "XCLOOM-252-COV"),
        "development export must allow SanitizerCoverage builds: {:?}",
        rep_dev.issues
    );

    let ipa_stage = td.path().join("sancov_ipa_stage");
    let payload_dir = ipa_stage.join("Payload");
    fs::create_dir_all(&payload_dir).unwrap();
    let sancov_ipa_app = payload_dir.join("SancovApp.app");
    fs::rename(&sancov_app, &sancov_ipa_app).unwrap();
    let sancov_ipa = td.path().join("SancovIpa.ipa");
    pack_directory_to_ipa_zip(&ipa_stage, &["Payload"], &sancov_ipa).unwrap();
    let rep_ipa = preflight_artifact(&sancov_ipa, "app-store").unwrap();
    assert!(!rep_ipa.ok);
    assert_preflight_has_code(&rep_ipa, "XCLOOM-252-COV");

    let clean_slice0 = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let mut prof_slice1 = build_macho_64_with_symtab(b"___llvm_prf_cnts");
    prof_slice1[8..12].copy_from_slice(&2u32.to_le_bytes());
    let fat_prof = build_fat_macho_with_subtypes(&[
        (0x0100_000C, 0, &clean_slice0),
        (0x0100_000C, 2, &prof_slice1),
    ]);
    write_exec_file(&sancov_ipa_app.join("ValidApp"), &fat_prof);
    let prof_hits =
        scan_macho_coverage_instrumentation_symbols(&sancov_ipa_app.join("ValidApp")).unwrap();
    assert!(!prof_hits.is_empty());
    let rep_prof = preflight_artifact(&sancov_ipa_app, "app-store").unwrap();
    assert!(!rep_prof.ok);
    assert_preflight_has_code(&rep_prof, "XCLOOM-252-COV");
}

#[test]
fn preflight_development_downgrades_linker_signed_simulator_itms_90035_but_keeps_device_and_appstore_strict(
) {
    let td = tempfile::tempdir().unwrap();
    let write_min_plist = |dir: &Path, bid: &str, exec: &str| {
        let mut pl = plist::Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String(exec.into()),
        );
        pl.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.0.0".into()),
        );
        pl.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
        pl.insert(
            "MinimumOSVersion".into(),
            plist::Value::String("18.0".into()),
        );
        plist::Value::Dictionary(pl)
            .write_xml_nosync(dir.join("Info.plist"))
            .unwrap();
    };

    // 1. Pure iOS Simulator .app with a Mach-O signed via sign_single_item_pure (no Info.plist
    //    special slot -1 and no _CodeSignature/CodeResources — matching xcodebuild CODE_SIGNING_ALLOWED=NO).
    let sim_app = td.path().join("SimLinkerApp.app");
    fs::create_dir_all(&sim_app).unwrap();
    write_min_plist(&sim_app, "com.example.simlinker", "SimLinkerApp");
    let sim_bin = build_macho_64_with_bv(
        0x0100_000C, // arm64
        2,           // MH_EXECUTE
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let sim_exec = sim_app.join("SimLinkerApp");
    write_exec_file(&sim_exec, &sim_bin);
    // Standalone ad-hoc Mach-O signature has code pages only (no bundle slot -1 / CodeResources).
    sign_single_item_pure(&sim_exec, "", None, &SigningMaterial::AdHoc).unwrap();

    // Also attach a pure-simulator nested .appex with the same linker-only signature.
    let sim_ext = sim_app.join("PlugIns/SimExt.appex");
    fs::create_dir_all(&sim_ext).unwrap();
    write_min_plist(&sim_ext, "com.example.simlinker.ext", "SimExt");
    let sim_ext_exec = sim_ext.join("SimExt");
    write_exec_file(&sim_ext_exec, &sim_bin);
    sign_single_item_pure(&sim_ext_exec, "", None, &SigningMaterial::AdHoc).unwrap();

    // Under `--method development`, pure Simulator linker-signed bundles MUST pass with warnings (0 errors).
    let rep_sim_dev = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        rep_sim_dev.ok,
        "pure simulator bundle under --method development must not fail with false-positive ITMS-90035 error: {:?}",
        rep_sim_dev.issues
    );
    assert!(
        rep_sim_dev
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90035" && i.severity == "warning"),
        "expected ITMS-90035 warning noting simulator linker signature, got: {:?}",
        rep_sim_dev.issues
    );
    assert!(
        !rep_sim_dev.issues.iter().any(|i| i.severity == "error"),
        "expected 0 errors for simulator bundle under --method development, got: {:?}",
        rep_sim_dev.issues
    );

    // Under `--method app-store` and `--method ad-hoc`, the SAME simulator bundle MUST still fail with ITMS-90035 error!
    for strict_method in ["app-store", "ad-hoc"] {
        let rep_strict = preflight_artifact(&sim_app, strict_method).unwrap();
        assert!(
            !rep_strict.ok,
            "{strict_method} must fail on simulator linker-signed app"
        );
        assert!(
            rep_strict
                .issues
                .iter()
                .any(|i| i.code == "ITMS-90035" && i.severity == "error"),
            "{strict_method} must emit ITMS-90035 error, got: {:?}",
            rep_strict.issues
        );
    }

    // 2. Physical iOS device (`PLATFORM_IOS`) .app with the same missing slot -1 MUST remain a hard ITMS-90035 error even under `--method development`!
    let dev_app = td.path().join("DeviceUnsignedApp.app");
    fs::create_dir_all(&dev_app).unwrap();
    write_min_plist(&dev_app, "com.example.deviceapp", "DeviceUnsignedApp");
    let dev_bin = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let dev_exec = dev_app.join("DeviceUnsignedApp");
    write_exec_file(&dev_exec, &dev_bin);
    sign_single_item_pure(&dev_exec, "", None, &SigningMaterial::AdHoc).unwrap();

    let rep_device_dev = preflight_artifact(&dev_app, "development").unwrap();
    assert!(
        !rep_device_dev.ok,
        "physical iOS device slice missing bundle seal MUST remain an error under --method development: {:?}",
        rep_device_dev.issues
    );
    assert!(
        rep_device_dev
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90035" && i.severity == "error"),
        "expected ITMS-90035 error for physical device slice, got: {:?}",
        rep_device_dev.issues
    );
}

#[test]
fn preflight_development_simulator_tampered_code_page_remains_hard_error() {
    let td = tempfile::tempdir().unwrap();
    let write_min_plist = |dir: &Path, bid: &str, exe: &str| {
        let mut pl = plist::Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String(exe.into()),
        );
        pl.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.0".into()),
        );
        pl.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
        pl.insert(
            "MinimumOSVersion".into(),
            plist::Value::String("18.0".into()),
        );
        plist::Value::Dictionary(pl)
            .write_xml_nosync(dir.join("Info.plist"))
            .unwrap();
    };

    let sim_bin = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );

    // 1. Untampered linker-signed pure iOS Simulator app + nested .appex -> downgrades to warning.
    let sim_app = td.path().join("SimTamperApp.app");
    fs::create_dir_all(&sim_app).unwrap();
    write_min_plist(&sim_app, "com.example.simtamper", "SimTamperApp");
    let sim_exec = sim_app.join("SimTamperApp");
    write_exec_file(&sim_exec, &sim_bin);
    sign_single_item_pure(&sim_exec, "", None, &SigningMaterial::AdHoc).unwrap();

    let sim_ext = sim_app.join("PlugIns/SimExt.appex");
    fs::create_dir_all(&sim_ext).unwrap();
    write_min_plist(&sim_ext, "com.example.simtamper.ext", "SimExt");
    let sim_ext_exec = sim_ext.join("SimExt");
    write_exec_file(&sim_ext_exec, &sim_bin);
    sign_single_item_pure(&sim_ext_exec, "", None, &SigningMaterial::AdHoc).unwrap();

    let clean_rep = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        clean_rep.ok,
        "untampered linker-signed simulator bundle must pass development preflight: {:?}",
        clean_rep.issues
    );
    assert!(
        clean_rep
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90035" && i.severity == "warning"),
        "expected linker-seal omission warning: {:?}",
        clean_rep.issues
    );

    // 2. Flip a code-page byte in the nested .appex (leaving Mach-O header & LC_BUILD_VERSION intact)
    //    -> MUST NOT downgrade to warning; must emit hard ITMS-90035 error!
    let mut ext_bytes = fs::read(&sim_ext_exec).unwrap();
    ext_bytes[0x1000] ^= 0xA5;
    write_exec_file(&sim_ext_exec, &ext_bytes);

    let ext_tampered = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        !ext_tampered.ok,
        "tampered simulator .appex code page must fail development preflight: {:?}",
        ext_tampered.issues
    );
    assert!(
        ext_tampered.issues.iter().any(|i| {
            i.code == "ITMS-90035"
                && i.severity == "error"
                && i.message.contains("SimExt.appex")
                && i.message.contains("code page")
        }),
        "expected hard ITMS-90035 code-page error for tampered .appex, got: {:?}",
        ext_tampered.issues
    );

    // 3. Flip a code-page byte in the main simulator executable -> MUST emit hard ITMS-90035 error!
    let mut main_bytes = fs::read(&sim_exec).unwrap();
    main_bytes[0x1000] ^= 0x5A;
    write_exec_file(&sim_exec, &main_bytes);

    let main_tampered = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        !main_tampered.ok,
        "tampered simulator main executable code page must fail development preflight: {:?}",
        main_tampered.issues
    );
    assert!(
        main_tampered.issues.iter().any(|i| {
            i.code == "ITMS-90035"
                && i.severity == "error"
                && !i.message.contains("SimExt.appex")
                && i.message.contains("code page")
        }),
        "expected hard ITMS-90035 code-page error for tampered main binary, got: {:?}",
        main_tampered.issues
    );
}

#[test]
fn simulator_only_build_warns_under_device_distribution_methods() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SimOnly");
    let sim_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &sim_macho);
    let sim_warnings = |rep: &PreflightReport| {
        rep.issues
            .iter()
            .filter(|i| i.code == SIMULATOR_BUILD_CODE)
            .cloned()
            .collect::<Vec<_>>()
    };

    for method in ["development", "ad-hoc", "enterprise"] {
        let rep = preflight_artifact(&app, method).unwrap();
        let found = sim_warnings(&rep);
        assert_eq!(found.len(), 1, "{method}: {:?}", rep.issues);
        assert_eq!(found[0].severity, "warning");
        assert!(found[0]
            .message
            .contains("SimOnly.app is built for the iOS Simulator only"));
        assert!(found[0].message.contains("cannot be installed on a device"));
        assert!(found[0].message.contains(method), "{}", found[0].message);
    }

    // App Store already reports the simulator slice as an error; the precheck expects a simulator.
    assert!(sim_warnings(&preflight_artifact(&app, "app-store").unwrap()).is_empty());
    let opts = PreflightOptions {
        simulator_precheck: true,
        ..Default::default()
    };
    let pre = preflight_artifact_with_options(&app, "development", opts).unwrap();
    assert!(sim_warnings(&pre).is_empty(), "{:?}", pre.issues);

    // A device build gets no such warning.
    let device = make_valid_appstore_app(td.path(), "DeviceBuild");
    let rep = preflight_artifact(&device, "development").unwrap();
    assert!(sim_warnings(&rep).is_empty(), "{:?}", rep.issues);
}

#[test]
fn simulator_precheck_defers_device_archive_issues_and_keeps_others_as_errors() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SimPrecheck");
    let sim_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &sim_macho);

    let full = preflight_artifact(&app, "app-store").unwrap();
    assert!(!full.ok);
    assert!(!full.simulator_precheck);

    let opts = PreflightOptions {
        simulator_precheck: true,
        ..Default::default()
    };
    let pre = preflight_artifact_with_options(&app, "app-store", opts).unwrap();
    assert!(pre.simulator_precheck);
    assert_eq!(pre.issues.len(), full.issues.len(), "issues stay visible");
    for (before, after) in full.issues.iter().zip(&pre.issues) {
        assert_eq!(before.code, after.code);
        if before.severity == "error" && is_device_archive_only_issue(before) {
            assert_eq!(after.severity, SEVERITY_DEFERRED, "{before:?}");
        } else {
            assert_eq!(after.severity, before.severity, "{before:?}");
        }
    }
    assert_eq!(
        pre.ok,
        !pre.issues.iter().any(|i| i.severity == "error"),
        "{:?}",
        pre.issues
    );
    assert!(pre
        .issues
        .iter()
        .any(|i| i.code == "ITMS-90208" && i.severity == SEVERITY_DEFERRED));
}

#[test]
fn simulator_precheck_rejects_device_builds_and_keeps_min_os_90208_as_error() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "DevicePrecheck");
    let opts = PreflightOptions {
        simulator_precheck: true,
        ..Default::default()
    };
    let err = preflight_artifact_with_options(&app, "app-store", opts).unwrap_err();
    assert!(
        err.to_string().contains("XCLOOM-PREFLIGHT-NOT-SIMULATOR"),
        "{err:#}"
    );

    let min_os = PreflightIssue {
        code: "ITMS-90208".into(),
        severity: "error".into(),
        message: "missing or invalid MinimumOSVersion / LSMinimumSystemVersion ('') in Info.plist"
            .into(),
    };
    assert!(!is_device_archive_only_issue(&min_os));
    let sim_slice = PreflightIssue {
        code: "ITMS-90208".into(),
        severity: "error".into(),
        message: "executable 'A' slice 'arm64' LC_BUILD_VERSION targets simulator platform 'ios-simulator'".into(),
    };
    assert!(is_device_archive_only_issue(&sim_slice));
}

#[test]
fn simulator_precheck_keeps_appex_bundle_id_prefix_as_error_and_defers_team_mismatch() {
    // The bundle-identifier prefix comes from Info.plist, so a simulator build already decides it.
    let prefix = PreflightIssue {
        code: "ITMS-90347".into(),
        severity: "error".into(),
        message: "appex 'Widgets.appex' CFBundleIdentifier 'com.other.widgets' must start with 'com.example.app.'".into(),
    };
    assert!(!is_device_archive_only_issue(&prefix));
    // The TeamIdentifier comes from the signature, which only the device archive has.
    let team = PreflightIssue {
        code: "ITMS-90347".into(),
        severity: "error".into(),
        message: "appex 'Widgets.appex' TeamIdentifier '' does not match host app TeamIdentifier 'TEAM123456'".into(),
    };
    assert!(is_device_archive_only_issue(&team));

    // End to end: a simulator app whose extension has a wrong bundle-id prefix fails the precheck.
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SimAppex");
    let sim_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &sim_macho);
    let appex = app.join("PlugIns").join("Widgets.appex");
    fs::create_dir_all(&appex).unwrap();
    let mut epl = plist::Dictionary::new();
    epl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.unrelated.widgets".into()),
    );
    epl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("Widgets".into()),
    );
    plist::Value::Dictionary(epl)
        .write_xml_nosync(appex.join("Info.plist"))
        .unwrap();
    write_exec_file(&appex.join("Widgets"), &sim_macho);
    let opts = PreflightOptions {
        simulator_precheck: true,
        ..Default::default()
    };
    let pre = preflight_artifact_with_options(&app, "app-store", opts).unwrap();
    let prefix_issue = pre
        .issues
        .iter()
        .find(|i| i.code == "ITMS-90347" && i.message.contains("must start with"))
        .unwrap_or_else(|| panic!("expected bundle-id prefix ITMS-90347: {:?}", pre.issues));
    assert_eq!(prefix_issue.severity, "error");
    assert!(!pre.ok, "{:?}", pre.issues);
}

#[test]
fn preflight_json_emits_summary_counts_and_deserializes_legacy_reports() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SummaryCheck");
    let sim_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &sim_macho);

    let full = preflight_artifact(&app, "app-store").unwrap();
    let full_json = serde_json::to_value(&full).unwrap();
    assert_eq!(full_json["summary"]["passed"], full.checks_passed);
    assert_eq!(
        full_json["summary"]["errors"],
        full.issues.iter().filter(|i| i.severity == "error").count()
    );
    assert_eq!(
        full_json["summary"]["warnings"],
        full.issues
            .iter()
            .filter(|i| i.severity == "warning")
            .count()
    );
    assert_eq!(full_json["summary"]["deferred"], 0);
    assert!(full_json["summary"]["errors"].as_u64().unwrap() > 0);

    let pre = preflight_artifact_with_options(
        &app,
        "app-store",
        PreflightOptions {
            simulator_precheck: true,
            ..Default::default()
        },
    )
    .unwrap();
    let pre_json = serde_json::to_value(&pre).unwrap();
    assert_eq!(pre_json["summary"]["passed"], pre.checks_passed);
    assert_eq!(
        pre_json["summary"]["deferred"],
        pre.issues
            .iter()
            .filter(|i| i.severity == SEVERITY_DEFERRED)
            .count()
    );
    assert!(pre_json["summary"]["deferred"].as_u64().unwrap() > 0);

    // Backwards compatibility: legacy JSON without `summary` still deserializes cleanly.
    let mut legacy_json = full_json.clone();
    legacy_json.as_object_mut().unwrap().remove("summary");
    let decoded: PreflightReport = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(decoded.checks_passed, full.checks_passed);
    assert_eq!(decoded.summary, PreflightSummary::default());
}

#[test]
fn skip_preflight_still_blocks_adhoc_signature_missing_and_development_profiles() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SkipGate");
    fs::remove_file(app.join("embedded.mobileprovision")).unwrap();
    sign_appstore_app_dir(&app, "", false, false);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    let codes: Vec<String> = upload_impossible_issues(&rep)
        .into_iter()
        .map(|i| i.code)
        .collect();
    assert!(
        codes.contains(&"ITMS-90035".to_string()) && codes.contains(&"ITMS-90174".to_string()),
        "{:?}",
        rep.issues
    );
    // Entitlement findings stay skippable.
    assert!(!codes.contains(&"ITMS-90046".to_string()), "{codes:?}");
    let err = format!(
        "{:#}",
        enforce_appstore_upload_gates(&app, true).unwrap_err()
    );
    assert!(
        err.contains("--skip-preflight does not skip these"),
        "{err}"
    );

    // A development profile (devices listed, get-task-allow) is not an App Store profile.
    fs::write(
        app.join("embedded.mobileprovision"),
        xcloom_test_support::cms_signed_data(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date><key>ProvisionedDevices</key><array><string>00008140-000000000000001E</string></array><key>Entitlements</key><dict><key>get-task-allow</key><true/></dict></dict></plist>"),
    )
    .unwrap();
    let rep = preflight_artifact(&app, "app-store").unwrap();
    let dev = rep
        .issues
        .iter()
        .find(|i| i.code == "ITMS-90161")
        .unwrap_or_else(|| panic!("{:?}", rep.issues));
    assert!(
        dev.message.contains("development profile"),
        "{}",
        dev.message
    );
    assert!(is_upload_impossible_issue(dev));
    // Device methods other than app-store accept development profiles.
    let rep = preflight_artifact(&app, "development").unwrap();
    assert!(!rep.issues.iter().any(|i| i.code == "ITMS-90161"));

    // The fixture's App Store-shaped profile passes the profile check.
    write_fixture_profile(&app);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(!rep.issues.iter().any(|i| i.code == "ITMS-90161"));
}

#[test]
fn preflight_scope_populated_formatted_and_legacy_json_deserializes() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "ScopeCheck");

    let normal = preflight_artifact(&app, "app-store").unwrap();
    assert!(!normal.scope.is_empty());
    assert_eq!(normal.scope, PREFLIGHT_SCOPE_NOTE);

    let sim_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&app.join("ValidApp"), &sim_macho);
    let sim = preflight_artifact_with_options(
        &app,
        "app-store",
        PreflightOptions {
            simulator_precheck: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!sim.scope.is_empty());
    assert_eq!(sim.scope, PREFLIGHT_SCOPE_NOTE);

    let human = format_preflight_human(&normal);
    assert!(
        human.starts_with("preflight failed (app-store rules): "),
        "unexpected header: {human}"
    );
    assert!(
        human.contains("  [ERROR] ITMS-90035: "),
        "expected formatted issue line: {human}"
    );
    assert!(
        human.contains(&format!("  scope: {PREFLIGHT_SCOPE_NOTE}\n")),
        "expected scope footer line: {human}"
    );

    let mut no_scope = normal.clone();
    no_scope.scope.clear();
    assert!(
        !format_preflight_human(&no_scope).contains("  scope: "),
        "empty scope must omit scope footer"
    );

    let mut legacy_json = serde_json::to_value(&normal).unwrap();
    assert_eq!(legacy_json["scope"], PREFLIGHT_SCOPE_NOTE);
    legacy_json.as_object_mut().unwrap().remove("scope");
    let decoded: PreflightReport = serde_json::from_value(legacy_json).unwrap();
    assert!(decoded.scope.is_empty());
    assert_eq!(decoded.bundle_id, normal.bundle_id);
}

#[test]
fn preflight_framework_and_appex_enforce_adhoc_apple_chain_team_id_and_expiry() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_with_ou_der, CodeSignPrivateKey};

    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "StrictSubBundles");

    // 1. Embedded framework signed ad-hoc MUST be rejected for App Store.
    let fw_adhoc = app.join("Frameworks/AdhocKit.framework");
    fs::create_dir_all(&fw_adhoc).unwrap();
    let fw_macho = build_macho_64_with_bv(
        0x0100_000C,
        6,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&fw_adhoc.join("AdhocKit"), &fw_macho);
    let mut fw_pl = plist::Dictionary::new();
    fw_pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.adhockit".into()),
    );
    fw_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("AdhocKit".into()),
    );
    plist::Value::Dictionary(fw_pl)
        .write_xml_nosync(fw_adhoc.join("Info.plist"))
        .unwrap();
    sign_app_tree_pure(
        &fw_adhoc,
        "TEAM123456",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
    )
    .unwrap();

    // 2. Embedded framework signed with a non-Apple self-signed cert AND mismatched Team ID MUST emit both ITMS-90035 and ITMS-90347.
    let fw_bad = app.join("Frameworks/BadCertKit.framework");
    fs::create_dir_all(&fw_bad).unwrap();
    write_exec_file(&fw_bad.join("BadCertKit"), &fw_macho);
    let mut fw_pl2 = plist::Dictionary::new();
    fw_pl2.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.badcertkit".into()),
    );
    fw_pl2.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("BadCertKit".into()),
    );
    plist::Value::Dictionary(fw_pl2)
        .write_xml_nosync(fw_bad.join("Info.plist"))
        .unwrap();
    let other_key = CodeSignPrivateKey::generate_p256();
    let other_cert = build_self_signed_x509_cert_with_ou_der(
        &other_key,
        1,
        "Apple Distribution: Other",
        "OTHERTEAM9",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let other_mat = SigningMaterial::from_der_and_key(vec![other_cert], other_key).unwrap();
    sign_app_tree_pure(&fw_bad, "OTHERTEAM9", &BTreeMap::new(), &other_mat).unwrap();

    // 3. Embedded .appex signed with self-signed CMS cert + expired embedded.mobileprovision MUST emit ITMS-90035 (chain) + ITMS-90165 (expired).
    let appex = app.join("PlugIns/WidgetExt.appex");
    fs::create_dir_all(&appex).unwrap();
    write_exec_file(&appex.join("WidgetExt"), &fw_macho);
    let mut epl = plist::Dictionary::new();
    epl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.valid.widget".into()),
    );
    epl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("WidgetExt".into()),
    );
    epl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    plist::Value::Dictionary(epl)
        .write_xml_nosync(appex.join("Info.plist"))
        .unwrap();
    let expired_cms = xcloom_test_support::cms_signed_data(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2020-01-01T00:00:00Z</date></dict></plist>");
    fs::write(appex.join("embedded.mobileprovision"), &expired_cms).unwrap();
    let ext_key = CodeSignPrivateKey::generate_p256();
    let ext_cert = build_self_signed_x509_cert_with_ou_der(
        &ext_key,
        2,
        "Apple Distribution: Main",
        "TEAM123456",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let ext_mat = SigningMaterial::from_der_and_key(vec![ext_cert], ext_key).unwrap();
    let mut ext_ent = plist::Dictionary::new();
    ext_ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.example.valid.widget".into()),
    );
    let mut ext_ents = BTreeMap::new();
    ext_ents.insert(appex.clone(), ext_ent);
    sign_app_tree_pure(&appex, "TEAM123456", &ext_ents, &ext_mat).unwrap();

    let mut fw_checks = 0usize;
    let mut fw_issues = Vec::new();
    super::signing_checks::check_framework_signing_appstore(
        &fw_adhoc,
        "AdhocKit.framework",
        "TEAM123456",
        &mut fw_checks,
        &mut fw_issues,
    );
    assert!(
        fw_issues
            .iter()
            .any(|i| i.code == "ITMS-90035" && i.message.contains("ad-hoc signature")),
        "ad-hoc framework must fail ITMS-90035: {fw_issues:?}"
    );

    let mut fw2_issues = Vec::new();
    super::signing_checks::check_framework_signing_appstore(
        &fw_bad,
        "BadCertKit.framework",
        "TEAM123456",
        &mut fw_checks,
        &mut fw2_issues,
    );
    assert!(
        fw2_issues.iter().any(
            |i| i.code == "ITMS-90035" && i.message.contains("does not chain to an Apple root")
        ),
        "untrusted CMS framework must fail ITMS-90035: {fw2_issues:?}"
    );
    assert!(
        fw2_issues
            .iter()
            .any(|i| i.code == "ITMS-90347" && i.message.contains("OTHERTEAM9")),
        "mismatched framework team must fail ITMS-90347: {fw2_issues:?}"
    );

    let mut ext_checks = 0usize;
    let mut ext_issues = Vec::new();
    super::signing_checks::check_appex_signing(
        &appex,
        "WidgetExt.appex",
        "com.example.valid.widget",
        "TEAM123456",
        false,
        ExportMethod::AppStore,
        Some(&appex.join("WidgetExt")),
        &mut ext_checks,
        &mut ext_issues,
    );
    assert!(
        ext_issues.iter().any(
            |i| i.code == "ITMS-90035" && i.message.contains("does not chain to an Apple root")
        ),
        "untrusted appex CMS must fail ITMS-90035: {ext_issues:?}"
    );
    assert!(
        ext_issues
            .iter()
            .any(|i| i.code == "ITMS-90165" && i.message.contains("expired")),
        "expired appex profile must fail ITMS-90165: {ext_issues:?}"
    );

    // 4. macOS appex with expired `Contents/embedded.provisionprofile` MUST also emit ITMS-90165.
    let mac_ext = td.path().join("MacExt.appex");
    fs::create_dir_all(mac_ext.join("Contents/MacOS")).unwrap();
    let mac_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(1), // PLATFORM_MACOS
        pack_apple_ver(14, 0, 0),
        pack_apple_ver(15, 0, 0),
    );
    write_exec_file(&mac_ext.join("Contents/MacOS/MacExt"), &mac_macho);
    let mut mpl = plist::Dictionary::new();
    mpl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.mac.ext".into()),
    );
    mpl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("MacExt".into()),
    );
    plist::Value::Dictionary(mpl)
        .write_xml_nosync(mac_ext.join("Contents/Info.plist"))
        .unwrap();
    fs::write(
        mac_ext.join("Contents/embedded.provisionprofile"),
        expired_cms,
    )
    .unwrap();
    sign_app_tree_pure(&mac_ext, "TEAM123456", &BTreeMap::new(), &ext_mat).unwrap();
    let mut mac_ext_issues = Vec::new();
    super::signing_checks::check_appex_signing(
        &mac_ext,
        "MacExt.appex",
        "com.example.mac.ext",
        "TEAM123456",
        true,
        ExportMethod::AppStore,
        Some(&mac_ext.join("Contents/MacOS/MacExt")),
        &mut ext_checks,
        &mut mac_ext_issues,
    );
    assert!(
        mac_ext_issues
            .iter()
            .any(|i| i.code == "ITMS-90165" && i.message.contains("expired")),
        "expired macOS Contents/embedded.provisionprofile must fail ITMS-90165: {mac_ext_issues:?}"
    );
}

#[test]
fn preflight_itms_90208_appex_newer_os_is_warning_not_hard_error() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "WidgetNewerOs");
    let appex = app.join("PlugIns/ControlWidget.appex");
    fs::create_dir_all(&appex).unwrap();

    // Host app is iOS 18.0; extension targets iOS 18.4 (both Info.plist and LC_BUILD_VERSION).
    let ext_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 4, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&appex.join("ControlWidget"), &ext_macho);
    let mut epl = plist::Dictionary::new();
    epl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.valid.widget".into()),
    );
    epl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("ControlWidget".into()),
    );
    epl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.4".into()),
    );
    plist::Value::Dictionary(epl)
        .write_xml_nosync(appex.join("Info.plist"))
        .unwrap();
    write_fixture_profile(&appex);
    sign_appstore_app_dir(&appex, "TEAM123456", false, true);

    let rep = preflight_artifact(&app, "app-store").unwrap();
    let ext_90208: Vec<&PreflightIssue> = rep
        .issues
        .iter()
        .filter(|i| i.code == "ITMS-90208" && i.message.contains("ControlWidget.appex"))
        .collect();
    assert!(
        !ext_90208.is_empty(),
        "expected ITMS-90208 advisory warning for newer-OS appex: {:?}",
        rep.issues
    );
    assert!(
        ext_90208.iter().all(|i| i.severity == "warning"),
        "appex newer-OS ITMS-90208 must be downgraded to warning, got: {ext_90208:?}"
    );
}

#[test]
fn preflight_signing_checks_verify_app_id_developer_certs_and_entitlement_subset() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_with_ou_der, CodeSignPrivateKey};

    fn build_cms_profile(
        team_id: &str,
        app_id_pattern: &str,
        certs_der: &[&[u8]],
        extra_ent: &[(&str, plist::Value)],
    ) -> Vec<u8> {
        let mut ent = plist::Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            plist::Value::String(app_id_pattern.into()),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            plist::Value::String(team_id.into()),
        );
        ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
        for (k, v) in extra_ent {
            ent.insert((*k).into(), v.clone());
        }
        let mut root = plist::Dictionary::new();
        root.insert("UUID".into(), plist::Value::String("PROF-CHECK-1".into()));
        root.insert("Name".into(), plist::Value::String("Dev Profile".into()));
        root.insert(
            "TeamIdentifier".into(),
            plist::Value::Array(vec![plist::Value::String(team_id.into())]),
        );
        root.insert(
            "ApplicationIdentifierPrefix".into(),
            plist::Value::Array(vec![plist::Value::String(team_id.into())]),
        );
        root.insert(
            "ExpirationDate".into(),
            plist::Value::Date(plist::Date::from(
                std::time::SystemTime::now() + std::time::Duration::from_secs(90 * 86_400),
            )),
        );
        root.insert(
            "ProvisionedDevices".into(),
            plist::Value::Array(vec![plist::Value::String("UDID-001".into())]),
        );
        root.insert(
            "DeveloperCertificates".into(),
            plist::Value::Array(
                certs_der
                    .iter()
                    .map(|c| plist::Value::Data(c.to_vec()))
                    .collect(),
            ),
        );
        root.insert("Entitlements".into(), plist::Value::Dictionary(ent));
        let mut xml = Vec::new();
        plist::Value::Dictionary(root)
            .to_writer_xml(&mut xml)
            .unwrap();

        xcloom_test_support::cms_signed_data(&xml)
    }

    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "SignChecks");
    let key1 = CodeSignPrivateKey::generate_p256();
    let cert1 = build_self_signed_x509_cert_with_ou_der(
        &key1,
        1,
        "Apple Development: Cert1 (TEAM123456)",
        "TEAM123456",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let mat1 = SigningMaterial::from_der_and_key(vec![cert1.clone()], key1).unwrap();

    let key2 = CodeSignPrivateKey::generate_p256();
    let cert2 = build_self_signed_x509_cert_with_ou_der(
        &key2,
        2,
        "Apple Development: Cert2 (TEAM123456)",
        "TEAM123456",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();

    // 1. Valid matching cert + matching application-identifier + subset entitlements -> passes development preflight.
    let good_prof = build_cms_profile(
        "TEAM123456",
        "TEAM123456.com.example.valid",
        &[&cert1],
        &[(
            "com.apple.security.application-groups",
            plist::Value::Array(vec![plist::Value::String("group.com.example.ok".into())]),
        )],
    );
    fs::write(app.join("embedded.mobileprovision"), &good_prof).unwrap();
    let mut good_ent = plist::Dictionary::new();
    good_ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.example.valid".into()),
    );
    good_ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("TEAM123456".into()),
    );
    good_ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    good_ent.insert(
        "com.apple.security.application-groups".into(),
        plist::Value::Array(vec![plist::Value::String("group.com.example.ok".into())]),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.clone(), good_ent);
    sign_app_tree_pure(&app, "TEAM123456", &ent_map, &mat1).unwrap();
    let ok_rep = preflight_artifact(&app, "development").unwrap();
    assert!(
        ok_rep.ok,
        "expected clean development preflight: {:?}",
        ok_rep.issues
    );

    // 2. Mismatched application-identifier + ungranted entitlement + cert NOT in DeveloperCertificates -> all caught!
    let mismatched_prof = build_cms_profile(
        "TEAM123456",
        "TEAM123456.com.example.valid",
        &[&cert2], // cert1 is NOT in DeveloperCertificates!
        &[],
    );
    fs::write(app.join("embedded.mobileprovision"), &mismatched_prof).unwrap();
    let mut bad_ent = plist::Dictionary::new();
    bad_ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.example.wrong".into()),
    );
    bad_ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("TEAM123456".into()),
    );
    bad_ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    bad_ent.insert(
        "com.apple.developer.healthkit".into(),
        plist::Value::Boolean(true),
    );
    let mut bad_map = BTreeMap::new();
    bad_map.insert(app.clone(), bad_ent);
    sign_app_tree_pure(&app, "TEAM123456", &bad_map, &mat1).unwrap();

    let bad_rep = preflight_artifact(&app, "development").unwrap();
    assert!(!bad_rep.ok);
    assert!(
        bad_rep.issues.iter().any(|i| i.code == "ITMS-90046"
            && i.severity == "error"
            && i.message
                .contains("does not match expected 'TEAM123456.com.example.valid'")),
        "missing application-identifier mismatch check: {:?}",
        bad_rep.issues
    );
    assert!(
        bad_rep.issues.iter().any(|i| i.code == "ITMS-90035"
            && i.severity == "error"
            && i.message
                .contains("is not listed in embedded provisioning profile")
            && is_upload_impossible_issue(i)),
        "missing DeveloperCertificates check: {:?}",
        bad_rep.issues
    );
    assert!(
        bad_rep.issues.iter().any(|i| i.code == "ITMS-90046"
            && i.severity == "error"
            && i.message.contains("com.apple.developer.healthkit")),
        "missing entitlement-subset check: {:?}",
        bad_rep.issues
    );
}

#[test]
fn preflight_inspects_extensionkit_appex_inside_extensions_dir() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "ExtKitPreflight");
    let appex = app.join("Extensions/SampleCaptureExt.appex");
    fs::create_dir_all(&appex).unwrap();

    // 1. Mismatched bundle ID + simulator slice inside `Extensions/*.appex` must be caught.
    let sim_ext_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&appex.join("SampleCaptureExt"), &sim_ext_macho);
    let mut epl = plist::Dictionary::new();
    epl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.other.capture".into()),
    );
    epl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("SampleCaptureExt".into()),
    );
    epl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    plist::Value::Dictionary(epl.clone())
        .write_xml_nosync(appex.join("Info.plist"))
        .unwrap();
    sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();

    let bad_rep = preflight_artifact(&app, "app-store").unwrap();
    assert_preflight_has_code(&bad_rep, "ITMS-90347");
    assert!(
        bad_rep.issues.iter().any(|i| {
            i.message.contains("SampleCaptureExt.appex") && i.message.contains("must start with")
        }),
        "preflight must report ITMS-90347 for Extensions/SampleCaptureExt.appex: {:?}",
        bad_rep.issues
    );
    assert!(
        bad_rep.issues.iter().any(|i| {
            i.message.contains("SampleCaptureExt.appex") && i.message.contains("simulator")
        }),
        "preflight must inspect Mach-O platform slices inside Extensions/SampleCaptureExt.appex: {:?}",
        bad_rep.issues
    );

    // 2. Fix bundle ID prefix + switch to iOS device arm64 slice -> ITMS-90347 & simulator errors vanish.
    let ios_ext_macho = build_macho_64_with_bv(
        0x0100_000C,
        2,
        Some(PLATFORM_IOS),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    write_exec_file(&appex.join("SampleCaptureExt"), &ios_ext_macho);
    epl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.valid.capture".into()),
    );
    plist::Value::Dictionary(epl)
        .write_xml_nosync(appex.join("Info.plist"))
        .unwrap();
    sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();

    let fixed_rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        !fixed_rep.issues.iter().any(|i| i.code == "ITMS-90347"),
        "properly prefixed Extensions/*.appex must pass ITMS-90347: {:?}",
        fixed_rep.issues
    );
    assert!(
        !fixed_rep.issues.iter().any(|i| {
            i.message.contains("SampleCaptureExt.appex") && i.message.contains("simulator")
        }),
        "device-slice Extensions/*.appex must not trigger simulator-slice error: {:?}",
        fixed_rep.issues
    );
}

#[test]
fn preflight_development_simulator_unsigned_or_linker_signed_nested_framework_stays_hard_error() {
    let td = tempfile::tempdir().unwrap();
    let write_min_plist = |dir: &Path, bid: &str, exe: &str, pkg_type: &str| {
        let mut pl = plist::Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String(exe.into()),
        );
        pl.insert(
            "CFBundlePackageType".into(),
            plist::Value::String(pkg_type.into()),
        );
        pl.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.0".into()),
        );
        pl.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
        pl.insert(
            "MinimumOSVersion".into(),
            plist::Value::String("18.0".into()),
        );
        plist::Value::Dictionary(pl)
            .write_xml_nosync(dir.join("Info.plist"))
            .unwrap();
    };

    let sim_exec_bytes = build_macho_64_with_bv(
        0x0100_000C,
        2, // MH_EXECUTE
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );
    let sim_dylib_bytes = build_macho_64_with_bv(
        0x0100_000C,
        6, // MH_DYLIB
        Some(PLATFORM_IOSSIMULATOR),
        pack_apple_ver(18, 0, 0),
        pack_apple_ver(18, 5, 0),
    );

    let sim_app = td.path().join("SealedSimHost.app");
    let fw_dir = sim_app.join("Frameworks/Sub.framework");
    fs::create_dir_all(&fw_dir).unwrap();
    write_min_plist(&sim_app, "com.example.sealedsim", "SealedSimHost", "APPL");
    write_exec_file(&sim_app.join("SealedSimHost"), &sim_exec_bytes);
    write_min_plist(&fw_dir, "com.example.sealedsim.sub", "Sub", "FMWK");
    let fw_bin = fw_dir.join("Sub");
    write_exec_file(&fw_bin, &sim_dylib_bytes);

    // Baseline: properly sealed top-level simulator .app whose CodeResources seals the nested
    // `Frameworks/Sub.framework` by `cdhash` (matching Apple `codesign`), so verification descends
    // into the nested code item via `verify_signature_pure_with_enclosing_root`.
    sign_single_item_pure(&fw_dir, "", None, &SigningMaterial::AdHoc).unwrap();
    let fw_rep = xcloom_sign::verify_signature_pure(&fw_dir).unwrap();
    let fw_cdhash_20 = hex::decode(&fw_rep.cdhash_sha256[..40]).unwrap();
    let mut nested_entry = plist::Dictionary::new();
    nested_entry.insert("cdhash".into(), plist::Value::Data(fw_cdhash_20));
    let mut files2 = plist::Dictionary::new();
    files2.insert(
        "Frameworks/Sub.framework".into(),
        plist::Value::Dictionary(nested_entry),
    );
    let mut cr_root = plist::Dictionary::new();
    cr_root.insert(
        "files".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    cr_root.insert("files2".into(), plist::Value::Dictionary(files2));
    cr_root.insert(
        "rules".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    cr_root.insert(
        "rules2".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    fs::create_dir_all(sim_app.join("_CodeSignature")).unwrap();
    plist::Value::Dictionary(cr_root)
        .write_xml_nosync(sim_app.join("_CodeSignature/CodeResources"))
        .unwrap();
    xcloom_sign::sign_single_item_reusing_code_resources_pure(
        &sim_app,
        "",
        None,
        &SigningMaterial::AdHoc,
    )
    .unwrap();
    let baseline = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        baseline.ok,
        "properly sealed simulator app + nested framework must pass: {:?}",
        baseline.issues
    );

    // 1. Overwrite the nested framework binary with an unsigned simulator Mach-O
    //    (MissingCodeSignature inside nested code item). Must stay a hard ITMS-90035 error!
    write_exec_file(&fw_bin, &sim_dylib_bytes);
    let unsigned_rep = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        !unsigned_rep.ok,
        "sealed simulator app with unsigned nested framework must fail development preflight: {:?}",
        unsigned_rep.issues
    );
    assert!(
        unsigned_rep.issues.iter().any(|i| {
            i.code == "ITMS-90035"
                && i.severity == "error"
                && i.message
                    .contains("verifying nested code item Frameworks/Sub.framework")
        }),
        "expected hard ITMS-90035 error from nested code item verifier, got: {:?}",
        unsigned_rep.issues
    );
    assert!(
        !unsigned_rep
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90035" && i.severity == "warning"),
        "nested framework signature failure must NOT be downgraded to a warning: {:?}",
        unsigned_rep.issues
    );

    // 2. Replace nested framework binary with a standalone linker-signed Mach-O (missing bundle
    //    Info.plist slot -1 & CodeResources). Must ALSO remain a hard ITMS-90035 error!
    let _ = fs::remove_dir_all(fw_dir.join("_CodeSignature"));
    write_exec_file(&fw_bin, &sim_dylib_bytes);
    sign_single_item_pure(&fw_bin, "", None, &SigningMaterial::AdHoc).unwrap();
    let linker_signed_rep = preflight_artifact(&sim_app, "development").unwrap();
    assert!(
        !linker_signed_rep.ok,
        "sealed simulator app with linker-signed nested framework must fail development preflight: {:?}",
        linker_signed_rep.issues
    );
    assert!(
        linker_signed_rep.issues.iter().any(|i| {
            i.code == "ITMS-90035"
                && i.severity == "error"
                && i.message
                    .contains("verifying nested code item Frameworks/Sub.framework")
        }),
        "expected hard ITMS-90035 error for linker-signed nested framework, got: {:?}",
        linker_signed_rep.issues
    );
    assert!(
        !linker_signed_rep
            .issues
            .iter()
            .any(|i| i.code == "ITMS-90035" && i.severity == "warning"),
        "linker-signed nested framework must NOT be downgraded to a warning: {:?}",
        linker_signed_rep.issues
    );
}
