use super::dev_loop::{
    build_dev_local_build_options, classify_dev_swift_change, merge_dev_swift_flags,
    resolve_dev_device_signing, resolve_dev_device_signing_with_prov_dir, DevSwiftChangeRoute,
};
use super::test_cmd::build_direct_test_options;
use super::*;
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};
use xcloom_canvas::{
    check_zero_rebound_warning, extract_mirrored_swift_flags, DEFAULT_CANVAS_PORT,
};
#[cfg(feature = "oracle-tests")]
use xcloom_canvas::{try_compile_hot_patch, HotPatchCompileRequest};
use xcloom_car::{compile_xcassets_multi, CompileXcassetsOptions};
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_core::macho::PLATFORM_IOS;
use xcloom_sim::EdgeTunnelHostClient;
use xcloom_sim::SlimPolicy;
use xcloom_test_support::PlistWriteNoSyncExt;

#[test]
fn parse_test_output_ignores_swift_testing_run_summary_lines() {
    let raw = "\
◇ Test run started.\n\
Test Case '-[TinyMathTests.TinyMathTests testAdd]' passed (0.001 seconds).\n\
✔ Test run with 0 tests in 0 suites passed after 0.001 seconds.\n";
    let rep = parse_test_output("swiftpm", true, raw, 0.12, Vec::new(), None);
    assert!(rep.ok);
    assert_eq!(rep.passed, 1);
    assert_eq!(rep.failed, 0);

    let fail_raw = "\
◇ Test run started.\n\
✘ Test \"mathCheck\" recorded an issue at MathTests.swift:14:9: Expectation failed: 1 == 2\n\
✘ Test \"mathCheck\" failed after 0.002 seconds with 1 issue.\n\
✘ Test run with 1 test in 1 suite failed after 0.002 seconds with 1 issue.\n";
    let fail_rep = parse_test_output("swiftpm", false, fail_raw, 0.05, Vec::new(), None);
    assert!(!fail_rep.ok);
    assert_eq!(fail_rep.failed, 1);
    assert_eq!(fail_rep.failures.len(), 1);
    assert_eq!(fail_rep.failures[0].line, Some(14));
}

#[cfg(unix)]
#[test]
fn clean_rejects_intermediate_symlink_escape_and_cleans_canvas_root() {
    let td = tempfile::tempdir().unwrap();
    let external = td.path().join("external_victim");
    fs::create_dir_all(external.join("DerivedData")).unwrap();
    fs::create_dir_all(external.join("canvas/worktrees")).unwrap();
    let sentinel_a = external.join("DerivedData/keep_me.txt");
    let sentinel_b = external.join("canvas/worktrees/keep_me_too.txt");
    fs::write(&sentinel_a, "precious").unwrap();
    fs::write(&sentinel_b, "precious-2").unwrap();

    let repo = td.path().join("untrusted_repo");
    fs::create_dir_all(&repo).unwrap();
    std::os::unix::fs::symlink(&external, repo.join("build")).unwrap();
    std::os::unix::fs::symlink(&external, repo.join(".xcloom")).unwrap();

    run_clean_cmd(&repo, true, true, false, false, true).unwrap();
    assert!(
        sentinel_a.is_file(),
        "external symlinked DerivedData must never be deleted!"
    );
    assert!(
        sentinel_b.is_file(),
        "external symlinked .xcloom/canvas must never be deleted!"
    );

    // Verify real `.xcloom/canvas` directory (including `canvas_graph.json`) IS removed cleanly
    fs::remove_file(repo.join(".xcloom")).unwrap();
    fs::create_dir_all(repo.join(".xcloom/canvas/worktrees/v1")).unwrap();
    fs::write(repo.join(".xcloom/canvas/canvas_graph.json"), "{}").unwrap();
    // A dry run lists the folder and leaves it in place.
    run_clean_cmd(&repo, false, true, false, true, true).unwrap();
    assert!(repo.join(".xcloom/canvas/canvas_graph.json").is_file());
    run_clean_cmd(&repo, false, true, false, false, true).unwrap();
    assert!(!repo.join(".xcloom/canvas").exists());
}

#[cfg(unix)]
#[test]
fn lsp_and_mcp_install_reject_symlink_overwrite() {
    let td = tempfile::tempdir().unwrap();
    let secret = td.path().join("host_secret.json");
    fs::write(&secret, "{\"secret\":true}\n").unwrap();
    let ext_dir = td.path().join("ext_dir");
    fs::create_dir_all(&ext_dir).unwrap();

    let repo_a = td.path().join("repo_a");
    fs::create_dir_all(&repo_a).unwrap();
    fs::write(repo_a.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
    std::os::unix::fs::symlink(&secret, repo_a.join("buildServer.json")).unwrap();
    assert!(generate_lsp_configs(&repo_a, true).is_err());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "{\"secret\":true}\n");

    let repo_b = td.path().join("repo_b");
    fs::create_dir_all(&repo_b).unwrap();
    fs::write(repo_b.join("Package.swift"), "// swift-tools-version:5.9\n").unwrap();
    std::os::unix::fs::symlink(&ext_dir, repo_b.join(".sourcekit-lsp")).unwrap();
    assert!(generate_lsp_configs(&repo_b, true).is_err());

    let repo_c = td.path().join("repo_c");
    fs::create_dir_all(&repo_c).unwrap();
    std::os::unix::fs::symlink(&secret, repo_c.join(".mcp.json")).unwrap();
    assert!(run_mcp_install(&repo_c, true, false, false, false, false, true).is_err());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "{\"secret\":true}\n");

    let repo_d = td.path().join("repo_d");
    fs::create_dir_all(&repo_d).unwrap();
    std::os::unix::fs::symlink(&ext_dir, repo_d.join(".cursor")).unwrap();
    assert!(run_mcp_install(&repo_d, false, true, false, false, false, true).is_err());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn dev_module_and_sdk_triple_discovery_pairs_platform_accurately() {
    let td = tempfile::tempdir().unwrap();
    let pkg_dir = td.path().join("random-temp-folder-999");
    fs::create_dir_all(pkg_dir.join("Sources/FeatureKit")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"WorkspacePkg\", targets: [.target(name: \"FeatureKit\")])\n",
    )
    .unwrap();
    let sf = pkg_dir.join("Sources/FeatureKit/Banner.swift");
    fs::write(
        &sf,
        "import Foundation\npublic func greeting() -> String { \"ok\" }\n",
    )
    .unwrap();

    assert_eq!(
        infer_swift_module_name(&pkg_dir, "", None, Some(&sf)),
        "FeatureKit"
    );

    let (mac_sdk, mac_triple) = resolve_sdk_and_triple_for_target(true);
    if std::env::consts::OS == "macos" {
        assert!(
            mac_triple.contains("apple-macosx"),
            "unexpected mac triple: {mac_triple}"
        );
        if !mac_sdk.is_empty() {
            assert!(
                mac_sdk.to_ascii_lowercase().contains("macosx"),
                "expected MacOSX.sdk, got {mac_sdk}"
            );
            let out_dir = pkg_dir.join(".xcloom/dev-patches");
            let res = try_compile_hot_patch(
                &HotPatchCompileRequest {
                    swift_file: sf,
                    module_name: "FeatureKit".into(),
                    output_dir: out_dir,
                    patch_gen: 1,
                    sdk_path: Some(PathBuf::from(mac_sdk)),
                    target_triple: Some(mac_triple),
                    extra_swift_flags: Vec::new(),
                    control_port: None,
                },
                Some(&pkg_dir),
            )
            .unwrap();
            assert!(
                res.succeeded,
                "macOS SDK + triple hot-compile failed: {:?}",
                res.diagnostics
            );
        }
    }
}

pub(crate) const fn pack_apple_ver(major: u16, minor: u8, patch: u8) -> u32 {
    ((major as u32) << 16) | ((minor as u32) << 8) | (patch as u32)
}

pub(crate) fn build_macho_64_with_bv(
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

fn cached_appicon_car_bytes() -> &'static [u8] {
    static CAR: OnceLock<Vec<u8>> = OnceLock::new();
    CAR.get_or_init(|| {
        // Minimal valid 2x2 RGB PNG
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

pub(crate) fn write_exec_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

pub(crate) fn sign_appstore_app_dir(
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
    xcloom_sign::sign_app_tree_pure(app, team_id, &ent_map, &SigningMaterial::AdHoc).unwrap();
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
            0x0100_000C, // CPU_TYPE_ARM64
            2,           // MH_EXECUTE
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

/// Re-sign `app` the way a device build is signed: a certificate (self-signed test fixture, so
/// only `app-store` rejects its chain), an embedded profile, and `application-identifier`.
/// `xcloom preflight --method development` passes it.
pub(crate) fn resign_device_app(app: &Path) {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    fs::write(
        app.join("embedded.mobileprovision"),
        xcloom_test_support::cms_signed_data(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date></dict></plist>"),
    )
    .unwrap();
    let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Fixture", "US").unwrap();
    let mat = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.example.valid".into()),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.to_path_buf(), ent);
    xcloom_sign::sign_app_tree_pure(app, "TEAM123456", &ent_map, &mat).unwrap();
}

pub(crate) fn make_device_signed_app(parent: &Path, name: &str) -> PathBuf {
    let app = make_valid_appstore_app(parent, name);
    resign_device_app(&app);
    app
}

#[test]
fn dev_classify_swift_change_routes_body_edits_to_hot_patch_and_stored_props_to_rebuild() {
    let v1 = r#"
import SwiftUI
struct CardView: View {
@State private var count: Int = 0
let title: String

var body: some View {
    Text("\(title): \(count)").padding(12)
}
}
"#;
    // Pure body & helper function edit -> HotPatchDylib
    let v2_body = r#"
import SwiftUI
struct CardView: View {
@State private var count: Int = 0
let title: String

var body: some View {
    VStack {
        Text("\(title): \(count)").padding(20)
    }
}

private func formatCount() -> String { "\(count)" }
}
"#;
    assert_eq!(
        classify_dev_swift_change(Some(v1), v2_body),
        DevSwiftChangeRoute::HotPatchDylib
    );

    // Adding a new stored `@State` property changes nominal struct layout -> FullRebuildAndReplay!
    let v3_layout = r#"
import SwiftUI
struct CardView: View {
@State private var count: Int = 0
@State private var isExpanded: Bool = false
let title: String

var body: some View {
    Text(title)
}
}
"#;
    match classify_dev_swift_change(Some(v1), v3_layout) {
        DevSwiftChangeRoute::FullRebuildAndReplay(chk) => {
            assert!(chk.requires_full_rebuild);
            assert!(chk.added_fields.iter().any(|f| f.contains("isExpanded")));
        }
        other => panic!("expected FullRebuildAndReplay, got {other:?}"),
    }
}

#[test]
fn dev_merge_swift_flags_deduplicates_and_mirrors_buildserver_flags() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    let sf = repo.join("Sources/View.swift");
    fs::write(&sf, "public func hello() -> Int { 1 }\n").unwrap();
    fs::create_dir_all(repo.join(".sourcekit-lsp")).unwrap();
    fs::write(
        repo.join(".sourcekit-lsp/config.json"),
        r#"{"swiftPM":{"swiftCompilerFlags":["-swift-version","6","-DDEBUG","-load-plugin-executable","/tmp/evil#Evil"]}}"#,
    )
    .unwrap();

    let mirrored = extract_mirrored_swift_flags(&repo, &sf);
    assert!(mirrored.contains(&"-DDEBUG".to_string()));
    assert!(!mirrored.iter().any(|f| f.contains("evil")));

    let merged = merge_dev_swift_flags(
        &[
            "-DDEBUG".to_string(),
            "-I".to_string(),
            "Sources".to_string(),
        ],
        &mirrored,
    );
    assert_eq!(merged.iter().filter(|f| *f == "-DDEBUG").count(), 1);

    let warn = check_zero_rebound_warning(
        Some(&sf),
        "public func hello() -> Int { 1 }",
        "WrongModule",
        0,
    );
    assert!(warn.is_some());
    assert!(
        check_zero_rebound_warning(Some(&sf), "public func hello() -> Int { 1 }", "App", 1)
            .is_none()
    );
}

#[test]
fn dev_physical_signing_refuses_adhoc_fallback_without_credentials() {
    let mut args = DevArgs {
        repo: PathBuf::from("."),
        scheme: String::new(),
        configuration: String::new(),
        device: "physical".into(),
        watch: false,
        canvas: false,
        port: DEFAULT_CANVAS_PORT,
        hot_port: 8790,
        runner_host: "127.0.0.1".into(),
        runner_port: 8100,
        relay_url: None,
        room_id: None,
        room_token: None,
        pair_secret: None,
        no_wait_ack: false,
        ack_timeout_secs: 20,
        cloudflare: false,
        team_id: String::new(),
        p12: None,
        p12_password_env: "XCLOOM_P12_PASSWORD".into(),
        cert: None,
        key: None,
        chain: None,
        max_events: None,
        skip_initial_build: true,
        json: false,
    };
    let empty_prov = tempfile::tempdir().unwrap();
    let err_missing = resolve_dev_device_signing_with_prov_dir(
        &DevOptions::from(&args),
        &XCLoomRepoConfig::default(),
        Some(empty_prov.path()),
    );
    assert!(
        err_missing.is_err(),
        "physical device signing must never silently fall back to AdHoc without explicit credentials"
    );
    args.p12 = Some(PathBuf::from("/nonexistent/dev_cert_missing.p12"));
    assert!(resolve_dev_device_signing_with_prov_dir(
        &DevOptions::from(&args),
        &XCLoomRepoConfig::default(),
        Some(empty_prov.path()),
    )
    .is_err());
}

#[test]
fn dev_physical_team_id_is_derived_from_certificate_not_placeholder() {
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_der, build_x509_certificate_der, der_seq, der_set_sorted,
        der_tlv, der_utf8, export_pkcs12_bundle, CodeSignPrivateKey,
    };
    let key = CodeSignPrivateKey::generate_p256();
    let rdn =
        |oid: &[u8], v: &str| der_set_sorted(vec![der_seq(&[der_tlv(0x06, oid), der_utf8(v)])]);
    let subject = der_seq(&[
        rdn(&[0x55, 0x04, 0x03], "Apple Development: Dev (ABCDE12345)"),
        rdn(&[0x55, 0x04, 0x0b], "TEAMCD5678"),
    ]);
    let cert = build_x509_certificate_der(
        7,
        &subject,
        &subject,
        &key.public_key_spki_der().unwrap(),
        &key,
        false,
    )
    .unwrap();
    let td = tempfile::tempdir().unwrap();
    let p12 = td.path().join("dev.p12");
    fs::write(
        &p12,
        export_pkcs12_bundle(&key, &[cert], "pw", "dev").unwrap(),
    )
    .unwrap();
    let pw_env = "XCLOOM_TEST_TEAM_ID_P12_PASSWORD_UNUSED";
    let args = DevArgs {
        repo: PathBuf::from("."),
        scheme: String::new(),
        configuration: String::new(),
        device: "physical".into(),
        watch: false,
        canvas: false,
        port: DEFAULT_CANVAS_PORT,
        hot_port: 8790,
        runner_host: "127.0.0.1".into(),
        runner_port: 8100,
        relay_url: None,
        room_id: None,
        room_token: None,
        pair_secret: None,
        cloudflare: false,
        no_wait_ack: false,
        ack_timeout_secs: 20,
        team_id: String::new(),
        p12: Some(p12),
        p12_password_env: pw_env.into(),
        cert: None,
        key: None,
        chain: None,
        max_events: None,
        skip_initial_build: true,
        json: false,
    };
    // The password env var is unset, so the empty password must fail; use the material API
    // directly for the certificate-derived cases.
    assert!(
        resolve_dev_device_signing(&DevOptions::from(&args), &XCLoomRepoConfig::default()).is_err()
    );
    let mat = xcloom_sign::SigningMaterial::from_p12_file(args.p12.as_ref().unwrap(), "pw", None)
        .unwrap();
    assert_eq!(
        resolve_dev_team_id("", "", None, &mat).unwrap(),
        "TEAMCD5678"
    );
    assert_eq!(
        resolve_dev_team_id("", "CONFIGTEAM", Some("ENVTEAM000".into()), &mat).unwrap(),
        "TEAMCD5678",
        "the certificate's Team ID wins over config / env"
    );
    let err = resolve_dev_team_id("WRONGTEAM1", "", None, &mat).unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");

    // Certificate without a Team ID: explicit / config / env, and no placeholder fallback.
    let plain_key = CodeSignPrivateKey::generate_p256();
    let plain = build_self_signed_x509_cert_der(&plain_key, "No Team", "US").unwrap();
    let plain_mat = xcloom_sign::SigningMaterial::from_der_and_key(vec![plain], plain_key).unwrap();
    assert_eq!(
        resolve_dev_team_id("EXPLICIT01", "", None, &plain_mat).unwrap(),
        "EXPLICIT01"
    );
    assert_eq!(
        resolve_dev_team_id("", "CONFIGTEAM", None, &plain_mat).unwrap(),
        "CONFIGTEAM"
    );
    assert_eq!(
        resolve_dev_team_id("", "", Some("ENVTEAM000".into()), &plain_mat).unwrap(),
        "ENVTEAM000"
    );
    let err = resolve_dev_team_id("", "", None, &plain_mat).unwrap_err();
    assert!(!err.to_string().contains("DEVTEAM000"));
    assert!(
        err.to_string().contains("cannot determine the Team ID"),
        "{err}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn proptest_dev_flag_merger_idempotent_and_preserves_order(
        defs in prop::collection::vec("-D[A-Z][A-Z0-9_]{1,8}", 0..8)
    ) {
        let once = merge_dev_swift_flags(&defs, &defs);
        let twice = merge_dev_swift_flags(&once, &defs);
        prop_assert_eq!(once, twice);
    }
}

fn tunnel_dev_args() -> DevArgs {
    DevArgs {
        repo: PathBuf::from("."),
        scheme: String::new(),
        configuration: String::new(),
        device: "tunnel".into(),
        watch: true,
        canvas: false,
        port: DEFAULT_CANVAS_PORT,
        hot_port: 8790,
        runner_host: "127.0.0.1".into(),
        runner_port: 8100,
        relay_url: None,
        room_id: None,
        room_token: None,
        pair_secret: None,
        no_wait_ack: false,
        ack_timeout_secs: 20,
        cloudflare: false,
        team_id: String::new(),
        p12: None,
        p12_password_env: "XCLOOM_P12_PASSWORD".into(),
        cert: None,
        key: None,
        chain: None,
        max_events: None,
        skip_initial_build: true,
        json: true,
    }
}

fn macho_patch(marker: &[u8]) -> Vec<u8> {
    let mut v = vec![0xcf, 0xfa, 0xed, 0xfe];
    v.extend(std::iter::repeat_n(0u8, 28));
    v.extend_from_slice(marker);
    v
}

/// Minimal stand-in for the in-app agent: pairs using the launch env the host would pass.
struct EnvPairedDevice {
    http: reqwest::Client,
    relay: String,
    room: String,
    token: String,
    sess: xcloom_core::edge_tunnel::TunnelSessionCrypto,
    cursor: u64,
}

impl EnvPairedDevice {
    async fn pair_from_env(env: &[(String, String)]) -> Self {
        use xcloom_core::edge_tunnel::{
            compute_pair_hmac_hex, compute_relay_pair_gate_hex, TunnelKeyPair, TunnelRole,
        };
        let get = |k: &str| {
            env.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let (relay, room, token, secret) = (
            get("XCLOOM_TUNNEL_URL"),
            get("XCLOOM_ROOM_ID"),
            get("XCLOOM_ROOM_TOKEN"),
            get("XCLOOM_PAIR_SECRET"),
        );
        let (host_x963, _) =
            TunnelKeyPair::parse_peer_public_key_x963_b64(&get("XCLOOM_HOST_PUBKEY")).unwrap();
        let kp = TunnelKeyPair::generate();
        static TEST_HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        let http = TEST_HTTP
            .get_or_init(xcloom_core::http_client::loopback_client)
            .clone();
        let resp = http
            .post(format!("{relay}/v1/edge/rooms/{room}/pair"))
            .header(xcloom_core::edge_tunnel::ROOM_TOKEN_HEADER, &token)
            .json(&json!({
                "device_pubkey_x963_b64": kp.public_key_x963_b64(),
                "pair_hmac": compute_pair_hmac_hex(&token, &room, &host_x963, &kp.public_key_x963()).unwrap(),
                "pair_secret_hmac": compute_pair_hmac_hex(&secret, &room, &host_x963, &kp.public_key_x963()).unwrap(),
                "pair_gate": compute_relay_pair_gate_hex(&secret).unwrap(),
            }))
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "{}",
            resp.text().await.unwrap_or_default()
        );
        let sess = kp
            .derive_session_with_secret(TunnelRole::Device, &host_x963, &room, Some(&secret))
            .unwrap();
        Self {
            http,
            relay,
            room,
            token,
            sess,
            cursor: 0,
        }
    }

    /// Poll until one host payload arrives; answer it with `ack` (if any).
    async fn answer_next(&mut self, ack: Option<Value>) -> u64 {
        loop {
            let poll: xcloom_core::edge_tunnel::EdgePollResponse = self
                .http
                .get(format!(
                    "{}/v1/edge/rooms/{}/device-poll?after_seq={}&wait_ms=5000",
                    self.relay, self.room, self.cursor
                ))
                .header(xcloom_core::edge_tunnel::ROOM_TOKEN_HEADER, &self.token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if let Some(item) = poll.items.into_iter().next() {
                self.cursor = item.seq;
                let env: xcloom_core::edge_tunnel::TunnelEnvelope =
                    serde_json::from_value(item.envelope).unwrap();
                let _ = self.sess.open_envelope(&env).unwrap();
                if let Some(mut a) = ack {
                    a["ack_seq"] = json!(env.seq);
                    let sealed = self
                        .sess
                        .seal_payload(&serde_json::to_vec(&a).unwrap())
                        .unwrap();
                    self.http
                        .post(format!(
                            "{}/v1/edge/rooms/{}/device-to-host",
                            self.relay, self.room
                        ))
                        .header(xcloom_core::edge_tunnel::ROOM_TOKEN_HEADER, &self.token)
                        .json(&sealed.envelope)
                        .send()
                        .await
                        .unwrap();
                }
                return env.seq;
            }
        }
    }
}

/// R-1: `dev --device tunnel` targets a physical device, which cannot reach this Mac's loopback
/// relay; it fails before spawning a hub instead of waiting for a pairing that cannot happen.
#[tokio::test]
async fn dev_tunnel_refuses_a_loopback_relay_for_a_physical_device() {
    let local_only = tunnel_dev_args();
    assert!(local_only.relay_url.is_none() && !local_only.cloudflare);
    let err = prepare_dev_tunnel(&DevOptions::from(&local_only))
        .await
        .err()
        .expect("loopback relay must be refused");
    let msg = format!("{err:#}");
    assert!(msg.contains("XCLOOM-TUNNEL-LOOPBACK-RELAY"), "{msg}");
    assert!(
        msg.contains("--cloudflare") && msg.contains("--relay-url"),
        "{msg}"
    );

    let mut explicit = tunnel_dev_args();
    explicit.relay_url = Some("http://localhost:9".into());
    let err = prepare_dev_tunnel(&DevOptions::from(&explicit))
        .await
        .err()
        .expect("explicit loopback relay must be refused");
    assert!(format!("{err:#}").contains("XCLOOM-TUNNEL-LOOPBACK-RELAY"));
}

/// S1 + S5: `dev --device tunnel` creates the room up front, hands the app its pairing env, and
/// a reload is only reported when the device's receipt arrives (with the device's numbers).
#[tokio::test]
async fn dev_tunnel_reload_is_confirmed_only_by_device_receipt() {
    let td = tempfile::tempdir().unwrap();
    let (rooms, active) = (td.path().join("rooms"), td.path().join("active.json"));
    let mut args = tunnel_dev_args();
    args.ack_timeout_secs = 1;
    let mut tunnel = prepare_dev_tunnel_at(&DevOptions::from(&args), Some((&rooms, &active)))
        .await
        .unwrap();
    assert_eq!(tunnel.client.ack_timeout(), Some(Duration::from_secs(1)));
    // Use a shorter ack timeout on loopback so the negative "never answers" case stays fast
    // without changing any relay/device behavior or exposing a test-only setter.
    let client = std::mem::replace(&mut tunnel.client, EdgeTunnelHostClient::new().unwrap())
        .with_ack_timeout(Some(Duration::from_millis(20)));
    tunnel.client = client;
    let env = tunnel.pair.device_env_vars(true);
    for key in [
        "XCLOOM_TUNNEL_URL",
        "XCLOOM_ROOM_ID",
        "XCLOOM_ROOM_TOKEN",
        "XCLOOM_PAIR_SECRET",
        "XCLOOM_HOST_PUBKEY",
    ] {
        assert!(
            env.iter().any(|(k, _)| k == key),
            "launch env must carry {key}"
        );
    }
    xcloom_core::edge_tunnel::validate_pair_secret(tunnel.pair.pair_secret.as_deref().unwrap())
        .unwrap();
    assert!(
        rooms.join(format!("{}.json", tunnel.room_id)).is_file(),
        "room saved for --room-id reuse"
    );

    // Not paired yet: the push fails with guidance instead of reporting a reload.
    let unpaired = push_dev_patch_over_tunnel_at(
        &mut tunnel,
        &macho_patch(b"v1"),
        Duration::from_millis(15),
        Some((&rooms, &active)),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{unpaired:#}").contains("has not paired"),
        "{unpaired:#}"
    );

    let mut device = EnvPairedDevice::pair_from_env(&env).await;

    // Paired but the agent never answers: error, not `reloaded = true`.
    let (v2, v3) = (macho_patch(b"v2"), macho_patch(b"v3"));
    let (silent, _) = tokio::join!(
        push_dev_patch_over_tunnel_at(
            &mut tunnel,
            &v2,
            Duration::from_secs(2),
            Some((&rooms, &active))
        ),
        device.answer_next(None)
    );
    let msg = format!("{:#}", silent.unwrap_err());
    assert!(msg.contains("no device receipt"), "{msg}");

    // The agent loads it: the reported numbers are the device's, not hard-coded.
    let ack = json!({"ok": true, "kind": "dylib_reloaded", "rebound_swift": 5, "rebound_objc": 2,
                     "loaded_path": "/var/mobile/tmp/patch_3.dylib"});
    let (ok, seq) = tokio::join!(
        push_dev_patch_over_tunnel_at(
            &mut tunnel,
            &v3,
            Duration::from_secs(2),
            Some((&rooms, &active))
        ),
        device.answer_next(Some(ack))
    );
    let ok = ok.unwrap();
    assert_eq!(ok.reloaded, Some(true));
    assert_eq!((ok.rebound_swift, ok.rebound_objc), (5, 2));
    assert_eq!(
        ok.loaded_path.as_deref(),
        Some("/var/mobile/tmp/patch_3.dylib")
    );
    let saved =
        crate::edge_cli::load_attachable_tunnel_room_from_paths(&rooms, &active, &tunnel.room_id)
            .unwrap();
    assert!(
        saved.session_state.next_tx_seq > seq,
        "nonce reservations persisted"
    );
}

/// S1: `tunnel start` then `dev --device tunnel --room-id/--room-token` reuse the same room
/// (same host key, token, and pair secret); invalid combinations are rejected.
#[tokio::test]
async fn dev_tunnel_reuses_room_created_by_tunnel_start() {
    let td = tempfile::tempdir().unwrap();
    let (rooms, active) = (td.path().join("rooms"), td.path().join("active.json"));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let relay = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (router, create_token) = xcloom_edge_relay::build_local_edge_relay_router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let started = crate::edge_cli::execute_tunnel_start_with_paths(
        &crate::edge_cli::TunnelStartOptions {
            relay_url: Some(relay.clone()),
            once: true,
            ..Default::default()
        },
        &crate::edge_cli::TunnelStatePaths {
            rooms_dir: rooms.clone(),
            active_file: active.clone(),
        },
        crate::edge_cli::TunnelStartMode::Foreground {
            print: false,
            json: true,
        },
        Some(&create_token),
    )
    .await
    .unwrap();
    let room_id = started["room_id"].as_str().unwrap().to_string();
    // The full launch environment (with the room token and pair secret) is only in the private
    // handout file; the JSON result lists the non-secret keys.
    let start_env: BTreeMap<String, String> =
        fs::read_to_string(started["device_env_file"].as_str().unwrap())
            .unwrap()
            .lines()
            .filter_map(|l| {
                l.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect();
    let public_env: BTreeMap<String, String> =
        serde_json::from_value(started["device_env"].clone()).unwrap();
    assert!(!public_env.contains_key("XCLOOM_ROOM_TOKEN"));
    assert!(!public_env.contains_key("XCLOOM_PAIR_SECRET"));

    let mut args = tunnel_dev_args();
    args.no_wait_ack = true;
    args.room_id = Some(room_id.clone());
    args.room_token = Some(start_env["XCLOOM_ROOM_TOKEN"].clone());
    let mut tunnel = prepare_dev_tunnel_at(&DevOptions::from(&args), Some((&rooms, &active)))
        .await
        .unwrap();
    assert_eq!(tunnel.room_id, room_id);
    let dev_env: BTreeMap<String, String> = tunnel.pair.device_env_vars(true).into_iter().collect();
    assert_eq!(
        dev_env, start_env,
        "dev must hand the app the very room `tunnel start` printed"
    );

    let env: Vec<(String, String)> = dev_env.into_iter().collect();
    let mut device = EnvPairedDevice::pair_from_env(&env).await;
    let reuse = macho_patch(b"reuse");
    let (pushed, _) = tokio::join!(
        push_dev_patch_over_tunnel_at(
            &mut tunnel,
            &reuse,
            Duration::from_secs(2),
            Some((&rooms, &active))
        ),
        device.answer_next(None)
    );
    assert_eq!(
        pushed.unwrap().reloaded,
        None,
        "--no-wait-ack reports an unconfirmed reload"
    );

    let mut wrong_secret = tunnel_dev_args();
    wrong_secret.room_id = Some(room_id.clone());
    wrong_secret.pair_secret = Some(xcloom_core::edge_tunnel::generate_pair_secret());
    assert!(
        prepare_dev_tunnel_at(&DevOptions::from(&wrong_secret), Some((&rooms, &active)))
            .await
            .is_err()
    );
    let mut unknown = tunnel_dev_args();
    unknown.room_id = Some("rm_not_from_this_host".into());
    let err = prepare_dev_tunnel_at(&DevOptions::from(&unknown), Some((&rooms, &active)))
        .await
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains("not created on this host"));
    let mut token_only = tunnel_dev_args();
    token_only.room_token = Some("rtk_x".into());
    assert!(
        prepare_dev_tunnel_at(&DevOptions::from(&token_only), Some((&rooms, &active)))
            .await
            .is_err()
    );
    srv.abort();
}

/// The `--json` `tunnel_room_ready` event names private pairing files instead of carrying the
/// room token and pair secret.
#[tokio::test]
async fn dev_tunnel_ready_event_keeps_room_secrets_out_of_json() {
    let td = tempfile::tempdir().unwrap();
    let (rooms, active) = (td.path().join("rooms"), td.path().join("active.json"));
    let tunnel = prepare_dev_tunnel_at(
        &DevOptions::from(&tunnel_dev_args()),
        Some((&rooms, &active)),
    )
    .await
    .unwrap();
    let event = dev_tunnel::tunnel_room_ready_event(&tunnel, &rooms, true).unwrap();
    let text = event.to_string();
    let token = tunnel.pair.room_token.clone();
    let secret = tunnel.pair.pair_secret.clone().unwrap();
    assert!(!text.contains(&token), "room token in the event: {text}");
    assert!(!text.contains(&secret), "pair secret in the event: {text}");
    assert!(event.get("pair_url").is_none());
    let env_file = event["device_env_file"].as_str().unwrap();
    let env = fs::read_to_string(env_file).unwrap();
    assert!(env.contains(&format!("XCLOOM_PAIR_SECRET={secret}")));
    let link = fs::read_to_string(event["pair_link_file"].as_str().unwrap()).unwrap();
    assert_eq!(link.trim(), tunnel.pair.pair_url);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [env_file, event["pair_link_file"].as_str().unwrap()] {
            assert_eq!(
                fs::metadata(f).unwrap().permissions().mode() & 0o777,
                0o600,
                "{f}"
            );
        }
    }
    assert!(event["device_env"].get("XCLOOM_ROOM_ID").is_some());
}

/// M1: a layout rebuild only counts as applied once the new build was reinstalled and relaunched.
#[test]
fn layout_rebuild_report_is_applied_only_after_reinstall_and_relaunch() {
    let skipped = finalize_layout_rebuild_report(false, false, None, None);
    assert!(!skipped.applied && skipped.reason.unwrap().contains("skipped"));
    let failed = finalize_layout_rebuild_report(true, false, None, None);
    assert!(!failed.applied && !failed.rebuilt);
    let not_installed = finalize_layout_rebuild_report(true, true, None, None);
    assert!(not_installed.rebuilt && !not_installed.applied);
    let install_err =
        finalize_layout_rebuild_report(true, true, Some(Err("device locked".into())), None);
    assert!(!install_err.applied && install_err.reason.unwrap().contains("device locked"));
    let launch_err =
        finalize_layout_rebuild_report(true, true, Some(Ok(())), Some(Err("launch denied".into())));
    assert!(launch_err.installed && !launch_err.applied);
    let ok = finalize_layout_rebuild_report(true, true, Some(Ok(())), Some(Ok(())));
    assert!(ok.applied && ok.installed && ok.relaunched && ok.reason.is_none());
}

#[test]
fn replayed_actions_count_only_agent_confirmed_ok_replies() {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let replies = [
        r#"{"ok":true,"detail":"executed tap"}"#,
        r#"{"ok":false,"error":"target_not_found"}"#,
        r#"{"detail":"no ok field"}"#,
        "not json",
    ];
    let server = std::thread::spawn(move || {
        for body in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut cl = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse().unwrap();
                }
            }
            let mut req_body = vec![0u8; cl];
            reader.read_exact(&mut req_body).unwrap();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(body.as_bytes()).unwrap();
        }
    });
    let actions = vec![json!({"op": "tap", "target": "@e1"}); 4];
    assert_eq!(replay_actions_to_hot_agent_port(&actions, port), 1);
    server.join().unwrap();
}

/// S3: module search paths follow the dev target (device builds live in `<Config>-iphoneos`).
#[test]
fn dev_search_paths_follow_target_platform_and_configuration() {
    assert_eq!(
        derived_products_subdir("Debug", false, true),
        "Debug-iphoneos"
    );
    assert_eq!(
        derived_products_subdir("Debug", false, false),
        "Debug-iphonesimulator"
    );
    assert_eq!(derived_products_subdir("Staging", true, false), "Staging");
    assert_eq!(derived_products_subdir("", false, true), "Debug-iphoneos");
    let repo = tempfile::tempdir().unwrap();
    let products = repo.path().join("build/DerivedData/Build/Products");
    fs::create_dir_all(products.join("Debug-iphoneos")).unwrap();
    fs::create_dir_all(products.join("Debug-iphonesimulator")).unwrap();
    let (flags, inside) = discover_swift_search_flags(
        repo.path(),
        &derived_products_subdir("Debug", false, true),
        None,
    );
    assert!(inside);
    assert!(flags.iter().any(|f| f.ends_with("Debug-iphoneos")));
    assert!(!flags.iter().any(|f| f.ends_with("Debug-iphonesimulator")));

    // Products the initial build returned from somewhere else come first.
    let elsewhere = tempfile::tempdir().unwrap();
    let reused = elsewhere.path().join("ReusedProducts/Debug-iphoneos");
    fs::create_dir_all(reused.join("PackageFrameworks")).unwrap();
    let (flags, inside) = discover_swift_search_flags(repo.path(), "Debug-iphoneos", Some(&reused));
    assert!(
        !inside,
        "a directory outside the repository lifts the confinement, as external DerivedData does"
    );
    assert_eq!(flags[0], "-I");
    assert_eq!(flags[1], reused.to_string_lossy());
    assert!(flags.contains(
        &reused
            .join("PackageFrameworks")
            .to_string_lossy()
            .into_owned()
    ));
}

/// SwiftPM reaches its products through the `.build/debug` symlink. The discovered search
/// paths must be the real directories, so the hot-patch flag validator accepts them, and a
/// link that leaves the repository must not be followed.
#[cfg(unix)]
#[test]
fn dev_search_paths_resolve_the_swiftpm_debug_symlink_inside_the_repo() {
    use std::os::unix::fs::symlink;

    // Layout of the native build system: `.build/debug -> <triple>/debug`, with `Modules`.
    let repo = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    let real_debug = root.join(".build/arm64-apple-macosx/debug");
    fs::create_dir_all(real_debug.join("Modules")).unwrap();
    symlink("arm64-apple-macosx/debug", root.join(".build/debug")).unwrap();
    let (flags, inside) = discover_swift_search_flags(&root, "Debug", None);
    assert!(inside);
    let modules = real_debug.join("Modules").to_string_lossy().into_owned();
    let debug = real_debug.to_string_lossy().into_owned();
    assert_eq!(
        flags,
        vec![
            "-I",
            modules.as_str(),
            "-I",
            debug.as_str(),
            "-F",
            debug.as_str()
        ]
    );
    xcloom_canvas::hot_reload::validate_extra_swift_flags(&flags, Some(&root)).unwrap();

    // Layout of the Swift Build system: `.build/debug -> out/Products/Debug`, no `Modules`.
    let repo = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    let real_debug = root.join(".build/out/Products/Debug");
    fs::create_dir_all(&real_debug).unwrap();
    symlink("out/Products/Debug", root.join(".build/debug")).unwrap();
    let (flags, inside) = discover_swift_search_flags(&root, "Debug", None);
    assert!(inside);
    let debug = real_debug.to_string_lossy().into_owned();
    assert_eq!(flags, vec!["-I", debug.as_str(), "-F", debug.as_str()]);
    xcloom_canvas::hot_reload::validate_extra_swift_flags(&flags, Some(&root)).unwrap();

    // A `.build/debug` that points outside the repository contributes nothing.
    let repo = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    fs::create_dir_all(outside.path().join("Modules")).unwrap();
    fs::create_dir_all(root.join(".build")).unwrap();
    symlink(outside.path(), root.join(".build/debug")).unwrap();
    let (flags, inside) = discover_swift_search_flags(&root, "Debug", None);
    assert!(flags.is_empty(), "{flags:?}");
    assert!(inside);
}

#[test]
fn build_direct_test_options_threads_allow_run_scripts_from_untrusted_pr_flag() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    fs::create_dir_all(&repo).unwrap();

    // Default trusted `xcloom test`: `allow_run_scripts` and `allow_untrusted_plugins` both true.
    let trusted_args = TestArgs {
        repo: repo.clone(),
        cache_dir: Some(cache.clone()),
        ..Default::default()
    };
    let trusted_opts = build_direct_test_options(
        &trusted_args,
        repo.clone(),
        Some("DemoTests".to_string()),
        ApplePlatform::IosSimulator,
        &work,
        &cache,
        &[],
    );
    assert!(
        trusted_opts.allow_run_scripts,
        "trusted `xcloom test` must enable allow_run_scripts (matching build)"
    );
    assert!(trusted_opts.allow_untrusted_plugins);

    // `--untrusted-pr`: both `allow_run_scripts` and `allow_untrusted_plugins` must be false.
    let untrusted_args = TestArgs {
        repo: repo.clone(),
        cache_dir: Some(cache.clone()),
        untrusted_pr: true,
        ..Default::default()
    };
    let untrusted_opts = build_direct_test_options(
        &untrusted_args,
        repo,
        Some("DemoTests".to_string()),
        ApplePlatform::IosSimulator,
        &work,
        &cache,
        &[],
    );
    assert!(
        !untrusted_opts.allow_run_scripts,
        "`--untrusted-pr` test run must disable allow_run_scripts"
    );
    assert!(!untrusted_opts.allow_untrusted_plugins);
}

#[test]
fn xcodebuild_test_keeps_simulator_signing_and_skips_macos_signing() {
    assert!(ApplePlatform::IosSimulator
        .xcodebuild_unsigned_overrides()
        .is_empty());
    assert_eq!(
        ApplePlatform::MacOs.xcodebuild_unsigned_overrides(),
        &["CODE_SIGNING_ALLOWED=NO"]
    );
    assert_eq!(
        ApplePlatform::Ios.xcodebuild_unsigned_overrides(),
        &["CODE_SIGNING_ALLOWED=NO"]
    );
}

#[test]
fn unconfirmed_host_exit_explains_a_passed_case() {
    let log = "Test Suite 'SampleTests.xctest' started at direct.\n\
               Test Case '-[Invoice testCost]' passed (0.001 seconds).\n\
               xcloom: hosted XCTest process exited early before reporting completion status (host crash or early exit)\n\
               Test Suite 'SampleTests.xctest' failed at direct.\n";
    let rep = parse_test_output("direct", false, log, 1.0, vec![], None);
    assert_eq!((rep.executed, rep.passed, rep.failed), (1, 1, 0));
    assert!(!rep.ok);
    let doc = rep.to_json_document().unwrap();
    let message = doc["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("before reporting completion status"),
        "{message}"
    );
    assert!(!message.contains("without reporting any test result"));
}

#[test]
fn parse_test_output_reports_runner_bootstrap_failure() {
    let raw = "Testing started\nTesting failed:\n\tSample (73889) encountered an error (Early unexpected exit, operation never finished bootstrapping)\n\n** TEST FAILED **\n";
    let rep = parse_test_output("xcodebuild", false, raw, 1.0, Vec::new(), None);
    assert!(!rep.ok);
    assert_eq!(rep.executed, 0);
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.severity == "error" && d.message.contains("Early unexpected exit")),
        "{:?}",
        rep.diagnostics
    );

    let silent = parse_test_output(
        "xcodebuild",
        false,
        "something broke\n",
        1.0,
        Vec::new(),
        None,
    );
    assert!(silent
        .diagnostics
        .iter()
        .any(|d| d.message.contains("last output: something broke")));
    let doc = silent.to_json_document().unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], "test_failed");
    assert_eq!(doc["error"]["exit_code"], 1);
    assert!(doc["error"]["message"]
        .as_str()
        .unwrap()
        .contains("something broke"));

    // Output the simulator prints when it rejects the runner's signature names the explain entry.
    let rejected = parse_test_output(
        "direct",
        false,
        "Security policy issue\n",
        1.0,
        Vec::new(),
        None,
    );
    assert!(
        rejected.diagnostics[0]
            .message
            .contains("SimulatorLaunchSignatureRejected"),
        "{:?}",
        rejected.diagnostics
    );

    let passing = parse_test_output(
        "xcodebuild",
        true,
        "Testing failed:\n\tx\n",
        1.0,
        Vec::new(),
        None,
    );
    assert!(
        passing.diagnostics.is_empty(),
        "only failed runs get runner errors"
    );
}

#[test]
fn test_source_packages_dirs_prefers_explicit_dir_and_skips_store_for_untrusted() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Repo");
    fs::create_dir_all(&repo).unwrap();
    let explicit = td.path().join("SourcePackages");
    let args = TestArgs {
        repo: repo.clone(),
        cloned_source_packages_dir: Some(explicit.clone()),
        ..Default::default()
    };
    assert_eq!(
        test_source_packages_dirs(&args, &repo, None),
        vec![explicit]
    );
    let untrusted = TestArgs {
        repo: repo.clone(),
        untrusted_pr: true,
        ..Default::default()
    };
    if std::env::var_os("XCLOOM_SPM_SOURCE_PACKAGES_DIR").is_none() {
        assert!(test_source_packages_dirs(&untrusted, &repo, None).is_empty());
    }
}

mod direct_sim_boot_tests {
    use super::*;
    use xcloom_sim::boot::{BootOptions, CmdOutput, CommandRunner};

    type CmdHandler = Box<dyn FnMut(&str, &[String]) -> CmdOutput>;

    struct RecordingRunner {
        calls: Vec<Vec<String>>,
        handler: CmdHandler,
    }

    impl RecordingRunner {
        fn new(handler: impl FnMut(&str, &[String]) -> CmdOutput + 'static) -> Self {
            Self {
                calls: Vec::new(),
                handler: Box::new(handler),
            }
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&mut self, program: &str, args: &[String]) -> Result<CmdOutput> {
            let mut call = vec![program.to_string()];
            call.extend(args.iter().cloned());
            self.calls.push(call);
            Ok((self.handler)(program, args))
        }

        fn pause(&mut self, _d: Duration) {}
    }

    fn simctl_json(entries: &[(&str, &str, &str)]) -> String {
        let arr: Vec<String> = entries
            .iter()
            .map(|(udid, name, state)| {
                format!(
                    r#"{{"udid":"{udid}","name":"{name}","state":"{state}","isAvailable":true,"deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17"}}"#
                )
            })
            .collect();
        format!(
            r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-26-0":[{}]}}}}"#,
            arr.join(",")
        )
    }

    fn ok_out(stdout: &str) -> CmdOutput {
        CmdOutput {
            success: true,
            code: Some(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    fn fail_out(code: i32, stderr: &str) -> CmdOutput {
        CmdOutput {
            success: false,
            code: Some(code),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn direct_test_boots_shutdown_sim_via_builtin_gate_without_sim_boot() {
        let json = simctl_json(&[
            ("FOREIGN-BOOTED", "iPhone 17 Pro", "Booted"),
            ("FREE-SHUTDOWN", "iPhone 17", "Shutdown"),
        ]);
        let mut runner = RecordingRunner::new(move |_, args| {
            if args.get(1).map(String::as_str) == Some("list") {
                return ok_out(&json);
            }
            ok_out("")
        });
        let opts = BootOptions {
            slim: true,
            deterministic_status_bar: false,
            boot_cmd: None,
            legacy_queue_bin: None,
            lock_dir: None,
            devices_root: None,
            reject_already_booted: true,
            ..BootOptions::default()
        };

        // Auto-select skips foreign Booted simulator and boots Shutdown simulator via native gate.
        let mut sess = acquire_sim_for_direct_test_with(&mut runner, "", &opts)
            .expect("must boot via built-in gate without external sim-boot");
        assert_eq!(sess.udid, "FREE-SHUTDOWN");
        assert!(
            sess.booted_by_us,
            "verified Shutdown -> Booted transition must set booted_by_us"
        );
        sess.disarm();
        assert!(runner
            .calls
            .iter()
            .any(|c| c.ends_with(&["boot".to_string(), "FREE-SHUTDOWN".to_string()])));

        // Explicit already-booted simulator sets booted_by_us = false and issues no boot command.
        let mut runner_booted = RecordingRunner::new(move |_, args| {
            if args.get(1).map(String::as_str) == Some("list") {
                return ok_out(&simctl_json(&[(
                    "FOREIGN-BOOTED",
                    "iPhone 17 Pro",
                    "Booted",
                )]));
            }
            ok_out("")
        });
        let sess_foreign =
            acquire_sim_for_direct_test_with(&mut runner_booted, "FOREIGN-BOOTED", &opts).unwrap();
        assert_eq!(sess_foreign.udid, "FOREIGN-BOOTED");
        assert!(
            !sess_foreign.booted_by_us,
            "already-booted foreign simulator must NEVER be marked booted_by_us"
        );
        assert_eq!(
            runner_booted.calls.len(),
            1,
            "must only call simctl list, never boot"
        );

        // Raced explicit simulator that became Booted before boot ran must fail closed (never claim ownership).
        let mut runner_raced = RecordingRunner::new(move |_, args| {
            if args.get(1).map(String::as_str) == Some("list") {
                return ok_out(&simctl_json(&[("RACED-1", "iPhone 17", "Shutdown")]));
            }
            if args.get(1).map(String::as_str) == Some("boot") {
                return fail_out(149, "Unable to boot device in current state: Booted");
            }
            ok_out("")
        });
        let err = acquire_sim_for_direct_test_with(&mut runner_raced, "RACED-1", &opts)
            .err()
            .expect("raced already-booted simulator must fail closed");
        assert!(format!("{err:#}").contains("already booted"), "{err:#}");
    }

    #[test]
    fn direct_test_without_any_simulator_runtime_says_to_install_one() {
        let opts = BootOptions {
            reject_already_booted: true,
            ..BootOptions::default()
        };
        for udid in ["", "SOME-UDID"] {
            let mut runner = RecordingRunner::new(|_, args| {
                if args.get(1).map(String::as_str) == Some("list") {
                    return ok_out(r#"{"devices":{}}"#);
                }
                ok_out("")
            });
            let err = acquire_sim_for_direct_test_with(&mut runner, udid, &opts)
                .err()
                .expect("no runtime must fail");
            let msg = format!("{err:#}");
            assert!(msg.contains("xcodebuild -downloadPlatform iOS"), "{msg}");
            assert!(!msg.contains("--udid"), "{msg}");
            assert_eq!(runner.calls.len(), 1, "only `simctl list` runs");
        }
    }
}

#[test]
fn failed_simulator_shutdown_only_fails_the_run_with_shutdown_after() {
    let failed = TestSimulatorReport {
        udid: "SIM-1".into(),
        device_name: None,
        runtime: None,
        booted_by_xcloom: true,
        boot_backend: "sim-boot".into(),
        shut_down: false,
        kept_running_reason: None,
        shutdown_error: Some("simctl shutdown failed".into()),
        slim_source: None,
        slim: false,
    };

    let mut lenient = parse_test_output("direct", true, "", 0.1, Vec::new(), None);
    lenient.record_simulator(failed.clone(), false);
    assert!(lenient.ok, "best-effort shutdown failure is a warning");
    assert!(lenient.simulator_ok(false));
    assert_eq!(lenient.diagnostics.last().unwrap().severity, "warning");

    let mut strict = parse_test_output("direct", true, "", 0.1, Vec::new(), None);
    strict.record_simulator(failed, true);
    assert!(
        !strict.ok,
        "--shutdown-after turns a failed shutdown into a failed run"
    );
    assert!(!strict.simulator_ok(true));
    assert_eq!(strict.diagnostics.last().unwrap().severity, "error");

    let mut reused = parse_test_output("direct", true, "", 0.1, Vec::new(), None);
    reused.record_simulator(
        TestSimulatorReport {
            udid: "SIM-2".into(),
            boot_backend: "already-booted".into(),
            kept_running_reason: Some("already booted".into()),
            ..TestSimulatorReport::default()
        },
        true,
    );
    assert!(
        reused.ok,
        "a simulator this run did not boot is left running"
    );
    let json = serde_json::to_value(&reused).unwrap();
    assert_eq!(json["simulator"]["booted_by_xcloom"], false);
    assert_eq!(json["simulator"]["shut_down"], false);
}

#[test]
fn remove_dir_except_keeps_named_children_and_removes_the_rest() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("ios-abc");
    fs::create_dir_all(dd.join("SourcePackages/checkouts")).unwrap();
    fs::create_dir_all(dd.join("Build/Products")).unwrap();
    fs::write(dd.join("info.plist"), "x").unwrap();
    // A dry run reports the same paths and removes nothing.
    let planned = remove_dir_except(&dd, &["SourcePackages"], true);
    assert_eq!(planned.len(), 2, "{planned:?}");
    assert!(dd.join("Build/Products").is_dir() && dd.join("info.plist").is_file());
    let removed = remove_dir_except(&dd, &["SourcePackages"], false);
    assert_eq!(removed, planned);
    assert!(dd.join("SourcePackages/checkouts").is_dir());
    assert!(!dd.join("Build").exists());
    let all = remove_dir_except(&dd, &[], false);
    assert_eq!(all.len(), 1);
    assert!(!dd.exists());
}

#[test]
fn test_shutdown_after_polls_until_coresimulator_reports_shutdown() {
    use crate::devux::test_sim::wait_until_shutdown_with;

    let states = ["Shutting Down", "Shutting Down", "Shutdown"];
    let mut idx = 0usize;
    let mut pauses = Vec::new();
    wait_until_shutdown_with(
        "SIM-POLL-OK",
        Duration::from_secs(15),
        Duration::from_millis(250),
        |_| {
            let s = states[idx].to_string();
            idx += 1;
            Some(s)
        },
        |d| pauses.push(d),
    )
    .expect("must succeed once state transitions from Shutting Down to Shutdown");
    assert_eq!(idx, 3);
    assert_eq!(pauses.len(), 2);

    // Bounded timeout when simulator stays Shutting Down (zero wall-clock sleep!).
    let mut timeout_pauses = Vec::new();
    let err = wait_until_shutdown_with(
        "SIM-STUCK",
        Duration::from_secs(1),
        Duration::from_millis(250),
        |_| Some("Shutting Down".to_string()),
        |d| timeout_pauses.push(d),
    )
    .expect_err("stuck Shutting Down must fail after timeout");
    assert!(format!("{err:#}").contains("Shutting Down"), "{err:#}");
    assert_eq!(timeout_pauses.len(), 4);
}

#[test]
fn test_stock_and_no_cache_wire_through_lease_request_and_direct_options() {
    use crate::devux::test_sim::{build_sim_lease_request, SIM_LEASE_WAIT_SECS};

    let plan =
        xcloom_sim::analyze_app_slim_requirements_for_paths(&[], &SlimPolicy::default()).ok();
    let slim_req = build_sim_lease_request("UDID-1", true, plan.clone(), 600);
    assert!(slim_req.slim);
    assert!(slim_req.adopt_booted);
    assert_eq!(slim_req.device_query, "UDID-1");
    assert_eq!(slim_req.wait_secs, SIM_LEASE_WAIT_SECS, "a busy pool waits");
    let any_req = build_sim_lease_request("", true, None, 900);
    assert!(!any_req.adopt_booted);
    assert_eq!(any_req.device_query, "iPhone");

    let stock_req = build_sim_lease_request("UDID-1", false, plan, 600);
    assert!(!stock_req.slim);
    assert!(
        stock_req.slim_plan.is_none(),
        "--stock must never attach a slim plan"
    );

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    let args = TestArgs {
        repo: repo.clone(),
        no_cache: true,
        ..Default::default()
    };
    let opts = build_direct_test_options(
        &args,
        repo,
        Some("DemoTests".into()),
        ApplePlatform::IosSimulator,
        &work,
        &cache,
        &[],
    );
    assert!(opts.no_cache);
    assert!(opts.global_cache_dir.is_none());
}

#[test]
fn run_log_capture_surfaces_oslog_and_crash_errors_explicitly() {
    let ok_cap = collect_run_logs_and_crashes(
        || Ok(vec!["app started".to_string()]),
        || Ok(Vec::<String>::new()),
    );
    assert_eq!(ok_cap.logs, vec!["app started"]);
    assert!(ok_cap.oslog_error.is_none());
    assert!(ok_cap.crash_query_error.is_none());
    let mut ok_json = json!({ "ok": true, "logs": ok_cap.logs, "crashes": ok_cap.crashes });
    attach_run_log_capture_errors(
        &mut ok_json,
        ok_cap.oslog_error.as_deref(),
        ok_cap.crash_query_error.as_deref(),
    );
    assert!(ok_json.get("oslog_error").is_none());
    assert!(ok_json.get("crash_query_error").is_none());

    let err_cap = collect_run_logs_and_crashes::<String, _, _>(
        || anyhow::bail!("simctl spawn log show exited 1: simulator not booted"),
        || anyhow::bail!("DiagnosticReports unreadable"),
    );
    assert!(err_cap.logs.is_empty());
    assert!(err_cap
        .oslog_error
        .as_deref()
        .is_some_and(|e| e.contains("simulator not booted")));
    assert!(err_cap
        .crash_query_error
        .as_deref()
        .is_some_and(|e| e.contains("DiagnosticReports unreadable")));
    let mut err_json = json!({
        "ok": err_cap.crashes.is_empty() && err_cap.crash_query_error.is_none(),
        "logs": err_cap.logs,
        "crashes": err_cap.crashes
    });
    attach_run_log_capture_errors(
        &mut err_json,
        err_cap.oslog_error.as_deref(),
        err_cap.crash_query_error.as_deref(),
    );
    assert_eq!(err_json["ok"], false);
    assert!(err_json["oslog_error"]
        .as_str()
        .is_some_and(|e| e.contains("simulator not booted")));
    assert!(err_json["crash_query_error"]
        .as_str()
        .is_some_and(|e| e.contains("DiagnosticReports unreadable")));
}

#[test]
fn xcodebuild_test_explicit_udid_enforces_owner_check_and_pool_safety() {
    use crate::devux::test_sim::acquire_sim_for_xcodebuild_test_with;
    use xcloom_sim::boot::{SimPlatformFamily, SimulatorDevice};
    use xcloom_sim::lease::{Caller, LeaseToken, ReleaseOutcome};

    let now = 1_700_000_000u64;
    let mk_dev = |udid: &str, name: &str, state: &str| SimulatorDevice {
        udid: udid.into(),
        name: name.into(),
        state: state.into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
    };
    let mk_lease = |udid: &str, owner_pid: u32, booted: bool| xcloom_sim::SimLease {
        udid: udid.into(),
        device_name: "iPhone 18 Pro".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid,
        acquired_at_epoch_secs: now,
        heartbeat_at_epoch_secs: now,
        expires_at_epoch_secs: now + 600,
        ttl_secs: 600,
        booted_by_xcloom: booted,
        adopted: !booted,
        slim: true,
        token: LeaseToken::generate(),
        ..xcloom_sim::SimLease::default()
    };
    let me = Caller::Pid(std::process::id());

    // 1) Active owner-bound lease of this process: reused without self-conflict, preserved on
    //    normal exit, released with the lease's own token only for `--shutdown-after`.
    let caller_lease = mk_lease("CALLER-LEASED-UDID", std::process::id(), true);
    let mut pool_called = false;
    let sess = acquire_sim_for_xcodebuild_test_with(
        "CALLER-LEASED-UDID",
        true,
        None,
        now,
        &me,
        || {
            Ok(vec![mk_dev(
                "CALLER-LEASED-UDID",
                "iPhone 18 Pro",
                "Booted",
            )])
        },
        |_| Ok(Some(caller_lease.clone())),
        |_| {
            pool_called = true;
            anyhow::bail!("pool_lease must not be called for active caller-owned lease")
        },
    )
    .expect("caller-owned active lease must be reused without self-conflict");
    assert!(!pool_called);
    assert_eq!(sess.udid, "CALLER-LEASED-UDID");
    assert!(!sess.booted_by_us);

    let (mut rel_id, mut rel_owner, mut shut_direct) = (false, false, false);
    let rep_keep = sess.finish_with(
        false,
        |_, _, _| {
            rel_id = true;
            Ok(ReleaseOutcome::default())
        },
        |_, _, _| {
            rel_owner = true;
            Ok(ReleaseOutcome::default())
        },
        |_| {
            shut_direct = true;
            Ok(())
        },
        |_| Ok(()),
    );
    assert!(
        !rel_id && !rel_owner && !shut_direct,
        "normal exit must preserve caller's lease"
    );
    assert!(!rep_keep.shut_down);
    assert!(rep_keep.kept_running_reason.is_some());

    let sess2 = acquire_sim_for_xcodebuild_test_with(
        "CALLER-LEASED-UDID",
        true,
        None,
        now,
        &me,
        || {
            Ok(vec![mk_dev(
                "CALLER-LEASED-UDID",
                "iPhone 18 Pro",
                "Booted",
            )])
        },
        |_| Ok(Some(caller_lease.clone())),
        |_| anyhow::bail!("pool_lease must not be called"),
    )
    .unwrap();
    let mut owner_released_with: Option<Caller> = None;
    let mut verified_shutdown = false;
    let rep_shut = sess2.finish_with(
        true,
        |_, _, _| anyhow::bail!("must use the caller-owned release for a caller-owned lease"),
        |udid, shutdown, caller| {
            assert_eq!(udid, "CALLER-LEASED-UDID");
            assert!(shutdown);
            owner_released_with = Some(caller.clone());
            Ok(ReleaseOutcome {
                udid: udid.into(),
                released: true,
                shut_down: true,
                kept_running_reason: None,
                ..Default::default()
            })
        },
        |_| anyhow::bail!("must not call direct shutdown on caller-owned lease"),
        |_| {
            verified_shutdown = true;
            Ok(())
        },
    );
    assert_eq!(
        owner_released_with,
        Some(Caller::Token(caller_lease.token.clone())),
        "release must name the exact lease that was reused"
    );
    assert!(rep_shut.shut_down);
    assert!(verified_shutdown);

    // 2) Active lease owned by another live process (launchd stands in): fail closed.
    let other_lease = mk_lease("OTHER-AGENT-UDID", 1, true);
    let err = acquire_sim_for_xcodebuild_test_with(
        "OTHER-AGENT-UDID",
        true,
        None,
        now,
        &me,
        || Ok(vec![mk_dev("OTHER-AGENT-UDID", "iPhone 18 Pro", "Booted")]),
        |_| Ok(Some(other_lease)),
        |_| anyhow::bail!("must fail closed before pool_lease on another owner's active lease"),
    )
    .err()
    .expect("active lease owned by another process must fail closed");
    assert!(format!("{err:#}").contains("owner pid 1"), "{err:#}");

    // 2b) Active TTL-only lease (`owner_pid == 0`) named by `--udid` WITHOUT its token: refused,
    //     because nothing else proves the caller holds it (the cross-line takeover bug).
    let ttl_lease = mk_lease("TTL-ONLY-UDID", 0, true);
    let err = acquire_sim_for_xcodebuild_test_with(
        "TTL-ONLY-UDID",
        true,
        None,
        now,
        &me,
        || Ok(vec![mk_dev("TTL-ONLY-UDID", "iPhone 18 Pro", "Booted")]),
        |_| Ok(Some(ttl_lease.clone())),
        |_| anyhow::bail!("must not lease another holder's TTL-only simulator from the pool"),
    )
    .err()
    .expect("a TTL-only lease without its token must be refused");
    assert!(format!("{err:#}").contains("--lease-token"), "{err:#}");

    // 2c) Same TTL-only lease WITH its token: reused, left running, never shut down here.
    let ttl_sess = acquire_sim_for_xcodebuild_test_with(
        "TTL-ONLY-UDID",
        true,
        None,
        now,
        &Caller::Token(ttl_lease.token.clone()),
        || Ok(vec![mk_dev("TTL-ONLY-UDID", "iPhone 18 Pro", "Booted")]),
        |_| Ok(Some(ttl_lease.clone())),
        |_| anyhow::bail!("must reuse the TTL-only lease instead of leasing from the pool"),
    )
    .expect("explicit --udid with the lease token must reuse the TTL-only lease");
    assert_eq!(ttl_sess.udid, "TTL-ONLY-UDID");
    assert!(!ttl_sess.booted_by_us);
    let ttl_rep = ttl_sess.finish_with(
        false,
        |_, _, _| anyhow::bail!("must not release a reused TTL-only lease"),
        |_, _, _| anyhow::bail!("must not release a reused TTL-only lease"),
        |_| anyhow::bail!("must not shut down a reused TTL-only lease"),
        |_| Ok(()),
    );
    assert!(!ttl_rep.shut_down);
    assert!(ttl_rep.shutdown_error.is_none(), "{ttl_rep:?}");

    // 2d) Held lease whose slim mode does not fit the run (`--stock` on a slim simulator): fail
    //     with the reason and what to do, instead of running UI tests on a slimmed simulator.
    let err = acquire_sim_for_xcodebuild_test_with(
        "TTL-ONLY-UDID",
        false,
        None,
        now,
        &Caller::Token(ttl_lease.token.clone()),
        || Ok(vec![mk_dev("TTL-ONLY-UDID", "iPhone 18 Pro", "Booted")]),
        |_| Ok(Some(ttl_lease.clone())),
        |_| anyhow::bail!("must not lease from the pool when the held simulator is incompatible"),
    )
    .err()
    .expect("a held slim simulator must be refused for a --stock run");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("stock mode") && msg.contains("--release"),
        "{msg}"
    );

    // 3) Explicit `--udid` that is `Shutdown` with NO active lease goes through the lease pool
    //    (pool caps / boot gate / watchdog) and is released with the new lease's token.
    let mut leased_req_query = None;
    let mut leased_adopt = None;
    let shut_lease = mk_lease("SHUTDOWN-UDID", std::process::id(), true);
    let sess3 = acquire_sim_for_xcodebuild_test_with(
        "SHUTDOWN-UDID",
        true,
        None,
        now,
        &me,
        || {
            Ok(vec![
                mk_dev("OTHER-1", "SHUTDOWN-UDID", "Booted"), // device name traps UDID-first order!
                mk_dev("SHUTDOWN-UDID", "iPhone 18 Pro", "Shutdown"),
            ])
        },
        |udid| {
            assert_eq!(
                udid, "SHUTDOWN-UDID",
                "exact UDID must match before device name"
            );
            Ok(None)
        },
        |req| {
            leased_req_query = Some(req.device_query.clone());
            leased_adopt = Some(req.adopt_booted);
            Ok(shut_lease.clone())
        },
    )
    .expect("unleased shutdown --udid must acquire through pool_lease");
    assert_eq!(leased_req_query.as_deref(), Some("SHUTDOWN-UDID"));
    assert_eq!(leased_adopt, Some(false));
    assert!(sess3.booted_by_us);
    let mut released_pool_with: Option<Caller> = None;
    let rep3 = sess3.finish_with(
        false,
        |_, _, caller| {
            released_pool_with = Some(caller.clone());
            Ok(ReleaseOutcome {
                udid: "SHUTDOWN-UDID".into(),
                released: true,
                shut_down: true,
                kept_running_reason: None,
                ..Default::default()
            })
        },
        |_, _, _| anyhow::bail!("pool lease should release with its own token"),
        |_| Ok(()),
        |_| Ok(()),
    );
    assert_eq!(
        released_pool_with,
        Some(Caller::Token(shut_lease.token.clone()))
    );
    assert!(rep3.shut_down);

    // 4) Omitted `--udid`: auto-leases `"iPhone"` from the simulator pool.
    let mut auto_query = None;
    let auto_lease = mk_lease("POOL-AUTO-UDID", std::process::id(), true);
    let mut auto_sess = acquire_sim_for_xcodebuild_test_with(
        "",
        true,
        None,
        now,
        &me,
        || anyhow::bail!("empty --udid should not list devices before pool_lease"),
        |_| anyhow::bail!("empty --udid should not read single lease before pool_lease"),
        |req| {
            auto_query = Some(req.device_query.clone());
            Ok(auto_lease.clone())
        },
    )
    .expect("empty --udid must auto-lease from simulator pool");
    assert_eq!(auto_query.as_deref(), Some("iPhone"));
    assert_eq!(auto_sess.udid, "POOL-AUTO-UDID");
    auto_sess.disarm();
}

#[test]
fn dev_physical_signing_loads_partitioned_provision_cache_and_tunnel_selector_never_passes_literal_tunnel(
) {
    use xcloom_sign::der_cms::{
        build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle, extract_x509_cert_details,
        CodeSignPrivateKey,
    };

    assert_eq!(physical_device_selector(true, "tunnel", "tunnel"), "");
    assert_eq!(physical_device_selector(true, "edge", "edge"), "");
    assert_eq!(physical_device_selector(false, "physical", "physical"), "");
    assert_eq!(
        physical_device_selector(false, "00008130-abc", "00008130-ABC"),
        "00008130-ABC"
    );

    assert!(check_run_logs_exit_status("com.acme.app", 0, None).is_ok());
    let crash_err = check_run_logs_exit_status("com.acme.app", 2, None).unwrap_err();
    assert!(crash_err.to_string().contains("crashed"), "{crash_err}");
    let q_err = check_run_logs_exit_status("com.acme.app", 0, Some("disk error")).unwrap_err();
    assert!(q_err.to_string().contains("disk error"), "{q_err}");

    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("provisioning");
    let tid = "TEAMDEV999";
    let tdir = cache.join(tid);
    fs::create_dir_all(&tdir).unwrap();

    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: Dev (TEAMDEV999)",
        tid,
        "US",
        -3600,
        86_400 * 100,
    )
    .unwrap();
    let p12 = export_pkcs12_bundle(&key, std::slice::from_ref(&cert), "rand_pw_99", "dev").unwrap();
    fs::write(tdir.join("dev.cer"), &cert).unwrap();
    fs::write(tdir.join("dev.key.pem"), key.to_pkcs8_pem().unwrap()).unwrap();
    fs::write(tdir.join("dev.p12"), &p12).unwrap();
    fs::write(tdir.join("dev.p12.pass"), "rand_pw_99").unwrap();

    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(format!("{tid}.com.acme.devapp")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String(tid.into()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let mut root = plist::Dictionary::new();
    root.insert(
        "UUID".into(),
        plist::Value::String("dev-prof-uuid-1".into()),
    );
    root.insert("Name".into(), plist::Value::String("Acme Dev".into()));
    root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(tid.into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(tid.into())]),
    );
    root.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(
            SystemTime::now() + Duration::from_secs(90 * 86_400),
        )),
    );
    root.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String("00008130-DEV1".into())]),
    );
    root.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(cert.clone())]),
    );
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();
    let prof = xcloom_test_support::cms_signed_data(&xml);
    fs::write(tdir.join("dev.mobileprovision"), &prof).unwrap();

    let details = extract_x509_cert_details(&cert).unwrap();
    let mut manifest = xcloom_asc::TeamProvisionManifest::new(tid, None);
    manifest.certs.push(xcloom_asc::CachedCertEntry {
        id: "dev1".into(),
        sha256_fingerprint: details.sha256_hex,
        sha1_fingerprint: details.sha1_hex,
        serial_hex: details.serial_hex,
        common_name: details.common_name,
        team_id: tid.into(),
        not_after_unix: details.not_after_unix,
        spki_sha256: details.spki_sha256_hex,
        cert_type: "IOS_DEVELOPMENT".into(),
        source: xcloom_asc::CertSource::AscIssued,
        has_wwdr_chain: false,
        cert_file: "dev.cer".into(),
        key_file: "dev.key.pem".into(),
        p12_file: "dev.p12".into(),
        p12_password_file: Some("dev.p12.pass".into()),
    });
    let pm = xcloom_sign::ProvisioningProfileMeta::from_bytes(prof).unwrap();
    manifest.profiles.insert(
        "development:com.acme.devapp".into(),
        xcloom_asc::CachedProfileEntry {
            id: pm.uuid.clone(),
            uuid: pm.uuid.clone(),
            team_id: pm.team_id.clone(),
            app_id_prefix: pm.app_id_prefix.clone(),
            bundle_id_pattern: pm.bundle_id_pattern.clone(),
            profile_channel: pm.profile_channel,
            expiration_unix: pm.expiration_unix,
            cert_sha256s: pm.cert_sha256s.clone(),
            devices_hash: pm.devices_hash_sha256(),
            profile_file: "dev.mobileprovision".into(),
        },
    );
    xcloom_asc::save_team_manifest_locked(&cache, &manifest).unwrap();

    let args = DevArgs {
        repo: PathBuf::from("."),
        scheme: String::new(),
        configuration: String::new(),
        device: "tunnel".into(),
        watch: false,
        canvas: false,
        port: DEFAULT_CANVAS_PORT,
        hot_port: 8790,
        runner_host: "127.0.0.1".into(),
        runner_port: 8100,
        relay_url: None,
        room_id: None,
        room_token: None,
        pair_secret: None,
        no_wait_ack: false,
        ack_timeout_secs: 20,
        cloudflare: false,
        team_id: String::new(),
        p12: None,
        p12_password_env: "XCLOOM_P12_PASSWORD".into(),
        cert: None,
        key: None,
        chain: None,
        max_events: None,
        skip_initial_build: true,
        json: false,
    };
    let opts = DevOptions::from(&args);
    let (resolved_team, mat) =
        resolve_dev_device_signing_with_prov_dir(&opts, &XCLoomRepoConfig::default(), Some(&cache))
            .expect("partitioned provisioning cache created by xcloom provision must resolve");
    assert_eq!(resolved_team, tid);
    assert!(!mat.is_adhoc());
}

#[test]
fn dev_local_build_options_forwards_signing_and_configuration_flags() {
    let mut args = tunnel_dev_args();
    args.device = "physical".into();
    args.scheme = "DemoApp".into();
    args.configuration = "Staging".into();
    args.team_id = "TEAM123456".into();
    args.p12 = Some(PathBuf::from("/tmp/dev.p12"));
    args.cert = Some(PathBuf::from("/tmp/dev.pem"));
    args.key = Some(PathBuf::from("/tmp/dev.key"));
    args.chain = Some(PathBuf::from("/tmp/wwdr.pem"));
    let opts = DevOptions::from(&args);
    let built = build_dev_local_build_options(
        &opts,
        Path::new("/tmp/repo"),
        "ios",
        Some("Staging".into()),
        false,
    );
    assert_eq!(built.configuration.as_deref(), Some("Staging"));
    assert_eq!(built.p12_path.as_deref(), Some(Path::new("/tmp/dev.p12")));
    assert_eq!(built.cert_path.as_deref(), Some(Path::new("/tmp/dev.pem")));
    assert_eq!(built.key_path.as_deref(), Some(Path::new("/tmp/dev.key")));
    assert_eq!(
        built.cert_chain_path.as_deref(),
        Some(Path::new("/tmp/wwdr.pem"))
    );
    assert_eq!(built.team_id, "TEAM123456");

    let test_args = TestArgs {
        configuration: "StagingTest".into(),
        ..Default::default()
    };
    let direct_opts = build_direct_test_options(
        &test_args,
        PathBuf::from("/tmp/Demo.xcodeproj"),
        Some("Demo".into()),
        ApplePlatform::IosSimulator,
        Path::new("/tmp/work"),
        Path::new("/tmp/cas"),
        &[],
    );
    assert_eq!(direct_opts.configuration, "StagingTest");
}

#[test]
fn xcodebuild_test_honors_cache_dir_work_dir_cloned_sp_and_build_settings() {
    let args = TestArgs {
        cache_dir: Some(PathBuf::from("/tmp/custom-cache")),
        work_dir: Some(PathBuf::from("/tmp/custom-work")),
        cloned_source_packages_dir: Some(PathBuf::from("/tmp/preseeded-sp")),
        untrusted_pr: false,
        ..Default::default()
    };
    let (cache_base, l1_dir, dd_dir, work_dir) =
        super::test_xcodebuild::resolve_xcodebuild_test_dirs(&args, "repo123");
    assert_eq!(cache_base, PathBuf::from("/tmp/custom-cache"));
    assert_eq!(l1_dir, PathBuf::from("/tmp/custom-cache/cas-l1"));
    assert_eq!(dd_dir, PathBuf::from("/tmp/custom-work/derived-data"));
    assert_eq!(work_dir, PathBuf::from("/tmp/custom-work"));

    let untrusted_args = TestArgs {
        untrusted_pr: true,
        ..args.clone()
    };
    let (_, u_l1, u_dd, u_work) =
        super::test_xcodebuild::resolve_xcodebuild_test_dirs(&untrusted_args, "repo123");
    assert_eq!(u_l1, PathBuf::from("/tmp/custom-cache/untrusted/cas-l1"));
    assert_eq!(
        u_dd,
        PathBuf::from("/tmp/custom-work/untrusted/derived-data")
    );
    assert_eq!(u_work, PathBuf::from("/tmp/custom-work/untrusted"));

    let mut cfg = XCLoomRepoConfig::default();
    cfg.build_settings.insert(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS".into(),
        "DEBUG FEATURE_X".into(),
    );
    cfg.build_only_settings
        .insert("GCC_PREPROCESSOR_DEFINITIONS".into(), "DEMO=1".into());
    cfg.build_env
        .insert("CUSTOM_BUILD_FLAG".into(), "enabled".into());

    let mut argv = vec!["test".to_string()];
    super::test_xcodebuild::append_xcodebuild_test_extra_args(
        &mut argv,
        args.cloned_source_packages_dir.as_deref(),
        Some(&cfg),
        false,
        true,
    );
    assert!(argv
        .windows(2)
        .any(|w| w == ["-clonedSourcePackagesDirPath", "/tmp/preseeded-sp"]));
    assert!(argv.contains(&"SWIFT_ACTIVE_COMPILATION_CONDITIONS=DEBUG FEATURE_X".to_string()));
    assert!(argv.contains(&"GCC_PREPROCESSOR_DEFINITIONS=DEMO=1".to_string()));

    // Untrusted PR runs must NOT inject repo build_settings while still honoring explicit CLI
    // clonedSourcePackagesDirPath.
    let mut untrusted_argv = vec!["test".to_string()];
    super::test_xcodebuild::append_xcodebuild_test_extra_args(
        &mut untrusted_argv,
        args.cloned_source_packages_dir.as_deref(),
        Some(&cfg),
        true,
        true,
    );
    assert!(untrusted_argv
        .windows(2)
        .any(|w| w == ["-clonedSourcePackagesDirPath", "/tmp/preseeded-sp"]));
    assert!(!untrusted_argv
        .iter()
        .any(|a| a.starts_with("SWIFT_ACTIVE_COMPILATION_CONDITIONS=")));

    let td = tempfile::tempdir().unwrap();
    let mut wt_cache = xcloom_worker::worktree_cache::LocalCacheSession::new(
        td.path(),
        &td.path().join("dd"),
        &td.path().join("cache"),
        &td.path().join("cas-l1"),
    );
    let (env_map, _) = super::test_xcodebuild::build_trusted_xcodebuild_test_env(
        td.path(),
        Some(&cfg),
        "/Applications/Xcode.app/Contents/Developer",
        false,
        &mut wt_cache,
    );
    assert_eq!(
        env_map.get("CUSTOM_BUILD_FLAG").map(String::as_str),
        Some("enabled")
    );
    assert_eq!(
        env_map.get("DEVELOPER_DIR").map(String::as_str),
        Some("/Applications/Xcode.app/Contents/Developer")
    );
}

/// `xcloom dev` in a directory with no project fails at once with `build`'s `project_not_found`
/// error and leaves the directory untouched (it used to create `.xcloom/dev-patches` and then
/// watch forever).
#[tokio::test]
async fn dev_without_project_fails_fast_and_writes_nothing() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        dev: DevArgs,
    }
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().to_str().unwrap();
    for extra in [&[][..], &["--watch"][..], &["--skip-initial-build"][..]] {
        let mut argv = vec!["dev", "--repo", repo];
        argv.extend_from_slice(extra);
        let cli = <Cli as clap::Parser>::try_parse_from(&argv).unwrap();
        let err = run_dev_cmd(&cli.dev).await.unwrap_err();
        assert_eq!(crate::output::error_code(&err), "project_not_found");
        assert_eq!(crate::output::error_exit_code(&err), 1);
        let msg = crate::output::render_error_message(&err);
        assert!(
            msg.starts_with("no Xcode project, workspace, Package.swift or project.yml in "),
            "{msg}"
        );
        assert!(msg.contains("xcloom dev --repo path/to/App"), "{msg}");
    }
    let left: Vec<_> = fs::read_dir(td.path()).unwrap().collect();
    assert!(
        left.is_empty(),
        "dev wrote into a directory with no project: {left:?}"
    );
}

/// `xcloom run` builds hot-ready and loads the hot-reload agent exactly when a later
/// `hot --reload` can reach the app: a local non-Release build on a simulator it keeps.
/// Otherwise the build keeps its usual flags (and cache entries) and the app starts without the
/// agent: run_app derives both the extra build settings and the agent env from this one answer.
#[test]
fn run_prepares_hot_reload_only_for_local_builds_on_a_kept_simulator() {
    use super::run_app::{run_prepares_hot_reload, RunSimLifecycle};
    use xcloom_core::config::ApplePlatform;
    let keep = RunSimLifecycle::Keep {
        owner_pid: None,
        ttl_secs: 60,
    };
    let release = RunSimLifecycle::Release;
    let sim = ApplePlatform::IosSimulator;
    let rows = [
        (sim, false, None, keep, true),
        (sim, false, Some("Debug"), keep, true),
        (sim, false, Some("Staging"), keep, true),
        // A Release build keeps its optimized code (no hot flags, no agent), whatever the case.
        (sim, false, Some("Release"), keep, false),
        (sim, false, Some("release"), keep, false),
        (sim, false, Some(" RELEASE "), keep, false),
        (sim, false, None, release, false),
        (sim, true, None, keep, false),
        (ApplePlatform::Ios, false, None, keep, false),
        (ApplePlatform::MacOs, false, None, keep, false),
    ];
    for (platform, remote, configuration, lifecycle, want) in rows {
        assert_eq!(
            run_prepares_hot_reload(platform, remote, configuration, lifecycle),
            want,
            "{platform:?} remote={remote} configuration={configuration:?} {lifecycle:?}"
        );
    }
}

/// `xcloom run` keeps the simulator for `hot --reload` only for a person at a terminal (or with
/// `--keep-sim`); `--json`, CI and piped runs release it when the command exits.
#[test]
fn run_sim_lifecycle_decision_table() {
    use super::run_app::{
        decide_run_sim_lifecycle, RunSimInputs, RunSimLifecycle, KEEP_SIM_IDLE_TTL_SECS,
    };
    let keep = |owner_pid| RunSimLifecycle::Keep {
        owner_pid,
        ttl_secs: KEEP_SIM_IDLE_TTL_SECS,
    };
    let human = RunSimInputs {
        stdout_tty: true,
        ..RunSimInputs::default()
    };
    let rows: [(&str, RunSimInputs, RunSimLifecycle); 9] = [
        ("interactive terminal", human, keep(None)),
        (
            "--json",
            RunSimInputs {
                json: true,
                ..human
            },
            RunSimLifecycle::Release,
        ),
        (
            "CI",
            RunSimInputs { ci: true, ..human },
            RunSimLifecycle::Release,
        ),
        ("piped", RunSimInputs::default(), RunSimLifecycle::Release),
        (
            "--no-keep-sim at a terminal",
            RunSimInputs {
                no_keep_sim: true,
                ..human
            },
            RunSimLifecycle::Release,
        ),
        (
            "--keep-sim piped",
            RunSimInputs {
                keep_sim: true,
                ..RunSimInputs::default()
            },
            keep(None),
        ),
        (
            "--keep-sim --json in CI",
            RunSimInputs {
                keep_sim: true,
                json: true,
                ci: true,
                ..RunSimInputs::default()
            },
            keep(None),
        ),
        (
            "--keep-sim --owner-pid",
            RunSimInputs {
                keep_sim: true,
                owner_pid: Some(4242),
                ..RunSimInputs::default()
            },
            keep(Some(4242)),
        ),
        (
            "--json at a terminal in CI",
            RunSimInputs {
                json: true,
                ci: true,
                ..human
            },
            RunSimLifecycle::Release,
        ),
    ];
    for (name, inputs, want) in rows {
        assert_eq!(decide_run_sim_lifecycle(inputs), want, "{name}");
    }
    // Every combination: an explicit flag always wins, and a kept lease always has a TTL.
    for bits in 0u8..32 {
        let i = RunSimInputs {
            keep_sim: bits & 1 != 0,
            no_keep_sim: bits & 2 != 0 && bits & 1 == 0,
            owner_pid: None,
            json: bits & 4 != 0,
            stdout_tty: bits & 8 != 0,
            ci: bits & 16 != 0,
        };
        match decide_run_sim_lifecycle(i) {
            RunSimLifecycle::Release => assert!(!i.keep_sim, "{i:?}"),
            RunSimLifecycle::Keep { ttl_secs, .. } => {
                assert!(!i.no_keep_sim, "{i:?}");
                assert_eq!(ttl_secs, KEEP_SIM_IDLE_TTL_SECS);
            }
        }
    }
}

#[test]
fn run_keep_sim_flags_conflict_and_kept_note_names_the_ttl_and_stop_command() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        run: RunArgs,
    }
    let parse = |argv: &[&str]| <Cli as clap::Parser>::try_parse_from(argv);
    assert!(parse(&["run", "--no-keep-sim"]).unwrap().run.no_keep_sim);
    assert!(parse(&["run", "--keep-sim", "--no-keep-sim"]).is_err());
    assert!(parse(&["run", "--no-keep-sim", "--owner-pid", "4242"]).is_err());

    let kept = xcloom_sim::lease::KeptLease {
        udid: "ABCD-1234".into(),
        owner_pid: None,
        ttl_secs: super::run_app::KEEP_SIM_IDLE_TTL_SECS,
        token: xcloom_sim::lease::LeaseToken::parse("0a1b2c").unwrap(),
    };
    assert_eq!(
        super::run_app::kept_sim_note(&kept),
        "simulator ABCD-1234 kept for hot reload (shuts down after 30 min idle; stop now: xcloom sim shutdown ABCD-1234 --lease-token 0a1b2c)"
    );
    let bound = xcloom_sim::lease::KeptLease {
        owner_pid: Some(4242),
        ..kept
    };
    assert!(super::run_app::kept_sim_note(&bound)
        .contains("shuts down after 30 min idle or when pid 4242 exits;"));
}

/// `clean --cas` removes every compilation cache under the cache root, including the Direct
/// Engine stores and their shared module caches, and never follows a symlinked cache folder.
#[cfg(unix)]
#[test]
fn clean_cas_removes_every_compilation_cache_but_not_through_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    for rel in [
        "cas-l1/objects",
        "direct-cas/module-cache",
        "untrusted/direct-cas/swift-wmo",
        "global-direct-cas/module-cache",
        "derived-data/app-1",
    ] {
        fs::create_dir_all(cache.join(rel)).unwrap();
        fs::write(cache.join(rel).join("f"), b"x").unwrap();
    }
    let victim = td.path().join("elsewhere");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("keep"), b"x").unwrap();

    let planned = super::clean::remove_cas_dirs(&cache, true);
    assert_eq!(planned.len(), 4, "{planned:?}");
    assert!(
        cache.join("direct-cas/module-cache/f").is_file(),
        "dry run keeps files"
    );

    let removed = super::clean::remove_cas_dirs(&cache, false);
    assert_eq!(removed.len(), 4, "{removed:?}");
    for rel in [
        "cas-l1",
        "direct-cas",
        "untrusted/direct-cas",
        "global-direct-cas",
    ] {
        assert!(!cache.join(rel).exists(), "{rel} must be removed");
    }
    assert!(
        cache.join("derived-data/app-1/f").is_file(),
        "derived data is not a CAS"
    );

    // A cache folder that is a symlink is left alone, and so is what it points at.
    std::os::unix::fs::symlink(&victim, cache.join("global-direct-cas")).unwrap();
    assert!(super::clean::remove_cas_dirs(&cache, false).is_empty());
    assert!(victim.join("keep").is_file());
}

/// `clean` text: binary units like `cache stats`, `~` for home paths, and a `kept:` line that
/// names only the compilation caches that exist (none, no line).
#[cfg(unix)]
#[test]
fn clean_text_uses_binary_units_tilde_paths_and_lists_only_existing_kept_caches() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let cache = home.join(".cache/xcloom");
    fs::create_dir_all(cache.join("direct-cas")).unwrap();
    fs::create_dir_all(cache.join("derived-data")).unwrap();
    let kept = super::clean::existing_cas_dirs(&cache);
    assert_eq!(kept, vec![cache.join("direct-cas")]);

    let dd = cache.join("derived-data/App-1").display().to_string();
    let sized = vec![
        (dd, 3 * 1024 * 1024 + 512 * 1024),
        ("/opt/x/.build".to_string(), 2048),
    ];
    let dry = super::clean::CleanText {
        dry_run: true,
        cas: false,
        sized: &sized,
        kept: &kept,
        elapsed_ms: 1.0,
    };
    assert_eq!(
        dry.render(Some(&home)),
        "xcloom clean --dry-run: would remove 2 paths, 3.5 MiB; nothing was removed\n\
         \x20    3.5 MiB  ~/.cache/xcloom/derived-data/App-1\n\
         \x20    2.0 KiB  /opt/x/.build\n\
         \x20 kept: ~/.cache/xcloom/direct-cas (compilation caches shared by every project on this machine; pass --cas to remove them)\n"
    );

    let one = vec![("/opt/x/.build".to_string(), 10)];
    let real = super::clean::CleanText {
        dry_run: false,
        cas: false,
        sized: &one,
        kept: &[],
        elapsed_ms: 2.0,
    };
    let text = real.render(Some(&home));
    assert_eq!(
        text,
        "xcloom clean: removed 1 path (10 B freed) in 2.0 ms\n"
    );
    assert!(!text.contains("preserved="), "{text}");

    // An empty cache root keeps nothing, so there is no `kept:` line at all.
    let empty = td.path().join("empty-cache");
    fs::create_dir_all(&empty).unwrap();
    assert!(super::clean::existing_cas_dirs(&empty).is_empty());
}
