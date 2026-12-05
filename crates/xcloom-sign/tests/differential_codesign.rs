use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Cursor;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::OnceLock;
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
use xcloom_sign::{
    sign_app_tree_pure, verify_signature_pure, write_entitlements_plist_file, SigningMaterial,
};

const LC_SEGMENT_64: u32 = 0x19;
const LC_BUILD_VERSION: u32 = 0x32;
const MH_EXECUTE: u32 = 0x2;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const PLATFORM_IOS: u32 = 2;

struct CachedSigningFixtures {
    p256: SigningMaterial,
    rsa2048: SigningMaterial,
}

fn shared_signing_fixtures() -> &'static CachedSigningFixtures {
    static FIXTURES: OnceLock<CachedSigningFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let ec_key = CodeSignPrivateKey::generate_p256();
        let ec_cert =
            build_self_signed_x509_cert_der(&ec_key, "XCLoom Differential EC Signer", "US")
                .expect("build P-256 self-signed cert");
        let p256 = SigningMaterial::from_der_and_key(vec![ec_cert], ec_key)
            .expect("P-256 SigningMaterial");

        let rsa_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let rsa_cert =
            build_self_signed_x509_cert_der(&rsa_key, "XCLoom Differential RSA Signer", "US")
                .expect("build RSA-2048 self-signed cert");
        let rsa2048 = SigningMaterial::from_der_and_key(vec![rsa_cert], rsa_key)
            .expect("RSA-2048 SigningMaterial");

        CachedSigningFixtures { p256, rsa2048 }
    })
}

/// Synthesize a minimal valid 64-bit `arm64` Mach-O (`MH_EXECUTE`) with 16 KiB-aligned
/// `__TEXT` (`__text` `ret`), `__LINKEDIT`, and `LC_BUILD_VERSION` (`iOS 17.0`) in pure Rust.
fn synth_minimal_arm64_ios_macho() -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000]; // two 16 KiB pages
    let ncmds: u32 = 3; // __TEXT + __LINKEDIT + LC_BUILD_VERSION
    let sizeofcmds: u32 = 152 + 72 + 24;

    // mach_header_64 (32 bytes)
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    bin[8..12].copy_from_slice(&0u32.to_le_bytes());
    bin[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // LC_SEGMENT_64 "__TEXT" (offset 32, size 152)
    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 40..c0 + 48].copy_from_slice(&0u64.to_le_bytes());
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
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // arm64 `ret`

    // LC_SEGMENT_64 "__LINKEDIT" (offset 184, size 72)
    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    // LC_BUILD_VERSION (offset 256, size 24): iOS 17.0, SDK 18.0
    let c2 = 256usize;
    bin[c2..c2 + 4].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
    bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c2 + 8..c2 + 12].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
    bin[c2 + 12..c2 + 16].copy_from_slice(&0x0011_0000u32.to_le_bytes());
    bin[c2 + 16..c2 + 20].copy_from_slice(&0x0012_0000u32.to_le_bytes());
    bin[c2 + 20..c2 + 24].copy_from_slice(&0u32.to_le_bytes());

    bin
}

fn write_exec_macho(path: &Path) {
    fs::write(path, synth_minimal_arm64_ios_macho()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn create_app_with_nested_appex(
    root_dir: &Path,
    name_tag: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let app_dir = root_dir.join(format!("Oracle{name_tag}.app"));
    let appex_dir = app_dir.join("PlugIns").join("QuickWidget.appex");
    fs::create_dir_all(&appex_dir).unwrap();

    write_exec_macho(&app_dir.join("OracleApp"));
    fs::write(app_dir.join("PkgInfo"), b"APPL????").unwrap();
    fs::write(app_dir.join("config.json"), br#"{"channel":"oracle"}"#).unwrap();

    let mut app_info = Dictionary::new();
    app_info.insert(
        "CFBundleExecutable".into(),
        Value::String("OracleApp".into()),
    );
    app_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.oracleapp".into()),
    );
    app_info.insert("CFBundleName".into(), Value::String("OracleApp".into()));
    app_info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    app_info.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0.0".into()),
    );
    app_info.insert("CFBundleVersion".into(), Value::String("100".into()));
    app_info.insert("LSRequiresIPhoneOS".into(), Value::Boolean(true));
    write_entitlements_plist_file(&app_dir.join("Info.plist"), &app_info).unwrap();

    // Nested `.appex`
    write_exec_macho(&appex_dir.join("QuickWidget"));
    fs::write(
        appex_dir.join("widget_theme.json"),
        br#"{"accent":"amber"}"#,
    )
    .unwrap();
    let mut ext_ns = Dictionary::new();
    ext_ns.insert(
        "NSExtensionPointIdentifier".into(),
        Value::String("com.apple.widgetkit-extension".into()),
    );
    let mut appex_info = Dictionary::new();
    appex_info.insert(
        "CFBundleExecutable".into(),
        Value::String("QuickWidget".into()),
    );
    appex_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.oracleapp.widget".into()),
    );
    appex_info.insert("CFBundleName".into(), Value::String("QuickWidget".into()));
    appex_info.insert("CFBundlePackageType".into(), Value::String("XPC!".into()));
    appex_info.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0.0".into()),
    );
    appex_info.insert("CFBundleVersion".into(), Value::String("100".into()));
    appex_info.insert("NSExtension".into(), Value::Dictionary(ext_ns));
    write_entitlements_plist_file(&appex_dir.join("Info.plist"), &appex_info).unwrap();

    (app_dir, appex_dir)
}

#[cfg(target_os = "macos")]
fn assert_macos_codesign_oracle(bundle_path: &Path, expected_entitlements: &Dictionary) {
    let verify_out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-vvv"])
        .arg(bundle_path)
        .output()
        .expect("invoke /usr/bin/codesign --verify --deep --strict -vvv");
    assert!(
        verify_out.status.success(),
        "Apple codesign --verify --deep --strict -vvv failed on {}:\nstdout: {}\nstderr: {}",
        bundle_path.display(),
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let ent_out = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", ":-"])
        .arg(bundle_path)
        .output()
        .expect("invoke /usr/bin/codesign -d --entitlements :-");
    assert!(
        ent_out.status.success(),
        "Apple codesign -d --entitlements :- failed on {}:\nstderr: {}",
        bundle_path.display(),
        String::from_utf8_lossy(&ent_out.stderr)
    );

    let xml_start = ent_out
        .stdout
        .windows(5)
        .position(|w| w == b"<?xml")
        .expect("codesign -d --entitlements :- stdout must contain XML plist");
    let parsed_val = Value::from_reader_xml(Cursor::new(&ent_out.stdout[xml_start..]))
        .expect("parse XML entitlements emitted by Apple codesign");
    let actual_dict = parsed_val
        .into_dictionary()
        .expect("entitlements root must be Dictionary");
    assert_eq!(
        &actual_dict,
        expected_entitlements,
        "Apple codesign extracted entitlements mismatch on {}",
        bundle_path.display()
    );
}

#[test]
fn differential_codesign_verifies_synthesized_app_and_nested_appex_with_entitlements() {
    let fx = shared_signing_fixtures();
    let tmp = tempfile::tempdir().unwrap();

    let mut root_ent = Dictionary::new();
    root_ent.insert(
        "application-identifier".into(),
        Value::String("TEAM778899.com.example.oracleapp".into()),
    );
    root_ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String("TEAM778899".into()),
    );
    root_ent.insert("get-task-allow".into(), Value::Boolean(true));
    root_ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.example.oracleapp".into())]),
    );

    let mut appex_ent = Dictionary::new();
    appex_ent.insert(
        "application-identifier".into(),
        Value::String("TEAM778899.com.example.oracleapp.widget".into()),
    );
    appex_ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String("TEAM778899".into()),
    );
    appex_ent.insert("get-task-allow".into(), Value::Boolean(true));
    appex_ent.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.example.oracleapp".into())]),
    );

    let cases = [
        ("AdHoc", SigningMaterial::AdHoc),
        ("P256", fx.p256.clone()),
        ("RSA2048", fx.rsa2048.clone()),
    ];

    std::thread::scope(|s| {
        for (label, material) in cases {
            let tmp_root = tmp.path();
            let root_ent_ref = &root_ent;
            let appex_ent_ref = &appex_ent;
            s.spawn(move || {
                // Ad-hoc CodeDirectories carry no TeamIdentifier (same as `codesign -s -`).
                let expected_team = if material.is_adhoc() {
                    ""
                } else {
                    "TEAM778899"
                };
                let (app_dir, appex_dir) = create_app_with_nested_appex(tmp_root, label);
                let mut ent_map = BTreeMap::new();
                ent_map.insert(app_dir.clone(), root_ent_ref.clone());
                ent_map.insert(appex_dir.clone(), appex_ent_ref.clone());

                let signed_count = sign_app_tree_pure(&app_dir, "TEAM778899", &ent_map, &material)
                    .expect("sign_app_tree_pure must succeed");
                assert_eq!(
                    signed_count, 2,
                    "must sign nested .appex first, then root .app"
                );

                let root_rep = verify_signature_pure(&app_dir).expect("verify root .app pure");
                assert!(root_rep.valid);
                assert!(root_rep.has_entitlements);
                assert!(root_rep.has_der_entitlements);
                assert_eq!(root_rep.identifier, "com.example.oracleapp");
                assert_eq!(root_rep.team_id, expected_team);

                let ext_rep = verify_signature_pure(&appex_dir).expect("verify nested .appex pure");
                assert!(ext_rep.valid);
                assert!(ext_rep.has_entitlements);
                assert!(ext_rep.has_der_entitlements);
                assert_eq!(ext_rep.identifier, "com.example.oracleapp.widget");

                #[cfg(target_os = "macos")]
                {
                    if Path::new("/usr/bin/codesign").is_file() {
                        assert_macos_codesign_oracle(&app_dir, root_ent_ref);
                        // Also verify Apple codesign extracts exact nested `.appex` entitlements
                        let ext_ent_out = Command::new("/usr/bin/codesign")
                            .args(["-d", "--entitlements", ":-"])
                            .arg(&appex_dir)
                            .output()
                            .expect("codesign -d on nested .appex");
                        assert!(ext_ent_out.status.success());
                        let xml_idx = ext_ent_out
                            .stdout
                            .windows(5)
                            .position(|w| w == b"<?xml")
                            .expect("nested .appex XML entitlements");
                        let ext_dict =
                            Value::from_reader_xml(Cursor::new(&ext_ent_out.stdout[xml_idx..]))
                                .unwrap()
                                .into_dictionary()
                                .unwrap();
                        assert_eq!(&ext_dict, appex_ent_ref);
                    }
                }
            });
        }
    });
}

/// Real macOS executables built once by `xcrun clang` (main app binary and an extension-less helper).
#[cfg(target_os = "macos")]
fn clang_built_macos_executables() -> &'static (Vec<u8>, Vec<u8>) {
    static BINS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    BINS.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let build = |name: &str, body: &str| -> Vec<u8> {
            let src = td.path().join(format!("{name}.c"));
            fs::write(&src, body).unwrap();
            let out = td.path().join(name);
            let st = Command::new("xcrun")
                .args(["clang", "-O1", "-target", "arm64-apple-macos13"])
                .arg(&src)
                .arg("-o")
                .arg(&out)
                .output()
                .expect("xcrun clang is available on macOS");
            assert!(
                st.status.success(),
                "clang failed: {}",
                String::from_utf8_lossy(&st.stderr)
            );
            fs::read(&out).unwrap()
        };
        (
            build("Main", "int main(void) { return 0; }\n"),
            build("helper", "int main(void) { return 1; }\n"),
        )
    })
}

/// A macOS `.app` with extension-less helper executables in `Contents/MacOS/` and
/// `Contents/Helpers/` must have every helper signed and sealed, so Apple's verifier accepts it.
#[cfg(target_os = "macos")]
#[test]
fn differential_codesign_macos_app_with_extensionless_helpers_verifies_deep_strict() {
    use std::os::unix::fs::PermissionsExt;
    let (main_bin, helper_bin) = clang_built_macos_executables();
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("HelperHost.app");
    let contents = app.join("Contents");
    for d in ["MacOS", "Helpers/tools", "Resources"] {
        fs::create_dir_all(contents.join(d)).unwrap();
    }
    let put_exec = |p: &Path, bytes: &[u8]| {
        fs::write(p, bytes).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    };
    put_exec(&contents.join("MacOS/HelperHost"), main_bin);
    put_exec(&contents.join("MacOS/helper"), helper_bin);
    put_exec(&contents.join("Helpers/cli"), helper_bin);
    put_exec(&contents.join("Helpers/tools/deep-cli"), helper_bin);
    fs::write(contents.join("Helpers/README.txt"), b"not code").unwrap();
    fs::write(contents.join("Resources/data.txt"), b"resource").unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.example.helperhost".into()),
    );
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("HelperHost".into()),
    );
    info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    Value::Dictionary(info)
        .to_file_xml(contents.join("Info.plist"))
        .unwrap();

    let signed = sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
    assert_eq!(signed, 4, "root app + three helpers must be signed");
    verify_signature_pure(&app).unwrap();

    let cr = fs::read(contents.join("_CodeSignature/CodeResources")).unwrap();
    let cr = Value::from_reader_xml(Cursor::new(&cr)).unwrap();
    let files2 = cr
        .as_dictionary()
        .and_then(|d| d.get("files2"))
        .and_then(|v| v.as_dictionary())
        .unwrap();
    for rel in ["MacOS/helper", "Helpers/cli", "Helpers/tools/deep-cli"] {
        let entry = files2
            .get(rel)
            .and_then(|v| v.as_dictionary())
            .unwrap_or_else(|| panic!("{rel} missing from files2"));
        assert!(
            entry.contains_key("cdhash"),
            "{rel} must be sealed as nested code"
        );
    }
    assert!(files2
        .get("Helpers/README.txt")
        .and_then(|v| v.as_dictionary())
        .is_some_and(|d| d.contains_key("hash2")));

    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-vvv"])
        .arg(&app)
        .output()
        .expect("invoke /usr/bin/codesign");
    assert!(
        out.status.success(),
        "Apple codesign --verify --deep --strict rejected the bundle:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
