//! Regressions found by the differential suite (`tests/differential/checks/sign.py`), judged by
//! Apple's own `/usr/bin/codesign` on real clang-built universal (x86_64 + arm64) binaries:
//!
//! - nested code in a universal macOS app must be sealed with a requirement that accepts every
//!   slice (`cdhash H"<arm64>" or cdhash H"<x86_64>"`), otherwise `codesign --verify --deep
//!   --strict` reports "nested code is modified or invalid";
//! - `verify_signature_pure` must accept an app that codesign signed that way;
//! - re-signing an already signed tree keeps each nested item's own entitlements and identifier;
//! - the default identifier of a bare Mach-O follows codesign's rule.
#![cfg(target_os = "macos")]

use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
use xcloom_sign::{
    resolve_code_item, sign_app_tree_preserving_entitlements, sign_app_tree_pure,
    sign_app_tree_with_settings, sign_single_item_pure, verify_signature_pure, SignSettings,
    SigningMaterial,
};

struct UniversalBins {
    _dir: tempfile::TempDir,
    main: Vec<u8>,
    helper: Vec<u8>,
    dylib: Vec<u8>,
}

/// Universal (x86_64 + arm64) executables and a dylib, compiled once per test binary.
fn universal_bins() -> &'static UniversalBins {
    static BINS: OnceLock<UniversalBins> = OnceLock::new();
    BINS.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let build = |name: &str, body: &str, extra: &[&str]| -> Vec<u8> {
            let src = dir.path().join(format!("{name}.c"));
            fs::write(&src, body).unwrap();
            let out = dir.path().join(name);
            let st = Command::new("/usr/bin/xcrun")
                .args([
                    "clang",
                    "-O1",
                    "-arch",
                    "x86_64",
                    "-arch",
                    "arm64",
                    "-mmacosx-version-min=13.0",
                ])
                .args(extra)
                .arg(&src)
                .arg("-o")
                .arg(&out)
                .output()
                .expect("xcrun clang must exist on macOS");
            assert!(
                st.status.success(),
                "clang: {}",
                String::from_utf8_lossy(&st.stderr)
            );
            fs::read(&out).unwrap()
        };
        let main = build("Host", "int main(void) { return 0; }\n", &[]);
        let helper = build("agent", "int main(void) { return 3; }\n", &[]);
        let dylib = build(
            "Kit",
            "int kit_value(void) { return 7; }\n",
            &[
                "-dynamiclib",
                "-install_name",
                "@rpath/Kit.framework/Versions/A/Kit",
            ],
        );
        UniversalBins {
            _dir: dir,
            main,
            helper,
            dylib,
        }
    })
}

fn put_exec(p: &Path, bytes: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

fn put_info(p: &Path, pairs: &[(&str, &str)]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).into(), Value::String((*v).into()));
    }
    Value::Dictionary(d).to_file_xml(p).unwrap();
}

/// `Host.app` (universal) with a versioned framework, an extension-less helper and an appex.
fn universal_mac_app(parent: &Path) -> PathBuf {
    let b = universal_bins();
    let app = parent.join("Host.app");
    let c = app.join("Contents");
    put_exec(&c.join("MacOS/Host"), &b.main);
    put_info(
        &c.join("Info.plist"),
        &[
            ("CFBundleExecutable", "Host"),
            ("CFBundleIdentifier", "com.example.host"),
            ("CFBundlePackageType", "APPL"),
            ("CFBundleVersion", "1"),
        ],
    );
    fs::create_dir_all(c.join("Resources")).unwrap();
    fs::write(c.join("Resources/data.txt"), b"resource").unwrap();
    put_exec(&c.join("Helpers/agent"), &b.helper);

    let fw = c.join("Frameworks/Kit.framework");
    put_exec(&fw.join("Versions/A/Kit"), &b.dylib);
    put_info(
        &fw.join("Versions/A/Resources/Info.plist"),
        &[
            ("CFBundleExecutable", "Kit"),
            ("CFBundleIdentifier", "com.example.kit"),
            ("CFBundlePackageType", "FMWK"),
            ("CFBundleVersion", "1"),
        ],
    );
    symlink("A", fw.join("Versions/Current")).unwrap();
    symlink("Versions/Current/Kit", fw.join("Kit")).unwrap();
    symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();

    let ext = c.join("PlugIns/Share.appex/Contents");
    put_exec(&ext.join("MacOS/Share"), &b.main);
    put_info(
        &ext.join("Info.plist"),
        &[
            ("CFBundleExecutable", "Share"),
            ("CFBundleIdentifier", "com.example.host.share"),
            ("CFBundlePackageType", "XPC!"),
            ("CFBundleVersion", "1"),
        ],
    );
    app
}

fn codesign(args: &[&str], target: &Path) {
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

fn codesign_verify_deep_strict(app: &Path) -> Result<(), String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "--verbose=4"])
        .arg(app)
        .output()
        .unwrap();
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// `codesign -dvvv -a <arch>` CDHash (20-byte truncated, lowercase hex).
fn apple_cdhash(path: &Path, arch: &str) -> String {
    let out = Command::new("/usr/bin/codesign")
        .args(["-dvvv", "-a", arch])
        .arg(path)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    err.lines()
        .find_map(|l| l.strip_prefix("CDHash="))
        .unwrap_or_else(|| panic!("no CDHash for {} [{arch}]: {err}", path.display()))
        .trim()
        .to_string()
}

fn apple_identifier(path: &Path) -> String {
    let out = Command::new("/usr/bin/codesign")
        .arg("-dv")
        .arg(path)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    err.lines()
        .find_map(|l| l.strip_prefix("Identifier="))
        .unwrap_or_else(|| panic!("no Identifier for {}: {err}", path.display()))
        .trim()
        .to_string()
}

fn apple_entitlements(path: &Path) -> Option<Dictionary> {
    let out = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let start = out.stdout.windows(5).position(|w| w == b"<?xml")?;
    Value::from_reader_xml(Cursor::new(&out.stdout[start..]))
        .ok()
        .and_then(|v| v.into_dictionary())
}

fn files2(app: &Path) -> Dictionary {
    let cr = fs::read(app.join("Contents/_CodeSignature/CodeResources")).unwrap();
    Value::from_reader_xml(Cursor::new(&cr))
        .unwrap()
        .into_dictionary()
        .unwrap()
        .get("files2")
        .and_then(|v| v.as_dictionary())
        .cloned()
        .unwrap()
}

fn write_ent(path: &Path, d: &Dictionary) {
    Value::Dictionary(d.clone()).to_file_xml(path).unwrap();
}

fn dict(pairs: &[(&str, Value)]) -> Dictionary {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).into(), v.clone());
    }
    d
}

#[test]
fn universal_nested_code_is_sealed_for_every_slice_and_passes_codesign_deep_strict() {
    let tmp = tempfile::tempdir().unwrap();
    let app = universal_mac_app(tmp.path());
    sign_app_tree_pure(&app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();

    codesign_verify_deep_strict(&app).unwrap_or_else(|e| panic!("codesign rejected: {e}"));

    let f2 = files2(&app);
    let c = app.join("Contents");
    for (rel, path) in [
        ("Helpers/agent", c.join("Helpers/agent")),
        (
            "Frameworks/Kit.framework",
            c.join("Frameworks/Kit.framework"),
        ),
        ("PlugIns/Share.appex", c.join("PlugIns/Share.appex")),
    ] {
        let entry = f2.get(rel).and_then(|v| v.as_dictionary()).unwrap();
        let req = entry
            .get("requirement")
            .and_then(|v| v.as_string())
            .unwrap();
        let arm = apple_cdhash(&path, "arm64");
        let x86 = apple_cdhash(&path, "x86_64");
        assert_eq!(
            req,
            format!("cdhash H\"{arm}\" or cdhash H\"{x86}\""),
            "{rel}: requirement must name every slice, arm64 first like codesign"
        );
        let key = entry.get("cdhash").and_then(|v| v.as_data()).unwrap();
        assert_eq!(
            hex::encode(key),
            arm,
            "{rel}: cdhash key is the arm64 slice, like codesign"
        );
    }
}

#[test]
fn verify_pure_accepts_codesign_signed_universal_app() {
    let tmp = tempfile::tempdir().unwrap();
    let app = universal_mac_app(tmp.path());
    let c = app.join("Contents");
    for item in [
        c.join("Helpers/agent"),
        c.join("Frameworks/Kit.framework"),
        c.join("PlugIns/Share.appex"),
        app.clone(),
    ] {
        codesign(
            &[
                "--force",
                "--sign",
                "-",
                "--timestamp=none",
                "--options",
                "runtime",
            ],
            &item,
        );
    }
    codesign_verify_deep_strict(&app).unwrap();
    let rep = verify_signature_pure(&app).expect("codesign-signed universal app must verify");
    assert!(rep.valid);
    assert_eq!(rep.slice_cdhashes.len(), 2);
    assert_eq!(
        &rep.cdhash_sha256[..40],
        apple_cdhash(&app, "arm64"),
        "reported cdhash is the arm64 slice, as codesign -dv shows on Apple silicon"
    );
}

#[test]
fn resigning_keeps_each_nested_items_entitlements_and_identifier() {
    let tmp = tempfile::tempdir().unwrap();
    let app = universal_mac_app(tmp.path());
    let c = app.join("Contents");
    let agent_ent = dict(&[(
        "com.apple.application-identifier",
        Value::String("com.example.host.agent".into()),
    )]);
    let share_ent = dict(&[(
        "com.apple.security.application-groups",
        Value::Array(vec![Value::String("group.com.example.host".into())]),
    )]);
    let root_ent = dict(&[("com.apple.security.app-sandbox", Value::Boolean(true))]);
    let (pa, ps) = (tmp.path().join("agent.ent"), tmp.path().join("share.ent"));
    write_ent(&pa, &agent_ent);
    write_ent(&ps, &share_ent);
    let base = [
        "--force",
        "--sign",
        "-",
        "--timestamp=none",
        "--generate-entitlement-der",
    ];
    let with_ent = |item: &Path, ent: &Path, extra: &[&str]| {
        let mut a: Vec<&str> = base.to_vec();
        a.extend_from_slice(extra);
        a.extend(["--entitlements", ent.to_str().unwrap()]);
        codesign(&a, item);
    };
    with_ent(
        &c.join("Helpers/agent"),
        &pa,
        &["-i", "com.example.custom-agent"],
    );
    with_ent(&c.join("PlugIns/Share.appex"), &ps, &[]);
    codesign(&base, &c.join("Frameworks/Kit.framework"));
    codesign(&base, &app);

    let mut explicit = BTreeMap::new();
    explicit.insert(app.clone(), root_ent.clone());
    let rep = sign_app_tree_preserving_entitlements(
        &app,
        "",
        &explicit,
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();
    assert_eq!(rep.signed_items, 4);
    codesign_verify_deep_strict(&app).unwrap_or_else(|e| panic!("codesign rejected: {e}"));

    assert_eq!(
        apple_entitlements(&c.join("Helpers/agent")),
        Some(agent_ent)
    );
    assert_eq!(
        apple_entitlements(&c.join("PlugIns/Share.appex")),
        Some(share_ent)
    );
    assert_eq!(apple_entitlements(&app), Some(root_ent));
    assert_eq!(
        apple_entitlements(&c.join("Frameworks/Kit.framework")),
        None
    );
    assert_eq!(
        apple_identifier(&c.join("Helpers/agent")),
        "com.example.custom-agent"
    );
    let mut preserved: Vec<String> = rep
        .preserved_entitlements
        .iter()
        .map(|p| p.strip_prefix(&app).unwrap().display().to_string())
        .collect();
    preserved.sort();
    assert_eq!(
        preserved,
        ["Contents/Helpers/agent", "Contents/PlugIns/Share.appex"]
    );

    // Explicit entitlements for a nested item, addressed by bundle id or by relative path.
    let new_share = dict(&[(
        "com.apple.security.application-groups",
        Value::Array(vec![Value::String("group.com.example.other".into())]),
    )]);
    let by_id = resolve_code_item(&app, "com.example.host.share").unwrap();
    assert_eq!(by_id, c.join("PlugIns/Share.appex"));
    assert_eq!(
        resolve_code_item(&app, "Contents/PlugIns/Share.appex/").unwrap(),
        by_id
    );
    assert_eq!(
        resolve_code_item(&app, "Contents/Helpers/agent").unwrap(),
        c.join("Helpers/agent")
    );
    assert!(resolve_code_item(&app, "com.example.missing").is_err());
    assert!(resolve_code_item(&app, "Contents/Resources/data.txt").is_err());
    let mut explicit = BTreeMap::new();
    explicit.insert(by_id, new_share.clone());
    sign_app_tree_preserving_entitlements(
        &app,
        "",
        &explicit,
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();
    codesign_verify_deep_strict(&app).unwrap();
    assert_eq!(
        apple_entitlements(&c.join("PlugIns/Share.appex")),
        Some(new_share)
    );
}

#[test]
fn bare_macho_default_identifier_matches_codesign() {
    let b = universal_bins();
    let tmp = tempfile::tempdir().unwrap();
    for (name, bytes) in [("agent", &b.helper), ("libKit.dylib", &b.dylib)] {
        let apple = tmp.path().join("apple").join(name);
        let ours = tmp.path().join("xcloom").join(name);
        put_exec(&apple, bytes);
        put_exec(&ours, bytes);
        codesign(&["--force", "--sign", "-", "--timestamp=none"], &apple);
        sign_single_item_pure(&ours, "", None, &SigningMaterial::AdHoc).unwrap();
        assert_eq!(apple_identifier(&ours), apple_identifier(&apple), "{name}");
        codesign(&["--verify", "--strict"], &ours);
    }
}

struct StaticArBins {
    _dir: tempfile::TempDir,
    thin_ar: Vec<u8>,
    fat_ar: Vec<u8>,
}

/// Real thin BSD `ar` archive (>4 KiB) and universal FAT `ar` archive built with `xcrun clang -c`,
/// `ar rcs`, and `lipo -create`.
fn static_ar_bins() -> &'static StaticArBins {
    static BINS: OnceLock<StaticArBins> = OnceLock::new();
    BINS.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("static_lib.c");
        fs::write(
            &src,
            "const unsigned char static_blob[6000] = {1, 2, 3, 4};\nint static_val(void) { return static_blob[0]; }\n",
        )
        .unwrap();
        let build_ar = |arch: &str| -> PathBuf {
            let obj = dir.path().join(format!("static_lib_{arch}.o"));
            let ar = dir.path().join(format!("libstatic_{arch}.a"));
            let st = Command::new("/usr/bin/xcrun")
                .args(["clang", "-O1", "-arch", arch, "-mmacosx-version-min=13.0", "-c"])
                .arg(&src)
                .arg("-o")
                .arg(&obj)
                .output()
                .expect("xcrun clang must exist on macOS");
            assert!(st.status.success(), "clang -c ({arch}): {}", String::from_utf8_lossy(&st.stderr));
            let st_ar = Command::new("/usr/bin/ar")
                .args(["rcs"])
                .arg(&ar)
                .arg(&obj)
                .output()
                .expect("ar must exist on macOS");
            assert!(st_ar.status.success(), "ar rcs ({arch}): {}", String::from_utf8_lossy(&st_ar.stderr));
            ar
        };
        let ar_arm = build_ar("arm64");
        let ar_x86 = build_ar("x86_64");
        let ar_fat = dir.path().join("libstatic_fat.a");
        let st_lipo = Command::new("/usr/bin/lipo")
            .arg("-create")
            .arg(&ar_arm)
            .arg(&ar_x86)
            .arg("-output")
            .arg(&ar_fat)
            .output()
            .expect("lipo must exist on macOS");
        assert!(st_lipo.status.success(), "lipo: {}", String::from_utf8_lossy(&st_lipo.stderr));
        StaticArBins {
            _dir: dir,
            thin_ar: fs::read(&ar_arm).unwrap(),
            fat_ar: fs::read(&ar_fat).unwrap(),
        }
    })
}

fn add_flat_static_framework(parent_frameworks_dir: &Path, name: &str, ar_bytes: &[u8]) -> PathBuf {
    let fw = parent_frameworks_dir.join(format!("{name}.framework"));
    put_exec(&fw.join(name), ar_bytes);
    fs::write(fw.join("module.txt"), b"static-framework-resource\n").unwrap();
    put_info(
        &fw.join("Info.plist"),
        &[
            ("CFBundleExecutable", name),
            ("CFBundleIdentifier", &format!("com.example.{name}")),
            ("CFBundlePackageType", "FMWK"),
            ("CFBundleVersion", "1"),
        ],
    );
    fw
}

fn add_versioned_static_framework(
    parent_frameworks_dir: &Path,
    name: &str,
    ar_bytes: &[u8],
) -> PathBuf {
    let fw = parent_frameworks_dir.join(format!("{name}.framework"));
    let va = fw.join("Versions/A");
    put_exec(&va.join(name), ar_bytes);
    put_info(
        &va.join("Resources/Info.plist"),
        &[
            ("CFBundleExecutable", name),
            ("CFBundleIdentifier", &format!("com.example.{name}")),
            ("CFBundlePackageType", "FMWK"),
            ("CFBundleVersion", "1"),
        ],
    );
    fs::write(
        va.join("Resources/module.txt"),
        b"versioned-static-resource\n",
    )
    .unwrap();
    symlink("A", fw.join("Versions/Current")).unwrap();
    symlink(format!("Versions/Current/{name}"), fw.join(name)).unwrap();
    symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
    fw
}

#[test]
fn static_ar_archive_frameworks_sign_and_pass_apple_codesign_deep_strict() {
    let b = universal_bins();
    let ar = static_ar_bins();
    let tmp = tempfile::tempdir().unwrap();

    // 1) macOS Contents/ .app with BOTH a flat thin-ar framework and a versioned fat-ar framework
    let mac_app = tmp.path().join("MacStaticHost.app");
    let c = mac_app.join("Contents");
    put_exec(&c.join("MacOS/MacStaticHost"), &b.main);
    put_info(
        &c.join("Info.plist"),
        &[
            ("CFBundleExecutable", "MacStaticHost"),
            ("CFBundleIdentifier", "com.example.macstatichost"),
            ("CFBundlePackageType", "APPL"),
            ("CFBundleVersion", "1"),
        ],
    );
    let fw_flat = add_flat_static_framework(&c.join("Frameworks"), "StaticFlat", &ar.thin_ar);
    let fw_ver = add_versioned_static_framework(&c.join("Frameworks"), "StaticVer", &ar.fat_ar);

    let signed =
        sign_app_tree_pure(&mac_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
    assert_eq!(signed, 3);
    codesign_verify_deep_strict(&mac_app)
        .unwrap_or_else(|e| panic!("codesign rejected macOS app with static frameworks: {e}"));
    codesign_verify_deep_strict(&fw_flat)
        .unwrap_or_else(|e| panic!("codesign rejected flat static framework: {e}"));
    codesign_verify_deep_strict(&fw_ver)
        .unwrap_or_else(|e| panic!("codesign rejected versioned static framework: {e}"));

    // Parent CodeResources must seal both static frameworks via cdhash + requirement matching codesign.
    let f2 = files2(&mac_app);
    for (rel, fw_path) in [
        ("Frameworks/StaticFlat.framework", &fw_flat),
        ("Frameworks/StaticVer.framework", &fw_ver),
    ] {
        let entry = f2.get(rel).and_then(|v| v.as_dictionary()).unwrap();
        let sealed_cdhash = hex::encode(entry.get("cdhash").and_then(|v| v.as_data()).unwrap());
        let rep = verify_signature_pure(fw_path).unwrap();
        assert_eq!(
            sealed_cdhash,
            &rep.cdhash_sha256[..40],
            "{rel} cdhash matches"
        );
        assert_eq!(rep.code_slots_verified, 1);
    }

    // Also verify macOS Hardened Runtime and P-256 CMS certificate signing on the macOS static
    // framework app both pass Apple codesign --deep --strict!
    let ec_key = CodeSignPrivateKey::generate_p256();
    let ec_cert = build_self_signed_x509_cert_der(&ec_key, "XCLoom StaticAr Test", "US").unwrap();
    let p256_mat = SigningMaterial::from_der_and_key(vec![ec_cert], ec_key).unwrap();

    let hr = SignSettings {
        hardened_runtime: true,
        runtime_version_packed: Some(0x000d_0000),
    };
    sign_app_tree_with_settings(&mac_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc, &hr)
        .unwrap();
    codesign_verify_deep_strict(&mac_app)
        .unwrap_or_else(|e| panic!("codesign rejected hardened-runtime static framework app: {e}"));

    sign_app_tree_pure(&mac_app, "TEAMAR", &BTreeMap::new(), &p256_mat).unwrap();
    codesign_verify_deep_strict(&mac_app)
        .unwrap_or_else(|e| panic!("codesign rejected P-256 CMS macOS static framework app: {e}"));
    codesign_verify_deep_strict(&fw_flat)
        .unwrap_or_else(|e| panic!("codesign rejected P-256 CMS flat static framework: {e}"));
    codesign_verify_deep_strict(&fw_ver)
        .unwrap_or_else(|e| panic!("codesign rejected P-256 CMS versioned static framework: {e}"));

    // Tampering 1 byte in the static archive causes BOTH verify_signature_pure and codesign to fail.
    let mut tampered = fs::read(fw_flat.join("StaticFlat")).unwrap();
    *tampered.last_mut().unwrap() ^= 0xff;
    fs::write(fw_flat.join("StaticFlat"), &tampered).unwrap();
    assert!(verify_signature_pure(&fw_flat).is_err());
    assert!(verify_signature_pure(&mac_app).is_err());
    assert!(codesign_verify_deep_strict(&fw_flat).is_err());
    assert!(codesign_verify_deep_strict(&mac_app).is_err());

    // 2) Flat iOS-style .app with Frameworks/StaticLib.framework (thin & universal ar) signed
    // AdHoc AND with a real P-256 CMS certificate — both must pass Apple codesign --deep --strict!
    for (label, mat) in [("adhoc", SigningMaterial::AdHoc), ("p256", p256_mat)] {
        let flat_app = tmp.path().join(format!("FlatStatic_{label}.app"));
        put_exec(&flat_app.join("FlatHost"), &b.main);
        put_info(
            &flat_app.join("Info.plist"),
            &[
                ("CFBundleExecutable", "FlatHost"),
                ("CFBundleIdentifier", "com.example.flathost"),
                ("CFBundlePackageType", "APPL"),
                ("CFBundleVersion", "1"),
            ],
        );
        let fw_thin =
            add_flat_static_framework(&flat_app.join("Frameworks"), "StaticThin", &ar.thin_ar);
        let fw_fat =
            add_flat_static_framework(&flat_app.join("Frameworks"), "StaticFat", &ar.fat_ar);

        sign_app_tree_pure(&flat_app, "TEAMAR", &BTreeMap::new(), &mat).unwrap();
        assert!(verify_signature_pure(&flat_app).unwrap().valid);
        codesign_verify_deep_strict(&flat_app)
            .unwrap_or_else(|e| panic!("codesign rejected flat app ({label}): {e}"));
        codesign_verify_deep_strict(&fw_thin)
            .unwrap_or_else(|e| panic!("codesign rejected flat thin static fw ({label}): {e}"));
        codesign_verify_deep_strict(&fw_fat)
            .unwrap_or_else(|e| panic!("codesign rejected flat fat static fw ({label}): {e}"));
    }

    // 3) Cross-parity: Apple codesign --deep signs a macOS app with static frameworks,
    // and verify_signature_pure must accept both the app and its static frameworks.
    let apple_app = tmp.path().join("AppleSignedStatic.app");
    let ac = apple_app.join("Contents");
    put_exec(&ac.join("MacOS/AppleStatic"), &b.main);
    put_info(
        &ac.join("Info.plist"),
        &[
            ("CFBundleExecutable", "AppleStatic"),
            ("CFBundleIdentifier", "com.example.applestatic"),
            ("CFBundlePackageType", "APPL"),
            ("CFBundleVersion", "1"),
        ],
    );
    let apple_fw_flat = add_flat_static_framework(&ac.join("Frameworks"), "AppleFlat", &ar.thin_ar);
    let apple_fw_ver =
        add_versioned_static_framework(&ac.join("Frameworks"), "AppleVer", &ar.fat_ar);
    codesign(
        &["--force", "--sign", "-", "--deep", "--timestamp=none"],
        &apple_app,
    );
    codesign_verify_deep_strict(&apple_app).unwrap();
    assert!(verify_signature_pure(&apple_app).unwrap().valid);
    assert_eq!(
        verify_signature_pure(&apple_fw_flat)
            .unwrap()
            .code_slots_verified,
        1
    );
    assert_eq!(
        verify_signature_pure(&apple_fw_ver)
            .unwrap()
            .code_slots_verified,
        1
    );

    // 4) Guard preservation under real-app layout: garbage / zero-byte / missing-exec frameworks
    // remain rejected without writing _CodeSignature.
    for (case, payload) in [
        ("zero", Some(&[][..])),
        ("garbage", Some(b"not a binary".as_slice())),
        ("missing", None),
    ] {
        let bad_app = tmp.path().join(format!("BadFw_{case}.app"));
        put_exec(&bad_app.join("Host"), &b.main);
        put_info(
            &bad_app.join("Info.plist"),
            &[
                ("CFBundleExecutable", "Host"),
                ("CFBundleIdentifier", "com.example.badfw"),
                ("CFBundlePackageType", "APPL"),
                ("CFBundleVersion", "1"),
            ],
        );
        let fw = bad_app.join("Frameworks/Broken.framework");
        put_info(
            &fw.join("Info.plist"),
            &[
                ("CFBundleExecutable", "Broken"),
                ("CFBundleIdentifier", "com.example.broken"),
                ("CFBundlePackageType", "FMWK"),
                ("CFBundleVersion", "1"),
            ],
        );
        if let Some(bytes) = payload {
            put_exec(&fw.join("Broken"), bytes);
        }
        assert!(
            sign_app_tree_pure(&bad_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).is_err(),
            "bad framework case {case} must fail signing"
        );
        assert!(!bad_app.join("_CodeSignature").exists());
        assert!(!fw.join("_CodeSignature").exists());
    }
}

#[test]
fn resource_only_bundle_signs_and_verifies_with_apple_codesign_strict_parity() {
    let b = universal_bins();
    let tmp = tempfile::tempdir().unwrap();
    let ec_key = CodeSignPrivateKey::generate_p256();
    let ec_cert = build_self_signed_x509_cert_der(&ec_key, "XCLoom ResBundle Test", "US").unwrap();
    let p256_mat = SigningMaterial::from_der_and_key(vec![ec_cert], ec_key).unwrap();

    // 1) Standalone flat and macOS Contents/ resource-only .bundle (AdHoc + P-256 CMS)
    for (mat_label, mat) in [("adhoc", SigningMaterial::AdHoc), ("p256", p256_mat)] {
        for (layout_label, macos_contents) in [("flat", false), ("contents", true)] {
            let bdir = tmp
                .path()
                .join(format!("Assets_{layout_label}_{mat_label}.bundle"));
            let root = if macos_contents {
                bdir.join("Contents")
            } else {
                bdir.clone()
            };
            put_info(
                &root.join("Info.plist"),
                &[
                    (
                        "CFBundleIdentifier",
                        &format!("com.example.assets.{layout_label}"),
                    ),
                    ("CFBundlePackageType", "BNDL"),
                    ("CFBundleVersion", "1"),
                ],
            );
            let res_path = if macos_contents {
                root.join("Resources/strings.json")
            } else {
                root.join("strings.json")
            };
            fs::create_dir_all(res_path.parent().unwrap()).unwrap();
            fs::write(&res_path, br#"{"ok":true}"#).unwrap();

            let team = if mat_label == "adhoc" { "" } else { "TEAMRES" };
            sign_single_item_pure(&bdir, team, None, &mat).unwrap();

            let rep = verify_signature_pure(&bdir).unwrap();
            assert!(rep.valid);
            assert_eq!(rep.code_slots_verified, 1);
            codesign_verify_deep_strict(&bdir).unwrap_or_else(|e| {
                panic!("codesign rejected resource-only bundle ({layout_label}/{mat_label}): {e}")
            });

            if mat_label == "adhoc" {
                // Rewriting CodeDirectory with nCodeSlots=0 must fail BOTH codesign and verify_signature_pure.
                let cd_path = root.join("_CodeSignature/CodeDirectory");
                let orig_cd = fs::read(&cd_path).unwrap();
                let hash_off = u32::from_be_bytes(orig_cd[16..20].try_into().unwrap()) as usize;
                let mut forged = orig_cd[..hash_off].to_vec();
                forged[4..8].copy_from_slice(&(hash_off as u32).to_be_bytes());
                forged[28..32].copy_from_slice(&0u32.to_be_bytes()); // nCodeSlots = 0
                forged[32..36].copy_from_slice(&0u32.to_be_bytes()); // codeLimit = 0
                fs::write(&cd_path, &forged).unwrap();
                assert!(
                    verify_signature_pure(&bdir).is_err(),
                    "verify_signature_pure must reject nCodeSlots=0 resource-only bundle"
                );
                assert!(
                    codesign_verify_deep_strict(&bdir).is_err(),
                    "codesign must reject nCodeSlots=0 resource-only bundle"
                );

                // Restore valid signature, then tamper Info.plist -> both must fail.
                fs::write(&cd_path, &orig_cd).unwrap();
                assert!(verify_signature_pure(&bdir).is_ok());
                let mut info_bytes = fs::read(root.join("Info.plist")).unwrap();
                info_bytes.push(b'\n');
                fs::write(root.join("Info.plist"), &info_bytes).unwrap();
                assert!(verify_signature_pure(&bdir).is_err());
                assert!(codesign_verify_deep_strict(&bdir).is_err());
            }
        }
    }

    // 2) Nested resource-only .bundle inside a macOS .app (under Contents/Resources) + Apple cross-verify
    let mac_app = tmp.path().join("MacResHost.app");
    let c = mac_app.join("Contents");
    put_exec(&c.join("MacOS/MacResHost"), &b.main);
    put_info(
        &c.join("Info.plist"),
        &[
            ("CFBundleExecutable", "MacResHost"),
            ("CFBundleIdentifier", "com.example.macreshost"),
            ("CFBundlePackageType", "APPL"),
            ("CFBundleVersion", "1"),
        ],
    );
    let nested_bundle = c.join("Resources/AssetsOnly.bundle");
    put_info(
        &nested_bundle.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.macreshost.assets"),
            ("CFBundlePackageType", "BNDL"),
            ("CFBundleVersion", "1"),
        ],
    );
    fs::write(nested_bundle.join("data.txt"), b"bundled-resource\n").unwrap();

    sign_app_tree_pure(&mac_app, "", &BTreeMap::new(), &SigningMaterial::AdHoc).unwrap();
    assert!(verify_signature_pure(&mac_app).unwrap().valid);
    assert_eq!(
        verify_signature_pure(&nested_bundle)
            .unwrap()
            .code_slots_verified,
        1
    );
    codesign_verify_deep_strict(&mac_app)
        .unwrap_or_else(|e| panic!("codesign rejected macOS app with nested resource bundle: {e}"));

    // Apple-signed resource-only bundle must also verify cleanly in verify_signature_pure.
    let apple_bundle = tmp.path().join("AppleResOnly.bundle");
    put_info(
        &apple_bundle.join("Info.plist"),
        &[
            ("CFBundleIdentifier", "com.example.appleresonly"),
            ("CFBundlePackageType", "BNDL"),
            ("CFBundleVersion", "1"),
        ],
    );
    fs::write(apple_bundle.join("data.txt"), b"apple-signed-resource\n").unwrap();
    codesign(
        &["--force", "--sign", "-", "--timestamp=none"],
        &apple_bundle,
    );
    let arep = verify_signature_pure(&apple_bundle).unwrap();
    assert!(arep.valid);
    assert_eq!(arep.code_slots_verified, 1);

    // 3) Real `xcodebuild`-built resource-only `.bundle` target (`GENERATE_INFOPLIST_FILE = YES`):
    // Xcode writes `CFBundleExecutable = XcodeResBundle` in `Contents/Info.plist` yet emits NO
    // binary on disk. Both `verify_signature_pure` (on Xcode's output) and re-signing via
    // `sign_single_item_pure` + `codesign --verify --deep --strict` must pass!
    let proj_dir = tmp.path().join("XcResProj");
    let xcodeproj = proj_dir.join("XcResProj.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(proj_dir.join("data.json"), br#"{"built_by":"xcodebuild"}"#).unwrap();
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		111111111111111111111101 = {isa = PBXBuildFile; fileRef = 111111111111111111111102; };
		111111111111111111111102 = {isa = PBXFileReference; lastKnownFileType = text.json; path = data.json; sourceTree = "<group>"; };
		111111111111111111111103 = {isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = XcodeResBundle.bundle; sourceTree = BUILT_PRODUCTS_DIR; };
		111111111111111111111104 = {isa = PBXGroup; children = (111111111111111111111102, 111111111111111111111105); sourceTree = "<group>"; };
		111111111111111111111105 = {isa = PBXGroup; children = (111111111111111111111103); name = Products; sourceTree = "<group>"; };
		111111111111111111111106 = {isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (111111111111111111111101); runOnlyForDeploymentPostprocessing = 0; };
		111111111111111111111107 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 11111111111111111111110A;
			buildPhases = (111111111111111111111106);
			buildRules = ();
			dependencies = ();
			name = XcodeResBundle;
			productName = XcodeResBundle;
			productReference = 111111111111111111111103;
			productType = "com.apple.product-type.bundle";
		};
		111111111111111111111108 = {
			isa = PBXProject;
			buildConfigurationList = 111111111111111111111109;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (en);
			mainGroup = 111111111111111111111104;
			productRefGroup = 111111111111111111111105;
			projectDirPath = "";
			projectRoot = "";
			targets = (111111111111111111111107);
		};
		111111111111111111111109 = {isa = XCConfigurationList; buildConfigurations = (11111111111111111111110B); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		11111111111111111111110A = {isa = XCConfigurationList; buildConfigurations = (11111111111111111111110C); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		11111111111111111111110B = {isa = XCBuildConfiguration; buildSettings = { SDKROOT = macosx; MACOSX_DEPLOYMENT_TARGET = 13.0; }; name = Release; };
		11111111111111111111110C = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_IDENTITY = "-";
				CODE_SIGN_STYLE = Manual;
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = "";
				GENERATE_INFOPLIST_FILE = YES;
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.xcoderesbundle;
				PRODUCT_NAME = "$(TARGET_NAME)";
				WRAPPER_EXTENSION = bundle;
			};
			name = Release;
		};
	};
	rootObject = 111111111111111111111108;
}
"#;
    fs::write(xcodeproj.join("project.pbxproj"), pbxproj).unwrap();
    let symroot = proj_dir.join("build");
    let xb = Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            xcodeproj.to_str().unwrap(),
            "-target",
            "XcodeResBundle",
            "-configuration",
            "Release",
            "COMPILER_INDEX_STORE_ENABLE=NO",
            "CODE_SIGN_IDENTITY=-",
            "CODE_SIGN_STYLE=Manual",
            "DEVELOPMENT_TEAM=",
        ])
        .arg(format!("SYMROOT={}", symroot.display()))
        .arg(format!("OBJROOT={}", proj_dir.join("obj").display()))
        .output()
        .expect("xcodebuild must exist on macOS");
    assert!(
        xb.status.success(),
        "xcodebuild failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    let built_bundle = symroot.join("Release/XcodeResBundle.bundle");
    let built_info_raw = fs::read(built_bundle.join("Contents/Info.plist")).unwrap();
    let built_info: Dictionary = plist::from_bytes(&built_info_raw).unwrap();
    assert_eq!(
        built_info
            .get("CFBundleExecutable")
            .and_then(|v| v.as_string()),
        Some("XcodeResBundle"),
        "real xcodebuild resource bundle must declare CFBundleExecutable in Info.plist"
    );
    assert!(
        !built_bundle.join("Contents/MacOS/XcodeResBundle").exists()
            && !built_bundle.join("Contents/XcodeResBundle").exists(),
        "real xcodebuild resource-only bundle emits no binary on disk"
    );
    // Xcode's own signature verifies cleanly in xcloom-sign, and re-signing with xcloom-sign
    // passes both verify_signature_pure and Apple codesign --verify --deep --strict!
    assert_eq!(
        verify_signature_pure(&built_bundle)
            .unwrap()
            .code_slots_verified,
        1
    );
    sign_single_item_pure(&built_bundle, "", None, &SigningMaterial::AdHoc).unwrap();
    assert_eq!(
        verify_signature_pure(&built_bundle)
            .unwrap()
            .code_slots_verified,
        1
    );
    codesign_verify_deep_strict(&built_bundle)
        .unwrap_or_else(|e| panic!("codesign rejected re-signed xcodebuild resource bundle: {e}"));
}
