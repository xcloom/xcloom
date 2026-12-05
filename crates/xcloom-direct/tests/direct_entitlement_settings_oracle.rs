//! T1 oracle: a macOS app with App Sandbox, resource-access, folder and hardened-runtime
//! exception settings is signed by the Direct Engine with the entitlements `xcodebuild` signs it
//! with (same keys and values), the signature verifies with `codesign --verify --strict`, and
//! neither build carries the runtime flag under ad-hoc "Sign to Run Locally" signing.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

const SETTINGS: &[(&str, &str)] = &[
    ("ENABLE_APP_SANDBOX", "YES"),
    ("ENABLE_HARDENED_RUNTIME", "YES"),
    ("ENABLE_OUTGOING_NETWORK_CONNECTIONS", "YES"),
    ("ENABLE_RESOURCE_ACCESS_CAMERA", "YES"),
    ("ENABLE_USER_SELECTED_FILES", "readwrite"),
    ("ENABLE_FILE_ACCESS_DOWNLOADS_FOLDER", "readonly"),
    ("RUNTIME_EXCEPTION_ALLOW_JIT", "YES"),
];

fn write_app(repo: &Path) {
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/main.swift"), "print(\"ent\")\n").unwrap();
    let mut yml = String::from(
        "name: Ent
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: \"14.0\"
targets:
  Ent:
    type: application
    platform: macOS
    sources: [Sources]
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: \"-\"
        CODE_SIGN_STYLE: Manual
        MARKETING_VERSION: \"1.0\"
",
    );
    for (k, v) in SETTINGS {
        yml.push_str(&format!("        {k}: {v}\n"));
    }
    fs::write(repo.join("project.yml"), yml).unwrap();
}

fn entitlements(app: &Path) -> plist::Dictionary {
    let out = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(app)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    plist::Value::from_reader_xml(out.stdout.as_slice())
        .unwrap()
        .into_dictionary()
        .unwrap()
}

fn code_flags(app: &Path) -> String {
    let out = Command::new("/usr/bin/codesign")
        .args(["-dv"])
        .arg(app)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .find(|l| l.starts_with("CodeDirectory"))
        .unwrap_or_default()
        .to_string()
}

#[test]
fn entitlement_settings_match_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Ent");
    write_app(&repo);

    let pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "Ent",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    let reasons = format!("{pre:?}");
    for (k, _) in SETTINGS {
        assert!(!reasons.contains(k), "preflight rejects {k}: {reasons}");
    }

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let direct_app = build_macos_direct(&opts).expect("direct build").app_path;

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&direct_app)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let generated = Command::new("xcodegen")
        .arg("generate")
        .current_dir(&repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(generated.status.success());
    let dd = td.path().join("dd");
    let xb = Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            "Ent.xcodeproj",
            "-scheme",
            "Ent",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=macOS",
            "build",
            "-derivedDataPath",
        ])
        .arg(&dd)
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(
        xb.status.success(),
        "{}",
        String::from_utf8_lossy(&xb.stdout)
    );
    let xcode_app = dd.join("Build/Products/Debug/Ent.app");

    let direct = entitlements(&direct_app);
    let xcode = entitlements(&xcode_app);
    assert_eq!(direct, xcode, "direct {direct:?}\nxcodebuild {xcode:?}");
    assert!(direct.contains_key("com.apple.security.app-sandbox"));

    // Ad-hoc signing: no runtime flag from either (0x10000 would print `runtime`).
    for app in [&direct_app, &xcode_app] {
        let flags = code_flags(app);
        assert!(!flags.contains("runtime"), "{}: {flags}", app.display());
    }
}
