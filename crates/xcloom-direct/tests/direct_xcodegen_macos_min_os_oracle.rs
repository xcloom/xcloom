//! T1 oracle: a macOS app built by the Direct Engine from `project.yml` alone gets the
//! `options.deploymentTarget.macOS` of the spec, not the SDK version, as its minimum macOS: in
//! the Info.plist (`LSMinimumSystemVersion`) and in the binary's `LC_BUILD_VERSION` (`minos`,
//! read with Apple's `vtool`). Before the fix both were the SDK version (27.2), and the app did
//! not open on an older Mac.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap().flatten() {
        let to = dst.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).unwrap();
        }
    }
}

#[test]
fn xcodegen_macos_app_minimum_is_the_spec_deployment_target() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MinOSMac");
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/xcodegen-macos-min-os"),
        &repo,
    );
    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let res = build_macos_direct(&opts).expect("direct build of the macOS XcodeGen fixture");
    assert_eq!(res.minimum_os_version, "14.0");
    assert!(
        res.warnings
            .iter()
            .all(|w| !w.starts_with(xcloom_direct::SDK_DEFAULT_DEPLOYMENT_TARGET_WARNING)),
        "a spec with a deployment target gets no SDK-default warning: {:?}",
        res.warnings
    );

    let plist = plist::Value::from_file(res.app_path.join("Contents/Info.plist")).unwrap();
    let ls_min = plist
        .as_dictionary()
        .and_then(|d| d.get("LSMinimumSystemVersion"))
        .and_then(|v| v.as_string());
    assert_eq!(ls_min, Some("14.0"));

    let exe = res.app_path.join("Contents/MacOS/MinOSMac");
    let out = Command::new("/usr/bin/xcrun")
        .args(["vtool", "-show-build"])
        .arg(&exe)
        .output()
        .expect("xcrun vtool");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let minos = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("minos "))
        .map(str::trim);
    assert_eq!(minos, Some("14.0"), "vtool -show-build:\n{text}");
}
