//! T1 oracle: a macOS app whose Copy Files phases put a prebuilt dylib into Frameworks (signed on
//! copy), a text file into SharedSupport/Docs and a folder into Resources/Templates is built by
//! the Direct Engine with the same copied paths `xcodebuild` produces, passes
//! `codesign --verify --deep --strict`, runs and loads the dylib, and picks up an edited file on
//! the next build. The project goes through both planners: `project.yml` and the `.xcodeproj`
//! XcodeGen generates from it.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

const PROJECT: &str = "name: Copy
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: \"14.0\"
targets:
  Copy:
    type: application
    platform: macOS
    sources:
      - Sources
      - path: Vendor/libHelper.dylib
        buildPhase:
          copyFiles:
            destination: frameworks
        attributes: [CodeSignOnCopy]
      - path: Extras/notes.txt
        buildPhase:
          copyFiles:
            destination: sharedSupport
            subpath: Docs
      - path: Extras/Templates
        type: folder
        buildPhase:
          copyFiles:
            destination: resources
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: \"-\"
        CODE_SIGN_STYLE: Manual
        MARKETING_VERSION: \"1.0\"
";

const MAIN: &str = r#"import Foundation
let lib = Bundle.main.privateFrameworksPath! + "/libHelper.dylib"
guard let h = dlopen(lib, RTLD_NOW) else { print("dlopen failed"); exit(1) }
typealias F = @convention(c) () -> Int32
let f = unsafeBitCast(dlsym(h, "xl_helper_value")!, to: F.self)
let notes = try! String(contentsOfFile: Bundle.main.sharedSupportPath! + "/Docs/notes.txt", encoding: .utf8)
print("helper=\(f()) notes=\(notes.trimmingCharacters(in: .whitespacesAndNewlines))")
"#;

fn write_app(repo: &Path) {
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Vendor")).unwrap();
    fs::create_dir_all(repo.join("Extras/Templates/Mail")).unwrap();
    fs::write(repo.join("project.yml"), PROJECT).unwrap();
    fs::write(repo.join("Sources/main.swift"), MAIN).unwrap();
    fs::write(repo.join("Extras/notes.txt"), "first\n").unwrap();
    fs::write(repo.join("Extras/Templates/Mail/welcome.txt"), "hi\n").unwrap();
    fs::write(repo.join("Extras/Templates/index.txt"), "index\n").unwrap();

    let c = repo.join("helper.c");
    fs::write(&c, "int xl_helper_value(void) { return 42; }\n").unwrap();
    let out = Command::new("/usr/bin/xcrun")
        .args([
            "clang",
            "-dynamiclib",
            "-install_name",
            "@rpath/libHelper.dylib",
            "-o",
        ])
        .arg(repo.join("Vendor/libHelper.dylib"))
        .arg(&c)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::remove_file(c).unwrap();
}

fn build(repo: &Path, work: &Path) -> PathBuf {
    build_kind(repo, work, LinuxProjectKind::XcodeGen)
}

fn build_kind(repo: &Path, work: &Path, kind: LinuxProjectKind) -> PathBuf {
    let mut opts = MacosDirectBuildOptions::new(repo, work.join("work"), work.join("cache"));
    opts.project_kind = kind;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    build_macos_direct(&opts).expect("direct build").app_path
}

/// Files and folders under the Copy Files destinations, relative to the bundle.
fn copied(app: &Path) -> BTreeSet<String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            out.insert(p.strip_prefix(root).unwrap().display().to_string());
            if p.is_dir() {
                walk(root, &p, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    for d in [
        "Contents/Frameworks",
        "Contents/SharedSupport",
        "Contents/Resources/Templates",
    ] {
        walk(app, &app.join(d), &mut out);
    }
    out
}

fn codesign_verify(path: &Path) {
    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `flags=...` of the signature, e.g. `0x2(adhoc)`; a dylib the linker signed shows
/// `linker-signed` until it is signed again on copy.
fn signature_flags(path: &Path) -> String {
    let out = Command::new("/usr/bin/codesign")
        .arg("-dv")
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .find_map(|l| l.split_whitespace().find(|w| w.starts_with("flags=")))
        .unwrap_or_default()
        .to_string()
}

fn run(app: &Path) -> String {
    let out = Command::new(app.join("Contents/MacOS/Copy"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn copy_files_phases_match_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Copy");
    write_app(&repo);

    let pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "Copy",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    let reasons = format!("{pre:?}");
    assert!(!reasons.contains("copy-files"), "{reasons}");

    let direct_app = build(&repo, td.path());
    codesign_verify(&direct_app);
    codesign_verify(&direct_app.join("Contents/Frameworks/libHelper.dylib"));
    assert_eq!(run(&direct_app), "helper=42 notes=first");

    let generated = Command::new("xcodegen")
        .arg("generate")
        .current_dir(&repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(generated.status.success());
    let pbx = fs::read_to_string(repo.join("Copy.xcodeproj/project.pbxproj")).unwrap();
    assert!(pbx.contains("CodeSignOnCopy"), "fixture lost its attribute");
    let dd = td.path().join("dd");
    let xb = Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            "Copy.xcodeproj",
            "-scheme",
            "Copy",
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
    let xcode_app = dd.join("Build/Products/Debug/Copy.app");
    let want = copied(&xcode_app);
    // The generated .xcodeproj goes through the project.pbxproj planner: same layout.
    let pbx_work = td.path().join("pbx");
    let pbx_app = build_kind(&repo, &pbx_work, LinuxProjectKind::XcodeProj);
    codesign_verify(&pbx_app);
    assert_eq!(copied(&pbx_app), want);
    assert_eq!(run(&pbx_app), "helper=42 notes=first");
    assert!(
        want.contains("Contents/Resources/Templates/Mail/welcome.txt"),
        "{want:?}"
    );
    assert_eq!(copied(&direct_app), want);
    assert_eq!(run(&xcode_app), "helper=42 notes=first");
    // CodeSignOnCopy re-signs the linker-signed dylib in both builds.
    let dylib = "Contents/Frameworks/libHelper.dylib";
    assert!(signature_flags(&repo.join("Vendor/libHelper.dylib")).contains("linker-signed"));
    let xcode_flags = signature_flags(&xcode_app.join(dylib));
    assert!(!xcode_flags.contains("linker-signed"), "{xcode_flags}");
    assert_eq!(signature_flags(&direct_app.join(dylib)), xcode_flags);

    // An edited Copy Files input reaches the next build and the signature still verifies.
    fs::write(repo.join("Extras/notes.txt"), "second\n").unwrap();
    let again = build(&repo, td.path());
    codesign_verify(&again);
    assert_eq!(run(&again), "helper=42 notes=second");
}

/// A macOS `Kit.framework` (versioned layout) wrapped in `Kit.xcframework` under `Vendor/`.
fn write_kit_xcframework(repo: &Path) {
    let work = repo.join("kit-build");
    let fw = work.join("Kit.framework");
    fs::create_dir_all(fw.join("Versions/A/Resources")).unwrap();
    let c = work.join("kit.c");
    fs::write(&c, "int kit_value(void) { return 7; }\n").unwrap();
    let out = Command::new("/usr/bin/xcrun")
        .args([
            "clang",
            "-dynamiclib",
            "-install_name",
            "@rpath/Kit.framework/Versions/A/Kit",
            "-o",
        ])
        .arg(fw.join("Versions/A/Kit"))
        .arg(&c)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::write(
        fw.join("Versions/A/Resources/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.xcloom.fixture.Kit</string>
<key>CFBundleExecutable</key><string>Kit</string>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>CFBundleName</key><string>Kit</string>
</dict></plist>
"#,
    )
    .unwrap();
    std::os::unix::fs::symlink("A", fw.join("Versions/Current")).unwrap();
    std::os::unix::fs::symlink("Versions/Current/Kit", fw.join("Kit")).unwrap();
    std::os::unix::fs::symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
    let out = Command::new("/usr/bin/xcodebuild")
        .args(["-create-xcframework", "-framework"])
        .arg(&fw)
        .arg("-output")
        .arg(repo.join("Vendor/Kit.xcframework"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    fs::remove_dir_all(work).unwrap();
}

#[test]
fn items_without_code_sign_on_copy_keep_their_signature_in_a_full_tree_sign() {
    // A dynamic xcframework makes the engine sign the whole app tree; the plain dylib copied
    // without CodeSignOnCopy must keep the linker's signature, as in the xcodebuild build.
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Copy");
    write_app(&repo);
    fs::copy(
        repo.join("Vendor/libHelper.dylib"),
        repo.join("Vendor/libPlain.dylib"),
    )
    .unwrap();
    write_kit_xcframework(&repo);
    let yml = fs::read_to_string(repo.join("project.yml"))
        .unwrap()
        .replace(
            "      - path: Extras/notes.txt",
            "      - path: Vendor/libPlain.dylib
        buildPhase:
          copyFiles:
            destination: frameworks
      - path: Extras/notes.txt",
        )
        .replace(
            "    settings:\n      base:",
            "    dependencies:
      - framework: Vendor/Kit.xcframework
        embed: true
    settings:
      base:",
        );
    fs::write(repo.join("project.yml"), yml).unwrap();

    let direct_app = build(&repo, td.path());
    codesign_verify(&direct_app);
    let plain = "Contents/Frameworks/libPlain.dylib";
    let source_flags = signature_flags(&repo.join("Vendor/libPlain.dylib"));
    assert!(source_flags.contains("linker-signed"), "{source_flags}");
    assert_eq!(signature_flags(&direct_app.join(plain)), source_flags);
    // CodeSignOnCopy still re-signs its item in the same build.
    assert!(
        !signature_flags(&direct_app.join("Contents/Frameworks/libHelper.dylib"))
            .contains("linker-signed")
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
            "Copy.xcodeproj",
            "-scheme",
            "Copy",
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
    let xcode_app = dd.join("Build/Products/Debug/Copy.app");
    assert_eq!(signature_flags(&xcode_app.join(plain)), source_flags);
}
