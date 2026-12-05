//! T1 oracle: project shapes that used to send `--engine auto` to xcodebuild now build with the
//! Direct Engine and the real toolchain, and each fixture has a control build showing the
//! assertion is not vacuous.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

/// A macOS XcodeGen app named `Shape` with `files` under the project and `settings` (YAML lines
/// at base-settings indentation).
fn write_app(repo: &Path, settings: &str, files: &[(&str, &str)]) {
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("project.yml"),
        format!(
            "name: Shape
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: \"14.0\"
targets:
  Shape:
    type: application
    platform: macOS
    sources: [Sources]
    settings:
      base:
        CODE_SIGN_IDENTITY: \"-\"
        MARKETING_VERSION: \"1.0\"
{settings}"
        ),
    )
    .unwrap();
    for (rel, body) in files {
        let p = repo.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
}

fn build(repo: &Path, work: &Path) -> anyhow::Result<PathBuf> {
    let mut opts = MacosDirectBuildOptions::new(repo, work.join("work"), work.join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    Ok(build_macos_direct(&opts)?.app_path)
}

fn preflight_reasons(repo: &Path) -> String {
    let pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        repo,
        None,
        "Shape",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    format!("{pre:?}")
}

const MAIN: &str = "print(\"shape\")\n";
const BROKEN: &str = "let broken: Int = \"not an int\"\n";

#[test]
fn excluded_source_file_names_drop_files_before_compiling() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Shape");
    write_app(
        &repo,
        "        GENERATE_INFOPLIST_FILE: YES
        EXCLUDED_SOURCE_FILE_NAMES: \"Mock*.swift */Fixtures/*\"
        INCLUDED_SOURCE_FILE_NAMES: MockKept.swift
",
        &[
            ("Sources/main.swift", MAIN),
            ("Sources/MockBroken.swift", BROKEN),
            ("Sources/Fixtures/Data.swift", BROKEN),
            ("Sources/MockKept.swift", "let kept = 1\n"),
        ],
    );
    let reasons = preflight_reasons(&repo);
    assert!(!reasons.contains("SOURCE_FILE_NAMES"), "{reasons}");
    build(&repo, td.path()).expect("excluded files must not be compiled");

    // Control: the same project without the exclusion does not compile.
    let td2 = tempfile::tempdir().unwrap();
    let repo2 = td2.path().join("Shape");
    write_app(
        &repo2,
        "        GENERATE_INFOPLIST_FILE: YES
",
        &[
            ("Sources/main.swift", MAIN),
            ("Sources/MockBroken.swift", BROKEN),
        ],
    );
    assert!(build(&repo2, td2.path()).is_err());
}

const PREPROCESSED_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>XLFlavor</key>
	<string>FLAVOR_NAME</string>
	<key>XLTag</key>
	<string>BUILD_TAG</string>
</dict>
</plist>
"#;

fn plist_string(info: &Path, key: &str) -> Option<String> {
    plist::Value::from_file(info)
        .ok()?
        .as_dictionary()?
        .get(key)?
        .as_string()
        .map(str::to_string)
}

fn preprocess_app(repo: &Path, preprocess: &str) {
    write_app(
        repo,
        &format!(
            "        INFOPLIST_FILE: Info.plist
        INFOPLIST_PREPROCESS: {preprocess}
        INFOPLIST_PREFIX_HEADER: Config/plist-prefix.h
        INFOPLIST_PREPROCESSOR_DEFINITIONS: \"BUILD_TAG=tag42\"
"
        ),
        &[
            ("Sources/main.swift", MAIN),
            ("Info.plist", PREPROCESSED_PLIST),
            (
                "Config/plist-prefix.h",
                "#define FLAVOR_NAME beta-channel\n",
            ),
        ],
    );
}

#[test]
fn infoplist_preprocess_matches_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Shape");
    preprocess_app(&repo, "YES");
    let reasons = preflight_reasons(&repo);
    assert!(!reasons.contains("INFOPLIST_PREPROCESS"), "{reasons}");
    let app = build(&repo, td.path()).expect("direct build with INFOPLIST_PREPROCESS");
    let info = app.join("Contents/Info.plist");
    let direct = (
        plist_string(&info, "XLFlavor"),
        plist_string(&info, "XLTag"),
    );
    assert_eq!(
        direct,
        (Some("beta-channel".to_string()), Some("tag42".to_string()))
    );

    // Xcode's own preprocessing of the same project is the judge.
    let generated = std::process::Command::new("xcodegen")
        .arg("generate")
        .current_dir(&repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let dd = td.path().join("dd");
    let xb = std::process::Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            "Shape.xcodeproj",
            "-scheme",
            "Shape",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=macOS",
            "CODE_SIGNING_ALLOWED=NO",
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
    let xinfo = dd.join("Build/Products/Debug/Shape.app/Contents/Info.plist");
    let xcode = (
        plist_string(&xinfo, "XLFlavor"),
        plist_string(&xinfo, "XLTag"),
    );
    assert_eq!(direct, xcode);

    // Control: without preprocessing the macros stay as written.
    let td2 = tempfile::tempdir().unwrap();
    let repo2 = td2.path().join("Shape");
    preprocess_app(&repo2, "NO");
    let app2 = build(&repo2, td2.path()).unwrap();
    assert_eq!(
        plist_string(&app2.join("Contents/Info.plist"), "XLFlavor").as_deref(),
        Some("FLAVOR_NAME")
    );
}

const KERNEL: &str = r#"#include <metal_stdlib>
#include "ShaderConfig.h"
#ifndef XL_DEFINED
#error "MTL_PREPROCESSOR_DEFINITIONS were not passed"
#endif
#if __METAL_VERSION__ != 310
#error "MTL_LANGUAGE_REVISION was not passed"
#endif
kernel void xl_scale(device float *x [[buffer(0)]], uint i [[thread_position_in_grid]]) {
    x[i] = x[i] * XL_SCALE;
}
"#;

fn metal_app(repo: &Path, settings: &str) {
    write_app(
        repo,
        &format!("        GENERATE_INFOPLIST_FILE: YES\n{settings}"),
        &[
            ("Sources/main.swift", MAIN),
            ("Sources/Shaders/Kernel.metal", KERNEL),
            ("ShaderInclude/ShaderConfig.h", "#define XL_SCALE 2.0f\n"),
        ],
    );
}

#[test]
fn metal_settings_reach_the_metal_compiler() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Shape");
    metal_app(
        &repo,
        "        MTL_HEADER_SEARCH_PATHS: \"$(SRCROOT)/ShaderInclude\"
        MTL_PREPROCESSOR_DEFINITIONS: \"XL_DEFINED=1\"
        MTL_LANGUAGE_REVISION: Metal31
        MTL_FAST_MATH: NO
",
    );
    let reasons = preflight_reasons(&repo);
    assert!(!reasons.contains("MTL_"), "{reasons}");
    let app = build(&repo, td.path()).expect("direct build with Metal settings");
    let lib = app.join("Contents/Resources/default.metallib");
    assert!(lib.is_file(), "{} missing", lib.display());

    // Control: without the settings the shader does not compile.
    let td2 = tempfile::tempdir().unwrap();
    let repo2 = td2.path().join("Shape");
    metal_app(&repo2, "");
    assert!(build(&repo2, td2.path()).is_err());
}

const METAL_SETTINGS: &str = "        MTL_HEADER_SEARCH_PATHS: \"$(SRCROOT)/ShaderInclude\"
        MTL_PREPROCESSOR_DEFINITIONS: \"XL_DEFINED=1\"
        MTL_LANGUAGE_REVISION: Metal31
";

#[test]
fn metal_header_edit_in_a_search_path_rebuilds_the_library() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Shape");
    metal_app(&repo, METAL_SETTINGS);
    let lib = |app: &Path| fs::read(app.join("Contents/Resources/default.metallib")).unwrap();
    let first = lib(&build(&repo, td.path()).unwrap());
    // Same size, new content: only the cache key's header digest can tell them apart.
    fs::write(
        repo.join("ShaderInclude/ShaderConfig.h"),
        "#define XL_SCALE 3.0f\n",
    )
    .unwrap();
    let second = lib(&build(&repo, td.path()).unwrap());
    assert_ne!(first, second, "the header edit reused the old metallib");
}

/// The `metal` compile command xcodebuild runs for `Kernel.metal`.
fn xcodebuild_metal_command(repo: &Path, dd: &Path) -> String {
    let generated = std::process::Command::new("xcodegen")
        .arg("generate")
        .current_dir(repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(generated.status.success());
    let xb = std::process::Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            "Shape.xcodeproj",
            "-scheme",
            "Shape",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=macOS",
            "CODE_SIGNING_ALLOWED=NO",
            "build",
            "-derivedDataPath",
        ])
        .arg(dd)
        .current_dir(repo)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&xb.stdout).into_owned();
    assert!(xb.status.success(), "{log}");
    log.lines()
        .find(|l| l.contains("/metal ") && l.contains(" -c ") && l.contains("Kernel.metal"))
        .unwrap_or_else(|| panic!("no metal command in the xcodebuild log:\n{log}"))
        // The log shell-escapes `=`.
        .replace("\\=", "=")
}

#[test]
fn metal_math_flags_are_the_ones_xcodebuild_passes() {
    // The engine's arguments for these settings are pinned by metal_settings' unit tests; this
    // checks the spec reading they encode against the real xcodebuild command line.
    for (fast_math, mode, fp32) in [
        (
            "",
            "-fmetal-math-mode=fast",
            "-fmetal-math-fp32-functions=fast",
        ),
        (
            "        MTL_FAST_MATH: NO\n",
            "-fmetal-math-mode=safe",
            "-fmetal-math-fp32-functions=precise",
        ),
    ] {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("Shape");
        metal_app(&repo, &format!("{METAL_SETTINGS}{fast_math}"));
        let cmd = xcodebuild_metal_command(&repo, &td.path().join("dd"));
        assert!(cmd.contains(mode), "{fast_math:?}: {cmd}");
        assert!(cmd.contains(fp32), "{fast_math:?}: {cmd}");
        build(&repo, td.path()).expect("direct build with the same settings");
    }
}

/// Files under `dir`, relative, sorted.
fn tree(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, d: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                out.push(p.strip_prefix(root).unwrap().display().to_string());
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

#[test]
fn synchronized_folder_members_build_like_xcodebuild() {
    // An Xcode 16 synchronized folder: sources in subfolders, a Metal shader, a header, a JSON
    // resource and a localized file, classified by the same function as build phases.
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Shape");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("project.yml"),
        "name: Shape
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: \"14.0\"
targets:
  Shape:
    type: application
    platform: macOS
    sources:
      - path: App
        type: syncedFolder
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: \"-\"
        MARKETING_VERSION: \"1.0\"
",
    )
    .unwrap();
    for (rel, body) in [
        ("App/main.swift", "print(Helper.value)\n"),
        (
            "App/Logic/Helper.swift",
            "enum Helper { static let value = 7 }\n",
        ),
        (
            "App/Shaders/Kernel.metal",
            "#include <metal_stdlib>\nkernel void k(device float *x [[buffer(0)]]) { x[0] = 1; }\n",
        ),
        ("App/Shaders/Types.h", "#define X 1\n"),
        ("App/Data/Notes.json", "{}\n"),
        ("App/en.lproj/Help.txt", "help\n"),
    ] {
        let p = repo.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    let generated = std::process::Command::new("xcodegen")
        .arg("generate")
        .current_dir(&repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(generated.status.success());
    let pbx = fs::read_to_string(repo.join("Shape.xcodeproj/project.pbxproj")).unwrap();
    assert!(
        pbx.contains("PBXFileSystemSynchronizedRootGroup"),
        "fixture is not synced"
    );

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let direct = build_macos_direct(&opts).expect("direct build").app_path;

    let dd = td.path().join("dd");
    let xb = std::process::Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            "Shape.xcodeproj",
            "-scheme",
            "Shape",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=macOS",
            "CODE_SIGNING_ALLOWED=NO",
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
    let xcode = dd.join("Build/Products/Debug/Shape.app");
    let res = |app: &Path| tree(&app.join("Contents/Resources"));
    let want = res(&xcode);
    assert!(want.contains(&"default.metallib".to_string()), "{want:?}");
    assert_eq!(res(&direct), want);
    let out = std::process::Command::new(direct.join("Contents/MacOS/Shape"))
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "7");
}
