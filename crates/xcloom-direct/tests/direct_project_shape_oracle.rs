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

#[test]
fn source_file_name_filters_match_xcodebuild_on_unset_custom_macro_and_fail_closed_on_xcode_builtin(
) {
    use std::process::Command;

    fn write_pbxproj_app(repo: &Path, extra_settings: &str, files: &[(&str, &str)]) -> PathBuf {
        let xp = repo.join("Shape.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        let mut refs = String::new();
        let mut bfiles = String::new();
        let mut group_children = String::new();
        let mut phase_files = String::new();
        for (idx, (rel, body)) in files.iter().enumerate() {
            let p = repo.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
            let fid = format!("1000000000000000000010{idx:02}");
            let bid = format!("1000000000000000000020{idx:02}");
            refs.push_str(&format!(
                "    {fid} = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
            ));
            bfiles.push_str(&format!(
                "    {bid} = {{ isa = PBXBuildFile; fileRef = {fid}; }};\n"
            ));
            group_children.push_str(&format!("{fid}, "));
            phase_files.push_str(&format!("{bid}, "));
        }
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
  archiveVersion = 1;
  classes = {{}};
  objectVersion = 56;
  objects = {{
{refs}{bfiles}    100000000000000000000003 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; path = Shape.app; sourceTree = BUILT_PRODUCTS_DIR; }};
    100000000000000000000004 = {{ isa = PBXGroup; children = ( {group_children}100000000000000000000003 ); sourceTree = "<group>"; }};
    100000000000000000000005 = {{ isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( {phase_files} ); runOnlyForDeploymentPostprocessing = 0; }};
    100000000000000000000006 = {{
      isa = XCBuildConfiguration;
      buildSettings = {{
        PRODUCT_NAME = Shape;
        PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.m3oracle;
        SWIFT_VERSION = 5.0;
        SDKROOT = macosx;
        MACOSX_DEPLOYMENT_TARGET = 14.0;
        GENERATE_INFOPLIST_FILE = YES;
        CODE_SIGNING_ALLOWED = NO;
        CODE_SIGN_IDENTITY = "-";
        MARKETING_VERSION = "1.0";
{extra_settings}
      }};
      name = Debug;
    }};
    100000000000000000000007 = {{ isa = XCConfigurationList; buildConfigurations = ( 100000000000000000000006 ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
    100000000000000000000008 = {{
      isa = PBXNativeTarget;
      buildConfigurationList = 100000000000000000000007;
      buildPhases = ( 100000000000000000000005 );
      buildRules = ();
      dependencies = ();
      name = Shape;
      productName = Shape;
      productReference = 100000000000000000000003;
      productType = "com.apple.product-type.application";
    }};
    100000000000000000000009 = {{
      isa = PBXProject;
      buildConfigurationList = 100000000000000000000007;
      compatibilityVersion = "Xcode 14.0";
      mainGroup = 100000000000000000000004;
      targets = ( 100000000000000000000008 );
    }};
  }};
  rootObject = 100000000000000000000009;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
        xp
    }

    fn run_xcodebuild(xp: &Path, work: &Path) -> std::process::Output {
        Command::new("xcodebuild")
            .args([
                "-project",
                xp.to_str().unwrap(),
                "-target",
                "Shape",
                "-configuration",
                "Debug",
                "-sdk",
                "macosx",
                &format!("SYMROOT={}", work.join("sym").display()),
                &format!("OBJROOT={}", work.join("obj").display()),
                "build",
            ])
            .output()
            .expect("invoke xcodebuild")
    }

    // (a) Relative multi-segment EXCLUDED path + genuinely unset custom INCLUDED macro:
    //     Direct preflight stays Eligible and Direct build matches real `xcodebuild`.
    let td_a = tempfile::tempdir().unwrap();
    let repo_a = td_a.path().join("CustomUnset");
    let xp_a = write_pbxproj_app(
        &repo_a,
        r#"        "EXCLUDED_SOURCE_FILE_NAMES[arch=*]" = "Sub/Bad.swift";
        "INCLUDED_SOURCE_FILE_NAMES[arch=*]" = "$(MAYBE_CUSTOM_VIDEO)";"#,
        &[("Sources/main.swift", MAIN), ("Sub/Bad.swift", BROKEN)],
    );
    let xb_a = run_xcodebuild(&xp_a, td_a.path());
    assert!(
        xb_a.status.success(),
        "xcodebuild must exclude Sub/Bad.swift when MAYBE_CUSTOM_VIDEO is unset:\n{}\n{}",
        String::from_utf8_lossy(&xb_a.stdout),
        String::from_utf8_lossy(&xb_a.stderr)
    );
    let pre_a = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo_a,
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
    assert_eq!(
        pre_a,
        xcloom_direct::DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "unset custom macro must stay Eligible, got {pre_a:?}"
    );
    let mut opts_a =
        MacosDirectBuildOptions::new(&repo_a, td_a.path().join("work"), td_a.path().join("cache"));
    opts_a.project_kind = LinuxProjectKind::XcodeProj;
    opts_a.platform = ApplePlatform::MacOs;
    opts_a.configuration = "Debug".into();
    opts_a.global_cache_dir = None;
    opts_a.code_sign = true;
    build_macos_direct(&opts_a).expect("Direct Engine must exclude Sub/Bad.swift like xcodebuild");

    // (b) Unmodeled Xcode built-in `$(SWIFT_PLATFORM_TARGET_PREFIX)` in INCLUDED_SOURCE_FILE_NAMES:
    //     Real `xcodebuild` expands it to `macos` and compiles `macos.swift`; Direct preflight
    //     MUST fail closed to `xcodebuild` instead of expanding it to `""` and dropping `macos.swift`!
    let td_b = tempfile::tempdir().unwrap();
    let repo_b = td_b.path().join("XcodeBuiltin");
    let xp_b = write_pbxproj_app(
        &repo_b,
        r#"        EXCLUDED_SOURCE_FILE_NAMES = "*.swift";
        INCLUDED_SOURCE_FILE_NAMES = "main.swift $(SWIFT_PLATFORM_TARGET_PREFIX).swift";"#,
        &[
            ("Sources/main.swift", "print(macosHelper())\n"),
            ("Sources/macos.swift", "func macosHelper() -> Int { 42 }\n"),
        ],
    );
    let xb_b = run_xcodebuild(&xp_b, td_b.path());
    assert!(
        xb_b.status.success(),
        "xcodebuild must expand SWIFT_PLATFORM_TARGET_PREFIX -> macos and compile macos.swift:\n{}\n{}",
        String::from_utf8_lossy(&xb_b.stdout),
        String::from_utf8_lossy(&xb_b.stderr)
    );
    let pre_b = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo_b,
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
    assert!(
        matches!(
            pre_b,
            xcloom_direct::DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("SWIFT_PLATFORM_TARGET_PREFIX")
        ),
        "unmodeled Xcode built-in SWIFT_PLATFORM_TARGET_PREFIX must fail closed in preflight, got {pre_b:?}"
    );

    // (c) `:default=` on an unmodeled Xcode built-in (`x_$(SWIFT_PLATFORM_TARGET_PREFIX:default=ios).swift`):
    //     Real `xcodebuild` expands `SWIFT_PLATFORM_TARGET_PREFIX` -> `macos` and compiles `x_macos.swift`
    //     (NOT `x_ios.swift`, which intentionally fails to compile). XCLoom preflight MUST fail closed
    //     through the full `SettingsStack::evaluate` / `parse_xcodeproj` path rather than expanding
    //     `:default=ios` early and compiling the wrong file!
    let td_c = tempfile::tempdir().unwrap();
    let repo_c = td_c.path().join("XcodeBuiltinDefault");
    let xp_c = write_pbxproj_app(
        &repo_c,
        r#"        EXCLUDED_SOURCE_FILE_NAMES = "x_*.swift";
        INCLUDED_SOURCE_FILE_NAMES = "x_$(SWIFT_PLATFORM_TARGET_PREFIX:default=ios).swift";"#,
        &[
            ("Sources/main.swift", "print(platformFlavor())\n"),
            (
                "Sources/x_macos.swift",
                "func platformFlavor() -> String { \"macos\" }\n",
            ),
            (
                "Sources/x_ios.swift",
                "let brokenIosFile: Int = \"must_not_compile\"\n",
            ),
        ],
    );
    let xb_c = run_xcodebuild(&xp_c, td_c.path());
    assert!(
        xb_c.status.success(),
        "xcodebuild must ignore :default=ios and compile x_macos.swift:\n{}\n{}",
        String::from_utf8_lossy(&xb_c.stdout),
        String::from_utf8_lossy(&xb_c.stderr)
    );
    let pre_c = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo_c,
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
    assert!(
        matches!(
            pre_c,
            xcloom_direct::DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("SWIFT_PLATFORM_TARGET_PREFIX")
        ),
        "built-in with :default= must fail closed through full parse_xcodeproj/preflight, got {pre_c:?}"
    );
}

#[test]
fn xcode_builtins_table_covers_every_setting_emitted_by_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("BuiltinsDrift.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(td.path().join("Src")).unwrap();
    fs::write(td.path().join("Src/main.swift"), "print(\"ok\")\n").unwrap();
    fs::write(
        xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F1 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Src/main.swift; sourceTree = "<group>"; };
		B1 = { isa = PBXBuildFile; fileRef = F1; };
		P1 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P2 = { isa = PBXFileReference; explicitFileType = wrapper.framework; includeInIndex = 0; path = Lib.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P3 = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = DemoTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };
		G1 = { isa = PBXGroup; children = (F1, P1, P2, P3); sourceTree = "<group>"; };
		S1 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B1,); runOnlyForDeploymentPostprocessing = 0; };
		S2 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B1,); runOnlyForDeploymentPostprocessing = 0; };
		S3 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B1,); runOnlyForDeploymentPostprocessing = 0; };
		T1 = { isa = PBXNativeTarget; buildConfigurationList = CL1; buildPhases = (S1,); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P1; productType = "com.apple.product-type.application"; };
		T2 = { isa = PBXNativeTarget; buildConfigurationList = CL2; buildPhases = (S2,); buildRules = (); dependencies = (); name = Lib; productName = Lib; productReference = P2; productType = "com.apple.product-type.framework"; };
		T3 = { isa = PBXNativeTarget; buildConfigurationList = CL3; buildPhases = (S3,); buildRules = (); dependencies = (); name = DemoTests; productName = DemoTests; productReference = P3; productType = "com.apple.product-type.bundle.unit-test"; };
		PRJ = { isa = PBXProject; buildConfigurationList = CLP; compatibilityVersion = "Xcode 14.0"; mainGroup = G1; productRefGroup = G1; targets = (T1, T2, T3); };
		CP = { isa = XCBuildConfiguration; buildSettings = { SWIFT_VERSION = 5.0; }; name = Debug; };
		C1 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; }; name = Debug; };
		C2 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Lib; PRODUCT_BUNDLE_IDENTIFIER = com.example.lib; }; name = Debug; };
		C3 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = DemoTests; PRODUCT_BUNDLE_IDENTIFIER = com.example.demotests; }; name = Debug; };
		CLP = { isa = XCConfigurationList; buildConfigurations = (CP,); defaultConfigurationName = Debug; };
		CL1 = { isa = XCConfigurationList; buildConfigurations = (C1,); defaultConfigurationName = Debug; };
		CL2 = { isa = XCConfigurationList; buildConfigurations = (C2,); defaultConfigurationName = Debug; };
		CL3 = { isa = XCConfigurationList; buildConfigurations = (C3,); defaultConfigurationName = Debug; };
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();

    let mut seen_keys = std::collections::BTreeSet::new();
    let mut missing_keys = std::collections::BTreeSet::new();
    for sdk in ["macosx", "iphoneos", "iphonesimulator"] {
        for target in ["Demo", "Lib", "DemoTests"] {
            let out = std::process::Command::new("/usr/bin/xcodebuild")
                .args([
                    "-project",
                    xp.to_str().unwrap(),
                    "-target",
                    target,
                    "-sdk",
                    sdk,
                    "-showBuildSettings",
                ])
                .output()
                .expect("xcodebuild must be runnable for oracle drift test");
            assert!(
                out.status.success(),
                "xcodebuild -showBuildSettings failed for {target}/{sdk}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Some(rest) = line.strip_prefix("    ")
                    && let Some((key, _)) = rest.split_once(" = ")
                    && !key.is_empty()
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    seen_keys.insert(key.to_string());
                    if !xcloom_direct::pbxproj_build::is_reserved_xcode_setting(key) {
                        missing_keys.insert(key.to_string());
                    }
                }
            }
        }
    }
    assert!(
        seen_keys.len() >= 500,
        "expected >= 500 live Xcode build settings, only saw {}",
        seen_keys.len()
    );
    assert!(
        missing_keys.is_empty(),
        "Xcode emitted built-in settings not covered by is_reserved_xcode_setting ({} total scanned): {:?}",
        seen_keys.len(),
        missing_keys
    );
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

#[test]
fn object_version_77_dst_subfolder_embeds_like_xcodebuild_and_fails_closed_on_unknown_or_conflict()
{
    use std::process::Command;

    fn write_v77_copy_files_repo(repo: &Path, plugins_phase_fields: &str) -> PathBuf {
        let xp = repo.join("Shape.xcodeproj");
        fs::create_dir_all(&xp).unwrap();
        fs::write(repo.join("main.c"), "int main(void) { return 0; }\n").unwrap();
        fs::write(
            repo.join("ext.c"),
            "int NSExtensionMain(int argc, const char **argv) { (void)argc; (void)argv; return 0; }\n",
        )
        .unwrap();
        fs::write(repo.join("extra.txt"), "copied-via-v77-dstSubfolder\n").unwrap();
        fs::write(
            repo.join("AppInfo.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Shape</string>
  <key>CFBundleIdentifier</key><string>dev.xcloom.v77</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
        )
        .unwrap();
        fs::write(
            repo.join("ExtInfo.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>ShapeExt</string>
  <key>CFBundleIdentifier</key><string>dev.xcloom.v77.ext</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
  </dict>
</dict></plist>
"#,
        )
        .unwrap();
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 77;
	objects = {{
		A001 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = main.c; sourceTree = "<group>"; }};
		A002 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = ext.c; sourceTree = "<group>"; }};
		A003 = {{isa = PBXFileReference; lastKnownFileType = text; path = extra.txt; sourceTree = "<group>"; }};
		A004 = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Shape.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		A005 = {{isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = ShapeExt.appex; sourceTree = BUILT_PRODUCTS_DIR; }};
		B001 = {{isa = PBXBuildFile; fileRef = A001; }};
		B002 = {{isa = PBXBuildFile; fileRef = A002; }};
		B003 = {{isa = PBXBuildFile; fileRef = A005; }};
		B004 = {{isa = PBXBuildFile; fileRef = A003; }};
		C001 = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B001, ); runOnlyForDeploymentPostprocessing = 0; }};
		C002 = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B002, ); runOnlyForDeploymentPostprocessing = 0; }};
		C003 = {{isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; {plugins_phase_fields} files = (B003, ); name = "Embed Foundation Extensions"; runOnlyForDeploymentPostprocessing = 0; }};
		C004 = {{isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = "Sub"; dstSubfolder = Resources; files = (B004, ); name = "Copy Extra"; runOnlyForDeploymentPostprocessing = 0; }};
		D001 = {{isa = PBXContainerItemProxy; containerPortal = P001; proxyType = 1; remoteGlobalIDString = T002; remoteInfo = ShapeExt; }};
		D002 = {{isa = PBXTargetDependency; target = T002; targetProxy = D001; }};
		G001 = {{isa = PBXGroup; children = (A001, A002, A003, A004, A005, ); sourceTree = "<group>"; }};
		K001 = {{isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; CODE_SIGNING_ALLOWED = NO; }}; name = Debug; }};
		K002 = {{isa = XCBuildConfiguration; buildSettings = {{ INFOPLIST_FILE = AppInfo.plist; PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.v77; PRODUCT_NAME = Shape; CODE_SIGNING_ALLOWED = NO; }}; name = Debug; }};
		K003 = {{isa = XCBuildConfiguration; buildSettings = {{ INFOPLIST_FILE = ExtInfo.plist; PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.v77.ext; PRODUCT_NAME = ShapeExt; APPLICATION_EXTENSION_API_ONLY = YES; CODE_SIGNING_ALLOWED = NO; }}; name = Debug; }};
		L001 = {{isa = XCConfigurationList; buildConfigurations = (K001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		L002 = {{isa = XCConfigurationList; buildConfigurations = (K002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		L003 = {{isa = XCConfigurationList; buildConfigurations = (K003, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		T001 = {{isa = PBXNativeTarget; buildConfigurationList = L002; buildPhases = (C001, C003, C004, ); buildRules = (); dependencies = (D002, ); name = Shape; productName = Shape; productReference = A004; productType = "com.apple.product-type.application"; }};
		T002 = {{isa = PBXNativeTarget; buildConfigurationList = L003; buildPhases = (C002, ); buildRules = (); dependencies = (); name = ShapeExt; productName = ShapeExt; productReference = A005; productType = "com.apple.product-type.app-extension"; }};
		P001 = {{isa = PBXProject; buildConfigurationList = L001; compatibilityVersion = "Xcode 16.0"; mainGroup = G001; productRefGroup = G001; targets = (T001, T002, ); }};
	}};
	rootObject = P001;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
        xp
    }

    // 1. Positive oracle: `objectVersion = 77` with named `dstSubfolder = PlugIns` (no
    //    `dstSubfolderSpec`) and `dstSubfolder = Resources; dstPath = "Sub"` builds identically
    //    in real `xcodebuild` and Direct Engine.
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("V77Ok");
    let xp = write_v77_copy_files_repo(&repo, r#"dstPath = ""; dstSubfolder = PlugIns;"#);

    let pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "Shape",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre,
        xcloom_direct::DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "objectVersion=77 dstSubfolder=PlugIns + Resources must be Eligible, got {pre:?}"
    );

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("Shape".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let direct_app = build_macos_direct(&opts)
        .expect("Direct Engine build of objectVersion=77 dstSubfolder fixture")
        .app_path;

    let xb = Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            xp.to_str().unwrap(),
            "-target",
            "Shape",
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "-arch",
            "arm64",
            "ONLY_ACTIVE_ARCH=YES",
            &format!("SYMROOT={}", td.path().join("sym").display()),
            &format!("OBJROOT={}", td.path().join("obj").display()),
            "build",
        ])
        .output()
        .expect("run real xcodebuild");
    assert!(
        xb.status.success(),
        "real xcodebuild failed on objectVersion=77 dstSubfolder:\n{}\n{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    let xb_app = td.path().join("sym/Debug-iphonesimulator/Shape.app");
    for rel in [
        "PlugIns/ShapeExt.appex/ShapeExt",
        "PlugIns/ShapeExt.appex/Info.plist",
        "Sub/extra.txt",
    ] {
        assert!(
            xb_app.join(rel).is_file(),
            "real xcodebuild missing {rel} in {}",
            xb_app.display()
        );
        assert!(
            direct_app.join(rel).is_file(),
            "Direct Engine missing {rel} in {}",
            direct_app.display()
        );
    }
    assert_eq!(
        fs::read_to_string(direct_app.join("Sub/extra.txt")).unwrap(),
        fs::read_to_string(xb_app.join("Sub/extra.txt")).unwrap()
    );
    assert!(
        Command::new("/usr/bin/plutil")
            .args([
                "-lint",
                &direct_app.join("Info.plist").display().to_string()
            ])
            .status()
            .unwrap()
            .success(),
        "plutil -lint failed"
    );
    assert!(
        Command::new("/usr/bin/codesign")
            .args([
                "--verify",
                "--deep",
                "--strict",
                &direct_app.display().to_string()
            ])
            .status()
            .unwrap()
            .success(),
        "codesign --verify failed"
    );

    // 2. Fail-closed controls: unknown `dstSubfolder` and conflicting `dstSubfolder` +
    //    `dstSubfolderSpec` must both fall back in preflight on `[copy-files]`.
    for (label, fields, needle) in [
        (
            "unknown",
            r#"dstPath = ""; dstSubfolder = BogusFolder;"#,
            "unknown dstSubfolder='BogusFolder'",
        ),
        (
            "conflict",
            r#"dstPath = ""; dstSubfolder = Frameworks; dstSubfolderSpec = 13;"#,
            "conflicting dstSubfolder='Frameworks'",
        ),
    ] {
        let bad_repo = td.path().join(format!("V77Bad_{label}"));
        write_v77_copy_files_repo(&bad_repo, fields);
        let bad_pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
            &bad_repo,
            None,
            "Shape",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        assert!(
            matches!(
                bad_pre,
                xcloom_direct::DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("[copy-files]") && reason.contains(needle)
            ),
            "{label}: expected Fallback containing [copy-files] and {needle:?}, got {bad_pre:?}"
        );
    }
}

#[test]
fn variant_group_intentdefinition_in_sources_builds_and_matches_xcodebuild() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("IntentVar");
    let xp = repo.join("IntentVar.xcodeproj");
    fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("Sources/Base.lproj")).unwrap();
    fs::create_dir_all(repo.join("Sources/en.lproj")).unwrap();

    fs::write(
        repo.join("Sources/AppMain.swift"),
        r#"import Foundation
import Intents

@main
struct AppMain {
    static func main() {
        let intent = DemoPingIntent()
        print(type(of: intent))
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Base.lproj/Intents.intentdefinition"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>INEnums</key>
	<array/>
	<key>INIntentDefinitionModelVersion</key>
	<string>1.2</string>
	<key>INIntentDefinitionNamespace</key>
	<string>Op674775</string>
	<key>INIntentDefinitionSystemVersion</key>
	<string>24A335</string>
	<key>INIntentDefinitionToolsBuildVersion</key>
	<string>16A242d</string>
	<key>INIntentDefinitionToolsVersion</key>
	<string>16.0</string>
	<key>INIntents</key>
	<array>
		<dict>
			<key>INIntentCategory</key>
			<string>information</string>
			<key>INIntentConfigurable</key>
			<true/>
			<key>INIntentDescriptionID</key>
			<string>111111</string>
			<key>INIntentEligibleForWidgets</key>
			<true/>
			<key>INIntentIneligibleForSuggestions</key>
			<true/>
			<key>INIntentManagedParameterCombinations</key>
			<dict>
				<key></key>
				<dict>
					<key>INIntentParameterCombinationTitle</key>
					<string>Ping</string>
					<key>INIntentParameterCombinationTitleID</key>
					<string>222222</string>
				</dict>
			</dict>
			<key>INIntentName</key>
			<string>Ping</string>
			<key>INIntentResponse</key>
			<dict>
				<key>INIntentResponseCodes</key>
				<array>
					<dict>
						<key>INIntentResponseCodeName</key>
						<string>success</string>
						<key>INIntentResponseCodeSuccess</key>
						<true/>
					</dict>
				</array>
			</dict>
			<key>INIntentTitle</key>
			<string>Ping</string>
			<key>INIntentTitleID</key>
			<string>333333</string>
			<key>INIntentType</key>
			<string>Custom</string>
			<key>INIntentVerb</key>
			<string>View</string>
		</dict>
	</array>
	<key>INTypes</key>
	<array/>
</dict>
</plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/en.lproj/Intents.strings"),
        "\"333333\" = \"Ping\";\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_MAIN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppMain.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = IntentVar.app; sourceTree = BUILT_PRODUCTS_DIR; };
		F_BASE = { isa = PBXFileReference; lastKnownFileType = file.intentdefinition; name = Base; path = Base.lproj/Intents.intentdefinition; sourceTree = "<group>"; };
		F_EN = { isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = en; path = en.lproj/Intents.strings; sourceTree = "<group>"; };
		VG_INTENT = { isa = PBXVariantGroup; children = ( F_BASE, F_EN, ); name = Intents.intentdefinition; sourceTree = "<group>"; };
		BF_MAIN = { isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_INTENT = { isa = PBXBuildFile; fileRef = VG_INTENT; };
		G_SRC = { isa = PBXGroup; children = ( F_MAIN, VG_INTENT, ); path = Sources; sourceTree = "<group>"; };
		G_MAIN = { isa = PBXGroup; children = ( G_SRC, P_APP, ); sourceTree = "<group>"; };
		PH_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_MAIN, BF_INTENT, ); runOnlyForDeploymentPostprocessing = 0; };
		PH_RES = { isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
		C_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				GENERATE_INFOPLIST_FILE = YES;
				INTENTS_CODEGEN_LANGUAGE = Swift;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.intentvar;
				PRODUCT_NAME = IntentVar;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL_P = { isa = XCConfigurationList; buildConfigurations = ( C_DBG, ); defaultConfigurationName = Debug; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_P;
			buildPhases = ( PH_SRC, PH_RES, );
			dependencies = ();
			name = IntentVar;
			productName = IntentVar;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		ROOT = {
			isa = PBXProject;
			attributes = { CLASSPREFIX = Demo; };
			buildConfigurationList = CL_P;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			targets = ( T_APP, );
		};
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    fs::write(
        xp.join("xcshareddata/xcschemes/IntentVar.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction parallelizeBuildables="YES"><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="IntentVar.app" BlueprintName="IntentVar" ReferencedContainer="container:IntentVar.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction><LaunchAction buildConfiguration="Debug"/></Scheme>"#,
    )
    .unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&xp, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("IntentVar".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let direct_app = build_macos_direct(&opts)
        .expect("Direct build must compile PBXVariantGroup intentdefinition with CLASSPREFIX")
        .app_path;

    let xb = Command::new("xcodebuild")
        .current_dir(&repo)
        .args([
            "-project",
            "IntentVar.xcodeproj",
            "-scheme",
            "IntentVar",
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "-arch",
            "arm64",
            "ONLY_ACTIVE_ARCH=YES",
            &format!("SYMROOT={}", td.path().join("sym").display()),
            &format!("OBJROOT={}", td.path().join("obj").display()),
            "build",
        ])
        .output()
        .expect("run real xcodebuild");
    assert!(
        xb.status.success(),
        "real xcodebuild failed on PBXVariantGroup intentdefinition:\n{}\n{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    let xb_app = td.path().join("sym/Debug-iphonesimulator/IntentVar.app");
    for rel in [
        "IntentVar",
        "Base.lproj/Intents.intentdefinition",
        "en.lproj/Intents.strings",
    ] {
        assert!(xb_app.join(rel).is_file(), "xcodebuild missing {rel}");
        assert!(
            direct_app.join(rel).is_file(),
            "Direct Engine missing {rel}"
        );
    }
    assert!(Command::new("/usr/bin/plutil")
        .args([
            "-lint",
            &direct_app.join("Info.plist").display().to_string()
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &direct_app.display().to_string()
        ])
        .status()
        .unwrap()
        .success());
}

#[test]
fn synchronized_root_group_prunes_nested_local_swiftpm_packages_matching_xcodebuild() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SyncPkg");
    let xp = repo.join("SyncPkg.xcodeproj");
    fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("App/Packages/Foo/Sources/Foo")).unwrap();
    fs::create_dir_all(repo.join("App/Packages/Bar/Sources/Bar")).unwrap();

    fs::write(
        repo.join("App/AppMain.swift"),
        "@main struct AppMain { static func main() { print(\"sync-ok\") } }\n",
    )
    .unwrap();
    for pkg in ["Foo", "Bar"] {
        fs::write(
            repo.join(format!("App/Packages/{pkg}/Package.swift")),
            format!(
                "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"{pkg}\", targets: [.target(name: \"{pkg}\")])\n"
            ),
        )
        .unwrap();
        fs::write(
            repo.join(format!("App/Packages/{pkg}/Sources/{pkg}/{pkg}.swift")),
            format!("public let value{pkg} = 1\n"),
        )
        .unwrap();
    }

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 77;
	objects = {
		SG_APP = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SyncPkg.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G_MAIN = { isa = PBXGroup; children = ( SG_APP, P_APP, ); sourceTree = "<group>"; };
		PH_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
		C_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.syncpkg;
				PRODUCT_NAME = SyncPkg;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL_P = { isa = XCConfigurationList; buildConfigurations = ( C_DBG, ); defaultConfigurationName = Debug; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_P;
			buildPhases = ( PH_SRC, );
			dependencies = ();
			fileSystemSynchronizedGroups = ( SG_APP, );
			name = SyncPkg;
			productName = SyncPkg;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = CL_P;
			compatibilityVersion = "Xcode 16.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			targets = ( T_APP, );
		};
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    fs::write(
        xp.join("xcshareddata/xcschemes/SyncPkg.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction parallelizeBuildables="YES"><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SyncPkg.app" BlueprintName="SyncPkg" ReferencedContainer="container:SyncPkg.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction><LaunchAction buildConfiguration="Debug"/></Scheme>"#,
    )
    .unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&xp, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("SyncPkg".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let direct_app = build_macos_direct(&opts)
        .expect("Direct build must prune nested Package.swift subtrees inside sync groups")
        .app_path;

    let xb = Command::new("xcodebuild")
        .current_dir(&repo)
        .args([
            "-project",
            "SyncPkg.xcodeproj",
            "-scheme",
            "SyncPkg",
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "-arch",
            "arm64",
            "ONLY_ACTIVE_ARCH=YES",
            &format!("SYMROOT={}", td.path().join("sym").display()),
            &format!("OBJROOT={}", td.path().join("obj").display()),
            "build",
        ])
        .output()
        .expect("run real xcodebuild");
    assert!(
        xb.status.success(),
        "real xcodebuild failed on nested Package.swift inside sync group:\n{}\n{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    assert!(direct_app.join("SyncPkg").is_file());
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &direct_app.display().to_string()
        ])
        .status()
        .unwrap()
        .success());
}

#[test]
fn always_search_user_paths_no_uses_iquote_for_project_headers_matching_xcodebuild() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("QuoteHdr");
    let xp = repo.join("QuoteHdr.xcodeproj");
    fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("Sources/Vendor")).unwrap();

    fs::write(
        repo.join("Sources/Vendor/stdint.h"),
        "#error vendored stdint.h must not shadow Darwin SDK <stdint.h>\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Vendor/LocalHelper.h"),
        "#include <stdint.h>\nstatic inline uint32_t local_magic(void) { return 42u; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Bridge.h"),
        "#include <stdint.h>\n#include \"LocalHelper.h\"\nuint32_t objc_magic(void);\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Helper.m"),
        "#include <stdint.h>\n#include \"LocalHelper.h\"\nuint32_t objc_magic(void) { return local_magic(); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/AppMain.swift"),
        "@main struct AppMain { static func main() { print(local_magic() + objc_magic()) } }\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_MAIN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppMain.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = QuoteHdr.app; sourceTree = BUILT_PRODUCTS_DIR; };
		F_OBJC = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = Helper.m; sourceTree = "<group>"; };
		F_BRIDGE = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = Bridge.h; sourceTree = "<group>"; };
		F_STDINT = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = stdint.h; sourceTree = "<group>"; };
		F_LOCAL = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = LocalHelper.h; sourceTree = "<group>"; };
		BF_MAIN = { isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_OBJC = { isa = PBXBuildFile; fileRef = F_OBJC; };
		G_VEND = { isa = PBXGroup; children = ( F_STDINT, F_LOCAL, ); path = Vendor; sourceTree = "<group>"; };
		G_SRC = { isa = PBXGroup; children = ( F_MAIN, F_OBJC, F_BRIDGE, G_VEND, ); path = Sources; sourceTree = "<group>"; };
		G_MAIN = { isa = PBXGroup; children = ( G_SRC, P_APP, ); sourceTree = "<group>"; };
		PH_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_MAIN, BF_OBJC, ); runOnlyForDeploymentPostprocessing = 0; };
		C_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ALWAYS_SEARCH_USER_PATHS = NO;
				CODE_SIGNING_ALLOWED = NO;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.quotehdr;
				PRODUCT_NAME = QuoteHdr;
				SDKROOT = iphoneos;
				SWIFT_OBJC_BRIDGING_HEADER = Sources/Bridge.h;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL_P = { isa = XCConfigurationList; buildConfigurations = ( C_DBG, ); defaultConfigurationName = Debug; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_P;
			buildPhases = ( PH_SRC, );
			dependencies = ();
			name = QuoteHdr;
			productName = QuoteHdr;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = CL_P;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			targets = ( T_APP, );
		};
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    fs::write(
        xp.join("xcshareddata/xcschemes/QuoteHdr.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction parallelizeBuildables="YES"><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="QuoteHdr.app" BlueprintName="QuoteHdr" ReferencedContainer="container:QuoteHdr.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction><LaunchAction buildConfiguration="Debug"/></Scheme>"#,
    )
    .unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&xp, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("QuoteHdr".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let direct_app = build_macos_direct(&opts)
        .expect("Direct build must isolate project headers via -iquote so vendored stdint.h never shadows Darwin SDK")
        .app_path;

    let xb = Command::new("xcodebuild")
        .current_dir(&repo)
        .args([
            "-project",
            "QuoteHdr.xcodeproj",
            "-scheme",
            "QuoteHdr",
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "-arch",
            "arm64",
            "ONLY_ACTIVE_ARCH=YES",
            &format!("SYMROOT={}", td.path().join("sym").display()),
            &format!("OBJROOT={}", td.path().join("obj").display()),
            "build",
        ])
        .output()
        .expect("run real xcodebuild");
    assert!(
        xb.status.success(),
        "real xcodebuild failed on ALWAYS_SEARCH_USER_PATHS=NO fixture:\n{}\n{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    assert!(direct_app.join("QuoteHdr").is_file());
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &direct_app.display().to_string()
        ])
        .status()
        .unwrap()
        .success());
}

#[test]
fn trusted_scheme_build_action_pre_and_post_actions_match_xcodebuild_and_untrusted_fails_closed() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SchemeHook");
    let xp = repo.join("SchemeHook.xcodeproj");
    fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        repo.join("Sources/AppMain.swift"),
        "@main struct AppMain { static func main() { print(generatedToken) } }\n",
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_MAIN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppMain.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SchemeHook.app; sourceTree = BUILT_PRODUCTS_DIR; };
		F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = GeneratedSecret.swift; sourceTree = "<group>"; };
		BF_MAIN = { isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_GEN = { isa = PBXBuildFile; fileRef = F_GEN; };
		G_SRC = { isa = PBXGroup; children = ( F_MAIN, F_GEN, ); path = Sources; sourceTree = "<group>"; };
		G_MAIN = { isa = PBXGroup; children = ( G_SRC, P_APP, ); sourceTree = "<group>"; };
		PH_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_MAIN, BF_GEN, ); runOnlyForDeploymentPostprocessing = 0; };
		C_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.schemehook;
				PRODUCT_NAME = SchemeHook;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL_P = { isa = XCConfigurationList; buildConfigurations = ( C_DBG, ); defaultConfigurationName = Debug; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_P;
			buildPhases = ( PH_SRC, );
			dependencies = ();
			name = SchemeHook;
			productName = SchemeHook;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = CL_P;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			targets = ( T_APP, );
		};
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    fs::write(
        xp.join("xcshareddata/xcschemes/SchemeHook.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <PreActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Generate Secret" shellToInvoke="/bin/bash" scriptText="set -eu&#10;printf 'let generatedToken = &quot;from-pre-action&quot;\n' &gt; &quot;${PROJECT_DIR}/Sources/GeneratedSecret.swift&quot;">
          <EnvironmentBuildable>
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SchemeHook.app" BlueprintName="SchemeHook" ReferencedContainer="container:SchemeHook.xcodeproj"/>
          </EnvironmentBuildable>
        </ActionContent>
      </ExecutionAction>
    </PreActions>
    <PostActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Stamp Info.plist" shellToInvoke="/bin/bash" scriptText="set -eu&#10;/usr/libexec/PlistBuddy -c &quot;Delete :XCLoomPostActionStamped&quot; &quot;${TARGET_BUILD_DIR}/${WRAPPER_NAME}/Info.plist&quot; 2&gt;/dev/null || true&#10;/usr/libexec/PlistBuddy -c &quot;Add :XCLoomPostActionStamped string ok&quot; &quot;${TARGET_BUILD_DIR}/${WRAPPER_NAME}/Info.plist&quot;">
          <EnvironmentBuildable>
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SchemeHook.app" BlueprintName="SchemeHook" ReferencedContainer="container:SchemeHook.xcodeproj"/>
          </EnvironmentBuildable>
        </ActionContent>
      </ExecutionAction>
    </PostActions>
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES">
        <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SchemeHook.app" BlueprintName="SchemeHook" ReferencedContainer="container:SchemeHook.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <LaunchAction buildConfiguration="Debug"/>
</Scheme>"#,
    )
    .unwrap();

    // 1. Untrusted preflight and direct build MUST fail closed before executing PreActions.
    let untrusted_pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "SchemeHook",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        true,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            untrusted_pre,
            xcloom_direct::DirectAutoPreflight::Fallback { ref reason }
                if reason.contains("[scheme-action]")
        ),
        "untrusted preflight must reject BuildAction shell script hooks: {untrusted_pre:?}"
    );
    let mut untrusted_opts =
        MacosDirectBuildOptions::new(&xp, td.path().join("uwork"), td.path().join("ucache"));
    untrusted_opts.project_kind = LinuxProjectKind::XcodeProj;
    untrusted_opts.platform = ApplePlatform::IosSimulator;
    untrusted_opts.scheme_or_target = Some("SchemeHook".into());
    untrusted_opts.configuration = "Debug".into();
    untrusted_opts.allow_run_scripts = false;
    untrusted_opts.untrusted_pr = true;
    untrusted_opts.scheme_use = Some(xcloom_direct::xcscheme::SchemeUse::Build);
    assert!(build_macos_direct(&untrusted_opts).is_err());
    assert!(
        !repo.join("Sources/GeneratedSecret.swift").exists(),
        "untrusted build must not execute PreActions"
    );

    // 2. Trusted preflight is Eligible and build runs PreActions + compiles + runs PostActions + re-signs.
    let trusted_pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "SchemeHook",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            trusted_pre,
            xcloom_direct::DirectAutoPreflight::Eligible { .. }
        ),
        "trusted preflight must accept BuildAction ShellScriptAction hooks: {trusted_pre:?}"
    );

    let mut opts =
        MacosDirectBuildOptions::new(&xp, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("SchemeHook".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts.allow_run_scripts = true;
    opts.allow_untrusted_plugins = true;
    opts.scheme_use = Some(xcloom_direct::xcscheme::SchemeUse::Build);
    let direct_app = build_macos_direct(&opts)
        .expect("trusted Direct build must run PreActions and PostActions")
        .app_path;
    let direct_plist = plist::Value::from_file(direct_app.join("Info.plist")).unwrap();
    assert_eq!(
        direct_plist
            .as_dictionary()
            .and_then(|d| d.get("XCLoomPostActionStamped"))
            .and_then(|v| v.as_string()),
        Some("ok")
    );
    assert!(Command::new("/usr/bin/plutil")
        .args([
            "-lint",
            &direct_app.join("Info.plist").display().to_string()
        ])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &direct_app.display().to_string()
        ])
        .status()
        .unwrap()
        .success());

    // 3. Verify real xcodebuild produces the same Info.plist stamp.
    let _ = fs::remove_file(repo.join("Sources/GeneratedSecret.swift"));
    let xb = Command::new("xcodebuild")
        .current_dir(&repo)
        .args([
            "-project",
            "SchemeHook.xcodeproj",
            "-scheme",
            "SchemeHook",
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "-arch",
            "arm64",
            "ONLY_ACTIVE_ARCH=YES",
            &format!("SYMROOT={}", td.path().join("sym").display()),
            &format!("OBJROOT={}", td.path().join("obj").display()),
            "build",
        ])
        .output()
        .expect("run real xcodebuild");
    assert!(
        xb.status.success(),
        "real xcodebuild failed on BuildAction pre/post actions:\n{}\n{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    let xb_plist = plist::Value::from_file(
        td.path()
            .join("sym/Debug-iphonesimulator/SchemeHook.app/Info.plist"),
    )
    .unwrap();
    assert_eq!(
        xb_plist
            .as_dictionary()
            .and_then(|d| d.get("XCLoomPostActionStamped"))
            .and_then(|v| v.as_string()),
        Some("ok")
    );
}

#[test]
fn scheme_build_actions_consecutive_builds_dedup_pre_actions_scheme_use_none_and_nested_resign() {
    use std::process::Command;
    use xcloom_direct::direct_macos::ReceiptSkipReason;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SchemeLifecycle");
    let xp = repo.join("SchemeLifecycle.xcodeproj");
    fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("ShareExt")).unwrap();

    fs::write(
        repo.join("Sources/AppMain.swift"),
        "@main struct AppMain { static func main() { print(generatedToken) } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("ShareExt/ExtMain.swift"),
        "import Foundation\n@objc public class SharePrincipal: NSObject {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("ShareExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
    <key>NSExtensionPrincipalClass</key><string>$(PRODUCT_MODULE_NAME).SharePrincipal</string>
  </dict>
</dict></plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("ShareExt/ShareExt.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>group.dev.xcloom.scheme</string></array>
</dict></plist>
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_MAIN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppMain.swift; sourceTree = "<group>"; };
		F_GEN = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = GeneratedToken.swift; sourceTree = "<group>"; };
		F_EXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ExtMain.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SchemeLifecycle.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_EXT = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = ShareExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		BF_MAIN = { isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_GEN = { isa = PBXBuildFile; fileRef = F_GEN; };
		BF_EXT = { isa = PBXBuildFile; fileRef = F_EXT; };
		BF_EMBED_EXT = { isa = PBXBuildFile; fileRef = P_EXT; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy, ); }; };
		G_SRC = { isa = PBXGroup; children = ( F_MAIN, F_GEN, ); path = Sources; sourceTree = "<group>"; };
		G_EXT = { isa = PBXGroup; children = ( F_EXT, ); path = ShareExt; sourceTree = "<group>"; };
		G_MAIN = { isa = PBXGroup; children = ( G_SRC, G_EXT, P_APP, P_EXT, ); sourceTree = "<group>"; };
		PH_APP_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_MAIN, BF_GEN, ); runOnlyForDeploymentPostprocessing = 0; };
		PH_EXT_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_EXT, ); runOnlyForDeploymentPostprocessing = 0; };
		PH_EMBED_EXT = { isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = ""; dstSubfolderSpec = 13; files = ( BF_EMBED_EXT, ); name = "Embed App Extensions"; runOnlyForDeploymentPostprocessing = 0; };
		DEP_PROXY_EXT = { isa = PBXContainerItemProxy; containerPortal = ROOT; proxyType = 1; remoteGlobalIDString = T_EXT; remoteInfo = ShareExt; };
		DEP_EXT = { isa = PBXTargetDependency; target = T_EXT; targetProxy = DEP_PROXY_EXT; };
		C_PROJ_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		C_APP_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.schemelife;
				PRODUCT_NAME = SchemeLifecycle;
			};
			name = Debug;
		};
		C_EXT_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_ENTITLEMENTS = ShareExt/ShareExt.entitlements;
				INFOPLIST_FILE = ShareExt/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.schemelife.share;
				PRODUCT_NAME = ShareExt;
				SKIP_INSTALL = YES;
			};
			name = Debug;
		};
		CL_PROJ = { isa = XCConfigurationList; buildConfigurations = ( C_PROJ_DBG, ); defaultConfigurationName = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( C_APP_DBG, ); defaultConfigurationName = Debug; };
		CL_EXT = { isa = XCConfigurationList; buildConfigurations = ( C_EXT_DBG, ); defaultConfigurationName = Debug; };
		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_EXT;
			buildPhases = ( PH_EXT_SRC, );
			dependencies = ();
			name = ShareExt;
			productName = ShareExt;
			productReference = P_EXT;
			productType = "com.apple.product-type.app-extension";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_APP_SRC, PH_EMBED_EXT, );
			dependencies = ( DEP_EXT, );
			name = SchemeLifecycle;
			productName = SchemeLifecycle;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = CL_PROJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			targets = ( T_APP, T_EXT, );
		};
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let pre_log = td.path().join("pre_runs.log");
    let post_log = td.path().join("post_runs.log");
    fs::write(
        xp.join("xcshareddata/xcschemes/SchemeLifecycle.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <PreActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Pre Counter" shellToInvoke="/bin/bash" scriptText="set -eu&#10;echo pre &gt;&gt; &quot;{}&quot;&#10;printf 'let generatedToken = &quot;ok&quot;\n' &gt; &quot;${{PROJECT_DIR}}/Sources/GeneratedToken.swift&quot;">
          <EnvironmentBuildable>
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SchemeLifecycle.app" BlueprintName="SchemeLifecycle" ReferencedContainer="container:SchemeLifecycle.xcodeproj"/>
          </EnvironmentBuildable>
        </ActionContent>
      </ExecutionAction>
    </PreActions>
    <PostActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Post Nested Mutate" shellToInvoke="/bin/bash" scriptText="set -eu&#10;echo post &gt;&gt; &quot;{}&quot;&#10;mkdir -p &quot;${{TARGET_BUILD_DIR}}/${{WRAPPER_NAME}}/Helpers&quot;&#10;cp -f &quot;${{TARGET_BUILD_DIR}}/${{WRAPPER_NAME}}/${{EXECUTABLE_NAME}}&quot; &quot;${{TARGET_BUILD_DIR}}/${{WRAPPER_NAME}}/Helpers/nested-helper&quot;&#10;/usr/bin/codesign --force --sign - --entitlements &quot;${{PROJECT_DIR}}/ShareExt/ShareExt.entitlements&quot; &quot;${{TARGET_BUILD_DIR}}/${{WRAPPER_NAME}}/Helpers/nested-helper&quot;&#10;printf 'stamped\n' &gt; &quot;${{TARGET_BUILD_DIR}}/${{WRAPPER_NAME}}/PlugIns/ShareExt.appex/post_stamp.txt&quot;">
          <EnvironmentBuildable>
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SchemeLifecycle.app" BlueprintName="SchemeLifecycle" ReferencedContainer="container:SchemeLifecycle.xcodeproj"/>
          </EnvironmentBuildable>
        </ActionContent>
      </ExecutionAction>
    </PostActions>
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES">
        <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T_APP" BuildableName="SchemeLifecycle.app" BlueprintName="SchemeLifecycle" ReferencedContainer="container:SchemeLifecycle.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <LaunchAction buildConfiguration="Debug"/>
</Scheme>"#,
            pre_log.display(),
            post_log.display()
        ),
    )
    .unwrap();

    let count_lines = |p: &Path| -> usize {
        fs::read_to_string(p)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let mut opts = MacosDirectBuildOptions::new(&xp, &work_dir, &cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("SchemeLifecycle".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts.allow_run_scripts = true;
    opts.allow_untrusted_plugins = true;
    opts.scheme_use = Some(xcloom_direct::xcscheme::SchemeUse::Build);

    // 1. First build runs PreActions + PostActions, skips receipt, re-signs nested appex
    //    while preserving its custom entitlements.
    let res1 = build_macos_direct(&opts).expect("build #1 must succeed");
    assert_eq!(
        res1.receipt_skip_reason,
        Some(ReceiptSkipReason::HasSchemeBuildActions)
    );
    assert_eq!(count_lines(&pre_log), 1);
    assert_eq!(count_lines(&post_log), 1);
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &res1.app_path.display().to_string()
        ])
        .status()
        .unwrap()
        .success());
    let ent_out = Command::new("/usr/bin/codesign")
        .args([
            "-d",
            "--entitlements",
            "-",
            "--xml",
            &res1
                .app_path
                .join("Helpers/nested-helper")
                .display()
                .to_string(),
        ])
        .output()
        .expect("read nested helper entitlements");
    assert!(ent_out.status.success());
    assert!(
        String::from_utf8_lossy(&ent_out.stdout).contains("group.dev.xcloom.scheme"),
        "nested Helpers/nested-helper entitlements must be preserved across PostActions re-sign, got: {}",
        String::from_utf8_lossy(&ent_out.stdout)
    );

    // 2. Consecutive build on the exact same work_dir/cache_dir MUST re-run hooks (no receipt bypass).
    let res2 = build_macos_direct(&opts).expect("build #2 must succeed");
    assert_eq!(count_lines(&pre_log), 2);
    assert_eq!(count_lines(&post_log), 2);
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &res2.app_path.display().to_string()
        ])
        .status()
        .unwrap()
        .success());

    // 3. When caller already ran PreActions (e.g. before SPM resolve), PreActions MUST NOT run twice.
    opts.scheme_pre_actions_already_ran = true;
    let res3 =
        build_macos_direct(&opts).expect("build #3 with pre_actions_already_ran must succeed");
    assert_eq!(
        count_lines(&pre_log),
        2,
        "scheme_pre_actions_already_ran=true must not re-run PreActions"
    );
    assert_eq!(
        count_lines(&post_log),
        3,
        "PostActions must still run when only PreActions already ran"
    );
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &res3.app_path.display().to_string()
        ])
        .status()
        .unwrap()
        .success());

    // 4. scheme_use = None (e.g. host app built for a test scheme) MUST NOT run app scheme hooks.
    opts.scheme_pre_actions_already_ran = false;
    opts.scheme_use = None;
    let _res4 = build_macos_direct(&opts).expect("build #4 with scheme_use=None must succeed");
    assert_eq!(
        count_lines(&pre_log),
        2,
        "scheme_use=None must not run PreActions"
    );
    assert_eq!(
        count_lines(&post_log),
        3,
        "scheme_use=None must not run PostActions"
    );
}

#[test]
fn deferred_non_app_infoplist_preprocess_runs_once_after_aggregate_dependency() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DeferredPlist");
    let xp = repo.join("DeferredPlist.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Kit")).unwrap();
    fs::create_dir_all(repo.join("App")).unwrap();

    fs::write(
        repo.join("Kit/Kit.swift"),
        "public func kitGreeting() -> String { \"hello\" }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Kit/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>KIT_SHORT_VER</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>XCLoomGeneratedBuildTag</key><string>KIT_BUILD_TAG</string>
</dict></plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/AppMain.swift"),
        "import Kit\n@main struct AppMain { static func main() { print(kitGreeting()) } }\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_KIT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit.swift; sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppMain.swift; sourceTree = "<group>"; };
		P_KIT = { isa = PBXFileReference; explicitFileType = wrapper.framework; includeInIndex = 0; path = Kit.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = DeferredPlist.app; sourceTree = BUILT_PRODUCTS_DIR; };
		BF_KIT = { isa = PBXBuildFile; fileRef = F_KIT; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_LINK_KIT = { isa = PBXBuildFile; fileRef = P_KIT; };
		BF_EMBED_KIT = { isa = PBXBuildFile; fileRef = P_KIT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
		G_KIT = { isa = PBXGroup; children = ( F_KIT, ); path = Kit; sourceTree = "<group>"; };
		G_APP = { isa = PBXGroup; children = ( F_APP, ); path = App; sourceTree = "<group>"; };
		G_MAIN = { isa = PBXGroup; children = ( G_KIT, G_APP, P_KIT, P_APP, ); sourceTree = "<group>"; };
		PH_AGG_SCRIPT = {
			isa = PBXShellScriptBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			inputPaths = ();
			name = "Generate Version Header";
			outputPaths = ( "$(SRCROOT)/Generated/Version.h", );
			runOnlyForDeploymentPostprocessing = 0;
			shellPath = /bin/sh;
			shellScript = "set -eu\nmkdir -p \"$SRCROOT/Generated\"\nprintf '#define KIT_SHORT_VER 7.8.9\\n#define KIT_BUILD_TAG r2-verified\\n' > \"$SRCROOT/Generated/Version.h\"\n";
		};
		PH_KIT_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_KIT, ); runOnlyForDeploymentPostprocessing = 0; };
		PH_APP_SRC = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BF_APP, ); runOnlyForDeploymentPostprocessing = 0; };
		PH_APP_FW = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = ( BF_LINK_KIT, ); runOnlyForDeploymentPostprocessing = 0; };
		PH_EMBED_FW = { isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMBED_KIT, ); name = "Embed Frameworks"; runOnlyForDeploymentPostprocessing = 0; };
		PROXY_AGG = { isa = PBXContainerItemProxy; containerPortal = ROOT; proxyType = 1; remoteGlobalIDString = T_AGG; remoteInfo = GenVersion; };
		DEP_AGG = { isa = PBXTargetDependency; target = T_AGG; targetProxy = PROXY_AGG; };
		PROXY_KIT = { isa = PBXContainerItemProxy; containerPortal = ROOT; proxyType = 1; remoteGlobalIDString = T_KIT; remoteInfo = Kit; };
		DEP_KIT = { isa = PBXTargetDependency; target = T_KIT; targetProxy = PROXY_KIT; };
		C_PROJ_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		C_AGG_DBG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = GenVersion; }; name = Debug; };
		C_KIT_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				DEFINES_MODULE = YES;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				INFOPLIST_FILE = Kit/Info.plist;
				INFOPLIST_PREFIX_HEADER = "$(SRCROOT)/Generated/Version.h";
				INFOPLIST_PREPROCESS = YES;
				MACH_O_TYPE = mh_dylib;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.deferredplist.kit;
				PRODUCT_NAME = Kit;
			};
			name = Debug;
		};
		C_APP_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.deferredplist.app;
				PRODUCT_NAME = DeferredPlist;
			};
			name = Debug;
		};
		CL_PROJ = { isa = XCConfigurationList; buildConfigurations = ( C_PROJ_DBG, ); defaultConfigurationName = Debug; };
		CL_AGG = { isa = XCConfigurationList; buildConfigurations = ( C_AGG_DBG, ); defaultConfigurationName = Debug; };
		CL_KIT = { isa = XCConfigurationList; buildConfigurations = ( C_KIT_DBG, ); defaultConfigurationName = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( C_APP_DBG, ); defaultConfigurationName = Debug; };
		T_AGG = {
			isa = PBXAggregateTarget;
			buildConfigurationList = CL_AGG;
			buildPhases = ( PH_AGG_SCRIPT, );
			dependencies = ();
			name = GenVersion;
			productName = GenVersion;
		};
		T_KIT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_KIT;
			buildPhases = ( PH_KIT_SRC, );
			dependencies = ( DEP_AGG, );
			name = Kit;
			productName = Kit;
			productReference = P_KIT;
			productType = "com.apple.product-type.framework";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_APP_SRC, PH_APP_FW, PH_EMBED_FW, );
			dependencies = ( DEP_KIT, );
			name = DeferredPlist;
			productName = DeferredPlist;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = CL_PROJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			targets = ( T_AGG, T_KIT, T_APP, );
		};
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    assert!(!repo.join("Generated/Version.h").exists());

    let mut opts =
        MacosDirectBuildOptions::new(&xp, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("DeferredPlist".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts.allow_run_scripts = true;
    opts.allow_untrusted_plugins = true;

    let res =
        build_macos_direct(&opts).expect("AGG -> FW(INFOPLIST_PREPROCESS=YES) -> APP must succeed");
    let fw_plist_path = res.app_path.join("Frameworks/Kit.framework/Info.plist");
    assert!(Command::new("/usr/bin/plutil")
        .args(["-lint", &fw_plist_path.display().to_string()])
        .status()
        .unwrap()
        .success());
    let fw_plist = plist::Value::from_file(&fw_plist_path).unwrap();
    let dict = fw_plist.as_dictionary().unwrap();
    assert_eq!(
        dict.get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("7.8.9")
    );
    assert_eq!(
        dict.get("XCLoomGeneratedBuildTag")
            .and_then(|v| v.as_string()),
        Some("r2-verified")
    );
    assert!(Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &res.app_path.display().to_string()
        ])
        .status()
        .unwrap()
        .success());

    // Control build with real xcodebuild produces the exact same preprocessed framework Info.plist.
    let _ = fs::remove_dir_all(repo.join("Generated"));
    let xb = Command::new("xcodebuild")
        .current_dir(&repo)
        .args([
            "-project",
            "DeferredPlist.xcodeproj",
            "-target",
            "DeferredPlist",
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "-arch",
            "arm64",
            "ONLY_ACTIVE_ARCH=YES",
            &format!("SYMROOT={}", td.path().join("sym").display()),
            &format!("OBJROOT={}", td.path().join("obj").display()),
            "build",
        ])
        .output()
        .expect("run real xcodebuild");
    assert!(
        xb.status.success(),
        "real xcodebuild failed:\n{}\n{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    let xb_plist =
        plist::Value::from_file(td.path().join(
            "sym/Debug-iphonesimulator/DeferredPlist.app/Frameworks/Kit.framework/Info.plist",
        ))
        .unwrap();
    let xb_dict = xb_plist.as_dictionary().unwrap();
    assert_eq!(
        xb_dict
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("7.8.9")
    );
    assert_eq!(
        xb_dict
            .get("XCLoomGeneratedBuildTag")
            .and_then(|v| v.as_string()),
        Some("r2-verified")
    );
}
