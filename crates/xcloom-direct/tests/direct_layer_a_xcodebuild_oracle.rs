//! Real `xcodebuild` T1 differential oracle for Layer A `.xcspec` rule-closure evaluation
//! (`Clang.xcspec` + `Swift.xcspec` + `AssetCatalogCompiler.xcspec`).
//!
//! Builds a real C + C++ + Objective-C + Swift + `.xcassets` iOS Simulator fixture under default
//! settings and flipped settings, then verifies:
//! 1. Direct Engine's real `build_c_source_compile_args` (`oracle_build_c_source_compile_args`)
//!    matches real `xcodebuild` `clang` argv (with `@*-common-args.resp` expanded) across `.c`,
//!    `.cpp`, and `.m` for defaults, `GCC_STRICT_ALIASING = NO`,
//!    `CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT = NO`,
//!    `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = NO`, and a wider dialect-scoped Layer A
//!    Clang matrix.
//! 2. `GCC_ENABLE_CPP_EXCEPTIONS = NO` + `GCC_ENABLE_EXCEPTIONS = YES` emits `-fno-exceptions`
//!    BEFORE `-fexceptions` in BOTH real `xcodebuild` and `build_c_source_compile_args`.
//! 3. `ENABLE_ENHANCED_SECURITY = YES` and `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING` exact
//!    Layer A parity & fail-closed seams verified against real `xcodebuild`:
//!    - `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES` (explicit or inherited via
//!      `ENABLE_ENHANCED_SECURITY = YES`) adds linker flags in `xcodebuild` and fails closed in
//!      Direct Engine preflight.
//!    - `ENABLE_ENHANCED_SECURITY = YES` + typed allocators `NO` +
//!      `ENABLE_POINTER_AUTHENTICATION = NO` matches real `xcodebuild` (`-ftrivial-auto-var-init=zero`
//!      across `.c`/`.cpp`/`.m`, `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` on `.cpp`,
//!      `-Xcc -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` on pure Swift AND `objcxx`
//!      with default opt level `s`, `_DEBUG` under `GCC_OPTIMIZATION_LEVEL = 0`, zero linker diff)
//!      and passes preflight as `Eligible`.
//!    - Explicit `CLANG_CXX_STANDARD_LIBRARY_HARDENING` and
//!      `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING` overrides match real `xcodebuild` Swift argv.
//!    - `ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS = YES` emits `-Werror=unsafe-buffer-usage` in
//!      `xcodebuild` and fails closed in Direct Engine preflight.
//!    - Non-strict macro-name-interpolated booleans (`ENABLE_ENHANCED_SECURITY=yes`,
//!      `ENABLE_ENHANCED_SECURITY=1` at `-O0`, `CLANG_ENABLE_STACK_ZERO_INIT=yes`,
//!      `ENABLE_ENHANCED_SECURITY=""` at `-O0`) emit no trivial-init/hardening in `xcodebuild` and
//!      fail closed in Direct Engine preflight.
//!    - `ENABLE_ENHANCED_SECURITY = YES` + typed allocators `NO` without
//!      `ENABLE_POINTER_AUTHENTICATION = NO` stays `Eligible` on `IosSimulator` and fails closed
//!      on `Ios` / `MacOs` (`arm64e`).
//!    - Explicit empty `GCC_STRICT_ALIASING = ""` emits `-fno-strict-aliasing` in `xcodebuild` and
//!      fails closed in Direct Engine preflight (along with
//!      `ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS = ""`).
//! 4. `ASSETCATALOG_OTHER_FLAGS = --enable-icon-stack-fallback-generation=disabled` appears in
//!    BOTH real `xcodebuild` `actool` argv and Direct Engine's `build_actool_compile_args_for_options`
//!    (`oracle_build_actool_compile_args`), positioned before the `.xcassets` path.
//! 5. The combined Signal-iOS + Home Assistant Layer A profile passes Direct Engine preflight as
//!    `Eligible`, builds end-to-end through `build_macos_direct` using real Apple `actool` (not
//!    `xcloom-car`), and passes `plutil -lint` and `codesign --verify --deep --strict`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, oracle_build_actool_compile_args, oracle_build_c_source_compile_args,
    preflight_direct_macos_eligibility, DirectAutoPreflight, MacosDirectBuildOptions,
};
use xcloom_direct::product_spec::live::active_certified_rules;
use xcloom_direct::product_spec::rule_eval::oracle_evaluate_swift_layer_a_active;
use xcloom_direct::{LinuxProjectKind, SourceLanguage};

fn write_probe_fixture(root: &Path, extra_pbx_settings: &[(&str, &str)]) -> PathBuf {
    let proj_dir = root.join("Probe.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(root.join("foo.c"), "int probe_c(int x) { return x + 1; }\n").unwrap();
    fs::write(
        root.join("bar.cpp"),
        "extern \"C\" int probe_cpp(int x) { return x + 2; }\n",
    )
    .unwrap();
    fs::write(
        root.join("main.m"),
        "int probe_c(int); int probe_cpp(int); int main(void) { return probe_c(1) + probe_cpp(2) - 6; }\n",
    )
    .unwrap();
    fs::write(
        root.join("Helper.swift"),
        "public func probeSwift(_ x: Int) -> Int { x + 3 }\n",
    )
    .unwrap();
    fs::write(
        root.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.probe</string>
  <key>CFBundleExecutable</key><string>Probe</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
    )
    .unwrap();

    let assets = root.join("Assets.xcassets");
    fs::create_dir_all(assets.join("AccentColor.colorset")).unwrap();
    fs::write(
        assets.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        assets.join("AccentColor.colorset/Contents.json"),
        r#"{"colors":[{"color":{"color-space":"srgb","components":{"alpha":"1.000","blue":"0.500","green":"0.250","red":"0.100"}},"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let mut target_settings = String::new();
    for (k, v) in extra_pbx_settings {
        target_settings.push_str(&format!("\t\t\t\t{k} = \"{v}\";\n"));
    }

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		A001 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = foo.c; sourceTree = "<group>"; }};
		A002 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.cpp.cpp; path = bar.cpp; sourceTree = "<group>"; }};
		A003 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = main.m; sourceTree = "<group>"; }};
		A004 = {{isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Assets.xcassets; sourceTree = "<group>"; }};
		A005 = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Probe.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		A006 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Helper.swift; sourceTree = "<group>"; }};
		B001 = {{isa = PBXBuildFile; fileRef = A001; }};
		B002 = {{isa = PBXBuildFile; fileRef = A002; }};
		B003 = {{isa = PBXBuildFile; fileRef = A003; }};
		B004 = {{isa = PBXBuildFile; fileRef = A004; }};
		B006 = {{isa = PBXBuildFile; fileRef = A006; }};
		C001 = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (B001, B002, B003, B006, ); runOnlyForDeploymentPostprocessing = 0; }};
		C002 = {{isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (B004, ); runOnlyForDeploymentPostprocessing = 0; }};
		C003 = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; }};
		G001 = {{isa = PBXGroup; children = (A001, A002, A003, A004, A005, A006, ); sourceTree = "<group>"; }};
		T001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = L002;
			buildPhases = (C001, C003, C002, );
			buildRules = ();
			dependencies = ();
			name = Probe;
			productName = Probe;
			productReference = A005;
			productType = "com.apple.product-type.application";
		}};
		P001 = {{
			isa = PBXProject;
			buildConfigurationList = L001;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (en, );
			mainGroup = G001;
			productRefGroup = G001;
			targets = (T001, );
		}};
		L001 = {{isa = XCConfigurationList; buildConfigurations = (K001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		L002 = {{isa = XCConfigurationList; buildConfigurations = (K002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; }};
		K001 = {{isa = XCBuildConfiguration; buildSettings = {{ SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }}; name = Debug; }};
		K002 = {{isa = XCBuildConfiguration; buildSettings = {{
				INFOPLIST_FILE = Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.probe;
				PRODUCT_NAME = Probe;
				SWIFT_VERSION = 5.0;
				CODE_SIGNING_ALLOWED = NO;
{target_settings}			}}; name = Debug; }};
	}};
	rootObject = P001;
}}
"#
    );
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
    proj_dir
}

/// Split an `xcodebuild` command line while unescaping `\`-escaped characters and expanding any
/// `@*.resp` response file written by Xcode.
fn expand_xcodebuild_argv(line: &str) -> Vec<String> {
    let raw_tokens = split_xcode_shell_line(line);
    let mut out = Vec::new();
    for tok in raw_tokens {
        if let Some(resp_path) = tok.strip_prefix('@')
            && Path::new(resp_path).is_file()
            && let Ok(text) = fs::read_to_string(resp_path)
        {
            out.extend(split_xcode_shell_line(&text));
            continue;
        }
        out.push(tok);
    }
    out
}

fn split_xcode_shell_line(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), ch) if ch == q => quote = None,
            (None, '\\') => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            (Some('"'), '\\') => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            (None, ch) if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            (_, ch) => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct CapturedXcodebuildCmds {
    clang_c: Vec<String>,
    clang_cpp: Vec<String>,
    clang_m: Vec<String>,
    swift_compile: Vec<String>,
    actool: Vec<String>,
    link: Vec<String>,
}

fn run_real_xcodebuild(proj_dir: &Path, dd: &Path, overrides: &[&str]) -> CapturedXcodebuildCmds {
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args([
        "-project",
        &proj_dir.display().to_string(),
        "-target",
        "Probe",
        "-configuration",
        "Debug",
        "-sdk",
        "iphonesimulator",
        "-arch",
        "arm64",
        "ONLY_ACTIVE_ARCH=YES",
    ]);
    cmd.arg(format!("SYMROOT={}/sym", dd.display()));
    cmd.arg(format!("OBJROOT={}/obj", dd.display()));
    cmd.args(overrides);
    cmd.arg("build");

    let out = cmd.output().expect("running real xcodebuild");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "xcodebuild failed (overrides={overrides:?}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );

    let mut clang_c = Vec::new();
    let mut clang_cpp = Vec::new();
    let mut clang_m = Vec::new();
    let mut swift_compile = Vec::new();
    let mut actool = Vec::new();
    let mut link = Vec::new();

    for line in stdout.lines() {
        let s = line.trim();
        if s.contains("/clang ") && s.contains("foo.c") {
            clang_c = expand_xcodebuild_argv(s);
        } else if s.contains("/clang ") && s.contains("bar.cpp") {
            clang_cpp = expand_xcodebuild_argv(s);
        } else if s.contains("/clang ") && s.contains("main.m") {
            clang_m = expand_xcodebuild_argv(s);
        } else if (s.contains("/swiftc ") || s.contains("/swift-frontend "))
            && s.contains("-module-name Probe")
            && swift_compile.is_empty()
        {
            swift_compile = expand_xcodebuild_argv(s);
        } else if s.contains("/actool ") {
            actool = expand_xcodebuild_argv(s);
        } else if (s.contains("/clang++ ") || s.contains("/clang "))
            && s.contains("Probe.app/Probe")
        {
            link = expand_xcodebuild_argv(s);
        }
    }

    assert!(
        !clang_c.is_empty(),
        "missing clang_c invocation in:\n{stdout}"
    );
    assert!(
        !clang_cpp.is_empty(),
        "missing clang_cpp invocation in:\n{stdout}"
    );
    assert!(
        !clang_m.is_empty(),
        "missing clang_m invocation in:\n{stdout}"
    );
    assert!(
        !swift_compile.is_empty(),
        "missing swift_compile invocation in:\n{stdout}"
    );
    assert!(
        !actool.is_empty(),
        "missing actool invocation in:\n{stdout}"
    );
    assert!(!link.is_empty(), "missing link invocation in:\n{stdout}");

    CapturedXcodebuildCmds {
        clang_c,
        clang_cpp,
        clang_m,
        swift_compile,
        actool,
        link,
    }
}

fn extract_swift_xcc_hardening_pairs(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < argv.len() {
        if argv[i] == "-Xcc" && argv[i + 1].contains("_LIBCPP_HARDENING_MODE") {
            out.push(argv[i].clone());
            out.push(argv[i + 1].clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn settings_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn preflight_probe(repo: &Path) -> DirectAutoPreflight {
    preflight_direct_macos_eligibility(
        repo,
        None,
        "Probe",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    )
}

#[test]
fn real_xcodebuild_diff_matches_layer_a_clang_and_actool_flags_and_builds_end_to_end() {
    let td = tempfile::tempdir().unwrap();
    let probe_root = td.path().join("probe");
    let proj_dir = write_probe_fixture(&probe_root, &[]);

    let rules = active_certified_rules(None, None)
        .expect("active Xcode certified rules must load on macOS");
    assert!(
        !rules.options.is_empty(),
        "expected non-empty certified rule set from active Xcode"
    );

    // 1. Default settings: BOTH real xcodebuild and Direct Engine's `build_c_source_compile_args`
    //    emit `-fstrict-aliasing` and omit typed-allocator flags.
    let base = run_real_xcodebuild(&proj_dir, &td.path().join("dd-default"), &[]);
    for (label, argv, lang) in [
        ("c", &base.clang_c, SourceLanguage::C),
        ("cpp", &base.clang_cpp, SourceLanguage::Cpp),
        ("objc", &base.clang_m, SourceLanguage::ObjC),
    ] {
        let direct = oracle_build_c_source_compile_args(&settings_map(&[]), lang, true);
        assert!(
            direct.iter().any(|t| t == "-fstrict-aliasing"),
            "Direct Engine default {label} missing -fstrict-aliasing: {direct:?}"
        );
        assert!(
            !direct.iter().any(|t| t.contains("typed-")),
            "Direct Engine default {label} unexpectedly emitted typed-allocator flag: {direct:?}"
        );
        assert!(
            argv.iter().any(|t| t == "-fstrict-aliasing"),
            "xcodebuild default {label} missing -fstrict-aliasing: {argv:?}"
        );
        assert!(
            !argv.iter().any(|t| t.contains("typed-")),
            "xcodebuild default {label} unexpectedly emitted typed-allocator flag: {argv:?}"
        );
    }

    // 2. Flip `GCC_STRICT_ALIASING = NO`.
    let no_alias = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-no-alias"),
        &["GCC_STRICT_ALIASING=NO"],
    );
    for (label, argv, lang) in [
        ("c", &no_alias.clang_c, SourceLanguage::C),
        ("cpp", &no_alias.clang_cpp, SourceLanguage::Cpp),
        ("objc", &no_alias.clang_m, SourceLanguage::ObjC),
    ] {
        let direct = oracle_build_c_source_compile_args(
            &settings_map(&[("GCC_STRICT_ALIASING", "NO")]),
            lang,
            true,
        );
        assert!(direct.iter().any(|t| t == "-fno-strict-aliasing"));
        assert!(!direct.iter().any(|t| t == "-fstrict-aliasing"));
        assert!(
            argv.iter().any(|t| t == "-fno-strict-aliasing"),
            "{label}: {argv:?}"
        );
        assert!(!argv.iter().any(|t| t == "-fstrict-aliasing"));
    }

    // 3. Explicit empty `GCC_STRICT_ALIASING = ""`: real xcodebuild evaluates empty string to
    //    false (`-fno-strict-aliasing`), so Direct Engine preflight MUST fail closed instead of
    //    silently falling back to `DefaultValue = YES`.
    let empty_alias = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-empty-alias"),
        &["GCC_STRICT_ALIASING="],
    );
    assert!(
        empty_alias
            .clang_c
            .iter()
            .any(|t| t == "-fno-strict-aliasing"),
        "real xcodebuild must emit -fno-strict-aliasing for GCC_STRICT_ALIASING=: {:?}",
        empty_alias.clang_c
    );
    let empty_alias_repo = td.path().join("fail-empty-alias");
    write_probe_fixture(&empty_alias_repo, &[("GCC_STRICT_ALIASING", "")]);
    match preflight_probe(&empty_alias_repo) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("GCC_STRICT_ALIASING"),
                "expected fail-closed reason naming GCC_STRICT_ALIASING, got: {reason}"
            );
        }
        other => panic!("expected Fallback for GCC_STRICT_ALIASING=\"\", got {other:?}"),
    }

    // 4. Explicit empty `ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS = ""` also fails
    //    closed in Direct Engine preflight.
    let empty_actool_repo = td.path().join("fail-empty-actool");
    write_probe_fixture(
        &empty_actool_repo,
        &[("ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS", "")],
    );
    match preflight_probe(&empty_actool_repo) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS"),
                "expected fail-closed reason naming ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS, got: {reason}"
            );
        }
        other => {
            panic!("expected Fallback for empty INCLUDE_INFOPLIST_LOCALIZATIONS, got {other:?}")
        }
    }

    // 5. Flip `CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT = NO` and
    //    `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = NO`: adds compile flags and ZERO
    //    linker flags.
    let no_typed = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-no-typed"),
        &[
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT=NO",
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT=NO",
        ],
    );
    let no_typed_settings = settings_map(&[
        ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
    ]);
    for (label, argv, lang) in [
        ("c", &no_typed.clang_c, SourceLanguage::C),
        ("cpp", &no_typed.clang_cpp, SourceLanguage::Cpp),
        ("objc", &no_typed.clang_m, SourceLanguage::ObjC),
    ] {
        let direct = oracle_build_c_source_compile_args(&no_typed_settings, lang, true);
        for tok in [
            "-fstrict-aliasing",
            "-fno-typed-memory-operations",
            "-fno-typed-cxx-new-delete",
            "-fno-typed-cxx-delete",
        ] {
            assert!(
                direct.iter().any(|t| t == tok),
                "Direct Engine missing {tok} on {label}: {direct:?}"
            );
            assert!(
                argv.iter().any(|t| t == tok),
                "xcodebuild missing {tok} on {label}: {argv:?}"
            );
        }
    }
    assert!(
        !no_typed.link.iter().any(|t| t.contains("typed-")),
        "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT=NO must emit zero linker flags: {:?}",
        no_typed.link
    );

    // 6. Precedence parity on `.cpp`: `GCC_ENABLE_CPP_EXCEPTIONS = NO` +
    //    `GCC_ENABLE_EXCEPTIONS = YES` must emit `-fno-exceptions` BEFORE `-fexceptions` in BOTH
    //    real `xcodebuild` AND Direct Engine's `build_c_source_compile_args` (last flag wins).
    let exc_precedence = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-exc-order"),
        &["GCC_ENABLE_CPP_EXCEPTIONS=NO", "GCC_ENABLE_EXCEPTIONS=YES"],
    );
    let xb_no_exc = exc_precedence
        .clang_cpp
        .iter()
        .position(|t| t == "-fno-exceptions")
        .expect("xcodebuild cpp missing -fno-exceptions");
    let xb_exc = exc_precedence
        .clang_cpp
        .iter()
        .position(|t| t == "-fexceptions")
        .expect("xcodebuild cpp missing -fexceptions");
    assert!(
        xb_no_exc < xb_exc,
        "xcodebuild must emit -fno-exceptions ({xb_no_exc}) before -fexceptions ({xb_exc}): {:?}",
        exc_precedence.clang_cpp
    );
    let direct_exc = oracle_build_c_source_compile_args(
        &settings_map(&[
            ("GCC_ENABLE_CPP_EXCEPTIONS", "NO"),
            ("GCC_ENABLE_EXCEPTIONS", "YES"),
        ]),
        SourceLanguage::Cpp,
        true,
    );
    let d_no_exc = direct_exc
        .iter()
        .position(|t| t == "-fno-exceptions")
        .expect("Direct Engine cpp missing -fno-exceptions");
    let d_exc = direct_exc
        .iter()
        .position(|t| t == "-fexceptions")
        .expect("Direct Engine cpp missing -fexceptions");
    assert!(
        d_no_exc < d_exc,
        "Direct Engine must emit -fno-exceptions ({d_no_exc}) before -fexceptions ({d_exc}): {direct_exc:?}"
    );

    // 7. Wider Layer A Clang dialect parity across `.c`, `.cpp`, `.m`: verify every emitted flag
    //    and dialect exclusion matches real `xcodebuild`.
    let wide_pairs: &[(&str, &str)] = &[
        ("GCC_CHAR_IS_UNSIGNED_CHAR", "YES"),
        ("GCC_SHORT_ENUMS", "YES"),
        ("GCC_SYMBOLS_PRIVATE_EXTERN", "YES"),
        ("GCC_INLINES_ARE_PRIVATE_EXTERN", "YES"),
        ("GCC_THREADSAFE_STATICS", "NO"),
        ("CLANG_ENABLE_CPP_STATIC_DESTRUCTORS", "NO"),
        ("GCC_ENABLE_OBJC_EXCEPTIONS", "NO"),
        ("CLANG_ENABLE_OBJC_ARC_EXCEPTIONS", "YES"),
        ("CLANG_OMIT_FRAME_POINTERS", "YES"),
    ];
    let wide_overrides: Vec<String> = wide_pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let wide_override_refs: Vec<&str> = wide_overrides.iter().map(String::as_str).collect();
    let wide_xb = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-wide-clang"),
        &wide_override_refs,
    );
    let wide_settings = settings_map(wide_pairs);
    type DialectCase<'a> = (
        &'a str,
        &'a [String],
        SourceLanguage,
        &'a [&'a str],
        &'a [&'a str],
    );
    let dialect_matrix: &[DialectCase<'_>] = &[
        (
            "c",
            &wide_xb.clang_c,
            SourceLanguage::C,
            &[
                "-funsigned-char",
                "-fshort-enums",
                "-fvisibility=hidden",
                "-fomit-frame-pointer",
            ],
            &[
                "-fvisibility-inlines-hidden",
                "-fno-threadsafe-statics",
                "-fno-c++-static-destructors",
                "-fno-objc-exceptions",
                "-fobjc-arc-exceptions",
            ],
        ),
        (
            "cpp",
            &wide_xb.clang_cpp,
            SourceLanguage::Cpp,
            &[
                "-funsigned-char",
                "-fshort-enums",
                "-fvisibility=hidden",
                "-fvisibility-inlines-hidden",
                "-fno-threadsafe-statics",
                "-fno-c++-static-destructors",
                "-fomit-frame-pointer",
            ],
            &["-fno-objc-exceptions", "-fobjc-arc-exceptions"],
        ),
        (
            "objc",
            &wide_xb.clang_m,
            SourceLanguage::ObjC,
            &[
                "-funsigned-char",
                "-fshort-enums",
                "-fvisibility=hidden",
                "-fno-objc-exceptions",
                "-fobjc-arc-exceptions",
                "-fomit-frame-pointer",
            ],
            &[
                "-fvisibility-inlines-hidden",
                "-fno-threadsafe-statics",
                "-fno-c++-static-destructors",
            ],
        ),
    ];
    for (label, xb_argv, lang, must_have, must_omit) in dialect_matrix {
        let direct = oracle_build_c_source_compile_args(&wide_settings, lang.clone(), true);
        for flag in *must_have {
            assert!(
                xb_argv.iter().any(|t| t == flag),
                "xcodebuild wide {label} missing {flag}: {xb_argv:?}"
            );
            assert!(
                direct.iter().any(|t| t == flag),
                "Direct Engine wide {label} missing {flag}: {direct:?}"
            );
        }
        for flag in *must_omit {
            assert!(
                !xb_argv.iter().any(|t| t == flag),
                "xcodebuild wide {label} unexpectedly has {flag}: {xb_argv:?}"
            );
            assert!(
                !direct.iter().any(|t| t == flag),
                "Direct Engine wide {label} unexpectedly has {flag}: {direct:?}"
            );
        }
    }

    // 8. Flip `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES`: real xcodebuild adds
    //    `-ftyped-cxx-new-delete` and `-ftyped-cxx-delete` to the LINKER invocation, and Direct
    //    Engine preflight MUST fail closed with `[unmodeled-setting]`.
    let yes_cpp_typed = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-yes-cpp-typed"),
        &["CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT=YES"],
    );
    assert!(
        yes_cpp_typed
            .link
            .iter()
            .any(|t| t == "-ftyped-cxx-new-delete"),
        "expected xcodebuild linker to receive -ftyped-cxx-new-delete: {:?}",
        yes_cpp_typed.link
    );
    assert!(
        yes_cpp_typed.link.iter().any(|t| t == "-ftyped-cxx-delete"),
        "expected xcodebuild linker to receive -ftyped-cxx-delete: {:?}",
        yes_cpp_typed.link
    );
    let fail_repo = td.path().join("fail-yes-cpp-typed");
    write_probe_fixture(
        &fail_repo,
        &[("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "YES")],
    );
    match preflight_probe(&fail_repo) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES"),
                "expected fail-closed reason naming CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES, got: {reason}"
            );
        }
        other => panic!("expected Fallback for YES with AdditionalLinkerArgs, got {other:?}"),
    }

    // 9. `ENABLE_ENHANCED_SECURITY = YES` exact parity & fail-closed seams:
    //    (a) With typed allocators = NO and ENABLE_POINTER_AUTHENTICATION = NO (Signal-iOS
    //        profile): real `xcodebuild` and Direct Engine BOTH emit `-ftrivial-auto-var-init=zero`
    //        across `.c`/`.cpp`/`.m`, `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` on
    //        `.cpp` only (default opt level `s`, or `_DEBUG` when `GCC_OPTIMIZATION_LEVEL = 0`),
    //        zero linker diff, and preflight returns `Eligible`.
    let enhanced_sec = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-enhanced-sec"),
        &[
            "ENABLE_ENHANCED_SECURITY=YES",
            "ENABLE_POINTER_AUTHENTICATION=NO",
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT=NO",
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT=NO",
        ],
    );
    let es_signal_settings = settings_map(&[
        ("ENABLE_ENHANCED_SECURITY", "YES"),
        ("ENABLE_POINTER_AUTHENTICATION", "NO"),
        ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
    ]);
    for (label, argv, lang, expect_hardening) in [
        ("c", &enhanced_sec.clang_c, SourceLanguage::C, false),
        ("cpp", &enhanced_sec.clang_cpp, SourceLanguage::Cpp, true),
        ("objc", &enhanced_sec.clang_m, SourceLanguage::ObjC, false),
    ] {
        let direct = oracle_build_c_source_compile_args(&es_signal_settings, lang, true);
        for tok in [
            "-ftrivial-auto-var-init=zero",
            "-fno-typed-memory-operations",
            "-fno-typed-cxx-new-delete",
            "-fno-typed-cxx-delete",
        ] {
            assert!(
                argv.iter().any(|t| t == tok),
                "real xcodebuild {label} missing {tok} under ENABLE_ENHANCED_SECURITY=YES: {argv:?}"
            );
            assert!(
                direct.iter().any(|t| t == tok),
                "Direct Engine {label} missing {tok} under ENABLE_ENHANCED_SECURITY=YES: {direct:?}"
            );
        }
        let fast_hardening = "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST";
        assert_eq!(
            argv.iter().any(|t| t == fast_hardening),
            expect_hardening,
            "real xcodebuild {label} hardening mismatch: {argv:?}"
        );
        assert_eq!(
            direct.iter().any(|t| t == fast_hardening),
            expect_hardening,
            "Direct Engine {label} hardening mismatch: {direct:?}"
        );
    }
    assert!(
        !enhanced_sec.link.iter().any(|t| t.contains("typed-")),
        "ENABLE_ENHANCED_SECURITY=YES + typed allocators=NO must emit zero linker flags: {:?}",
        enhanced_sec.link
    );
    //    Pure Swift default (unset opt, ES=NO) emits no hardening; ES=YES emits `-Xcc ..._FAST`.
    assert!(
        extract_swift_xcc_hardening_pairs(&base.swift_compile).is_empty(),
        "real xcodebuild default Swift unexpectedly emitted hardening: {:?}",
        base.swift_compile
    );
    assert!(
        oracle_evaluate_swift_layer_a_active(&settings_map(&[])).is_empty(),
        "Direct Engine default Swift unexpectedly emitted hardening"
    );
    assert_eq!(
        extract_swift_xcc_hardening_pairs(&enhanced_sec.swift_compile),
        oracle_evaluate_swift_layer_a_active(&es_signal_settings),
        "Swift ES=YES hardening mismatch vs real xcodebuild"
    );
    assert_eq!(
        oracle_evaluate_swift_layer_a_active(&es_signal_settings),
        [
            "-Xcc",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"
        ]
    );

    //    (b) With `GCC_OPTIMIZATION_LEVEL = 0`: BOTH real `xcodebuild` and Direct Engine emit
    //        `_LIBCPP_HARDENING_MODE_DEBUG` on `.cpp` and `-Xcc ..._DEBUG` on Swift (and omit on `.c`).
    let enhanced_sec_opt0 = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-enhanced-sec-opt0"),
        &[
            "ENABLE_ENHANCED_SECURITY=YES",
            "ENABLE_POINTER_AUTHENTICATION=NO",
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT=NO",
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT=NO",
            "GCC_OPTIMIZATION_LEVEL=0",
        ],
    );
    let mut es_opt0_settings = es_signal_settings.clone();
    es_opt0_settings.insert("GCC_OPTIMIZATION_LEVEL".into(), "0".into());
    let direct_opt0_cpp =
        oracle_build_c_source_compile_args(&es_opt0_settings, SourceLanguage::Cpp, true);
    let debug_hardening = "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG";
    assert!(
        enhanced_sec_opt0
            .clang_cpp
            .iter()
            .any(|t| t == debug_hardening),
        "real xcodebuild opt0 cpp missing {debug_hardening}: {:?}",
        enhanced_sec_opt0.clang_cpp
    );
    assert!(
        direct_opt0_cpp.iter().any(|t| t == debug_hardening),
        "Direct Engine opt0 cpp missing {debug_hardening}: {direct_opt0_cpp:?}"
    );
    assert_eq!(
        extract_swift_xcc_hardening_pairs(&enhanced_sec_opt0.swift_compile),
        oracle_evaluate_swift_layer_a_active(&es_opt0_settings),
        "Swift opt0 ES=YES hardening mismatch vs real xcodebuild"
    );
    assert_eq!(
        oracle_evaluate_swift_layer_a_active(&es_opt0_settings),
        [
            "-Xcc",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG"
        ]
    );

    //    (b2) Plain `GCC_OPTIMIZATION_LEVEL = 0` (`ES=NO`), explicit
    //         `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING=none` overriding
    //         `CLANG_CXX_STANDARD_LIBRARY_HARDENING=fast`, and `SWIFT_OBJC_INTEROP_MODE=objcxx`
    //         all match real `xcodebuild` on the Swift hardening `-Xcc` pair (and `objcxx` is
    //         eligible on Direct Engine).
    let plain_opt0 = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-plain-opt0"),
        &["GCC_OPTIMIZATION_LEVEL=0"],
    );
    let plain_opt0_settings = settings_map(&[("GCC_OPTIMIZATION_LEVEL", "0")]);
    assert_eq!(
        extract_swift_xcc_hardening_pairs(&plain_opt0.swift_compile),
        oracle_evaluate_swift_layer_a_active(&plain_opt0_settings),
        "plain -O0 Swift hardening mismatch vs real xcodebuild"
    );

    let swift_override_xb = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-swift-hard-override"),
        &[
            "CLANG_CXX_STANDARD_LIBRARY_HARDENING=fast",
            "SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING=none",
        ],
    );
    let swift_override_settings = settings_map(&[
        ("CLANG_CXX_STANDARD_LIBRARY_HARDENING", "fast"),
        ("SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING", "none"),
    ]);
    assert_eq!(
        extract_swift_xcc_hardening_pairs(&swift_override_xb.swift_compile),
        oracle_evaluate_swift_layer_a_active(&swift_override_settings),
        "Swift explicit hardening override mismatch vs real xcodebuild"
    );
    assert_eq!(
        oracle_evaluate_swift_layer_a_active(&swift_override_settings),
        [
            "-Xcc",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE"
        ]
    );

    let objcxx_es_xb = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-objcxx-es"),
        &[
            "SWIFT_OBJC_INTEROP_MODE=objcxx",
            "ENABLE_ENHANCED_SECURITY=YES",
            "ENABLE_POINTER_AUTHENTICATION=NO",
            "CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT=NO",
            "CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT=NO",
        ],
    );
    let mut objcxx_es_settings = es_signal_settings.clone();
    objcxx_es_settings.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objcxx".into());
    assert_eq!(
        extract_swift_xcc_hardening_pairs(&objcxx_es_xb.swift_compile),
        oracle_evaluate_swift_layer_a_active(&objcxx_es_settings),
        "Swift objcxx ES=YES hardening mismatch vs real xcodebuild"
    );
    let objcxx_es_repo = td.path().join("objcxx-es-eligible");
    write_probe_fixture(
        &objcxx_es_repo,
        &[
            ("SWIFT_OBJC_INTEROP_MODE", "objcxx"),
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            ("ENABLE_POINTER_AUTHENTICATION", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ],
    );
    assert!(
        matches!(
            preflight_probe(&objcxx_es_repo),
            DirectAutoPreflight::Eligible { .. }
        ),
        "objcxx + ES=YES with modeled Swift hardening must be Eligible, got {:?}",
        preflight_probe(&objcxx_es_repo)
    );

    //    (b3) `ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS = YES`: real xcodebuild emits
    //         `-Werror=unsafe-buffer-usage`, and Direct Engine preflight fails closed.
    let bsb_xb = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-bsb-yes"),
        &["ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS=YES"],
    );
    assert!(
        bsb_xb
            .clang_cpp
            .iter()
            .any(|t| t == "-Werror=unsafe-buffer-usage"),
        "real xcodebuild ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS=YES missing -Werror=unsafe-buffer-usage: {:?}",
        bsb_xb.clang_cpp
    );
    let bsb_repo = td.path().join("fail-bsb-yes");
    write_probe_fixture(
        &bsb_repo,
        &[("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS", "YES")],
    );
    match preflight_probe(&bsb_repo) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS"),
                "expected fail-closed reason for ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS, got: {reason}"
            );
        }
        other => {
            panic!("expected Fallback for ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS=YES, got {other:?}")
        }
    }

    //    (b4) Non-strict macro-name-interpolated booleans (`ES=yes`, `ES=1` at `-O0`, `SZI=yes`,
    //         `ES=""` at `-O0`): real xcodebuild interpolates literal strings into helper macro
    //         names so it emits NO trivial-init/hardening, and Direct Engine preflight fails
    //         closed on all 4 vectors.
    for (tag, overrides, pbx_pairs, expected_key) in [
        (
            "es-lower-yes",
            &["ENABLE_ENHANCED_SECURITY=yes"][..],
            &[("ENABLE_ENHANCED_SECURITY", "yes")][..],
            "ENABLE_ENHANCED_SECURITY",
        ),
        (
            "es-one-opt0",
            &["ENABLE_ENHANCED_SECURITY=1", "GCC_OPTIMIZATION_LEVEL=0"][..],
            &[
                ("ENABLE_ENHANCED_SECURITY", "1"),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ][..],
            "ENABLE_ENHANCED_SECURITY",
        ),
        (
            "szi-lower-yes",
            &["CLANG_ENABLE_STACK_ZERO_INIT=yes"][..],
            &[("CLANG_ENABLE_STACK_ZERO_INIT", "yes")][..],
            "CLANG_ENABLE_STACK_ZERO_INIT",
        ),
        (
            "es-empty-opt0",
            &["ENABLE_ENHANCED_SECURITY=", "GCC_OPTIMIZATION_LEVEL=0"][..],
            &[
                ("ENABLE_ENHANCED_SECURITY", ""),
                ("GCC_OPTIMIZATION_LEVEL", "0"),
            ][..],
            "ENABLE_ENHANCED_SECURITY",
        ),
    ] {
        let xb = run_real_xcodebuild(&proj_dir, &td.path().join(format!("dd-{tag}")), overrides);
        assert!(
            !xb.clang_cpp
                .iter()
                .any(|t| t == "-ftrivial-auto-var-init=zero"),
            "real xcodebuild {tag} unexpectedly emitted -ftrivial-auto-var-init=zero: {:?}",
            xb.clang_cpp
        );
        assert!(
            !xb.clang_cpp
                .iter()
                .any(|t| t.contains("_LIBCPP_HARDENING_MODE")),
            "real xcodebuild {tag} unexpectedly emitted _LIBCPP_HARDENING_MODE: {:?}",
            xb.clang_cpp
        );
        let bad_repo = td.path().join(format!("fail-{tag}"));
        write_probe_fixture(&bad_repo, pbx_pairs);
        match preflight_probe(&bad_repo) {
            DirectAutoPreflight::Fallback { reason } => {
                assert!(
                    reason.contains(expected_key),
                    "{tag}: expected fail-closed reason naming {expected_key}, got: {reason}"
                );
            }
            other => panic!("{tag}: expected Fallback for non-strict macro boolean, got {other:?}"),
        }
    }

    //    (c) Fail-closed seam #1: `ENABLE_ENHANCED_SECURITY = YES` WITHOUT overriding C++ typed
    //        allocators adds `-ftyped-cxx-new-delete` to the linker and fails closed in preflight.
    let es_default_fail = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-enhanced-sec-default"),
        &["ENABLE_ENHANCED_SECURITY=YES"],
    );
    assert!(
        es_default_fail
            .link
            .iter()
            .any(|t| t == "-ftyped-cxx-new-delete"),
        "real xcodebuild ES=YES default must pass -ftyped-cxx-new-delete to linker: {:?}",
        es_default_fail.link
    );
    let fail_es_default_repo = td.path().join("fail-enhanced-sec-default");
    write_probe_fixture(
        &fail_es_default_repo,
        &[("ENABLE_ENHANCED_SECURITY", "YES")],
    );
    match preflight_probe(&fail_es_default_repo) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT = YES"),
                "expected fail-closed reason for ES=YES default C++ typed allocator, got: {reason}"
            );
        }
        other => {
            panic!("expected Fallback for ES=YES without typed-allocator override, got {other:?}")
        }
    }

    //    (d) Fail-closed seam #2: `ENABLE_ENHANCED_SECURITY = YES` + typed allocators = NO
    //        WITHOUT `ENABLE_POINTER_AUTHENTICATION = NO` stays Eligible on `IosSimulator`
    //        (no arm64e slice on simulator) and fails closed on `Ios` device (`arm64e`).
    let es_no_pa_override_repo = td.path().join("es-no-pa-override");
    write_probe_fixture(
        &es_no_pa_override_repo,
        &[
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
        ],
    );
    assert!(
        matches!(
            preflight_probe(&es_no_pa_override_repo),
            DirectAutoPreflight::Eligible { .. }
        ),
        "IosSimulator ES=YES + typed allocators=NO must stay Eligible, got {:?}",
        preflight_probe(&es_no_pa_override_repo)
    );
    let ios_device_pre = preflight_direct_macos_eligibility(
        &es_no_pa_override_repo,
        None,
        "Probe",
        ApplePlatform::Ios,
        "Debug",
        "build",
        false,
        true,
        false,
        &[],
    );
    match ios_device_pre {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("ENABLE_POINTER_AUTHENTICATION = YES"),
                "expected iOS device fail-closed on pointer auth, got: {reason}"
            );
        }
        other => {
            panic!("expected iOS device Fallback on ENABLE_POINTER_AUTHENTICATION, got {other:?}")
        }
    }

    // 10. Flip `ASSETCATALOG_OTHER_FLAGS = --enable-icon-stack-fallback-generation=disabled`:
    //     appears in BOTH real `xcodebuild` `actool` argv AND Direct Engine's
    //     `build_actool_compile_args_for_options`, positioned before the catalog path.
    let other_actool = run_real_xcodebuild(
        &proj_dir,
        &td.path().join("dd-actool-other"),
        &["ASSETCATALOG_OTHER_FLAGS=--enable-icon-stack-fallback-generation=disabled"],
    );
    assert!(
        other_actool
            .actool
            .iter()
            .any(|t| t == "--enable-icon-stack-fallback-generation=disabled"),
        "xcodebuild actool missing ASSETCATALOG_OTHER_FLAGS token: {:?}",
        other_actool.actool
    );
    let catalog_path = probe_root.join("Assets.xcassets");
    let direct_actool = oracle_build_actool_compile_args(
        &settings_map(&[(
            "ASSETCATALOG_OTHER_FLAGS",
            "$(inherited) --enable-icon-stack-fallback-generation=disabled",
        )]),
        &catalog_path,
        ApplePlatform::IosSimulator,
    );
    let flag_pos = direct_actool
        .iter()
        .position(|t| t == "--enable-icon-stack-fallback-generation=disabled")
        .unwrap_or_else(|| {
            panic!("Direct Engine actool argv missing extra flag: {direct_actool:?}")
        });
    let cat_pos = direct_actool
        .iter()
        .position(|t| t == &catalog_path.display().to_string())
        .unwrap_or_else(|| {
            panic!("Direct Engine actool argv missing catalog path: {direct_actool:?}")
        });
    assert!(
        flag_pos < cat_pos,
        "extra actool flag ({flag_pos}) must precede catalog path ({cat_pos}): {direct_actool:?}"
    );

    // 11. End-to-end Direct Engine build with ALL 4 settings combined (Signal-iOS + Home Assistant
    //     Layer A profile): preflight is Eligible, Direct build succeeds, Assets.car is produced
    //     by real Apple `actool` (not `xcloom-car`), `plutil -lint` = 0, and
    //     `codesign --verify --deep --strict` = 0.
    let direct_repo = td.path().join("direct-combined");
    write_probe_fixture(
        &direct_repo,
        &[
            ("ENABLE_ENHANCED_SECURITY", "YES"),
            ("ENABLE_POINTER_AUTHENTICATION", "NO"),
            ("GCC_STRICT_ALIASING", "NO"),
            ("CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT", "NO"),
            ("CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT", "NO"),
            (
                "ASSETCATALOG_OTHER_FLAGS",
                "$(inherited) --enable-icon-stack-fallback-generation=disabled",
            ),
        ],
    );
    let preflight = preflight_probe(&direct_repo);
    assert!(
        matches!(preflight, DirectAutoPreflight::Eligible { .. }),
        "combined Layer A fixture must be Eligible, got {preflight:?}"
    );

    let mut opts = MacosDirectBuildOptions::new(
        &direct_repo,
        td.path().join("direct-work"),
        td.path().join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::Auto;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("Probe".to_string());
    opts.configuration = "Debug".to_string();
    opts.scheme_use = None;

    let built = build_macos_direct(&opts).expect("Direct Engine build of Layer A fixture");
    assert!(
        built.app_path.is_dir(),
        "missing {}",
        built.app_path.display()
    );

    // Verify Info.plist via real `plutil -lint`.
    let plist_status = Command::new("/usr/bin/plutil")
        .args([
            "-lint",
            &built.app_path.join("Info.plist").display().to_string(),
        ])
        .status()
        .expect("running plutil -lint");
    assert!(plist_status.success(), "plutil -lint failed");

    // Verify code signature via real `codesign --verify --deep --strict`.
    let sign_status = Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &built.app_path.display().to_string(),
        ])
        .status()
        .expect("running codesign --verify");
    assert!(sign_status.success(), "codesign --verify failed");

    // Verify Assets.car was produced by real Apple `actool` (not `xcloom-car`) because
    // `ASSETCATALOG_OTHER_FLAGS` is non-empty.
    let assets_car = built.app_path.join("Assets.car");
    assert!(assets_car.is_file(), "missing {}", assets_car.display());
    let assetutil = Command::new("/usr/bin/xcrun")
        .args(["assetutil", "--info", &assets_car.display().to_string()])
        .output()
        .expect("running xcrun assetutil --info");
    assert!(assetutil.status.success(), "assetutil --info failed");
    let assetutil_out = String::from_utf8_lossy(&assetutil.stdout);
    assert!(
        !assetutil_out.contains("PROGRAM:xcloom-car"),
        "non-empty ASSETCATALOG_OTHER_FLAGS must delegate to Apple actool, not xcloom-car:\n{assetutil_out}"
    );
}
