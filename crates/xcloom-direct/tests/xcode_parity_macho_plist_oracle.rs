//! Real-Xcode differential parity oracles for Mach-O load commands, `Info.plist` processing,
//! embedded framework SPM resource bundles, and nested `.bundle` codesigning.
//!
//! Each test builds an identical minimal self-contained iOS Simulator fixture with BOTH real
//! `xcodebuild` (`generic/platform=iOS Simulator`, no simulator boot needed) and XCLoom Direct
//! Engine, then asserts strict Mach-O / `Info.plist` / file-tree / codesign parity so any future
//! Xcode upgrade drift or Direct Engine regression fails immediately:
//!
//! 1. `oracle_codeless_static_xcf_stub_minos_and_nested_bundle_signing_parity`:
//!    - Codeless static `.xcframework` stubs derive `LC_BUILD_VERSION.minos` from the framework's
//!      `Info.plist` (`MinimumOSVersion` = `"100.0"`, `"15.0"`, `"12.0"` -> `100.0`, `15.0`, `14.0`)
//!      rather than the host app's deployment target (`17.0`).
//!    - Resource-only `.bundle`s nested inside embedded `.framework`s do NOT receive an independent
//!      `_CodeSignature/` directory (while top-level SPM resource `.bundle`s DO), and both real
//!      `codesign --verify --deep --strict` and `xcloom_sign::verify_signature_pure` pass.
//! 2. `oracle_appex_rpath_infoplist_whitespace_empty_elision_and_fw_spm_bundles_parity`:
//!    - App extension with unset `LD_RUNPATH_SEARCH_PATHS` emits zero fabricated
//!      `@executable_path/Frameworks` or `@executable_path/../../Frameworks` `LC_RPATH` entries.
//!    - `INFOPLIST_KEY_*` preserves quoted trailing whitespace verbatim (`"...Photos. "`).
//!    - Empty strings for Xcode's 24 elided `Info.plist` keys (`CFBundleGetInfoString`,
//!      `NSHumanReadableCopyright`, `NSPrincipalClass`, etc.) are stripped while non-listed empty
//!      keys survive.
//!    - Native `com.apple.product-type.framework` targets NEVER embed SwiftPM resource `.bundle`s;
//!      instead those `.bundle`s propagate into both the host `.app` AND any `.appex` depending on
//!      that framework.
//! 3. `oracle_spm_transitive_dynamic_fw_and_single_static_xcf_libcxx_parity`:
//!    - Cross-package dynamic SwiftPM chain `App -> Account -> FeedFinder`: `App.app/Frameworks/`
//!      embeds BOTH `Account.framework` and `FeedFinder.framework`, while `App`'s `LC_LOAD_DYLIB`
//!      links ONLY `@rpath/Account.framework/Account` (NOT transitive `FeedFinder`).
//!    - An iOS 18.6 app depending on a single static `.xcframework`-wrapping SwiftPM target built
//!      with `minos 15.0` (calling only the underlying C archive) links `/usr/lib/libc++.1.dylib`
//!      identically to Xcode's relocatable `.o` SwiftPM link.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use plist::Dictionary;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::pbxproj_build::INFOPLIST_ELIDE_IF_EMPTY_KEYS;
use xcloom_direct::LinuxProjectKind;
use xcloom_pack::diff_oracle::{diff_ipas, ArchiveDiffOptions};

fn run_checked(cmd: &mut Command, label: &str) -> String {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("spawn {label}: {e}"));
    assert!(
        out.status.success(),
        "{label} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn iphonesimulator_sdk_path() -> String {
    run_checked(
        Command::new("/usr/bin/xcrun").args(["--sdk", "iphonesimulator", "--show-sdk-path"]),
        "xcrun --show-sdk-path iphonesimulator",
    )
    .trim()
    .to_string()
}

fn run_xcodebuild_ios_sim(xcodeproj: &Path, scheme: &str, dd: &Path) -> PathBuf {
    run_checked(
        Command::new("/usr/bin/xcodebuild").args([
            "-project",
            &xcodeproj.display().to_string(),
            "-scheme",
            scheme,
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
            &dd.display().to_string(),
            "CODE_SIGN_IDENTITY=-",
            "CODE_SIGNING_ALLOWED=YES",
            "CODE_SIGNING_REQUIRED=NO",
            "ENABLE_DEBUG_DYLIB=NO",
            "ONLY_ACTIVE_ARCH=YES",
            "ARCHS=arm64",
            "build",
        ]),
        &format!("xcodebuild {scheme}"),
    );
    let app = dd
        .join("Build/Products/Debug-iphonesimulator")
        .join(format!("{scheme}.app"));
    assert!(app.is_dir(), "xcodebuild did not produce {}", app.display());
    app
}

fn read_macho_embedded_entitlements_dict(bin: &Path) -> Option<Dictionary> {
    let txt = run_checked(
        Command::new("/usr/bin/otool").args([
            "-X",
            "-s",
            "__TEXT",
            "__entitlements",
            &bin.display().to_string(),
        ]),
        "otool -X -s __TEXT __entitlements",
    );
    let mut bytes = Vec::new();
    for line in txt.lines() {
        if let Some((_, hex_part)) = line.split_once('\t') {
            for word in hex_part.split_whitespace() {
                if word.len() == 8 {
                    let v = u32::from_str_radix(word, 16)
                        .unwrap_or_else(|e| panic!("parse hex word {word:?}: {e}"));
                    bytes.extend_from_slice(&v.to_le_bytes());
                } else {
                    let v = u8::from_str_radix(word, 16)
                        .unwrap_or_else(|e| panic!("parse hex byte {word:?}: {e}"));
                    bytes.push(v);
                }
            }
        }
    }
    if bytes.is_empty() {
        return None;
    }
    plist::from_bytes::<plist::Value>(&bytes)
        .ok()
        .and_then(|v| v.into_dictionary())
}

fn extract_xcode_sim_app_id_team(xb_app: &Path, exec_name: &str) -> String {
    read_macho_embedded_entitlements_dict(&xb_app.join(exec_name))
        .and_then(|d| {
            d.get("application-identifier")
                .and_then(|v| v.as_string())
                .and_then(|s| s.split('.').next())
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn collect_codesign_dirs(root: &Path) -> BTreeSet<String> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<String>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if p.file_name().and_then(|s| s.to_str()) == Some("_CodeSignature") {
                if p.join("CodeResources").is_file()
                    && let Ok(rel) = p.strip_prefix(base)
                {
                    out.insert(rel.to_string_lossy().replace('\\', "/"));
                }
                continue;
            }
            walk(base, &p, out);
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

fn assert_diff_ipas_se(xb_app: &Path, direct_app: &Path, label: &str) {
    let rep = diff_ipas(xb_app, direct_app, &ArchiveDiffOptions::default())
        .unwrap_or_else(|e| panic!("diff_ipas failed for {label}: {e:#}"));
    let structural: Vec<_> = rep
        .mismatches
        .iter()
        .filter(|m| {
            !matches!(
                m.category.as_str(),
                "content" | "macho_content" | "plist_resource" | "assets_car"
            )
        })
        .collect();
    assert!(
        rep.structurally_equivalent && structural.is_empty(),
        "{label}: expected SE=True (0 structural mismatches), got {} structural mismatch(es):\n{:#?}",
        structural.len(),
        structural
    );
}

fn run_direct_ios_sim(
    repo: &Path,
    scheme: &str,
    work_root: &Path,
    code_sign: bool,
    sim_team_id: &str,
) -> PathBuf {
    let mut opts = MacosDirectBuildOptions::new(
        repo,
        work_root.join("direct-work"),
        work_root.join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.scheme_or_target = Some(scheme.to_string());
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = code_sign;
    if !sim_team_id.is_empty() {
        opts.team_id = sim_team_id.to_string();
    }
    let res = build_macos_direct(&opts)
        .unwrap_or_else(|e| panic!("Direct Engine build failed for {scheme}: {e:#}"));
    assert!(
        res.app_path.is_dir(),
        "Direct Engine did not produce {}",
        res.app_path.display()
    );
    res.app_path
}

fn extract_build_version_minos_sdk(bin: &Path) -> (String, String) {
    let txt = run_checked(
        Command::new("/usr/bin/otool").args(["-l", &bin.display().to_string()]),
        "otool -l",
    );
    let lines: Vec<&str> = txt.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("cmd LC_BUILD_VERSION") {
            let mut minos = String::new();
            let mut sdk = String::new();
            for next in lines.iter().skip(i + 1).take(6) {
                let t = next.trim();
                if let Some(rest) = t.strip_prefix("minos ") {
                    minos = rest.trim().to_string();
                } else if let Some(rest) = t.strip_prefix("sdk ") {
                    sdk = rest.trim().to_string();
                }
            }
            return (minos, sdk);
        }
    }
    panic!("no LC_BUILD_VERSION found in {}", bin.display());
}

fn extract_rpaths(bin: &Path) -> Vec<String> {
    let txt = run_checked(
        Command::new("/usr/bin/otool").args(["-l", &bin.display().to_string()]),
        "otool -l",
    );
    let lines: Vec<&str> = txt.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("cmd LC_RPATH") {
            for next in lines.iter().skip(i + 1).take(4) {
                if let Some(rest) = next.trim().strip_prefix("path ")
                    && let Some((p, _)) = rest.split_once(" (offset")
                {
                    let p = p.trim();
                    // Normalize away Xcode's host-specific DerivedData PackageFrameworks rpath.
                    if !p.contains("/Build/Products/") {
                        out.push(p.to_string());
                    }
                }
            }
        }
    }
    out
}

fn extract_dylib_loads(bin: &Path) -> BTreeSet<String> {
    let txt = run_checked(
        Command::new("/usr/bin/otool").args(["-L", &bin.display().to_string()]),
        "otool -L",
    );
    txt.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

fn read_plist_dict(path: &Path) -> Dictionary {
    plist::from_file::<_, plist::Value>(path)
        .unwrap_or_else(|e| panic!("read plist {}: {e}", path.display()))
        .into_dictionary()
        .unwrap_or_else(|| panic!("plist {} root is not a dictionary", path.display()))
}

fn create_xcframework_info_plist(
    xcf_dir: &Path,
    slice_id: &str,
    lib_path: &str,
    headers_path: Option<&str>,
) {
    let hdr_xml = headers_path
        .map(|h| format!("\n      <key>HeadersPath</key><string>{h}</string>"))
        .unwrap_or_default();
    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key>
  <array>
    <dict>
      <key>LibraryIdentifier</key><string>{slice_id}</string>
      <key>LibraryPath</key><string>{lib_path}</string>{hdr_xml}
      <key>SupportedArchitectures</key><array><string>arm64</string></array>
      <key>SupportedPlatform</key><string>ios</string>
      <key>SupportedPlatformVariant</key><string>simulator</string>
    </dict>
  </array>
  <key>CFBundlePackageType</key><string>XFWK</string>
  <key>XCFrameworkFormatVersion</key><string>1.0</string>
</dict></plist>"#
    );
    fs::write(xcf_dir.join("Info.plist"), plist_xml).unwrap();
}

fn build_static_framework_xcframework(
    dst_root: &Path,
    name: &str,
    info_plist_min_os: &str,
    include_supported_platforms: bool,
    sdk: &str,
) -> PathBuf {
    let xcf = dst_root.join(format!("{name}.xcframework"));
    let slice_id = "ios-arm64-simulator";
    let fw_dir = xcf.join(slice_id).join(format!("{name}.framework"));
    fs::create_dir_all(&fw_dir).unwrap();
    let tmp_c = dst_root.join(format!("{name}_src.c"));
    let tmp_o = dst_root.join(format!("{name}_src.o"));
    fs::write(&tmp_c, format!("int {name}_val(void) {{ return 1; }}\n")).unwrap();
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "clang",
            "-isysroot",
            sdk,
            "-target",
            "arm64-apple-ios16.0-simulator",
            "-c",
            &tmp_c.display().to_string(),
            "-o",
            &tmp_o.display().to_string(),
        ]),
        &format!("clang static xcf {name}"),
    );
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "libtool",
            "-static",
            "-o",
            &fw_dir.join(name).display().to_string(),
            &tmp_o.display().to_string(),
        ]),
        &format!("libtool static xcf {name}"),
    );
    let _ = fs::remove_file(&tmp_c);
    let _ = fs::remove_file(&tmp_o);
    let plat_xml = if include_supported_platforms {
        "\n  <key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>"
    } else {
        ""
    };
    fs::write(
        fw_dir.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>{name}</string>
  <key>CFBundleIdentifier</key><string>io.xcloom.xcf.{name}</string>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>{plat_xml}
  <key>MinimumOSVersion</key><string>{info_plist_min_os}</string>
</dict></plist>"#
        ),
    )
    .unwrap();
    create_xcframework_info_plist(&xcf, slice_id, &format!("{name}.framework"), None);
    xcf
}

fn build_dynamic_framework_xcf_with_nested_res_bundle(
    dst_root: &Path,
    name: &str,
    nested_bundle_name: &str,
    sdk: &str,
) -> PathBuf {
    let xcf = dst_root.join(format!("{name}.xcframework"));
    let slice_id = "ios-arm64-simulator";
    let fw_dir = xcf.join(slice_id).join(format!("{name}.framework"));
    let nested_bundle = fw_dir.join(format!("{nested_bundle_name}.bundle"));
    fs::create_dir_all(&nested_bundle).unwrap();
    let tmp_c = dst_root.join(format!("{name}_dyn.c"));
    fs::write(
        &tmp_c,
        format!("int {name}_dyn_val(void) {{ return 7; }}\n"),
    )
    .unwrap();
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "clang",
            "-isysroot",
            sdk,
            "-dynamiclib",
            "-target",
            "arm64-apple-ios16.0-simulator",
            "-install_name",
            &format!("@rpath/{name}.framework/{name}"),
            "-o",
            &fw_dir.join(name).display().to_string(),
            &tmp_c.display().to_string(),
        ]),
        &format!("clang dynamic xcf {name}"),
    );
    let _ = fs::remove_file(&tmp_c);
    fs::write(
        fw_dir.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>{name}</string>
  <key>CFBundleIdentifier</key><string>io.xcloom.xcf.{name}</string>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>MinimumOSVersion</key><string>16.0</string>
</dict></plist>"#
        ),
    )
    .unwrap();
    // Prebuilt resource-only .bundle inside the dynamic .framework (e.g. RCTI18nStrings.bundle).
    fs::write(
        nested_bundle.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.xcloom.xcf.{nested_bundle_name}</string>
  <key>CFBundleName</key><string>{nested_bundle_name}</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>"#
        ),
    )
    .unwrap();
    fs::write(nested_bundle.join("en.strings"), "\"hello\" = \"Hello\";\n").unwrap();
    create_xcframework_info_plist(&xcf, slice_id, &format!("{name}.framework"), None);
    xcf
}

fn write_shared_scheme(xcodeproj: &Path, scheme: &str, target_id: &str, product_name: &str) {
    let dir = xcodeproj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&dir).unwrap();
    let proj_name = xcodeproj.file_name().unwrap().to_str().unwrap();
    fs::write(
        dir.join(format!("{scheme}.xcscheme")),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2720" version = "1.7">
  <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
    <BuildActionEntries>
      <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
        <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{target_id}" BuildableName = "{product_name}" BlueprintName = "{scheme}" ReferencedContainer = "container:{proj_name}"></BuildableReference>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
</Scheme>"#
        ),
    )
    .unwrap();
}

#[test]
fn oracle_codeless_static_xcf_stub_minos_and_nested_bundle_signing_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let vendor = repo.join("Vendor");
    let app_src = repo.join("StubHostApp");
    let pkg_dir = repo.join("Packages/TopResPkg");
    fs::create_dir_all(&vendor).unwrap();
    fs::create_dir_all(&app_src).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/TopResLib/Resources")).unwrap();

    let sdk = iphonesimulator_sdk_path();
    build_static_framework_xcframework(&vendor, "SentryStub", "100.0", true, &sdk);
    build_static_framework_xcframework(&vendor, "ReactStub", "15.0", true, &sdk);
    build_static_framework_xcframework(&vendor, "BrazeStub", "12.0", true, &sdk);
    build_static_framework_xcframework(&vendor, "NoPlatStub", "100.0", false, &sdk);
    build_dynamic_framework_xcf_with_nested_res_bundle(
        &vendor,
        "GutenbergStub",
        "RCTI18nStrings",
        &sdk,
    );

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "TopResPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "TopResLib", targets: ["TopResLib"])],
    targets: [.target(name: "TopResLib", resources: [.process("Resources")])]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/TopResLib/TopResLib.swift"),
        "import Foundation\npublic func topResBundle() -> Bundle { Bundle.module }\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/TopResLib/Resources/hello.txt"),
        "hello-top-res\n",
    )
    .unwrap();

    fs::write(
        app_src.join("AppDelegate.swift"),
        r#"import UIKit
import TopResLib

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let b = topResBundle()
}
"#,
    )
    .unwrap();

    let xcodeproj = repo.join("StubHostApp.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(
        xcodeproj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		PRJ = {
			isa = PBXProject;
			buildConfigurationList = CL_PRJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			packageReferences = ( PKG_TOP );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_APP );
		};
		PKG_TOP = { isa = XCLocalSwiftPackageReference; relativePath = Packages/TopResPkg; };
		G_MAIN = {
			isa = PBXGroup;
			children = ( F_APP, XCF_SENTRY, XCF_REACT, XCF_BRAZE, XCF_NOPLAT, XCF_GUTEN, G_PROD );
			sourceTree = "<group>";
		};
		G_PROD = { isa = PBXGroup; children = ( P_APP ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = StubHostApp/AppDelegate.swift; sourceTree = "<group>"; };
		XCF_SENTRY = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/SentryStub.xcframework; sourceTree = "<group>"; };
		XCF_REACT = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/ReactStub.xcframework; sourceTree = "<group>"; };
		XCF_BRAZE = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/BrazeStub.xcframework; sourceTree = "<group>"; };
		XCF_NOPLAT = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/NoPlatStub.xcframework; sourceTree = "<group>"; };
		XCF_GUTEN = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/GutenbergStub.xcframework; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = StubHostApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_TOPRES = { isa = XCSwiftPackageProductDependency; package = PKG_TOP; productName = TopResLib; };

		BF_SRC = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_TOPRES = { isa = PBXBuildFile; productRef = PD_TOPRES; };
		BF_LINK_SENTRY = { isa = PBXBuildFile; fileRef = XCF_SENTRY; };
		BF_LINK_REACT = { isa = PBXBuildFile; fileRef = XCF_REACT; };
		BF_LINK_BRAZE = { isa = PBXBuildFile; fileRef = XCF_BRAZE; };
		BF_LINK_NOPLAT = { isa = PBXBuildFile; fileRef = XCF_NOPLAT; };
		BF_LINK_GUTEN = { isa = PBXBuildFile; fileRef = XCF_GUTEN; };
		BF_EMB_SENTRY = { isa = PBXBuildFile; fileRef = XCF_SENTRY; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_REACT = { isa = PBXBuildFile; fileRef = XCF_REACT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_BRAZE = { isa = PBXBuildFile; fileRef = XCF_BRAZE; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_NOPLAT = { isa = PBXBuildFile; fileRef = XCF_NOPLAT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_GUTEN = { isa = PBXBuildFile; fileRef = XCF_GUTEN; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };

		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_SRC ); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_TOPRES, BF_LINK_SENTRY, BF_LINK_REACT, BF_LINK_BRAZE, BF_LINK_NOPLAT, BF_LINK_GUTEN ); };
		PH_EMB = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_SENTRY, BF_EMB_REACT, BF_EMB_BRAZE, BF_EMB_NOPLAT, BF_EMB_GUTEN ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				ENABLE_DEBUG_DYLIB = NO;
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.stubhost;
				PRODUCT_NAME = StubHostApp;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC, PH_FW, PH_EMB );
			dependencies = ();
			name = StubHostApp;
			packageProductDependencies = ( PD_TOPRES );
			productName = StubHostApp;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();
    write_shared_scheme(&xcodeproj, "StubHostApp", "T_APP", "StubHostApp.app");

    let xb_app = run_xcodebuild_ios_sim(&xcodeproj, "StubHostApp", &td.path().join("xb-dd"));
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "StubHostApp");
    let direct_app = run_direct_ios_sim(&repo, "StubHostApp", td.path(), true, &sim_team);

    // 1. Codeless static XCFramework stub minos parity:
    //    - With CFBundleSupportedPlatforms: `100.0`, `15.0`, `12.0` -> `14.0` (arm64-sim clamp).
    //    - Without CFBundleSupportedPlatforms (`NoPlatStub`): falls back to host `17.0`.
    for (fw_name, expected_minos) in [
        ("SentryStub", "100.0"),
        ("ReactStub", "15.0"),
        ("BrazeStub", "14.0"),
        ("NoPlatStub", "17.0"),
    ] {
        let rel = format!("Frameworks/{fw_name}.framework/{fw_name}");
        let xb_ver = extract_build_version_minos_sdk(&xb_app.join(&rel));
        let direct_ver = extract_build_version_minos_sdk(&direct_app.join(&rel));
        assert_eq!(
            xb_ver.0, expected_minos,
            "real Xcode 27.2 expected minos={expected_minos} for {fw_name}, got {xb_ver:?}"
        );
        assert_eq!(
            direct_ver, xb_ver,
            "{fw_name}: Direct codeless stub LC_BUILD_VERSION must match real Xcode"
        );
    }

    // 2. Real ad-hoc signed Xcode 27.2 (`CODE_SIGN_IDENTITY=-`, `CODE_SIGNING_ALLOWED=YES`) MUST
    //    produce `_CodeSignature/CodeResources` on the outer `.app`, embedded `.framework`s, and
    //    top-level SPM resource `.bundle`, while OMITTING `_CodeSignature` on resource-only
    //    `.bundle`s nested inside a non-promoted `.framework`. Direct Engine MUST match the exact
    //    `_CodeSignature` directory set, pass `diff_ipas` SE, and verify under both Apple
    //    `codesign --verify --deep --strict` and `xcloom_sign::verify_signature_pure`.
    let nested_sig_rel = "Frameworks/GutenbergStub.framework/RCTI18nStrings.bundle/_CodeSignature";
    assert!(
        xb_app.join("_CodeSignature/CodeResources").is_file(),
        "non-vacuity: ad-hoc signed Xcode .app must contain _CodeSignature/CodeResources"
    );
    assert!(
        xb_app
            .join("Frameworks/GutenbergStub.framework/_CodeSignature/CodeResources")
            .is_file(),
        "non-vacuity: ad-hoc signed Xcode embedded .framework must contain _CodeSignature/CodeResources"
    );
    assert!(
        !xb_app.join(nested_sig_rel).exists(),
        "ad-hoc signed Xcode baseline must not sign nested resource bundle inside framework"
    );
    assert!(
        !direct_app.join(nested_sig_rel).exists(),
        "Direct Engine must not write _CodeSignature into nested resource bundle inside framework"
    );
    assert!(
        xb_app
            .join("TopResPkg_TopResLib.bundle/_CodeSignature/CodeResources")
            .is_file(),
        "non-vacuity: ad-hoc signed Xcode must sign top-level SPM resource bundle inside .app"
    );
    assert!(
        direct_app
            .join("TopResPkg_TopResLib.bundle/_CodeSignature/CodeResources")
            .is_file(),
        "top-level SPM resource bundle inside .app must remain signed"
    );
    let xb_sigs = collect_codesign_dirs(&xb_app);
    let direct_sigs = collect_codesign_dirs(&direct_app);
    assert_eq!(
        direct_sigs, xb_sigs,
        "Direct Engine _CodeSignature directory set must match ad-hoc signed Xcode 27.2"
    );
    assert!(
        xcloom_sign::verify_signature_pure(&direct_app)
            .unwrap()
            .valid
    );
    assert!(
        xcloom_sign::verify_signature_pure(&direct_app.join("Frameworks/GutenbergStub.framework"))
            .unwrap()
            .valid
    );
    run_checked(
        Command::new("/usr/bin/codesign").args([
            "--verify",
            "--deep",
            "--strict",
            &direct_app.display().to_string(),
        ]),
        "codesign --verify --deep --strict StubHostApp.app",
    );
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "codeless_static_xcf_stub_minos_and_nested_bundle_signing",
    );
}

#[test]
fn oracle_appex_rpath_infoplist_whitespace_empty_elision_and_fw_spm_bundles_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_dir = repo.join("Packages/SharedResPkg");
    fs::create_dir_all(pkg_dir.join("Sources/SharedRes/Resources")).unwrap();
    fs::create_dir_all(repo.join("SharedFw")).unwrap();
    fs::create_dir_all(repo.join("UnsetRpathExt")).unwrap();
    fs::create_dir_all(repo.join("PureUnsetExt")).unwrap();
    fs::create_dir_all(repo.join("MainApp")).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SharedResPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "SharedRes", targets: ["SharedRes"])],
    targets: [.target(name: "SharedRes", resources: [.process("Resources")])]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/SharedRes/SharedRes.swift"),
        "import Foundation\npublic func sharedResURL() -> URL? { Bundle.module.url(forResource: \"strings\", withExtension: \"txt\") }\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/SharedRes/Resources/strings.txt"),
        "shared-strings\n",
    )
    .unwrap();

    fs::write(
        repo.join("SharedFw/SharedFw.swift"),
        "import Foundation\nimport SharedRes\npublic func fwHasRes() -> Bool { sharedResURL() != nil }\n",
    )
    .unwrap();
    fs::write(
        repo.join("SharedFw/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSPrincipalClass</key><string></string>
</dict></plist>"#,
    )
    .unwrap();

    fs::write(
        repo.join("UnsetRpathExt/ExtMain.swift"),
        "import Foundation\nimport SharedFw\npublic final class ExtPrincipal: NSObject { public func check() -> Bool { fwHasRes() } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("UnsetRpathExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
    <key>NSExtensionPrincipalClass</key><string>$(PRODUCT_MODULE_NAME).ExtPrincipal</string>
  </dict>
</dict></plist>"#,
    )
    .unwrap();

    fs::write(
        repo.join("PureUnsetExt/PureExtMain.swift"),
        "import Foundation\npublic final class PureExtPrincipal: NSObject { public func id() -> Int { 7 } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("PureUnsetExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
    <key>NSExtensionPrincipalClass</key><string>$(PRODUCT_MODULE_NAME).PureExtPrincipal</string>
  </dict>
</dict></plist>"#,
    )
    .unwrap();

    fs::write(
        repo.join("MainApp/AppDelegate.swift"),
        "import UIKit\nimport SharedFw\n@main final class AppDelegate: UIResponder, UIApplicationDelegate { let ok = fwHasRes() }\n",
    )
    .unwrap();
    // Populate all 24 recursively-elided Info.plist keys inside `TestElisionNested` (plus the
    // non-auto-populated subset at top level) so every entry in `INFOPLIST_ELIDE_IF_EMPTY_KEYS` is
    // empirically checked against real Xcode 27.2.
    let top_level_elided_keys = [
        "CFBundleGetInfoString",
        "CFBundleIconFile",
        "CFBundleResourceSpecification",
        "CFBundleSignature",
        "CFBundleTypeIconFile",
        "CFBundleTypeRole",
        "NSDocumentClass",
        "NSHelpFile",
        "NSHumanReadableCopyright",
        "NSMainNibFile",
        "NSPrincipalClass",
        "NSStickerSharingLevel",
        "DTSwiftPlaygroundsBuild",
        "DTSwiftPlaygroundsVersion",
    ];
    let top_elided_xml: String = top_level_elided_keys
        .iter()
        .map(|k| format!("  <key>{k}</key><string></string>\n"))
        .collect();
    let nested_elided_xml: String = INFOPLIST_ELIDE_IF_EMPTY_KEYS
        .iter()
        .map(|k| format!("    <key>{k}</key><string></string>\n"))
        .collect();
    fs::write(
        repo.join("MainApp/Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
{top_elided_xml}  <key>CustomEmptyKey</key><string></string>
  <key>TestElisionNested</key><dict>
{nested_elided_xml}    <key>NestedCustomEmptyKey</key><string></string>
  </dict>
</dict></plist>"#
        ),
    )
    .unwrap();

    let xcodeproj = repo.join("MainApp.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(
        xcodeproj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		PRJ = {
			isa = PBXProject;
			buildConfigurationList = CL_PRJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			packageReferences = ( PKG_RES );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_FW, T_EXT, T_PURE_EXT, T_APP );
		};
		PKG_RES = { isa = XCLocalSwiftPackageReference; relativePath = Packages/SharedResPkg; };
		G_MAIN = {
			isa = PBXGroup;
			children = ( F_FW, F_FW_PL, F_EXT, F_EXT_PL, F_PEXT, F_PEXT_PL, F_APP, F_APP_PL, G_PROD );
			sourceTree = "<group>";
		};
		G_PROD = { isa = PBXGroup; children = ( P_FW, P_EXT, P_PEXT, P_APP ); name = Products; sourceTree = "<group>"; };

		F_FW = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SharedFw/SharedFw.swift; sourceTree = "<group>"; };
		F_FW_PL = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = SharedFw/Info.plist; sourceTree = "<group>"; };
		F_EXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = UnsetRpathExt/ExtMain.swift; sourceTree = "<group>"; };
		F_EXT_PL = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = UnsetRpathExt/Info.plist; sourceTree = "<group>"; };
		F_PEXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = PureUnsetExt/PureExtMain.swift; sourceTree = "<group>"; };
		F_PEXT_PL = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = PureUnsetExt/Info.plist; sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = MainApp/AppDelegate.swift; sourceTree = "<group>"; };
		F_APP_PL = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = MainApp/Info.plist; sourceTree = "<group>"; };

		P_FW = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = SharedFw.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P_EXT = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = UnsetRpathExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		P_PEXT = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = PureUnsetExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = MainApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_FW_RES = { isa = XCSwiftPackageProductDependency; package = PKG_RES; productName = SharedRes; };

		BF_FW_SRC = { isa = PBXBuildFile; fileRef = F_FW; };
		BF_FW_RES = { isa = PBXBuildFile; productRef = PD_FW_RES; };

		BF_EXT_SRC = { isa = PBXBuildFile; fileRef = F_EXT; };
		BF_EXT_FW = { isa = PBXBuildFile; fileRef = P_FW; };

		BF_PEXT_SRC = { isa = PBXBuildFile; fileRef = F_PEXT; };

		BF_APP_SRC = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_APP_FW = { isa = PBXBuildFile; fileRef = P_FW; };
		BF_APP_EMB_FW = { isa = PBXBuildFile; fileRef = P_FW; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_APP_EMB_EXT = { isa = PBXBuildFile; fileRef = P_EXT; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy ); }; };
		BF_APP_EMB_PEXT = { isa = PBXBuildFile; fileRef = P_PEXT; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy ); }; };

		DP_FW = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_FW; remoteInfo = SharedFw; };
		DEP_FW = { isa = PBXTargetDependency; target = T_FW; targetProxy = DP_FW; };
		DP_EXT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_EXT; remoteInfo = UnsetRpathExt; };
		DEP_EXT = { isa = PBXTargetDependency; target = T_EXT; targetProxy = DP_EXT; };
		DP_PEXT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_PURE_EXT; remoteInfo = PureUnsetExt; };
		DEP_PEXT = { isa = PBXTargetDependency; target = T_PURE_EXT; targetProxy = DP_PEXT; };

		PH_FW_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_FW_SRC ); };
		PH_FW_LINK = { isa = PBXFrameworksBuildPhase; files = ( BF_FW_RES ); };

		PH_EXT_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_EXT_SRC ); };
		PH_EXT_LINK = { isa = PBXFrameworksBuildPhase; files = ( BF_EXT_FW ); };

		PH_PEXT_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_PEXT_SRC ); };

		PH_APP_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP_SRC ); };
		PH_APP_LINK = { isa = PBXFrameworksBuildPhase; files = ( BF_APP_FW ); };
		PH_APP_EMB_FW = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_APP_EMB_FW ); name = "Embed Frameworks"; };
		PH_APP_EMB_EXT = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 13; files = ( BF_APP_EMB_EXT, BF_APP_EMB_PEXT ); name = "Embed App Extensions"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 26.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				ENABLE_DEBUG_DYLIB = NO;
			};
		};
		CL_FW = { isa = XCConfigurationList; buildConfigurations = ( CFG_FW ); defaultConfigurationName = Debug; };
		CFG_FW = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				INFOPLIST_FILE = SharedFw/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.sharedfw;
				PRODUCT_NAME = SharedFw;
				DEFINES_MODULE = YES;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				SKIP_INSTALL = YES;
			};
		};
		CL_EXT = { isa = XCConfigurationList; buildConfigurations = ( CFG_EXT ); defaultConfigurationName = Debug; };
		CFG_EXT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				INFOPLIST_FILE = UnsetRpathExt/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.mainapp.unsetrpathext;
				PRODUCT_NAME = UnsetRpathExt;
				SKIP_INSTALL = YES;
				APPLICATION_EXTENSION_API_ONLY = YES;
			};
		};
		CL_PEXT = { isa = XCConfigurationList; buildConfigurations = ( CFG_PEXT ); defaultConfigurationName = Debug; };
		CFG_PEXT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				INFOPLIST_FILE = PureUnsetExt/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.mainapp.pureunsetext;
				PRODUCT_NAME = PureUnsetExt;
				SKIP_INSTALL = YES;
				APPLICATION_EXTENSION_API_ONLY = YES;
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_FILE = MainApp/Info.plist;
				INFOPLIST_KEY_NSPhotoLibraryAddUsageDescription = "Save posters and Anime Sharing Cards into Photos. ";
				INFOPLIST_KEY_NSCameraUsageDescription = "";
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.mainapp;
				PRODUCT_NAME = MainApp;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_FW = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_FW;
			buildPhases = ( PH_FW_SRC, PH_FW_LINK );
			dependencies = ();
			name = SharedFw;
			packageProductDependencies = ( PD_FW_RES );
			productName = SharedFw;
			productReference = P_FW;
			productType = "com.apple.product-type.framework";
		};
		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_EXT;
			buildPhases = ( PH_EXT_SRC, PH_EXT_LINK );
			dependencies = ( DEP_FW );
			name = UnsetRpathExt;
			productName = UnsetRpathExt;
			productReference = P_EXT;
			productType = "com.apple.product-type.app-extension";
		};
		T_PURE_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_PEXT;
			buildPhases = ( PH_PEXT_SRC );
			dependencies = ();
			name = PureUnsetExt;
			productName = PureUnsetExt;
			productReference = P_PEXT;
			productType = "com.apple.product-type.app-extension";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_APP_SRC, PH_APP_LINK, PH_APP_EMB_FW, PH_APP_EMB_EXT );
			dependencies = ( DEP_FW, DEP_EXT, DEP_PEXT );
			name = MainApp;
			productName = MainApp;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();
    write_shared_scheme(&xcodeproj, "MainApp", "T_APP", "MainApp.app");

    let xb_app = run_xcodebuild_ios_sim(&xcodeproj, "MainApp", &td.path().join("xb-dd"));
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "MainApp");
    let direct_app = run_direct_ios_sim(&repo, "MainApp", td.path(), true, &sim_team);

    // 1. `.appex` with unset `LD_RUNPATH_SEARCH_PATHS`:
    //    - `PureUnsetExt` (no SPM deps, direct or transitive, like anishelf): `LC_RPATH = []`.
    //    - `UnsetRpathExt` (depends on SharedFw -> SharedResPkg, like wikipedia-ios): `LC_RPATH = ["@loader_path"]`.
    //    Neither receives fabricated `@executable_path/Frameworks` or `@executable_path/../../Frameworks`!
    let pure_ext_rel = "PlugIns/PureUnsetExt.appex/PureUnsetExt";
    let xb_pure_rpaths = extract_rpaths(&xb_app.join(pure_ext_rel));
    let direct_pure_rpaths = extract_rpaths(&direct_app.join(pure_ext_rel));
    assert!(
        xb_pure_rpaths.is_empty(),
        "real Xcode 27.2 expected empty LC_RPATH for PureUnsetExt, got {xb_pure_rpaths:?}"
    );
    assert_eq!(
        direct_pure_rpaths, xb_pure_rpaths,
        "Direct Engine pure .appex LC_RPATH must match real Xcode"
    );

    let ext_rel = "PlugIns/UnsetRpathExt.appex/UnsetRpathExt";
    let xb_ext_rpaths = extract_rpaths(&xb_app.join(ext_rel));
    let direct_ext_rpaths = extract_rpaths(&direct_app.join(ext_rel));
    assert_eq!(
        xb_ext_rpaths,
        vec!["@loader_path"],
        "real Xcode 27.2 expected [@loader_path] for transitive-SPM UnsetRpathExt, got {xb_ext_rpaths:?}"
    );
    assert_eq!(
        direct_ext_rpaths, xb_ext_rpaths,
        "Direct Engine transitive-SPM .appex LC_RPATH must match real Xcode"
    );

    // 2. `INFOPLIST_KEY_NSPhotoLibraryAddUsageDescription` trailing space preserved verbatim.
    let xb_info = read_plist_dict(&xb_app.join("Info.plist"));
    let direct_info = read_plist_dict(&direct_app.join("Info.plist"));
    let expected_desc = "Save posters and Anime Sharing Cards into Photos. ";
    assert_eq!(
        xb_info
            .get("NSPhotoLibraryAddUsageDescription")
            .and_then(|v| v.as_string()),
        Some(expected_desc)
    );
    assert_eq!(
        direct_info
            .get("NSPhotoLibraryAddUsageDescription")
            .and_then(|v| v.as_string()),
        Some(expected_desc),
        "Direct Engine must preserve trailing whitespace on INFOPLIST_KEY_*"
    );
    assert_eq!(
        xb_info
            .get("NSCameraUsageDescription")
            .and_then(|v| v.as_string()),
        Some("")
    );
    assert_eq!(
        direct_info
            .get("NSCameraUsageDescription")
            .and_then(|v| v.as_string()),
        Some(""),
        "Direct Engine must emit explicitly empty non-elided INFOPLIST_KEY_* values (matching Xcode)"
    );

    // 3. Every one of Xcode 27.2's 24 elided Info.plist keys (`INFOPLIST_ELIDE_IF_EMPTY_KEYS`) is
    //    elided recursively when empty, while non-listed empty keys survive.
    assert_eq!(INFOPLIST_ELIDE_IF_EMPTY_KEYS.len(), 24);
    for key in top_level_elided_keys {
        assert!(
            !xb_info.contains_key(key),
            "Xcode baseline should elide top-level empty {key}"
        );
        assert!(
            !direct_info.contains_key(key),
            "Direct Engine must elide top-level empty {key}"
        );
    }
    let xb_nested = xb_info
        .get("TestElisionNested")
        .and_then(|v| v.as_dictionary())
        .expect("Xcode Info.plist missing TestElisionNested");
    let direct_nested = direct_info
        .get("TestElisionNested")
        .and_then(|v| v.as_dictionary())
        .expect("Direct Info.plist missing TestElisionNested");
    for &key in INFOPLIST_ELIDE_IF_EMPTY_KEYS {
        assert!(
            !xb_nested.contains_key(key),
            "Xcode baseline should recursively elide empty {key} inside TestElisionNested"
        );
        assert!(
            !direct_nested.contains_key(key),
            "Direct Engine must recursively elide empty {key} inside TestElisionNested"
        );
    }
    assert_eq!(
        xb_nested
            .get("NestedCustomEmptyKey")
            .and_then(|v| v.as_string()),
        Some("")
    );
    assert_eq!(
        direct_nested
            .get("NestedCustomEmptyKey")
            .and_then(|v| v.as_string()),
        Some(""),
        "non-listed nested empty Info.plist key must survive"
    );
    assert_eq!(
        xb_info.get("CustomEmptyKey").and_then(|v| v.as_string()),
        Some("")
    );
    assert_eq!(
        direct_info
            .get("CustomEmptyKey")
            .and_then(|v| v.as_string()),
        Some(""),
        "non-listed empty Info.plist key must survive"
    );
    let xb_fw_info = read_plist_dict(&xb_app.join("Frameworks/SharedFw.framework/Info.plist"));
    let direct_fw_info =
        read_plist_dict(&direct_app.join("Frameworks/SharedFw.framework/Info.plist"));
    assert!(!xb_fw_info.contains_key("NSPrincipalClass"));
    assert!(!direct_fw_info.contains_key("NSPrincipalClass"));

    // 4. Native `.framework` must NOT embed SPM resource `.bundle`; host `.app` AND `.appex`
    //    depending on that framework MUST both embed it (matching Xcode 27.2).
    let bundle_name = "SharedResPkg_SharedRes.bundle";
    let fw_bundle_rel = format!("Frameworks/SharedFw.framework/{bundle_name}");
    let appex_bundle_rel = format!("PlugIns/UnsetRpathExt.appex/{bundle_name}");
    assert!(!xb_app.join(&fw_bundle_rel).exists());
    assert!(
        !direct_app.join(&fw_bundle_rel).exists(),
        "Direct Engine must not embed SPM resource bundle inside native .framework"
    );
    assert!(xb_app.join(bundle_name).is_dir());
    assert!(
        direct_app.join(bundle_name).is_dir(),
        "Direct Engine must embed transitive SPM resource bundle in host .app"
    );
    assert!(xb_app.join(&appex_bundle_rel).is_dir());
    assert!(
        direct_app.join(&appex_bundle_rel).is_dir(),
        "Direct Engine must embed transitive SPM resource bundle in .appex depending on native .framework"
    );

    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "appex_rpath_infoplist_whitespace_empty_elision_and_fw_spm_bundles",
    );
}

#[test]
fn oracle_spm_transitive_dynamic_fw_and_single_static_xcf_libcxx_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let ff_pkg = repo.join("Packages/FeedFinderPkg");
    let acct_pkg = repo.join("Packages/AccountPkg");
    let sod_pkg = repo.join("Packages/SodiumPkg");
    let app_src = repo.join("ChainApp");
    fs::create_dir_all(ff_pkg.join("Sources/FeedFinder")).unwrap();
    fs::create_dir_all(acct_pkg.join("Sources/Account")).unwrap();
    fs::create_dir_all(sod_pkg.join("Sources/SodiumWrap")).unwrap();
    fs::create_dir_all(&app_src).unwrap();

    // 1. Cross-package dynamic SPM chain: Account (dynamic) -> FeedFinder (dynamic).
    fs::write(
        ff_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "FeedFinderPkg",
    platforms: [.iOS(.v15)],
    products: [.library(name: "FeedFinder", type: .dynamic, targets: ["FeedFinder"])],
    targets: [.target(name: "FeedFinder")]
)
"#,
    )
    .unwrap();
    fs::write(
        ff_pkg.join("Sources/FeedFinder/FeedFinder.swift"),
        "public func findFeedURL() -> String { \"https://example.com/feed.xml\" }\n",
    )
    .unwrap();

    fs::write(
        acct_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "AccountPkg",
    platforms: [.iOS(.v15)],
    products: [.library(name: "Account", type: .dynamic, targets: ["Account"])],
    dependencies: [.package(path: "../FeedFinderPkg")],
    targets: [.target(name: "Account", dependencies: [.product(name: "FeedFinder", package: "FeedFinderPkg")])]
)
"#,
    )
    .unwrap();
    fs::write(
        acct_pkg.join("Sources/Account/Account.swift"),
        "import FeedFinder\npublic func accountSummary() -> String { findFeedURL() }\n",
    )
    .unwrap();

    // 2. Single static `.xcframework` (`ClibDemo.xcframework`) wrapped by Swift target
    //    `SodiumWrap` compiled with `minos 15.0` (so it emits Swift 5.6 concurrency back-deploy
    //    `__swift_FORCE_LOAD_$_swiftCompatibility56`, pulling `/usr/lib/libc++.1.dylib`), while
    //    `ChainApp` (iOS 18.6) calls ONLY the C function `demo_magic()` directly.
    let sdk = iphonesimulator_sdk_path();
    let clib_xcf = sod_pkg.join("ClibDemo.xcframework");
    let slice_id = "ios-arm64-simulator";
    let slice_dir = clib_xcf.join(slice_id);
    let hdr_dir = slice_dir.join("Headers");
    fs::create_dir_all(&hdr_dir).unwrap();
    fs::write(hdr_dir.join("demo.h"), "int demo_magic(void);\n").unwrap();
    fs::write(
        hdr_dir.join("module.modulemap"),
        "module ClibDemo {\n  header \"demo.h\"\n  export *\n}\n",
    )
    .unwrap();
    let tmp_c = td.path().join("demo.c");
    let tmp_o = td.path().join("demo.o");
    fs::write(&tmp_c, "int demo_magic(void) { return 42; }\n").unwrap();
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "clang",
            "-isysroot",
            &sdk,
            "-target",
            "arm64-apple-ios15.0-simulator",
            "-c",
            &tmp_c.display().to_string(),
            "-o",
            &tmp_o.display().to_string(),
        ]),
        "clang ClibDemo",
    );
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "libtool",
            "-static",
            "-o",
            &slice_dir.join("libdemo.a").display().to_string(),
            &tmp_o.display().to_string(),
        ]),
        "libtool libdemo.a",
    );
    create_xcframework_info_plist(&clib_xcf, slice_id, "libdemo.a", Some("Headers"));

    fs::write(
        sod_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SodiumPkg",
    platforms: [.iOS(.v15)],
    products: [.library(name: "SodiumWrap", targets: ["SodiumWrap"])],
    targets: [
        .binaryTarget(name: "ClibDemo", path: "ClibDemo.xcframework"),
        .target(name: "SodiumWrap", dependencies: ["ClibDemo"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        sod_pkg.join("Sources/SodiumWrap/SodiumWrap.swift"),
        "import ClibDemo\npublic struct SodiumBox { public static func value() -> Int32 { demo_magic() } }\n",
    )
    .unwrap();

    // App declares ONLY `Account` and `SodiumWrap` (NOT `FeedFinder`), and calls only
    // `accountSummary()` + C `demo_magic()` (never referencing Swift `SodiumBox`).
    fs::write(
        app_src.join("AppDelegate.swift"),
        r#"import UIKit
import Account
import ClibDemo

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let summary = accountSummary()
    let magic = demo_magic()
}
"#,
    )
    .unwrap();

    let xcodeproj = repo.join("ChainApp.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(
        xcodeproj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		PRJ = {
			isa = PBXProject;
			buildConfigurationList = CL_PRJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			packageReferences = ( PKG_ACCT, PKG_SOD );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_APP );
		};
		PKG_ACCT = { isa = XCLocalSwiftPackageReference; relativePath = Packages/AccountPkg; };
		PKG_SOD = { isa = XCLocalSwiftPackageReference; relativePath = Packages/SodiumPkg; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ChainApp/AppDelegate.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = ChainApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_ACCT = { isa = XCSwiftPackageProductDependency; package = PKG_ACCT; productName = Account; };
		PD_SOD = { isa = XCSwiftPackageProductDependency; package = PKG_SOD; productName = SodiumWrap; };

		BF_SRC = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_ACCT = { isa = PBXBuildFile; productRef = PD_ACCT; };
		BF_SOD = { isa = PBXBuildFile; productRef = PD_SOD; };
		BF_EMB_ACCT = { isa = PBXBuildFile; productRef = PD_ACCT; settings = { ATTRIBUTES = ( CodeSignOnCopy ); }; };

		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_SRC ); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_ACCT, BF_SOD ); };
		PH_EMB = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_ACCT ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 18.6;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				ENABLE_DEBUG_DYLIB = NO;
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.chainapp;
				PRODUCT_NAME = ChainApp;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC, PH_FW, PH_EMB );
			dependencies = ();
			name = ChainApp;
			packageProductDependencies = ( PD_ACCT, PD_SOD );
			productName = ChainApp;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();
    write_shared_scheme(&xcodeproj, "ChainApp", "T_APP", "ChainApp.app");

    let xb_app = run_xcodebuild_ios_sim(&xcodeproj, "ChainApp", &td.path().join("xb-dd"));
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "ChainApp");
    let direct_app = run_direct_ios_sim(&repo, "ChainApp", td.path(), true, &sim_team);

    // 1. Both Account.framework and transitive FeedFinder.framework must be embedded in Frameworks/.
    for fw in ["Account.framework", "FeedFinder.framework"] {
        assert!(
            xb_app.join("Frameworks").join(fw).is_dir(),
            "Xcode baseline missing Frameworks/{fw}"
        );
        assert!(
            direct_app.join("Frameworks").join(fw).is_dir(),
            "Direct Engine missing Frameworks/{fw}"
        );
    }

    // 2. App LC_LOAD_DYLIB: Account YES, transitive FeedFinder NO, `/usr/lib/libc++.1.dylib` YES.
    let xb_loads = extract_dylib_loads(&xb_app.join("ChainApp"));
    let direct_loads = extract_dylib_loads(&direct_app.join("ChainApp"));

    assert!(xb_loads.contains("@rpath/Account.framework/Account"));
    assert!(direct_loads.contains("@rpath/Account.framework/Account"));

    assert!(
        !xb_loads.contains("@rpath/FeedFinder.framework/FeedFinder"),
        "Xcode baseline should not link transitive dynamic FeedFinder directly: {xb_loads:?}"
    );
    assert!(
        !direct_loads.contains("@rpath/FeedFinder.framework/FeedFinder"),
        "Direct Engine must not link transitive dynamic FeedFinder directly: {direct_loads:?}"
    );

    assert!(
        xb_loads.contains("/usr/lib/libc++.1.dylib"),
        "Xcode baseline expected /usr/lib/libc++.1.dylib via SodiumWrap (minos 15.0): {xb_loads:?}"
    );
    assert!(
        direct_loads.contains("/usr/lib/libc++.1.dylib"),
        "Direct Engine must force-load single static-xcf SwiftPM archive to match Xcode /usr/lib/libc++.1.dylib: {direct_loads:?}"
    );
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "spm_transitive_dynamic_fw_and_single_static_xcf_libcxx",
    );
}

#[test]
fn oracle_two_static_xcf_wrappers_preserve_objc_categories_and_libcxx_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg_a = repo.join("Packages/WrapAPkg");
    let pkg_b = repo.join("Packages/WrapBPkg");
    let app_src = repo.join("DualXcfApp");
    fs::create_dir_all(pkg_a.join("Sources/WrapA")).unwrap();
    fs::create_dir_all(pkg_b.join("Sources/WrapB")).unwrap();
    fs::create_dir_all(&app_src).unwrap();

    let sdk = iphonesimulator_sdk_path();
    let make_static_xcf = |pkg_dir: &Path, name: &str, c_code: &str, h_code: &str| {
        let xcf = pkg_dir.join(format!("{name}.xcframework"));
        let slice_id = "ios-arm64-simulator";
        let slice_dir = xcf.join(slice_id);
        let hdr_dir = slice_dir.join("Headers").join(name);
        fs::create_dir_all(&hdr_dir).unwrap();
        fs::write(hdr_dir.join(format!("{name}.h")), h_code).unwrap();
        fs::write(
            hdr_dir.join("module.modulemap"),
            format!("module {name} {{\n  header \"{name}.h\"\n  export *\n}}\n"),
        )
        .unwrap();
        let tmp_c = td.path().join(format!("{name}.c"));
        let tmp_o = td.path().join(format!("{name}.o"));
        fs::write(&tmp_c, c_code).unwrap();
        run_checked(
            Command::new("/usr/bin/xcrun").args([
                "clang",
                "-isysroot",
                &sdk,
                "-target",
                "arm64-apple-ios15.0-simulator",
                "-c",
                &tmp_c.display().to_string(),
                "-o",
                &tmp_o.display().to_string(),
            ]),
            &format!("clang {name}"),
        );
        run_checked(
            Command::new("/usr/bin/xcrun").args([
                "libtool",
                "-static",
                "-o",
                &slice_dir.join(format!("lib{name}.a")).display().to_string(),
                &tmp_o.display().to_string(),
            ]),
            &format!("libtool lib{name}.a"),
        );
        create_xcframework_info_plist(&xcf, slice_id, &format!("lib{name}.a"), Some("Headers"));
    };

    // Two distinct static `.xcframework`s that both define a colliding strong symbol
    // (`dup_runtime_sym`), wrapped by SwiftPM targets compiled at `minos 15.0`. `WrapA` also
    // defines an `@objc` extension on `NSString` that the app never calls directly.
    make_static_xcf(
        &pkg_a,
        "StaticLibA",
        "int dup_runtime_sym(void) { return 10; }\nint lib_a_value(void) { return dup_runtime_sym() + 1; }\n",
        "int lib_a_value(void);\n",
    );
    make_static_xcf(
        &pkg_b,
        "StaticLibB",
        "int dup_runtime_sym(void) { return 20; }\nint lib_b_value(void) { return dup_runtime_sym() + 2; }\n",
        "int lib_b_value(void);\n",
    );

    fs::write(
        pkg_a.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "WrapAPkg",
    platforms: [.iOS(.v15)],
    products: [.library(name: "WrapA", targets: ["WrapA"])],
    targets: [
        .binaryTarget(name: "StaticLibA", path: "StaticLibA.xcframework"),
        .target(name: "WrapA", dependencies: ["StaticLibA"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_a.join("Sources/WrapA/WrapA.swift"),
        r#"import Foundation
import StaticLibA
public func wrapAValue() -> Int32 { lib_a_value() }
@objc public extension NSString {
    @objc func xcloomDualStaticXcfCategoryMarker() -> Int { 99 }
}
"#,
    )
    .unwrap();

    fs::write(
        pkg_b.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "WrapBPkg",
    platforms: [.iOS(.v15)],
    products: [.library(name: "WrapB", targets: ["WrapB"])],
    targets: [
        .binaryTarget(name: "StaticLibB", path: "StaticLibB.xcframework"),
        .target(name: "WrapB", dependencies: ["StaticLibB"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_b.join("Sources/WrapB/WrapB.swift"),
        "import StaticLibB\npublic func wrapBValue() -> Int32 { lib_b_value() }\n",
    )
    .unwrap();

    // App (iOS 18.6) calls only C functions `lib_a_value()` and `lib_b_value()` (never
    // referencing `WrapA` or `WrapB` Swift symbols directly).
    fs::write(
        app_src.join("AppDelegate.swift"),
        r#"import UIKit
import StaticLibA
import StaticLibB

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = lib_a_value() + lib_b_value()
}
"#,
    )
    .unwrap();

    let xcodeproj = repo.join("DualXcfApp.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(
        xcodeproj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		PRJ = {
			isa = PBXProject;
			buildConfigurationList = CL_PRJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			packageReferences = ( PKG_A, PKG_B );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_APP );
		};
		PKG_A = { isa = XCLocalSwiftPackageReference; relativePath = Packages/WrapAPkg; };
		PKG_B = { isa = XCLocalSwiftPackageReference; relativePath = Packages/WrapBPkg; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = DualXcfApp/AppDelegate.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = DualXcfApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_A = { isa = XCSwiftPackageProductDependency; package = PKG_A; productName = WrapA; };
		PD_B = { isa = XCSwiftPackageProductDependency; package = PKG_B; productName = WrapB; };

		BF_SRC = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_A = { isa = PBXBuildFile; productRef = PD_A; };
		BF_B = { isa = PBXBuildFile; productRef = PD_B; };

		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_SRC ); };
		PH_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_A, BF_B ); };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 18.6;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				ENABLE_DEBUG_DYLIB = NO;
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.parity.dualxcf;
				PRODUCT_NAME = DualXcfApp;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC, PH_FW );
			dependencies = ();
			name = DualXcfApp;
			packageProductDependencies = ( PD_A, PD_B );
			productName = DualXcfApp;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#,
    )
    .unwrap();
    write_shared_scheme(&xcodeproj, "DualXcfApp", "T_APP", "DualXcfApp.app");

    let xb_app = run_xcodebuild_ios_sim(&xcodeproj, "DualXcfApp", &td.path().join("xb-dd"));
    let sim_team = extract_xcode_sim_app_id_team(&xb_app, "DualXcfApp");
    let direct_app = run_direct_ios_sim(&repo, "DualXcfApp", td.path(), true, &sim_team);

    // 1. Both Xcode 27.2 and Direct Engine preserve WrapA's `@objc` category even with 2 distinct
    //    static `.xcframework`s linked into the same executable.
    let xb_ov = run_checked(
        Command::new("/usr/bin/otool")
            .args(["-ov", &xb_app.join("DualXcfApp").display().to_string()]),
        "otool -ov xcodebuild DualXcfApp",
    );
    let direct_ov = run_checked(
        Command::new("/usr/bin/otool")
            .args(["-ov", &direct_app.join("DualXcfApp").display().to_string()]),
        "otool -ov direct DualXcfApp",
    );
    assert!(
        xb_ov.contains("xcloomDualStaticXcfCategoryMarker"),
        "Xcode baseline must load WrapA @objc extension when 2 static xcframeworks are linked"
    );
    assert!(
        direct_ov.contains("xcloomDualStaticXcfCategoryMarker"),
        "Direct Engine must load WrapA @objc extension when 2 static xcframeworks are linked"
    );

    // 2. Both Xcode 27.2 and Direct Engine link `/usr/lib/libc++.1.dylib` via minos 15.0 wrappers.
    let xb_loads = extract_dylib_loads(&xb_app.join("DualXcfApp"));
    let direct_loads = extract_dylib_loads(&direct_app.join("DualXcfApp"));
    assert!(xb_loads.contains("/usr/lib/libc++.1.dylib"));
    assert!(
        direct_loads.contains("/usr/lib/libc++.1.dylib"),
        "Direct Engine must link /usr/lib/libc++.1.dylib identically to Xcode with 2 static xcframeworks: {direct_loads:?}"
    );

    // 3. Whole-bundle `diff_ipas` SE parity.
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "two_static_xcf_wrappers_preserve_objc_categories_and_libcxx",
    );
}
