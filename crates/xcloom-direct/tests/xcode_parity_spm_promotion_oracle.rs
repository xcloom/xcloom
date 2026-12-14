//! Real-Xcode 27.2 differential parity oracles for automatic SwiftPM diamond dynamic promotion.
//!
//! Each scenario builds a self-contained `.xcodeproj` + local SwiftPM package fixture using BOTH
//! real `/usr/bin/xcodebuild` (`generic/platform=iOS Simulator`, no simulator boot needed) and
//! XCLoom Direct Engine, then asserts strict parity via `xcloom_pack::diff_ipas`,
//! `codesign --verify --deep --strict`, `otool`, and `nm -gU` symbol uniqueness:
//!
//! 1. `oracle_basic_auto_diamond_and_singleton_uniqueness`:
//!    `App` + `Kit.framework` -> automatic Swift+ObjC `Core` promotes `Core_*_PackageProduct.framework`,
//!    matches Xcode's exact hashed framework name without recomputing it in the test, passes `diff_ipas`
//!    and `codesign --verify --deep --strict`, and defines `_OBJC_CLASS_$_ObjCCoreSingleton` in exactly 1 binary.
//! 2. `oracle_transitive_chain_bookplayer_shape`:
//!    `App` + `Kit.framework` -> automatic `AutoMid` (hyphenated package `auto-mid-pkg`) -> automatic
//!    `AutoLeaf` promotes BOTH frameworks, links `AutoMid_* -> AutoLeaf_*`, omits transitive
//!    `AutoLeaf_*` from `App`'s direct `LC_LOAD_DYLIB`, preserves hyphens in `CFBundleIdentifier`,
//!    and passes `diff_ipas` + `codesign`.
//! 3. `oracle_explicit_static_diamond_fails_closed`:
//!    `App` + `Kit.framework` -> explicit `type: .static` `ExplicitStatic` fails real `xcodebuild`
//!    with exit code 65 AND fails closed in both Direct preflight and Direct build (no promotion).
//! 4. `oracle_app_and_appex_separate_processes_no_promotion`:
//!    `App` + `ShareExt.appex` both link automatic `Core` (separate OS processes, no shared dynamic
//!    framework) -> zero promotion in both Xcode and Direct Engine, static linkage in both images,
//!    passes `diff_ipas` + `codesign`.
//! 5. `oracle_app_kit_appex_signal_shape_host_only_embed`:
//!    Release build of `App` + `ServiceKit.framework` + `ShareExt.appex` all linking pure-ObjC
//!    automatic `ObjCLog` (`MyDDLog`) -> embedded ONLY in `App.app/Frameworks/` (`ShareExt.appex/Frameworks/`
//!    empty, resolved via `@executable_path/../../Frameworks`), `_OBJC_CLASS_$_MyDDLog` defined in
//!    exactly 1 binary, pure-ObjC Release `LC_RPATH = []`, passes `diff_ipas` + `codesign`.
//! 6. `oracle_promoted_resources_and_c_target`:
//!    `App` + `Kit.framework` -> automatic `CoreRes` with `.process("Resources")` + C target `CHelper`
//!    -> stages `CorePkg_CoreRes.bundle` inside BOTH `CoreRes_*_PackageProduct.framework/` and `App.app/`,
//!    defines `_c_helper_value` in exactly 1 binary, passes `diff_ipas` + `codesign`.
//! 7. `oracle_shared_internal_module_promotion`:
//!    Single package `MultiPkg` with `ProdA(ModA -> SharedMod)` and `ProdB(ModB -> SharedMod)`;
//!    `App -> ProdA`, `Kit.framework -> ProdB` -> promotes `SharedMod.framework` (no `_PackageProduct`
//!    hash suffix), keeps `ModA`/`ModB` static, defines `SharedMod` symbols in 1 binary, passes
//!    `diff_ipas` + `codesign`.
//! 8. `oracle_explicit_dynamic_product_with_resources_no_fw_bundle_embed`:
//!    `App` links explicit `type: .dynamic` `ActivityLog` with `.process("Resources")` -> resource
//!    `.bundle` is staged at `App.app/ActivityLog_ActivityLog.bundle` ONLY and NOT inside
//!    `Frameworks/ActivityLog.framework/`, passes `diff_ipas` + `codesign`.
//! 9. `oracle_binary_target_xcframework_product_not_promoted`:
//!    `App` + `Kit.framework` link `.automatic` `.binaryTarget` wrapper `BinCodec` (`BinCodec.xcframework`)
//!    alongside `.automatic` source product `Core` -> `BinCodec.framework` embedded directly (NOT
//!    `BinCodec_*_PackageProduct.framework`), `Core_*_PackageProduct.framework` promoted, passes
//!    `diff_ipas` + `codesign`.
//! 10. `oracle_hakit_product_collapses_to_module_framework`:
//!     `HAKit` package with `HAKit` + `HAKit+PromiseKit` (target `HAKit+PromiseKit -> HAKit`);
//!     `App=[HAKit]`, `Kit1=[HAKit]`, `Kit2=[HAKit+PromiseKit]` -> promotes ONLY `HAKit.framework`
//!     (collapsing `HAKit_*_PackageProduct.framework`), passes `diff_ipas` + `codesign` + `otool`.
//! 11. `oracle_system_library_autolink_sibling_static_xcframework`:
//!     `ClientPkg` (`FfiClient -> .systemLibrary(NativeFfiSys)` with `link "native_ffi"`) + sibling
//!     `BinDepsPkg` (`.binaryTarget(NativeFfi)` static `libnative_ffi.a` `.xcframework`), both linked
//!     by `App` + `Kit.framework` -> promotes `FfiClient_*_PackageProduct.framework` resolving
//!     `-lnative_ffi` with `_native_ffi_compute` defined inside it, passes `diff_ipas` + `codesign`.
//! 12. `oracle_transitive_promoted_module_autolink_through_native_framework`:
//!     `Kit1` links `HAKit`, `Kit3` links ONLY `Kit1` (`packageProductDependencies = ()`) yet
//!     directly writes `import HAKit`, and `App` embeds `Kit1` + `Kit3` and links `HAKit+PromiseKit`
//!     (no direct `HAKit` product dep on `Kit3` or `App`; `HAKit+PromiseKit` stays static while
//!     `HAKit` promotes to `HAKit.framework`). `swiftc` imports `HAKit` as a framework module into
//!     `Kit3` and `App` emitting `LC_LINKER_OPTION: -framework HAKit`, `clang` resolves `-framework
//!     HAKit` via `-F PackageFrameworks`, and `otool -L` (on both `Kit3` and `App`), `nm -gU`,
//!     `Frameworks/` sets, `codesign`, and whole-bundle `diff_ipas` match Xcode 27.2.
//! 13. `oracle_promoted_module_and_product_resources_adhoc_signing_parity`:
//!     Real Xcode 27.2 with explicit `CODE_SIGN_IDENTITY=-` vs Direct Engine across all four nested
//!     `.bundle` cases in one app: promoted product (`ProdWrap_*_PackageProduct.framework` embeds
//!     and independently signs `ResPkg_ProdWrap.bundle`), promoted internal module (`SharedMod.framework`
//!     omits nested `.bundle`; `App.app/ResPkg_SharedMod.bundle` is top-level signed), native
//!     `Kit.framework/KitRes.bundle` (sealed in `Kit.framework`, not independently signed), and
//!     prebuilt third-party `Vendor.framework/VendorRes.bundle` (sealed in `Vendor.framework`, not
//!     independently signed). Asserts exact `_CodeSignature/CodeResources` path set parity,
//!     `codesign --verify --deep --strict`, and whole-bundle `diff_ipas`.
//! 14. `oracle_disable_diamond_problem_diagnostic_allows_explicit_static`:
//!     `App` + `Kit.framework` -> explicit `type: .static` `ExplicitStatic` with
//!     `DISABLE_DIAMOND_PROBLEM_DIAGNOSTIC = YES` succeeds in both Xcode and Direct Engine with
//!     zero promoted frameworks (statically linked into both images), passing `codesign` + `diff_ipas`.
//! 15. `oracle_macos_promoted_diamond_fails_closed`:
//!     macOS `App` + `libHelper.dylib` (and `App` + `Kit.framework`) sharing automatic SwiftPM
//!     product `Core` -> real Xcode emits macOS `Versions/A` promoted framework while Direct
//!     preflight and Direct build fail closed mentioning `Versions/A`.
//! 16. `oracle_ios_plus_watchos_multiplatform_promotion_parity`:
//!     Multi-platform iOS `App` + `IosKit.framework` with embedded watchOS companion `WatchApp.app`
//!     and `WatchKitFw.framework`, both linking automatic `Core` -> promotes `Core_*_PackageProduct.framework`
//!     separately for iOS Simulator (`App.app/Frameworks/`) and watchOS Simulator
//!     (`App.app/Watch/WatchApp.app/Frameworks/`), matching real Xcode via `otool`, `codesign`,
//!     and whole-bundle `diff_ipas`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, preflight_direct_macos_eligibility, DirectAutoPreflight,
    MacosDirectBuildOptions,
};
use xcloom_direct::LinuxProjectKind;
use xcloom_pack::{diff_ipas, ArchiveDiffOptions};

fn run_cmd(cmd: &mut Command, label: &str) -> Output {
    cmd.output()
        .unwrap_or_else(|e| panic!("required oracle tool failed to spawn ({label}): {e}"))
}

fn run_checked(cmd: &mut Command, label: &str) -> String {
    let out = run_cmd(cmd, label);
    assert!(
        out.status.success(),
        "{label} failed (exit {:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn write_shared_scheme(xcodeproj: &Path, scheme: &str, target_id: &str, bundle_name: &str) {
    let scheme_path = xcodeproj
        .join("xcshareddata/xcschemes")
        .join(format!("{scheme}.xcscheme"));
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="1600" version="1.7">
   <BuildAction parallelizeBuildables="YES" buildImplicitDependencies="YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting="YES" buildForRunning="YES" buildForProfiling="YES" buildForArchiving="YES" buildForAnalyzing="YES">
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="{target_id}" BuildableName="{bundle_name}" BlueprintName="{scheme}" ReferencedContainer="container:{}">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>
"#,
        xcodeproj.file_name().unwrap().to_string_lossy(),
    );
    write_file(&scheme_path, &xml);
}

fn run_xcodebuild_sim_app(
    xcodeproj: &Path,
    scheme: &str,
    configuration: &str,
    dd: &Path,
) -> PathBuf {
    run_checked(
        Command::new("/usr/bin/xcodebuild").args([
            "-project",
            &xcodeproj.display().to_string(),
            "-scheme",
            scheme,
            "-configuration",
            configuration,
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
            &dd.display().to_string(),
            "ENABLE_DEBUG_DYLIB=NO",
            "ONLY_ACTIVE_ARCH=YES",
            "ARCHS=arm64",
            "build",
        ]),
        &format!("xcodebuild {scheme} ({configuration})"),
    );
    let app = dd
        .join(format!("Build/Products/{configuration}-iphonesimulator"))
        .join(format!("{scheme}.app"));
    assert!(app.is_dir(), "xcodebuild did not produce {}", app.display());
    app
}

fn run_direct_sim_app(repo: &Path, scheme: &str, configuration: &str, work_root: &Path) -> PathBuf {
    let mut opts = MacosDirectBuildOptions::new(
        repo,
        work_root.join("direct-work"),
        work_root.join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.scheme_or_target = Some(scheme.to_string());
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = configuration.into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts.allow_untrusted_plugins = true;
    let res = build_macos_direct(&opts).unwrap_or_else(|e| {
        panic!("Direct Engine build failed for {scheme} ({configuration}): {e:#}")
    });
    assert!(
        res.app_path.is_dir(),
        "Direct Engine did not produce {}",
        res.app_path.display()
    );
    res.app_path
}

fn assert_codesign_strict(app: &Path) {
    run_checked(
        Command::new("/usr/bin/codesign").args([
            "--verify",
            "--deep",
            "--strict",
            &app.display().to_string(),
        ]),
        &format!("codesign --verify --deep --strict {}", app.display()),
    );
}

fn assert_diff_ipas_se(xb_app: &Path, direct_app: &Path, label: &str) {
    let rep = diff_ipas(xb_app, direct_app, &ArchiveDiffOptions::default())
        .unwrap_or_else(|e| panic!("diff_ipas failed ({label}): {e:#}"));
    assert!(
        rep.structurally_equivalent,
        "{label}: expected 0 diff_ipas structural mismatches between xcodebuild and Direct Engine, got {}:\n{:#?}",
        rep.mismatches.len(),
        rep.mismatches
    );
}

fn list_dir_names(dir: &Path) -> BTreeSet<String> {
    if !dir.is_dir() {
        return BTreeSet::new();
    }
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect()
}

fn otool_id_dylib(bin: &Path) -> String {
    let out = run_checked(
        Command::new("/usr/bin/otool").args(["-D", &bin.display().to_string()]),
        "otool -D",
    );
    out.lines().nth(1).unwrap_or("").trim().to_string()
}

fn otool_dylib_loads(bin: &Path) -> BTreeSet<String> {
    let out = run_checked(
        Command::new("/usr/bin/otool").args(["-L", &bin.display().to_string()]),
        "otool -L",
    );
    out.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

fn otool_rpaths(bin: &Path) -> Vec<String> {
    let out = run_checked(
        Command::new("/usr/bin/otool").args(["-l", &bin.display().to_string()]),
        "otool -l",
    );
    let lines: Vec<&str> = out.lines().collect();
    let mut rpaths = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("cmd LC_RPATH") {
            for next in lines.iter().skip(i + 1).take(4) {
                if let Some(rest) = next.trim().strip_prefix("path ")
                    && let Some((p, _)) = rest.split_once(" (offset")
                {
                    rpaths.push(p.trim().to_string());
                }
            }
        }
    }
    rpaths
}

fn nm_defines_symbol_matching(bin: &Path, needle: &str) -> bool {
    let out = run_checked(
        Command::new("/usr/bin/nm").args(["-gU", &bin.display().to_string()]),
        "nm -gU",
    );
    out.lines().any(|l| l.contains(needle))
}

fn find_single_package_product_fw(frameworks_dir: &Path, prefix: &str) -> String {
    let matches: Vec<String> = list_dir_names(frameworks_dir)
        .into_iter()
        .filter(|n| n.starts_with(prefix) && n.ends_with("_PackageProduct.framework"))
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly 1 '{prefix}*_PackageProduct.framework' in {}, found {:?}",
        frameworks_dir.display(),
        matches
    );
    matches.into_iter().next().unwrap()
}

/// Shared pbxproj builder for `App` + `Kit.framework` + 1–2 local SwiftPM packages.
fn write_app_plus_kit_project(
    repo: &Path,
    project_name: &str,
    pkg_refs: &[(&str, &str)],
    app_prods: &[(&str, &str)],
    kit_prods: &[(&str, &str)],
    configuration: &str,
) -> PathBuf {
    let xcodeproj = repo.join(format!("{project_name}.xcodeproj"));
    fs::create_dir_all(&xcodeproj).unwrap();

    let mut pkg_ref_defs = String::new();
    let mut pkg_ref_ids = Vec::new();
    for (i, (id, rel)) in pkg_refs.iter().enumerate() {
        let pid = format!("PKG_{i}_{id}");
        pkg_ref_defs.push_str(&format!(
            "\t\t{pid} = {{ isa = XCLocalSwiftPackageReference; relativePath = \"{rel}\"; }};\n"
        ));
        pkg_ref_ids.push(pid);
    }

    let mut prod_defs = String::new();
    let mut bf_defs = String::new();
    let mut app_pd_ids = Vec::new();
    let mut app_bf_ids = Vec::new();
    for (i, (pkg_idx_id, pname)) in app_prods.iter().enumerate() {
        let pd = format!("PD_APP_{i}");
        let bf = format!("BF_APP_{i}");
        prod_defs.push_str(&format!(
            "\t\t{pd} = {{ isa = XCSwiftPackageProductDependency; package = {pkg_idx_id}; productName = \"{pname}\"; }};\n"
        ));
        bf_defs.push_str(&format!(
            "\t\t{bf} = {{ isa = PBXBuildFile; productRef = {pd}; }};\n"
        ));
        app_pd_ids.push(pd);
        app_bf_ids.push(bf);
    }

    let mut kit_pd_ids = Vec::new();
    let mut kit_bf_ids = Vec::new();
    for (i, (pkg_idx_id, pname)) in kit_prods.iter().enumerate() {
        let pd = format!("PD_KIT_{i}");
        let bf = format!("BF_KIT_{i}");
        prod_defs.push_str(&format!(
            "\t\t{pd} = {{ isa = XCSwiftPackageProductDependency; package = {pkg_idx_id}; productName = \"{pname}\"; }};\n"
        ));
        bf_defs.push_str(&format!(
            "\t\t{bf} = {{ isa = PBXBuildFile; productRef = {pd}; }};\n"
        ));
        kit_pd_ids.push(pd);
        kit_bf_ids.push(bf);
    }

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		PRJ = {{
			isa = PBXProject;
			buildConfigurationList = CL_PRJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			packageReferences = ( {pkg_refs_list} );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_KIT, T_APP );
		}};
{pkg_ref_defs}		G_MAIN = {{ isa = PBXGroup; children = ( F_APP, F_KIT, G_PROD ); sourceTree = "<group>"; }};
		G_PROD = {{ isa = PBXGroup; children = ( P_APP, P_KIT ); name = Products; sourceTree = "<group>"; }};

		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; }};
		F_KIT = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit/Kit.swift; sourceTree = "<group>"; }};
		P_APP = {{ isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		P_KIT = {{ isa = PBXFileReference; explicitFileType = wrapper.framework; path = Kit.framework; sourceTree = BUILT_PRODUCTS_DIR; }};

{prod_defs}		BF_SRC_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_SRC_KIT = {{ isa = PBXBuildFile; fileRef = F_KIT; }};
		BF_LINK_KIT = {{ isa = PBXBuildFile; fileRef = P_KIT; }};
		BF_EMB_KIT = {{ isa = PBXBuildFile; fileRef = P_KIT; settings = {{ ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }}; }};
{bf_defs}
		PROXY_KIT = {{ isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_KIT; remoteInfo = Kit; }};
		DEP_KIT = {{ isa = PBXTargetDependency; target = T_KIT; targetProxy = PROXY_KIT; }};

		PH_SRC_KIT = {{ isa = PBXSourcesBuildPhase; files = ( BF_SRC_KIT ); }};
		PH_FW_KIT = {{ isa = PBXFrameworksBuildPhase; files = ( {kit_bf_list} ); }};
		PH_SRC_APP = {{ isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); }};
		PH_FW_APP = {{ isa = PBXFrameworksBuildPhase; files = ( BF_LINK_KIT{app_bf_comma} ); }};
		PH_EMB_APP = {{ isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_KIT ); name = "Embed Frameworks"; }};

		CL_PRJ = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = {configuration}; }};
		CFG_PRJ = {{
			isa = XCBuildConfiguration;
			name = {configuration};
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			}};
		}};
		CL_KIT = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_KIT ); defaultConfigurationName = {configuration}; }};
		CFG_KIT = {{
			isa = XCBuildConfiguration;
			name = {configuration};
			buildSettings = {{
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.kit;
				PRODUCT_NAME = Kit;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			}};
		}};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = {configuration}; }};
		CFG_APP = {{
			isa = XCBuildConfiguration;
			name = {configuration};
			buildSettings = {{
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.app;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			}};
		}};

		T_KIT = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_KIT;
			buildPhases = ( PH_SRC_KIT, PH_FW_KIT );
			dependencies = ();
			name = Kit;
			packageProductDependencies = ( {kit_pd_list} );
			productName = Kit;
			productReference = P_KIT;
			productType = "com.apple.product-type.framework";
		}};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_APP );
			dependencies = ( DEP_KIT );
			name = App;
			packageProductDependencies = ( {app_pd_list} );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		}};
	}};
	rootObject = PRJ;
}}
"#,
        pkg_refs_list = pkg_ref_ids.join(", "),
        kit_bf_list = kit_bf_ids.join(", "),
        app_bf_comma = if app_bf_ids.is_empty() {
            String::new()
        } else {
            format!(", {}", app_bf_ids.join(", "))
        },
        kit_pd_list = kit_pd_ids.join(", "),
        app_pd_list = app_pd_ids.join(", "),
    );
    write_file(&xcodeproj.join("project.pbxproj"), &pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");
    xcodeproj
}

#[test]
fn oracle_basic_auto_diamond_and_singleton_uniqueness() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/CorePkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "Core", targets: ["Core"])],
    targets: [.target(name: "Core")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/Core/Core.swift"),
        r#"import Foundation

public final class SwiftSingleton {
    public static let shared = SwiftSingleton()
    public var counter: Int = 42
    private init() {}
}

@objc(ObjCCoreSingleton)
public final class ObjCCoreSingleton: NSObject {
    @objc public static let shared = ObjCCoreSingleton()
    @objc public func value() -> Int { SwiftSingleton.shared.counter }
}
"#,
    );
    write_file(
        &repo.join("Kit/Kit.swift"),
        "import Core\npublic func kitCoreValue() -> Int { ObjCCoreSingleton.shared.value() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import Core
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let x = SwiftSingleton.shared.counter + kitCoreValue()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "BasicAuto",
        &[("CORE", "Packages/CorePkg")],
        &[("PKG_0_CORE", "Core")],
        &[("PKG_0_CORE", "Core")],
        "Debug",
    );

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    // Exact framework name parity verified directly against Xcode's produced directory (no self-hash).
    let xb_fw = find_single_package_product_fw(&xb_app.join("Frameworks"), "Core_");
    let direct_fw = find_single_package_product_fw(&direct_app.join("Frameworks"), "Core_");
    assert_eq!(
        direct_fw, xb_fw,
        "promoted framework name must match Xcode 27.2 verbatim"
    );

    let fw_stem = xb_fw.trim_end_matches(".framework");
    let expected_id = format!("@rpath/{xb_fw}/{fw_stem}");
    assert_eq!(
        otool_id_dylib(&direct_app.join("Frameworks").join(&xb_fw).join(fw_stem)),
        expected_id
    );
    assert!(otool_dylib_loads(&direct_app.join("App")).contains(&expected_id));
    assert!(
        otool_dylib_loads(&direct_app.join("Frameworks/Kit.framework/Kit")).contains(&expected_id)
    );

    // Singleton / ObjC class must be defined ONLY inside the promoted framework (never duplicated).
    let sym = "_OBJC_CLASS_$_ObjCCoreSingleton";
    assert!(nm_defines_symbol_matching(
        &direct_app.join("Frameworks").join(&xb_fw).join(fw_stem),
        sym
    ));
    assert!(!nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit.framework/Kit"),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(&xb_app, &direct_app, "basic_auto_diamond");
}

#[test]
fn oracle_transitive_chain_bookplayer_shape() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let leaf_pkg = repo.join("Packages/leaf-pkg");
    let mid_pkg = repo.join("Packages/auto-mid-pkg");
    write_file(
        &leaf_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "LeafPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "AutoLeaf", targets: ["AutoLeaf"])],
    targets: [.target(name: "AutoLeaf")]
)
"#,
    );
    write_file(
        &leaf_pkg.join("Sources/AutoLeaf/AutoLeaf.swift"),
        r#"import Foundation
@objc(LeafToken)
public final class LeafToken: NSObject {
    @objc public static let shared = LeafToken()
    @objc public func code() -> Int { 7 }
}
"#,
    );
    write_file(
        &mid_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "AutoMidPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "AutoMid", targets: ["AutoMid"])],
    dependencies: [.package(path: "../leaf-pkg")],
    targets: [
        .target(name: "AutoMid", dependencies: [.product(name: "AutoLeaf", package: "leaf-pkg")])
    ]
)
"#,
    );
    write_file(
        &mid_pkg.join("Sources/AutoMid/AutoMid.swift"),
        "import AutoLeaf\npublic func midCode() -> Int { LeafToken.shared.code() + 1 }\n",
    );
    write_file(
        &repo.join("Kit/Kit.swift"),
        "import AutoMid\npublic func kitMid() -> Int { midCode() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import AutoMid
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let x = midCode() + kitMid()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "ChainAuto",
        &[("MID", "Packages/auto-mid-pkg")],
        &[("PKG_0_MID", "AutoMid")],
        &[("PKG_0_MID", "AutoMid")],
        "Debug",
    );

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    let xb_mid = find_single_package_product_fw(&xb_app.join("Frameworks"), "AutoMid_");
    let xb_leaf = find_single_package_product_fw(&xb_app.join("Frameworks"), "AutoLeaf_");
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "AutoMid_"),
        xb_mid
    );
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "AutoLeaf_"),
        xb_leaf
    );

    let mid_stem = xb_mid.trim_end_matches(".framework");
    let leaf_stem = xb_leaf.trim_end_matches(".framework");
    let leaf_id = format!("@rpath/{xb_leaf}/{leaf_stem}");

    // AutoMid dynamically links AutoLeaf; App links ONLY AutoMid (not transitive AutoLeaf).
    assert!(
        otool_dylib_loads(&direct_app.join("Frameworks").join(&xb_mid).join(mid_stem))
            .contains(&leaf_id)
    );
    assert!(!otool_dylib_loads(&direct_app.join("App")).contains(&leaf_id));

    let sym = "_OBJC_CLASS_$_LeafToken";
    assert!(nm_defines_symbol_matching(
        &direct_app.join("Frameworks").join(&xb_leaf).join(leaf_stem),
        sym
    ));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks").join(&xb_mid).join(mid_stem),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(&xb_app, &direct_app, "transitive_chain_bookplayer_shape");
}

#[test]
fn oracle_explicit_static_diamond_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/StaticPkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "StaticPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "ExplicitStatic", type: .static, targets: ["ExplicitStatic"])],
    targets: [.target(name: "ExplicitStatic")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/ExplicitStatic/ExplicitStatic.swift"),
        "public func staticValue() -> Int { 99 }\n",
    );
    write_file(
        &repo.join("Kit/Kit.swift"),
        "import ExplicitStatic\npublic func kitVal() -> Int { staticValue() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import ExplicitStatic
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let x = staticValue() + kitVal()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "ExplicitStatic",
        &[("ST", "Packages/StaticPkg")],
        &[("PKG_0_ST", "ExplicitStatic")],
        &[("PKG_0_ST", "ExplicitStatic")],
        "Debug",
    );

    // 1. Real xcodebuild MUST fail with exit code 65 on explicit `.static` diamond.
    let xb_out = run_cmd(
        Command::new("/usr/bin/xcodebuild").args([
            "-project",
            &xcodeproj.display().to_string(),
            "-scheme",
            "App",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
            &td.path().join("xb-dd").display().to_string(),
            "ENABLE_DEBUG_DYLIB=NO",
            "ONLY_ACTIVE_ARCH=YES",
            "ARCHS=arm64",
            "build",
        ]),
        "xcodebuild ExplicitStatic",
    );
    assert_eq!(
        xb_out.status.code(),
        Some(65),
        "expected xcodebuild rc=65 on explicit .static diamond, got {:?}\nSTDOUT:\n{}\nSTDERR:\n{}",
        xb_out.status.code(),
        String::from_utf8_lossy(&xb_out.stdout),
        String::from_utf8_lossy(&xb_out.stderr),
    );
    let xb_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&xb_out.stdout),
        String::from_utf8_lossy(&xb_out.stderr)
    );
    assert!(
        xb_combined.contains("ExplicitStatic") && xb_combined.contains("duplication"),
        "expected Xcode explicit-static duplication diagnostic, got:\n{xb_combined}"
    );

    // 2. Direct preflight MUST return Fallback (fail-closed) and direct build MUST refuse.
    let mut opts = MacosDirectBuildOptions::new(
        &repo,
        td.path().join("direct-work"),
        td.path().join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.scheme_or_target = Some("App".into());
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.allow_untrusted_plugins = true;

    match preflight_direct_macos_eligibility(
        &repo,
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("same-process duplicate static SwiftPM product 'ExplicitStatic'"),
                "unexpected preflight fallback reason: {reason}"
            );
        }
        other => {
            panic!("expected Direct preflight Fallback for explicit .static diamond, got {other:?}")
        }
    }

    let err = build_macos_direct(&opts)
        .expect_err("Direct build must fail closed on explicit .static diamond");
    assert!(
        format!("{err:#}")
            .contains("same-process duplicate static SwiftPM product 'ExplicitStatic'"),
        "unexpected Direct build error: {err:#}"
    );
}

#[test]
fn oracle_app_and_appex_separate_processes_no_promotion() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/CorePkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "Core", targets: ["Core"])],
    targets: [.target(name: "Core")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/Core/Core.swift"),
        r#"import Foundation
@objc(SepCoreObj)
public final class SepCoreObj: NSObject {
    @objc public static let shared = SepCoreObj()
    @objc public func ping() -> Int { 11 }
}
"#,
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import Core

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let v = SepCoreObj.shared.ping()
}
"#,
    );
    write_file(
        &repo.join("ShareExt/ShareExt.swift"),
        r#"import Foundation
import Core

@objc(SharePrincipal)
final class SharePrincipal: NSObject {
    let v = SepCoreObj.shared.ping()
}
"#,
    );
    write_file(
        &repo.join("ShareExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>$(DEVELOPMENT_LANGUAGE)</string>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
    <key>NSExtensionPrincipalClass</key><string>SharePrincipal</string>
  </dict>
</dict></plist>
"#,
    );

    let xcodeproj = repo.join("SepProc.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    write_file(
        &xcodeproj.join("project.pbxproj"),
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
			packageReferences = ( PKG_CORE );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_EXT, T_APP );
		};
		PKG_CORE = { isa = XCLocalSwiftPackageReference; relativePath = Packages/CorePkg; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_EXT, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_EXT ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		F_EXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ShareExt/ShareExt.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_EXT = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = ShareExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_APP = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = Core; };
		PD_EXT = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = Core; };
		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SRC_EXT = { isa = PBXBuildFile; fileRef = F_EXT; };
		BF_PD_APP = { isa = PBXBuildFile; productRef = PD_APP; };
		BF_PD_EXT = { isa = PBXBuildFile; productRef = PD_EXT; };
		BF_EMB_EXT = { isa = PBXBuildFile; fileRef = P_EXT; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy ); }; };

		PROXY_EXT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_EXT; remoteInfo = ShareExt; };
		DEP_EXT = { isa = PBXTargetDependency; target = T_EXT; targetProxy = PROXY_EXT; };

		PH_SRC_EXT = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_EXT ); };
		PH_FW_EXT = { isa = PBXFrameworksBuildPhase; files = ( BF_PD_EXT ); };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_PD_APP ); };
		PH_EMB_EXT = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 13; files = ( BF_EMB_EXT ); name = "Embed App Extensions"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
			};
		};
		CL_EXT = { isa = XCConfigurationList; buildConfigurations = ( CFG_EXT ); defaultConfigurationName = Debug; };
		CFG_EXT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				INFOPLIST_FILE = ShareExt/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.app.share;
				PRODUCT_NAME = ShareExt;
				SKIP_INSTALL = YES;
				TARGETED_DEVICE_FAMILY = "1,2";
				APPLICATION_EXTENSION_API_ONLY = YES;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@executable_path/../../Frameworks" );
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.app;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_EXT;
			buildPhases = ( PH_SRC_EXT, PH_FW_EXT );
			dependencies = ();
			name = ShareExt;
			packageProductDependencies = ( PD_EXT );
			productName = ShareExt;
			productReference = P_EXT;
			productType = "com.apple.product-type.app-extension";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_EXT );
			dependencies = ( DEP_EXT );
			name = App;
			packageProductDependencies = ( PD_APP );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#,
    );
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    // Zero promotion in both Xcode and Direct Engine (separate processes).
    assert!(list_dir_names(&xb_app.join("Frameworks")).is_empty());
    assert!(list_dir_names(&direct_app.join("Frameworks")).is_empty());
    assert!(list_dir_names(&direct_app.join("PlugIns/ShareExt.appex/Frameworks")).is_empty());

    // Both separate process images statically define `SepCoreObj`.
    let sym = "_OBJC_CLASS_$_SepCoreObj";
    assert!(nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(nm_defines_symbol_matching(
        &direct_app.join("PlugIns/ShareExt.appex/ShareExt"),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(&xb_app, &direct_app, "app_and_appex_separate_processes");
}

#[test]
fn oracle_app_kit_appex_signal_shape_host_only_embed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/LogPkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "LogPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "ObjCLog", targets: ["ObjCLog"])],
    targets: [.target(name: "ObjCLog", publicHeadersPath: "include")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/ObjCLog/include/ObjCLog.h"),
        r#"#import <Foundation/Foundation.h>
@interface MyDDLog : NSObject
+ (NSInteger)sharedCount;
@end
"#,
    );
    write_file(
        &pkg.join("Sources/ObjCLog/ObjCLog.m"),
        r#"#import "ObjCLog.h"
@implementation MyDDLog
+ (NSInteger)sharedCount { return 123; }
@end
"#,
    );
    write_file(
        &repo.join("ServiceKit/ServiceKit.swift"),
        "import ObjCLog\npublic func serviceLogCount() -> Int { MyDDLog.sharedCount() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import ObjCLog
import ServiceKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = MyDDLog.sharedCount() + serviceLogCount()
}
"#,
    );
    write_file(
        &repo.join("ShareExt/ShareExt.swift"),
        r#"import Foundation
import ObjCLog
import ServiceKit

@objc(ShareExtMain)
final class ShareExtMain: NSObject {
    let total = MyDDLog.sharedCount() + serviceLogCount()
}
"#,
    );
    write_file(
        &repo.join("ShareExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>$(DEVELOPMENT_LANGUAGE)</string>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string>
    <key>NSExtensionPrincipalClass</key><string>ShareExtMain</string>
  </dict>
</dict></plist>
"#,
    );

    let xcodeproj = repo.join("SignalShape.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    write_file(
        &xcodeproj.join("project.pbxproj"),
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
			packageReferences = ( PKG_LOG );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_KIT, T_EXT, T_APP );
		};
		PKG_LOG = { isa = XCLocalSwiftPackageReference; relativePath = Packages/LogPkg; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_KIT, F_EXT, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_KIT, P_EXT ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		F_KIT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ServiceKit/ServiceKit.swift; sourceTree = "<group>"; };
		F_EXT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ShareExt/ShareExt.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_KIT = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = ServiceKit.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P_EXT = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = ShareExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_KIT = { isa = XCSwiftPackageProductDependency; package = PKG_LOG; productName = ObjCLog; };
		PD_EXT = { isa = XCSwiftPackageProductDependency; package = PKG_LOG; productName = ObjCLog; };
		PD_APP = { isa = XCSwiftPackageProductDependency; package = PKG_LOG; productName = ObjCLog; };

		BF_SRC_KIT = { isa = PBXBuildFile; fileRef = F_KIT; };
		BF_SRC_EXT = { isa = PBXBuildFile; fileRef = F_EXT; };
		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_PD_KIT = { isa = PBXBuildFile; productRef = PD_KIT; };
		BF_PD_EXT = { isa = PBXBuildFile; productRef = PD_EXT; };
		BF_PD_APP = { isa = PBXBuildFile; productRef = PD_APP; };
		BF_LINK_KIT_EXT = { isa = PBXBuildFile; fileRef = P_KIT; };
		BF_LINK_KIT_APP = { isa = PBXBuildFile; fileRef = P_KIT; };
		BF_EMB_KIT = { isa = PBXBuildFile; fileRef = P_KIT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_EXT = { isa = PBXBuildFile; fileRef = P_EXT; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy ); }; };

		PROXY_KIT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_KIT; remoteInfo = ServiceKit; };
		DEP_KIT_EXT = { isa = PBXTargetDependency; target = T_KIT; targetProxy = PROXY_KIT; };
		DEP_KIT_APP = { isa = PBXTargetDependency; target = T_KIT; targetProxy = PROXY_KIT; };
		PROXY_EXT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_EXT; remoteInfo = ShareExt; };
		DEP_EXT_APP = { isa = PBXTargetDependency; target = T_EXT; targetProxy = PROXY_EXT; };

		PH_SRC_KIT = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_KIT ); };
		PH_FW_KIT = { isa = PBXFrameworksBuildPhase; files = ( BF_PD_KIT ); };
		PH_SRC_EXT = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_EXT ); };
		PH_FW_EXT = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_KIT_EXT, BF_PD_EXT ); };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_KIT_APP, BF_PD_APP ); };
		PH_EMB_FW = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_KIT ); name = "Embed Frameworks"; };
		PH_EMB_EXT = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 13; files = ( BF_EMB_EXT ); name = "Embed App Extensions"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Release; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Release;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_KIT = { isa = XCConfigurationList; buildConfigurations = ( CFG_KIT ); defaultConfigurationName = Release; };
		CFG_KIT = {
			isa = XCBuildConfiguration;
			name = Release;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.servicekit;
				PRODUCT_NAME = ServiceKit;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				APPLICATION_EXTENSION_API_ONLY = YES;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_EXT = { isa = XCConfigurationList; buildConfigurations = ( CFG_EXT ); defaultConfigurationName = Release; };
		CFG_EXT = {
			isa = XCBuildConfiguration;
			name = Release;
			buildSettings = {
				INFOPLIST_FILE = ShareExt/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.app.share;
				PRODUCT_NAME = ShareExt;
				SKIP_INSTALL = YES;
				TARGETED_DEVICE_FAMILY = "1,2";
				APPLICATION_EXTENSION_API_ONLY = YES;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@executable_path/../../Frameworks" );
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Release; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Release;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.app;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_KIT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_KIT;
			buildPhases = ( PH_SRC_KIT, PH_FW_KIT );
			dependencies = ();
			name = ServiceKit;
			packageProductDependencies = ( PD_KIT );
			productName = ServiceKit;
			productReference = P_KIT;
			productType = "com.apple.product-type.framework";
		};
		T_EXT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_EXT;
			buildPhases = ( PH_SRC_EXT, PH_FW_EXT );
			dependencies = ( DEP_KIT_EXT );
			name = ShareExt;
			packageProductDependencies = ( PD_EXT );
			productName = ShareExt;
			productReference = P_EXT;
			productType = "com.apple.product-type.app-extension";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_FW, PH_EMB_EXT );
			dependencies = ( DEP_KIT_APP, DEP_EXT_APP );
			name = App;
			packageProductDependencies = ( PD_APP );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#,
    );
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Release", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Release", td.path());

    let xb_fw = find_single_package_product_fw(&xb_app.join("Frameworks"), "ObjCLog_");
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "ObjCLog_"),
        xb_fw
    );
    // Embedded ONLY in host App.app/Frameworks/, NEVER inside ShareExt.appex/Frameworks/.
    assert!(list_dir_names(&direct_app.join("PlugIns/ShareExt.appex/Frameworks")).is_empty());

    let stem = xb_fw.trim_end_matches(".framework");
    let expected_load = format!("@rpath/{xb_fw}/{stem}");
    let prom_bin = direct_app.join("Frameworks").join(&xb_fw).join(stem);
    let ext_bin = direct_app.join("PlugIns/ShareExt.appex/ShareExt");
    assert!(otool_dylib_loads(&direct_app.join("App")).contains(&expected_load));
    assert!(
        otool_dylib_loads(&direct_app.join("Frameworks/ServiceKit.framework/ServiceKit"))
            .contains(&expected_load)
    );
    assert!(otool_dylib_loads(&ext_bin).contains(&expected_load));
    assert!(otool_rpaths(&ext_bin)
        .iter()
        .any(|r| r == "@executable_path/../../Frameworks"));
    assert!(
        otool_rpaths(&prom_bin).is_empty(),
        "Release pure-ObjC promoted framework must have empty LC_RPATH, got {:?}",
        otool_rpaths(&prom_bin)
    );

    let sym = "_OBJC_CLASS_$_MyDDLog";
    assert!(nm_defines_symbol_matching(&prom_bin, sym));
    assert!(!nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/ServiceKit.framework/ServiceKit"),
        sym
    ));
    assert!(!nm_defines_symbol_matching(&ext_bin, sym));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(&xb_app, &direct_app, "signal_shape_host_only_embed_release");
}

#[test]
fn oracle_promoted_resources_and_c_target() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/CorePkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "CoreRes", targets: ["CoreRes"])],
    targets: [
        .target(name: "CHelper", publicHeadersPath: "include"),
        .target(
            name: "CoreRes",
            dependencies: ["CHelper"],
            resources: [.process("Resources")]
        ),
    ]
)
"#,
    );
    write_file(
        &pkg.join("Sources/CHelper/include/CHelper.h"),
        "int c_helper_value(void);\n",
    );
    write_file(
        &pkg.join("Sources/CHelper/CHelper.c"),
        "#include \"CHelper.h\"\nint c_helper_value(void) { return 77; }\n",
    );
    write_file(
        &pkg.join("Sources/CoreRes/Resources/greeting.txt"),
        "hello-from-promoted-bundle\n",
    );
    write_file(
        &pkg.join("Sources/CoreRes/CoreRes.swift"),
        r#"import Foundation
import CHelper

public func coreResValue() -> Int {
    let _ = Bundle.module.url(forResource: "greeting", withExtension: "txt")
    return Int(c_helper_value())
}
"#,
    );
    write_file(
        &repo.join("Kit/Kit.swift"),
        "import CoreRes\npublic func kitResValue() -> Int { coreResValue() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import CoreRes
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = coreResValue() + kitResValue()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "PromotedRes",
        &[("RES", "Packages/CorePkg")],
        &[("PKG_0_RES", "CoreRes")],
        &[("PKG_0_RES", "CoreRes")],
        "Debug",
    );

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    let xb_fw = find_single_package_product_fw(&xb_app.join("Frameworks"), "CoreRes_");
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "CoreRes_"),
        xb_fw
    );
    let stem = xb_fw.trim_end_matches(".framework");

    // Resource bundle exists inside BOTH `<Promoted>.framework/` AND `<App>.app/`.
    assert!(direct_app
        .join("Frameworks")
        .join(&xb_fw)
        .join("CorePkg_CoreRes.bundle")
        .is_dir());
    assert!(direct_app.join("CorePkg_CoreRes.bundle").is_dir());

    // C helper symbol folded ONLY inside the promoted framework (zero duplicates in App or Kit).
    let prom_bin = direct_app.join("Frameworks").join(&xb_fw).join(stem);
    assert!(nm_defines_symbol_matching(&prom_bin, "_c_helper_value"));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("App"),
        "_c_helper_value"
    ));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit.framework/Kit"),
        "_c_helper_value"
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(&xb_app, &direct_app, "promoted_resources_and_c_target");
}

#[test]
fn oracle_shared_internal_module_promotion() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/MultiPkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "MultiPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "ProdA", targets: ["ModA"]),
        .library(name: "ProdB", targets: ["ModB"]),
    ],
    targets: [
        .target(name: "SharedMod"),
        .target(name: "ModA", dependencies: ["SharedMod"]),
        .target(name: "ModB", dependencies: ["SharedMod"]),
    ]
)
"#,
    );
    write_file(
        &pkg.join("Sources/SharedMod/SharedMod.swift"),
        r#"import Foundation
@objc(SharedModSingleton)
public final class SharedModSingleton: NSObject {
    @objc public static let shared = SharedModSingleton()
    @objc public func tag() -> Int { 55 }
}
"#,
    );
    write_file(
        &pkg.join("Sources/ModA/ModA.swift"),
        "import SharedMod\npublic func modATag() -> Int { SharedModSingleton.shared.tag() + 1 }\n",
    );
    write_file(
        &pkg.join("Sources/ModB/ModB.swift"),
        "import SharedMod\npublic func modBTag() -> Int { SharedModSingleton.shared.tag() + 2 }\n",
    );
    write_file(
        &repo.join("Kit/Kit.swift"),
        "import ModB\npublic func kitTag() -> Int { modBTag() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import ModA
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = modATag() + kitTag()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "SharedInternalMod",
        &[("MULTI", "Packages/MultiPkg")],
        &[("PKG_0_MULTI", "ProdA")],
        &[("PKG_0_MULTI", "ProdB")],
        "Debug",
    );

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    // Internal module promotes as `SharedMod.framework` (no `_PackageProduct` hash suffix).
    let xb_fws = list_dir_names(&xb_app.join("Frameworks"));
    let direct_fws = list_dir_names(&direct_app.join("Frameworks"));
    assert!(
        xb_fws.contains("SharedMod.framework"),
        "Xcode frameworks: {xb_fws:?}"
    );
    assert_eq!(direct_fws, xb_fws, "Frameworks/ set must match Xcode");

    let prom_bin = direct_app.join("Frameworks/SharedMod.framework/SharedMod");
    let sym = "_OBJC_CLASS_$_SharedModSingleton";
    assert!(nm_defines_symbol_matching(&prom_bin, sym));
    assert!(!nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit.framework/Kit"),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(&xb_app, &direct_app, "shared_internal_module_promotion");
}

fn simulator_sdk_path() -> PathBuf {
    let out = run_checked(
        Command::new("/usr/bin/xcrun").args(["--sdk", "iphonesimulator", "--show-sdk-path"]),
        "xcrun --show-sdk-path iphonesimulator",
    );
    PathBuf::from(out.trim())
}

#[test]
fn oracle_explicit_dynamic_product_with_resources_no_fw_bundle_embed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/ActivityLog");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ActivityLog",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "ActivityLog", type: .dynamic, targets: ["ActivityLog"]),
    ],
    targets: [
        .target(name: "ActivityLog", resources: [.process("Resources")]),
    ]
)
"#,
    );
    write_file(
        &pkg.join("Sources/ActivityLog/Resources/log.txt"),
        "activity-log-v1\n",
    );
    write_file(
        &pkg.join("Sources/ActivityLog/ActivityLog.swift"),
        r#"import Foundation
public func activityLogResourcePath() -> String {
    Bundle.module.path(forResource: "log", ofType: "txt") ?? ""
}
"#,
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import ActivityLog

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let path = activityLogResourcePath()
}
"#,
    );

    let xcodeproj = repo.join("ExplicitDynRes.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    let pbx = r#"// !$*UTF8*$!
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
			packageReferences = ( PKG_LOG );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_APP );
		};
		PKG_LOG = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/ActivityLog"; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_LOG = { isa = XCSwiftPackageProductDependency; package = PKG_LOG; productName = "ActivityLog"; };
		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_LINK_LOG = { isa = PBXBuildFile; productRef = PD_LOG; };
		BF_EMB_LOG = { isa = PBXBuildFile; productRef = PD_LOG; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };

		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_LOG ); };
		PH_EMB_APP = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_LOG ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.explicitdynres;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_APP );
			buildRules = ();
			dependencies = ();
			name = App;
			packageProductDependencies = ( PD_LOG );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#;
    write_file(&xcodeproj.join("project.pbxproj"), pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    assert!(direct_app.join("ActivityLog_ActivityLog.bundle").is_dir());
    assert!(
        !xb_app
            .join("Frameworks/ActivityLog.framework/ActivityLog_ActivityLog.bundle")
            .exists(),
        "Xcode baseline must not embed .bundle inside explicit type: .dynamic framework"
    );
    assert!(
        !direct_app
            .join("Frameworks/ActivityLog.framework/ActivityLog_ActivityLog.bundle")
            .exists(),
        "Direct must not embed .bundle inside explicit type: .dynamic framework"
    );
    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "explicit_dynamic_product_with_resources",
    );
}

#[test]
fn oracle_binary_target_xcframework_product_not_promoted() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let sdk = simulator_sdk_path();

    // Synthesize a real dynamic `BinCodec.framework` inside `BinCodec.xcframework` for arm64 simulator.
    let stage = td.path().join("xcf-stage");
    let fw_dir = stage.join("BinCodec.framework");
    let hdr_dir = fw_dir.join("Headers");
    let mod_dir = fw_dir.join("Modules");
    fs::create_dir_all(&hdr_dir).unwrap();
    fs::create_dir_all(&mod_dir).unwrap();
    write_file(
        &hdr_dir.join("BinCodec.h"),
        "int bin_codec_version(void);\n",
    );
    write_file(
        &mod_dir.join("module.modulemap"),
        "framework module BinCodec {\n    header \"BinCodec.h\"\n    export *\n}\n",
    );
    write_file(
        &fw_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>BinCodec</string>
<key>CFBundleIdentifier</key><string>io.xcloom.oracle.bincodec</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleName</key><string>BinCodec</string>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>MinimumOSVersion</key><string>16.0</string>
<key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
</dict></plist>"#,
    );
    let src_c = stage.join("codec.c");
    write_file(&src_c, "int bin_codec_version(void) { return 9; }\n");
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "clang",
            "-target",
            "arm64-apple-ios16.0-simulator",
            "-isysroot",
            &sdk.display().to_string(),
            "-dynamiclib",
            "-install_name",
            "@rpath/BinCodec.framework/BinCodec",
            &src_c.display().to_string(),
            "-o",
            &fw_dir.join("BinCodec").display().to_string(),
        ]),
        "clang build BinCodec.framework",
    );

    let bin_pkg = repo.join("Packages/BinCodecPkg");
    fs::create_dir_all(&bin_pkg).unwrap();
    let xcf_out = bin_pkg.join("BinCodec.xcframework");
    run_checked(
        Command::new("/usr/bin/xcodebuild").args([
            "-create-xcframework",
            "-framework",
            &fw_dir.display().to_string(),
            "-output",
            &xcf_out.display().to_string(),
        ]),
        "xcodebuild -create-xcframework BinCodec",
    );
    write_file(
        &bin_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "BinCodecPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "BinCodec", targets: ["BinCodec"]),
    ],
    targets: [
        .binaryTarget(name: "BinCodec", path: "BinCodec.xcframework"),
    ]
)
"#,
    );

    let core_pkg = repo.join("Packages/CorePkg");
    write_file(
        &core_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "Core", targets: ["Core"]),
    ],
    targets: [
        .target(name: "Core"),
    ]
)
"#,
    );
    write_file(
        &core_pkg.join("Sources/Core/Core.swift"),
        "public func coreMagic() -> Int { 17 }\n",
    );

    write_file(
        &repo.join("Kit/Kit.swift"),
        "import BinCodec\nimport Core\npublic func kitCodec() -> Int { Int(bin_codec_version()) + coreMagic() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import BinCodec
import Core
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = Int(bin_codec_version()) + coreMagic() + kitCodec()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "BinCodecDemo",
        &[
            ("BIN", "Packages/BinCodecPkg"),
            ("CORE", "Packages/CorePkg"),
        ],
        &[("PKG_0_BIN", "BinCodec"), ("PKG_1_CORE", "Core")],
        &[("PKG_0_BIN", "BinCodec"), ("PKG_1_CORE", "Core")],
        "Debug",
    );

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    let xb_fws = list_dir_names(&xb_app.join("Frameworks"));
    let direct_fws = list_dir_names(&direct_app.join("Frameworks"));
    assert!(
        xb_fws.contains("BinCodec.framework") && !xb_fws.iter().any(|n| n.starts_with("BinCodec_")),
        "Xcode frameworks: {xb_fws:?}"
    );
    assert_eq!(direct_fws, xb_fws, "Frameworks/ set must match Xcode");
    let _ = find_single_package_product_fw(&direct_app.join("Frameworks"), "Core_");

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "binary_target_xcframework_not_promoted",
    );
}

#[test]
fn oracle_hakit_product_collapses_to_module_framework() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/HAKit");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "HAKit",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "HAKit", targets: ["HAKit"]),
        .library(name: "HAKit+PromiseKit", targets: ["HAKit+PromiseKit"]),
    ],
    targets: [
        .target(name: "HAKit"),
        .target(name: "HAKit+PromiseKit", dependencies: ["HAKit"]),
    ]
)
"#,
    );
    write_file(
        &pkg.join("Sources/HAKit/HAKit.swift"),
        r#"import Foundation
@objc(HASingleton)
public final class HASingleton: NSObject {
    @objc public static let shared = HASingleton()
    @objc public func code() -> Int { 77 }
}
"#,
    );
    write_file(
        &pkg.join("Sources/HAKit+PromiseKit/HAPromise.swift"),
        "import HAKit\npublic func haPromisedCode() -> Int { HASingleton.shared.code() + 3 }\n",
    );
    write_file(
        &repo.join("Kit1/Kit1.swift"),
        "import HAKit\npublic func kit1Code() -> Int { HASingleton.shared.code() }\n",
    );
    write_file(
        &repo.join("Kit2/Kit2.swift"),
        "import HAKit_PromiseKit\npublic func kit2Code() -> Int { haPromisedCode() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import HAKit
import Kit1
import Kit2

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = HASingleton.shared.code() + kit1Code() + kit2Code()
}
"#,
    );

    // Shape A6 (Home Assistant): App=[HAKit], Kit1=[HAKit], Kit2=[HAKit+PromiseKit].
    let xcodeproj = repo.join("HAKitCollapse.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    let pbx = r#"// !$*UTF8*$!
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
			packageReferences = ( PKG_HA );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_K1, T_K2, T_APP );
		};
		PKG_HA = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/HAKit"; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_K1, F_K2, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_K1, P_K2 ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		F_K1 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit1/Kit1.swift; sourceTree = "<group>"; };
		F_K2 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit2/Kit2.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_K1 = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = Kit1.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P_K2 = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = Kit2.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_APP = { isa = XCSwiftPackageProductDependency; package = PKG_HA; productName = "HAKit"; };
		PD_K1 = { isa = XCSwiftPackageProductDependency; package = PKG_HA; productName = "HAKit"; };
		PD_K2 = { isa = XCSwiftPackageProductDependency; package = PKG_HA; productName = "HAKit+PromiseKit"; };

		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SRC_K1 = { isa = PBXBuildFile; fileRef = F_K1; };
		BF_SRC_K2 = { isa = PBXBuildFile; fileRef = F_K2; };
		BF_LINK_K1 = { isa = PBXBuildFile; fileRef = P_K1; };
		BF_LINK_K2 = { isa = PBXBuildFile; fileRef = P_K2; };
		BF_EMB_K1 = { isa = PBXBuildFile; fileRef = P_K1; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_K2 = { isa = PBXBuildFile; fileRef = P_K2; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_HA_APP = { isa = PBXBuildFile; productRef = PD_APP; };
		BF_HA_K1 = { isa = PBXBuildFile; productRef = PD_K1; };
		BF_HA_K2 = { isa = PBXBuildFile; productRef = PD_K2; };

		PROXY_K1 = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_K1; remoteInfo = Kit1; };
		DEP_K1 = { isa = PBXTargetDependency; target = T_K1; targetProxy = PROXY_K1; };
		PROXY_K2 = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_K2; remoteInfo = Kit2; };
		DEP_K2 = { isa = PBXTargetDependency; target = T_K2; targetProxy = PROXY_K2; };

		PH_SRC_K1 = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_K1 ); };
		PH_FW_K1 = { isa = PBXFrameworksBuildPhase; files = ( BF_HA_K1 ); };
		PH_SRC_K2 = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_K2 ); };
		PH_FW_K2 = { isa = PBXFrameworksBuildPhase; files = ( BF_HA_K2 ); };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_K1, BF_LINK_K2, BF_HA_APP ); };
		PH_EMB_APP = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_K1, BF_EMB_K2 ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_K1 = { isa = XCConfigurationList; buildConfigurations = ( CFG_K1 ); defaultConfigurationName = Debug; };
		CFG_K1 = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.k1;
				PRODUCT_NAME = Kit1;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_K2 = { isa = XCConfigurationList; buildConfigurations = ( CFG_K2 ); defaultConfigurationName = Debug; };
		CFG_K2 = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.k2;
				PRODUCT_NAME = Kit2;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.hakitapp;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};
		T_K1 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_K1;
			buildPhases = ( PH_SRC_K1, PH_FW_K1 );
			buildRules = ();
			dependencies = ();
			name = Kit1;
			packageProductDependencies = ( PD_K1 );
			productName = Kit1;
			productReference = P_K1;
			productType = "com.apple.product-type.framework";
		};
		T_K2 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_K2;
			buildPhases = ( PH_SRC_K2, PH_FW_K2 );
			buildRules = ();
			dependencies = ();
			name = Kit2;
			packageProductDependencies = ( PD_K2 );
			productName = Kit2;
			productReference = P_K2;
			productType = "com.apple.product-type.framework";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_APP );
			buildRules = ();
			dependencies = ( DEP_K1, DEP_K2 );
			name = App;
			packageProductDependencies = ( PD_APP );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#;
    write_file(&xcodeproj.join("project.pbxproj"), pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    let xb_fws = list_dir_names(&xb_app.join("Frameworks"));
    let direct_fws = list_dir_names(&direct_app.join("Frameworks"));
    assert!(
        xb_fws.contains("HAKit.framework") && !xb_fws.iter().any(|n| n.starts_with("HAKit_")),
        "Xcode frameworks: {xb_fws:?}"
    );
    assert_eq!(direct_fws, xb_fws, "Frameworks/ set must match Xcode");

    let sym = "_OBJC_CLASS_$_HASingleton";
    assert!(nm_defines_symbol_matching(
        &direct_app.join("Frameworks/HAKit.framework/HAKit"),
        sym
    ));
    assert!(!nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit1.framework/Kit1"),
        sym
    ));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit2.framework/Kit2"),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "hakit_product_collapses_to_module_framework",
    );
}

#[test]
fn oracle_system_library_autolink_sibling_static_xcframework() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let sdk = simulator_sdk_path();

    // Synthesize a real static `libnative_ffi.a` packaged inside `NativeFfi.xcframework`.
    let stage = td.path().join("ffi-stage");
    let hdr_dir = stage.join("headers");
    fs::create_dir_all(&hdr_dir).unwrap();
    write_file(
        &hdr_dir.join("native_ffi.h"),
        "int native_ffi_compute(int x);\n",
    );
    let src_c = stage.join("native_ffi.c");
    write_file(
        &src_c,
        "int native_ffi_compute(int x) { return x * 3 + 7; }\n",
    );
    let obj_o = stage.join("native_ffi.o");
    let lib_a = stage.join("libnative_ffi.a");
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "clang",
            "-target",
            "arm64-apple-ios16.0-simulator",
            "-isysroot",
            &sdk.display().to_string(),
            "-c",
            &src_c.display().to_string(),
            "-o",
            &obj_o.display().to_string(),
        ]),
        "clang compile native_ffi.o",
    );
    run_checked(
        Command::new("/usr/bin/xcrun").args([
            "ar",
            "rcs",
            &lib_a.display().to_string(),
            &obj_o.display().to_string(),
        ]),
        "ar build libnative_ffi.a",
    );

    let bin_pkg = repo.join("Packages/BinDepsPkg");
    fs::create_dir_all(&bin_pkg).unwrap();
    let xcf_out = bin_pkg.join("NativeFfi.xcframework");
    run_checked(
        Command::new("/usr/bin/xcodebuild").args([
            "-create-xcframework",
            "-library",
            &lib_a.display().to_string(),
            "-headers",
            &hdr_dir.display().to_string(),
            "-output",
            &xcf_out.display().to_string(),
        ]),
        "xcodebuild -create-xcframework NativeFfi",
    );
    write_file(
        &bin_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "BinDepsPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "NativeFfi", targets: ["NativeFfi"]),
    ],
    targets: [
        .binaryTarget(name: "NativeFfi", path: "NativeFfi.xcframework"),
    ]
)
"#,
    );

    // Sibling package `ClientPkg`: `FfiClient` depends on `.systemLibrary(name: "NativeFfiSys")`
    // whose modulemap auto-links `link "native_ffi"` (satisfied by `BinDepsPkg`'s `.xcframework`).
    let client_pkg = repo.join("Packages/ClientPkg");
    write_file(
        &client_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ClientPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "FfiClient", targets: ["FfiClient"]),
    ],
    targets: [
        .systemLibrary(name: "NativeFfiSys"),
        .target(name: "FfiClient", dependencies: ["NativeFfiSys"]),
    ]
)
"#,
    );
    write_file(
        &client_pkg.join("Sources/NativeFfiSys/native_ffi_sys.h"),
        "int native_ffi_compute(int x);\n",
    );
    write_file(
        &client_pkg.join("Sources/NativeFfiSys/module.modulemap"),
        "module NativeFfiSys {\n    header \"native_ffi_sys.h\"\n    link \"native_ffi\"\n    export *\n}\n",
    );
    write_file(
        &client_pkg.join("Sources/FfiClient/FfiClient.swift"),
        "import NativeFfiSys\npublic func ffiCompute(_ v: Int32) -> Int32 { native_ffi_compute(v) }\n",
    );

    write_file(
        &repo.join("Kit/Kit.swift"),
        "import FfiClient\npublic func kitCompute() -> Int32 { ffiCompute(4) }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import FfiClient
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = ffiCompute(2) + kitCompute()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "SignalFfiDemo",
        &[
            ("BIN", "Packages/BinDepsPkg"),
            ("CLIENT", "Packages/ClientPkg"),
        ],
        &[("PKG_0_BIN", "NativeFfi"), ("PKG_1_CLIENT", "FfiClient")],
        &[("PKG_0_BIN", "NativeFfi"), ("PKG_1_CLIENT", "FfiClient")],
        "Debug",
    );

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    let xb_fw = find_single_package_product_fw(&xb_app.join("Frameworks"), "FfiClient_");
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "FfiClient_"),
        xb_fw
    );
    let stem = xb_fw.trim_end_matches(".framework");
    let direct_prom = direct_app.join("Frameworks").join(&xb_fw).join(stem);
    let xb_prom = xb_app.join("Frameworks").join(&xb_fw).join(stem);

    assert!(
        nm_defines_symbol_matching(&xb_prom, "_native_ffi_compute"),
        "Xcode baseline must define _native_ffi_compute in promoted FfiClient framework"
    );
    assert!(
        nm_defines_symbol_matching(&direct_prom, "_native_ffi_compute"),
        "Direct must define _native_ffi_compute in promoted FfiClient framework"
    );

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "system_library_autolink_sibling_static_xcframework",
    );
}

#[test]
fn oracle_transitive_promoted_module_autolink_through_native_framework() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/HAKit");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "HAKit",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "HAKit", targets: ["HAKit"]),
        .library(name: "HAKit+PromiseKit", targets: ["HAKit+PromiseKit"]),
    ],
    targets: [
        .target(name: "HAKit"),
        .target(name: "HAKit+PromiseKit", dependencies: ["HAKit"]),
    ]
)
"#,
    );
    write_file(
        &pkg.join("Sources/HAKit/HAKit.swift"),
        r#"import Foundation
@objc(HATransitiveSingleton)
public final class HATransitiveSingleton: NSObject {
    @objc public static let shared = HATransitiveSingleton()
    @objc public func value() -> Int { 88 }
}
"#,
    );
    write_file(
        &pkg.join("Sources/HAKit+PromiseKit/HAPromise.swift"),
        "import HAKit\npublic func haTransitivePromised() -> Int { HATransitiveSingleton.shared.value() + 2 }\n",
    );
    write_file(
        &repo.join("Kit1/Kit1.swift"),
        "import HAKit\npublic func kit1Val() -> Int { HATransitiveSingleton.shared.value() }\n",
    );
    // `Kit3` has EMPTY `packageProductDependencies` (links ONLY `Kit1.framework`), yet directly
    // writes `import HAKit` — proving transitive promoted-module framework compilation and
    // `LC_LINKER_OPTION: -framework HAKit` autolink resolution without any direct SPM product dep.
    write_file(
        &repo.join("Kit3/Kit3.swift"),
        "import HAKit\nimport Kit1\npublic func kit3Val() -> Int { HATransitiveSingleton.shared.value() + kit1Val() }\n",
    );
    // `App` embeds `Kit1` + `Kit3` and links `HAKit+PromiseKit` (no direct `HAKit` product dep;
    // `HAKit+PromiseKit` stays static while `HAKit` promotes to `HAKit.framework`, and having a
    // package dep reaching `HAKit` ensures Xcode 27.2 also embeds `HAKit.framework` into
    // `App.app/Frameworks/` for whole-bundle `diff_ipas` parity).
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import HAKit
import HAKit_PromiseKit
import Kit1
import Kit3

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let total = HATransitiveSingleton.shared.value() + haTransitivePromised() + kit3Val()
}
"#,
    );

    let xcodeproj = repo.join("HAKitTransitiveAutolink.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    let pbx = r#"// !$*UTF8*$!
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
			packageReferences = ( PKG_HA );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_K1, T_K3, T_APP );
		};
		PKG_HA = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/HAKit"; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_K1, F_K3, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_K1, P_K3 ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		F_K1 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit1/Kit1.swift; sourceTree = "<group>"; };
		F_K3 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit3/Kit3.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_K1 = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = Kit1.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P_K3 = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = Kit3.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_K1 = { isa = XCSwiftPackageProductDependency; package = PKG_HA; productName = "HAKit"; };
		PD_APP = { isa = XCSwiftPackageProductDependency; package = PKG_HA; productName = "HAKit+PromiseKit"; };

		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SRC_K1 = { isa = PBXBuildFile; fileRef = F_K1; };
		BF_SRC_K3 = { isa = PBXBuildFile; fileRef = F_K3; };
		BF_K3_LINK_K1 = { isa = PBXBuildFile; fileRef = P_K1; };
		BF_LINK_K1 = { isa = PBXBuildFile; fileRef = P_K1; };
		BF_LINK_K3 = { isa = PBXBuildFile; fileRef = P_K3; };
		BF_EMB_K1 = { isa = PBXBuildFile; fileRef = P_K1; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_K3 = { isa = PBXBuildFile; fileRef = P_K3; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_HA_K1 = { isa = PBXBuildFile; productRef = PD_K1; };
		BF_HA_APP = { isa = PBXBuildFile; productRef = PD_APP; };

		PROXY_K1 = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_K1; remoteInfo = Kit1; };
		DEP_K1 = { isa = PBXTargetDependency; target = T_K1; targetProxy = PROXY_K1; };
		PROXY_K1_FOR_K3 = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_K1; remoteInfo = Kit1; };
		DEP_K1_FOR_K3 = { isa = PBXTargetDependency; target = T_K1; targetProxy = PROXY_K1_FOR_K3; };
		PROXY_K3 = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_K3; remoteInfo = Kit3; };
		DEP_K3 = { isa = PBXTargetDependency; target = T_K3; targetProxy = PROXY_K3; };

		PH_SRC_K1 = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_K1 ); };
		PH_FW_K1 = { isa = PBXFrameworksBuildPhase; files = ( BF_HA_K1 ); };
		PH_SRC_K3 = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_K3 ); };
		PH_FW_K3 = { isa = PBXFrameworksBuildPhase; files = ( BF_K3_LINK_K1 ); };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_K1, BF_LINK_K3, BF_HA_APP ); };
		PH_EMB_APP = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_K1, BF_EMB_K3 ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_K1 = { isa = XCConfigurationList; buildConfigurations = ( CFG_K1 ); defaultConfigurationName = Debug; };
		CFG_K1 = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.tk1;
				PRODUCT_NAME = Kit1;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_K3 = { isa = XCConfigurationList; buildConfigurations = ( CFG_K3 ); defaultConfigurationName = Debug; };
		CFG_K3 = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.tk3;
				PRODUCT_NAME = Kit3;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.transitiveapp;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};
		T_K1 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_K1;
			buildPhases = ( PH_SRC_K1, PH_FW_K1 );
			buildRules = ();
			dependencies = ();
			name = Kit1;
			packageProductDependencies = ( PD_K1 );
			productName = Kit1;
			productReference = P_K1;
			productType = "com.apple.product-type.framework";
		};
		T_K3 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_K3;
			buildPhases = ( PH_SRC_K3, PH_FW_K3 );
			buildRules = ();
			dependencies = ( DEP_K1_FOR_K3 );
			name = Kit3;
			packageProductDependencies = ();
			productName = Kit3;
			productReference = P_K3;
			productType = "com.apple.product-type.framework";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_APP );
			buildRules = ();
			dependencies = ( DEP_K1, DEP_K3 );
			name = App;
			packageProductDependencies = ( PD_APP );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#;
    write_file(&xcodeproj.join("project.pbxproj"), pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    // Both Xcode and Direct autolink `@rpath/HAKit.framework/HAKit` into `Kit3` (which has ZERO
    // `packageProductDependencies`) AND into `App` via `LC_LINKER_OPTION: -framework HAKit`.
    for (label, rel_bin) in [("App", "App"), ("Kit3", "Frameworks/Kit3.framework/Kit3")] {
        let xb_rpath: BTreeSet<String> = otool_dylib_loads(&xb_app.join(rel_bin))
            .into_iter()
            .filter(|l| l.starts_with("@rpath/"))
            .collect();
        let direct_rpath: BTreeSet<String> = otool_dylib_loads(&direct_app.join(rel_bin))
            .into_iter()
            .filter(|l| l.starts_with("@rpath/"))
            .collect();
        assert!(
            xb_rpath.contains("@rpath/HAKit.framework/HAKit"),
            "Xcode {label} must autolink HAKit: {xb_rpath:?}"
        );
        assert_eq!(
            direct_rpath, xb_rpath,
            "Direct {label} @rpath LC_LOAD_DYLIB set must match Xcode"
        );
    }

    // Both Xcode and Direct embed the exact same `Frameworks/` set including `HAKit.framework`
    // so dyld resolves `@rpath/HAKit.framework/HAKit` at runtime, and define
    // `_OBJC_CLASS_$_HATransitiveSingleton` in `HAKit.framework` only.
    assert!(
        xb_app.join("Frameworks/HAKit.framework/HAKit").is_file(),
        "Xcode must embed HAKit.framework in App.app/Frameworks/"
    );
    let ha_bin = direct_app.join("Frameworks/HAKit.framework/HAKit");
    assert!(
        ha_bin.is_file(),
        "HAKit.framework must be embedded in App.app/Frameworks/"
    );
    assert_eq!(
        list_dir_names(&direct_app.join("Frameworks")),
        list_dir_names(&xb_app.join("Frameworks")),
        "Direct App.app/Frameworks/ entries must match Xcode"
    );
    let sym = "_OBJC_CLASS_$_HATransitiveSingleton";
    assert!(nm_defines_symbol_matching(&ha_bin, sym));
    assert!(!nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit1.framework/Kit1"),
        sym
    ));
    assert!(!nm_defines_symbol_matching(
        &direct_app.join("Frameworks/Kit3.framework/Kit3"),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "transitive_promoted_module_autolink_through_native_framework",
    );
}

fn collect_code_resources_rel_paths(bundle_root: &Path) -> BTreeSet<String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if entry.file_name() == "CodeResources"
                && p.parent().and_then(Path::file_name)
                    == Some(std::ffi::OsStr::new("_CodeSignature"))
                && let Ok(rel) = p.strip_prefix(root)
            {
                out.insert(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(bundle_root, bundle_root, &mut out);
    out
}

fn build_prebuilt_sim_vendor_framework(vendor_root: &Path) -> PathBuf {
    let sdk = run_checked(
        Command::new("/usr/bin/xcrun").args(["--sdk", "iphonesimulator", "--show-sdk-path"]),
        "xcrun iphonesimulator --show-sdk-path",
    )
    .trim()
    .to_string();
    let fw = vendor_root.join("Vendor.framework");
    fs::create_dir_all(&fw).unwrap();
    let src = vendor_root.join("vendor.c");
    write_file(&src, "int vendor_probe_value(void) { return 42; }\n");
    run_checked(
        Command::new("/usr/bin/clang").args([
            "-arch",
            "arm64",
            "-isysroot",
            &sdk,
            "-mios-simulator-version-min=16.0",
            "-dynamiclib",
            "-install_name",
            "@rpath/Vendor.framework/Vendor",
            &src.display().to_string(),
            "-o",
            &fw.join("Vendor").display().to_string(),
        ]),
        "clang build prebuilt Vendor.framework",
    );
    write_file(
        &fw.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Vendor</string>
  <key>CFBundleIdentifier</key><string>io.xcloom.oracle.vendor</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Vendor</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
</dict></plist>
"#,
    );
    write_file(
        &fw.join("VendorRes.bundle/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.xcloom.oracle.vendor.res</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>VendorRes</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
    );
    write_file(&fw.join("VendorRes.bundle/hello.txt"), "vendor-resource\n");
    fw
}

#[test]
fn oracle_promoted_module_and_product_resources_adhoc_signing_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/ResPkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ResPkg",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "ProdWrap", targets: ["ProdWrap"]),
        .library(name: "ProdA", targets: ["ModA"]),
        .library(name: "ProdB", targets: ["ModB"]),
    ],
    targets: [
        .target(name: "ProdWrap", resources: [.process("Resources")]),
        .target(name: "SharedMod", resources: [.process("Resources")]),
        .target(name: "ModA", dependencies: ["SharedMod"]),
        .target(name: "ModB", dependencies: ["SharedMod"]),
    ]
)
"#,
    );
    write_file(
        &pkg.join("Sources/ProdWrap/ProdWrap.swift"),
        "import Foundation\npublic func prodWrapRes() -> URL? { Bundle.module.url(forResource: \"pw\", withExtension: \"txt\") }\n",
    );
    write_file(&pkg.join("Sources/ProdWrap/Resources/pw.txt"), "pw-data\n");
    write_file(
        &pkg.join("Sources/SharedMod/SharedMod.swift"),
        "import Foundation\npublic func sharedModRes() -> URL? { Bundle.module.url(forResource: \"sm\", withExtension: \"txt\") }\n",
    );
    write_file(&pkg.join("Sources/SharedMod/Resources/sm.txt"), "sm-data\n");
    write_file(
        &pkg.join("Sources/ModA/ModA.swift"),
        "import SharedMod\npublic func callA() -> String { sharedModRes()?.lastPathComponent ?? \"\" }\n",
    );
    write_file(
        &pkg.join("Sources/ModB/ModB.swift"),
        "import SharedMod\npublic func callB() -> String { sharedModRes()?.lastPathComponent ?? \"\" }\n",
    );

    build_prebuilt_sim_vendor_framework(&repo.join("Vendor"));

    write_file(
        &repo.join("Kit/Kit.swift"),
        "import ProdWrap\nimport ModB\npublic func kitRun() -> String { (prodWrapRes()?.lastPathComponent ?? \"\") + callB() }\n",
    );
    write_file(
        &repo.join("Kit/KitRes.bundle/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.xcloom.oracle.kit.res</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>KitRes</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
    );
    write_file(&repo.join("Kit/KitRes.bundle/k.txt"), "kit-resource\n");
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import Kit
import ProdWrap
import ModA

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let summary = kitRun() + callA() + (prodWrapRes()?.lastPathComponent ?? "")
}
"#,
    );

    let xcodeproj = repo.join("NestedBundleSign.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    let pbx = r#"// !$*UTF8*$!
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
			targets = ( T_KIT, T_APP );
		};
		PKG_RES = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/ResPkg"; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_KIT, F_KIT_RES, F_VENDOR, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_KIT ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		F_KIT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Kit/Kit.swift; sourceTree = "<group>"; };
		F_KIT_RES = { isa = PBXFileReference; lastKnownFileType = wrapper.plug-in; path = Kit/KitRes.bundle; sourceTree = "<group>"; };
		F_VENDOR = { isa = PBXFileReference; lastKnownFileType = wrapper.framework; path = Vendor/Vendor.framework; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_KIT = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = Kit.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_APP_PW = { isa = XCSwiftPackageProductDependency; package = PKG_RES; productName = "ProdWrap"; };
		PD_APP_PA = { isa = XCSwiftPackageProductDependency; package = PKG_RES; productName = "ProdA"; };
		PD_KIT_PW = { isa = XCSwiftPackageProductDependency; package = PKG_RES; productName = "ProdWrap"; };
		PD_KIT_PB = { isa = XCSwiftPackageProductDependency; package = PKG_RES; productName = "ProdB"; };

		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SRC_KIT = { isa = PBXBuildFile; fileRef = F_KIT; };
		BF_RES_KIT = { isa = PBXBuildFile; fileRef = F_KIT_RES; };
		BF_LINK_KIT = { isa = PBXBuildFile; fileRef = P_KIT; };
		BF_EMB_KIT = { isa = PBXBuildFile; fileRef = P_KIT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_VENDOR = { isa = PBXBuildFile; fileRef = F_VENDOR; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_APP_PW = { isa = PBXBuildFile; productRef = PD_APP_PW; };
		BF_APP_PA = { isa = PBXBuildFile; productRef = PD_APP_PA; };
		BF_KIT_PW = { isa = PBXBuildFile; productRef = PD_KIT_PW; };
		BF_KIT_PB = { isa = PBXBuildFile; productRef = PD_KIT_PB; };

		PROXY_KIT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_KIT; remoteInfo = Kit; };
		DEP_KIT = { isa = PBXTargetDependency; target = T_KIT; targetProxy = PROXY_KIT; };

		PH_SRC_KIT = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_KIT ); };
		PH_FW_KIT = { isa = PBXFrameworksBuildPhase; files = ( BF_KIT_PW, BF_KIT_PB ); };
		PH_RES_KIT = { isa = PBXResourcesBuildPhase; files = ( BF_RES_KIT ); };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_KIT, BF_APP_PW, BF_APP_PA ); };
		PH_EMB_APP = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_KIT, BF_EMB_VENDOR ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_KIT = { isa = XCConfigurationList; buildConfigurations = ( CFG_KIT ); defaultConfigurationName = Debug; };
		CFG_KIT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.nbs.kit;
				PRODUCT_NAME = Kit;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.nbs.app;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				FRAMEWORK_SEARCH_PATHS = ( "$(inherited)", "$(PROJECT_DIR)/Vendor" );
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_KIT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_KIT;
			buildPhases = ( PH_SRC_KIT, PH_FW_KIT, PH_RES_KIT );
			dependencies = ();
			name = Kit;
			packageProductDependencies = ( PD_KIT_PW, PD_KIT_PB );
			productName = Kit;
			productReference = P_KIT;
			productType = "com.apple.product-type.framework";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_APP );
			dependencies = ( DEP_KIT );
			name = App;
			packageProductDependencies = ( PD_APP_PW, PD_APP_PA );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#;
    write_file(&xcodeproj.join("project.pbxproj"), pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    // 1. Real Xcode 27.2 with explicit `CODE_SIGN_IDENTITY=-`.
    let xb_dd = td.path().join("xb-dd");
    run_checked(
        Command::new("/usr/bin/xcodebuild").args([
            "-project",
            &xcodeproj.display().to_string(),
            "-scheme",
            "App",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
            &xb_dd.display().to_string(),
            "ENABLE_DEBUG_DYLIB=NO",
            "ONLY_ACTIVE_ARCH=YES",
            "ARCHS=arm64",
            "CODE_SIGN_IDENTITY=-",
            "CODE_SIGNING_ALLOWED=YES",
            "CODE_SIGNING_REQUIRED=NO",
            "build",
        ]),
        "xcodebuild NestedBundleSign (CODE_SIGN_IDENTITY=-)",
    );
    let xb_app = xb_dd.join("Build/Products/Debug-iphonesimulator/App.app");
    assert!(xb_app.is_dir());

    // 2. Direct Engine ad-hoc signed build.
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    let xb_pw = find_single_package_product_fw(&xb_app.join("Frameworks"), "ProdWrap_");
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "ProdWrap_"),
        xb_pw
    );

    // Promoted product framework embeds AND independently signs its nested `.bundle`.
    let pw_nested_cr =
        format!("Frameworks/{xb_pw}/ResPkg_ProdWrap.bundle/_CodeSignature/CodeResources");
    // Promoted internal module framework does NOT embed `.bundle` inside `SharedMod.framework`;
    // its `.bundle` lives at `App.app/ResPkg_SharedMod.bundle` (independently signed at app root).
    assert!(
        !xb_app
            .join("Frameworks/SharedMod.framework/ResPkg_SharedMod.bundle")
            .exists(),
        "Xcode must not embed ResPkg_SharedMod.bundle inside promoted module SharedMod.framework"
    );
    assert!(
        !direct_app
            .join("Frameworks/SharedMod.framework/ResPkg_SharedMod.bundle")
            .exists(),
        "Direct must not embed ResPkg_SharedMod.bundle inside promoted module SharedMod.framework"
    );
    assert!(xb_app.join("ResPkg_SharedMod.bundle/sm.txt").is_file());
    assert!(direct_app.join("ResPkg_SharedMod.bundle/sm.txt").is_file());
    // Native Kit.framework and prebuilt Vendor.framework both embed their `.bundle`s,
    // neither independently signed.
    assert!(direct_app
        .join("Frameworks/Kit.framework/KitRes.bundle/k.txt")
        .is_file());
    assert!(direct_app
        .join("Frameworks/Vendor.framework/VendorRes.bundle/hello.txt")
        .is_file());

    let xb_crs = collect_code_resources_rel_paths(&xb_app);
    let direct_crs = collect_code_resources_rel_paths(&direct_app);
    assert!(
        xb_crs.contains(&pw_nested_cr),
        "Xcode must sign promoted product nested bundle ({pw_nested_cr}): {xb_crs:?}"
    );
    assert!(
        !xb_crs.contains("Frameworks/Kit.framework/KitRes.bundle/_CodeSignature/CodeResources"),
        "Xcode must not independently sign Kit.framework/KitRes.bundle: {xb_crs:?}"
    );
    assert!(
        !xb_crs
            .contains("Frameworks/Vendor.framework/VendorRes.bundle/_CodeSignature/CodeResources"),
        "Xcode must not independently sign Vendor.framework/VendorRes.bundle: {xb_crs:?}"
    );
    assert_eq!(
        direct_crs, xb_crs,
        "Direct _CodeSignature/CodeResources path set must exactly match Xcode (CODE_SIGN_IDENTITY=-)"
    );

    assert_codesign_strict(&xb_app);
    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "promoted_module_and_product_resources_adhoc_signing_parity",
    );
}

#[test]
fn oracle_disable_diamond_problem_diagnostic_allows_explicit_static() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/StaticPkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "StaticPkg",
    platforms: [.iOS(.v16)],
    products: [.library(name: "ExplicitStatic", type: .static, targets: ["ExplicitStatic"])],
    targets: [.target(name: "ExplicitStatic")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/ExplicitStatic/ExplicitStatic.swift"),
        "public func staticOptOutValue() -> Int { 77 }\n",
    );
    write_file(
        &repo.join("Kit/Kit.swift"),
        "import ExplicitStatic\npublic func kitVal() -> Int { staticOptOutValue() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import ExplicitStatic
import Kit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let x = staticOptOutValue() + kitVal()
}
"#,
    );

    let xcodeproj = write_app_plus_kit_project(
        &repo,
        "DisableDiag",
        &[("ST", "Packages/StaticPkg")],
        &[("PKG_0_ST", "ExplicitStatic")],
        &[("PKG_0_ST", "ExplicitStatic")],
        "Debug",
    );
    // Inject `DISABLE_DIAMOND_PROBLEM_DIAGNOSTIC = YES;` into project build settings.
    let pbx_path = xcodeproj.join("project.pbxproj");
    let pbx = fs::read_to_string(&pbx_path).unwrap().replace(
        "DEFINES_MODULE = YES;",
        "DEFINES_MODULE = YES;\n\t\t\t\tDISABLE_DIAMOND_PROBLEM_DIAGNOSTIC = YES;",
    );
    fs::write(&pbx_path, pbx).unwrap();

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    // Neither Xcode nor Direct promotes ExplicitStatic when the diagnostic is disabled.
    let expected_fws: BTreeSet<String> = BTreeSet::from(["Kit.framework".to_string()]);
    assert_eq!(list_dir_names(&xb_app.join("Frameworks")), expected_fws);
    assert_eq!(list_dir_names(&direct_app.join("Frameworks")), expected_fws);

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "disable_diamond_problem_diagnostic_allows_explicit_static",
    );
}

#[test]
fn oracle_macos_promoted_diamond_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/CorePkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.macOS(.v13)],
    products: [.library(name: "Core", targets: ["Core"])],
    targets: [.target(name: "Core")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/Core/Core.swift"),
        "public func macCoreValue() -> Int { 55 }\n",
    );
    write_file(
        &repo.join("Helper/Helper.swift"),
        "import Core\npublic func helperVal() -> Int { macCoreValue() }\n",
    );
    write_file(
        &repo.join("App/main.swift"),
        "import Core\nimport Helper\nprint(macCoreValue() + helperVal())\n",
    );

    // Use a macOS `com.apple.product-type.library.dynamic` consumer alongside `App` so macOS
    // framework-bundle-layout eligibility does not short-circuit before the SPM promotion
    // `Versions/A` fail-closed guard runs.
    let xcodeproj = repo.join("MacPromote.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    let pbx = r#"// !$*UTF8*$!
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
			packageReferences = ( PKG_CORE );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_HELPER, T_APP );
		};
		PKG_CORE = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/CorePkg"; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_HELPER, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_HELPER ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/main.swift; sourceTree = "<group>"; };
		F_HELPER = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Helper/Helper.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_HELPER = { isa = PBXFileReference; explicitFileType = "compiled.mach-o.dylib"; path = libHelper.dylib; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_APP = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = "Core"; };
		PD_HELPER = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = "Core"; };

		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SRC_HELPER = { isa = PBXBuildFile; fileRef = F_HELPER; };
		BF_LINK_HELPER = { isa = PBXBuildFile; fileRef = P_HELPER; };
		BF_APP_CORE = { isa = PBXBuildFile; productRef = PD_APP; };
		BF_HELPER_CORE = { isa = PBXBuildFile; productRef = PD_HELPER; };

		PROXY_HELPER = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_HELPER; remoteInfo = Helper; };
		DEP_HELPER = { isa = PBXTargetDependency; target = T_HELPER; targetProxy = PROXY_HELPER; };

		PH_SRC_HELPER = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_HELPER ); };
		PH_FW_HELPER = { isa = PBXFrameworksBuildPhase; files = ( BF_HELPER_CORE ); };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_HELPER, BF_APP_CORE ); };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				MACOSX_DEPLOYMENT_TARGET = 13.0;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_HELPER = { isa = XCConfigurationList; buildConfigurations = ( CFG_HELPER ); defaultConfigurationName = Debug; };
		CFG_HELPER = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = Helper;
				EXECUTABLE_PREFIX = lib;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.macpromote.app;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/../Frameworks" );
			};
		};

		T_HELPER = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_HELPER;
			buildPhases = ( PH_SRC_HELPER, PH_FW_HELPER );
			dependencies = ();
			name = Helper;
			packageProductDependencies = ( PD_HELPER );
			productName = Helper;
			productReference = P_HELPER;
			productType = "com.apple.product-type.library.dynamic";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP );
			dependencies = ( DEP_HELPER );
			name = App;
			packageProductDependencies = ( PD_APP );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#;
    write_file(&xcodeproj.join("project.pbxproj"), pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    // 1. Positive control: real Xcode promotes `Core_*_PackageProduct.framework` with `Versions/A/`.
    let xb_dd = td.path().join("xb-dd");
    run_checked(
        Command::new("/usr/bin/xcodebuild").args([
            "-project",
            &xcodeproj.display().to_string(),
            "-scheme",
            "App",
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=macOS",
            "-derivedDataPath",
            &xb_dd.display().to_string(),
            "ENABLE_DEBUG_DYLIB=NO",
            "ONLY_ACTIVE_ARCH=YES",
            "ARCHS=arm64",
            "CODE_SIGN_IDENTITY=-",
            "CODE_SIGNING_ALLOWED=YES",
            "CODE_SIGNING_REQUIRED=NO",
            "build",
        ]),
        "xcodebuild MacPromote (macOS)",
    );
    let xb_app = xb_dd.join("Build/Products/Debug/App.app");
    let xb_fw = find_single_package_product_fw(&xb_app.join("Contents/Frameworks"), "Core_");
    assert!(
        xb_app
            .join("Contents/Frameworks")
            .join(&xb_fw)
            .join("Versions/A")
            .is_dir(),
        "real Xcode macOS promoted framework must use Versions/A layout: {xb_fw}"
    );

    // 2. Direct preflight MUST fail closed citing `Versions/A`.
    match preflight_direct_macos_eligibility(
        &repo,
        None,
        "App",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("Versions/A"),
                "expected macOS Versions/A fallback reason, got: {reason}"
            );
        }
        other => panic!("expected Fallback for macOS promoted diamond, got {other:?}"),
    }

    // 3. Direct build MUST also fail closed citing `Versions/A`.
    let mut opts = MacosDirectBuildOptions::new(
        &repo,
        td.path().join("direct-work"),
        td.path().join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.scheme_or_target = Some("App".into());
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.allow_untrusted_plugins = true;
    let err = build_macos_direct(&opts)
        .expect_err("Direct macOS build must fail closed on promoted SwiftPM diamond");
    assert!(
        format!("{err:#}").contains("Versions/A"),
        "expected Versions/A error from build_macos_direct on macOS, got: {err:#}"
    );
}

#[test]
fn oracle_ios_plus_watchos_multiplatform_promotion_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/CorePkg");
    write_file(
        &pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.iOS(.v16), .watchOS(.v10)],
    products: [.library(name: "Core", targets: ["Core"])],
    targets: [.target(name: "Core")]
)
"#,
    );
    write_file(
        &pkg.join("Sources/Core/Core.swift"),
        r#"import Foundation
@objc(MultiPlatCoreObj)
public final class MultiPlatCoreObj: NSObject {
    @objc public static let shared = MultiPlatCoreObj()
    @objc public func token() -> Int { 314 }
}
"#,
    );
    write_file(
        &repo.join("IosKit/IosKit.swift"),
        "import Core\npublic func iosKitToken() -> Int { MultiPlatCoreObj.shared.token() }\n",
    );
    write_file(
        &repo.join("App/AppDelegate.swift"),
        r#"import UIKit
import Core
import IosKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    let v = MultiPlatCoreObj.shared.token() + iosKitToken()
}
"#,
    );
    write_file(
        &repo.join("WatchKitFw/WatchKitFw.swift"),
        "import Core\npublic func watchKitToken() -> Int { MultiPlatCoreObj.shared.token() }\n",
    );
    write_file(
        &repo.join("WatchApp/WatchApp.swift"),
        r#"import Core
import WatchKitFw

@main
struct WatchMain {
    static func main() {
        _ = MultiPlatCoreObj.shared.token() + watchKitToken()
    }
}
"#,
    );

    let xcodeproj = repo.join("MultiPlatPromote.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    let pbx = r#"// !$*UTF8*$!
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
			packageReferences = ( PKG_CORE );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_IOS_KIT, T_WATCH_KIT, T_WATCH_APP, T_APP );
		};
		PKG_CORE = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/CorePkg"; };
		G_MAIN = { isa = PBXGroup; children = ( F_APP, F_IOS_KIT, F_WATCH_APP, F_WATCH_KIT, G_PROD ); sourceTree = "<group>"; };
		G_PROD = { isa = PBXGroup; children = ( P_APP, P_IOS_KIT, P_WATCH_APP, P_WATCH_KIT ); name = Products; sourceTree = "<group>"; };

		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppDelegate.swift; sourceTree = "<group>"; };
		F_IOS_KIT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = IosKit/IosKit.swift; sourceTree = "<group>"; };
		F_WATCH_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WatchApp/WatchApp.swift; sourceTree = "<group>"; };
		F_WATCH_KIT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = WatchKitFw/WatchKitFw.swift; sourceTree = "<group>"; };

		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = App.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_IOS_KIT = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = IosKit.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		P_WATCH_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = WatchApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_WATCH_KIT = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = WatchKitFw.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_APP = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = "Core"; };
		PD_IOS_KIT = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = "Core"; };
		PD_WATCH_APP = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = "Core"; };
		PD_WATCH_KIT = { isa = XCSwiftPackageProductDependency; package = PKG_CORE; productName = "Core"; };

		BF_SRC_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_SRC_IOS_KIT = { isa = PBXBuildFile; fileRef = F_IOS_KIT; };
		BF_SRC_WATCH_APP = { isa = PBXBuildFile; fileRef = F_WATCH_APP; };
		BF_SRC_WATCH_KIT = { isa = PBXBuildFile; fileRef = F_WATCH_KIT; };

		BF_LINK_IOS_KIT = { isa = PBXBuildFile; fileRef = P_IOS_KIT; };
		BF_EMB_IOS_KIT = { isa = PBXBuildFile; fileRef = P_IOS_KIT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };
		BF_EMB_WATCH_APP = { isa = PBXBuildFile; fileRef = P_WATCH_APP; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy ); }; };
		BF_LINK_WATCH_KIT = { isa = PBXBuildFile; fileRef = P_WATCH_KIT; };
		BF_EMB_WATCH_KIT = { isa = PBXBuildFile; fileRef = P_WATCH_KIT; settings = { ATTRIBUTES = ( CodeSignOnCopy, RemoveHeadersOnCopy ); }; };

		BF_APP_CORE = { isa = PBXBuildFile; productRef = PD_APP; };
		BF_IOS_KIT_CORE = { isa = PBXBuildFile; productRef = PD_IOS_KIT; };
		BF_WATCH_APP_CORE = { isa = PBXBuildFile; productRef = PD_WATCH_APP; };
		BF_WATCH_KIT_CORE = { isa = PBXBuildFile; productRef = PD_WATCH_KIT; };

		PROXY_IOS_KIT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_IOS_KIT; remoteInfo = IosKit; };
		DEP_IOS_KIT = { isa = PBXTargetDependency; target = T_IOS_KIT; targetProxy = PROXY_IOS_KIT; };
		PROXY_WATCH_APP = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_WATCH_APP; remoteInfo = WatchApp; };
		DEP_WATCH_APP = { isa = PBXTargetDependency; target = T_WATCH_APP; targetProxy = PROXY_WATCH_APP; };
		PROXY_WATCH_KIT = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_WATCH_KIT; remoteInfo = WatchKitFw; };
		DEP_WATCH_KIT = { isa = PBXTargetDependency; target = T_WATCH_KIT; targetProxy = PROXY_WATCH_KIT; };

		PH_SRC_IOS_KIT = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_IOS_KIT ); };
		PH_FW_IOS_KIT = { isa = PBXFrameworksBuildPhase; files = ( BF_IOS_KIT_CORE ); };
		PH_SRC_WATCH_KIT = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_WATCH_KIT ); };
		PH_FW_WATCH_KIT = { isa = PBXFrameworksBuildPhase; files = ( BF_WATCH_KIT_CORE ); };
		PH_SRC_WATCH_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_WATCH_APP ); };
		PH_FW_WATCH_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_WATCH_KIT, BF_WATCH_APP_CORE ); };
		PH_EMB_WATCH_APP = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_WATCH_KIT ); name = "Embed Frameworks"; };
		PH_SRC_APP = { isa = PBXSourcesBuildPhase; files = ( BF_SRC_APP ); };
		PH_FW_APP = { isa = PBXFrameworksBuildPhase; files = ( BF_LINK_IOS_KIT, BF_APP_CORE ); };
		PH_EMB_APP = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_EMB_IOS_KIT ); name = "Embed Frameworks"; };
		PH_EMB_WATCH_CONTENT = { isa = PBXCopyFilesBuildPhase; dstPath = "$(CONTENTS_FOLDER_PATH)/Watch"; dstSubfolderSpec = 16; files = ( BF_EMB_WATCH_APP ); name = "Embed Watch Content"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ ); defaultConfigurationName = Debug; };
		CFG_PRJ = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				SWIFT_VERSION = 5.0;
				DEVELOPMENT_TEAM = FAKETEAMID;
				ENABLE_DEBUG_DYLIB = NO;
				DEFINES_MODULE = YES;
			};
		};
		CL_IOS_KIT = { isa = XCConfigurationList; buildConfigurations = ( CFG_IOS_KIT ); defaultConfigurationName = Debug; };
		CFG_IOS_KIT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				SDKROOT = iphoneos;
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.mp.ioskit;
				PRODUCT_NAME = IosKit;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_WATCH_KIT = { isa = XCConfigurationList; buildConfigurations = ( CFG_WATCH_KIT ); defaultConfigurationName = Debug; };
		CFG_WATCH_KIT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				SDKROOT = watchos;
				SUPPORTED_PLATFORMS = "watchos watchsimulator";
				WATCHOS_DEPLOYMENT_TARGET = 10.0;
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.mp.watchkit;
				PRODUCT_NAME = WatchKitFw;
				DYLIB_INSTALL_NAME_BASE = "@rpath";
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};
		CL_WATCH_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_WATCH_APP ); defaultConfigurationName = Debug; };
		CFG_WATCH_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				SDKROOT = watchos;
				SUPPORTED_PLATFORMS = "watchos watchsimulator";
				WATCHOS_DEPLOYMENT_TARGET = 10.0;
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.mp.app.watchkitapp;
				PRODUCT_NAME = WatchApp;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				INFOPLIST_KEY_WKCompanionAppBundleIdentifier = io.xcloom.oracle.mp.app;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				SDKROOT = iphoneos;
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.oracle.mp.app;
				PRODUCT_NAME = App;
				CURRENT_PROJECT_VERSION = 1;
				MARKETING_VERSION = 1.0;
				TARGETED_DEVICE_FAMILY = "1,2";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};

		T_IOS_KIT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_IOS_KIT;
			buildPhases = ( PH_SRC_IOS_KIT, PH_FW_IOS_KIT );
			dependencies = ();
			name = IosKit;
			packageProductDependencies = ( PD_IOS_KIT );
			productName = IosKit;
			productReference = P_IOS_KIT;
			productType = "com.apple.product-type.framework";
		};
		T_WATCH_KIT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_WATCH_KIT;
			buildPhases = ( PH_SRC_WATCH_KIT, PH_FW_WATCH_KIT );
			dependencies = ();
			name = WatchKitFw;
			packageProductDependencies = ( PD_WATCH_KIT );
			productName = WatchKitFw;
			productReference = P_WATCH_KIT;
			productType = "com.apple.product-type.framework";
		};
		T_WATCH_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_WATCH_APP;
			buildPhases = ( PH_SRC_WATCH_APP, PH_FW_WATCH_APP, PH_EMB_WATCH_APP );
			dependencies = ( DEP_WATCH_KIT );
			name = WatchApp;
			packageProductDependencies = ( PD_WATCH_APP );
			productName = WatchApp;
			productReference = P_WATCH_APP;
			productType = "com.apple.product-type.application";
		};
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_SRC_APP, PH_FW_APP, PH_EMB_APP, PH_EMB_WATCH_CONTENT );
			dependencies = ( DEP_IOS_KIT, DEP_WATCH_APP );
			name = App;
			packageProductDependencies = ( PD_APP );
			productName = App;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
	};
	rootObject = PRJ;
}
"#;
    write_file(&xcodeproj.join("project.pbxproj"), pbx);
    write_shared_scheme(&xcodeproj, "App", "T_APP", "App.app");

    let xb_app = run_xcodebuild_sim_app(&xcodeproj, "App", "Debug", &td.path().join("xb-dd"));
    let direct_app = run_direct_sim_app(&repo, "App", "Debug", td.path());

    // 1. iOS host embeds promoted `Core_*_PackageProduct.framework` matching Xcode's exact name.
    let xb_ios_core = find_single_package_product_fw(&xb_app.join("Frameworks"), "Core_");
    assert_eq!(
        find_single_package_product_fw(&direct_app.join("Frameworks"), "Core_"),
        xb_ios_core
    );
    assert_eq!(
        list_dir_names(&direct_app.join("Frameworks")),
        list_dir_names(&xb_app.join("Frameworks"))
    );

    // 2. Embedded watchOS companion ALSO embeds promoted `Core_*_PackageProduct.framework`
    //    compiled for watchOS Simulator (independent of iOS host).
    let xb_watch_app = xb_app.join("Watch/WatchApp.app");
    let direct_watch_app = direct_app.join("Watch/WatchApp.app");
    assert!(xb_watch_app.is_dir(), "Xcode must embed Watch/WatchApp.app");
    assert!(
        direct_watch_app.is_dir(),
        "Direct must embed Watch/WatchApp.app"
    );
    let xb_watch_core = find_single_package_product_fw(&xb_watch_app.join("Frameworks"), "Core_");
    assert_eq!(
        find_single_package_product_fw(&direct_watch_app.join("Frameworks"), "Core_"),
        xb_watch_core
    );
    assert_eq!(
        list_dir_names(&direct_watch_app.join("Frameworks")),
        list_dir_names(&xb_watch_app.join("Frameworks"))
    );

    // 3. Verify Mach-O platform tags differ cleanly (iOS Simulator vs watchOS Simulator) and
    //    singleton symbol lives only in each process's promoted Core framework.
    let core_stem = xb_ios_core.trim_end_matches(".framework");
    let direct_ios_core_bin = direct_app
        .join("Frameworks")
        .join(&xb_ios_core)
        .join(core_stem);
    let direct_watch_core_bin = direct_watch_app
        .join("Frameworks")
        .join(&xb_watch_core)
        .join(core_stem);
    let ios_vtool = run_checked(
        Command::new("/usr/bin/vtool")
            .args(["-show-build", &direct_ios_core_bin.display().to_string()]),
        "vtool iOS promoted Core",
    );
    let watch_vtool = run_checked(
        Command::new("/usr/bin/vtool")
            .args(["-show-build", &direct_watch_core_bin.display().to_string()]),
        "vtool watchOS promoted Core",
    );
    assert!(
        ios_vtool.contains("IOSSIMULATOR"),
        "expected IOSSIMULATOR platform in iOS promoted Core:\n{ios_vtool}"
    );
    assert!(
        watch_vtool.contains("WATCHOSSIMULATOR"),
        "expected WATCHOSSIMULATOR platform in watchOS promoted Core:\n{watch_vtool}"
    );
    let sym = "_OBJC_CLASS_$_MultiPlatCoreObj";
    assert!(nm_defines_symbol_matching(&direct_ios_core_bin, sym));
    assert!(!nm_defines_symbol_matching(&direct_app.join("App"), sym));
    assert!(nm_defines_symbol_matching(&direct_watch_core_bin, sym));
    assert!(!nm_defines_symbol_matching(
        &direct_watch_app.join("WatchApp"),
        sym
    ));

    assert_codesign_strict(&direct_app);
    assert_diff_ipas_se(
        &xb_app,
        &direct_app,
        "ios_plus_watchos_multiplatform_promotion_parity",
    );
}
