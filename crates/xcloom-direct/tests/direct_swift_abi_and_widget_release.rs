//! Real-compiler regression tests for:
//! 1. Intra-module Swift ABI layout & enum discriminant soundness across warm `direct-cas`
//!    (both incremental rebuilds and cold `work_dir` rebuilds against warm `cache_dir`).
//! 2. Cold `Release` multi-target iOS Simulator App + WidgetKit `.appex` builds with
//!    `wholemodule`, `LLVM_LTO=YES_THIN`, `STRIP_INSTALLED_PRODUCT=YES`,
//!    `DEPLOYMENT_POSTPROCESSING=YES`, `STRIP_STYLE=non-global`, `COPY_PHASE_STRIP=YES`,
//!    and `DEBUG_INFORMATION_FORMAT=dwarf-with-dsym`, plus recovery when link CAS is pruned
//!    or cached `signed-appex` is missing its executable.

#![cfg(target_os = "macos")]

use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, MacosDirectBuildOptions, MacosDirectBuildResult,
};
use xcloom_direct::LinuxProjectKind;

fn write_two_file_macos_app_pbxproj(repo: &Path) {
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		AA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "App/CardModel.swift"; sourceTree = "<group>"; };
		AA0000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "App/main.swift"; sourceTree = "<group>"; };
		AB0000000000000000000001 = { isa = PBXBuildFile; fileRef = AA0000000000000000000001; };
		AB0000000000000000000002 = { isa = PBXBuildFile; fileRef = AA0000000000000000000002; };
		DD0000000000000000000001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = CardApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		EE0000000000000000000001 = {
			isa = PBXGroup;
			children = ( AA0000000000000000000001, AA0000000000000000000002, DD0000000000000000000001, );
			sourceTree = "<group>";
		};
		FF0000000000000000000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, AB0000000000000000000002, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		110000000000000000000001 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			};
			name = Debug;
		};
		110000000000000000000002 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = CardApp;
				PRODUCT_MODULE_NAME = CardApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.cardapp";
				GENERATE_INFOPLIST_FILE = YES;
				ENABLE_TESTABILITY = YES;
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
			};
			name = Debug;
		};
		220000000000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		220000000000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		330000000000000000000001 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, );
			buildRules = ();
			dependencies = ();
			name = CardApp;
			productName = CardApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		};
		440000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, );
		};
	};
	rootObject = 440000000000000000000001;
}
"#;
    let proj_dir = repo.join("CardApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

fn direct_build_options(
    repo: &Path,
    work_dir: &Path,
    cache_dir: &Path,
    platform: ApplePlatform,
    scheme: &str,
    configuration: &str,
) -> MacosDirectBuildOptions {
    let mut opts = MacosDirectBuildOptions::new(repo, work_dir, cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = platform;
    opts.scheme_or_target = Some(scheme.into());
    opts.configuration = configuration.into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts
}

fn run_direct_build(
    repo: &Path,
    work_dir: &Path,
    cache_dir: &Path,
    platform: ApplePlatform,
    scheme: &str,
    configuration: &str,
) -> MacosDirectBuildResult {
    let opts = direct_build_options(repo, work_dir, cache_dir, platform, scheme, configuration);
    build_macos_direct(&opts)
        .unwrap_or_else(|e| panic!("direct {configuration} build for '{scheme}' failed: {e:#}"))
}

fn exec_app_stdout(app_path: &Path, exec_name: &str) -> String {
    let macos_bin = app_path.join("Contents/MacOS").join(exec_name);
    let bin = if macos_bin.is_file() {
        macos_bin
    } else {
        app_path.join(exec_name)
    };
    assert!(bin.is_file(), "expected executable at {}", bin.display());
    let out = Command::new(&bin)
        .output()
        .unwrap_or_else(|e| panic!("executing {}: {e}", bin.display()));
    assert!(
        out.status.success(),
        "executable {} failed with status {:?} (SIGBUS/crash regression!)\nstdout: {}\nstderr: {}",
        bin.display(),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn verify_codesign_strict(bundle_path: &Path) {
    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle_path)
        .output()
        .expect("running codesign --verify");
    assert!(
        out.status.success(),
        "codesign --verify --deep --strict failed on {}: {}",
        bundle_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn dwarfdump_uuids(path: &Path) -> Vec<String> {
    let out = Command::new("/usr/bin/dwarfdump")
        .args(["--uuid"])
        .arg(path)
        .output()
        .expect("running dwarfdump --uuid");
    assert!(
        out.status.success(),
        "dwarfdump --uuid failed on {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut uuids: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("UUID: ")?;
            rest.split_whitespace().next().map(str::to_string)
        })
        .collect();
    uuids.sort();
    uuids.dedup();
    assert!(
        !uuids.is_empty(),
        "expected at least one UUID from dwarfdump on {}, got: {}",
        path.display(),
        String::from_utf8_lossy(&out.stdout)
    );
    uuids
}

#[test]
fn intra_module_private_stored_property_and_enum_layout_rebuilds_sibling_across_warm_cas() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("direct-build");
    let cas = td.path().join("direct-cas");
    fs::create_dir_all(repo.join("App")).unwrap();
    write_two_file_macos_app_pbxproj(&repo);

    let model_v1 = r#"import Foundation

@propertyWrapper
struct LocalState<Value> {
    var wrappedValue: Value
    init(wrappedValue: Value) {
        self.wrappedValue = wrappedValue
    }
}

struct Card {
    var a: Int = 1
    func summary() -> String {
        return "v1:\(a)"
    }
}

struct Panel {
    @LocalState private var active = false
    var title: String = "panel"
    func render() -> String {
        return "\(title):\(active)"
    }
}

enum Mode {
    case alpha
    case beta
}

@inline(never)
func makeBetaMode() -> Mode {
    return .beta
}

@inline(never)
func makeOpaque() -> some Any {
    return Int8(1)
}
"#;

    let main_src = r#"import Foundation

@inline(never)
func copyCard(_ c: Card) -> Card {
    let dup = c
    return dup
}

@inline(never)
func copyPanel(_ p: Panel) -> Panel {
    let dup = p
    return dup
}

@inline(never)
func describe(_ m: Mode) -> String {
    switch m {
    case .alpha:
        return "alpha"
    case .beta:
        return "beta"
    @unknown default:
        return "other"
    }
}

let c = copyCard(Card())
let p = copyPanel(Panel())
let m = makeBetaMode()
let o = makeOpaque()
print("CARD=\(MemoryLayout<Card>.size)|PANEL=\(MemoryLayout<Panel>.size)|MODE=\(describe(m))|OPAQUE=\(MemoryLayout.size(ofValue: o))|SUM=\(c.summary())|REN=\(p.render())")
"#;

    fs::write(repo.join("App/CardModel.swift"), model_v1).unwrap();
    fs::write(repo.join("App/main.swift"), main_src).unwrap();

    // Step 1: Cold build + execute baseline.
    let r1 = run_direct_build(&repo, &work, &cas, ApplePlatform::MacOs, "CardApp", "Debug");
    let out1 = exec_app_stdout(&r1.app_path, "CardApp");
    assert!(
        out1.starts_with("CARD=8|")
            && out1.contains("|MODE=beta|OPAQUE=1|SUM=v1:1|REN=panel:false"),
        "unexpected baseline output: {out1}"
    );

    // Step 2: Pure body-only edit inside `CardModel.swift` (including changing the underlying
    // concrete type of `makeOpaque() -> some Any` from `Int8` (1 B) to `(Int64, Int64)` (16 B))
    // -> in Debug `-Onone`, Swift routes `some` return types through runtime opaque type
    // descriptors, so sibling `main.swift` STILL hits per-file CAS AND observes `OPAQUE=16`!
    let model_body = model_v1
        .replace("return \"v1:\\(a)\"", "return \"v1-body:\\(a)\"")
        .replace("return Int8(1)", "return (Int64(1), Int64(2))");
    fs::write(repo.join("App/CardModel.swift"), &model_body).unwrap();
    let r_body = run_direct_build(&repo, &work, &cas, ApplePlatform::MacOs, "CardApp", "Debug");
    assert!(
        r_body.perfile_o_hits >= 1,
        "body-only edit in CardModel.swift should preserve per-file CAS hit for main.swift (hits={})",
        r_body.perfile_o_hits
    );
    let out_body = exec_app_stdout(&r_body.app_path, "CardApp");
    assert!(
        out_body.contains("|OPAQUE=16|SUM=v1-body:1|"),
        "unexpected body-edit + opaque return output: {out_body}"
    );

    // Step 3: Edit ONLY `CardModel.swift` to add heap-retained `private var extra: String` to
    // `Card`, add `@LocalState private var extraTag: String` to `Panel`, and insert `case gamma`
    // BEFORE `case beta` in `Mode` (so `makeBetaMode()` returns discriminant 2 while stale v1
    // `main.o` expected discriminant 1!) — WITHOUT touching `main.swift`!
    let model_v2 = r#"import Foundation

@propertyWrapper
struct LocalState<Value> {
    var wrappedValue: Value
    init(wrappedValue: Value) {
        self.wrappedValue = wrappedValue
    }
}

struct Card {
    var a: Int = 1
    private var extra: String = "hello-heap-retained-payload-long-enough-to-allocate-on-heap"
    func summary() -> String {
        return "v2:\(a):\(extra.count)"
    }
}

struct Panel {
    @LocalState private var active = false
    @LocalState private var extraTag = "second-heap-retained-payload-for-initializeWithCopy"
    var title: String = "panel"
    func render() -> String {
        return "\(title):\(active):\(extraTag.count)"
    }
}

enum Mode {
    case alpha
    case gamma
    case beta
}

@inline(never)
func makeBetaMode() -> Mode {
    return .beta
}

@inline(never)
func makeOpaque() -> some Any {
    return (Int64(1), Int64(2))
}
"#;
    fs::write(repo.join("App/CardModel.swift"), model_v2).unwrap();

    let r2 = run_direct_build(&repo, &work, &cas, ApplePlatform::MacOs, "CardApp", "Debug");
    assert_eq!(
        r2.perfile_o_hits, 0,
        "layout/enum mutation in CardModel.swift MUST invalidate sibling main.swift per-file CAS (hits={})",
        r2.perfile_o_hits
    );
    let out2 = exec_app_stdout(&r2.app_path, "CardApp");
    assert!(
        out2.starts_with("CARD=24|PANEL=40|"),
        "sibling main.swift MUST observe new MemoryLayout<Card>.size=24 and MemoryLayout<Panel>.size=40 (no stale .o!), got: {out2}"
    );
    assert!(
        out2.contains("|MODE=beta|OPAQUE=16|SUM=v2:1:59|REN=panel:false:51"),
        "sibling main.swift MUST match reordered Mode.beta discriminant from makeBetaMode() and heap fields without SIGBUS, got: {out2}"
    );

    // Step 4: Delete the ENTIRE `direct-build` work_dir while keeping warm `direct-cas` intact!
    // Rebuilding cold against warm `direct-cas` MUST NOT restore the stale v1 `main.o`!
    fs::remove_dir_all(&work).unwrap();
    let r3 = run_direct_build(&repo, &work, &cas, ApplePlatform::MacOs, "CardApp", "Debug");
    let out3 = exec_app_stdout(&r3.app_path, "CardApp");
    assert_eq!(
        out3, out2,
        "cold work_dir rebuild against warm direct-cas MUST match v2 runtime output with zero SIGBUS"
    );

    // Step 5: Delete `direct-build` AND mutate ONLY `CardModel.swift` again (`v3`, adding another
    // `private var` field so `MemoryLayout<Card>.size` grows to 32) BEFORE rebuilding cold against
    // the warm `direct-cas` containing both `v1` and `v2` `main.o` entries!
    fs::remove_dir_all(&work).unwrap();
    let model_v3 = model_v2.replace(
        "private var extra: String = \"hello-heap-retained-payload-long-enough-to-allocate-on-heap\"",
        "private var extra: String = \"hello-heap-retained-payload-long-enough-to-allocate-on-heap\"\n    private var tail: Int = 7",
    );
    fs::write(repo.join("App/CardModel.swift"), model_v3).unwrap();
    let r4 = run_direct_build(&repo, &work, &cas, ApplePlatform::MacOs, "CardApp", "Debug");
    assert_eq!(
        r4.perfile_o_hits, 0,
        "cold direct-build with unseen v3 private stored property MUST NOT hit warm v1/v2 direct-cas for main.swift"
    );
    let out4 = exec_app_stdout(&r4.app_path, "CardApp");
    assert!(
        out4.starts_with("CARD=32|PANEL=40|MODE=beta|OPAQUE=16|SUM=v2:1:59|REN=panel:false:51"),
        "cold work_dir + warm direct-cas v3 build MUST execute cleanly with MemoryLayout<Card>.size=32, got: {out4}"
    );
}

fn write_widget_host_and_ext_pbxproj(repo: &Path) {
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		AA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "WidgetHostApp/AppMain.swift"; sourceTree = "<group>"; };
		AA0000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "WidgetExt/WidgetExt.swift"; sourceTree = "<group>"; };
		AA0000000000000000000003 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Shared/SharedData.swift"; sourceTree = "<group>"; };
		AA0000000000000000000004 = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "WidgetHostApp/Info.plist"; sourceTree = "<group>"; };
		AA0000000000000000000005 = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "WidgetExt/Info.plist"; sourceTree = "<group>"; };

		AB0000000000000000000001 = { isa = PBXBuildFile; fileRef = AA0000000000000000000001; };
		AB0000000000000000000002 = { isa = PBXBuildFile; fileRef = AA0000000000000000000003; };
		AB0000000000000000000003 = { isa = PBXBuildFile; fileRef = AA0000000000000000000002; };
		AB0000000000000000000004 = { isa = PBXBuildFile; fileRef = AA0000000000000000000003; };
		AB0000000000000000000005 = { isa = PBXBuildFile; fileRef = DD0000000000000000000002; settings = { ATTRIBUTES = (RemoveHeadersOnCopy, ); }; };

		DD0000000000000000000001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = WidgetHostApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		DD0000000000000000000002 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = WidgetExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };

		EE0000000000000000000001 = {
			isa = PBXGroup;
			children = (
				AA0000000000000000000001,
				AA0000000000000000000002,
				AA0000000000000000000003,
				AA0000000000000000000004,
				AA0000000000000000000005,
				DD0000000000000000000001,
				DD0000000000000000000002,
			);
			sourceTree = "<group>";
		};

		FF0000000000000000000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, AB0000000000000000000002, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		FF0000000000000000000002 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000003, AB0000000000000000000004, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		FF0000000000000000000003 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = ( AB0000000000000000000005, );
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		};

		550000000000000000000001 = {
			isa = PBXContainerItemProxy;
			containerPortal = 440000000000000000000001;
			proxyType = 1;
			remoteGlobalIDString = 330000000000000000000002;
			remoteInfo = WidgetExt;
		};
		550000000000000000000002 = {
			isa = PBXTargetDependency;
			target = 330000000000000000000002;
			targetProxy = 550000000000000000000001;
		};

		110000000000000000000001 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.0.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = "1,2";
				SWIFT_OPTIMIZATION_LEVEL = "-Osize";
				SWIFT_COMPILATION_MODE = wholemodule;
				DEAD_CODE_STRIPPING = YES;
				STRIP_INSTALLED_PRODUCT = YES;
				DEPLOYMENT_POSTPROCESSING = YES;
				STRIP_STYLE = "non-global";
				COPY_PHASE_STRIP = YES;
				LLVM_LTO = YES_THIN;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
			};
			name = Release;
		};
		110000000000000000000002 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = WidgetHostApp;
				PRODUCT_MODULE_NAME = WidgetHostApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.widgethost";
				INFOPLIST_FILE = "WidgetHostApp/Info.plist";
				CODE_SIGN_ENTITLEMENTS = "WidgetHostApp/WidgetHostApp.entitlements";
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
				SWIFT_OPTIMIZATION_LEVEL = "-Osize";
				SWIFT_COMPILATION_MODE = wholemodule;
				DEAD_CODE_STRIPPING = YES;
				STRIP_INSTALLED_PRODUCT = YES;
				DEPLOYMENT_POSTPROCESSING = YES;
				STRIP_STYLE = "non-global";
				COPY_PHASE_STRIP = YES;
				LLVM_LTO = YES_THIN;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
			};
			name = Release;
		};
		110000000000000000000003 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = WidgetExt;
				PRODUCT_MODULE_NAME = WidgetExt;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.widgethost.widgets";
				INFOPLIST_FILE = "WidgetExt/Info.plist";
				CODE_SIGN_ENTITLEMENTS = "WidgetExt/WidgetExt.entitlements";
				SKIP_INSTALL = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks";
				SWIFT_OPTIMIZATION_LEVEL = "-Osize";
				SWIFT_COMPILATION_MODE = wholemodule;
				DEAD_CODE_STRIPPING = YES;
				STRIP_INSTALLED_PRODUCT = YES;
				DEPLOYMENT_POSTPROCESSING = YES;
				STRIP_STYLE = "non-global";
				COPY_PHASE_STRIP = YES;
				LLVM_LTO = YES_THIN;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
			};
			name = Release;
		};

		220000000000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		220000000000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		220000000000000000000003 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000003, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};

		330000000000000000000001 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, FF0000000000000000000003, );
			buildRules = ();
			dependencies = ( 550000000000000000000002, );
			name = WidgetHostApp;
			productName = WidgetHostApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		};
		330000000000000000000002 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000003;
			buildPhases = ( FF0000000000000000000002, );
			buildRules = ();
			dependencies = ();
			name = WidgetExt;
			productName = WidgetExt;
			productReference = DD0000000000000000000002;
			productType = "com.apple.product-type.app-extension";
		};
		440000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, 330000000000000000000002, );
		};
	};
	rootObject = 440000000000000000000001;
}
"#;
    let proj_dir = repo.join("WidgetHostApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn cold_release_app_and_widget_appex_builds_signed_executable_and_recovers_missing_cas() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("direct-build");
    let cas = td.path().join("direct-cas");
    fs::create_dir_all(repo.join("WidgetHostApp")).unwrap();
    fs::create_dir_all(repo.join("WidgetExt")).unwrap();
    fs::create_dir_all(repo.join("Shared")).unwrap();

    fs::write(
        repo.join("Shared/SharedData.swift"),
        r#"import Foundation
public struct SharedWidgetPayload {
    public let title: String
    public init(title: String) { self.title = title }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("WidgetHostApp/AppMain.swift"),
        r#"import SwiftUI

@main
struct WidgetHostAppMain: App {
    var body: some Scene {
        WindowGroup {
            Text(SharedWidgetPayload(title: "Host").title)
        }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("WidgetExt/WidgetExt.swift"),
        r#"import SwiftUI
import WidgetKit

struct SampleEntry: TimelineEntry {
    let date: Date
    let payload: SharedWidgetPayload
}

struct SampleProvider: TimelineProvider {
    func placeholder(in context: Context) -> SampleEntry {
        SampleEntry(date: .now, payload: SharedWidgetPayload(title: "Placeholder"))
    }
    func getSnapshot(in context: Context, completion: @escaping (SampleEntry) -> Void) {
        completion(placeholder(in: context))
    }
    func getTimeline(in context: Context, completion: @escaping (Timeline<SampleEntry>) -> Void) {
        completion(Timeline(entries: [placeholder(in: context)], policy: .never))
    }
}

struct SampleWidget: Widget {
    let kind = "SampleWidget"
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: SampleProvider()) { entry in
            Text(entry.payload.title)
        }
    }
}

@main
struct WidgetExtBundle: WidgetBundle {
    var body: some Widget {
        SampleWidget()
    }
}
"#,
    )
    .unwrap();

    let host_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key>
	<string>$(CURRENT_PROJECT_VERSION)</string>
</dict>
</plist>
"#;
    let ext_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Widget Ext</string>
	<key>CFBundleExecutable</key>
	<string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleName</key>
	<string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key>
	<string>XPC!</string>
	<key>CFBundleShortVersionString</key>
	<string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key>
	<string>$(CURRENT_PROJECT_VERSION)</string>
	<key>NSExtension</key>
	<dict>
		<key>NSExtensionPointIdentifier</key>
		<string>com.apple.widgetkit-extension</string>
	</dict>
</dict>
</plist>
"#;
    let entitlements = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.application-groups</key>
	<array>
		<string>group.io.xcloom.widgethost.shared</string>
	</array>
</dict>
</plist>
"#;
    fs::write(repo.join("WidgetHostApp/Info.plist"), host_plist).unwrap();
    fs::write(repo.join("WidgetExt/Info.plist"), ext_plist).unwrap();
    fs::write(
        repo.join("WidgetHostApp/WidgetHostApp.entitlements"),
        entitlements,
    )
    .unwrap();
    fs::write(repo.join("WidgetExt/WidgetExt.entitlements"), entitlements).unwrap();
    write_widget_host_and_ext_pbxproj(&repo);

    // Step 1: Completely cold Release iOS Simulator build (no prior Debug build).
    let r1 = run_direct_build(
        &repo,
        &work,
        &cas,
        ApplePlatform::IosSimulator,
        "WidgetHostApp",
        "Release",
    );
    let embedded_appex = r1.app_path.join("PlugIns/WidgetExt.appex");
    let embedded_exec = embedded_appex.join("WidgetExt");
    assert!(
        embedded_exec.is_file(),
        "expected embedded widget executable at {}",
        embedded_exec.display()
    );
    assert!(
        fs::metadata(&embedded_exec).unwrap().len() > 0,
        "embedded widget executable must be non-empty"
    );
    let widget_dsym = r1
        .dsym_paths
        .iter()
        .find(|p| p.file_name().and_then(|s| s.to_str()) == Some("WidgetExt.appex.dSYM"))
        .unwrap_or_else(|| {
            panic!(
                "Release build with dwarf-with-dsym must emit WidgetExt.appex.dSYM (got {:?})",
                r1.dsym_paths
            )
        });
    assert_eq!(
        dwarfdump_uuids(widget_dsym),
        dwarfdump_uuids(&embedded_exec),
        "WidgetExt.appex.dSYM UUID must match WidgetExt Mach-O executable UUID"
    );
    verify_codesign_strict(&embedded_appex);
    verify_codesign_strict(&r1.app_path);

    // Step 2: Regression repro for:
    //  (a) pruned `cas/link` + `strip_tag` change while `prev_link_key` matches,
    //  (b) poisoned `cas/signed-appex` missing `WidgetExt` executable, AND
    //  (c) poisoned `cas/signed-app` missing `PlugIns/WidgetExt.appex/WidgetExt` on a clean
    //      `Products` + `WidgetHostApp.json` (`prev_signed_digest.is_empty()`).
    let link_cas_dir = cas.join("link");
    if link_cas_dir.is_dir() {
        fs::remove_dir_all(&link_cas_dir).unwrap();
    }
    let widget_state_path = work.join("state/Release-iphonesimulator/WidgetExt.json");
    let raw_state = fs::read_to_string(&widget_state_path).unwrap();
    let updated_state = raw_state.replace("\"strip:non-global:T\"", "\"strip:non-global\"");
    assert_ne!(
        raw_state, updated_state,
        "expected strip_tag in WidgetExt.json"
    );
    fs::write(&widget_state_path, updated_state).unwrap();

    let signed_appex_root = cas.join("signed-appex");
    if signed_appex_root.is_dir() {
        for ent in fs::read_dir(&signed_appex_root).unwrap().flatten() {
            let cached_exec = ent.path().join("WidgetExt.appex/WidgetExt");
            if cached_exec.is_file() {
                fs::remove_file(&cached_exec).unwrap();
            }
        }
    }

    let signed_app_root = cas.join("signed-app");
    let mut poisoned_signed_app_count = 0usize;
    if signed_app_root.is_dir() {
        for ent in fs::read_dir(&signed_app_root).unwrap().flatten() {
            let cached_nested_exec = ent
                .path()
                .join("WidgetHostApp.app/PlugIns/WidgetExt.appex/WidgetExt");
            if cached_nested_exec.is_file() {
                fs::remove_file(&cached_nested_exec).unwrap();
                poisoned_signed_app_count += 1;
            }
        }
    }
    assert!(
        poisoned_signed_app_count >= 1,
        "expected cached signed-app entry to poison for recovery test"
    );
    // Clear host app Products + bundle state so `HostAppIncremental` probes `signed-app` CAS!
    let _ = fs::remove_dir_all(work.join("Products"));
    let _ = fs::remove_file(work.join("state/Release-iphonesimulator/WidgetHostApp.json"));

    let r2 = run_direct_build(
        &repo,
        &work,
        &cas,
        ApplePlatform::IosSimulator,
        "WidgetHostApp",
        "Release",
    );
    let embedded_appex_2 = r2.app_path.join("PlugIns/WidgetExt.appex");
    let embedded_exec_2 = embedded_appex_2.join("WidgetExt");
    assert!(
        embedded_exec_2.is_file(),
        "Release rebuild after pruned link CAS + poisoned signed-appex/signed-app MUST regenerate {}",
        embedded_exec_2.display()
    );
    let widget_dsym_2 = r2
        .dsym_paths
        .iter()
        .find(|p| p.file_name().and_then(|s| s.to_str()) == Some("WidgetExt.appex.dSYM"))
        .expect("rebuilt Release must still emit WidgetExt.appex.dSYM");
    assert_eq!(
        dwarfdump_uuids(widget_dsym_2),
        dwarfdump_uuids(&embedded_exec_2),
        "rebuilt WidgetExt.appex.dSYM UUID must match rebuilt WidgetExt executable UUID"
    );
    verify_codesign_strict(&embedded_appex_2);
    verify_codesign_strict(&r2.app_path);

    // Step 3: Verify corrupt `signed-app` CAS entry was REPLACED (not left broken) so a fresh
    // clean-work_dir build hitting `signed-app` CAS ALSO restores the complete nested widget exec!
    let fresh_work = td.path().join("direct-build-fresh");
    let r3 = run_direct_build(
        &repo,
        &fresh_work,
        &cas,
        ApplePlatform::IosSimulator,
        "WidgetHostApp",
        "Release",
    );
    let embedded_appex_3 = r3.app_path.join("PlugIns/WidgetExt.appex");
    assert!(
        embedded_appex_3.join("WidgetExt").is_file(),
        "repaired signed-app CAS must restore complete PlugIns/WidgetExt.appex/WidgetExt"
    );
    verify_codesign_strict(&r3.app_path);

    // The staged copy can lose its execute bits while the extension product stays intact.
    use std::os::unix::fs::PermissionsExt;
    let widget = embedded_appex_3.join("WidgetExt");
    fs::set_permissions(&widget, fs::Permissions::from_mode(0o644)).unwrap();
    let repaired = run_direct_build(
        &repo,
        &fresh_work,
        &cas,
        ApplePlatform::IosSimulator,
        "WidgetHostApp",
        "Release",
    );
    assert!(!repaired.receipt_hit);
    assert_eq!(
        fs::metadata(&widget).unwrap().permissions().mode() & 0o111,
        0o111
    );
    verify_codesign_strict(&embedded_appex_3);
    verify_codesign_strict(&repaired.app_path);

    // Only the nested target changes. A warm host receipt must not bypass its signing check.
    let opts = direct_build_options(
        &repo,
        &fresh_work,
        &cas,
        ApplePlatform::IosSimulator,
        "WidgetHostApp",
        "Release",
    );
    assert!(build_macos_direct(&opts).unwrap().receipt_hit);
    let file = repo.join("WidgetExt/WidgetExt.entitlements");
    fs::remove_file(&file).unwrap();
    let missing = build_macos_direct(&opts).expect_err("missing widget signing input");
    let message = format!("{missing:#}");
    assert!(
        message.contains("WidgetExt") && message.contains("missing CODE_SIGN_ENTITLEMENTS"),
        "{message}"
    );
    let key = "com.apple.security.hardened-process.checked-allocations";
    fs::write(
        file,
        entitlements.replace("</dict>", &format!("<key>{key}</key><false/></dict>")),
    )
    .unwrap();
    let failure = build_macos_direct(&opts).expect_err("unsupported widget signature");
    let text = format!("{failure:#}");
    assert!(
        text.contains("[simulator-signature-entitlement]")
            && text.contains("WidgetExt")
            && text.contains(key),
        "{text}"
    );
}

#[test]
fn extensionkit_wrapper_copy_files_builds_embeds_dsyms_and_verifies_with_apple_codesign() {
    use xcloom_direct::direct_macos::{preflight_direct_macos_eligibility, DirectAutoPreflight};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("direct-build");
    let cas = td.path().join("direct-cas");
    fs::create_dir_all(repo.join("SampleCapture")).unwrap();
    fs::create_dir_all(repo.join("SampleCaptureExt")).unwrap();
    fs::create_dir_all(repo.join("ClassicWidget")).unwrap();

    fs::write(
        repo.join("SampleCapture/AppMain.swift"),
        r#"import SwiftUI

@main
struct SampleCaptureMain: App {
    var body: some Scene {
        WindowGroup {
            Text("SampleCapture")
        }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("SampleCaptureExt/CaptureExt.swift"),
        r#"import Foundation

@objc(SampleCaptureExtPrincipal)
public final class SampleCaptureExtPrincipal: NSObject {
    public let label = "capture"
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("ClassicWidget/WidgetExt.swift"),
        r#"import Foundation

@objc(ClassicWidgetPrincipal)
public final class ClassicWidgetPrincipal: NSObject {
    public let label = "widget"
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("SampleCapture/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
<key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
<key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0.0</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("SampleCaptureExt/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
<key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
<key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
<key>CFBundlePackageType</key><string>XPC!</string>
<key>CFBundleShortVersionString</key><string>1.0.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>EXAppExtensionAttributes</key><dict>
<key>EXExtensionPointIdentifier</key><string>com.apple.locked-camera-capture</string>
</dict>
</dict></plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("ClassicWidget/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
<key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
<key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
<key>CFBundlePackageType</key><string>XPC!</string>
<key>CFBundleShortVersionString</key><string>1.0.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>NSExtension</key><dict>
<key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
</dict>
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
		AA01 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "SampleCapture/AppMain.swift"; sourceTree = "<group>"; };
		AA02 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "SampleCaptureExt/CaptureExt.swift"; sourceTree = "<group>"; };
		AA03 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "ClassicWidget/WidgetExt.swift"; sourceTree = "<group>"; };
		BB01 = { isa = PBXBuildFile; fileRef = AA01; };
		BB02 = { isa = PBXBuildFile; fileRef = AA02; };
		BB03 = { isa = PBXBuildFile; fileRef = AA03; };
		BB04 = { isa = PBXBuildFile; fileRef = DD02; };
		BB05 = { isa = PBXBuildFile; fileRef = DD03; };
		DD01 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SampleCapture.app; sourceTree = BUILT_PRODUCTS_DIR; };
		DD02 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = SampleCaptureExt.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		DD03 = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = ClassicWidget.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		EE01 = { isa = PBXGroup; children = ( AA01, AA02, AA03, DD01, DD02, DD03, ); sourceTree = "<group>"; };
		FF01 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB01, ); runOnlyForDeploymentPostprocessing = 0; };
		FF02 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB02, ); runOnlyForDeploymentPostprocessing = 0; };
		FF03 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( BB03, ); runOnlyForDeploymentPostprocessing = 0; };
		FF04 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "Extensions";
			dstSubfolderSpec = 1;
			files = ( BB04, );
			name = "Embed ExtensionKit Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		};
		FF05 = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = ( BB05, );
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		};
		P001 = { isa = PBXContainerItemProxy; containerPortal = 4401; proxyType = 1; remoteGlobalIDString = 3302; remoteInfo = SampleCaptureExt; };
		P002 = { isa = PBXTargetDependency; target = 3302; targetProxy = P001; };
		P003 = { isa = PBXContainerItemProxy; containerPortal = 4401; proxyType = 1; remoteGlobalIDString = 3303; remoteInfo = ClassicWidget; };
		P004 = { isa = PBXTargetDependency; target = 3303; targetProxy = P003; };
		1101 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				MARKETING_VERSION = 1.0.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = "1,2";
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
			};
			name = Release;
		};
		1102 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = SampleCapture;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture";
				INFOPLIST_FILE = "SampleCapture/Info.plist";
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
			};
			name = Release;
		};
		1103 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = SampleCaptureExt;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture.capture";
				INFOPLIST_FILE = "SampleCaptureExt/Info.plist";
				SKIP_INSTALL = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks";
			};
			name = Release;
		};
		1104 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = ClassicWidget;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.samplecapture.widget";
				INFOPLIST_FILE = "ClassicWidget/Info.plist";
				SKIP_INSTALL = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks";
			};
			name = Release;
		};
		2201 = { isa = XCConfigurationList; buildConfigurations = ( 1101, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		2202 = { isa = XCConfigurationList; buildConfigurations = ( 1102, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		2203 = { isa = XCConfigurationList; buildConfigurations = ( 1103, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		2204 = { isa = XCConfigurationList; buildConfigurations = ( 1104, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		3301 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 2202;
			buildPhases = ( FF01, FF04, FF05, );
			buildRules = ();
			dependencies = ( P002, P004, );
			name = SampleCapture;
			productName = SampleCapture;
			productReference = DD01;
			productType = "com.apple.product-type.application";
		};
		3302 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 2203;
			buildPhases = ( FF02, );
			buildRules = ();
			dependencies = ();
			name = SampleCaptureExt;
			productName = SampleCaptureExt;
			productReference = DD02;
			productType = "com.apple.product-type.extensionkit-extension";
		};
		3303 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 2204;
			buildPhases = ( FF03, );
			buildRules = ();
			dependencies = ();
			name = ClassicWidget;
			productName = ClassicWidget;
			productReference = DD03;
			productType = "com.apple.product-type.app-extension";
		};
		4401 = {
			isa = PBXProject;
			buildConfigurationList = 2201;
			compatibilityVersion = "Xcode 16.0";
			mainGroup = EE01;
			targets = ( 3301, 3302, 3303, );
		};
	};
	rootObject = 4401;
}
"#;
    let proj_dir = repo.join("SampleCapture.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();

    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "SampleCapture",
            ApplePlatform::IosSimulator,
            "Release",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "ExtensionKit dstSubfolderSpec=1 dstPath='Extensions' must be Eligible for Direct Engine"
    );

    let res = run_direct_build(
        &repo,
        &work,
        &cas,
        ApplePlatform::IosSimulator,
        "SampleCapture",
        "Release",
    );
    let extkit_appex = res.app_path.join("Extensions/SampleCaptureExt.appex");
    let extkit_exec = extkit_appex.join("SampleCaptureExt");
    let widget_appex = res.app_path.join("PlugIns/ClassicWidget.appex");
    let widget_exec = widget_appex.join("ClassicWidget");

    assert!(
        extkit_exec.is_file(),
        "expected embedded ExtensionKit executable at {}",
        extkit_exec.display()
    );
    assert!(
        !res.app_path.join("PlugIns/SampleCaptureExt.appex").exists(),
        "ExtensionKit appex must NOT be duplicated in PlugIns/"
    );
    assert!(
        widget_exec.is_file(),
        "expected embedded PlugIns widget executable at {}",
        widget_exec.display()
    );
    let capture_dsym = res
        .dsym_paths
        .iter()
        .find(|p| p.file_name().and_then(|s| s.to_str()) == Some("SampleCaptureExt.appex.dSYM"))
        .expect("Release build must emit SampleCaptureExt.appex.dSYM");
    assert_eq!(
        dwarfdump_uuids(capture_dsym),
        dwarfdump_uuids(&extkit_exec),
        "SampleCaptureExt.appex.dSYM UUID must match Extensions/SampleCaptureExt.appex/SampleCaptureExt"
    );

    verify_codesign_strict(&extkit_appex);
    verify_codesign_strict(&widget_appex);
    verify_codesign_strict(&res.app_path);
}
