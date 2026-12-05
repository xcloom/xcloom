//! Real-Compiler Oracle Tests for:
//! 1. B5 — Content-addressed Explicit Module Builds (`swift-frontend -scan-dependencies`,
//!    content-addressed `.pcm` / `.swiftmodule` CAS materialization, `-disable-implicit-swift-modules`,
//!    cross-worktree fresh-build-dir reuse, and `XCLOOM_DIRECT_EXPLICIT_MODULES=0` opt-out)
//! 2. Bug #1 — Direct Engine `PBXShellScriptBuildPhase` environment injection (`script_env` /
//!    `NODE_BINARY`) and cache signature invalidation when `script_env` changes
//! 3. Bug #2 — Swift SPM target Objective-C compatibility header (`<Module>-Swift.h`) +
//!    synthesized `objc/module.modulemap` consumed by downstream Objective-C SPM targets via
//!    `@import <SwiftModule>;`
//!
//! Every test invokes real Apple `swift-frontend`/`swiftc`/`clang`/`ld`/`codesign` binaries and
//! executes the resulting macOS arm64 binaries to verify exact runtime output.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, MacosDirectBuildOptions, MacosDirectBuildResult,
};
use xcloom_direct::LinuxProjectKind;

fn exec_app_stdout(app_path: &Path, exec_name: &str) -> String {
    let bin = app_path.join(exec_name);
    assert!(bin.is_file(), "expected executable at {}", bin.display());
    let out = Command::new(&bin)
        .output()
        .unwrap_or_else(|e| panic!("executing {}: {e}", bin.display()));
    assert!(
        out.status.success(),
        "executable {} exited with {:?}\nstdout: {}\nstderr: {}",
        bin.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn verify_codesign_strict(app_path: &Path) {
    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(app_path)
        .output()
        .expect("running codesign --verify");
    assert!(
        out.status.success(),
        "codesign --verify --deep --strict failed on {}: {}",
        app_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_foundation_app_project(repo: &Path, message: &str) {
    let xp = repo.join("ExplicitApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/Helper.swift"),
        format!(
            r#"import Foundation

struct Payload: Codable {{
    let tag: String
    let count: Int
}}

func renderPayload() -> String {{
    let p = Payload(tag: "{message}", count: 42)
    let data = try! JSONEncoder().encode(p)
    let decoded = try! JSONDecoder().decode(Payload.self, from: data)
    return "\(decoded.tag):\(decoded.count)"
}}
"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import Foundation

@main
struct ExplicitAppMain {
    static func main() {
        let out = renderPayload()
        let uuid = UUID().uuidString
        assert(!uuid.isEmpty)
        print(out)
    }
}
"#,
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Helper.swift"; sourceTree = "<group>"; };
		F002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Main.swift"; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		B002 = { isa = PBXBuildFile; fileRef = F002; };
		APPREF = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = ExplicitApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		GRP = { isa = PBXGroup; children = (F001, F002, APPREF,); sourceTree = "<group>"; };
		SRC = { isa = PBXSourcesBuildPhase; files = (B001, B002,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = ExplicitApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.explicitapp;
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				GENERATE_INFOPLIST_FILE = YES;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL = { isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = ExplicitApp;
			productName = ExplicitApp;
			productReference = APPREF;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
}

fn run_macos_direct(
    repo: &Path,
    work_dir: &Path,
    cache_dir: &Path,
    scheme: &str,
    script_env: BTreeMap<String, String>,
) -> anyhow::Result<MacosDirectBuildResult> {
    let mut opts = MacosDirectBuildOptions::new(repo, work_dir, cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::MacOs;
    opts.scheme_or_target = Some(scheme.into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.allow_run_scripts = true;
    opts.code_sign = true;
    opts.script_env = script_env;
    build_macos_direct(&opts)
}

#[test]
fn explicit_modules_cold_miss_then_fresh_worktree_hit_and_opt_out() {
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set("XCLOOM_DIRECT_EXPLICIT_MODULES", "1");

    let td = tempfile::tempdir().unwrap();
    let cas_dir = td.path().join("shared-cas");

    // Build #1 (cold CAS, worktree A): runs real `swift-frontend -scan-dependencies`, compiles
    // Foundation's `.pcm` and `.swiftmodule` DAG into `shared-cas/explicit-modules/`.
    let wt_a = td.path().join("worktree-alpha");
    let work_a = td.path().join("work-alpha");
    write_foundation_app_project(&wt_a, "alpha-v1");

    let res_a = run_macos_direct(&wt_a, &work_a, &cas_dir, "ExplicitApp", BTreeMap::new())
        .expect("Build #1 with explicit modules must succeed");
    assert!(
        !res_a.explicit_module_fallback,
        "Build #1 must NOT fall back to implicit modules (warnings: {:?})",
        res_a.warnings
    );
    assert!(
        res_a.explicit_module_misses > 0,
        "Cold Build #1 must compile and populate explicit modules into CAS (hits={}, misses={})",
        res_a.explicit_module_hits,
        res_a.explicit_module_misses
    );
    assert_eq!(
        res_a.explicit_scan_cache_hits, 0,
        "Cold Build #1 must miss the scan-graph cache and run -scan-dependencies"
    );
    let cas_explicit_dir = cas_dir.join("explicit-modules");
    assert!(
        cas_explicit_dir.is_dir(),
        "expected CAS explicit-modules directory at {}",
        cas_explicit_dir.display()
    );
    let cas_pcm_count = fs::read_dir(&cas_explicit_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("pcm"))
        .count();
    assert!(
        cas_pcm_count > 0,
        "expected compiled .pcm entries in CAS explicit-modules dir"
    );
    verify_codesign_strict(&res_a.app_path);
    assert_eq!(
        exec_app_stdout(&res_a.app_path, "ExplicitApp"),
        "alpha-v1:42"
    );

    // Build #2 (DIFFERENT worktree path + BRAND-NEW empty work_dir + edited source so Swift
    // actually compiles instead of hitting target-level CAS): MUST restore every explicit module
    // from CAS (`hits > 0 && misses == 0`) with `-disable-implicit-swift-modules`!
    let wt_b = td.path().join("worktree-beta-renamed");
    let work_b = td.path().join("work-beta-empty");
    write_foundation_app_project(&wt_b, "beta-v2");

    let res_b = run_macos_direct(&wt_b, &work_b, &cas_dir, "ExplicitApp", BTreeMap::new())
        .expect("Build #2 in fresh worktree with warm explicit-module CAS must succeed");
    assert!(
        !res_b.explicit_module_fallback,
        "Build #2 must NOT fall back to implicit modules (warnings: {:?})",
        res_b.warnings
    );
    assert!(
        res_b.explicit_module_hits > 0,
        "Build #2 in fresh worktree must hit explicit-module CAS (hits={}, misses={})",
        res_b.explicit_module_hits,
        res_b.explicit_module_misses
    );
    assert_eq!(
        res_b.explicit_module_misses, 0,
        "Build #2 in fresh worktree must have 0 explicit-module CAS misses (hits={}, misses={})",
        res_b.explicit_module_hits, res_b.explicit_module_misses
    );
    assert!(
        res_b.explicit_scan_cache_hits > 0,
        "Build #2 body-only edit with unchanged imports must hit -scan-dependencies scan-graph cache (scan_hits={})",
        res_b.explicit_scan_cache_hits
    );
    verify_codesign_strict(&res_b.app_path);
    assert_eq!(
        exec_app_stdout(&res_b.app_path, "ExplicitApp"),
        "beta-v2:42"
    );

    // Build #2b: adding a new `import Dispatch` MUST invalidate the scan-graph cache and re-scan!
    let wt_b2 = td.path().join("worktree-beta-new-import");
    let work_b2 = td.path().join("work-beta-new-import");
    write_foundation_app_project(&wt_b2, "beta-dispatch");
    let helper_p = wt_b2.join("Sources/Helper.swift");
    let orig_helper = fs::read_to_string(&helper_p).unwrap();
    fs::write(&helper_p, format!("import Dispatch\n{orig_helper}")).unwrap();
    let res_b2 = run_macos_direct(&wt_b2, &work_b2, &cas_dir, "ExplicitApp", BTreeMap::new())
        .expect("Build #2b after adding import Dispatch must succeed");
    assert!(!res_b2.explicit_module_fallback);
    assert_eq!(
        res_b2.explicit_scan_cache_hits, 0,
        "adding a new Swift import must invalidate the scan-graph cache"
    );
    assert_eq!(
        exec_app_stdout(&res_b2.app_path, "ExplicitApp"),
        "beta-dispatch:42"
    );

    // Build #3: default (unset `XCLOOM_DIRECT_EXPLICIT_MODULES`) bypasses explicit module pipeline cleanly.
    env.remove("XCLOOM_DIRECT_EXPLICIT_MODULES");
    let wt_c = td.path().join("worktree-gamma-optout");
    let work_c = td.path().join("work-gamma");
    write_foundation_app_project(&wt_c, "gamma-v3");

    let res_c = run_macos_direct(&wt_c, &work_c, &cas_dir, "ExplicitApp", BTreeMap::new())
        .expect("Build #3 with default (unset) XCLOOM_DIRECT_EXPLICIT_MODULES must succeed");
    assert_eq!(res_c.explicit_module_hits, 0);
    assert_eq!(res_c.explicit_module_misses, 0);
    assert!(!res_c.explicit_module_fallback);
    assert_eq!(
        exec_app_stdout(&res_c.app_path, "ExplicitApp"),
        "gamma-v3:42"
    );
}

#[test]
fn direct_script_phase_receives_script_env_and_invalidates_cache_on_change() {
    // Holds the environment lock: this build reads XCLOOM_DIRECT_EXPLICIT_MODULES.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("script-env-app");
    let xp = repo.join("ScriptEnvApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();

    let run_log = td.path().join("script-runs.log");
    let fake_node_v1 = td.path().join("fake-node-v1.sh");
    let fake_node_v2 = td.path().join("fake-node-v2.sh");
    fs::write(&fake_node_v1, "#!/bin/sh\necho node-bundle-v1\n").unwrap();
    fs::write(&fake_node_v2, "#!/bin/sh\necho node-bundle-v2\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_node_v1, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&fake_node_v2, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import Foundation

@main
struct ScriptEnvMain {
    static func main() {
        let bundleUrl = Bundle.main.url(forResource: "jsbundle", withExtension: "txt")
            ?? URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent().appendingPathComponent("jsbundle.txt")
        let text = (try? String(contentsOf: bundleUrl, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "MISSING"
        print(text)
    }
}
"#,
    )
    .unwrap();

    let shell_script = format!(
        r#"if [ -z "${{NODE_BINARY:-}}" ]; then echo "error: NODE_BINARY is not set" >&2; exit 1; fi
echo run >> "{}"
"$NODE_BINARY" > "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/jsbundle.txt"
"#,
        run_log.display()
    );
    let escaped_script = shell_script
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		F001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Main.swift"; sourceTree = "<group>"; }};
		B001 = {{ isa = PBXBuildFile; fileRef = F001; }};
		APPREF = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = ScriptEnvApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		GRP = {{ isa = PBXGroup; children = (F001, APPREF,); sourceTree = "<group>"; }};
		SRC = {{ isa = PBXSourcesBuildPhase; files = (B001,); }};
		SCR = {{
			isa = PBXShellScriptBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			inputPaths = ();
			name = "Bundle React Native code and images";
			outputPaths = ("$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/jsbundle.txt",);
			runOnlyForDeploymentPostprocessing = 0;
			shellPath = /bin/sh;
			shellScript = "{escaped_script}";
		}};
		CFG = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = ScriptEnvApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.scriptenvapp;
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				GENERATE_INFOPLIST_FILE = YES;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		CL = {{ isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; }};
		TGT = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC, SCR,);
			name = ScriptEnvApp;
			productName = ScriptEnvApp;
			productReference = APPREF;
			productType = "com.apple.product-type.application";
		}};
		PROJ = {{
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			targets = (TGT,);
		}};
	}};
	rootObject = PROJ;
}}
"#
    );
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let work_dir = td.path().join("work");
    let cas_dir = td.path().join("cas");

    // 1. Missing NODE_BINARY fails cleanly with script phase error.
    let err_missing = run_macos_direct(&repo, &work_dir, &cas_dir, "ScriptEnvApp", BTreeMap::new())
        .expect_err("script phase without NODE_BINARY must fail")
        .to_string();
    assert!(
        err_missing.contains("NODE_BINARY is not set"),
        "unexpected error: {err_missing}"
    );

    // 2. With `script_env.NODE_BINARY = fake_node_v1`: succeeds and produces `node-bundle-v1`.
    let mut env_v1 = BTreeMap::new();
    env_v1.insert("NODE_BINARY".into(), fake_node_v1.display().to_string());
    let res1 = run_macos_direct(&repo, &work_dir, &cas_dir, "ScriptEnvApp", env_v1.clone())
        .expect("build with NODE_BINARY=v1 must succeed");
    assert_eq!(
        exec_app_stdout(&res1.app_path, "ScriptEnvApp"),
        "node-bundle-v1"
    );
    let runs_after_1 = fs::read_to_string(&run_log).unwrap().lines().count();
    assert_eq!(runs_after_1, 1);

    // 3. Rebuilding with IDENTICAL `script_env`: cached script phase does NOT re-execute!
    let res2 = run_macos_direct(&repo, &work_dir, &cas_dir, "ScriptEnvApp", env_v1)
        .expect("cached rebuild with identical NODE_BINARY must succeed");
    assert_eq!(
        exec_app_stdout(&res2.app_path, "ScriptEnvApp"),
        "node-bundle-v1"
    );
    let runs_after_2 = fs::read_to_string(&run_log).unwrap().lines().count();
    assert_eq!(
        runs_after_2, 1,
        "unchanged script_env must hit script phase cache"
    );

    // 4. Changing `NODE_BINARY` to `fake_node_v2`: MUST invalidate script phase cache and re-run!
    let mut env_v2 = BTreeMap::new();
    env_v2.insert("NODE_BINARY".into(), fake_node_v2.display().to_string());
    let res3 = run_macos_direct(&repo, &work_dir, &cas_dir, "ScriptEnvApp", env_v2)
        .expect("rebuild with changed NODE_BINARY=v2 must succeed");
    assert_eq!(
        exec_app_stdout(&res3.app_path, "ScriptEnvApp"),
        "node-bundle-v2"
    );
    let runs_after_3 = fs::read_to_string(&run_log).unwrap().lines().count();
    assert_eq!(
        runs_after_3, 2,
        "changing NODE_BINARY in script_env must invalidate script phase cache"
    );
}

#[test]
fn direct_swift_spm_emits_objc_header_and_modulemap_for_objc_consumer() {
    // Holds the environment lock: this build reads XCLOOM_DIRECT_EXPLICIT_MODULES.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("interop-repo");
    let xp = repo.join("InteropApp.xcodeproj");
    let pkg_dir = repo.join("Packages/InteropPkg");

    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/SwiftInterop")).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/ObjCConsumer/include")).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "InteropPkg",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "ObjCConsumer", targets: ["ObjCConsumer"]),
        .library(name: "SwiftInterop", targets: ["SwiftInterop"]),
    ],
    targets: [
        .target(name: "SwiftInterop"),
        .target(name: "ObjCConsumer", dependencies: ["SwiftInterop"]),
    ]
)
"#,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("Sources/SwiftInterop/Interop.swift"),
        r#"import Foundation

@objc public protocol FooProvider: AnyObject {
    @objc func greeting() -> String
}

@objc public final class SwiftGreeter: NSObject, FooProvider {
    @objc public override init() {
        super.init()
    }

    @objc public func greeting() -> String {
        "hello-from-swift-interop"
    }
}
"#,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("Sources/ObjCConsumer/include/ObjCConsumer.h"),
        r#"#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSString *XCLoomCallSwiftInterop(void);
NS_ASSUME_NONNULL_END
"#,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("Sources/ObjCConsumer/ObjCConsumer.m"),
        r#"#import "ObjCConsumer.h"
@import SwiftInterop;

NSString *XCLoomCallSwiftInterop(void) {
    id<FooProvider> provider = [[SwiftGreeter alloc] init];
    return [provider greeting];
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import Foundation
import ObjCConsumer
import SwiftInterop

@main
struct InteropAppMain {
    static func main() {
        let fromObjC = XCLoomCallSwiftInterop()
        let direct = SwiftGreeter().greeting()
        assert(fromObjC == direct)
        print(fromObjC)
    }
}
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Main.swift"; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		LPKG = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/InteropPkg"; };
		PD01 = { isa = XCSwiftPackageProductDependency; package = LPKG; productName = ObjCConsumer; };
		PD02 = { isa = XCSwiftPackageProductDependency; package = LPKG; productName = SwiftInterop; };
		APPREF = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = InteropApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		GRP = { isa = PBXGroup; children = (F001, APPREF,); sourceTree = "<group>"; };
		SRC = { isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = InteropApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.interopapp;
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				GENERATE_INFOPLIST_FILE = YES;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL = { isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = InteropApp;
			packageProductDependencies = (PD01, PD02,);
			productName = InteropApp;
			productReference = APPREF;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (LPKG,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let cas_dir = td.path().join("cas");
    let work_1 = td.path().join("work-1");

    // 1. Cold build: compiles SwiftInterop (emitting `objc/SwiftInterop-Swift.h` +
    //    `objc/module.modulemap`), then ObjCConsumer (`@import SwiftInterop;`), then InteropApp.
    let res1 = run_macos_direct(&repo, &work_1, &cas_dir, "InteropApp", BTreeMap::new())
        .expect("Direct build of SwiftInterop + ObjCConsumer (@import SwiftInterop) must succeed");
    assert!(res1.compiled_spm_targets >= 2);
    verify_codesign_strict(&res1.app_path);
    assert_eq!(
        exec_app_stdout(&res1.app_path, "InteropApp"),
        "hello-from-swift-interop"
    );

    // 2. Warm CAS build in a fresh empty work dir: restores cached SwiftInterop (including
    //    `objc/SwiftInterop-Swift.h` + `objc/module.modulemap`) and ObjCConsumer cleanly!
    let work_2 = td.path().join("work-2");
    let res2 = run_macos_direct(&repo, &work_2, &cas_dir, "InteropApp", BTreeMap::new())
        .expect("Warm CAS build of SwiftInterop + ObjCConsumer must succeed");
    assert!(
        res2.cached_spm_targets >= 2,
        "expected cached SPM targets on warm CAS build, got compiled={} cached={}",
        res2.compiled_spm_targets,
        res2.cached_spm_targets
    );
    verify_codesign_strict(&res2.app_path);
    assert_eq!(
        exec_app_stdout(&res2.app_path, "InteropApp"),
        "hello-from-swift-interop"
    );
}

#[test]
fn direct_spm_coredata_momc_generate_class_and_momd_oracle() {
    // Holds the environment lock: this build reads XCLOOM_DIRECT_EXPLICIT_MODULES.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("coredata-spm-repo");
    let xp = repo.join("CoreDataApp.xcodeproj");
    let pkg_dir = repo.join("Packages/CoreDataKit");
    let model_dir = pkg_dir.join("Sources/CoreDataKit/Resources/SampleModel.xcdatamodeld");
    let ver_dir = model_dir.join("SampleModel.xcdatamodel");

    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(&ver_dir).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CoreDataKit",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "CoreDataKit", targets: ["CoreDataKit"]),
    ],
    targets: [
        .target(
            name: "CoreDataKit",
            resources: [.process("Resources")]
        ),
    ]
)
"#,
    )
    .unwrap();

    fs::write(
        model_dir.join(".xccurrentversion"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>_XCCurrentVersionName</key>
    <string>SampleModel.xcdatamodel</string>
</dict>
</plist>
"#,
    )
    .unwrap();

    fs::write(
        ver_dir.join("contents"),
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<model type="com.apple.IDECoreDataModeler.DataModel" documentVersion="1.0" lastSavedToolsVersion="22758" systemVersion="23F79" minimumToolsVersion="Automatic" sourceLanguage="Swift" usedWithSwiftData="YES" userDefinedModelVersionIdentifier="">
    <entity name="CDPage" representedClassName="CDPage" syncable="YES" codeGenerationType="class">
        <attribute name="title" optional="YES" attributeType="String"/>
    </entity>
</model>
"#,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("Sources/CoreDataKit/PageStore.swift"),
        r#"import Foundation
import CoreData

public enum PageStore {
    public static func verifyGeneratedModel() -> String {
        guard let momdURL = Bundle.module.url(forResource: "SampleModel", withExtension: "momd"),
              let model = NSManagedObjectModel(contentsOf: momdURL) else {
            return "MISSING_MOMD"
        }
        let container = NSPersistentContainer(name: "SampleModel", managedObjectModel: model)
        let desc = NSPersistentStoreDescription()
        desc.type = NSInMemoryStoreType
        container.persistentStoreDescriptions = [desc]
        var loadErr: Error?
        container.loadPersistentStores { _, err in loadErr = err }
        if let loadErr {
            return "LOAD_ERR:\(loadErr)"
        }
        let ctx = container.viewContext
        let page = CDPage(context: ctx)
        page.title = "WikipediaDirect"
        return "\(String(describing: type(of: page))):\(page.title ?? "")"
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import Foundation
import CoreDataKit

@main
struct CoreDataAppMain {
    static func main() {
        print(PageStore.verifyGeneratedModel())
    }
}
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Main.swift"; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		LPKG = { isa = XCLocalSwiftPackageReference; relativePath = "Packages/CoreDataKit"; };
		PD01 = { isa = XCSwiftPackageProductDependency; package = LPKG; productName = CoreDataKit; };
		APPREF = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = CoreDataApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		GRP = { isa = PBXGroup; children = (F001, APPREF,); sourceTree = "<group>"; };
		SRC = { isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = CoreDataApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.coredataapp;
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				GENERATE_INFOPLIST_FILE = YES;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		CL = { isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = CoreDataApp;
			packageProductDependencies = (PD01,);
			productName = CoreDataApp;
			productReference = APPREF;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (LPKG,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let cas_dir = td.path().join("cas");
    let work_1 = td.path().join("work-1");
    let res1 = run_macos_direct(&repo, &work_1, &cas_dir, "CoreDataApp", BTreeMap::new())
        .expect("Direct build of SwiftPM CoreData codeGenerationType=class target must succeed");
    assert!(res1.compiled_spm_targets >= 1);
    let momd_path = res1
        .app_path
        .join("CoreDataKit_CoreDataKit.bundle/SampleModel.momd");
    assert!(
        momd_path.is_dir(),
        "expected compiled SampleModel.momd inside SPM resource bundle at {}",
        momd_path.display()
    );
    verify_codesign_strict(&res1.app_path);
    assert_eq!(
        exec_app_stdout(&res1.app_path, "CoreDataApp"),
        "CDPage:WikipediaDirect"
    );

    // Warm CAS build in a fresh empty work dir must reuse cached CoreDataKit cleanly!
    let work_2 = td.path().join("work-2");
    let res2 = run_macos_direct(&repo, &work_2, &cas_dir, "CoreDataApp", BTreeMap::new())
        .expect("Warm CAS build of SwiftPM CoreData target must succeed");
    assert!(res2.cached_spm_targets >= 1);
    verify_codesign_strict(&res2.app_path);
    assert_eq!(
        exec_app_stdout(&res2.app_path, "CoreDataApp"),
        "CDPage:WikipediaDirect"
    );
}
