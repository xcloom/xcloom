//! T1 Real-Compiler Metamorphic Soundness & Performance Oracle for:
//! 1. Swift ABI interface-hash boundary pruning (body-only skip + public/layout/`@inlinable` soundness)
//! 2. Cross-worktree Per-File `.o` CAS for Swift (Tier 1 module-interface + Tier 2 `.swiftdeps`)
//! 3. Cross-worktree Per-File `.o` CAS for C/ObjC (`clang -MD -MF` depfile header tracking)
//! 4. Mergeable (`-make_mergeable` / `-merge_framework`) & incremental Debug dynamic linking
//! 5. Local SwiftPM upstream ABI boundary pruning into downstream Xcode app targets
//!
//! Every test invokes real Apple `swift-frontend`/`swiftc`/`clang`/`ld`/`codesign` binaries and
//! executes the resulting macOS arm64 binaries to verify exact runtime output (`Dirty == Cold`).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, MacosDirectBuildOptions, MacosDirectBuildResult,
};
use xcloom_direct::LinuxProjectKind;

fn run_direct_macos_build(
    repo: &Path,
    work_dir: &Path,
    cache_dir: &Path,
    scheme: &str,
    configuration: &str,
) -> MacosDirectBuildResult {
    let mut opts = MacosDirectBuildOptions::new(repo, work_dir, cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::MacOs;
    opts.scheme_or_target = Some(scheme.into());
    opts.configuration = configuration.into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    build_macos_direct(&opts).unwrap_or_else(|e| {
        panic!("direct macOS {configuration} build for '{scheme}' failed: {e:#}")
    })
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

/// Write a 2-target macOS `.xcodeproj` where `AppUI` (application) depends on static library
/// `CoreKit` (`com.apple.product-type.library.static`).
fn write_corekit_appui_pbxproj(repo: &Path, core_files: &[&str], app_files: &[&str]) {
    let mut file_refs = String::new();
    let mut build_files = String::new();
    let mut group_children = String::new();
    let mut core_phase_files = String::new();
    let mut app_phase_files = String::new();

    for (idx, rel) in core_files.iter().enumerate() {
        let fid = format!("CA{:022X}", idx + 1);
        let bid = format!("CB{:022X}", idx + 1);
        file_refs.push_str(&format!(
            "\t\t{fid} = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
        ));
        build_files.push_str(&format!(
            "\t\t{bid} = {{ isa = PBXBuildFile; fileRef = {fid}; }};\n"
        ));
        group_children.push_str(&format!("\t\t\t\t{fid},\n"));
        core_phase_files.push_str(&format!("\t\t\t\t{bid},\n"));
    }
    for (idx, rel) in app_files.iter().enumerate() {
        let fid = format!("AA{:022X}", idx + 1);
        let bid = format!("AB{:022X}", idx + 1);
        file_refs.push_str(&format!(
            "\t\t{fid} = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
        ));
        build_files.push_str(&format!(
            "\t\t{bid} = {{ isa = PBXBuildFile; fileRef = {fid}; }};\n"
        ));
        group_children.push_str(&format!("\t\t\t\t{fid},\n"));
        app_phase_files.push_str(&format!("\t\t\t\t{bid},\n"));
    }

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
{build_files}{file_refs}		DD0000000000000000000001 = {{ isa = PBXFileReference; explicitFileType = archive.ar; includeInIndex = 0; path = libCoreKit.a; sourceTree = BUILT_PRODUCTS_DIR; }};
		DD0000000000000000000002 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = AppUI.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
{group_children}				DD0000000000000000000001,
				DD0000000000000000000002,
			);
			sourceTree = "<group>";
		}};
		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{core_phase_files}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000002 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{app_phase_files}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		550000000000000000000001 = {{
			isa = PBXContainerItemProxy;
			containerPortal = 440000000000000000000001;
			proxyType = 1;
			remoteGlobalIDString = 330000000000000000000001;
			remoteInfo = CoreKit;
		}};
		550000000000000000000002 = {{
			isa = PBXTargetDependency;
			target = 330000000000000000000001;
			targetProxy = 550000000000000000000001;
		}};
		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = CoreKit;
				PRODUCT_MODULE_NAME = CoreKit;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.corekit";
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		110000000000000000000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = AppUI;
				PRODUCT_MODULE_NAME = AppUI;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.appui";
				GENERATE_INFOPLIST_FILE = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		220000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000003 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000003, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, );
			dependencies = ();
			name = CoreKit;
			productName = CoreKit;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.library.static";
		}};
		330000000000000000000002 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000003;
			buildPhases = ( FF0000000000000000000002, );
			dependencies = ( 550000000000000000000002, );
			name = AppUI;
			productName = AppUI;
			productReference = DD0000000000000000000002;
			productType = "com.apple.product-type.application";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, 330000000000000000000002, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );
    let proj_dir = repo.join("AbiDemo.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn swift_abi_pruning_body_only_edit_skips_downstream_and_runs_updated_binary() {
    let mut env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("CoreKit")).unwrap();
    fs::create_dir_all(repo.join("AppUI")).unwrap();

    fs::write(
        repo.join("CoreKit/CoreAPI.swift"),
        r#"public func coreGreetingValue() -> Int {
    return coreHelperBase() + 100
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("CoreKit/CoreHelper.swift"),
        r#"internal func coreHelperBase() -> Int {
    return 7
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("AppUI/Printer.swift"),
        r#"import CoreKit
func renderOutput() -> String {
    return "CORE_VAL=\(coreGreetingValue())"
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("AppUI/main.swift"),
        r#"print(renderOutput())
"#,
    )
    .unwrap();
    write_corekit_appui_pbxproj(
        &repo,
        &["CoreKit/CoreAPI.swift", "CoreKit/CoreHelper.swift"],
        &["AppUI/Printer.swift", "AppUI/main.swift"],
    );

    // Build 1: cold
    let r1 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(r1.compiled_swift_targets, 2);
    assert_eq!(r1.abi_pruned_targets, 0);
    verify_codesign_strict(&r1.app_path);
    assert_eq!(exec_app_stdout(&r1.app_path, "AppUI"), "CORE_VAL=107");

    // Build 2: body-only edit in CoreKit/CoreAPI.swift (adds local struct + closure + new return)
    fs::write(
        repo.join("CoreKit/CoreAPI.swift"),
        r#"public func coreGreetingValue() -> Int {
    struct LocalAdder { let delta: Int }
    let fn = { (x: Int) in x + LocalAdder(delta: 250).delta }
    return fn(coreHelperBase())
}
"#,
    )
    .unwrap();

    let r2 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(
        r2.compiled_swift_targets, 1,
        "only upstream CoreKit should recompile; downstream AppUI must be ABI-pruned"
    );
    assert_eq!(r2.cached_swift_targets, 1);
    assert!(
        r2.abi_pruned_targets >= 1,
        "expected abi_pruned_targets >= 1, got {}",
        r2.abi_pruned_targets
    );
    assert_eq!(
        r2.perfile_o_hits, 1,
        "unchanged CoreHelper.o should be restored from per-file CAS via clonefile"
    );
    assert_eq!(
        r2.perfile_o_misses, 1,
        "only edited CoreAPI.swift should invoke swift-frontend -c"
    );
    verify_codesign_strict(&r2.app_path);
    assert_eq!(exec_app_stdout(&r2.app_path, "AppUI"), "CORE_VAL=257");

    // Build 3: verify XCLOOM_DIRECT_ABI_PRUNE=0 disables pruning cleanly
    {
        env.set("XCLOOM_DIRECT_ABI_PRUNE", "0");
        fs::write(
            repo.join("CoreKit/CoreAPI.swift"),
            r#"public func coreGreetingValue() -> Int {
    return coreHelperBase() + 300
}
"#,
        )
        .unwrap();
        let r3 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
        assert_eq!(
            r3.abi_pruned_targets, 0,
            "XCLOOM_DIRECT_ABI_PRUNE=0 must disable ABI pruning"
        );
        assert_eq!(
            r3.compiled_swift_targets, 2,
            "both CoreKit and AppUI must recompile when ABI pruning is disabled"
        );
        assert_eq!(exec_app_stdout(&r3.app_path, "AppUI"), "CORE_VAL=307");
    }
}

#[test]
fn swift_abi_pruning_soundness_forces_downstream_recompile_on_api_layout_and_inlinable_edits() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("CoreKit")).unwrap();
    fs::create_dir_all(repo.join("AppUI")).unwrap();

    fs::write(
        repo.join("CoreKit/CoreAPI.swift"),
        r#"public struct Box {
    public var a: Int
    private var hidden: Int = 7
    public init(a: Int) { self.a = a }
    public func total() -> Int { a + hidden }
}

@inlinable
public func fastMath(_ x: Int) -> Int {
    return x * 2
}

public func computeBox(_ b: Box) -> Int {
    return b.total()
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("AppUI/main.swift"),
        r#"import CoreKit
let b = Box(a: 10)
print("SIZE=\(MemoryLayout<Box>.size) MATH=\(fastMath(10)) COMPUTE=\(computeBox(b))")
"#,
    )
    .unwrap();
    write_corekit_appui_pbxproj(&repo, &["CoreKit/CoreAPI.swift"], &["AppUI/main.swift"]);

    let r1 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(r1.compiled_swift_targets, 2);
    assert_eq!(
        exec_app_stdout(&r1.app_path, "AppUI"),
        "SIZE=16 MATH=20 COMPUTE=17"
    );

    // Mutation A: @inlinable body operator edit (`x * 2` -> `x + 2`) MUST invalidate downstream!
    fs::write(
        repo.join("CoreKit/CoreAPI.swift"),
        r#"public struct Box {
    public var a: Int
    private var hidden: Int = 7
    public init(a: Int) { self.a = a }
    public func total() -> Int { a + hidden }
}

@inlinable
public func fastMath(_ x: Int) -> Int {
    return x + 2
}

public func computeBox(_ b: Box) -> Int {
    return b.total()
}
"#,
    )
    .unwrap();
    let r2 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(
        r2.abi_pruned_targets, 0,
        "@inlinable body edit MUST NOT be ABI-pruned"
    );
    assert_eq!(
        r2.compiled_swift_targets, 2,
        "downstream AppUI MUST recompile on @inlinable body edit"
    );
    let out2 = exec_app_stdout(&r2.app_path, "AppUI");
    assert_eq!(out2, "SIZE=16 MATH=12 COMPUTE=17");

    // Mutation B: private stored property added to non-resilient struct MUST invalidate downstream!
    fs::write(
        repo.join("CoreKit/CoreAPI.swift"),
        r#"public struct Box {
    public var a: Int
    private var hidden: Int = 7
    private var extra: Int = 99
    public init(a: Int) { self.a = a }
    public func total() -> Int { a + hidden + extra }
}

@inlinable
public func fastMath(_ x: Int) -> Int {
    return x + 2
}

public func computeBox(_ b: Box) -> Int {
    return b.total()
}
"#,
    )
    .unwrap();
    let r3 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(
        r3.abi_pruned_targets, 0,
        "adding stored property to non-resilient struct MUST NOT be ABI-pruned"
    );
    assert_eq!(
        r3.compiled_swift_targets, 2,
        "downstream AppUI MUST recompile on stored property layout change"
    );
    let out3 = exec_app_stdout(&r3.app_path, "AppUI");
    assert_eq!(out3, "SIZE=24 MATH=12 COMPUTE=116");

    // Mutation C: public function signature change (added defaulted parameter) MUST invalidate!
    fs::write(
        repo.join("CoreKit/CoreAPI.swift"),
        r#"public struct Box {
    public var a: Int
    private var hidden: Int = 7
    private var extra: Int = 99
    public init(a: Int) { self.a = a }
    public func total() -> Int { a + hidden + extra }
}

@inlinable
public func fastMath(_ x: Int) -> Int {
    return x + 2
}

public func computeBox(_ b: Box, bonus: Int = 5) -> Int {
    return b.total() + bonus
}
"#,
    )
    .unwrap();
    let r4 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(
        r4.abi_pruned_targets, 0,
        "public signature change MUST NOT be ABI-pruned"
    );
    assert_eq!(r4.compiled_swift_targets, 2);
    let out4 = exec_app_stdout(&r4.app_path, "AppUI");
    assert_eq!(out4, "SIZE=24 MATH=12 COMPUTE=121");

    // Metamorphic check: clean cold build produces identical output.
    let cold_work = td.path().join("cold-work");
    let cold_cas = td.path().join("cold-cas");
    let r_cold = run_direct_macos_build(&repo, &cold_work, &cold_cas, "AppUI", "Debug");
    assert_eq!(exec_app_stdout(&r_cold.app_path, "AppUI"), out4);
}

fn write_single_app_pbxproj(
    repo: &Path,
    app_name: &str,
    sources: &[(&str, &str)], // (rel_path, lastKnownFileType)
    bridging_header: Option<&str>,
    header_dirs: &[&str],
) {
    let mut file_refs = String::new();
    let mut build_files = String::new();
    let mut group_children = String::new();
    let mut phase_files = String::new();
    for (idx, (rel, ftype)) in sources.iter().enumerate() {
        let fid = format!("FA{:022X}", idx + 1);
        let bid = format!("FB{:022X}", idx + 1);
        file_refs.push_str(&format!(
            "\t\t{fid} = {{ isa = PBXFileReference; lastKnownFileType = {ftype}; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
        ));
        build_files.push_str(&format!(
            "\t\t{bid} = {{ isa = PBXBuildFile; fileRef = {fid}; }};\n"
        ));
        group_children.push_str(&format!("\t\t\t\t{fid},\n"));
        phase_files.push_str(&format!("\t\t\t\t{bid},\n"));
    }
    let bh_setting = bridging_header
        .map(|h| format!("\t\t\t\tSWIFT_OBJC_BRIDGING_HEADER = \"{h}\";\n"))
        .unwrap_or_default();
    let hdr_setting = if header_dirs.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = header_dirs.iter().map(|d| format!("\"{d}\"")).collect();
        format!("\t\t\t\tHEADER_SEARCH_PATHS = ( {} );\n", items.join(", "))
    };
    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
{build_files}{file_refs}		DD0000000000000000000001 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = {app_name}.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
{group_children}				DD0000000000000000000001,
			);
			sourceTree = "<group>";
		}};
		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{phase_files}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = {app_name};
				PRODUCT_MODULE_NAME = {app_name};
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.perfiledemo";
				GENERATE_INFOPLIST_FILE = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
{bh_setting}{hdr_setting}			}};
			name = Debug;
		}};
		220000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, );
			dependencies = ();
			name = {app_name};
			productName = {app_name};
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );
    let proj_dir = repo.join(format!("{app_name}.xcodeproj"));
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

fn seed_5file_swift_wt(wt: &Path) {
    fs::create_dir_all(wt.join("Src")).unwrap();
    fs::write(
        wt.join("Src/Alpha.swift"),
        r#"struct SharedData {
    var x: Int
}
enum Alpha {
    static func run() -> Int { 10 }
}
"#,
    )
    .unwrap();
    fs::write(
        wt.join("Src/Beta.swift"),
        r#"enum Beta {
    static func run() -> String {
        let d = SharedData(x: 20)
        return "\(d.x):\(MemoryLayout<SharedData>.size)"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        wt.join("Src/Gamma.swift"),
        r#"enum Gamma {
    static func run() -> Int { 30 }
}
"#,
    )
    .unwrap();
    fs::write(
        wt.join("Src/Delta.swift"),
        r#"enum Delta {
    static func run() -> Int { 40 }
}
"#,
    )
    .unwrap();
    fs::write(
        wt.join("Src/main.swift"),
        r#"print("OUT=\(Alpha.run()),\(Beta.run()),\(Gamma.run()),\(Delta.run())")
"#,
    )
    .unwrap();
    write_single_app_pbxproj(
        wt,
        "PerFileApp",
        &[
            ("Src/Alpha.swift", "sourcecode.swift"),
            ("Src/Beta.swift", "sourcecode.swift"),
            ("Src/Gamma.swift", "sourcecode.swift"),
            ("Src/Delta.swift", "sourcecode.swift"),
            ("Src/main.swift", "sourcecode.swift"),
        ],
        None,
        &[],
    );
}

#[test]
fn perfile_swift_cas_cross_worktree_restores_unchanged_objects_and_tracks_dependents() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("shared-cas");

    // Cold build in wt1
    let wt1 = td.path().join("wt1");
    seed_5file_swift_wt(&wt1);
    let r1 = run_direct_macos_build(&wt1, &td.path().join("w1"), &cas, "PerFileApp", "Debug");
    assert_eq!(r1.perfile_o_hits, 0);
    assert_eq!(r1.perfile_o_misses, 5);
    assert_eq!(
        exec_app_stdout(&r1.app_path, "PerFileApp"),
        "OUT=10,20:8,30,40"
    );

    // Edit 1 (body-only edit in Gamma.swift) in brand-new worktree wt2 with empty work_dir
    let wt2 = td.path().join("worktree-two-longer-path");
    seed_5file_swift_wt(&wt2);
    fs::write(
        wt2.join("Src/Gamma.swift"),
        "enum Gamma {\n    static func run() -> Int { 33 }\n}\n",
    )
    .unwrap();
    let r2 = run_direct_macos_build(&wt2, &td.path().join("w2"), &cas, "PerFileApp", "Debug");
    assert_eq!(
        r2.perfile_o_hits, 4,
        "4 unchanged .o files must restore from CAS via clonefile in fresh worktree wt2"
    );
    assert_eq!(r2.perfile_o_misses, 1, "only Gamma.swift should compile");
    assert_eq!(
        exec_app_stdout(&r2.app_path, "PerFileApp"),
        "OUT=10,20:8,33,40"
    );

    // Edit 2 (Tier 2 .swiftdeps: append new unreferenced public let in Delta.swift) in fresh wt3
    let wt3 = td.path().join("wt3-tier2");
    seed_5file_swift_wt(&wt3);
    fs::write(
        wt3.join("Src/Delta.swift"),
        "enum Delta {\n    static func run() -> Int { 44 }\n}\npublic let brandNewUnreferencedDecl = \"ok\"\n",
    )
    .unwrap();
    let r3 = run_direct_macos_build(&wt3, &td.path().join("w3"), &cas, "PerFileApp", "Debug");
    assert_eq!(
        r3.perfile_o_hits, 4,
        "Tier 2 .swiftdeps must keep all 4 unrelated files as CAS hits across fresh worktree"
    );
    assert_eq!(r3.perfile_o_misses, 1, "only Delta.swift should compile");
    assert_eq!(
        exec_app_stdout(&r3.app_path, "PerFileApp"),
        "OUT=10,20:8,30,44"
    );

    // Edit 3 (intra-module stored-property layout soundness: add stored property to SharedData in
    // Alpha.swift). Since #180 hashes all nominal stored properties into the whole-module ABI
    // supplement to guarantee non-resilient layout soundness (including private stored properties
    // omitted from ABIRoot), this fail-closed invalidates the target's per-file CAS and forces
    // Alpha.swift and dependent Beta.swift to recompile with the new 16-byte layout (whereas
    // Edit 2 above proves non-layout public decl additions keep 4/4 unrelated Tier-2 CAS hits).
    let wt4 = td.path().join("wt4-layout");
    seed_5file_swift_wt(&wt4);
    fs::write(
        wt4.join("Src/Alpha.swift"),
        r#"struct SharedData {
    var x: Int
    var y: Int = 5
}
enum Alpha {
    static func run() -> Int { 10 }
}
"#,
    )
    .unwrap();
    let r4 = run_direct_macos_build(&wt4, &td.path().join("w4"), &cas, "PerFileApp", "Debug");
    assert!(
        r4.perfile_o_misses >= 2,
        "Alpha.swift AND dependent Beta.swift must both recompile on stored-property layout change (got misses={})",
        r4.perfile_o_misses
    );
    let out4 = exec_app_stdout(&r4.app_path, "PerFileApp");
    assert_eq!(out4, "OUT=10,20:16,30,40");

    // Metamorphic check against clean cold build
    let r_cold = run_direct_macos_build(
        &wt4,
        &td.path().join("w4-cold"),
        &td.path().join("cold-cas"),
        "PerFileApp",
        "Debug",
    );
    assert_eq!(exec_app_stdout(&r_cold.app_path, "PerFileApp"), out4);
}

fn seed_c_depfile_wt(wt: &Path, val_a: i32) {
    fs::create_dir_all(wt.join("C")).unwrap();
    fs::write(wt.join("C/hdr_a.h"), format!("#define VAL_A {val_a}\n")).unwrap();
    fs::write(wt.join("C/hdr_b.h"), "#define VAL_B 20\n").unwrap();
    fs::write(
        wt.join("C/Bridge.h"),
        "int get_a(void);\nint get_b(void);\nint get_c(void);\n",
    )
    .unwrap();
    fs::write(
        wt.join("C/a.c"),
        "#include \"hdr_a.h\"\nint get_a(void) { return VAL_A; }\n",
    )
    .unwrap();
    fs::write(
        wt.join("C/b.c"),
        "#include \"hdr_b.h\"\nint get_b(void) { return VAL_B; }\n",
    )
    .unwrap();
    fs::write(wt.join("C/c.c"), "int get_c(void) { return 30; }\n").unwrap();
    fs::write(
        wt.join("C/main.swift"),
        "print(\"C=\\(get_a()),\\(get_b()),\\(get_c())\")\n",
    )
    .unwrap();
    write_single_app_pbxproj(
        wt,
        "CDepApp",
        &[
            ("C/a.c", "sourcecode.c.c"),
            ("C/b.c", "sourcecode.c.c"),
            ("C/c.c", "sourcecode.c.c"),
            ("C/main.swift", "sourcecode.swift"),
        ],
        Some("C/Bridge.h"),
        &["$(SRCROOT)/C"],
    );
}

#[test]
fn perfile_c_objc_depfile_cas_tracks_included_headers_cross_worktree() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let cas = td.path().join("shared-cas");

    let wt1 = td.path().join("c-wt1");
    seed_c_depfile_wt(&wt1, 10);
    let r1 = run_direct_macos_build(&wt1, &td.path().join("w1"), &cas, "CDepApp", "Debug");
    assert_eq!(exec_app_stdout(&r1.app_path, "CDepApp"), "C=10,20,30");

    // Brand-new worktree wt2 edits ONLY hdr_a.h (included only by a.c):
    // b.c and c.c must hit per-file C CAS across worktrees, while a.c MUST recompile!
    let wt2 = td.path().join("c-worktree-two");
    seed_c_depfile_wt(&wt2, 99);
    let r2 = run_direct_macos_build(&wt2, &td.path().join("w2"), &cas, "CDepApp", "Debug");
    assert!(
        r2.perfile_o_hits >= 2,
        "b.c and c.c must hit per-file C depfile CAS across worktrees (got hits={})",
        r2.perfile_o_hits
    );
    assert!(
        r2.perfile_o_misses >= 1,
        "a.c must recompile when its included hdr_a.h changes (got misses={})",
        r2.perfile_o_misses
    );
    let out2 = exec_app_stdout(&r2.app_path, "CDepApp");
    assert_eq!(out2, "C=99,20,30");
}

fn write_mergeable_framework_pbxproj(repo: &Path) {
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		CA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "MergeCore/MergeAPI.swift"; sourceTree = "<group>"; };
		CB0000000000000000000001 = { isa = PBXBuildFile; fileRef = CA0000000000000000000001; };
		AA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "MergeHost/main.swift"; sourceTree = "<group>"; };
		AB0000000000000000000001 = { isa = PBXBuildFile; fileRef = AA0000000000000000000001; };
		DD0000000000000000000001 = { isa = PBXFileReference; explicitFileType = wrapper.framework; includeInIndex = 0; path = MergeCore.framework; sourceTree = BUILT_PRODUCTS_DIR; };
		DD0000000000000000000002 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = MergeHost.app; sourceTree = BUILT_PRODUCTS_DIR; };
		EE0000000000000000000001 = {
			isa = PBXGroup;
			children = (
				CA0000000000000000000001,
				AA0000000000000000000001,
				DD0000000000000000000001,
				DD0000000000000000000002,
			);
			sourceTree = "<group>";
		};
		FF0000000000000000000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( CB0000000000000000000001, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		FF0000000000000000000002 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		550000000000000000000001 = {
			isa = PBXContainerItemProxy;
			containerPortal = 440000000000000000000001;
			proxyType = 1;
			remoteGlobalIDString = 330000000000000000000001;
			remoteInfo = MergeCore;
		};
		550000000000000000000002 = {
			isa = PBXTargetDependency;
			target = 330000000000000000000001;
			targetProxy = 550000000000000000000001;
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
		110000000000000000000004 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			};
			name = Release;
		};
		110000000000000000000002 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = MergeCore;
				PRODUCT_MODULE_NAME = MergeCore;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.mergecore";
				DEFINES_MODULE = YES;
				MERGEABLE_LIBRARY = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			};
			name = Debug;
		};
		110000000000000000000005 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = MergeCore;
				PRODUCT_MODULE_NAME = MergeCore;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.mergecore";
				DEFINES_MODULE = YES;
				MERGEABLE_LIBRARY = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			};
			name = Release;
		};
		110000000000000000000003 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = MergeHost;
				PRODUCT_MODULE_NAME = MergeHost;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.mergehost";
				GENERATE_INFOPLIST_FILE = YES;
				MERGED_BINARY_TYPE = automatic;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			};
			name = Debug;
		};
		110000000000000000000006 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = MergeHost;
				PRODUCT_MODULE_NAME = MergeHost;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.mergehost";
				GENERATE_INFOPLIST_FILE = YES;
				MERGED_BINARY_TYPE = automatic;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			};
			name = Release;
		};
		220000000000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, 110000000000000000000004, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		220000000000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, 110000000000000000000005, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		220000000000000000000003 = {
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000003, 110000000000000000000006, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		330000000000000000000001 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, );
			dependencies = ();
			name = MergeCore;
			productName = MergeCore;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.framework";
		};
		330000000000000000000002 = {
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000003;
			buildPhases = ( FF0000000000000000000002, );
			dependencies = ( 550000000000000000000002, );
			name = MergeHost;
			productName = MergeHost;
			productReference = DD0000000000000000000002;
			productType = "com.apple.product-type.application";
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
    let proj_dir = repo.join("MergeDemo.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn mergeable_and_incremental_debug_linking_codesigns_and_runs_cleanly() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("MergeCore")).unwrap();
    fs::create_dir_all(repo.join("MergeHost")).unwrap();
    fs::write(
        repo.join("MergeCore/MergeAPI.swift"),
        "public func mergeableValue() -> Int { 111 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("MergeHost/main.swift"),
        "import MergeCore\nprint(\"MERGE=\\(mergeableValue())\")\n",
    )
    .unwrap();
    write_mergeable_framework_pbxproj(&repo);

    // Debug build 1: framework is built with `-make_mergeable` and embedded dynamically.
    let r1 = run_direct_macos_build(&repo, &work, &cas, "MergeHost", "Debug");
    assert!(
        r1.app_path.join("Frameworks/MergeCore.framework").is_dir(),
        "Debug automatic mergeable build must keep MergeCore.framework embedded dynamically"
    );
    verify_codesign_strict(&r1.app_path);
    assert_eq!(exec_app_stdout(&r1.app_path, "MergeHost"), "MERGE=111");

    // Debug build 2: body-only edit inside MergeCore.framework skips BOTH MergeHost Swift compile
    // AND MergeHost relink (via Mach-O dynamic export-surface digest), updates the embedded
    // framework, passes strict codesign verification, and runs with the updated return value!
    fs::write(
        repo.join("MergeCore/MergeAPI.swift"),
        "public func mergeableValue() -> Int { 222 }\n",
    )
    .unwrap();
    let r2 = run_direct_macos_build(&repo, &work, &cas, "MergeHost", "Debug");
    assert_eq!(r2.compiled_swift_targets, 1);
    assert_eq!(r2.cached_swift_targets, 1);
    assert!(r2.abi_pruned_targets >= 1);
    verify_codesign_strict(&r2.app_path);
    assert_eq!(exec_app_stdout(&r2.app_path, "MergeHost"), "MERGE=222");

    // Release build: `MERGED_BINARY_TYPE = automatic` merges MergeCore into MergeHost via
    // `-merge_framework` and omits the redundant embedded MergeCore.framework bundle.
    let rel_work = td.path().join("work-rel");
    let r_rel = run_direct_macos_build(&repo, &rel_work, &cas, "MergeHost", "Release");
    assert!(
        !r_rel.app_path.join("Frameworks/MergeCore.framework").exists(),
        "Release automatic merged build must merge MergeCore into host executable and skip embedding it"
    );
    verify_codesign_strict(&r_rel.app_path);
    assert_eq!(exec_app_stdout(&r_rel.app_path, "MergeHost"), "MERGE=222");
}

#[test]
fn spm_upstream_abi_pruning_body_edit_skips_downstream_app_and_runs_updated() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("CorePkg/Sources/CoreLib")).unwrap();
    fs::create_dir_all(repo.join("SpmApp")).unwrap();

    fs::write(
        repo.join("CorePkg/Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "CorePkg",
    platforms: [.macOS(.v14)],
    products: [.library(name: "CoreLib", targets: ["CoreLib"])],
    targets: [.target(name: "CoreLib")]
)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("CorePkg/Sources/CoreLib/Core.swift"),
        "public func spmCoreAnswer() -> Int { 42 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("CorePkg/Sources/CoreLib/Extra.swift"),
        "internal func spmExtraOffset() -> Int { 10 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("SpmApp/main.swift"),
        "import CoreLib\nprint(\"SPM=\\(spmCoreAnswer())\")\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		AA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "SpmApp/main.swift"; sourceTree = "<group>"; };
		AB0000000000000000000001 = { isa = PBXBuildFile; fileRef = AA0000000000000000000001; };
		DD0000000000000000000001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SpmApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		EE0000000000000000000001 = {
			isa = PBXGroup;
			children = ( AA0000000000000000000001, DD0000000000000000000001, );
			sourceTree = "<group>";
		};
		FF0000000000000000000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		660000000000000000000001 = {
			isa = XCLocalSwiftPackageReference;
			relativePath = CorePkg;
		};
		660000000000000000000002 = {
			isa = XCSwiftPackageProductDependency;
			package = 660000000000000000000001;
			productName = CoreLib;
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
				PRODUCT_NAME = SpmApp;
				PRODUCT_MODULE_NAME = SpmApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.spmapp";
				GENERATE_INFOPLIST_FILE = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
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
			dependencies = ();
			packageProductDependencies = ( 660000000000000000000002, );
			name = SpmApp;
			productName = SpmApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		};
		440000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			packageReferences = ( 660000000000000000000001, );
			targets = ( 330000000000000000000001, );
		};
	};
	rootObject = 440000000000000000000001;
}
"#;
    fs::create_dir_all(repo.join("SpmDemo.xcodeproj")).unwrap();
    fs::write(repo.join("SpmDemo.xcodeproj/project.pbxproj"), pbx).unwrap();

    let r1 = run_direct_macos_build(&repo, &work, &cas, "SpmApp", "Debug");
    assert_eq!(r1.compiled_spm_targets, 1);
    assert_eq!(r1.compiled_swift_targets, 1);
    verify_codesign_strict(&r1.app_path);
    assert_eq!(exec_app_stdout(&r1.app_path, "SpmApp"), "SPM=42");

    // Body-only edit inside local SwiftPM package CoreLib/Core.swift
    fs::write(
        repo.join("CorePkg/Sources/CoreLib/Core.swift"),
        "public func spmCoreAnswer() -> Int { 67 + spmExtraOffset() }\n",
    )
    .unwrap();
    let r2 = run_direct_macos_build(&repo, &work, &cas, "SpmApp", "Debug");
    assert_eq!(r2.compiled_spm_targets, 1, "CoreLib must recompile");
    assert_eq!(
        r2.compiled_swift_targets, 0,
        "downstream SpmApp must skip Swift recompile via ABI pruning"
    );
    assert_eq!(r2.cached_swift_targets, 1);
    assert!(
        r2.abi_pruned_targets >= 1,
        "expected abi_pruned_targets >= 1, got {}",
        r2.abi_pruned_targets
    );
    assert_eq!(
        r2.perfile_o_hits, 1,
        "unchanged Extra.swift .o in CoreLib should restore from per-file CAS"
    );
    assert_eq!(r2.perfile_o_misses, 1);
    verify_codesign_strict(&r2.app_path);
    assert_eq!(exec_app_stdout(&r2.app_path, "SpmApp"), "SPM=77");
}

fn write_corekit_appui_dual_config_pbxproj(
    repo: &Path,
    core_files: &[&str],
    app_files: &[&str],
    enable_testability: bool,
) {
    let mut file_refs = String::new();
    let mut build_files = String::new();
    let mut group_children = String::new();
    let mut core_phase_files = String::new();
    let mut app_phase_files = String::new();

    for (idx, rel) in core_files.iter().enumerate() {
        let fid = format!("CA{:022X}", idx + 1);
        let bid = format!("CB{:022X}", idx + 1);
        file_refs.push_str(&format!(
            "\t\t{fid} = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
        ));
        build_files.push_str(&format!(
            "\t\t{bid} = {{ isa = PBXBuildFile; fileRef = {fid}; }};\n"
        ));
        group_children.push_str(&format!("\t\t\t\t{fid},\n"));
        core_phase_files.push_str(&format!("\t\t\t\t{bid},\n"));
    }
    for (idx, rel) in app_files.iter().enumerate() {
        let fid = format!("AA{:022X}", idx + 1);
        let bid = format!("AB{:022X}", idx + 1);
        file_refs.push_str(&format!(
            "\t\t{fid} = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
        ));
        build_files.push_str(&format!(
            "\t\t{bid} = {{ isa = PBXBuildFile; fileRef = {fid}; }};\n"
        ));
        group_children.push_str(&format!("\t\t\t\t{fid},\n"));
        app_phase_files.push_str(&format!("\t\t\t\t{bid},\n"));
    }
    let testability_val = if enable_testability { "YES" } else { "NO" };

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
{build_files}{file_refs}		DD0000000000000000000001 = {{ isa = PBXFileReference; explicitFileType = archive.ar; includeInIndex = 0; path = libCoreKit.a; sourceTree = BUILT_PRODUCTS_DIR; }};
		DD0000000000000000000002 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = AppUI.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
{group_children}				DD0000000000000000000001,
				DD0000000000000000000002,
			);
			sourceTree = "<group>";
		}};
		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{core_phase_files}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000002 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{app_phase_files}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		550000000000000000000001 = {{
			isa = PBXContainerItemProxy;
			containerPortal = 440000000000000000000001;
			proxyType = 1;
			remoteGlobalIDString = 330000000000000000000001;
			remoteInfo = CoreKit;
		}};
		550000000000000000000002 = {{
			isa = PBXTargetDependency;
			target = 330000000000000000000001;
			targetProxy = 550000000000000000000001;
		}};
		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		110000000000000000000004 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Release;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = CoreKit;
				PRODUCT_MODULE_NAME = CoreKit;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.corekit";
				ENABLE_TESTABILITY = {testability_val};
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		110000000000000000000005 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = CoreKit;
				PRODUCT_MODULE_NAME = CoreKit;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.corekit";
				ENABLE_TESTABILITY = NO;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Release;
		}};
		110000000000000000000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = AppUI;
				PRODUCT_MODULE_NAME = AppUI;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.appui";
				GENERATE_INFOPLIST_FILE = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Debug;
		}};
		110000000000000000000006 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = AppUI;
				PRODUCT_MODULE_NAME = AppUI;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.appui";
				GENERATE_INFOPLIST_FILE = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
			}};
			name = Release;
		}};
		220000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, 110000000000000000000004, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, 110000000000000000000005, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000003 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000003, 110000000000000000000006, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = ( FF0000000000000000000001, );
			dependencies = ();
			name = CoreKit;
			productName = CoreKit;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.library.static";
		}};
		330000000000000000000002 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000003;
			buildPhases = ( FF0000000000000000000002, );
			dependencies = ( 550000000000000000000002, );
			name = AppUI;
			productName = AppUI;
			productReference = DD0000000000000000000002;
			productType = "com.apple.product-type.application";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, 330000000000000000000002, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );
    let proj_dir = repo.join("VtableDemo.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

#[test]
fn non_resilient_class_fileprivate_method_vtable_soundness_debug_and_release() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work_dbg = td.path().join("work-dbg");
    let work_rel = td.path().join("work-rel");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("CoreKit")).unwrap();
    fs::create_dir_all(repo.join("AppUI")).unwrap();

    let base_v1 = r#"public class Base {
    public init() {}
    public func m1() -> Int { 111 }
    public func m2() -> Int { 222 }
}
"#;
    let base_body_edit = r#"public class Base {
    public init() {}
    public func m1() -> Int { 112 }
    public func m2() -> Int { 222 }
}
"#;
    let base_with_fp = r#"public class Base {
    public init() {}
    fileprivate func fp1() -> Int { 888 }
    fileprivate func fp2() -> Int { 999 }
    public func m1() -> Int { 112 }
    public func m2() -> Int { 222 }
}
"#;
    let sibling_caller = r#"public func callBaseInModule(_ b: Base) -> Int {
    b.m1() + b.m2()
}
"#;
    let app_main = r#"import CoreKit
let b = Base()
print("VT=\(b.m1()),\(b.m2()),\(callBaseInModule(b))")
"#;

    fs::write(repo.join("CoreKit/Base.swift"), base_v1).unwrap();
    fs::write(repo.join("CoreKit/Sibling.swift"), sibling_caller).unwrap();
    fs::write(repo.join("AppUI/main.swift"), app_main).unwrap();
    write_corekit_appui_dual_config_pbxproj(
        &repo,
        &["CoreKit/Base.swift", "CoreKit/Sibling.swift"],
        &["AppUI/main.swift"],
        true,
    );

    // 1. Debug (-Onone -enable-testing) initial build.
    let r1 = run_direct_macos_build(&repo, &work_dbg, &cas, "AppUI", "Debug");
    assert_eq!(exec_app_stdout(&r1.app_path, "AppUI"), "VT=111,222,333");

    // 2. Body-only edit inside `Base.m1()` MUST still prune downstream AppUI!
    fs::write(repo.join("CoreKit/Base.swift"), base_body_edit).unwrap();
    let r2 = run_direct_macos_build(&repo, &work_dbg, &cas, "AppUI", "Debug");
    assert_eq!(
        r2.compiled_swift_targets, 1,
        "body-only edit inside non-final class method must keep downstream AppUI ABI-pruned"
    );
    assert_eq!(r2.cached_swift_targets, 1);
    assert_eq!(exec_app_stdout(&r2.app_path, "AppUI"), "VT=112,222,334");

    // 3. Adding `fileprivate func fp1()` / `fp2()` BEFORE `m1()` shifts vtable slots:
    //    MUST invalidate both downstream AppUI and intra-module Sibling.swift (zero vtable corruption!).
    fs::write(repo.join("CoreKit/Base.swift"), base_with_fp).unwrap();
    let r3 = run_direct_macos_build(&repo, &work_dbg, &cas, "AppUI", "Debug");
    assert_eq!(
        r3.compiled_swift_targets, 2,
        "adding fileprivate methods to non-final class MUST recompile downstream AppUI"
    );
    assert_eq!(
        exec_app_stdout(&r3.app_path, "AppUI"),
        "VT=112,222,334",
        "vtable dispatch must remain exact with zero garbage/deleted-method crash in Debug"
    );

    // 4. Release (-O) build before and after adding `fileprivate func fp1()` / `fp2()`!
    fs::write(repo.join("CoreKit/Base.swift"), base_body_edit).unwrap();
    let rr1 = run_direct_macos_build(&repo, &work_rel, &cas, "AppUI", "Release");
    assert_eq!(exec_app_stdout(&rr1.app_path, "AppUI"), "VT=112,222,334");

    fs::write(repo.join("CoreKit/Base.swift"), base_with_fp).unwrap();
    let rr2 = run_direct_macos_build(&repo, &work_rel, &cas, "AppUI", "Release");
    assert_eq!(
        rr2.compiled_swift_targets, 2,
        "Release build MUST recompile both targets when vtable layout changes"
    );
    assert_eq!(
        exec_app_stdout(&rr2.app_path, "AppUI"),
        "VT=112,222,334",
        "vtable dispatch must remain exact with zero SIGABRT in Release -O"
    );
}

#[test]
fn abi_supplement_soundness_for_objc_enum_magic_defaults_multiline_and_nested_strings() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("CoreKit")).unwrap();
    fs::create_dir_all(repo.join("AppUI")).unwrap();

    let core_v1 = r#"import Foundation

@objc public enum ObjcRawE: Int {
    case a = 1
}

public func magicLoc(_ s: String = "\(#file)") -> String {
    s
}

public func magicTuple(_ p: (String, Int) = (#file, #line)) -> String {
    "\(p.0):\(p.1)"
}

precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}

infix operator +++ :
    CustomPrec

public func +++ (lhs: Int, rhs: Int) -> Int {
    lhs * 10 + rhs
}

public typealias NumPair =
    (
        Int,
        Int
    )

public func nestedStringHolder() -> String {
    return "\(")")"
}

@inlinable public func afterNested() -> Int {
    return 10
}
"#;

    let core_v2 = r#"import Foundation

@objc public enum ObjcRawE: Int {
    case a = 200
}

public func magicLoc(_ s: String = "FIXED_LOC") -> String {
    s
}

public func magicTuple(_ p: (String, Int) = ("FIXED_TUP", 99)) -> String {
    "\(p.0):\(p.1)"
}

precedencegroup CustomPrec {
    associativity: right
    higherThan: AdditionPrecedence
}

infix operator +++ :
    CustomPrec

public func +++ (lhs: Int, rhs: Int) -> Int {
    lhs * 10 + rhs
}

public typealias NumPair =
    (
        Int,
        Int
    )

public func nestedStringHolder() -> String {
    return "\(")")"
}

@inlinable public func afterNested() -> Int {
    return 77
}
"#;

    let app_main = r#"import CoreKit
let e = ObjcRawE.a.rawValue
let loc = magicLoc().hasSuffix("Core.swift") ? "DEF_SRC" : magicLoc()
let tup = magicTuple().contains("Core.swift:") ? "TUP_SRC" : magicTuple()
let prec = 1 +++ 2 +++ 3
let pair: NumPair = (4, 5)
print("HOLES=\(e)|\(loc)|\(tup)|\(prec)|\(pair.0 + pair.1)|\(afterNested())")
"#;

    fs::write(repo.join("CoreKit/Core.swift"), core_v1).unwrap();
    fs::write(repo.join("AppUI/main.swift"), app_main).unwrap();
    write_corekit_appui_pbxproj(&repo, &["CoreKit/Core.swift"], &["AppUI/main.swift"]);

    let r1 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    // Left-associative: (1 +++ 2) +++ 3 = (12) +++ 3 = 123
    assert_eq!(
        exec_app_stdout(&r1.app_path, "AppUI"),
        "HOLES=1|DEF_SRC|TUP_SRC|123|9|10"
    );

    fs::write(repo.join("CoreKit/Core.swift"), core_v2).unwrap();
    let r2 = run_direct_macos_build(&repo, &work, &cas, "AppUI", "Debug");
    assert_eq!(
        r2.compiled_swift_targets, 2,
        "editing @objc enum rawValue, compound magic defaults, precedencegroup, and @inlinable after nested string MUST recompile AppUI"
    );
    // Right-associative: 1 +++ (2 +++ 3) = 1 +++ 23 = 33
    let out2 = exec_app_stdout(&r2.app_path, "AppUI");
    assert_eq!(out2, "HOLES=200|FIXED_LOC|FIXED_TUP:99|33|9|77");

    // Metamorphic check against clean cold build
    let r_cold = run_direct_macos_build(
        &repo,
        &td.path().join("work-cold"),
        &td.path().join("cas-cold"),
        "AppUI",
        "Debug",
    );
    assert_eq!(exec_app_stdout(&r_cold.app_path, "AppUI"), out2);
}

#[test]
fn objc_m_consuming_swift_spm_generated_header_invalidates_on_swift_api_edit() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("BridgePkg/Sources/SwiftBridge")).unwrap();
    fs::create_dir_all(repo.join("ObjcApp")).unwrap();

    fs::write(
        repo.join("BridgePkg/Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "BridgePkg",
    platforms: [.macOS(.v14)],
    products: [.library(name: "SwiftBridge", targets: ["SwiftBridge"])],
    targets: [.target(name: "SwiftBridge")]
)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("BridgePkg/Sources/SwiftBridge/Bridge.swift"),
        "import Foundation\n@objc public enum SwiftCode: Int { case answer = 10 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("ObjcApp/Bridge.h"),
        "int read_swift_enum_from_objc(void);\n",
    )
    .unwrap();
    fs::write(
        repo.join("ObjcApp/Reader.m"),
        "@import SwiftBridge;\nint read_swift_enum_from_objc(void) { return (int)SwiftCodeAnswer; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("ObjcApp/main.swift"),
        "print(\"OBJC=\\(read_swift_enum_from_objc())\")\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		AA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = "ObjcApp/Reader.m"; sourceTree = "<group>"; };
		AA0000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "ObjcApp/main.swift"; sourceTree = "<group>"; };
		AB0000000000000000000001 = { isa = PBXBuildFile; fileRef = AA0000000000000000000001; };
		AB0000000000000000000002 = { isa = PBXBuildFile; fileRef = AA0000000000000000000002; };
		DD0000000000000000000001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = ObjcApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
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
		660000000000000000000001 = {
			isa = XCLocalSwiftPackageReference;
			relativePath = BridgePkg;
		};
		660000000000000000000002 = {
			isa = XCSwiftPackageProductDependency;
			package = 660000000000000000000001;
			productName = SwiftBridge;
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
				PRODUCT_NAME = ObjcApp;
				PRODUCT_MODULE_NAME = ObjcApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.objcapp";
				GENERATE_INFOPLIST_FILE = YES;
				SWIFT_OBJC_BRIDGING_HEADER = "ObjcApp/Bridge.h";
				CLANG_ENABLE_MODULES = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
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
			dependencies = ();
			packageProductDependencies = ( 660000000000000000000002, );
			name = ObjcApp;
			productName = ObjcApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		};
		440000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			packageReferences = ( 660000000000000000000001, );
			targets = ( 330000000000000000000001, );
		};
	};
	rootObject = 440000000000000000000001;
}
"#;
    fs::create_dir_all(repo.join("ObjcDemo.xcodeproj")).unwrap();
    fs::write(repo.join("ObjcDemo.xcodeproj/project.pbxproj"), pbx).unwrap();

    let r1 = run_direct_macos_build(&repo, &work, &cas, "ObjcApp", "Debug");
    assert_eq!(exec_app_stdout(&r1.app_path, "ObjcApp"), "OBJC=10");

    // Edit ONLY the Swift SPM `@objc enum` value (which regenerates `SwiftBridge-Swift.h` under
    // `spm-direct/.../objc/` while leaving `ObjcApp/Reader.m` untouched!).
    fs::write(
        repo.join("BridgePkg/Sources/SwiftBridge/Bridge.swift"),
        "import Foundation\n@objc public enum SwiftCode: Int { case answer = 42 }\n",
    )
    .unwrap();
    let r2 = run_direct_macos_build(&repo, &work, &cas, "ObjcApp", "Debug");
    assert_eq!(
        exec_app_stdout(&r2.app_path, "ObjcApp"),
        "OBJC=42",
        "editing Swift SPM <Module>-Swift.h MUST invalidate Reader.m .o cache"
    );
}

#[test]
fn direct_multi_batch_inherited_protocol_conformance_links_without_duplicate_symbols() {
    // Holds the environment lock: this build reads the XCLOOM_DIRECT_* switches.
    let _env = xcloom_test_support::EnvGuard::new();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cas = td.path().join("cas");
    fs::create_dir_all(repo.join("DiamondPkg/Sources/DiamondKit")).unwrap();
    fs::create_dir_all(repo.join("DiamondApp")).unwrap();

    // Local SPM library with 6 Swift files (forces LPT multi-batch swift-frontend -c) where two
    // distinct files extend the same struct with sibling sub-protocols inheriting a common base
    // protocol (same diamond pattern as Swiftfin's ItemEntry + LibraryElement/Poster : Displayable).
    fs::write(
        repo.join("DiamondPkg/Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DiamondPkg",
    platforms: [.macOS(.v14)],
    products: [.library(name: "DiamondKit", targets: ["DiamondKit"])],
    targets: [.target(name: "DiamondKit")]
)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("DiamondPkg/Sources/DiamondKit/Model.swift"),
        r#"public protocol KitDisplayable { var kitTitle: String { get } }
public protocol KitLibraryElement: KitDisplayable {}
public protocol KitPoster: KitDisplayable {}
public struct KitEntry {
    public let name: String
    public init(name: String) { self.name = name }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("DiamondPkg/Sources/DiamondKit/KitEntry+LibraryElement.swift"),
        "extension KitEntry: KitLibraryElement { public var kitTitle: String { \"kit:\\(name)\" } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondPkg/Sources/DiamondKit/KitEntry+Poster.swift"),
        "extension KitEntry: KitPoster {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondPkg/Sources/DiamondKit/Pad1.swift"),
        "public func kitShowBase(_ d: any KitDisplayable) -> String { d.kitTitle }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondPkg/Sources/DiamondKit/Pad2.swift"),
        "public func kitShowLib(_ l: any KitLibraryElement) -> String { l.kitTitle }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondPkg/Sources/DiamondKit/Pad3.swift"),
        "public func kitShowPoster(_ p: any KitPoster) -> String { p.kitTitle }\n",
    )
    .unwrap();

    // App target with the exact same diamond conformance pattern across 6 Swift files so BOTH
    // `swift_compile.rs` (PBX target) and `spm_target.rs` (SwiftPM target) exercise canonical
    // in-place `-primary-file` ordering across multiple batches.
    fs::write(
        repo.join("DiamondApp/Model.swift"),
        r#"protocol Displayable { var label: String { get } }
protocol LibraryElement: Displayable {}
protocol Poster: Displayable {}
struct ItemEntry { let name: String }
"#,
    )
    .unwrap();
    fs::write(
        repo.join("DiamondApp/ItemEntry+LibraryElement.swift"),
        "extension ItemEntry: LibraryElement { var label: String { \"app:\\(name)\" } }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondApp/ItemEntry+Poster.swift"),
        "extension ItemEntry: Poster {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondApp/Helper1.swift"),
        "func showBase(_ d: any Displayable) -> String { d.label }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondApp/Helper2.swift"),
        "func showPoster(_ p: any Poster) -> String { p.label }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DiamondApp/main.swift"),
        r#"import DiamondKit
let a = ItemEntry(name: "ok")
let k = KitEntry(name: "ok")
print("\(showBase(a))|\(showPoster(a))|\(kitShowBase(k))|\(kitShowLib(k))|\(kitShowPoster(k))")
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		AA0000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "DiamondApp/Model.swift"; sourceTree = "<group>"; };
		AA0000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "DiamondApp/ItemEntry+LibraryElement.swift"; sourceTree = "<group>"; };
		AA0000000000000000000003 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "DiamondApp/ItemEntry+Poster.swift"; sourceTree = "<group>"; };
		AA0000000000000000000004 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "DiamondApp/Helper1.swift"; sourceTree = "<group>"; };
		AA0000000000000000000005 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "DiamondApp/Helper2.swift"; sourceTree = "<group>"; };
		AA0000000000000000000006 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "DiamondApp/main.swift"; sourceTree = "<group>"; };
		AB0000000000000000000001 = { isa = PBXBuildFile; fileRef = AA0000000000000000000001; };
		AB0000000000000000000002 = { isa = PBXBuildFile; fileRef = AA0000000000000000000002; };
		AB0000000000000000000003 = { isa = PBXBuildFile; fileRef = AA0000000000000000000003; };
		AB0000000000000000000004 = { isa = PBXBuildFile; fileRef = AA0000000000000000000004; };
		AB0000000000000000000005 = { isa = PBXBuildFile; fileRef = AA0000000000000000000005; };
		AB0000000000000000000006 = { isa = PBXBuildFile; fileRef = AA0000000000000000000006; };
		DD0000000000000000000001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = DiamondApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		EE0000000000000000000001 = {
			isa = PBXGroup;
			children = ( AA0000000000000000000001, AA0000000000000000000002, AA0000000000000000000003, AA0000000000000000000004, AA0000000000000000000005, AA0000000000000000000006, DD0000000000000000000001, );
			sourceTree = "<group>";
		};
		FF0000000000000000000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ( AB0000000000000000000001, AB0000000000000000000002, AB0000000000000000000003, AB0000000000000000000004, AB0000000000000000000005, AB0000000000000000000006, );
			runOnlyForDeploymentPostprocessing = 0;
		};
		660000000000000000000001 = {
			isa = XCLocalSwiftPackageReference;
			relativePath = DiamondPkg;
		};
		660000000000000000000002 = {
			isa = XCSwiftPackageProductDependency;
			package = 660000000000000000000001;
			productName = DiamondKit;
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
				PRODUCT_NAME = DiamondApp;
				PRODUCT_MODULE_NAME = DiamondApp;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.diamondapp";
				GENERATE_INFOPLIST_FILE = YES;
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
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
			dependencies = ();
			packageProductDependencies = ( 660000000000000000000002, );
			name = DiamondApp;
			productName = DiamondApp;
			productReference = DD0000000000000000000001;
			productType = "com.apple.product-type.application";
		};
		440000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			packageReferences = ( 660000000000000000000001, );
			targets = ( 330000000000000000000001, );
		};
	};
	rootObject = 440000000000000000000001;
}
"#;
    fs::create_dir_all(repo.join("DiamondDemo.xcodeproj")).unwrap();
    fs::write(repo.join("DiamondDemo.xcodeproj/project.pbxproj"), pbx).unwrap();

    let r = run_direct_macos_build(&repo, &work, &cas, "DiamondApp", "Debug");
    assert_eq!(
        exec_app_stdout(&r.app_path, "DiamondApp"),
        "app:ok|app:ok|kit:ok|kit:ok|kit:ok",
        "multi-batch swift-frontend -c must preserve canonical file order across PBX & SPM targets"
    );
}
