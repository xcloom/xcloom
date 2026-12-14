use super::*;
use crate::pbxproj_build::{ensure_path_confined_to_source_root, LinuxProjectKind, PbxProject};
use std::collections::BTreeMap;
use std::fs;
use xcloom_core::config::ApplePlatform;

#[cfg(unix)]
#[test]
fn local_spm_package_external_dot_build_symlink_passes_confinement_while_sources_and_resources_fail(
) {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let outside_build = td
        .path()
        .join("external-volume/sample-build/main/pkg/CaptureEngine");
    fs::create_dir_all(outside_build.join("checkouts/SomeDep/Sources/SomeDep")).unwrap();
    fs::write(
        outside_build.join("checkouts/SomeDep/Sources/SomeDep/Dep.swift"),
        "public let x = 1\n",
    )
    .unwrap();
    let outside_secret = td.path().join("outside-secret");
    fs::create_dir_all(&outside_secret).unwrap();
    fs::write(
        outside_secret.join("secret.swift"),
        "public let leaked = 1\n",
    )
    .unwrap();
    fs::write(outside_secret.join("secret.txt"), "secret\n").unwrap();

    let repo = td.path().join("repo");
    let pkg = repo.join("Packages/CaptureEngine");
    fs::create_dir_all(pkg.join("Sources/CaptureEngine/Resources")).unwrap();
    fs::create_dir_all(repo.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CaptureEngine",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "CaptureEngine", targets: ["CaptureEngine"])],
    targets: [
        .target(
            name: "CaptureEngine",
            resources: [.copy("Resources/note.txt")]
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/CaptureEngine/Capture.swift"),
        "public struct CaptureEngineCore { public init() {} }\n",
    )
    .unwrap();
    fs::write(pkg.join("Sources/CaptureEngine/Resources/note.txt"), "ok\n").unwrap();
    fs::write(
        repo.join("App/AppMain.swift"),
        "import Foundation\nimport CaptureEngine\n@main struct AppMain { static func main() { _ = CaptureEngineCore() } }\n",
    )
    .unwrap();

    // Symlink `.build` (plus `.swiftpm`, `.git`, `DerivedData`, `node_modules`) outside `repo`.
    symlink(&outside_build, pkg.join(".build")).unwrap();
    symlink(&outside_build, pkg.join(".swiftpm")).unwrap();
    symlink(&outside_build, pkg.join("DerivedData")).unwrap();
    symlink(&outside_build, pkg.join("node_modules")).unwrap();

    // Write a minimal `.xcodeproj` referencing `Packages/CaptureEngine` via `XCLocalSwiftPackageReference`.
    let pbxproj = r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    classes = {};
    objectVersion = 56;
    objects = {
        P0 = {
            isa = PBXProject;
            buildConfigurationList = CL0;
            mainGroup = G0;
            packageReferences = (LP0);
            targets = (T0);
        };
        G0 = { isa = PBXGroup; children = (F0); sourceTree = "<group>"; };
        F0 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/AppMain.swift; sourceTree = "<group>"; };
        LP0 = { isa = XCLocalSwiftPackageReference; relativePath = Packages/CaptureEngine; };
        PP0 = { isa = XCSwiftPackageProductDependency; package = LP0; productName = CaptureEngine; };
        CL0 = { isa = XCConfigurationList; buildConfigurations = (C0); defaultConfigurationName = Debug; };
        C0 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {}; };
        T0 = {
            isa = PBXNativeTarget;
            name = App;
            productName = App;
            productType = "com.apple.product-type.application";
            buildConfigurationList = CL1;
            buildPhases = (BP0);
            packageProductDependencies = (PP0);
            dependencies = ();
        };
        CL1 = { isa = XCConfigurationList; buildConfigurations = (C1); defaultConfigurationName = Debug; };
        C1 = {
            isa = XCBuildConfiguration;
            name = Debug;
            buildSettings = {
                SDKROOT = macosx;
                MACOSX_DEPLOYMENT_TARGET = 14.0;
                PRODUCT_BUNDLE_IDENTIFIER = com.example.app;
                GENERATE_INFOPLIST_FILE = YES;
            };
        };
        BP0 = { isa = PBXSourcesBuildPhase; files = (BF0); };
        BF0 = { isa = PBXBuildFile; fileRef = F0; };
    };
    rootObject = P0;
}
"#;
    fs::write(repo.join("App.xcodeproj/project.pbxproj"), pbxproj).unwrap();

    // (a) Direct confinement check and full `.xcodeproj` preflight MUST PASS with `.build -> /outside`.
    ensure_path_confined_to_source_root(&pkg, &repo, "XCLocalSwiftPackageReference")
        .expect("external .build symlink inside local SwiftPM package must pass confinement");

    let pf = preflight_direct_macos_eligibility(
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
    );
    assert_eq!(
        pf,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "expected .xcodeproj with local SwiftPM .build symlink to be Eligible, got: {pf:?}"
    );

    // (b1) Symlink inside `Sources/` pointing outside MUST STILL FAIL confinement and preflight!
    let bad_src_link = pkg.join("Sources/CaptureEngine/Leaked.swift");
    symlink(outside_secret.join("secret.swift"), &bad_src_link).unwrap();
    let err_src = ensure_path_confined_to_source_root(&pkg, &repo, "XCLocalSwiftPackageReference")
        .expect_err("escaping symlink inside Sources/ must fail confinement");
    assert!(
        err_src.to_string().contains("outside source_root"),
        "unexpected error: {err_src}"
    );
    let pf_src = preflight_direct_macos_eligibility(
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
    );
    assert!(
        matches!(pf_src, DirectAutoPreflight::Fallback { ref reason } if reason.contains("outside source_root")),
        "expected escaping Sources/ symlink to fail preflight, got: {pf_src:?}"
    );
    fs::remove_file(&bad_src_link).unwrap();

    // (b2) Symlink inside `Resources/` pointing outside MUST STILL FAIL confinement and preflight!
    let bad_res_link = pkg.join("Sources/CaptureEngine/Resources/leaked.txt");
    symlink(outside_secret.join("secret.txt"), &bad_res_link).unwrap();
    let err_res = ensure_path_confined_to_source_root(&pkg, &repo, "XCLocalSwiftPackageReference")
        .expect_err("escaping symlink inside Resources/ must fail confinement");
    assert!(
        err_res.to_string().contains("outside source_root"),
        "unexpected error: {err_res}"
    );
    let pf_res = preflight_direct_macos_eligibility(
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
    );
    assert!(
        matches!(pf_res, DirectAutoPreflight::Fallback { ref reason } if reason.contains("outside source_root")),
        "expected escaping Resources/ symlink to fail preflight, got: {pf_res:?}"
    );
    fs::remove_file(&bad_res_link).unwrap();

    // (b3) Root path itself pointing outside MUST STILL FAIL even if named `.build`!
    let err_root = ensure_path_confined_to_source_root(
        &pkg.join(".build"),
        &repo,
        "XCLocalSwiftPackageReference",
    )
    .expect_err("root path itself escaping source_root must still fail");
    assert!(
        err_root.to_string().contains("outside source_root"),
        "unexpected root error: {err_root}"
    );
}

#[test]
fn walkers_never_ingest_files_from_scratch_or_vcs_directories() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("sync_app");
    let app_dir = root.join("App");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join("Keep.swift"), "public let keep = 1\n").unwrap();
    for skip_dir in [".build", ".swiftpm", ".git", "DerivedData", "node_modules"] {
        let d = app_dir.join(skip_dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("Bad.swift"), "public let bad = 1\n").unwrap();
        fs::write(d.join("Bad.h"), "int bad_hdr(void);\n").unwrap();
        fs::write(d.join("Bad.txt"), "bad\n").unwrap();
    }

    // Verify synchronized folder walker (Xcode 16 PBXFileSystemSynchronizedRootGroup) skips all 5.
    fs::create_dir_all(root.join("Demo.xcodeproj")).unwrap();
    fs::write(
        root.join("Demo.xcodeproj/project.pbxproj"),
        r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    classes = {};
    objectVersion = 77;
    objects = {
        P0 = { isa = PBXProject; buildConfigurationList = CL0; mainGroup = G0; targets = (T0); };
        G0 = { isa = PBXGroup; children = (SG0); sourceTree = "<group>"; };
        SG0 = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
        CL0 = { isa = XCConfigurationList; buildConfigurations = (C0); defaultConfigurationName = Debug; };
        C0 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {}; };
        T0 = {
            isa = PBXNativeTarget;
            name = Demo;
            productName = Demo;
            productType = "com.apple.product-type.application";
            buildConfigurationList = CL1;
            buildPhases = ();
            fileSystemSynchronizedGroups = (SG0);
            dependencies = ();
        };
        CL1 = { isa = XCConfigurationList; buildConfigurations = (C1); defaultConfigurationName = Debug; };
        C1 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = macosx; GENERATE_INFOPLIST_FILE = YES; }; };
    };
    rootObject = P0;
}
"#,
    )
    .unwrap();
    let proj = PbxProject::parse_xcodeproj_for_platform_confined(
        &root.join("Demo.xcodeproj"),
        "Debug",
        ApplePlatform::MacOs,
        Some("26.0"),
        &BTreeMap::new(),
        &root,
    )
    .unwrap();
    let t = &proj.targets[0];
    assert_eq!(t.sources.len(), 1, "sources: {:?}", t.sources);
    assert!(t.sources[0].path.ends_with("Keep.swift"));
    assert!(
        t.resources.is_empty(),
        "scratch/VCS resources leaked: {:?}",
        t.resources
    );
    assert!(
        t.header_search_dirs.is_empty(),
        "scratch/VCS headers leaked: {:?}",
        t.header_search_dirs
    );

    // Verify StatHashCache::get_or_collect_dir_files and header dir hashing skip all 5.
    let sc = crate::spm_graph::StatHashCache::in_memory();
    let collected = sc.get_or_collect_dir_files(&app_dir).unwrap();
    assert_eq!(collected.len(), 1, "collected: {collected:?}");
    assert_eq!(collected[0].0, "Keep.swift");

    let empty_dir = td.path().join("empty_hdrs");
    fs::create_dir_all(&empty_dir).unwrap();
    assert_eq!(
        sc.hash_dir_headers(&app_dir),
        sc.hash_dir_headers(&empty_dir),
        "header hash must ignore .h files inside scratch/VCS directories"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn create_two_package_monorepo(root: &std::path::Path) -> std::path::PathBuf {
    let sibling = root.join("Packages/SiblingPkg");
    let main_pkg = root.join("Packages/MainPkg");
    fs::create_dir_all(sibling.join("Sources/SiblingLib")).unwrap();
    fs::create_dir_all(main_pkg.join("Sources/MainLib")).unwrap();
    fs::create_dir_all(main_pkg.join("Tests/MainPkgTests")).unwrap();

    fs::write(
        sibling.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SiblingPkg",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "SiblingLib", targets: ["SiblingLib"])],
    targets: [
        .target(name: "SiblingLib"),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        sibling.join("Sources/SiblingLib/SiblingMath.swift"),
        r#"public enum SiblingMath {
    public static func triple(_ x: Int) -> Int { x * 3 }
}
"#,
    )
    .unwrap();

    fs::write(
        main_pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MainPkg",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "MainLib", targets: ["MainLib"])],
    dependencies: [
        .package(path: "../SiblingPkg"),
    ],
    targets: [
        .target(
            name: "MainLib",
            dependencies: [.product(name: "SiblingLib", package: "SiblingPkg")]
        ),
        .testTarget(
            name: "MainPkgTests",
            dependencies: ["MainLib", .product(name: "SiblingLib", package: "SiblingPkg")]
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        main_pkg.join("Sources/MainLib/MainCalc.swift"),
        r#"import SiblingLib

public enum MainCalc {
    public static func triplePlusOne(_ x: Int) -> Int {
        SiblingMath.triple(x) + 1
    }
}
"#,
    )
    .unwrap();
    fs::write(
        main_pkg.join("Tests/MainPkgTests/MainCalcTests.swift"),
        r#"import XCTest
import Testing
import SiblingLib
@testable import MainLib

final class MainCalcXCTests: XCTestCase {
    func testCrossPackageTriplePlusOne() {
        XCTAssertEqual(SiblingMath.triple(7), 21)
        XCTAssertEqual(MainCalc.triplePlusOne(7), 22)
    }
}

@Test func swiftTestingCrossPackageCheck() {
    #expect(MainCalc.triplePlusOne(10) == 31)
}
"#,
    )
    .unwrap();
    main_pkg
}

/// T1 oracle: compiles and runs a real 2-package standalone SPM monorepo via host Xcode `swiftc`
/// and `xctest`. Covered by `t1-macos-oracles` (`--features oracle-tests`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn standalone_spm_monorepo_sibling_packages_share_cross_worktree_cas_and_enforce_untrusted_confinement(
) {
    let td = tempfile::tempdir().unwrap();
    let wt_a = td.path().join("worktree_alpha");
    let wt_b = td.path().join("worktree_beta_different_path");
    let main_a = create_two_package_monorepo(&wt_a);
    let main_b = create_two_package_monorepo(&wt_b);
    let shared_cache = td.path().join("shared-cas");
    crate::test_fixtures::share_sdk_module_cache(&shared_cache);

    // 1. Cold build + test run in worktree A (no explicit workspace_confine_root: auto-widened!)
    let work_a = td.path().join("work_a");
    let mut opts_a = MacosDirectTestBuildOptions::new(&main_a, &work_a, &shared_cache);
    opts_a.platform = ApplePlatform::MacOs;
    let built_a = build_macos_direct_tests(&opts_a)
        .expect("worktree A 2-package monorepo standalone SPM test build must succeed");
    assert_eq!(built_a.project_kind, LinuxProjectKind::SwiftPackage);
    assert_eq!(
        built_a.compiled_spm_targets, 2,
        "worktree A cold build should compile SiblingLib + MainLib: {built_a:?}"
    );

    // Once worktree A has filled the shared CAS, its test run, worktree B, and the untrusted
    // check are independent of each other, so they run concurrently.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let run_a = crate::direct_test_run::run_direct_test_suite(
                &opts_a,
                &crate::direct_test_run::DirectTestRunOptions::default(),
            )
            .expect("worktree A test execution must succeed");
            assert!(run_a.ok, "worktree A tests failed:\n{}", run_a.output);
            assert!(run_a.passed >= 2, "expected >= 2 tests: {}", run_a.output);
            assert_eq!(run_a.failed, 0);
        });

        // 2. Brand-new worktree B at a completely different directory path, fresh work_dir, SAME
        //    CAS: ALL unchanged SPM library modules (SiblingLib + MainLib) MUST hit CAS
        //    (0 compiled_spm_targets)!
        scope.spawn(|| {
            let work_b = td.path().join("work_b");
            let mut opts_b = MacosDirectTestBuildOptions::new(&main_b, &work_b, &shared_cache);
            opts_b.platform = ApplePlatform::MacOs;
            let built_b = build_macos_direct_tests(&opts_b)
                .expect("worktree B 2-package monorepo standalone SPM test build must succeed");
            assert_eq!(
                built_b.compiled_spm_targets, 0,
                "expected 0 compiled SPM modules across worktrees (100% CAS hit on SiblingLib + MainLib): {built_b:?}"
            );
            assert_eq!(
                built_b.cached_spm_targets, 2,
                "expected both SiblingLib + MainLib to hit CAS in worktree B: {built_b:?}"
            );
            let run_b = crate::direct_test_run::run_direct_test_suite(
                &opts_b,
                &crate::direct_test_run::DirectTestRunOptions::default(),
            )
            .expect("worktree B test execution must succeed");
            assert!(run_b.ok, "worktree B tests failed:\n{}", run_b.output);
            assert!(run_b.passed >= 2, "expected >= 2 tests: {}", run_b.output);
            assert_eq!(run_b.failed, 0);
        });

        // 3. Untrusted mode (`allow_untrusted_plugins = false`) WITHOUT explicit
        //    `workspace_confine_root` must strictly confine to `pkg_root` and reject `../SiblingPkg`!
        scope.spawn(|| {
            let work_untrusted = td.path().join("work_untrusted");
            let mut opts_untrusted =
                MacosDirectTestBuildOptions::new(&main_a, &work_untrusted, &shared_cache);
            opts_untrusted.platform = ApplePlatform::MacOs;
            opts_untrusted.allow_untrusted_plugins = false;
            let err = build_macos_direct_tests(&opts_untrusted).expect_err(
                "untrusted mode without workspace_confine_root must reject ../SiblingPkg",
            );
            assert!(
                err.to_string().contains("outside") || err.to_string().contains("escapes"),
                "expected confinement error in untrusted mode, got: {err:#}"
            );
        });
    });
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn create_two_package_cli_monorepo(root: &std::path::Path) -> std::path::PathBuf {
    let sibling = root.join("Packages/SiblingPkg");
    let main_pkg = root.join("Packages/MainPkg");
    fs::create_dir_all(sibling.join("Sources/SiblingLib")).unwrap();
    fs::create_dir_all(main_pkg.join("Sources/MainLib/Resources")).unwrap();
    fs::create_dir_all(main_pkg.join("Sources/main-cli")).unwrap();

    fs::write(
        sibling.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SiblingPkg",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "SiblingLib", targets: ["SiblingLib"])],
    targets: [
        .target(name: "SiblingLib"),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        sibling.join("Sources/SiblingLib/SiblingMath.swift"),
        "public enum SiblingMath { public static func quad(_ x: Int) -> Int { x * 4 } }\n",
    )
    .unwrap();

    fs::write(
        main_pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MainPkg",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "MainLib", targets: ["MainLib"]),
        .executable(name: "main-cli", targets: ["main-cli"]),
    ],
    dependencies: [
        .package(path: "../SiblingPkg"),
    ],
    targets: [
        .target(
            name: "MainLib",
            dependencies: [.product(name: "SiblingLib", package: "SiblingPkg")],
            resources: [.copy("Resources/tag.txt")]
        ),
        .executableTarget(
            name: "main-cli",
            dependencies: ["MainLib"]
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        main_pkg.join("Sources/MainLib/Resources/tag.txt"),
        "direct-spm-ok\n",
    )
    .unwrap();
    fs::write(
        main_pkg.join("Sources/MainLib/MainLib.swift"),
        r#"import Foundation
import SiblingLib

public enum MainLib {
    public static func banner(_ x: Int) -> String {
        let tag = Bundle.module.url(forResource: "tag", withExtension: "txt")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? "missing"
        return "\(tag):\(SiblingMath.quad(x))"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        main_pkg.join("Sources/main-cli/main.swift"),
        r#"import MainLib
print(MainLib.banner(9))
"#,
    )
    .unwrap();
    main_pkg
}

/// T1 oracle: compiles and runs a real standalone SPM library+CLI monorepo via host Xcode `swiftc`.
/// Covered by `t1-macos-oracles` (`--features oracle-tests`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn standalone_spm_direct_build_library_executable_scheme_release_and_cross_worktree_cas() {
    let td = tempfile::tempdir().unwrap();
    let wt_a = td.path().join("wt_alpha");
    let wt_b = td.path().join("wt_beta_other_path");
    let pkg_a = create_two_package_cli_monorepo(&wt_a);
    let pkg_b = create_two_package_cli_monorepo(&wt_b);
    let shared_cache = td.path().join("shared-cas");

    // 1. Preflight checks: valid build -> Eligible, invalid scheme -> InvalidInput(UnknownScheme).
    assert_eq!(
        preflight_direct_macos_eligibility(
            &pkg_a,
            None,
            "main-cli",
            ApplePlatform::MacOs,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::SwiftPackage
        }
    );
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &pkg_a,
            None,
            "NoSuchTarget",
            ApplePlatform::MacOs,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::InvalidInput {
            kind: DirectInvalidInputKind::UnknownScheme,
            ..
        }
    ));

    // 2. Cold build of executable `main-cli` in worktree A (Debug) -> runs & reads Bundle.module!
    let work_a = td.path().join("work_a");
    crate::test_fixtures::share_sdk_module_cache(&work_a);
    let mut opts_a = MacosDirectBuildOptions::new(&pkg_a, &work_a, &shared_cache);
    opts_a.platform = ApplePlatform::MacOs;
    opts_a.scheme_or_target = Some("main-cli".to_string());
    let cold_a = build_macos_direct(&opts_a)
        .expect("cold standalone Package.swift executable direct build must succeed");
    assert_eq!(cold_a.project_kind, LinuxProjectKind::SwiftPackage);
    assert_eq!(cold_a.target_name, "main-cli");
    assert!(
        cold_a.app_path.is_file(),
        "expected linked CLI binary at {:?}",
        cold_a.app_path
    );
    // Once worktree A has filled the shared CAS, running its binary, worktree B, and the Release
    // build are independent of each other, so they run concurrently.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let out_a = std::process::Command::new(&cold_a.app_path)
                .output()
                .expect("executing built standalone SPM CLI binary");
            assert!(
                out_a.status.success(),
                "CLI failed: {}",
                String::from_utf8_lossy(&out_a.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out_a.stdout).trim(),
                "direct-spm-ok:36"
            );
        });

        // 3. Cross-worktree build in worktree B (different path, fresh work_dir, SAME CAS):
        //    0 compiled SPM targets and 0 CAS misses!
        scope.spawn(|| {
            let work_b = td.path().join("work_b");
            crate::test_fixtures::share_sdk_module_cache(&work_b);
            let mut opts_b = MacosDirectBuildOptions::new(&pkg_b, &work_b, &shared_cache);
            opts_b.platform = ApplePlatform::MacOs;
            opts_b.scheme_or_target = Some("main-cli".to_string());
            let warm_b = build_macos_direct(&opts_b)
                .expect("worktree B standalone Package.swift executable direct build must succeed");
            assert_eq!(
                warm_b.compiled_spm_targets, 0,
                "expected 0 compiled SPM targets in worktree B: {warm_b:?}"
            );
            assert_eq!(
                warm_b.cas_misses, 0,
                "expected 0 total CAS misses across worktrees: {warm_b:?}"
            );
            assert!(
                warm_b.cas_hits >= 3,
                "expected CAS hits on modules + link: {warm_b:?}"
            );
            let out_b = std::process::Command::new(&warm_b.app_path)
                .output()
                .expect("executing worktree B CLI binary");
            assert!(out_b.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out_b.stdout).trim(),
                "direct-spm-ok:36"
            );
        });

        // 4. Release library-only build with `--scheme MainLib` produces libMainLib.a +
        //    MainLib.swiftmodule.
        scope.spawn(|| {
            let work_rel = td.path().join("work_rel");
            crate::test_fixtures::share_sdk_module_cache(&work_rel);
            let mut opts_rel = MacosDirectBuildOptions::new(&pkg_a, &work_rel, &shared_cache);
            opts_rel.platform = ApplePlatform::MacOs;
            opts_rel.configuration = "Release".to_string();
            opts_rel.scheme_or_target = Some("MainLib".to_string());
            let rel = build_macos_direct(&opts_rel)
                .expect("Release standalone Package.swift library build must succeed");
            assert_eq!(rel.project_kind, LinuxProjectKind::SwiftPackage);
            assert!(rel.products_dir.join("libMainLib.a").is_file());
            assert!(rel.products_dir.join("MainLib.swiftmodule").exists());
        });
    });
}

#[test]
fn standalone_spm_preflight_detects_missing_remote_checkouts_and_respects_platform_conditions() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("RemotePkg");
    fs::create_dir_all(pkg.join("Sources/RemotePkg")).unwrap();
    fs::create_dir_all(pkg.join("Tests/RemotePkgTests")).unwrap();
    fs::write(pkg.join("Sources/RemotePkg/A.swift"), "public let a = 1\n").unwrap();
    fs::write(
        pkg.join("Tests/RemotePkgTests/ATests.swift"),
        "import XCTest\n",
    )
    .unwrap();

    // Linux-only remote dependency MUST NOT trigger NeedsRemoteSpmResolve on macOS!
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "RemotePkg",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.0.0"),
    ],
    targets: [
        .target(
            name: "RemotePkg",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ]
        ),
        .testTarget(name: "RemotePkgTests", dependencies: ["RemotePkg"]),
    ]
)
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_eligibility(
            &pkg,
            None,
            "",
            ApplePlatform::MacOs,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::SwiftPackage
        }
    );

    // Unconditional remote dependency without checkouts MUST report NeedsRemoteSpmResolve!
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "RemotePkg",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.0.0"),
    ],
    targets: [
        .target(
            name: "RemotePkg",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
            ]
        ),
        .testTarget(name: "RemotePkgTests", dependencies: ["RemotePkg"]),
    ]
)
"#,
    )
    .unwrap();
    let pf_build = preflight_direct_macos_eligibility(
        &pkg,
        None,
        "",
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
            pf_build,
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind: LinuxProjectKind::SwiftPackage,
                ref missing_identities,
            } if missing_identities.iter().any(|id| id == "swift-crypto")
        ),
        "expected NeedsRemoteSpmResolve for missing swift-crypto, got: {pf_build:?}"
    );
    let pf_test = preflight_direct_macos_test_eligibility_with_specs(
        &pkg,
        None,
        "",
        ApplePlatform::MacOs,
        &[],
        true,
        None,
        &[],
        &std::collections::BTreeSet::new(),
        None,
        None,
    );
    assert!(
        matches!(
            pf_test,
            DirectAutoPreflight::NeedsRemoteSpmResolve {
                project_kind: LinuxProjectKind::SwiftPackage,
                ref missing_identities,
            } if missing_identities.iter().any(|id| id == "swift-crypto")
        ),
        "expected test preflight NeedsRemoteSpmResolve for missing swift-crypto, got: {pf_test:?}"
    );
}

/// T1 oracle: compiles and executes real Swift Testing transitive library targets via host Xcode
/// `swiftc`/`xctest`. Covered by `t1-macos-oracles` (`--features oracle-tests`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn spm_library_target_importing_swift_testing_compiles_and_propagates_transitively() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("TestingHelperPkg");
    fs::create_dir_all(pkg.join("Sources/TestSupportLib")).unwrap();
    fs::create_dir_all(pkg.join("Sources/GatewayTestingLib")).unwrap();
    fs::create_dir_all(pkg.join("Tests/AppTests")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let settings: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
    .enableUpcomingFeature("InternalImportsByDefault"),
]
let package = Package(
    name: "TestingHelperPkg",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "TestSupportLib", targets: ["TestSupportLib"]),
        .library(name: "GatewayTestingLib", targets: ["GatewayTestingLib"]),
    ],
    targets: [
        .target(name: "TestSupportLib", swiftSettings: settings),
        .target(name: "GatewayTestingLib", dependencies: ["TestSupportLib"], swiftSettings: settings),
        .testTarget(name: "AppTests", dependencies: ["GatewayTestingLib"], swiftSettings: settings),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/TestSupportLib/Tags.swift"),
        r#"public import Testing

extension Tag {
    @Tag public static var smoke: Tag
}

public func smokeTag() -> Tag { .smoke }
"#,
    )
    .unwrap();
    // Downstream library imports TestSupportLib (which has `public import Testing` and returns
    // `Testing.Tag`) without directly writing `import Testing`, exercising transitive testing
    // search-path propagation when loading `TestSupportLib.swiftmodule`.
    fs::write(
        pkg.join("Sources/GatewayTestingLib/Harness.swift"),
        r#"import TestSupportLib

public enum Harness {
    public static func tagSummary() -> String { String(describing: smokeTag()) }
    public static func compute() -> Int { 7 * 6 }
}
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Tests/AppTests/AppTests.swift"),
        r#"import Testing
import TestSupportLib
import GatewayTestingLib

@Test(.tags(.smoke))
func harnessWorks() {
    #expect(Harness.compute() == 42)
    #expect(!Harness.tagSummary().isEmpty)
}
"#,
    )
    .unwrap();

    let work = td.path().join("work");
    let cache = td.path().join("cas");
    crate::test_fixtures::share_sdk_module_cache(&cache);
    let mut opts = MacosDirectTestBuildOptions::new(&pkg, &work, &cache);
    opts.platform = ApplePlatform::MacOs;
    let built = build_macos_direct_tests(&opts)
        .expect("SPM library importing Swift Testing + transitive library + testTarget must build");
    assert_eq!(built.bundles.len(), 1);
    assert!(built.bundles[0].uses_swift_testing);
    let run = crate::direct_test_run::run_direct_test_suite(
        &opts,
        &crate::direct_test_run::DirectTestRunOptions::default(),
    )
    .expect("Swift Testing test bundle using TestSupportLib must execute");
    assert!(
        run.ok && run.passed >= 1 && run.failed == 0,
        "expected passing Swift Testing run, got:\n{}",
        run.output
    );
}

#[cfg(unix)]
#[test]
fn spm_explicit_target_paths_sources_resources_and_copy_enforce_confinement_even_through_skipped_scratch_symlinks(
) {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("outside_secrets");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.swift"), "public let leaked = 1\n").unwrap();
    fs::write(outside.join("secret.txt"), "TOP-SECRET\n").unwrap();
    fs::write(outside.join("secret.h"), "#define SECRET 1\n").unwrap();

    let pkg = td.path().join("repo/Pkg");
    fs::create_dir_all(pkg.join("Sources/GoodLib")).unwrap();
    fs::write(
        pkg.join("Sources/GoodLib/Good.swift"),
        "public let goodValue = 7\n",
    )
    .unwrap();
    // External symlinks in skipped scratch directories (.build / DerivedData) are legal for normal targets.
    symlink(&outside, pkg.join(".build")).unwrap();
    symlink(&outside, pkg.join("DerivedData")).unwrap();

    let cas = td.path().join("cas");
    let fake_swift = Path::new("/nonexistent/swift");
    let dev_dir = Path::new("/nonexistent/dev");
    let load_with_manifest = |manifest: &str| {
        fs::write(pkg.join("Package.swift"), manifest).unwrap();
        crate::spm_graph::load_full_spm_graph(
            fake_swift,
            dev_dir,
            "6.0",
            &cas,
            None,
            &pkg,
            std::slice::from_ref(&pkg),
            &[],
            &[],
            &[],
            ApplePlatform::MacOs,
            true,
            false,
        )
    };

    // Baseline normal target passes even though `.build` and `DerivedData` point outside.
    load_with_manifest(
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Pkg",
    targets: [.target(name: "GoodLib")]
)
"#,
    )
    .expect("normal target inside Sources/ must pass with external .build/DerivedData symlinks");

    // 1. Target `path: ".build"` traverses skipped scratch symlink -> MUST fail closed.
    assert!(
        load_with_manifest(
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Pkg",
    targets: [.target(name: "BadPath", path: ".build")]
)
"#,
        )
        .is_err(),
        "target path pointing at .build symlink outside package must fail closed"
    );

    // 2. Explicit `sources: ["../../DerivedData/secret.swift"]` -> MUST fail closed.
    assert!(
        load_with_manifest(
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Pkg",
    targets: [.target(name: "GoodLib", sources: ["../../DerivedData/secret.swift"])]
)
"#,
        )
        .is_err(),
        "explicit source traversing DerivedData symlink outside package must fail closed"
    );

    // 3. Explicit `resources: [.copy("../../DerivedData/secret.txt")]` -> MUST fail closed.
    assert!(
        load_with_manifest(
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Pkg",
    targets: [.target(name: "GoodLib", resources: [.copy("../../DerivedData/secret.txt")])]
)
"#,
        )
        .is_err(),
        "explicit resource traversing DerivedData symlink outside package must fail closed"
    );

    // 4. `headerSearchPath("../../DerivedData")` -> MUST fail closed.
    assert!(
        load_with_manifest(
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Pkg",
    targets: [.target(name: "GoodLib", cSettings: [.headerSearchPath("../../DerivedData")])]
)
"#,
        )
        .is_err(),
        "headerSearchPath traversing DerivedData symlink outside package must fail closed"
    );

    // 5. Plain `../../outside_secrets` traversal without any symlink -> MUST fail closed.
    assert!(
        load_with_manifest(
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Pkg",
    targets: [.target(name: "BadRel", path: "../../outside_secrets")]
)
"#,
        )
        .is_err(),
        "plain ../../ path escape outside package must fail closed"
    );

    // 6. `copy_spm_resource_dereferencing_symlinks` must reject a regular leaf file reached
    //    through an intermediate directory symlink (`DerivedData/secret.txt`)!
    let dst = td.path().join("bundle_out/secret.txt");
    let copy_res = super::spm_target::copy_spm_resource_dereferencing_symlinks(
        &pkg.join("DerivedData/secret.txt"),
        &dst,
        &pkg,
    );
    assert!(
        copy_res.is_err(),
        "copy_spm_resource_dereferencing_symlinks must reject intermediate symlink escape"
    );
    assert!(!dst.exists());
}
