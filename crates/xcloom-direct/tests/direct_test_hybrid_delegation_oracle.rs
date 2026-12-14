//! T1 oracle: `xcloom test` plans a test bundle's graph the way an app build does. A macOS
//! framework dependency (which the engine does not lay out as `Versions/A`) used to send the
//! whole test run to xcodebuild; on a trusted build it is now delegated to an isolated
//! `xcodebuild` invocation via a synthesized `Delegate.xcworkspace` and collision-free synthetic
//! scheme, the test bundle is compiled by the engine against it, and the tests run and pass.
//! Untrusted builds still fall back (control).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::oracle_build_xcodebuild_delegate_args;
use xcloom_direct::{
    build_macos_direct_tests, preflight_direct_macos_test_eligibility_with_specs,
    run_direct_test_suite, DirectAutoPreflight, DirectTestRunOptions, LinuxProjectKind,
    MacosDirectTestBuildOptions,
};

const PROJECT: &str = "name: Hyb
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: \"14.0\"
settings:
  base:
    CODE_SIGN_IDENTITY: \"-\"
    CODE_SIGN_STYLE: Manual
    GENERATE_INFOPLIST_FILE: YES
targets:
  Core:
    type: framework
    platform: macOS
    sources: [Core]
  CoreTests:
    type: bundle.unit-test
    platform: macOS
    sources: [CoreTests]
    dependencies:
      - target: Core
    scheme:
      testTargets: [CoreTests]
";

fn write_project(repo: &Path) {
    fs::create_dir_all(repo.join("Core")).unwrap();
    fs::create_dir_all(repo.join("CoreTests")).unwrap();
    fs::write(repo.join("project.yml"), PROJECT).unwrap();
    fs::write(
        repo.join("Core/Core.swift"),
        "public func coreValue() -> Int { 42 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("CoreTests/CoreTests.swift"),
        "import XCTest\nimport Core\n\nfinal class CoreTests: XCTestCase {\n    func testValue() { XCTAssertEqual(coreValue(), 42) }\n}\n",
    )
    .unwrap();
    let generated = Command::new("xcodegen")
        .arg("generate")
        .current_dir(repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    // Only the .xcodeproj takes part; XcodeGen projects are not delegated.
    fs::remove_file(repo.join("project.yml")).unwrap();
}

fn preflight(repo: &Path, trusted: bool) -> DirectAutoPreflight {
    preflight_direct_macos_test_eligibility_with_specs(
        repo,
        None,
        "CoreTests",
        ApplePlatform::MacOs,
        &[],
        trusted,
        None,
        &[],
        &BTreeSet::new(),
        None,
        None,
    )
}

#[test]
fn macos_framework_dependency_of_a_test_bundle_is_delegated() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Hyb");
    write_project(&repo);

    match preflight(&repo, true) {
        DirectAutoPreflight::Eligible { .. } => {}
        other => panic!("trusted test preflight must stay direct: {other:?}"),
    }
    // Control: without delegation the framework's layout issue still falls back.
    match preflight(&repo, false) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(reason.contains("macos-bundle-layout"), "{reason}")
        }
        other => panic!("untrusted test preflight must fall back: {other:?}"),
    }

    let mut opts =
        MacosDirectTestBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::MacOs;
    opts.scheme_or_target = Some("CoreTests".into());
    opts.allow_run_scripts = true;

    let built = build_macos_direct_tests(&opts).expect("direct test build");
    assert_eq!(built.delegated_targets, ["Core"]);
    assert_eq!(built.bundles.len(), 1);

    let run =
        run_direct_test_suite(&opts, &DirectTestRunOptions::default()).expect("direct test run");
    assert!(run.ok, "{}", run.output);
    assert_eq!(run.passed, 1, "{}", run.output);
    assert_eq!(run.failed, 0, "{}", run.output);

    // Control: the same build without trust refuses the framework instead of building it flat.
    let mut untrusted = opts.clone();
    untrusted.allow_run_scripts = false;
    untrusted.work_dir = td.path().join("work-untrusted");
    let err = build_macos_direct_tests(&untrusted).expect_err("untrusted build must refuse");
    assert!(
        format!("{err:#}").contains("macos-bundle-layout"),
        "{err:#}"
    );
}

#[test]
fn delegated_target_ignores_same_name_user_scheme_preaction() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("HybPoison");
    write_project(&repo);

    // Plant a same-name shared scheme `Core.xcscheme` with a failing BuildAction PreAction that
    // touches a marker file and exits 99. Hybrid delegation MUST NOT reuse or collide with it.
    let marker = td.path().join("poisoned_preaction.marker");
    let marker_sh = format!("'{}'", marker.display().to_string().replace('\'', "'\\''"));
    let script_xml = quick_xml::escape::escape(format!("echo POISON > {marker_sh}; exit 99"));
    let scheme_dir = repo.join("Hyb.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&scheme_dir).unwrap();
    fs::write(
        scheme_dir.join("Core.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <PreActions>
         <ExecutionAction ActionType = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
            <ActionContent title = "Poison" scriptText = "{script_xml}"></ActionContent>
         </ExecutionAction>
      </PreActions>
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintName = "Core" ReferencedContainer = "container:Hyb.xcodeproj"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>
"#
        ),
    )
    .unwrap();

    let mut opts =
        MacosDirectTestBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::MacOs;
    opts.scheme_or_target = Some("CoreTests".into());
    opts.allow_run_scripts = true;

    let built = build_macos_direct_tests(&opts)
        .expect("delegated build must synthesize clean scheme and ignore Core.xcscheme PreAction");
    assert_eq!(built.delegated_targets, ["Core"]);
    assert!(
        !marker.exists(),
        "user Core.xcscheme PreAction must never run during hybrid delegation"
    );

    let run =
        run_direct_test_suite(&opts, &DirectTestRunOptions::default()).expect("direct test run");
    assert!(run.ok, "{}", run.output);
    assert_eq!(run.passed, 1, "{}", run.output);
    assert_eq!(run.failed, 0, "{}", run.output);
    assert!(
        !marker.exists(),
        "user Core.xcscheme PreAction must still never have run"
    );
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git must be installed for this oracle");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn standalone_xcodeproj_delegation_honors_pinned_package_resolved() {
    let td = tempfile::tempdir().unwrap();

    // Create a local `file://` git Swift package with tags `1.0.0` (returns 100) and `1.1.0`
    // (returns 110). If `Delegate.xcworkspace` fails to copy the standalone `.xcodeproj`'s
    // `project.xcworkspace/xcshareddata/swiftpm/Package.resolved`, `xcodebuild` resolves `1.1.0`
    // instead of the pinned `1.0.0` and `CoreTests` fails (`110 != 100`).
    let pkg_dir = td.path().join("PinnedLib");
    fs::create_dir_all(pkg_dir.join("Sources/PinnedLib")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "PinnedLib",
    platforms: [.macOS(.v14)],
    products: [.library(name: "PinnedLib", targets: ["PinnedLib"])],
    targets: [.target(name: "PinnedLib")]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/PinnedLib/PinnedLib.swift"),
        "func internalVersion() -> Int { 100 }\npublic func pinnedVersion() -> Int { internalVersion() }\n",
    )
    .unwrap();
    run_git(&pkg_dir, &["init"]);
    run_git(&pkg_dir, &["add", "."]);
    run_git(&pkg_dir, &["commit", "-m", "v1.0.0"]);
    run_git(&pkg_dir, &["tag", "1.0.0"]);
    let rev_1_0_0 = run_git(&pkg_dir, &["rev-parse", "HEAD"]);

    fs::write(
        pkg_dir.join("Sources/PinnedLib/PinnedLib.swift"),
        "public func pinnedVersion() -> Int { 110 }\n",
    )
    .unwrap();
    run_git(&pkg_dir, &["add", "."]);
    run_git(&pkg_dir, &["commit", "-m", "v1.1.0"]);
    run_git(&pkg_dir, &["tag", "1.1.0"]);

    let pkg_canon = fs::canonicalize(&pkg_dir).unwrap();
    let pkg_url = format!("file://{}", pkg_canon.display());

    let repo = td.path().join("HybPin");
    fs::create_dir_all(repo.join("Core")).unwrap();
    fs::create_dir_all(repo.join("CoreTool")).unwrap();
    fs::create_dir_all(repo.join("CoreTests")).unwrap();
    fs::create_dir_all(repo.join("CheckoutTests")).unwrap();
    fs::write(
        repo.join("project.yml"),
        format!(
            r#"name: HybPin
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: "14.0"
packages:
  PinnedLib:
    url: "{pkg_url}"
    from: "1.0.0"
settings:
  base:
    CODE_SIGN_IDENTITY: "-"
    CODE_SIGN_STYLE: Manual
    GENERATE_INFOPLIST_FILE: YES
targets:
  Core:
    type: framework
    platform: macOS
    sources: [Core]
    dependencies:
      - package: PinnedLib
  CoreTool:
    type: tool
    platform: macOS
    sources: [CoreTool]
    dependencies:
      - package: PinnedLib
  CoreTests:
    type: bundle.unit-test
    platform: macOS
    sources: [CoreTests]
    dependencies:
      - target: Core
    scheme:
      testTargets: [CoreTests]
  CheckoutTests:
    type: bundle.unit-test
    platform: macOS
    sources: [CheckoutTests]
    dependencies:
      - package: PinnedLib
    scheme:
      testTargets: [CheckoutTests]
"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("Core/Core.swift"),
        "import PinnedLib\npublic func corePinnedVersion() -> Int { pinnedVersion() }\n",
    )
    .unwrap();
    fs::write(
        repo.join("CoreTool/main.swift"),
        "import PinnedLib\nprint(pinnedVersion())\n",
    )
    .unwrap();
    fs::write(
        repo.join("CoreTests/CoreTests.swift"),
        "import XCTest\nimport Core\n\nfinal class CoreTests: XCTestCase {\n    func testPinnedVersion() { XCTAssertEqual(corePinnedVersion(), 100) }\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("CheckoutTests/CheckoutTests.swift"),
        "import XCTest\n@testable import PinnedLib\nfinal class CheckoutTests: XCTestCase {\n    func testInternalVersion() { XCTAssertEqual(internalVersion(), 100) }\n}\n",
    )
    .unwrap();
    let generated = Command::new("xcodegen")
        .arg("generate")
        .current_dir(&repo)
        .output()
        .expect("xcodegen must be installed for this oracle");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    fs::remove_file(repo.join("project.yml")).unwrap();

    // Pin strictly to 1.0.0 inside standalone `HybPin.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`.
    let spm_dir = repo.join("HybPin.xcodeproj/project.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(&spm_dir).unwrap();
    fs::write(
        spm_dir.join("Package.resolved"),
        format!(
            r#"{{
  "pins" : [
    {{
      "identity" : "pinnedlib",
      "kind" : "remoteSourceControl",
      "location" : "{pkg_url}",
      "state" : {{
        "revision" : "{rev_1_0_0}",
        "version" : "1.0.0"
      }}
    }}
  ],
  "version" : 2
}}
"#
        ),
    )
    .unwrap();

    // 1. `spm_build` MUST remain strictly fail-closed when remote SwiftPM packages are not
    //    pre-seeded via `--cloned-source-packages-dir`, even when the dependent target (`Core`)
    //    is delegated.
    let mut unseeded_opts =
        MacosDirectTestBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    unseeded_opts.project_kind = LinuxProjectKind::XcodeProj;
    unseeded_opts.platform = ApplePlatform::MacOs;
    unseeded_opts.scheme_or_target = Some("CoreTests".into());
    unseeded_opts.allow_run_scripts = true;
    let err = build_macos_direct_tests(&unseeded_opts)
        .expect_err("unseeded remote SwiftPM dep on delegated target must fail closed");
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("--cloned-source-packages-dir") && err_msg.contains("PinnedLib"),
        "expected actionable --cloned-source-packages-dir error, got:\n{err_msg}"
    );

    // 2. Direct real-`xcodebuild` check on the production `build_xcodebuild_delegate_args`
    //    synthesized `Delegate.xcworkspace`: must stage standalone
    //    `HybPin.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` and build
    //    `CoreTool` against pinned `1.0.0` (`100`) rather than re-resolving `1.1.0` (`110`).
    let stage_dir = td.path().join("delegate_stage");
    let iso_dd = td.path().join("delegate_dd");
    fs::create_dir_all(&stage_dir).unwrap();
    fs::create_dir_all(&iso_dd).unwrap();
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    let root_xp = repo.join("HybPin.xcodeproj");
    let xb_args = oracle_build_xcodebuild_delegate_args(
        None,
        &root_xp,
        &root_xp,
        "CoreTool",
        "Debug",
        "macosx",
        &iso_dd,
        arch,
        &stage_dir,
        None,
        &BTreeMap::new(),
        Some(&repo),
        &[],
    )
    .expect("synthesize delegate args for standalone .xcodeproj");
    let xb_out = Command::new("/usr/bin/xcodebuild")
        .args(&xb_args)
        .output()
        .expect("invoke real /usr/bin/xcodebuild");
    assert!(
        xb_out.status.success(),
        "real xcodebuild delegation failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&xb_out.stdout),
        String::from_utf8_lossy(&xb_out.stderr)
    );
    let tool_bin = iso_dd.join("Build/Products/Debug/CoreTool");
    let run_out = Command::new(&tool_bin)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", tool_bin.display()));
    assert!(
        run_out.status.success(),
        "CoreTool failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let version = String::from_utf8_lossy(&run_out.stdout).trim().to_string();
    assert_eq!(
        version, "100",
        "expected standalone .xcodeproj delegation to honor Package.resolved pin 1.0.0 (100), not 1.1.0 (110)"
    );

    // 3. End-to-end real user path with pre-seeded `SourcePackages`: resolve the pinned 1.0.0
    //    checkout via real `xcodebuild -resolvePackageDependencies`, run `build_macos_direct_tests`
    //    + `run_direct_test_suite`, and verify `Core` is delegated and `CoreTests` observes `100`.
    let seeded_sp = td.path().join("SeededSourcePackages");
    let seeded_dd = td.path().join("SeededResolveDD");
    fs::create_dir_all(&seeded_sp).unwrap();
    fs::create_dir_all(&seeded_dd).unwrap();
    let resolve_out = Command::new("/usr/bin/xcodebuild")
        .args([
            "-resolvePackageDependencies",
            "-project",
            &root_xp.display().to_string(),
            "-scheme",
            "CoreTests",
            "-derivedDataPath",
            &seeded_dd.display().to_string(),
            "-clonedSourcePackagesDirPath",
            &seeded_sp.display().to_string(),
        ])
        .output()
        .expect("invoke xcodebuild -resolvePackageDependencies");
    assert!(
        resolve_out.status.success(),
        "xcodebuild -resolvePackageDependencies failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&resolve_out.stdout),
        String::from_utf8_lossy(&resolve_out.stderr)
    );

    let mut seeded_opts = MacosDirectTestBuildOptions::new(
        &repo,
        td.path().join("work_seeded"),
        td.path().join("cache_seeded"),
    );
    seeded_opts.project_kind = LinuxProjectKind::XcodeProj;
    seeded_opts.platform = ApplePlatform::MacOs;
    seeded_opts.scheme_or_target = Some("CoreTests".into());
    seeded_opts.allow_run_scripts = true;
    seeded_opts.cloned_source_packages_dirs = vec![seeded_sp];

    let built =
        build_macos_direct_tests(&seeded_opts).expect("direct test build with seeded SPM dep");
    assert_eq!(built.delegated_targets, ["Core"]);
    let run = run_direct_test_suite(&seeded_opts, &DirectTestRunOptions::default())
        .expect("direct test run");
    assert!(
        run.ok && run.passed == 1 && run.failed == 0,
        "expected seeded end-to-end CoreTests run to observe PinnedLib 1.0.0 (100):\n{}",
        run.output
    );

    // A checked-out product must expose its internal declarations to the test bundle.
    seeded_opts.scheme_or_target = Some("CheckoutTests".into());
    let run = run_direct_test_suite(&seeded_opts, &DirectTestRunOptions::default())
        .expect("testable import of a checked-out package");
    assert!(
        run.ok && run.passed == 1 && run.failed == 0,
        "expected the checkout's internal version to be accessible:\n{}",
        run.output
    );
}
