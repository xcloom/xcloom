//! T1 oracle: `xcloom test` plans a test bundle's graph the way an app build does. A macOS
//! framework dependency (which the engine does not lay out as `Versions/A`) used to send the
//! whole test run to xcodebuild; on a trusted build it is now delegated to
//! `xcodebuild -target`, the test bundle is compiled by the engine against it, and the tests
//! run and pass. Untrusted builds still fall back (control).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::{
    build_macos_direct_tests, preflight_direct_macos_test_eligibility_with_specs,
    run_direct_macos_xctest, DirectAutoPreflight, LinuxProjectKind, MacosDirectTestBuildOptions,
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
    scheme: {}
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

    let run = run_direct_macos_xctest(&opts, None, None).expect("direct test run");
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
