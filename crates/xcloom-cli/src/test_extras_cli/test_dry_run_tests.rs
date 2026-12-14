use super::*;
use crate::devux::test_direct_helpers::detect_local_test_project_layout;
use clap::Parser;

#[test]
fn standalone_spm_test_dry_run_runs_real_preflight_and_renders_structured_plan() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("CalcPkg");
    std::fs::create_dir_all(pkg.join("Sources/Calc")).unwrap();
    std::fs::create_dir_all(pkg.join("Tests/CalcTests")).unwrap();
    std::fs::write(pkg.join("Sources/Calc/Calc.swift"), "public let c = 1\n").unwrap();
    std::fs::write(
        pkg.join("Tests/CalcTests/CalcTests.swift"),
        "import XCTest\nfinal class CalcTests: XCTestCase { func testOne() {} }\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CalcPkg",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "Calc"),
        .testTarget(name: "CalcTests", dependencies: ["Calc"]),
    ]
)
"#,
    )
    .unwrap();

    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "test",
        "--local",
        "--dry-run",
        "--repo",
        pkg.to_str().unwrap(),
        "--filter",
        "CalcTests/testOne",
    ])
    .unwrap();
    let crate::Commands::Test(args) = cli.cmd else {
        panic!("expected Test command");
    };
    let rep = plan_local_test_dry_run(
        &args,
        &pkg,
        None,
        detect_local_test_project_layout(&pkg, None, &args).unwrap(),
        vec!["CalcTests/testOne".to_string()],
        &[DirectTestFilterSpec::filter("CalcTests/testOne")],
        None,
    )
    .unwrap();
    assert!(rep.dry_run);
    if cfg!(target_os = "macos") {
        assert_eq!(rep.engine.as_deref(), Some("direct"));
    } else {
        assert_eq!(rep.engine.as_deref(), Some("swiftpm"));
    }
    assert!(rep.engine_fallback_reason.is_none());
    assert_eq!(rep.platform.as_deref(), Some("macos"));
    assert_eq!(rep.package.as_deref(), Some("Package.swift"));
    assert_eq!(rep.selected_filters, vec!["CalcTests/testOne"]);
    assert!(!rep.would_run.is_empty());
    assert!(serde_json::to_value(&rep)
        .unwrap()
        .get("engine_pending_resolution")
        .is_none());

    let text = render_test_dry_run_human(&args, &rep);
    if cfg!(target_os = "macos") {
        assert!(text.contains("engine     direct"), "{text}");
    } else {
        assert!(text.contains("engine     swiftpm"), "{text}");
    }
    assert!(text.contains("platform   macos"), "{text}");
    assert!(text.contains("package    Package.swift"), "{text}");
    assert!(text.contains("CalcTests/testOne"), "{text}");
    assert!(text.contains("would run:"), "{text}");

    // Package without testTarget reports fallback to swiftpm explicitly.
    std::fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CalcPkg",
    platforms: [.macOS(.v14)],
    targets: [.target(name: "Calc")]
)
"#,
    )
    .unwrap();
    let rep_fb = plan_local_test_dry_run(
        &args,
        &pkg,
        None,
        detect_local_test_project_layout(&pkg, None, &args).unwrap(),
        Vec::new(),
        &[],
        None,
    )
    .unwrap();
    assert_eq!(rep_fb.engine.as_deref(), Some("swiftpm"));
    if cfg!(target_os = "macos") {
        assert!(
            rep_fb
                .engine_fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("no testTarget")),
            "expected no testTarget fallback reason, got: {:?}",
            rep_fb.engine_fallback_reason
        );
    } else {
        assert!(rep_fb.engine_fallback_reason.is_none());
    }

    // Standalone SPM + ios-simulator + --untrusted-pr predicts "swiftpm" matching devux.rs.
    let untrusted_cli = crate::Cli::try_parse_from([
        "xcloom",
        "test",
        "--local",
        "--dry-run",
        "--repo",
        pkg.to_str().unwrap(),
        "--platform",
        "ios-simulator",
        "--untrusted-pr",
    ])
    .unwrap();
    let crate::Commands::Test(untrusted_args) = untrusted_cli.cmd else {
        panic!("expected Test command");
    };
    let rep_untrusted = plan_local_test_dry_run(
        &untrusted_args,
        &pkg,
        None,
        detect_local_test_project_layout(&pkg, None, &untrusted_args).unwrap(),
        Vec::new(),
        &[],
        None,
    )
    .unwrap();
    assert_eq!(rep_untrusted.engine.as_deref(), Some("swiftpm"));
}

#[test]
fn test_plan_marks_only_automatic_engine_selection_pending_remote_packages() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path();
    for (dir, source) in [
        ("Sources/Calc", "public let c = 1"),
        (
            "Tests/CalcTests",
            "import XCTest\nfinal class CalcTests: XCTestCase { func testOne() {} }",
        ),
    ] {
        std::fs::create_dir_all(pkg.join(dir)).unwrap();
        std::fs::write(pkg.join(dir).join("Calc.swift"), source).unwrap();
    }
    std::fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Calc",
    platforms: [.macOS(.v14)],
    dependencies: [.package(url: "https://example.invalid/decimal-kit.git", exact: "1.0.0")],
    targets: [
        .target(name: "Calc", dependencies: [.product(name: "DecimalKit", package: "decimal-kit")]),
        .testTarget(name: "CalcTests", dependencies: ["Calc"]),
    ]
)
"#,
    )
    .unwrap();
    for engine in ["auto", "direct", "xcodebuild"] {
        let args = TestArgs {
            dry_run: true,
            engine: Some(engine.to_owned()),
            cloned_source_packages_dir: Some(pkg.join("SourcePackages")),
            ..Default::default()
        };
        let report = plan_local_test_dry_run(
            &args,
            pkg,
            None,
            detect_local_test_project_layout(pkg, None, &args).unwrap(),
            Vec::new(),
            &[],
            None,
        )
        .unwrap();
        let json = serde_json::to_value(&report).unwrap();
        let text = render_test_dry_run_human(&args, &report);
        assert!(report.dry_run && report.ok && report.executed == 0);
        if cfg!(target_os = "macos") && engine == "auto" {
            assert_eq!(json["engine"], "direct");
            assert_eq!(json["engine_pending_resolution"], true, "{text}");
            assert!(report.engine_fallback_reason.is_none());
            assert!(report.would_run[0].contains("swift package resolve"));
            assert!(
                text.contains("pending SwiftPM resolution") && text.contains("swift test"),
                "{text}"
            );
        } else {
            assert!(json.get("engine_pending_resolution").is_none(), "{text}");
            assert!(!text.contains("pending SwiftPM resolution"));
        }
        assert!(!pkg.join("SourcePackages").exists() && !pkg.join("Package.resolved").exists());
    }
}

#[test]
fn dry_run_preserves_strict_only_testing_fallback_parity() {
    use clap::Parser;
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("StrictPkg");
    std::fs::create_dir_all(pkg.join("Sources/Calc")).unwrap();
    std::fs::create_dir_all(pkg.join("Tests/CalcTests")).unwrap();
    std::fs::write(pkg.join("Sources/Calc/Calc.swift"), "public let x = 1\n").unwrap();
    std::fs::write(
        pkg.join("Tests/CalcTests/CalcTests.swift"),
        "import XCTest\nfinal class CalcTests: XCTestCase { func testA() {} }\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "StrictPkg",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "Calc"),
        .testTarget(name: "CalcTests", dependencies: ["Calc"]),
    ]
)
"#,
    )
    .unwrap();

    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "test",
        "--local",
        "--dry-run",
        "--repo",
        pkg.to_str().unwrap(),
        "--only-testing",
        "NonExistentTarget/testFoo",
    ])
    .unwrap();
    let crate::Commands::Test(args) = cli.cmd else {
        panic!("expected Test command");
    };
    let strict_specs = vec![DirectTestFilterSpec::only_testing(
        "NonExistentTarget/testFoo",
    )];
    let rep = plan_local_test_dry_run(
        &args,
        &pkg,
        None,
        detect_local_test_project_layout(&pkg, None, &args).unwrap(),
        vec!["NonExistentTarget/testFoo".to_string()],
        &strict_specs,
        None,
    )
    .unwrap();
    // Strict `--only-testing` targeting an unknown target must NOT claim direct eligibility
    // if real execution would fall back or fail on it.
    if cfg!(target_os = "macos") {
        assert_eq!(
            rep.engine.as_deref(),
            Some("swiftpm"),
            "strict --only-testing miss must fall back identically to real execution: {rep:?}"
        );
    }
}
