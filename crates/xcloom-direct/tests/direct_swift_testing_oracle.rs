#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::{
    build_macos_direct_tests, run_direct_test_suite, DirectTestRunOptions, LinuxProjectKind,
    MacosDirectTestBuildOptions,
};

#[test]
fn direct_swift_testing_and_xctest_mixed_package_filters_passes_fails_and_skips() {
    let td = tempfile::tempdir().expect("tempdir");
    let pkg = td.path().join("MixedPkg");
    fs::create_dir_all(pkg.join("Sources/MathCore")).unwrap();
    fs::create_dir_all(pkg.join("Tests/MixedTests")).unwrap();

    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MixedPkg",
    platforms: [.macOS(.v14)],
    products: [.library(name: "MathCore", targets: ["MathCore"])],
    targets: [
        .target(name: "MathCore"),
        .testTarget(name: "MixedTests", dependencies: ["MathCore"]),
    ]
)
"#,
    )
    .unwrap();

    fs::write(
        pkg.join("Sources/MathCore/Calc.swift"),
        r#"public enum Calc {
    public static func add(_ a: Int, _ b: Int) -> Int { a + b }
    public static func mul(_ a: Int, _ b: Int) -> Int { a * b }
}
"#,
    )
    .unwrap();

    fs::write(
        pkg.join("Tests/MixedTests/MixedTests.swift"),
        r#"import MathCore
import Testing
import XCTest

@Suite("Math Suite Display")
struct MathSuite {
    @Test func addsCorrectly() {
        #expect(Calc.add(2, 3) == 5)
    }

    @Test("Multiplies values") func multipliesCorrectly() {
        #expect(Calc.mul(3, 4) == 12)
    }

    @Test(.disabled("known skip")) func skippedCheck() {
        #expect(Bool(false))
    }

    @Test func deliberateFailure() {
        #expect(Calc.add(1, 1) == 3)
    }
}

@Test func topLevelSwiftTest() {
    #expect(Calc.add(10, 20) == 30)
}

final class LegacyXCTests: XCTestCase {
    func testLegacyAdd() {
        XCTAssertEqual(Calc.add(4, 5), 9)
    }

    func testLegacyMul() {
        XCTAssertEqual(Calc.mul(2, 6), 12)
    }
}
"#,
    )
    .unwrap();

    let work = td.path().join("work");
    let cache = td.path().join("cache");
    let mut opts = MacosDirectTestBuildOptions::new(&pkg, &work, &cache);
    opts.project_kind = LinuxProjectKind::SwiftPackage;
    opts.platform = ApplePlatform::MacOs;

    // 1. Verify build produces cached Swift Testing runner alongside `.xctest` bundle.
    let built = build_macos_direct_tests(&opts).expect("build_macos_direct_tests");
    assert_eq!(built.bundles.len(), 1);
    assert!(built.bundles[0].uses_xctest);
    assert!(built.bundles[0].uses_swift_testing);
    assert!(
        built
            .swift_testing_runner_bin
            .as_ref()
            .is_some_and(|p| p.is_file()),
        "expected cached Swift Testing runner binary to be compiled"
    );

    // 2. Single Swift Testing `@Test` filter executes ONLY that test and passes.
    let st_one = run_direct_test_suite(
        &opts,
        &DirectTestRunOptions::default().with_filter_csv("MixedTests/MathSuite/addsCorrectly()"),
    )
    .expect("filtered Swift Testing single pass");
    assert!(st_one.ok, "output:\n{}", st_one.output);
    assert_eq!(st_one.passed, 1, "output:\n{}", st_one.output);
    assert_eq!(st_one.failed, 0, "output:\n{}", st_one.output);
    assert_eq!(st_one.skipped, 0, "output:\n{}", st_one.output);

    // 3. Multiple Swift Testing filters (`@Test("Display")` + top-level `@Test`).
    let st_two = run_direct_test_suite(
        &opts,
        &DirectTestRunOptions::default().with_filter_csv(
            "MixedTests/MathSuite/multipliesCorrectly(),MixedTests/topLevelSwiftTest()",
        ),
    )
    .expect("filtered Swift Testing multi pass");
    assert!(st_two.ok, "output:\n{}", st_two.output);
    assert_eq!(st_two.passed, 2, "output:\n{}", st_two.output);
    assert_eq!(st_two.failed, 0, "output:\n{}", st_two.output);

    // 4. Skipped `@Test(.disabled(...))` is counted as skipped (`➜ Test ... skipped`).
    let st_skip = run_direct_test_suite(
        &opts,
        &DirectTestRunOptions::default().with_filter_csv("MixedTests/MathSuite/skippedCheck()"),
    )
    .expect("filtered Swift Testing skipped");
    assert!(st_skip.ok, "output:\n{}", st_skip.output);
    assert_eq!(st_skip.skipped, 1, "output:\n{}", st_skip.output);
    assert_eq!(st_skip.passed, 0, "output:\n{}", st_skip.output);

    // 5. Failing `@Test` reports `ok = false`, `failed = 1`, and prints symbolic `(aka ...)` / issue location.
    let st_fail = run_direct_test_suite(
        &opts,
        &DirectTestRunOptions::default()
            .with_filter_csv("MixedTests/MathSuite/deliberateFailure()"),
    )
    .expect("filtered Swift Testing failure");
    assert!(!st_fail.ok, "failing Swift Testing case must fail run");
    assert_eq!(st_fail.failed, 1, "output:\n{}", st_fail.output);
    assert!(
        st_fail.output.contains("deliberateFailure"),
        "output:\n{}",
        st_fail.output
    );

    // 6. XCTestCase filter executes ONLY that XCTestCase method and passes cleanly.
    let xc_one = run_direct_test_suite(
        &opts,
        &DirectTestRunOptions::default().with_filter_csv("LegacyXCTests/testLegacyAdd"),
    )
    .expect("filtered XCTestCase");
    assert!(xc_one.ok, "output:\n{}", xc_one.output);
    assert_eq!(xc_one.passed, 1, "output:\n{}", xc_one.output);
    assert_eq!(xc_one.failed, 0, "output:\n{}", xc_one.output);
}
