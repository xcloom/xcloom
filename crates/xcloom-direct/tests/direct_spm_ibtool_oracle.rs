//! T1 oracle: SwiftPM `.xib` and `.storyboard` resources (both unlocalized and `.lproj`
//! localized, including implicit sibling resources under explicit `sources:`,
//! `customModuleProvider="target"` class mangling, and hyphenated package/target names), plus
//! `.copy(...)` verbatim handling and `exclude:` suppression, compiled via CAS-cached `ibtool` in
//! the Direct Engine and verified byte-for-byte against real `xcodebuild`, `plutil -lint`, and
//! `codesign`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, build_macos_direct_tests, MacosDirectBuildOptions,
    MacosDirectTestBuildOptions,
};
use xcloom_direct::LinuxProjectKind;

const MINIMAL_IOS_XIB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.XIB" version="3.0" toolsVersion="23000" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
    <dependencies>
        <plugIn identifier="com.apple.InterfaceBuilder.IBCocoaTouchPlugin" version="23000"/>
        <capability name="Safe area layout guides" minToolsVersion="9.0"/>
        <capability name="documents saved in the Xcode 8 format" minToolsVersion="8.0"/>
    </dependencies>
    <objects>
        <placeholder placeholderIdentifier="IBFilesOwner" id="-1" userLabel="File's Owner"/>
        <placeholder placeholderIdentifier="IBFirstResponder" id="-2" customClass="UIResponder"/>
        <view contentMode="scaleToFill" id="iN0-l3-epB">
            <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
            <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
            <viewLayoutGuide key="safeArea" id="vUN-kp-3ea"/>
        </view>
    </objects>
</document>
"#;

fn custom_class_ios_xib(class_name: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.XIB" version="3.0" toolsVersion="23000" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
    <dependencies>
        <plugIn identifier="com.apple.InterfaceBuilder.IBCocoaTouchPlugin" version="23000"/>
        <capability name="Safe area layout guides" minToolsVersion="9.0"/>
        <capability name="documents saved in the Xcode 8 format" minToolsVersion="8.0"/>
    </dependencies>
    <objects>
        <placeholder placeholderIdentifier="IBFilesOwner" id="-1" userLabel="File's Owner"/>
        <placeholder placeholderIdentifier="IBFirstResponder" id="-2" customClass="UIResponder"/>
        <view contentMode="scaleToFill" id="iN0-l3-epB" customClass="{class_name}" customModuleProvider="target">
            <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
            <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
            <viewLayoutGuide key="safeArea" id="vUN-kp-3ea"/>
        </view>
    </objects>
</document>
"#
    )
}

fn custom_class_ios_storyboard(class_name: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" version="3.0" toolsVersion="23000" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES" initialViewController="BYZ-38-t0r">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
    <dependencies>
        <plugIn identifier="com.apple.InterfaceBuilder.IBCocoaTouchPlugin" version="23000"/>
        <capability name="Safe area layout guides" minToolsVersion="9.0"/>
        <capability name="documents saved in the Xcode 8 format" minToolsVersion="8.0"/>
    </dependencies>
    <scenes>
        <scene sceneID="tne-QT-ifu">
            <objects>
                <viewController id="BYZ-38-t0r" customClass="{class_name}" customModuleProvider="target" sceneMemberID="viewController">
                    <view key="view" contentMode="scaleToFill" id="8bC-Xf-vdC">
                        <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
                        <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                        <viewLayoutGuide key="safeArea" id="6Tk-OE-BBY"/>
                    </view>
                </viewController>
                <placeholder placeholderIdentifier="IBFirstResponder" id="dkx-z0-nzr" sceneMemberID="firstResponder"/>
            </objects>
        </scene>
    </scenes>
</document>
"#
    )
}

fn collect_rel_files(root: &Path) -> BTreeSet<String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<String>) {
        let mut ents: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        ents.sort();
        for p in ents {
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

fn assert_plutil_lint(path: &Path) {
    let out = Command::new("/usr/bin/plutil")
        .args(["-lint"])
        .arg(path)
        .output()
        .expect("run plutil -lint");
    assert!(
        out.status.success(),
        "plutil -lint failed for {}: stdout={} stderr={}",
        path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_compiled_bundle_matches_xcodebuild(
    direct_bundle: &Path,
    xc_bundle: &Path,
    min_nibs: usize,
    min_plists: usize,
) -> BTreeSet<String> {
    let direct_files = collect_rel_files(direct_bundle);
    let xc_files = collect_rel_files(xc_bundle);
    assert_eq!(
        direct_files, xc_files,
        "Direct Engine SwiftPM resource bundle layout must match xcodebuild"
    );

    let mut verified_nibs = 0usize;
    let mut linted_plists = 0usize;
    for rel in &direct_files {
        let direct_path = direct_bundle.join(rel);
        if rel.ends_with(".plist") {
            assert_plutil_lint(&direct_path);
            linted_plists += 1;
        } else if rel.ends_with(".nib") {
            let direct_bytes = fs::read(&direct_path).unwrap();
            assert!(
                direct_bytes.starts_with(b"NIBArchive") || direct_bytes.starts_with(b"bplist00"),
                "expected NIBArchive or bplist00 magic in {}, got {:?}",
                direct_path.display(),
                &direct_bytes[..direct_bytes.len().min(16)]
            );
            let xc_bytes = fs::read(xc_bundle.join(rel)).unwrap();
            assert_eq!(
                direct_bytes, xc_bytes,
                "compiled .nib '{}' must match xcodebuild byte-for-byte",
                rel
            );
            verified_nibs += 1;
        }
    }
    assert!(
        verified_nibs >= min_nibs,
        "expected at least {min_nibs} compiled .nib files, verified {verified_nibs}"
    );
    assert!(
        linted_plists >= min_plists,
        "expected at least {min_plists} .plist files, linted {linted_plists}"
    );
    direct_files
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn direct_spm_ibtool_matches_xcodebuild_layout_and_passes_plutil_and_codesign() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SpmIbOracleApp");
    let pkg = repo.join("hy-pkg");
    let target_dir = pkg.join("Lib");
    fs::create_dir_all(target_dir.join("Src")).unwrap();
    fs::create_dir_all(target_dir.join("UI")).unwrap();
    fs::create_dir_all(target_dir.join("en.lproj")).unwrap();
    fs::create_dir_all(target_dir.join("fr.lproj")).unwrap();
    fs::create_dir_all(target_dir.join("Copied")).unwrap();
    fs::create_dir_all(target_dir.join("Excluded")).unwrap();

    fs::write(
        target_dir.join("Src/MyLib.swift"),
        r#"import UIKit
public final class CardView: UIView {}
public final class MainViewController: UIViewController {}
public func uiComponentsBundle() -> Bundle { Bundle.module }
"#,
    )
    .unwrap();
    let card_xib = custom_class_ios_xib("CardView");
    let main_sb = custom_class_ios_storyboard("MainViewController");
    fs::write(target_dir.join("UI/Card.xib"), &card_xib).unwrap();
    fs::write(target_dir.join("en.lproj/Banner.xib"), MINIMAL_IOS_XIB).unwrap();
    fs::write(target_dir.join("en.lproj/Main.storyboard"), &main_sb).unwrap();
    fs::write(target_dir.join("fr.lproj/Main.storyboard"), &main_sb).unwrap();
    fs::write(target_dir.join("Copied/Verbatim.xib"), MINIMAL_IOS_XIB).unwrap();
    fs::write(target_dir.join("Excluded/Ignored.xib"), MINIMAL_IOS_XIB).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "hy-pkg",
    defaultLocalization: "en",
    platforms: [.iOS(.v17)],
    products: [.library(name: "My-Lib", targets: ["My-Lib"])],
    targets: [
        .target(
            name: "My-Lib",
            path: "Lib",
            exclude: ["Excluded"],
            sources: ["Src/MyLib.swift"],
            resources: [.copy("Copied")]
        )
    ]
)
"#,
    )
    .unwrap();

    // 1. Oracle ground truth: build the hyphenated SwiftPM package with real `xcodebuild`.
    let xc_dd = td.path().join("xcodebuild-dd");
    let xc_out = Command::new("/usr/bin/xcodebuild")
        .current_dir(&pkg)
        .args([
            "-scheme",
            "hy-pkg",
            "-destination",
            "generic/platform=iOS Simulator",
            "-configuration",
            "Debug",
            "-derivedDataPath",
        ])
        .arg(&xc_dd)
        .arg("build")
        .output()
        .expect("run xcodebuild on SwiftPM package");
    assert!(
        xc_out.status.success(),
        "xcodebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&xc_out.stdout),
        String::from_utf8_lossy(&xc_out.stderr)
    );
    let xc_bundle = xc_dd.join("Build/Products/Debug-iphonesimulator/hy-pkg_My-Lib.bundle");
    assert!(
        xc_bundle.is_dir(),
        "expected xcodebuild resource bundle at {}",
        xc_bundle.display()
    );

    // 2. Host iOS app linking local hyphenated `hy-pkg` (`My-Lib`) built via Direct Engine.
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::write(
        repo.join("App/Main.swift"),
        "import UIKit\nimport My_Lib\n@main final class AppDelegate: UIResponder, UIApplicationDelegate {\n    func touch() -> String { uiComponentsBundle().bundlePath }\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: SpmIbOracleApp
options:
  bundleIdPrefix: dev.xcloom.oracle
  deploymentTarget:
    iOS: "17.0"
packages:
  hy-pkg:
    path: hy-pkg
targets:
  SpmIbOracleApp:
    type: application
    platform: iOS
    sources: [App]
    dependencies:
      - package: hy-pkg
        product: My-Lib
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.oracle.spmib
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: "-"
        CODE_SIGN_STYLE: Manual
"#,
    )
    .unwrap();

    let cache_dir = td.path().join("direct-cache");
    let mut opts = MacosDirectBuildOptions::new(&repo, td.path().join("work-1"), &cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;

    let res = build_macos_direct(&opts).expect("direct build with SwiftPM IB resources");
    let direct_bundle = res.app_path.join("hy-pkg_My-Lib.bundle");
    assert!(
        direct_bundle.is_dir(),
        "expected Direct Engine resource bundle at {}",
        direct_bundle.display()
    );

    // 3. Verify layout, plutil -lint, and byte-for-byte `.nib` / `.storyboardc` parity against
    //    real `xcodebuild` (including `customModuleProvider="target"` mangling with `--module
    //    hy-pkg_My-Lib`).
    let direct_files = assert_compiled_bundle_matches_xcodebuild(&direct_bundle, &xc_bundle, 4, 3);
    assert!(direct_files.contains("Card.nib"));
    assert!(direct_files.contains("en.lproj/Banner.nib"));
    assert!(direct_files
        .iter()
        .any(|f| f.starts_with("en.lproj/Main.storyboardc/")));
    assert!(direct_files
        .iter()
        .any(|f| f.starts_with("fr.lproj/Main.storyboardc/")));
    assert!(direct_files.contains("Copied/Verbatim.xib"));
    assert!(!direct_files.iter().any(|f| f.contains("Ignored")));
    assert!(!direct_files.contains("Card.xib"));
    assert!(!direct_files.contains("Copied/Verbatim.nib"));
    assert_eq!(
        fs::read_to_string(direct_bundle.join("Copied/Verbatim.xib")).unwrap(),
        MINIMAL_IOS_XIB,
        ".copy(...) .xib must be byte-for-byte verbatim"
    );
    let card_nib_bytes = fs::read(direct_bundle.join("Card.nib")).unwrap();
    assert!(
        bytes_contain(&card_nib_bytes, b"_TtC13hy-pkg_My-Lib8CardView"),
        "Card.nib must encode SwiftPM resource-bundle module name hy-pkg_My-Lib"
    );
    let sb_has_mangled_vc = direct_files
        .iter()
        .filter(|f| f.starts_with("en.lproj/Main.storyboardc/") && f.ends_with(".nib"))
        .any(|rel| {
            let bytes = fs::read(direct_bundle.join(rel)).unwrap();
            bytes_contain(&bytes, b"_TtC13hy-pkg_My-Lib18MainViewController")
        });
    assert!(
        sb_has_mangled_vc,
        "en.lproj/Main.storyboardc must encode _TtC13hy-pkg_My-Lib18MainViewController"
    );

    // 4. Verify `codesign --verify --deep --strict` on the built `.app`.
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&res.app_path)
        .output()
        .expect("run codesign --verify");
    assert!(
        cs.status.success(),
        "codesign verify failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cs.stdout),
        String::from_utf8_lossy(&cs.stderr)
    );

    // 5. Warm rebuild with fresh work_dir reuses CAS cleanly.
    let mut opts_warm = MacosDirectBuildOptions::new(&repo, td.path().join("work-2"), &cache_dir);
    opts_warm.project_kind = LinuxProjectKind::XcodeGen;
    opts_warm.platform = ApplePlatform::IosSimulator;
    opts_warm.configuration = "Debug".into();
    opts_warm.global_cache_dir = None;
    opts_warm.code_sign = true;
    let res_warm = build_macos_direct(&opts_warm).expect("warm direct build");
    assert!(
        res_warm.cas_hits > 0,
        "warm rebuild must hit CAS, got hits={} misses={}",
        res_warm.cas_hits,
        res_warm.cas_misses
    );
    assert_eq!(
        collect_rel_files(&res_warm.app_path.join("hy-pkg_My-Lib.bundle")),
        direct_files
    );
}

#[test]
fn standalone_spm_test_target_compiles_ib_resources_matching_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("hy-test-pkg");
    let lib_dir = pkg.join("Sources/Core-Lib");
    let test_dir = pkg.join("Tests/Core-LibTests");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::create_dir_all(test_dir.join("en.lproj")).unwrap();
    fs::create_dir_all(test_dir.join("Copied")).unwrap();

    fs::write(lib_dir.join("CoreLib.swift"), "public struct CoreLib {}\n").unwrap();
    fs::write(
        test_dir.join("CoreLibTests.swift"),
        r#"import UIKit
import XCTest
import Core_Lib
final class FixtureView: UIView {}
final class FlowViewController: UIViewController {}
final class CoreLibTests: XCTestCase {
    func testBundleExists() {
        XCTAssertNotNil(Bundle.module.url(forResource: "TestFixture", withExtension: "nib"))
    }
}
"#,
    )
    .unwrap();
    fs::write(
        test_dir.join("TestFixture.xib"),
        custom_class_ios_xib("FixtureView"),
    )
    .unwrap();
    fs::write(test_dir.join("en.lproj/TestBanner.xib"), MINIMAL_IOS_XIB).unwrap();
    fs::write(
        test_dir.join("en.lproj/TestFlow.storyboard"),
        custom_class_ios_storyboard("FlowViewController"),
    )
    .unwrap();
    fs::write(test_dir.join("Copied/Raw.xib"), MINIMAL_IOS_XIB).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "hy-test-pkg",
    defaultLocalization: "en",
    platforms: [.iOS(.v17)],
    products: [.library(name: "Core-Lib", targets: ["Core-Lib"])],
    targets: [
        .target(name: "Core-Lib"),
        .testTarget(
            name: "Core-LibTests",
            dependencies: ["Core-Lib"],
            resources: [.copy("Copied")]
        )
    ]
)
"#,
    )
    .unwrap();

    // 1. Oracle ground truth: build standalone SwiftPM tests with real `xcodebuild`.
    let xc_dd = td.path().join("xcodebuild-test-dd");
    let xc_out = Command::new("/usr/bin/xcodebuild")
        .current_dir(&pkg)
        .args([
            "-scheme",
            "hy-test-pkg",
            "-destination",
            "generic/platform=iOS Simulator",
            "-configuration",
            "Debug",
            "-derivedDataPath",
        ])
        .arg(&xc_dd)
        .arg("build-for-testing")
        .output()
        .expect("run xcodebuild build-for-testing on SwiftPM package");
    assert!(
        xc_out.status.success(),
        "xcodebuild build-for-testing failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&xc_out.stdout),
        String::from_utf8_lossy(&xc_out.stderr)
    );
    let xc_test_bundle =
        xc_dd.join("Build/Products/Debug-iphonesimulator/hy-test-pkg_Core-LibTests.bundle");
    assert!(
        xc_test_bundle.is_dir(),
        "expected xcodebuild test resource bundle at {}",
        xc_test_bundle.display()
    );

    // 2. Direct Engine standalone SwiftPM test build.
    let mut opts = MacosDirectTestBuildOptions::new(
        &pkg,
        td.path().join("test-work"),
        td.path().join("test-cache"),
    );
    opts.project_kind = LinuxProjectKind::SwiftPackage;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("Core-LibTests".to_string());
    opts.global_cache_dir = None;

    let res = build_macos_direct_tests(&opts).expect("standalone SwiftPM test build with IB");
    assert_eq!(res.bundles.len(), 1);
    let xctest_bundle = &res.bundles[0].xctest_bundle_path;
    let test_res_bundle = xctest_bundle.join("hy-test-pkg_Core-LibTests.bundle");
    assert!(
        test_res_bundle.is_dir(),
        "expected test resource bundle at {}",
        test_res_bundle.display()
    );

    // 3. Compare layout, plutil -lint, and every compiled `.nib` / `.storyboardc` byte-for-byte
    //    against real `xcodebuild`.
    let files = assert_compiled_bundle_matches_xcodebuild(&test_res_bundle, &xc_test_bundle, 3, 2);
    assert!(files.contains("TestFixture.nib"));
    assert!(files.contains("en.lproj/TestBanner.nib"));
    assert!(files
        .iter()
        .any(|f| f.starts_with("en.lproj/TestFlow.storyboardc/")));
    assert!(files.contains("Copied/Raw.xib"));
    assert!(!files.contains("TestFixture.xib"));
    assert!(!files.contains("en.lproj/TestBanner.xib"));
    assert!(!files.contains("en.lproj/TestFlow.storyboard"));
    assert!(!files.contains("Copied/Raw.nib"));
    assert_eq!(
        fs::read_to_string(test_res_bundle.join("Copied/Raw.xib")).unwrap(),
        MINIMAL_IOS_XIB
    );
    let fixture_nib = fs::read(test_res_bundle.join("TestFixture.nib")).unwrap();
    assert!(
        bytes_contain(&fixture_nib, b"_TtC25hy-test-pkg_Core-LibTests11FixtureView"),
        "TestFixture.nib must encode SwiftPM test resource-bundle module name hy-test-pkg_Core-LibTests"
    );
}
