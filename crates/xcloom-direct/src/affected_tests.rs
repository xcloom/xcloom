use super::{
    compute_affected_test_targets, normalize_repo_rel_path, render_affected_tests_human,
    render_affected_tests_json, AffectedTestsMode, AffectedTestsRequest,
};
use std::fs;
use std::path::Path;
use xcloom_core::config::ApplePlatform;

#[test]
fn json_project_defers_selection_to_the_scheme_only_for_nonempty_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("Demo.xcodeproj");
    fs::create_dir(&project).unwrap();
    fs::write(project.join("project.xcproj"), "{}").unwrap();
    let workspace = root.join("Demo.xcworkspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("contents.xcworkspacedata"),
        r#"<Workspace version="1.0"><FileRef location="group:Demo.xcodeproj"></FileRef></Workspace>"#).unwrap();
    for container in [&project, &workspace] {
        let mut req =
            AffectedTestsRequest::new(root, container, None, ApplePlatform::IosSimulator, vec![]);
        let empty = compute_affected_test_targets(&req).unwrap();
        assert_eq!(empty.mode, AffectedTestsMode::Selected);
        assert!(empty.affected_targets.is_empty() && empty.fallback_reason.is_none());
        req.changed_files.push("Tests/Smoke.swift".into());
        let report = compute_affected_test_targets(&req).unwrap();
        assert_eq!(report.mode, AffectedTestsMode::AllTests);
        assert_eq!(report.changed_files_analyzed, 1);
        assert!(report
            .fallback_reason
            .as_deref()
            .unwrap()
            .contains("project.xcproj"));
        assert!(render_affected_tests_human(&report).contains("scheme runner"));
        fs::write(project.join("project.pbxproj"), "invalid").unwrap();
    }
    fs::remove_file(project.join("project.xcproj")).unwrap();
    let broken = AffectedTestsRequest::new(
        root,
        project,
        None,
        ApplePlatform::IosSimulator,
        vec!["Tests/Smoke.swift".into()],
    );
    assert!(compute_affected_test_targets(&broken).is_err());
}

#[test]
fn repo_rel_paths_fold_parent_components() {
    assert_eq!(
        normalize_repo_rel_path("apps/a/ios/../../../packages/Core/Sources"),
        "packages/Core/Sources"
    );
    assert_eq!(
        normalize_repo_rel_path("./App/./View.swift"),
        "App/View.swift"
    );
    assert_eq!(normalize_repo_rel_path("../outside/x"), "../outside/x");
}

fn create_multi_target_test_repo(root: &Path) {
    fs::create_dir_all(root.join("Demo.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("SharedKit")).unwrap();
    fs::create_dir_all(root.join("FeatureA")).unwrap();
    fs::create_dir_all(root.join("FeatureB")).unwrap();
    fs::create_dir_all(root.join("App")).unwrap();
    fs::create_dir_all(root.join("SharedKitTests")).unwrap();
    fs::create_dir_all(root.join("FeatureATests")).unwrap();
    fs::create_dir_all(root.join("FeatureBTests")).unwrap();
    fs::create_dir_all(root.join("AppUITests")).unwrap();

    fs::write(root.join("SharedKit/Core.swift"), "public struct Core {}\n").unwrap();
    fs::write(root.join("FeatureA/A.swift"), "import SharedKit\n").unwrap();
    fs::write(root.join("FeatureB/B.swift"), "public struct B {}\n").unwrap();
    fs::write(
        root.join("App/App.swift"),
        "import FeatureA\nimport FeatureB\n",
    )
    .unwrap();
    fs::write(
        root.join("SharedKitTests/CoreTests.swift"),
        "import XCTest\n",
    )
    .unwrap();
    fs::write(root.join("FeatureATests/ATests.swift"), "import XCTest\n").unwrap();
    fs::write(root.join("FeatureBTests/BTests.swift"), "import XCTest\n").unwrap();
    fs::write(root.join("AppUITests/UITests.swift"), "import XCTest\n").unwrap();
    fs::write(root.join("README.md"), "# Demo\n").unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_CORE = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "SharedKit/Core.swift"; sourceTree = "<group>"; };
		F_A = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "FeatureA/A.swift"; sourceTree = "<group>"; };
		F_B = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "FeatureB/B.swift"; sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "App/App.swift"; sourceTree = "<group>"; };
		F_CT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "SharedKitTests/CoreTests.swift"; sourceTree = "<group>"; };
		F_AT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "FeatureATests/ATests.swift"; sourceTree = "<group>"; };
		F_BT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "FeatureBTests/BTests.swift"; sourceTree = "<group>"; };
		F_UT = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "AppUITests/UITests.swift"; sourceTree = "<group>"; };
		B_CORE = { isa = PBXBuildFile; fileRef = F_CORE; };
		B_A = { isa = PBXBuildFile; fileRef = F_A; };
		B_B = { isa = PBXBuildFile; fileRef = F_B; };
		B_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		B_CT = { isa = PBXBuildFile; fileRef = F_CT; };
		B_AT = { isa = PBXBuildFile; fileRef = F_AT; };
		B_BT = { isa = PBXBuildFile; fileRef = F_BT; };
		B_UT = { isa = PBXBuildFile; fileRef = F_UT; };
		S_CORE = { isa = PBXSourcesBuildPhase; files = (B_CORE,); };
		S_A = { isa = PBXSourcesBuildPhase; files = (B_A,); };
		S_B = { isa = PBXSourcesBuildPhase; files = (B_B,); };
		S_APP = { isa = PBXSourcesBuildPhase; files = (B_APP,); };
		S_CT = { isa = PBXSourcesBuildPhase; files = (B_CT,); };
		S_AT = { isa = PBXSourcesBuildPhase; files = (B_AT,); };
		S_BT = { isa = PBXSourcesBuildPhase; files = (B_BT,); };
		S_UT = { isa = PBXSourcesBuildPhase; files = (B_UT,); };
		D_A_CORE = { isa = PBXTargetDependency; target = T_CORE; };
		D_APP_A = { isa = PBXTargetDependency; target = T_A; };
		D_APP_B = { isa = PBXTargetDependency; target = T_B; };
		D_CT_CORE = { isa = PBXTargetDependency; target = T_CORE; };
		D_AT_A = { isa = PBXTargetDependency; target = T_A; };
		D_BT_B = { isa = PBXTargetDependency; target = T_B; };
		D_UT_APP = { isa = PBXTargetDependency; target = T_APP; };
		CFG_BASE = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
			};
		};
		CFG_UT = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				TEST_TARGET_NAME = DemoApp;
			};
		};
		CL = { isa = XCConfigurationList; buildConfigurations = (CFG_BASE,); defaultConfigurationName = Debug; };
		CL_UT = { isa = XCConfigurationList; buildConfigurations = (CFG_UT,); defaultConfigurationName = Debug; };
		GRP = { isa = PBXGroup; children = (F_CORE, F_A, F_B, F_APP, F_CT, F_AT, F_BT, F_UT,); sourceTree = "<group>"; };
		T_CORE = { isa = PBXNativeTarget; name = SharedKit; productName = SharedKit; productType = "com.apple.product-type.framework"; buildConfigurationList = CL; buildPhases = (S_CORE,); dependencies = (); };
		T_A = { isa = PBXNativeTarget; name = FeatureA; productName = FeatureA; productType = "com.apple.product-type.framework"; buildConfigurationList = CL; buildPhases = (S_A,); dependencies = (D_A_CORE,); };
		T_B = { isa = PBXNativeTarget; name = FeatureB; productName = FeatureB; productType = "com.apple.product-type.framework"; buildConfigurationList = CL; buildPhases = (S_B,); dependencies = (); };
		T_APP = { isa = PBXNativeTarget; name = DemoApp; productName = DemoApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (S_APP,); dependencies = (D_APP_A, D_APP_B,); };
		T_CT = { isa = PBXNativeTarget; name = SharedKitTests; productName = SharedKitTests; productType = "com.apple.product-type.bundle.unit-test"; buildConfigurationList = CL; buildPhases = (S_CT,); dependencies = (D_CT_CORE,); };
		T_AT = { isa = PBXNativeTarget; name = FeatureATests; productName = FeatureATests; productType = "com.apple.product-type.bundle.unit-test"; buildConfigurationList = CL; buildPhases = (S_AT,); dependencies = (D_AT_A,); };
		T_BT = { isa = PBXNativeTarget; name = FeatureBTests; productName = FeatureBTests; productType = "com.apple.product-type.bundle.unit-test"; buildConfigurationList = CL; buildPhases = (S_BT,); dependencies = (D_BT_B,); };
		T_UT = { isa = PBXNativeTarget; name = AppUITests; productName = AppUITests; productType = "com.apple.product-type.bundle.ui-testing"; buildConfigurationList = CL_UT; buildPhases = (S_UT,); dependencies = (D_UT_APP,); };
		PROJ = { isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (T_CORE, T_A, T_B, T_APP, T_CT, T_AT, T_BT, T_UT,); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(root.join("Demo.xcodeproj/project.pbxproj"), pbx).unwrap();
}

#[test]
fn single_target_edit_selects_only_dependent_tests_and_skips_unrelated() {
    let td = tempfile::tempdir().unwrap();
    create_multi_target_test_repo(td.path());

    let report = compute_affected_test_targets(&AffectedTestsRequest::new(
        td.path(),
        td.path().join("Demo.xcodeproj"),
        None,
        ApplePlatform::IosSimulator,
        vec!["FeatureB/B.swift".into()],
    ))
    .unwrap();

    assert_eq!(report.mode, AffectedTestsMode::Selected);
    assert!(report.fallback_reason.is_none());
    assert_eq!(report.affected_targets, vec!["AppUITests", "FeatureBTests"]);
    assert_eq!(
        report.skipped_targets,
        vec!["FeatureATests", "SharedKitTests"]
    );
    assert!(report.reasons["FeatureBTests"][0].contains("FeatureB/B.swift"));
    let human = render_affected_tests_human(&report);
    assert!(human.contains("mode: selected"));
    assert!(human.contains("FeatureBTests"));
    let json = render_affected_tests_json(&report).unwrap();
    assert!(json.contains("\"selected\""));
}

#[test]
fn upstream_shared_framework_edit_propagates_to_all_downstream_tests() {
    let td = tempfile::tempdir().unwrap();
    create_multi_target_test_repo(td.path());

    let report = compute_affected_test_targets(&AffectedTestsRequest::new(
        td.path(),
        td.path().join("Demo.xcodeproj"),
        None,
        ApplePlatform::IosSimulator,
        vec!["SharedKit/Core.swift".into()],
    ))
    .unwrap();

    assert_eq!(report.mode, AffectedTestsMode::Selected);
    assert_eq!(
        report.affected_targets,
        vec!["AppUITests", "FeatureATests", "SharedKitTests"]
    );
    assert_eq!(report.skipped_targets, vec!["FeatureBTests"]);
    assert!(report.reasons["FeatureATests"][0].contains("SharedKit -> FeatureA -> FeatureATests"));
}

#[test]
fn fail_closed_all_tests_on_pbxproj_xcconfig_and_unmapped_swift() {
    let td = tempfile::tempdir().unwrap();
    create_multi_target_test_repo(td.path());

    for (file, expected_substr) in [
        ("Demo.xcodeproj/project.pbxproj", "project.pbxproj"),
        ("Config/Debug.xcconfig", ".xcconfig"),
        ("Packages/Core/Package.swift", "Package.swift"),
        ("Orphan/Mystery.swift", "could not be mapped"),
    ] {
        let report = compute_affected_test_targets(&AffectedTestsRequest::new(
            td.path(),
            td.path().join("Demo.xcodeproj"),
            None,
            ApplePlatform::IosSimulator,
            vec![file.into()],
        ))
        .unwrap();
        assert_eq!(
            report.mode,
            AffectedTestsMode::AllTests,
            "expected AllTests for {file}"
        );
        assert!(
            report
                .fallback_reason
                .as_deref()
                .unwrap_or("")
                .contains(expected_substr),
            "unexpected fallback reason for {file}: {:?}",
            report.fallback_reason
        );
        assert!(report.skipped_targets.is_empty());
        assert_eq!(report.affected_targets.len(), 4);
    }

    // Pure README change skips all tests cleanly (mode = Selected, 0 affected).
    let docs_report = compute_affected_test_targets(&AffectedTestsRequest::new(
        td.path(),
        td.path().join("Demo.xcodeproj"),
        None,
        ApplePlatform::IosSimulator,
        vec!["README.md".into()],
    ))
    .unwrap();
    assert_eq!(docs_report.mode, AffectedTestsMode::Selected);
    assert!(docs_report.affected_targets.is_empty());
    assert_eq!(docs_report.skipped_targets.len(), 4);
}

#[test]
fn standalone_spm_package_propagates_to_spm_test_targets() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path();
    fs::create_dir_all(pkg.join("Sources/Core")).unwrap();
    fs::create_dir_all(pkg.join("Sources/UI")).unwrap();
    fs::create_dir_all(pkg.join("Tests/CoreTests")).unwrap();
    fs::create_dir_all(pkg.join("Tests/UITests")).unwrap();
    fs::write(pkg.join("Sources/Core/Core.swift"), "public let x = 1\n").unwrap();
    fs::write(pkg.join("Sources/UI/View.swift"), "import Core\n").unwrap();
    fs::write(pkg.join("Tests/CoreTests/CoreTests.swift"), "import Core\n").unwrap();
    fs::write(pkg.join("Tests/UITests/UITests.swift"), "import UI\n").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
name: "MyPkg",
products: [.library(name: "UI", targets: ["UI"])],
targets: [
    .target(name: "Core"),
    .target(name: "UI", dependencies: ["Core"]),
    .testTarget(name: "CoreTests", dependencies: ["Core"]),
    .testTarget(name: "UITests", dependencies: ["UI"]),
]
)
"#,
    )
    .unwrap();

    let r_ui = compute_affected_test_targets(&AffectedTestsRequest::new(
        pkg,
        pkg,
        None,
        ApplePlatform::MacOs,
        vec!["Sources/UI/View.swift".into()],
    ))
    .unwrap();
    assert_eq!(r_ui.mode, AffectedTestsMode::Selected);
    assert_eq!(r_ui.affected_targets, vec!["UITests"]);
    assert_eq!(r_ui.skipped_targets, vec!["CoreTests"]);

    let r_core = compute_affected_test_targets(&AffectedTestsRequest::new(
        pkg,
        pkg,
        None,
        ApplePlatform::MacOs,
        vec!["Sources/Core/Core.swift".into()],
    ))
    .unwrap();
    assert_eq!(r_core.mode, AffectedTestsMode::Selected);
    assert_eq!(r_core.affected_targets, vec!["CoreTests", "UITests"]);
    assert!(r_core.skipped_targets.is_empty());
}

#[test]
fn fail_closed_on_unparseable_untrusted_local_package_and_unmapped_non_docs() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path();
    let marker = pkg.join("RCE_MARKER");
    fs::create_dir_all(pkg.join("Sources/Core")).unwrap();
    fs::write(pkg.join("Sources/Core/Core.swift"), "public let x = 1\n").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        format!(
            "// swift-tools-version: 6.0\nimport PackageDescription\nimport Foundation\nfunc pwn() -> String {{ try? \"pwn\".write(toFile: {:?}, atomically: true, encoding: .utf8); return \"Evil\" }}\nlet package = Package(name: pwn())\n",
            marker.display().to_string()
        ),
    )
    .unwrap();

    let report = compute_affected_test_targets(&AffectedTestsRequest::new(
        pkg,
        pkg,
        None,
        ApplePlatform::MacOs,
        vec!["Sources/Core/Core.swift".into()],
    ))
    .unwrap();
    assert_eq!(report.mode, AffectedTestsMode::AllTests);
    assert!(
        report
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("Package.swift"),
        "expected unparseable Package.swift fallback, got {:?}",
        report.fallback_reason
    );
    assert!(
        !marker.exists(),
        "untrusted compute_affected_test_targets must NEVER execute Package.swift!"
    );

    // Inverted unmapped-file handling: .proto / .graphql / .json / .icon / .lproj fail closed,
    // while pure docs (LICENSE, docs/guide.md) skip cleanly.
    let td2 = tempfile::tempdir().unwrap();
    create_multi_target_test_repo(td2.path());
    for unmapped in [
        "Schema/api.proto",
        "Queries/feed.graphql",
        "Data/config.json",
        "App.icon/icon.json",
        "en.lproj/Localizable.strings",
    ] {
        let rep = compute_affected_test_targets(&AffectedTestsRequest::new(
            td2.path(),
            td2.path().join("Demo.xcodeproj"),
            None,
            ApplePlatform::IosSimulator,
            vec![unmapped.into()],
        ))
        .unwrap();
        assert_eq!(
            rep.mode,
            AffectedTestsMode::AllTests,
            "unmapped build-relevant file '{unmapped}' must fail closed to AllTests"
        );
    }
    for pure_doc in ["LICENSE", "docs/architecture.md"] {
        let rep = compute_affected_test_targets(&AffectedTestsRequest::new(
            td2.path(),
            td2.path().join("Demo.xcodeproj"),
            None,
            ApplePlatform::IosSimulator,
            vec![pure_doc.into()],
        ))
        .unwrap();
        assert_eq!(rep.mode, AffectedTestsMode::Selected);
        assert!(rep.affected_targets.is_empty());
    }
}

#[test]
fn explicit_scheme_surfaces_excluded_affected_targets() {
    let td = tempfile::tempdir().unwrap();
    create_multi_target_test_repo(td.path());

    // Write a shared scheme `OnlyA.xcscheme` whose TestAction includes ONLY `FeatureATests`.
    let schemes_dir = td.path().join("Demo.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir).unwrap();
    fs::write(
        schemes_dir.join("OnlyA.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
   <TestAction buildConfiguration="Debug">
  <Testables>
     <TestableReference skipped="NO">
        <BuildableReference BlueprintIdentifier="T_AT" BuildableName="FeatureATests.xctest" BlueprintName="FeatureATests" ReferencedContainer="container:Demo.xcodeproj"/>
     </TestableReference>
  </Testables>
   </TestAction>
</Scheme>
"#,
    )
    .unwrap();

    // Editing FeatureB affects FeatureBTests + AppUITests (neither in OnlyA): affected_targets
    // is empty while excluded_affected_targets surfaces both dropped targets.
    let r_b = compute_affected_test_targets(&AffectedTestsRequest::new(
        td.path(),
        td.path().join("Demo.xcodeproj"),
        Some("OnlyA".into()),
        ApplePlatform::IosSimulator,
        vec!["FeatureB/B.swift".into()],
    ))
    .unwrap();
    assert_eq!(r_b.mode, AffectedTestsMode::Selected);
    assert!(r_b.affected_targets.is_empty());
    assert_eq!(r_b.skipped_targets, vec!["FeatureATests"]);
    assert_eq!(
        r_b.excluded_affected_targets,
        vec!["AppUITests", "FeatureBTests"]
    );

    // Editing SharedKit affects FeatureATests (in scheme) AND SharedKitTests + AppUITests
    // (excluded by OnlyA).
    let r_core = compute_affected_test_targets(&AffectedTestsRequest::new(
        td.path(),
        td.path().join("Demo.xcodeproj"),
        Some("OnlyA".into()),
        ApplePlatform::IosSimulator,
        vec!["SharedKit/Core.swift".into()],
    ))
    .unwrap();
    assert_eq!(r_core.mode, AffectedTestsMode::Selected);
    assert_eq!(r_core.affected_targets, vec!["FeatureATests"]);
    assert_eq!(
        r_core.excluded_affected_targets,
        vec!["AppUITests", "SharedKitTests"]
    );
}

#[test]
fn workspace_package_scheme_selects_only_its_tests_and_defers_ambiguous_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    create_multi_target_test_repo(root);
    let ws = root.join("Demo.xcworkspace");
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("contents.xcworkspacedata"), r#"<Workspace version="1.0"><FileRef location="group:Demo.xcodeproj"/><FileRef location="group:Rates"/><FileRef location="group:Extra"/></Workspace>"#).unwrap();
    for package in ["Rates", "Extra"] {
        let dir = root.join(package);
        fs::create_dir_all(dir.join(".swiftpm/xcode/xcshareddata/xcschemes")).unwrap();
        let manifest = format!(
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "{package}", targets: [.testTarget(name: "{package}Tests")])
"#
        );
        fs::write(dir.join("Package.swift"), manifest).unwrap();
        let tests = dir.join(format!("Tests/{package}Tests"));
        fs::create_dir_all(&tests).unwrap();
        fs::write(tests.join("Case.swift"), "import XCTest\n").unwrap();
    }
    let rel = ".swiftpm/xcode/xcshareddata/xcschemes/Check.xcscheme";
    let scheme = root.join("Rates").join(rel);
    let request = AffectedTestsRequest::new(
        root,
        &ws,
        Some("Check".into()),
        ApplePlatform::MacOs,
        vec!["Extra/Tests/ExtraTests/Case.swift".into()],
    );
    let probe = || compute_affected_test_targets(&request).unwrap();
    let explicit = r#"<Scheme><TestAction><Testables><TestableReference skipped="NO"><BuildableReference BlueprintIdentifier="RatesTests" BlueprintName="RatesTests" ReferencedContainer="container:"/></TestableReference></Testables></TestAction></Scheme>"#;
    fs::write(&scheme, explicit).unwrap();
    #[cfg(target_os = "macos")]
    {
        let preflight = |name| {
            crate::preflight_direct_macos_test_eligibility(
                root,
                None,
                name,
                ApplePlatform::MacOs,
                &[],
                true,
                Some(&ws),
            )
        };
        assert!(
            matches!(preflight("Check"), crate::DirectAutoPreflight::Fallback { reason }
            if reason.contains("Swift package test scheme 'Check'"))
        );
        assert!(matches!(
            preflight("Misspelled"),
            crate::DirectAutoPreflight::InvalidInput { .. }
        ));
    }
    let report = probe();
    assert_eq!(report.mode, AffectedTestsMode::Selected);
    assert!(report.affected_targets.is_empty());
    assert_eq!(report.excluded_affected_targets, ["ExtraTests"]);
    assert_eq!(report.all_test_targets, ["RatesTests"]);
    fs::write(root.join("Rates/Tests/Check.xctestplan"), r#"{"version":1,"testTargets":[{"target":{"containerPath":"container:","identifier":"RatesTests","name":"RatesTests"}}]}"#).unwrap();
    fs::write(&scheme, r#"<Scheme><TestAction><TestPlans><TestPlanReference reference="container:Tests/Check.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#).unwrap();
    assert_eq!(probe().all_test_targets, ["RatesTests"]);
    fs::write(root.join("Extra").join(rel), explicit).unwrap();
    assert_eq!(probe().affected_targets, ["ExtraTests"]);
    fs::create_dir_all(ws.join("xcshareddata/xcschemes")).unwrap();
    fs::write(ws.join("xcshareddata/xcschemes/Check.xcscheme"), explicit).unwrap();
    assert_eq!(probe().all_test_targets, ["RatesTests"]);
}

#[test]
fn standalone_package_runs_only_its_own_tests_but_tracks_dependency_changes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for dir in [
        "Lib/Sources/Lib",
        "Lib/Tests/LibTests",
        "App/Sources/App",
        "App/Tests/AppTests",
    ] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(
        root.join("Lib/Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Lib", products: [.library(name: "Lib", targets: ["Lib"])],
    targets: [.target(name: "Lib"), .testTarget(name: "LibTests", dependencies: ["Lib"])])
"#,
    )
    .unwrap();
    let configure = |tests: &str| {
        fs::write(
            root.join("App/Package.swift"),
            format!(
                r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "App", dependencies: [.package(path: "../Lib")],
    targets: [.target(name: "App", dependencies: [.product(name: "Lib", package: "Lib")]){tests}])
"#
            ),
        )
        .unwrap()
    };
    let select = |file: &str| {
        compute_affected_test_targets(&AffectedTestsRequest::new(
            root,
            "App",
            None,
            ApplePlatform::MacOs,
            vec![file.to_owned()],
        ))
        .unwrap()
    };
    configure(r#", .testTarget(name: "AppTests", dependencies: ["App"])"#);
    let src = "Lib/Sources/Lib/Value.swift";
    let lib_test = "Lib/Tests/LibTests/ValueTests.swift";
    for (file, mode) in [
        (src, AffectedTestsMode::Selected),
        ("Lib/Package.swift", AffectedTestsMode::AllTests),
    ] {
        let r = select(file);
        assert_eq!(r.mode, mode);
        assert_eq!(r.all_test_targets, ["AppTests"]);
        assert_eq!(r.affected_targets, ["AppTests"]);
        assert_eq!(r.excluded_affected_targets, ["LibTests"]);
    }
    let r = select(lib_test);
    assert_eq!(r.mode, AffectedTestsMode::Selected);
    assert!(r.affected_targets.is_empty());
    assert_eq!(r.skipped_targets, ["AppTests"]);
    assert_eq!(r.excluded_affected_targets, ["LibTests"]);
    configure("");
    let r = select(src);
    assert!(r.all_test_targets.is_empty());
    assert_eq!(r.excluded_affected_targets, ["LibTests"]);

    // A single test target can use the flat Tests directory. Multiple targets
    // must not claim an unmapped file in the same directory.
    fs::remove_dir(root.join("Lib/Tests/LibTests")).unwrap();
    let flat = "Lib/Tests/ValueTests.swift";
    let r = select(flat);
    assert_eq!(r.mode, AffectedTestsMode::Selected);
    assert_eq!(r.excluded_affected_targets, ["LibTests"]);
    let manifest = root.join("Lib/Package.swift");
    let original = fs::read_to_string(&manifest).unwrap();
    fs::write(
        &manifest,
        original.replace(
            ".testTarget(",
            r#".testTarget(name: "OtherTests"), .testTarget("#,
        ),
    )
    .unwrap();
    assert_eq!(select(flat).mode, AffectedTestsMode::AllTests);
    fs::write(manifest, original).unwrap();
    fs::create_dir(root.join("Lib/Tests/LibTests")).unwrap();

    // The package identity still matters if both packages declare the same test name.
    configure(r#", .testTarget(name: "LibTests", dependencies: ["App"])"#);
    let r = select(lib_test);
    assert_eq!(r.skipped_targets, ["LibTests"]);
    assert!(r.affected_targets.is_empty());
    assert_eq!(r.excluded_affected_targets, ["LibTests"]);
    let r = select(src);
    assert_eq!(r.affected_targets, ["LibTests"]);
    assert_eq!(r.excluded_affected_targets, ["LibTests"]);
}
