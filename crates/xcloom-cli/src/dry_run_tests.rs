use super::*;

#[test]
fn local_mac_build_dry_run_defaults_platform_to_ios_simulator() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    std::fs::create_dir_all(&xp).unwrap();
    std::fs::write(xp.join("project.pbxproj"), "SDKROOT = iphoneos;\n").unwrap();

    let args = BuildArgs {
        local: true,
        ..Default::default()
    };
    let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(plan["platform"].as_str(), Some("ios-simulator"));

    let tf_plan = build_plan(&args, "testflight", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(tf_plan["platform"].as_str(), Some("ios"));
    assert_eq!(tf_plan["configuration"].as_str(), Some("Release"));
    assert_eq!(tf_plan["selected_engine"].as_str(), Some("xcodebuild"));
    assert!(tf_plan["fallback_reason"].as_str().is_some());
}

#[test]
fn local_mac_release_dry_run_selects_direct_engine_without_writes() {
    // The fixture must build on the Direct engine whichever Xcode the host has.
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    let app_dir = td.path().join("Demo");
    std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		C002 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; SWIFT_OPTIMIZATION_LEVEL = "-Osize"; LLVM_LTO = YES_THIN; }; name = Release; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
    std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
    std::fs::write(
            xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:Demo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
        )
        .unwrap();

    let args = BuildArgs {
        local: true,
        configuration: "Release".to_string(),
        engine: Some("auto".to_string()),
        ..Default::default()
    };
    let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(plan["configuration"].as_str(), Some("Release"));
    assert_eq!(plan["selected_engine"].as_str(), Some("direct"));
    assert!(plan["fallback_reason"].is_null());
    let steps: Vec<&str> = plan["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        steps
            .iter()
            .any(|s| s.contains("XCLoom Direct Engine") && s.contains("Release")),
        "expected Direct Engine Release step, got {steps:?}"
    );
    assert!(
        !steps.iter().any(|s| s.starts_with("xcodebuild ")),
        "direct dry-run must not print hardcoded xcodebuild step: {steps:?}"
    );

    // Explicit --engine xcodebuild overrides auto cleanly.
    let xc_args = BuildArgs {
        engine: Some("xcodebuild".to_string()),
        ..args.clone()
    };
    let xc_plan = build_plan(&xc_args, "build", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(xc_plan["selected_engine"].as_str(), Some("xcodebuild"));
    assert!(xc_plan["fallback_reason"].is_null());
    assert!(xc_plan["steps"].as_array().unwrap().iter().any(|v| v
        .as_str()
        .is_some_and(|s| s.contains("xcodebuild build") && s.contains("-configuration Release"))));

    // Verify dry-run wrote zero build/cache files inside the repo.
    assert!(!td.path().join("build").exists());
    assert!(!td.path().join("DerivedData").exists());
}

#[test]
fn standalone_spm_build_dry_run_selects_direct_and_macos_without_missing_project_note() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("SoloPkg");
    std::fs::create_dir_all(pkg.join("Sources/SoloPkg")).unwrap();
    std::fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "SoloPkg",
    platforms: [.macOS(.v14)],
    products: [.library(name: "SoloPkg", targets: ["SoloPkg"])],
    targets: [.target(name: "SoloPkg")]
)
"#,
    )
    .unwrap();
    std::fs::write(pkg.join("Sources/SoloPkg/Solo.swift"), "public let s = 1\n").unwrap();

    let args = BuildArgs {
        local: true,
        ..Default::default()
    };
    let plan = build_plan(&args, "build", &pkg, None, &Execution::LocalMac).unwrap();
    assert_eq!(plan["platform"].as_str(), Some("macos"));
    assert_eq!(plan["package"].as_str(), Some("Package.swift"));
    assert_eq!(plan["selected_engine"].as_str(), Some("direct"));
    assert!(plan["fallback_reason"].is_null());
    let notes: Vec<&str> = plan["notes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !notes
            .iter()
            .any(|n| n.contains("no .xcworkspace/.xcodeproj")),
        "standalone Package.swift dry-run should not emit missing container note: {notes:?}"
    );
}

#[test]
fn local_mac_dry_run_respects_archive_strategy_xcode_export_and_allow_asc_writes() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    std::fs::create_dir_all(&xp).unwrap();
    std::fs::write(xp.join("project.pbxproj"), "SDKROOT = iphoneos;\n").unwrap();

    let cfg_xc_arch = XCLoomRepoConfig {
        archive_strategy: "xcode-archive".into(),
        ..Default::default()
    };
    let args = BuildArgs {
        local: true,
        ..Default::default()
    };
    let p_arch = build_plan(
        &args,
        "archive",
        td.path(),
        Some(&cfg_xc_arch),
        &Execution::LocalMac,
    )
    .unwrap();
    assert_eq!(p_arch["selected_engine"].as_str(), Some("xcodebuild"));
    assert_eq!(
        p_arch["fallback_reason"].as_str(),
        Some("archive_strategy: xcode-archive in .xcloom.json")
    );

    let args_xc_export = BuildArgs {
        local: true,
        xcode_export: true,
        ..Default::default()
    };
    let p_exp = build_plan(
        &args_xc_export,
        "archive",
        td.path(),
        None,
        &Execution::LocalMac,
    )
    .unwrap();
    assert_eq!(p_exp["selected_engine"].as_str(), Some("xcodebuild"));
    assert!(p_exp["fallback_reason"]
        .as_str()
        .is_some_and(|r| r.contains("xcode-export")));

    let args_asc = BuildArgs {
        local: true,
        allow_asc_writes: true,
        ..Default::default()
    };
    let p_asc = build_plan(&args_asc, "archive", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(p_asc["selected_engine"].as_str(), Some("xcodebuild"));
    assert!(p_asc["fallback_reason"]
        .as_str()
        .is_some_and(|r| r.contains("allow-asc-writes")));
}

#[test]
fn invalid_scheme_emits_empty_fallbacks_array() {
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    let app_dir = td.path().join("Demo");
    std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
    std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
    std::fs::write(
            xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:Demo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
        )
        .unwrap();

    let args = BuildArgs {
        local: true,
        scheme: "DoesNotExistScheme".to_string(),
        configuration: "Debug".to_string(),
        engine: Some("auto".to_string()),
        ..Default::default()
    };
    let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
    assert!(
        plan["selected_engine"].is_null(),
        "InvalidInput must emit selected_engine: null: {plan}"
    );
    assert!(
        plan["fallbacks"]
            .as_array()
            .is_some_and(|arr| arr.is_empty()),
        "InvalidInput must not emit structured fallbacks: {plan}"
    );
}

#[test]
fn dry_run_infers_scheme_custom_configuration_and_reports_null_engine_on_invalid_config() {
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("ProtonDemo.xcodeproj");
    std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    let app_dir = td.path().join("Demo");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = "Debug-QA"; };
		C002 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = "Release-QA"; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = "Release-QA"; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = "Release-QA"; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
    std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
    std::fs::write(
            xp.join("xcshareddata/xcschemes/iOS.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:ProtonDemo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction>
  <LaunchAction buildConfiguration="Debug-QA"/>
  <ArchiveAction buildConfiguration="Release-QA"/>
</Scheme>"#,
        )
        .unwrap();

    // 1. Omitted `--configuration` infers `Debug-QA` from `<LaunchAction>` and selects direct.
    let args = BuildArgs {
        local: true,
        scheme: "iOS".to_string(),
        engine: Some("auto".to_string()),
        ..Default::default()
    };
    let plan = build_plan(&args, "build", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(plan["configuration"].as_str(), Some("Debug-QA"));
    assert_eq!(plan["selected_engine"].as_str(), Some("direct"));
    assert!(plan["fallback_reason"].is_null());

    // 2. Explicit unknown `--configuration Bogus` must NEVER claim `selected_engine: "direct"`.
    let bad_args = BuildArgs {
        configuration: "Bogus".to_string(),
        ..args
    };
    let bad_plan = build_plan(&bad_args, "build", td.path(), None, &Execution::LocalMac).unwrap();
    assert_eq!(bad_plan["configuration"].as_str(), Some("Bogus"));
    assert!(
        bad_plan["selected_engine"].is_null(),
        "invalid configuration must emit selected_engine: null, got: {bad_plan}"
    );
    assert!(
        bad_plan["fallbacks"]
            .as_array()
            .is_some_and(|arr| arr.is_empty()),
        "invalid configuration must emit empty fallbacks array, got: {bad_plan}"
    );
    assert!(
        bad_plan["fallback_reason"]
            .as_str()
            .is_some_and(|r| r.contains("Bogus")),
        "expected configuration error in fallback_reason, got: {bad_plan}"
    );
    assert!(
        bad_plan["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().is_some_and(|t| t.starts_with("STOP:"))),
        "expected STOP step for invalid input: {bad_plan}"
    );
    assert!(
        !bad_plan["steps"].as_array().unwrap().iter().any(|s| s
            .as_str()
            .is_some_and(|t| t.contains("XCLoom Direct Engine"))),
        "invalid input dry-run must not emit Direct Engine build step: {bad_plan}"
    );
}
