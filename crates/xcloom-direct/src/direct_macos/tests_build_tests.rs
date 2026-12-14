use super::*;
use crate::direct_macos::preflight::DirectAutoPreflight;
use crate::xcodegen::parse_xcodegen_file;

#[test]
fn app_bundle_executable_path_handles_macos_contents_and_flat_ios_layout() {
    let app = Path::new("/tmp/Products/Demo.app");
    assert_eq!(
        app_bundle_executable_path(app, "Demo", ApplePlatform::MacOs),
        PathBuf::from("/tmp/Products/Demo.app/Contents/MacOS/Demo")
    );
    assert_eq!(
        app_bundle_executable_path(app, "Demo", ApplePlatform::IosSimulator),
        PathBuf::from("/tmp/Products/Demo.app/Demo")
    );
    assert_eq!(
        app_bundle_executable_path(app, "Demo", ApplePlatform::Ios),
        PathBuf::from("/tmp/Products/Demo.app/Demo")
    );

    // When a real bundle exists on disk, prefer Contents/MacOS/<Name> for deep macOS bundles
    // and fall back to flat <App>.app/<Name> when assembled with a flat layout.
    let td = tempfile::tempdir().unwrap();
    let flat_app = td.path().join("Flat.app");
    fs::create_dir_all(&flat_app).unwrap();
    fs::write(flat_app.join("Flat"), b"macho").unwrap();
    assert_eq!(
        app_bundle_executable_path(&flat_app, "Flat", ApplePlatform::MacOs),
        flat_app.join("Flat")
    );

    let deep_app = td.path().join("Deep.app");
    fs::create_dir_all(deep_app.join("Contents/MacOS")).unwrap();
    fs::write(deep_app.join("Contents/MacOS/Deep"), b"macho").unwrap();
    fs::write(deep_app.join("Deep"), b"stale").unwrap();
    assert_eq!(
        app_bundle_executable_path(&deep_app, "Deep", ApplePlatform::MacOs),
        deep_app.join("Contents/MacOS/Deep")
    );
}

#[test]
fn resolve_target_min_os_propagates_macosx_deployment_target_without_ios_leakage() {
    let td = tempfile::tempdir().unwrap();
    let mut mac_tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    mac_tc.platform = ApplePlatform::MacOs;
    mac_tc.sdk_version = "27.2".into();
    mac_tc.sdk_manifest.platform = "macosx".into();
    mac_tc.sdk_manifest.canonical_name = "macosx27.2".into();
    mac_tc.sdk_manifest.sdk_version = "27.2".into();
    mac_tc.sdk_manifest.default_deployment_target = "27.2".into();
    mac_tc.sdk_manifest.build_version_platform_id = 1;

    let mut build_settings = BTreeMap::new();
    build_settings.insert("CUSTOM_MAC_MIN".to_string(), "14.0".to_string());
    build_settings.insert(
        "MACOSX_DEPLOYMENT_TARGET".to_string(),
        "$(CUSTOM_MAC_MIN)".to_string(),
    );
    build_settings.insert("IPHONEOS_DEPLOYMENT_TARGET".to_string(), "17.0".to_string());

    let target = ResolvedPbxTarget {
        id: "T_APP".into(),
        name: "HostApp".into(),
        product_name: "HostApp".into(),
        module_name: "HostApp".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.HostApp".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: Some("17.0".into()),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings,
        settings_diagnostics: Vec::new(),
    };

    // macOS app target must resolve MACOSX_DEPLOYMENT_TARGET (14.0), never SDK default
    // (27.2) and never iOS explicit_deployment_target or iOS repo_min_dt (18.0).
    let mac_min = resolve_target_min_os(&target, &mac_tc, Some("18.0")).unwrap();
    assert_eq!(mac_min, "14.0");
    assert_eq!(
        macos_direct_target_triple_for_arch(ApplePlatform::MacOs, "arm64", &mac_min),
        "arm64-apple-macos14.0"
    );

    // iOS simulator target still honors IPHONEOS_DEPLOYMENT_TARGET and repo_min_dt floor.
    let ios_tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    let ios_min = resolve_target_min_os(&target, &ios_tc, None).unwrap();
    assert_eq!(ios_min, "17.0");
    let ios_floored = resolve_target_min_os(&target, &ios_tc, Some("18.0")).unwrap();
    assert_eq!(ios_floored, "18.0");
}

#[test]
fn explicit_direct_test_selection_fails_closed_on_ui_testing_and_unmatched_only_testing() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MixedTestsRepo");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("UnitTests")).unwrap();
    fs::create_dir_all(repo.join("IntentTests")).unwrap();
    fs::write(
        repo.join("App/App.swift"),
        "@main struct DemoApp { static func main() {} }\n",
    )
    .unwrap();
    fs::write(repo.join("UnitTests/AppTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        repo.join("IntentTests/AppIntentTests.swift"),
        "import XCTest\n",
    )
    .unwrap();
    let project_yml = repo.join("project.yml");
    fs::write(
        &project_yml,
        r#"name: MixedTestsRepo
targets:
  DemoApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp
  AppTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [UnitTests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp.tests
  AppIntentTests:
    type: bundle.ui-testing
    platform: iOS
    deploymentTarget: "17.0"
    sources: [IntentTests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp.intenttests
        TEST_TARGET_NAME: DemoApp
"#,
    )
    .unwrap();

    let proj = parse_xcodegen_file(&project_yml, "Debug", Some("26.0")).unwrap();
    let empty_st = BTreeSet::new();

    // 1. Mixed unit + UI-testing scheme: explicit Direct (`--engine direct`) MUST fail closed
    //    naming `AppIntentTests` instead of silently dropping it and returning ok: true!
    let err_mixed = select_and_validate_pbx_direct_test_targets(
        &proj,
        Some("DemoApp"),
        &[],
        ApplePlatform::IosSimulator,
        &[],
        &empty_st,
    )
    .expect_err("explicit direct must fail closed when scheme includes bundle.ui-testing");
    let msg_mixed = format!("{err_mixed:#}");
    assert!(
        msg_mixed.contains("AppIntentTests")
            && msg_mixed.contains("com.apple.product-type.bundle.ui-testing")
            && msg_mixed.contains("--engine auto")
            && msg_mixed.contains("--engine xcodebuild"),
        "unexpected UI-testing error: {msg_mixed}"
    );

    // Meanwhile `--engine auto` falls back cleanly to xcodebuild for the same mixed scheme.
    let auto_res = super::super::preflight::preflight_direct_macos_test_eligibility_with_filters(
        &repo,
        None,
        "DemoApp",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
        &[],
    );
    assert!(
        matches!(
            &auto_res,
            DirectAutoPreflight::Fallback { reason }
                if reason.contains("bundle.ui-testing") && reason.contains("AppIntentTests")
        ),
        "expected --engine auto fallback for mixed scheme, got {auto_res:?}"
    );

    // 2. Narrowing `--only-testing` exclusively to the unit-test target (or suite) succeeds.
    let valid_suite = select_and_validate_pbx_direct_test_targets(
        &proj,
        Some("DemoApp"),
        &[],
        ApplePlatform::IosSimulator,
        &[DirectTestFilterSpec::only_testing("AppTests/SomeSuite")],
        &empty_st,
    )
    .expect("narrowing --only-testing to AppTests/SomeSuite must succeed");
    assert_eq!(valid_suite.len(), 1);
    assert_eq!(valid_suite[0].name, "AppTests");

    // 3. Explicit UI-testing target filter fails closed on explicit Direct.
    let err_ui_filter = select_and_validate_pbx_direct_test_targets(
        &proj,
        Some("DemoApp"),
        &[],
        ApplePlatform::IosSimulator,
        &[
            DirectTestFilterSpec::only_testing("AppTests"),
            DirectTestFilterSpec::only_testing("AppIntentTests"),
        ],
        &empty_st,
    )
    .expect_err("mixed unit + UI --only-testing must fail closed on direct");
    assert!(format!("{err_ui_filter:#}").contains("AppIntentTests"));

    // 4. Mixed Unit+UI scheme with `--only-testing MissingTarget` (or `AppTests + MissingTarget`)
    //    MUST report `MissingTarget`, NOT misattribute it to `bundle.ui-testing` (`AppIntentTests`)!
    for specs in [
        vec![DirectTestFilterSpec::only_testing("MissingTarget")],
        vec![
            DirectTestFilterSpec::only_testing("AppTests"),
            DirectTestFilterSpec::only_testing("MissingTarget"),
        ],
    ] {
        let err_missing = select_and_validate_pbx_direct_test_targets(
            &proj,
            Some("DemoApp"),
            &[],
            ApplePlatform::IosSimulator,
            &specs,
            &empty_st,
        )
        .expect_err("unmatched --only-testing on mixed scheme must fail closed");
        let msg = format!("{err_missing:#}");
        assert!(
            msg.contains("MissingTarget") && !msg.contains("bundle.ui-testing"),
            "must report MissingTarget rather than misattributing to bundle.ui-testing: {msg}"
        );
    }

    // 5. Unit-only project with local SPM package `PackageCoreTests`:
    //    - Pass-1 bare Swift Testing IDs (`RateSuite/rateLimit()`, `Outer/Inner/test()`, display
    //      names) pass cleanly under BOTH `--engine direct` AND `--engine auto`.
    //    - Bare `--filter AuthTests` / `--filter AuthTests/testLogin` pass cleanly without prior
    //      test history, while `--filter PackageCoreTests` (known local SPM testTarget),
    //      `--only-testing MissingTarget`, `--only-testing MissingTarget/SomeSuite/testFoo`, and
    //      `--only-testing PackageCoreTests` fail closed on Direct and fall back on `--engine auto`.
    let unit_repo = td.path().join("UnitOnlyRepo");
    fs::create_dir_all(unit_repo.join("UnitTests")).unwrap();
    fs::write(
        unit_repo.join("UnitTests/AppTests.swift"),
        "import XCTest\n",
    )
    .unwrap();
    let pkg_dir = unit_repo.join("Packages/CorePkg");
    fs::create_dir_all(pkg_dir.join("Sources/CorePkg")).unwrap();
    fs::create_dir_all(pkg_dir.join("Tests/PackageCoreTests")).unwrap();
    fs::write(
        pkg_dir.join("Sources/CorePkg/Core.swift"),
        "public let x = 1\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Tests/PackageCoreTests/CoreTests.swift"),
        "import XCTest\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "CorePkg",
    products: [.library(name: "CorePkg", targets: ["CorePkg"])],
    targets: [
        .target(name: "CorePkg"),
        .testTarget(name: "PackageCoreTests", dependencies: ["CorePkg"]),
    ]
)
"#,
    )
    .unwrap();
    let unit_only_yml = unit_repo.join("project.yml");
    fs::write(
        &unit_only_yml,
        r#"name: UnitOnlyRepo
packages:
  CorePkg:
    path: Packages/CorePkg
targets:
  AppTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [UnitTests]
    dependencies:
      - package: CorePkg
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.unitonly.tests
"#,
    )
    .unwrap();
    let unit_proj = parse_xcodegen_file(&unit_only_yml, "Debug", Some("26.0")).unwrap();

    for pass_specs in [
        vec![DirectTestFilterSpec::only_testing("AppTests/SomeSuite")],
        vec![DirectTestFilterSpec::only_testing("RateSuite/rateLimit()")],
        vec![DirectTestFilterSpec::only_testing("Outer/Inner/test()")],
        vec![DirectTestFilterSpec::only_testing(
            "Sample Suite/Totals add up",
        )],
        vec![DirectTestFilterSpec::filter("AuthTests")],
        vec![DirectTestFilterSpec::filter("AuthTests/testLogin")],
    ] {
        let ok = select_and_validate_pbx_direct_test_targets(
            &unit_proj,
            None,
            &[],
            ApplePlatform::IosSimulator,
            &pass_specs,
            &empty_st,
        )
        .unwrap_or_else(|e| panic!("expected {pass_specs:?} to pass Direct, got {e:#}"));
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].name, "AppTests");

        let auto = super::super::preflight::preflight_direct_macos_test_eligibility_with_specs(
            &unit_repo,
            None,
            "AppTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
            &pass_specs,
            &empty_st,
            None,
            None,
        );
        assert_eq!(
            auto,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeGen,
            },
            "expected --engine auto to stay Eligible for {pass_specs:?}, got {auto:?}"
        );
    }

    for (specs, expected_missing) in [
        (
            vec![DirectTestFilterSpec::only_testing("MissingTarget")],
            "MissingTarget",
        ),
        (
            vec![DirectTestFilterSpec::only_testing(
                "MissingTarget/SomeSuite/testFoo",
            )],
            "MissingTarget",
        ),
        (
            vec![DirectTestFilterSpec::filter(
                "MissingTarget/SomeSuite/testFoo",
            )],
            "MissingTarget",
        ),
        (
            vec![
                DirectTestFilterSpec::only_testing("AppTests"),
                DirectTestFilterSpec::only_testing("PackageCoreTests"),
            ],
            "PackageCoreTests",
        ),
        (
            vec![DirectTestFilterSpec::filter("PackageCoreTests")],
            "PackageCoreTests",
        ),
    ] {
        let err = select_and_validate_pbx_direct_test_targets(
            &unit_proj,
            None,
            &[],
            ApplePlatform::IosSimulator,
            &specs,
            &empty_st,
        )
        .expect_err(&format!(
            "expected unmatched filter {specs:?} to fail closed on Direct"
        ));
        let msg = format!("{err:#}");
        assert!(
                msg.contains(expected_missing) && msg.contains("AppTests"),
                "unmatched filter error must list missing target '{expected_missing}' and available 'AppTests': {msg}"
            );

        let auto = super::super::preflight::preflight_direct_macos_test_eligibility_with_specs(
            &unit_repo,
            None,
            "AppTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
            &specs,
            &empty_st,
            None,
            None,
        );
        assert!(
                matches!(&auto, DirectAutoPreflight::Fallback { reason } if reason.contains(expected_missing)),
                "expected --engine auto fallback naming '{expected_missing}' for {specs:?}, got {auto:?}"
            );
    }

    // 6. Distinct `target.name`, `PRODUCT_NAME`, and `PRODUCT_MODULE_NAME` plus dotted target
    //    name (`App.Tests`) must all match symmetrically across preflight AND Direct selection!
    let alias_repo = td.path().join("AliasRepo");
    fs::create_dir_all(alias_repo.join("UnitTests")).unwrap();
    fs::write(alias_repo.join("UnitTests/T.swift"), "import XCTest\n").unwrap();
    let alias_yml = alias_repo.join("project.yml");
    fs::write(
        &alias_yml,
        r#"name: AliasRepo
targets:
  App.Tests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [UnitTests]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.alias.tests
        PRODUCT_NAME: CustomProductTests
        PRODUCT_MODULE_NAME: CustomModuleTests
"#,
    )
    .unwrap();
    let alias_proj = parse_xcodegen_file(&alias_yml, "Debug", Some("26.0")).unwrap();
    for filter_str in [
        "App.Tests",
        "/App.Tests/SomeSuite",
        "CustomProductTests/SomeSuite",
        "CustomModuleTests/SomeSuite/testOk",
    ] {
        let specs = vec![DirectTestFilterSpec::only_testing(filter_str)];
        let sel = select_and_validate_pbx_direct_test_targets(
            &alias_proj,
            None,
            &[],
            ApplePlatform::IosSimulator,
            &specs,
            &empty_st,
        )
        .unwrap_or_else(|e| panic!("expected alias '{filter_str}' to match Direct: {e:#}"));
        assert_eq!(sel[0].name, "App.Tests");

        let auto = super::super::preflight::preflight_direct_macos_test_eligibility_with_specs(
            &alias_repo,
            None,
            "App.Tests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
            &specs,
            &empty_st,
            None,
            None,
        );
        assert_eq!(
            auto,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeGen,
            },
            "expected --engine auto Eligible for alias '{filter_str}', got {auto:?}"
        );
    }
}

#[test]
fn custom_non_debug_configuration_propagates_and_empty_config_resolves_from_xcscheme() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("CustomConfigRepo");
    let proj = repo.join("CustomApp.xcodeproj");
    fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(repo.join("Tests/T.swift"), "import XCTest\n").unwrap();
    fs::write(
            proj.join("xcshareddata/xcschemes/CustomApp.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <TestAction buildConfiguration="DevDebug">
    <Testables>
      <TestableReference skipped="NO">
        <BuildableReference BlueprintName="CustomTests" BuildableName="CustomTests.xctest" ReferencedContainer="container:CustomApp.xcodeproj" />
      </TestableReference>
    </Testables>
  </TestAction>
  <LaunchAction buildConfiguration="Staging">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="CustomApp" BuildableName="CustomApp.app" ReferencedContainer="container:CustomApp.xcodeproj" />
    </BuildableProductRunnable>
  </LaunchAction>
</Scheme>"#,
        )
        .unwrap();
    fs::write(
            proj.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		0001 = { isa = PBXBuildFile; fileRef = 0002; };
		0002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/T.swift; sourceTree = "<group>"; };
		0003 = { isa = PBXGroup; children = ( 0002, ); sourceTree = "<group>"; };
		0004 = { isa = PBXSourcesBuildPhase; files = ( 0001, ); };
		0010 = { isa = XCBuildConfiguration; name = Staging; buildSettings = { PRODUCT_NAME = CustomTests; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.staging.tests"; SWIFT_ACTIVE_COMPILATION_CONDITIONS = "STAGING"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }; };
		0011 = { isa = XCBuildConfiguration; name = DevDebug; buildSettings = { PRODUCT_NAME = CustomTests; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.devdebug.tests"; SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEV_DEBUG"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }; };
		0012 = { isa = XCConfigurationList; buildConfigurations = ( 0010, 0011, ); defaultConfigurationName = Staging; };
		0013 = { isa = PBXNativeTarget; buildConfigurationList = 0012; buildPhases = ( 0004, ); name = CustomTests; productName = CustomTests; productType = "com.apple.product-type.bundle.unit-test"; };
		0014 = { isa = PBXProject; buildConfigurationList = 0012; mainGroup = 0003; targets = ( 0013, ); };
	};
	rootObject = 0014;
}
"#,
        )
        .unwrap();

    // Explicit non-Debug configuration is preserved verbatim.
    assert_eq!(
        resolve_effective_test_configuration(
            LinuxProjectKind::XcodeProj,
            &proj,
            Some("CustomApp"),
            "Staging",
            Some(&repo),
        ),
        "Staging"
    );
    // Empty configuration resolves from `.xcscheme` <TestAction buildConfiguration="DevDebug">.
    assert_eq!(
        resolve_effective_test_configuration(
            LinuxProjectKind::XcodeProj,
            &proj,
            Some("CustomApp"),
            "",
            Some(&repo),
        ),
        "DevDebug"
    );
    // Without a matching scheme, empty configuration falls back to pbxproj defaultConfigurationName.
    assert_eq!(
        resolve_effective_test_configuration(
            LinuxProjectKind::XcodeProj,
            &proj,
            None,
            "",
            Some(&repo),
        ),
        "Staging"
    );

    let tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let stat_cache = StatHashCache::load(&cache_dir);
    let mut opts = MacosDirectTestBuildOptions::new(&repo, td.path().join("work"), &cache_dir)
        .with_configuration("Staging");
    opts.scheme_or_target = Some("CustomApp".to_string());
    assert_eq!(opts.configuration, "Staging");

    let LoadedDirectTestProject {
        proj: loaded_proj,
        testable_names: testables,
        ..
    } = load_direct_test_project(LinuxProjectKind::XcodeProj, &proj, &opts, &tc, &stat_cache)
        .unwrap();
    assert_eq!(testables, vec!["CustomTests".to_string()]);
    let test_target = loaded_proj
        .targets
        .iter()
        .find(|t| t.name == "CustomTests")
        .unwrap();
    assert_eq!(test_target.bundle_id, "io.xcloom.staging.tests");
    assert_eq!(
        test_target
            .build_settings
            .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
            .map(String::as_str),
        Some("STAGING")
    );

    // Regression test (01-P1-4): `opts.extra_build_settings` flows into `SettingsStack`
    // during pbxproj parse so `$(inherited)` and `$(VAR)` expand without duplicating flags.
    let mut opts_extra =
        MacosDirectTestBuildOptions::new(&repo, td.path().join("work-extra"), &cache_dir)
            .with_configuration("Staging");
    opts_extra.scheme_or_target = Some("CustomApp".to_string());
    opts_extra
        .extra_build_settings
        .insert("CUSTOM_TAG".to_string(), "ALPHA".to_string());
    opts_extra.extra_build_settings.insert(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
        "$(inherited) EXTRA_$(CUSTOM_TAG)".to_string(),
    );
    let loaded_extra = load_direct_test_project(
        LinuxProjectKind::XcodeProj,
        &proj,
        &opts_extra,
        &tc,
        &stat_cache,
    )
    .unwrap()
    .proj;
    let target_extra = loaded_extra
        .targets
        .iter()
        .find(|t| t.name == "CustomTests")
        .unwrap();
    let conds = target_extra
        .build_settings
        .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
        .map(String::as_str)
        .unwrap_or("");
    assert_eq!(
        conds, "STAGING EXTRA_ALPHA",
        "expected SettingsStack expansion without duplicate tokens, got: {conds:?}"
    );
}

#[test]
fn append_host_app_bridging_header_dirs_inherits_only_for_bridged_or_modulemap_hosts() {
    let sdk = PathBuf::from("/FakeXcode/iPhoneSimulator.sdk");
    let existing = PathBuf::from("/repo/Tests");
    let nested = PathBuf::from("/repo/iOS/UIKit Extensions");
    let shared = PathBuf::from("/repo/Shared");
    let sdk_xml2 = PathBuf::from("/usr/include/libxml2");
    let mapped_xml2 = sdk.join("usr/include/libxml2");

    let mut host = ResolvedPbxTarget {
        id: "T_APP".into(),
        name: "NetNewsWire-iOS".into(),
        product_name: "NetNewsWire".into(),
        module_name: "NetNewsWire".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.nnw".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: Vec::new(),
        header_search_dirs: vec![shared.clone(), nested.clone(), sdk_xml2.clone()],
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };

    // Pure Swift host without bridging header or modulemap does not widen test `-I`.
    let mut dirs = vec![existing.clone()];
    append_host_app_bridging_header_dirs(&host, &sdk, Path::new("/repo"), &[], &mut dirs);
    assert_eq!(dirs, vec![existing.clone()]);

    // Host with ObjC bridging header propagates its search dirs without duplicates and
    // remaps `/usr/include/libxml2` into `<sdk>/usr/include/libxml2`.
    host.bridging_header = Some(PathBuf::from("/repo/iOS/NetNewsWire-iOS-Bridging-Header.h"));
    let mut dirs_bridged = vec![existing.clone(), shared.clone()];
    append_host_app_bridging_header_dirs(&host, &sdk, Path::new("/repo"), &[], &mut dirs_bridged);
    assert_eq!(
        dirs_bridged,
        vec![
            existing.clone(),
            shared.clone(),
            nested.clone(),
            mapped_xml2.clone()
        ]
    );

    // Host with explicit modulemap propagates its search dirs with SDK remapping as well.
    host.bridging_header = None;
    host.modulemap_file = Some(PathBuf::from("/repo/iOS/module.modulemap"));
    let mut dirs_mm = vec![existing.clone()];
    append_host_app_bridging_header_dirs(&host, &sdk, Path::new("/repo"), &[], &mut dirs_mm);
    assert_eq!(dirs_mm, vec![existing, shared, nested, mapped_xml2]);

    // Direct test target's own `/usr/include/libxml2` header dir also remaps into `sdk`.
    assert_eq!(
        crate::pbxproj_build::remap_sdk_usr_include(&sdk_xml2, &sdk),
        sdk.join("usr/include/libxml2")
    );
    assert_eq!(
        crate::pbxproj_build::remap_sdk_usr_include(Path::new("/repo/LocalHeaders"), &sdk),
        PathBuf::from("/repo/LocalHeaders")
    );
}
