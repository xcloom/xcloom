use super::*;
use crate::pbxproj_build::PbxProject;
use crate::unsupported::FallbackAttribution;
use std::fs;

#[test]
fn classify_setting_ownership_covers_all_five_buckets() {
    assert_eq!(
        classify_setting_ownership("SWIFT_OPTIMIZATION_LEVEL"),
        (SettingOwnershipBucket::Modeled, Some("Engine"))
    );
    assert_eq!(
        classify_setting_ownership("OTHER_LDFLAGS"),
        (SettingOwnershipBucket::Indirect, Some("Engine"))
    );
    assert_eq!(
        classify_setting_ownership("GCC_TREAT_WARNINGS_AS_ERRORS"),
        (SettingOwnershipBucket::NoProductEffect, None)
    );
    assert_eq!(
        classify_setting_ownership("ENABLE_ON_DEMAND_RESOURCES"),
        (SettingOwnershipBucket::Guarded, Some("AssetCatalog"))
    );
    assert_eq!(
        classify_setting_ownership("SWIFT_ENABLE_EXPLICIT_MODULES_UNKNOWN_X"),
        (SettingOwnershipBucket::Unmodeled, None)
    );
}

#[test]
fn inspect_direct_parity_preflight_classifies_settings_and_emits_structured_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("App")).unwrap();
    fs::write(root.join("App/main.swift"), "print(\"ok\")\n").unwrap();
    let xp = root.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objectVersion = 56;
  objects = {
    1000 = { isa = PBXProject; buildConfigurationList = 2000; mainGroup = 3000; targets = (4000); };
    2000 = { isa = XCConfigurationList; buildConfigurations = (2001); defaultConfigurationName = Debug; };
    2001 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      SDKROOT = iphoneos;
      IPHONEOS_DEPLOYMENT_TARGET = 17.0;
      SWIFT_VERSION = 5.0;
      SWIFT_OPTIMIZATION_LEVEL = "-Onone";
      GCC_TREAT_WARNINGS_AS_ERRORS = YES;
      ENABLE_ADDRESS_SANITIZER = YES;
    }; };
    3000 = { isa = PBXGroup; children = (5000); sourceTree = "<group>"; };
    4000 = { isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = 4100; buildPhases = (4200); dependencies = (); };
    4100 = { isa = XCConfigurationList; buildConfigurations = (4101); defaultConfigurationName = Debug; };
    4101 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
      GENERATE_INFOPLIST_FILE = YES;
    }; };
    4200 = { isa = PBXSourcesBuildPhase; files = (4201); };
    4201 = { isa = PBXBuildFile; fileRef = 5000; };
    5000 = { isa = PBXFileReference; path = "App/main.swift"; sourceTree = SOURCE_ROOT; };
  };
  rootObject = 1000;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let report = inspect_direct_parity_preflight(&DirectParityInspectRequest {
        repo_real: root,
        vcfg: None,
        scheme: "Demo",
        platform: ApplePlatform::IosSimulator,
        configuration: "Debug",
        mode: "build",
        untrusted_pr: false,
        has_direct_device_signing: false,
        cloned_source_packages_dirs: &[],
        developer_dir: None,
        project_path: None,
        cache_dir: None,
        extra_build_settings: &BTreeMap::new(),
    })
    .unwrap();

    assert_eq!(report.project_kind, "xcodeproj");
    assert_eq!(report.app_target.as_deref(), Some("Demo"));
    assert!(!report.direct_eligible);
    assert!(report.ownership_counts.modeled >= 1);
    assert!(report.ownership_counts.no_product_effect >= 1);
    assert!(report.ownership_counts.unmodeled >= 1);
    assert!(report.setting_ownership.iter().any(|e| {
        e.setting == "ENABLE_ADDRESS_SANITIZER"
            && e.ownership == SettingOwnershipBucket::Unmodeled
            && e.triggers_fallback
    }));
    assert!(report.fallbacks.iter().any(|f| {
        f.code == "unmodeled-setting"
            && f.attribution == FallbackAttribution::XcloomPr
            && f.reason.contains("ENABLE_ADDRESS_SANITIZER")
    }));
}

#[test]
fn unavailable_xcspec_rules_emit_single_project_spec_drift_without_poisoning_setting_ownership() {
    use crate::product_spec::live::test_specs;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("App")).unwrap();
    fs::create_dir_all(root.join("Kit")).unwrap();
    fs::write(root.join("App/main.swift"), "import Kit\nprint(k)\n").unwrap();
    fs::write(root.join("Kit/Kit.swift"), "public let k = 1\n").unwrap();
    let xp = root.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objectVersion = 56;
  objects = {
    1000 = { isa = PBXProject; buildConfigurationList = 2000; mainGroup = 3000; targets = (4000, 6000); };
    2000 = { isa = XCConfigurationList; buildConfigurations = (2001); defaultConfigurationName = Debug; };
    2001 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      SDKROOT = iphoneos;
      IPHONEOS_DEPLOYMENT_TARGET = 17.0;
      SWIFT_VERSION = 5.0;
      CLANG_MODULES_AUTOLINK = YES;
      ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE = enabled;
      SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING = fast;
    }; };
    3000 = { isa = PBXGroup; children = (5000, 7000); sourceTree = "<group>"; };
    4000 = { isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = 4100; buildPhases = (4200); dependencies = (4300); };
    4100 = { isa = XCConfigurationList; buildConfigurations = (4101); defaultConfigurationName = Debug; };
    4101 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
      GENERATE_INFOPLIST_FILE = YES;
    }; };
    4200 = { isa = PBXSourcesBuildPhase; files = (4201); };
    4201 = { isa = PBXBuildFile; fileRef = 5000; };
    4300 = { isa = PBXTargetDependency; target = 6000; targetProxy = 4301; };
    4301 = { isa = PBXContainerItemProxy; containerPortal = 1000; proxyType = 1; remoteGlobalIDString = 6000; remoteInfo = Kit; };
    5000 = { isa = PBXFileReference; path = "App/main.swift"; sourceTree = SOURCE_ROOT; };
    6000 = { isa = PBXNativeTarget; name = Kit; productName = Kit; productType = "com.apple.product-type.framework"; buildConfigurationList = 6100; buildPhases = (6200); dependencies = (); };
    6100 = { isa = XCConfigurationList; buildConfigurations = (6101); defaultConfigurationName = Debug; };
    6101 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
      PRODUCT_BUNDLE_IDENTIFIER = com.example.kit;
      GENERATE_INFOPLIST_FILE = YES;
    }; };
    6200 = { isa = PBXSourcesBuildPhase; files = (6201); };
    6201 = { isa = PBXBuildFile; fileRef = 7000; };
    7000 = { isa = PBXFileReference; path = "Kit/Kit.swift"; sourceTree = SOURCE_ROOT; };
  };
  rootObject = 1000;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let cases = [
        (ActiveXcodeSpecs::NoXcode, "no_xcode", "no active Xcode"),
        (
            ActiveXcodeSpecs::Unreadable {
                xcode_build: "99A1".into(),
                reason: "corrupt spec".into(),
            },
            "unreadable",
            "Xcode 99A1: corrupt spec",
        ),
    ];

    for (spec_state, expected_status, expected_reason_needle) in cases {
        let _guard = test_specs::install(spec_state);
        let report = inspect_direct_parity_preflight(&DirectParityInspectRequest {
            repo_real: root,
            vcfg: None,
            scheme: "Demo",
            platform: ApplePlatform::IosSimulator,
            configuration: "Debug",
            mode: "build",
            untrusted_pr: false,
            has_direct_device_signing: false,
            cloned_source_packages_dirs: &[],
            developer_dir: None,
            project_path: None,
            cache_dir: None,
            extra_build_settings: &BTreeMap::new(),
        })
        .unwrap();

        assert!(!report.direct_eligible, "status={expected_status}");
        assert_eq!(report.xcode_spec_status, expected_status);
        assert_eq!(
            report.build_order_targets.len(),
            2,
            "fixture must exercise multi-target build_order: {:?}",
            report.build_order_targets
        );
        assert_eq!(
                report.fallbacks.len(),
                1,
                "status={expected_status}: expected exactly one project-level xcode-spec-drift, got {:?}",
                report.fallbacks
            );
        assert_eq!(report.fallbacks[0].code, "xcode-spec-drift");
        assert_eq!(report.fallbacks[0].target, None);
        assert!(
            report.fallbacks[0].reason.contains(expected_reason_needle),
            "unexpected fallback reason: {:?}",
            report.fallbacks[0].reason
        );
        assert!(
            !report.setting_ownership.iter().any(|e| e.triggers_fallback),
            "unavailable rules must not poison setting_ownership[].triggers_fallback: {:?}",
            report
                .setting_ownership
                .iter()
                .filter(|e| e.triggers_fallback)
                .collect::<Vec<_>>()
        );
    }

    // Also verify `TestAssumeMatched` with missing certified rules fails closed once at
    // project scope (`xcode-spec-drift`, `target: None`) without blaming individual settings.
    let _rules_guard = test_specs::install_rules(None);
    let proj = PbxProject::parse_xcodeproj(&xp, "Debug").unwrap();
    let app = proj.select_application_target(Some("Demo")).unwrap();
    let order = proj.topological_build_order(&app.id).unwrap();
    let issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app,
        &order,
        true,
        ApplePlatform::IosSimulator,
        &ActiveXcodeSpecs::TestAssumeMatched,
        EligibilityContext::default(),
    );
    assert_eq!(
        issues.len(),
        1,
        "missing certified rules must emit one project-level xcode-spec-drift: {issues:?}"
    );
    assert_eq!(issues[0].category, "xcode-spec-drift");
    assert_eq!(issues[0].target, None);
}
