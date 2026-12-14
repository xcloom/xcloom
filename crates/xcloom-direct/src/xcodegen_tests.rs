use super::*;
use proptest::prelude::*;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn enforces_2mib_cap_before_yaml_parse() {
    let oversized = format!("name: Big\n# {}", "x".repeat(MAX_PROJECT_YML_BYTES + 1));
    let err = parse_xcodegen_str(
        &oversized,
        Path::new("/tmp"),
        Path::new("/tmp/project.yml"),
        "Release",
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("MAX_PROJECT_YML_BYTES"));
}

/// The differential suite's `settings` fixture (tests/differential/fixtures): expected values
/// are `xcodebuild -showBuildSettings -sdk iphoneos -arch arm64` on the project XcodeGen
/// generates from this `project.yml`, except OTHER_SWIFT_FLAGS' `-DARM64_ONLY`, which only a
/// real arm64 compile applies (`showBuildSettings` never evaluates `[arch=]`).
#[test]
fn diff_settings_fixture_project_yml_evaluates_like_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Config")).unwrap();
    fs::create_dir_all(root.join("App")).unwrap();
    for (name, body) in [
            (
                "Shared.xcconfig",
                "// Shared project-level settings (included by both configuration files).\n\
                 SHARED_ROOT = shared\nSWIFT_VERSION = 5.0\nOTHER_LDFLAGS = -lc++\n\
                 OTHER_SWIFT_FLAGS = -DSHARED\nOTHER_SWIFT_FLAGS[arch=arm64] = $(inherited) -DARM64_ONLY\n\
                 GCC_PREPROCESSOR_DEFINITIONS = SHARED=1\nPATCH_LEVEL = 4\nENV_SUFFIX = base\n\
                 FLAVOR_base = vanilla\nFLAVOR_device = chocolate\n\
                 CURRENT_PROJECT_VERSION = 41 // trailing comment\n\
                 #include? \"Missing-Optional.xcconfig\"\n",
            ),
            (
                "Project-Debug.xcconfig",
                "#include \"Shared.xcconfig\"\nCONFIG_LABEL = debug\n\
                 GCC_PREPROCESSOR_DEFINITIONS = $(inherited) DEBUG=1\n\
                 SWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG\n",
            ),
            (
                "Project-Release.xcconfig",
                "#include \"Shared.xcconfig\"\nCONFIG_LABEL = release\n\
                 ENV_SUFFIX[sdk=iphoneos*] = device\n\
                 SWIFT_ACTIVE_COMPILATION_CONDITIONS = RELEASE \\\n    EXTRA_CONTINUED\n",
            ),
            (
                "Target.xcconfig",
                "TARGET_LAYER = target-$(CONFIG_LABEL)\nFLAVOR = $(FLAVOR_$(ENV_SUFFIX))\n\
                 OTHER_SWIFT_FLAGS = $(inherited) -DTARGET_XCCONFIG\n\
                 OTHER_SWIFT_FLAGS[config=Debug] = $(inherited) -DTARGET_DEBUG\n\
                 GCC_PREPROCESSOR_DEFINITIONS[config=Release][sdk=iphoneos*] = $(inherited) DEVICE_RELEASE=1\n\
                 IPHONEOS_DEPLOYMENT_TARGET = 17.2\n\
                 IPHONEOS_DEPLOYMENT_TARGET[sdk=iphonesimulator*] = 17.0\n\
                 INFOPLIST_KEY_CFBundleDisplayName = $(PRODUCT_NAME) ($(CONFIG_LABEL))\n",
            ),
        ] {
            fs::write(root.join("Config").join(name), body).unwrap();
        }
    fs::write(root.join("App/App.swift"), "import SwiftUI\n").unwrap();
    let yml = r#"name: DiffSettings
options:
  bundleIdPrefix: com.example.xcloomdiff
  deploymentTarget:
    iOS: "17.0"
configFiles:
  Debug: Config/Project-Debug.xcconfig
  Release: Config/Project-Release.xcconfig
settings:
  base:
    PROJECT_LAYER_FLAG: project-pbx
    OTHER_LDFLAGS: $(inherited) -ObjC
    "OTHER_SWIFT_FLAGS[sdk=iphoneos*]": $(inherited) -DPBX_DEVICE
    "OTHER_SWIFT_FLAGS[sdk=iphonesimulator*]": $(inherited) -DPBX_SIM
  configs:
    Release:
      SWIFT_OPTIMIZATION_LEVEL: -O
      "GCC_PREPROCESSOR_DEFINITIONS[config=Release]": $(inherited) PBX_RELEASE=1
targets:
  DiffSettings:
    type: application
    platform: iOS
    sources: [App]
    configFiles:
      Debug: Config/Target.xcconfig
      Release: Config/Target.xcconfig
    settings:
      base:
        PRODUCT_NAME: Diff Settings
        PRODUCT_BUNDLE_IDENTIFIER: com.example.xcloomdiff.$(PRODUCT_NAME:rfc1034identifier)
        OTHER_LDFLAGS: $(inherited) -lz
        SWIFT_ACTIVE_COMPILATION_CONDITIONS: $(inherited) TARGET_PBX
        MODULE_ALIAS: $(PRODUCT_NAME:c99extidentifier)
        LOWER_NAME: $(TARGET_NAME:lower)
        "CODE_SIGN_ENTITLEMENTS[sdk=iphoneos*]": App/Device.entitlements
      configs:
        Release:
          MARKETING_VERSION: 2.0.$(PATCH_LEVEL)
"#;
    let yml_path = root.join("project.yml");
    fs::write(&yml_path, yml).unwrap();
    for (config, expected) in [
        (
            "Debug",
            [
                ("INFOPLIST_KEY_CFBundleDisplayName", "Diff Settings (debug)"),
                ("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "DEBUG TARGET_PBX"),
                ("GCC_PREPROCESSOR_DEFINITIONS", "SHARED=1 DEBUG=1"),
                ("FLAVOR", "vanilla"),
                ("TARGET_LAYER", "target-debug"),
                (
                    "OTHER_SWIFT_FLAGS",
                    "-DSHARED -DARM64_ONLY -DPBX_DEVICE -DTARGET_XCCONFIG -DTARGET_DEBUG",
                ),
            ],
        ),
        (
            "Release",
            [
                (
                    "INFOPLIST_KEY_CFBundleDisplayName",
                    "Diff Settings (release)",
                ),
                (
                    "SWIFT_ACTIVE_COMPILATION_CONDITIONS",
                    "RELEASE EXTRA_CONTINUED TARGET_PBX",
                ),
                (
                    "GCC_PREPROCESSOR_DEFINITIONS",
                    "SHARED=1 PBX_RELEASE=1 DEVICE_RELEASE=1",
                ),
                ("FLAVOR", "chocolate"),
                ("TARGET_LAYER", "target-release"),
                (
                    "OTHER_SWIFT_FLAGS",
                    "-DSHARED -DARM64_ONLY -DPBX_DEVICE -DTARGET_XCCONFIG",
                ),
            ],
        ),
    ] {
        let plan = parse_xcodegen_file(&yml_path, config, Some("27.1")).unwrap();
        let t = plan
            .select_application_target(Some("DiffSettings"))
            .unwrap();
        let bs = &t.build_settings;
        let get = |k: &str| {
            bs.get(k)
                .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
        };
        assert_eq!(
            t.bundle_id, "com.example.xcloomdiff.Diff-Settings",
            "{config}"
        );
        assert_eq!(
            get("PRODUCT_BUNDLE_IDENTIFIER").as_deref(),
            Some("com.example.xcloomdiff.Diff-Settings")
        );
        assert_eq!(t.product_name, "Diff Settings");
        assert_eq!(t.module_name, "Diff_Settings");
        assert_eq!(
            get("MODULE_ALIAS").as_deref(),
            Some("Diff_Settings"),
            "{config}"
        );
        assert_eq!(
            get("LOWER_NAME").as_deref(),
            Some("diffsettings"),
            "{config}"
        );
        assert_eq!(
            get("OTHER_LDFLAGS").as_deref(),
            Some("-lc++ -ObjC -lz"),
            "{config}"
        );
        assert_eq!(
            get("CODE_SIGN_ENTITLEMENTS").as_deref(),
            Some("App/Device.entitlements")
        );
        assert_eq!(t.current_project_version, "41");
        assert_eq!(t.deployment_target, "17.2");
        let mv = if config == "Release" { "2.0.4" } else { "" };
        assert_eq!(
            t.marketing_version, mv,
            "{config}: Xcode invents no MARKETING_VERSION"
        );
        assert_eq!(get("MARKETING_VERSION").unwrap_or_default(), mv, "{config}");
        for (k, want) in expected {
            assert_eq!(get(k).as_deref(), Some(want), "{config} {k}");
        }
    }
}

#[test]
fn lowers_full_xcodegen_project_yml_into_pbx_build_plan() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Configs")).unwrap();
    fs::create_dir_all(root.join("Packages/LocalUI/Sources/LocalUI")).unwrap();
    fs::create_dir_all(root.join("Vendor/Analytics.xcframework")).unwrap();
    fs::create_dir_all(root.join("Sources/Core")).unwrap();
    fs::create_dir_all(root.join("Sources/App/Ignored")).unwrap();
    fs::create_dir_all(root.join("Sources/Widget")).unwrap();

    fs::write(
        root.join("Configs/Base.xcconfig"),
        "OTHER_SWIFT_FLAGS = -D XCGEN_BASE\n",
    )
    .unwrap();
    fs::write(
        root.join("Packages/LocalUI/Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    fs::write(
        root.join("Sources/Core/Core.swift"),
        "public struct Core {}\n",
    )
    .unwrap();
    fs::write(
        root.join("Sources/App/Main.swift"),
        "@main struct Main { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        root.join("Sources/App/Ignored/SkipMe.swift"),
        "syntax error if compiled!\n",
    )
    .unwrap();
    fs::write(
        root.join("Sources/Widget/Widget.swift"),
        "public struct WidgetExt {}\n",
    )
    .unwrap();

    let yml = r#"
name: SampleCloud
options:
  bundleIdPrefix: com.sample.cloud
  deploymentTarget:
    iOS: 18.0
configs:
  Debug: debug
  Release: release
configFiles:
  Release: Configs/Base.xcconfig
settingGroups:
  strictSwift:
    base:
      OTHER_SWIFT_FLAGS: "$(inherited) -D STRICT_GROUP"
    configs:
      Release:
        MARKETING_VERSION: 3.2.0
        CURRENT_PROJECT_VERSION: 77
packages:
  LocalUI:
    path: Packages/LocalUI
  Collections:
    url: https://github.com/apple/swift-collections.git
targets:
  CoreKit:
    type: library.static
    platform: iOS
    sources:
      - Sources/Core
  WidgetExt:
    type: app-extension
    platform: iOS
    deploymentTarget: 18.2
    sources:
      - Sources/Widget
    info:
      properties:
        NSExtension:
          NSExtensionPointIdentifier: com.apple.widgetkit-extension
    entitlements:
      properties:
        com.apple.security.application-groups:
          - group.com.sample.cloud
  SampleApp:
    type: application
    platform: [iOS]
    sources:
      - path: Sources/App
        excludes:
          - "Ignored/**"
    settings:
      groups: [strictSwift]
      base:
        OTHER_SWIFT_FLAGS: "$(inherited) -D APP_BASE"
    dependencies:
      - target: CoreKit
      - target: WidgetExt
      - package: LocalUI
      - package: Collections
        product: OrderedCollections
      - framework: Vendor/Analytics.xcframework
      - sdk: UIKit.framework
      - sdk: libsqlite3.tbd
    info:
      properties:
        ITSAppUsesNonExemptEncryption: false
"#;
    let yml_path = root.join("project.yml");
    fs::write(&yml_path, yml).unwrap();

    let plan = parse_xcodegen_file(&yml_path, "Release", Some("26.0")).unwrap();
    assert_eq!(plan.local_spm_packages.len(), 1);
    assert_eq!(plan.remote_spm_packages.len(), 1);
    assert_eq!(plan.remote_spm_packages[0].identity, "swift-collections");

    let app = plan.select_application_target(Some("SampleApp")).unwrap();
    assert_eq!(app.bundle_id, "com.sample.cloud.SampleApp");
    assert_eq!(app.marketing_version, "3.2.0");
    assert_eq!(app.current_project_version, "77");
    assert_eq!(app.deployment_target, "18.0");
    assert_eq!(app.sources.len(), 1); // Ignored/SkipMe.swift was excluded!
    assert_eq!(app.xcframeworks.len(), 1);
    assert_eq!(app.system_frameworks, vec!["UIKit".to_string()]);
    assert_eq!(app.system_libraries, vec!["sqlite3".to_string()]);
    assert_eq!(app.swift_package_products.len(), 2);
    // XcodeGen merges `groups` and `base` into one buildSettings dictionary, so the target's
    // own `OTHER_SWIFT_FLAGS` replaces the group's (XcodeGen 2.46 writes
    // `OTHER_SWIFT_FLAGS = "$(inherited) -D APP_BASE"`), and `$(inherited)` reaches the
    // project `.xcconfig`: `xcodebuild -showBuildSettings` prints `-D XCGEN_BASE -D APP_BASE`.
    assert_eq!(
        app.build_settings
            .get("OTHER_SWIFT_FLAGS")
            .map(String::as_str),
        Some("-D XCGEN_BASE -D APP_BASE")
    );
    assert_eq!(
        app.info_plist_properties
            .get("ITSAppUsesNonExemptEncryption")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );

    let order = plan.topological_build_order(&app.id).unwrap();
    assert_eq!(order.len(), 3);
    assert_eq!(order[2].name, "SampleApp");

    let widget = plan.select_application_target(Some("WidgetExt")).unwrap();
    assert!(widget.is_app_extension());
    assert_eq!(widget.deployment_target, "18.2");
    assert!(widget.inline_entitlements.is_some());
}

#[test]
fn xcodegen_rejects_traversal_and_plugin_injection_flags() {
    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("secret.swift");
    fs::write(&outside, "let secret = 1\n").unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let bad_src_yml = r#"
name: Evil
targets:
  Evil:
    type: application
    sources:
      - ../secret.swift
"#;
    assert!(parse_xcodegen_str(
        bad_src_yml,
        &repo,
        &repo.join("project.yml"),
        "Release",
        None
    )
    .is_err());

    let bad_flag_yml = r#"
name: EvilFlag
targets:
  EvilFlag:
    type: application
    settings:
      OTHER_SWIFT_FLAGS: "-load-plugin-executable /tmp/pwn#Macro"
"#;
    assert!(parse_xcodegen_str(
        bad_flag_yml,
        &repo,
        &repo.join("project.yml"),
        "Release",
        None
    )
    .is_err());
}

#[test]
fn enforces_2mib_cap_on_project_yml_file_metadata_before_reading() {
    let td = tempfile::tempdir().unwrap();
    let yml = td.path().join("project.yml");
    let f = fs::File::create(&yml).unwrap();
    f.set_len((MAX_PROJECT_YML_BYTES + 16) as u64).unwrap();
    let err = parse_xcodegen_file(&yml, "Release", None).unwrap_err();
    assert!(err.to_string().contains("MAX_PROJECT_YML_BYTES"));
}

#[test]
fn resolves_github_shorthand_and_remote_url_packages_with_multi_products() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let yml = r#"
name: RemoteDemo
packages:
  ArgumentParser:
    github: apple/swift-argument-parser
    from: 1.5.0
  Collections:
    url: https://github.com/apple/swift-collections.git
    from: 1.1.0
targets:
  App:
    type: application
    dependencies:
      - package: ArgumentParser
      - package: Collections
        products: [DequeModule, OrderedCollections]
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    assert_eq!(plan.remote_spm_packages.len(), 2);
    assert_eq!(
        plan.remote_spm_packages[0].repository_url,
        "https://github.com/apple/swift-argument-parser.git"
    );
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(app.swift_package_products.len(), 3);
}

#[test]
fn evaluates_numeric_and_mapping_deployment_targets_and_bool_settings() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let yml = r#"
name: NumDT
options:
  deploymentTarget: 17.4
targets:
  App:
    type: application
    platform: [iOS, macOS]
    deploymentTarget:
      iOS: 18
    settings:
      ENABLE_USER_SCRIPT_SANDBOXING: true
      SWIFT_STRICT_CONCURRENCY: false
      SWIFT_OPTIMIZATION_LEVEL: [-Osize, -whole-module-optimization]
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(app.deployment_target, "18.0");
    assert_eq!(
        app.build_settings
            .get("ENABLE_USER_SCRIPT_SANDBOXING")
            .map(String::as_str),
        Some("YES")
    );
    assert_eq!(
        app.build_settings
            .get("SWIFT_STRICT_CONCURRENCY")
            .map(String::as_str),
        Some("NO")
    );
    assert_eq!(
        app.build_settings
            .get("SWIFT_OPTIMIZATION_LEVEL")
            .map(String::as_str),
        Some("-Osize -whole-module-optimization")
    );
}

#[test]
fn cyclic_setting_groups_terminate_cleanly_while_unknown_group_errors() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let cyc_yml = r#"
name: CycGroup
settingGroups:
  ga:
    groups: [gb]
    base:
      FLAG_A: "1"
  gb:
    groups: [ga]
    base:
      FLAG_B: "2"
targets:
  App:
    type: application
    settings:
      groups: [ga]
"#;
    let plan =
        parse_xcodegen_str(cyc_yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(
        app.build_settings.get("FLAG_A").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        app.build_settings.get("FLAG_B").map(String::as_str),
        Some("2")
    );

    let missing_yml = r#"
name: MissingGroup
targets:
  App:
    type: application
    settings:
      groups: [does_not_exist]
"#;
    assert!(parse_xcodegen_str(
        missing_yml,
        root,
        &root.join("project.yml"),
        "Release",
        None
    )
    .is_err());
}

#[test]
fn rejects_unknown_target_and_undeclared_package_dependencies() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let bad_tgt = "name: X\ntargets:\n  App:\n    type: application\n    dependencies:\n      - target: Ghost\n";
    assert!(parse_xcodegen_str(bad_tgt, root, &root.join("project.yml"), "Release", None).is_err());

    let bad_pkg = "name: X\ntargets:\n  App:\n    type: application\n    dependencies:\n      - package: GhostPkg\n";
    assert!(parse_xcodegen_str(bad_pkg, root, &root.join("project.yml"), "Release", None).is_err());
}

#[test]
fn classifies_sdk_frameworks_tbds_dylibs_and_bare_system_libs() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let yml = r#"
name: SdkDeps
targets:
  App:
    type: application
    dependencies:
      - sdk: AuthenticationServices.framework
      - sdk: CoreLocation
      - sdk: libsqlite3.tbd
      - sdk: libc++.dylib
      - sdk: libicucore.a
      - sdk: libbz2
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(
        app.system_frameworks,
        vec![
            "AuthenticationServices".to_string(),
            "CoreLocation".to_string()
        ]
    );
    assert_eq!(
        app.system_libraries,
        vec![
            "sqlite3".to_string(),
            "c++".to_string(),
            "icucore".to_string(),
            "bz2".to_string(),
        ]
    );
}

#[test]
fn handles_optional_missing_sources_and_glob_excludes_accurately() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Sources/Generated/Internal")).unwrap();
    fs::write(root.join("Sources/Keep.swift"), "let k = 1\n").unwrap();
    fs::write(root.join("Sources/SkipTests.swift"), "let s = 1\n").unwrap();
    fs::write(
        root.join("Sources/Generated/Internal/Drop.swift"),
        "let d = 1\n",
    )
    .unwrap();

    let yml = r#"
name: Excl
targets:
  App:
    type: application
    sources:
      - path: OptionalMissingDir
        optional: true
      - path: Sources
        excludes:
          - "*Tests.swift"
          - "Generated/**"
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(app.sources.len(), 1);
    assert!(app.sources[0].path.ends_with("Keep.swift"));
}

#[test]
fn discovers_lproj_xcassets_and_bundle_directories_as_resources() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Res/Assets.xcassets")).unwrap();
    fs::create_dir_all(root.join("Res/fr.lproj")).unwrap();
    fs::create_dir_all(root.join("Res/Stickers.bundle")).unwrap();
    fs::create_dir_all(root.join("Res/Sub")).unwrap();
    fs::write(
        root.join("Res/fr.lproj/Localizable.strings"),
        "\"a\" = \"b\";\n",
    )
    .unwrap();
    fs::write(root.join("Res/Sub/Localizable.xcstrings"), "{}").unwrap();

    let yml = "name: ResDemo\ntargets:\n  App:\n    type: application\n    sources: [Res]\n";
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(app.resources.len(), 4);
}

#[test]
fn normalizes_extension_framework_and_test_product_types() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let yml = r#"
name: ProdTypes
targets:
  A:
    type: widget-extension
  B:
    type: framework
  C:
    type: library.static
  D:
    type: bundle.unit-test
  E:
    type: com.apple.product-type.application
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let types: Vec<&str> = plan
        .targets
        .iter()
        .map(|t| t.product_type.as_str())
        .collect();
    assert_eq!(
        types,
        vec![
            "com.apple.product-type.app-extension",
            "com.apple.product-type.framework",
            "com.apple.product-type.library.static",
            "com.apple.product-type.bundle.unit-test",
            "com.apple.product-type.application",
        ]
    );
}

#[test]
fn merges_project_and_target_xcconfig_files_with_config_overrides() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::write(
        root.join("Proj.xcconfig"),
        "OTHER_SWIFT_FLAGS = -DPROJ_XC\n",
    )
    .unwrap();
    fs::write(
        root.join("Tgt.xcconfig"),
        "OTHER_SWIFT_FLAGS = $(inherited) -DTGT_XC\n",
    )
    .unwrap();
    let yml = r#"
name: XcLayers
configFiles:
  Release: Proj.xcconfig
targets:
  App:
    type: application
    configFiles:
      Release: Tgt.xcconfig
    settings:
      configs:
        Release:
          OTHER_SWIFT_FLAGS: "$(inherited) -DTGT_REL"
"#;
    let plan = parse_xcodegen_str(
        yml,
        root,
        &root.join("project.yml"),
        "Release",
        Some("26.0"),
    )
    .unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(
        app.build_settings
            .get("OTHER_SWIFT_FLAGS")
            .map(String::as_str),
        Some("-DPROJ_XC -DTGT_XC -DTGT_REL")
    );
}

#[test]
fn serializes_nested_yaml_info_and_entitlement_properties_to_plist() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let yml = r#"
name: PlistProps
targets:
  App:
    type: application
    info:
      properties:
        UIBackgroundModes: [audio, fetch]
        MaxRetries: 3
        Ratio: 0.75
        Nested:
          Enabled: true
    entitlements:
      properties:
        aps-environment: production
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(
        app.info_plist_properties
            .get("UIBackgroundModes")
            .and_then(|v| v.as_array())
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        app.info_plist_properties
            .get("MaxRetries")
            .and_then(|v| v.as_signed_integer()),
        Some(3)
    );
    assert_eq!(
        app.inline_entitlements
            .as_ref()
            .and_then(|d| d.get("aps-environment"))
            .and_then(|v| v.as_string()),
        Some("production")
    );
}

#[test]
fn resolves_custom_config_selection_case_insensitively_with_default_fallback() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let yml = r#"
name: CustomCfg
options:
  defaultConfig: Dogfood
configs:
  Debug: debug
  Dogfood: release
targets:
  App:
    type: application
    settings:
      configs:
        Dogfood:
          CUSTOM_CHANNEL: dogfood
"#;
    let plan_default = parse_xcodegen_str(yml, root, &root.join("project.yml"), "", None).unwrap();
    assert_eq!(
        plan_default
            .select_application_target(None)
            .unwrap()
            .build_settings
            .get("CUSTOM_CHANNEL")
            .map(String::as_str),
        Some("dogfood")
    );

    let plan_ci =
        parse_xcodegen_str(yml, root, &root.join("project.yml"), "dogfood", None).unwrap();
    assert_eq!(
        plan_ci
            .select_application_target(None)
            .unwrap()
            .build_settings
            .get("CUSTOM_CHANNEL")
            .map(String::as_str),
        Some("dogfood")
    );
}

#[test]
fn supports_per_source_compiler_flags_and_resource_build_phase_override() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::write(root.join("Legacy.m"), "int legacy(void){return 0;}\n").unwrap();
    fs::write(
        root.join("SampleTemplate.swift"),
        "// shipped as text resource\n",
    )
    .unwrap();

    let yml = r#"
name: FlagsOverride
targets:
  App:
    type: application
    sources:
      - path: Legacy.m
        compilerFlags: "-fno-objc-arc -Wno-deprecated"
      - path: SampleTemplate.swift
        buildPhase: resources
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(app.sources.len(), 1);
    assert_eq!(
        app.sources[0].compiler_flags,
        vec!["-fno-objc-arc".to_string(), "-Wno-deprecated".to_string()]
    );
    assert_eq!(app.resources.len(), 1);
}

#[test]
fn excluded_files_never_make_the_target_fall_back() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for f in [
        "Sources/main.swift",
        "Sources/Legacy.rcproject/scene.json",
        "Sources/Shaders/Kernel.metal",
        "Sources/Models/Brain.mlmodel",
    ] {
        fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
        fs::write(root.join(f), "x\n").unwrap();
    }
    let yml = |excluded: &str| {
        format!(
            "name: Ex
targets:
  App:
    type: application
    platform: macOS
    sources: [Sources]
    settings:
      base:
        EXCLUDED_SOURCE_FILE_NAMES: \"{excluded}\"
"
        )
    };
    let plan = parse_xcodegen_str(
        &yml("Legacy.rcproject *.mlmodel"),
        root,
        &root.join("project.yml"),
        "Debug",
        None,
    )
    .unwrap();
    let app = plan.select_application_target(None).unwrap();
    assert_eq!(
        app.metal_sources,
        [root.join("Sources/Shaders/Kernel.metal")]
    );
    assert!(app.ml_models.is_empty());
    let items: Vec<&str> = plan
        .unsupported_inputs
        .iter()
        .map(|u| u.item.as_str())
        .collect();
    assert_eq!(items, ["Sources/Shaders/Kernel.metal"], "{items:?}");

    // The same exclusion given on the command line, after planning.
    let mut plan =
        parse_xcodegen_str(&yml(""), root, &root.join("project.yml"), "Debug", None).unwrap();
    assert!(plan
        .unsupported_inputs
        .iter()
        .any(|u| u.item.contains("Legacy.rcproject")));
    let extra: BTreeMap<String, String> = [(
        "EXCLUDED_SOURCE_FILE_NAMES".to_string(),
        "Legacy.rcproject".to_string(),
    )]
    .into_iter()
    .collect();
    crate::direct_macos::apply_extra_build_settings_to_targets(&mut plan, &extra).unwrap();
    assert!(!plan
        .unsupported_inputs
        .iter()
        .any(|u| u.item.contains("Legacy.rcproject")));
}

#[test]
fn copy_files_sources_are_lowered_as_xcodegen_writes_them() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for f in [
        "main.swift",
        "Vendor/libA.dylib",
        "Grp/x.txt",
        "Grp/y.txt",
        "Grp/.DS_Store",
        "Tpl/Mail/w.txt",
        "Nested/Sub/z.txt",
        "Skip.swift",
    ] {
        fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
        fs::write(root.join(f), "x\n").unwrap();
    }
    let yml = r#"
name: Copy
targets:
  App:
    type: application
    platform: macOS
    sources:
      - main.swift
      - path: Skip.swift
        buildPhase: none
      - path: Vendor/libA.dylib
        attributes: [CodeSignOnCopy]
        buildPhase:
          copyFiles:
            destination: frameworks
      - path: Grp
        buildPhase:
          copyFiles:
            destination: plugins
            subpath: G
      - path: Tpl
        type: folder
        buildPhase:
          copyFiles:
            destination: resources
      - path: Nested
        buildPhase:
          copyFiles:
            destination: resources
      - path: Vendor/libA.dylib
        buildPhase:
          copyFiles:
            destination: productsDirectory
"#;
    let plan = parse_xcodegen_str(yml, root, &root.join("project.yml"), "Debug", None).unwrap();
    let app = plan.select_application_target(None).unwrap();
    let names: Vec<_> = app.sources.iter().map(|s| s.path.clone()).collect();
    assert_eq!(
        names,
        [root.join("main.swift")],
        "buildPhase none and copies stay out"
    );
    assert!(app.resources.is_empty());
    let got: Vec<(PathBuf, &str, bool)> = app
        .copy_files
        .iter()
        .map(|c| (c.src.clone(), c.bundle_dir.as_str(), c.code_sign_on_copy))
        .collect();
    assert_eq!(
        got,
        [
            (root.join("Vendor/libA.dylib"), "Contents/Frameworks", true),
            (root.join("Grp/x.txt"), "Contents/PlugIns/G", false),
            (root.join("Grp/y.txt"), "Contents/PlugIns/G", false),
            (root.join("Tpl"), "Contents/Resources", false),
        ]
    );
    let reasons: Vec<&str> = plan
        .unsupported_inputs
        .iter()
        .filter(|u| u.category == "copy-files")
        .map(|u| u.item.as_str())
        .collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons[0].contains("nested group"), "{reasons:?}");
    assert!(
        reasons[1].contains("outside the product bundle"),
        "{reasons:?}"
    );
}

#[test]
fn xcodegen_rejects_symlinked_project_yml_and_yaml_billion_laughs_alias_bombs() {
    #[cfg(unix)]
    {
        let td = tempfile::tempdir().unwrap();
        let real_yml = td.path().join("real.yml");
        let link_yml = td.path().join("project.yml");
        fs::write(
            &real_yml,
            "name: Sym\ntargets:\n  App:\n    type: application\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real_yml, &link_yml).unwrap();
        assert!(parse_xcodegen_file(&link_yml, "Release", None).is_err());
    }

    let td = tempfile::tempdir().unwrap();
    let root = td.path();

    // Flow DAG billion-laughs YAML bomb (`a1: &a1 [*a0, *a0]` ... `a8`)
    let flow_bomb = r#"
a0: &a0 ["x", "x", "x", "x"]
a1: &a1 [*a0, *a0, *a0, *a0]
a2: &a2 [*a1, *a1, *a1, *a1]
name: Bomb
targets:
  App:
    type: application
"#;
    assert!(
        parse_xcodegen_str(flow_bomb, root, &root.join("project.yml"), "Release", None).is_err()
    );

    // Block DAG billion-laughs YAML bomb
    let block_bomb = r#"
a0: &a0
  - "payload"
a1: &a1
  - *a0
  - *a0
name: BlockBomb
targets:
  App:
    type: application
"#;
    assert!(
        parse_xcodegen_str(block_bomb, root, &root.join("project.yml"), "Release", None).is_err()
    );

    // Single-level non-chained anchor (`&shared_settings` referenced twice) remains allowed!
    let benign_anchor = r#"
x_shared: &shared_settings
  SWIFT_VERSION: "6.0"
name: BenignAnchor
targets:
  AppA:
    type: application
    settings: *shared_settings
  AppB:
    type: app-extension
    settings: *shared_settings
"#;
    let plan = parse_xcodegen_str(
        benign_anchor,
        root,
        &root.join("project.yml"),
        "Release",
        None,
    )
    .unwrap();
    assert_eq!(plan.targets.len(), 2);
}

#[test]
fn project_yml_budget_and_alias_policy_follow_yaml_structure() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let parse = |yml: &str| {
        parse_xcodegen_str(yml, root, &root.join("project.yml"), "Release", None)
            .map_err(|e| format!("{e:#}"))
    };
    let tail = "name: P\ntargets:\n  App:\n    type: application\n";
    let over = MAX_YAML_NESTING_DEPTH + 1;

    let deep_flow = format!("x: {}1{}\n{tail}", "[".repeat(over), "]".repeat(over));
    let err = parse(&deep_flow).unwrap_err();
    assert!(err.contains("recursion limit exceeded"), "{err}");

    let mut deep_block = String::new();
    for depth in 0..over {
        deep_block.push_str(&" ".repeat(depth));
        deep_block.push_str("k:\n");
    }
    let err = parse(&format!("{deep_block}{tail}")).unwrap_err();
    assert!(err.contains("budget breached"), "{err}");

    let refs = |n: usize| vec!["*s"; n].join(", ");
    let at_cap = format!(
        "x_s: &s {{A: 1}}\nx_r: [{}]\n{tail}",
        refs(MAX_YAML_ALIASES)
    );
    assert!(parse(&at_cap).is_ok());
    let past_cap = format!(
        "x_s: &s {{A: 1}}\nx_r: [{}]\n{tail}",
        refs(MAX_YAML_ALIASES + 1)
    );
    let err = parse(&past_cap).unwrap_err();
    assert!(err.contains("budget breached"), "{err}");

    let chained = format!("a0: &a0 [x]\na1: &a1 [*a0]\n{tail}");
    let err = parse(&chained).unwrap_err();
    assert!(err.contains("alias inside an anchored collection"), "{err}");

    // Anchor- and alias-like text inside a block scalar is plain text, not YAML structure.
    let block_text = format!("x_notes: &notes |\n  cp *Info.plist out/ &\n{tail}");
    assert!(parse(&block_text).is_ok());
}

#[test]
fn xcodegen_validates_other_ldflags_response_files_and_swift_exec() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for bad_yml in [
            "name: X\ntargets:\n  App:\n    type: application\n    settings:\n      OTHER_LDFLAGS: \"@evil.rsp\"\n",
            "name: X\ntargets:\n  App:\n    type: application\n    settings:\n      OTHER_SWIFT_FLAGS: \"-in-process-plugin-server-path /tmp/srv\"\n",
            "name: X\ntargets:\n  App:\n    type: application\n    settings:\n      IND_RSP: \"@evil.rsp\"\n      OTHER_CFLAGS: \"$(IND_RSP)\"\n",
            "name: X\ntargets:\n  App:\n    type: application\n    settings:\n      SWIFT_EXEC: \"/tmp/evil_swiftc\"\n",
        ] {
            assert!(
                parse_xcodegen_str(bad_yml, root, &root.join("project.yml"), "Release", None)
                    .is_err(),
                "expected bad project.yml to fail validation:\n{bad_yml}"
            );
        }
}

#[cfg(unix)]
#[test]
fn xcodegen_audit_and_parse_refuse_fifo_symlink_and_oversized_specs_and_includes() {
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. Valid normal project.yml + included YAML passes.
    fs::write(
        repo.join("sub.yml"),
        "settings:\n  SWIFT_VERSION: \"6.0\"\n",
    )
    .unwrap();
    let good = repo.join("project.yml");
    fs::write(
            &good,
            "name: Good\ninclude:\n  - sub.yml\ntargets:\n  App:\n    type: application\n    platform: iOS\n",
        )
        .unwrap();
    let audit = audit_xcodegen_for_untrusted_pr(&good, &repo).unwrap();
    assert!(audit.forbidden_features.is_empty());
    assert!(parse_xcodegen_file(&good, "Release", None).is_ok());

    // 2. FIFO at root project.yml fails immediately in both audit and parse.
    let fifo_yml = repo.join("fifo.yml");
    mkfifo(&fifo_yml);
    let (fy, rp) = (fifo_yml.clone(), repo.clone());
    let err_audit = hang_guard(
        Duration::from_secs(30),
        "audit_xcodegen_for_untrusted_pr on FIFO",
        move || audit_xcodegen_for_untrusted_pr(&fy, &rp).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        err_audit.contains("refusing non-regular project.yml"),
        "{err_audit}"
    );

    let fy2 = fifo_yml.clone();
    let err_parse = hang_guard(
        Duration::from_secs(30),
        "parse_xcodegen_file on FIFO",
        move || parse_xcodegen_file(&fy2, "Release", None).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        err_parse.contains("refusing non-regular project.yml"),
        "{err_parse}"
    );

    // 3. FIFO at `include:` target fails immediately in audit_xcodegen_for_untrusted_pr.
    let inc_fifo_yml = repo.join("inc_fifo.yml");
    fs::write(&inc_fifo_yml, "name: IncFifo\ninclude:\n  - fifo.yml\n").unwrap();
    let (ifp, rp2) = (inc_fifo_yml.clone(), repo.clone());
    let err_inc = hang_guard(
        Duration::from_secs(30),
        "audit_xcodegen_for_untrusted_pr on included FIFO",
        move || audit_xcodegen_for_untrusted_pr(&ifp, &rp2).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        err_inc.contains("refusing non-regular project.yml"),
        "{err_inc}"
    );

    // 4. FIFO at `configFiles` is surfaced by audit AND refused immediately by parse_xcodegen_file
    //    (not silently skipped by `is_file()`).
    let cfg_fifo = repo.join("cfg_fifo.xcconfig");
    mkfifo(&cfg_fifo);
    let with_cfg_fifo = repo.join("with_cfg_fifo.yml");
    fs::write(
            &with_cfg_fifo,
            "name: CfgFifo\nconfigFiles:\n  Release: cfg_fifo.xcconfig\ntargets:\n  App:\n    type: application\n    platform: iOS\n",
        )
        .unwrap();
    let (wcf, rp_cfg) = (with_cfg_fifo.clone(), repo.clone());
    let cfg_audit = hang_guard(
        Duration::from_secs(30),
        "audit_xcodegen_for_untrusted_pr on configFiles FIFO",
        move || audit_xcodegen_for_untrusted_pr(&wcf, &rp_cfg).unwrap(),
    );
    assert_eq!(cfg_audit.config_files, vec![cfg_fifo.clone()]);

    let wcf_parse = with_cfg_fifo.clone();
    let cfg_parse_err = hang_guard(
        Duration::from_secs(30),
        "parse_xcodegen_file on configFiles FIFO",
        move || parse_xcodegen_file(&wcf_parse, "Release", None).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        cfg_parse_err.contains("refusing non-regular .xcconfig"),
        "{cfg_parse_err}"
    );

    // Target-level `configFiles` pointing to a directory or symlink also fails closed in
    // `parse_xcodegen_file`, while a genuinely missing optional config file is skipped.
    let cfg_dir = repo.join("cfg_dir.xcconfig");
    fs::create_dir_all(&cfg_dir).unwrap();
    let with_tgt_dir_cfg = repo.join("with_tgt_dir_cfg.yml");
    fs::write(
            &with_tgt_dir_cfg,
            "name: TgtDirCfg\ntargets:\n  App:\n    type: application\n    platform: iOS\n    configFiles:\n      Release: cfg_dir.xcconfig\n",
        )
        .unwrap();
    let tgt_dir_err = format!(
        "{:#}",
        parse_xcodegen_file(&with_tgt_dir_cfg, "Release", None).unwrap_err()
    );
    assert!(
        tgt_dir_err.contains("refusing non-regular .xcconfig"),
        "{tgt_dir_err}"
    );

    let with_missing_cfg = repo.join("with_missing_cfg.yml");
    fs::write(
            &with_missing_cfg,
            "name: MissingCfg\nconfigFiles:\n  Release: DoesNotExist.xcconfig\ntargets:\n  App:\n    type: application\n    platform: iOS\n",
        )
        .unwrap();
    assert!(parse_xcodegen_file(&with_missing_cfg, "Release", None).is_ok());

    // 5. In-root leaf symlink at project.yml and at `include:` is refused — even when the
    //    leaf symlink targets an already-visited file!
    let sym_yml = repo.join("sym.yml");
    symlink(&good, &sym_yml).unwrap();
    let sym_err = format!(
        "{:#}",
        audit_xcodegen_for_untrusted_pr(&sym_yml, &repo).unwrap_err()
    );
    assert!(
        sym_err.contains("refusing symlinked project.yml"),
        "{sym_err}"
    );

    let inc_sym = repo.join("inc_sym.yml");
    fs::write(&inc_sym, "name: IncSym\ninclude:\n  - sym.yml\n").unwrap();
    let inc_sym_err = format!(
        "{:#}",
        audit_xcodegen_for_untrusted_pr(&inc_sym, &repo).unwrap_err()
    );
    assert!(
        inc_sym_err.contains("refusing symlinked project.yml"),
        "{inc_sym_err}"
    );

    let self_sym_root = repo.join("self_sym_root.yml");
    let self_sym_link = repo.join("self_sym_link.yml");
    fs::write(
        &self_sym_root,
        "name: SelfSym\ninclude:\n  - self_sym_link.yml\n",
    )
    .unwrap();
    symlink(&self_sym_root, &self_sym_link).unwrap();
    let self_sym_err = format!(
        "{:#}",
        audit_xcodegen_for_untrusted_pr(&self_sym_root, &repo).unwrap_err()
    );
    assert!(
        self_sym_err.contains("refusing symlinked project.yml"),
        "leaf symlink to already-visited file must still be refused: {self_sym_err}"
    );

    // 6. Pre-read deduplication handles repeated/cyclic includes cleanly, while exceeding
    //    `MAX_XCODEGEN_TOTAL_INCLUDES` fails closed immediately.
    let self_inc = repo.join("self_inc.yml");
    fs::write(
        &self_inc,
        "name: SelfInc\ninclude:\n  - self_inc.yml\n  - sub.yml\n  - sub.yml\n",
    )
    .unwrap();
    audit_xcodegen_for_untrusted_pr(&self_inc, &repo).unwrap();

    let mut flood = String::from("name: Flood\ninclude:\n");
    for _ in 0..=MAX_XCODEGEN_TOTAL_INCLUDES {
        flood.push_str("  - sub.yml\n");
    }
    let flood_yml = repo.join("flood.yml");
    fs::write(&flood_yml, flood).unwrap();
    let flood_err = format!(
        "{:#}",
        audit_xcodegen_for_untrusted_pr(&flood_yml, &repo).unwrap_err()
    );
    assert!(
        flood_err.contains("include count exceeded limit"),
        "{flood_err}"
    );

    // 7. Oversized (> MAX_PROJECT_YML_BYTES) sparse file is refused before reading.
    let big_yml = repo.join("big.yml");
    let f = fs::File::create(&big_yml).unwrap();
    f.set_len((MAX_PROJECT_YML_BYTES as u64) + 1).unwrap();
    let big_err = format!(
        "{:#}",
        audit_xcodegen_for_untrusted_pr(&big_yml, &repo).unwrap_err()
    );
    assert!(
        big_err.contains("refusing oversized project.yml"),
        "{big_err}"
    );

    // 8. FIFO at preBuildScripts `path:` fails immediately in parse_xcodegen_file.
    let script_fifo = repo.join("script_fifo.sh");
    mkfifo(&script_fifo);
    let script_yml = repo.join("script_fifo.yml");
    fs::write(
            &script_yml,
            "name: ScriptFifo\ntargets:\n  App:\n    type: application\n    platform: iOS\n    preBuildScripts:\n      - name: Run\n        path: script_fifo.sh\n",
        )
        .unwrap();
    let sy = script_yml.clone();
    let err_script = hang_guard(
        Duration::from_secs(30),
        "parse_xcodegen_file on script FIFO",
        move || parse_xcodegen_file(&sy, "Release", None).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        err_script.contains("refusing non-regular project.yml script"),
        "{err_script}"
    );

    // 9. Out-of-root regular file reached through a symlinked directory is refused.
    fs::write(outside.join("ext.yml"), "name: Ext\n").unwrap();
    symlink(&outside, repo.join("ext_dir")).unwrap();
    assert!(audit_xcodegen_for_untrusted_pr(&repo.join("ext_dir/ext.yml"), &repo).is_err());
}

#[test]
fn xcodegen_setting_presets_populate_rpath_and_framework_defaults_without_explicit_settings() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for rel in [
        "App/App.swift",
        "Kit/Kit.swift",
        "Ext/Ext.swift",
        "MacApp/MacApp.swift",
        "MacExt/MacExt.swift",
        "WatchExt/WatchExt.swift",
    ] {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "import Foundation\n").unwrap();
    }

    let yml = r#"
name: PresetDemo
options:
  bundleIdPrefix: io.xcloom.preset
targets:
  Kit:
    type: framework
    platform: iOS
    deploymentTarget: "16.0"
    sources: [Kit]
  Ext:
    type: app-extension
    platform: iOS
    deploymentTarget: "16.0"
    sources: [Ext]
    dependencies:
      - target: Kit
  App:
    type: application
    platform: iOS
    deploymentTarget: "16.0"
    sources: [App]
    dependencies:
      - target: Kit
      - target: Ext
  CustomRpathApp:
    type: application
    platform: iOS
    deploymentTarget: "16.0"
    sources: [App]
    settings:
      base:
        LD_RUNPATH_SEARCH_PATHS: ["@loader_path/Custom"]
  MacApp:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources: [MacApp]
  MacExt:
    type: app-extension
    platform: macOS
    deploymentTarget: "14.0"
    sources: [MacExt]
  WatchExt:
    type: watchkit2-extension
    platform: watchOS
    deploymentTarget: "9.0"
    sources: [WatchExt]
"#;
    let plan =
        parse_xcodegen_str(yml, root, &root.join("project.yml"), "Debug", Some("18.0")).unwrap();
    assert!(
        plan.unsupported_inputs.is_empty(),
        "unexpected unsupported inputs: {:?}",
        plan.unsupported_inputs
    );

    let find = |name: &str| plan.targets.iter().find(|t| t.name == name).unwrap();
    let app = find("App");
    let kit = find("Kit");
    let ext = find("Ext");
    let custom = find("CustomRpathApp");
    let mac_app = find("MacApp");
    let mac_ext = find("MacExt");
    let watch_ext = find("WatchExt");

    assert_eq!(
        app.build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/Frameworks")
    );
    assert_eq!(
        app.build_settings
            .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
            .map(String::as_str),
        Some("DEBUG")
    );
    assert_eq!(
        app.build_settings
            .get("GCC_PREPROCESSOR_DEFINITIONS")
            .map(String::as_str),
        Some("DEBUG=1")
    );
    assert_eq!(
        app.build_settings
            .get("ENABLE_TESTABILITY")
            .map(String::as_str),
        Some("YES")
    );
    assert_eq!(
        app.build_settings
            .get("TARGETED_DEVICE_FAMILY")
            .map(String::as_str),
        Some("1,2")
    );
    assert_eq!(
        app.build_settings
            .get("ASSETCATALOG_COMPILER_APPICON_NAME")
            .map(String::as_str),
        Some("AppIcon")
    );
    assert!(
        app.current_project_version.is_empty(),
        "application preset must not invent CURRENT_PROJECT_VERSION"
    );
    assert_eq!(kit.current_project_version, "1");
    assert_eq!(
        kit.build_settings.get("DEFINES_MODULE").map(String::as_str),
        Some("YES")
    );
    assert_eq!(
        kit.build_settings
            .get("DYLIB_INSTALL_NAME_BASE")
            .map(String::as_str),
        Some("@rpath")
    );
    assert_eq!(
        ext.build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/Frameworks @executable_path/../../Frameworks")
    );
    assert_eq!(
        custom
            .build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@loader_path/Custom")
    );
    assert_eq!(
        mac_app
            .build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/../Frameworks")
    );
    assert_eq!(
        mac_ext
            .build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/../Frameworks @executable_path/../../../../Frameworks")
    );
    assert_eq!(
        watch_ext
            .build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/Frameworks @executable_path/../../Frameworks")
    );

    // `options.settingPresets: none` disables product presets cleanly with zero spec-guard errors.
    let yml_none = r#"
name: PresetNone
options:
  settingPresets: none
targets:
  Kit:
    type: framework
    platform: iOS
    sources: [Kit]
  App:
    type: application
    platform: iOS
    sources: [App]
"#;
    let plan_none = parse_xcodegen_str(
        yml_none,
        root,
        &root.join("project.yml"),
        "Debug",
        Some("18.0"),
    )
    .unwrap();
    assert!(
        plan_none.unsupported_inputs.is_empty(),
        "settingPresets: none must be modeled cleanly: {:?}",
        plan_none.unsupported_inputs
    );
    let app_none = plan_none.targets.iter().find(|t| t.name == "App").unwrap();
    let kit_none = plan_none.targets.iter().find(|t| t.name == "Kit").unwrap();
    assert!(
        !app_none
            .build_settings
            .contains_key("LD_RUNPATH_SEARCH_PATHS"),
        "settingPresets: none must omit preset LD_RUNPATH_SEARCH_PATHS"
    );
    assert!(
        !app_none
            .build_settings
            .contains_key("SWIFT_ACTIVE_COMPILATION_CONDITIONS"),
        "settingPresets: none must omit project Debug preset DEBUG"
    );
    assert!(
        !app_none
            .build_settings
            .contains_key("TARGETED_DEVICE_FAMILY"),
        "settingPresets: none must omit TARGETED_DEVICE_FAMILY preset"
    );
    assert!(
        !app_none
            .build_settings
            .contains_key("ASSETCATALOG_COMPILER_APPICON_NAME"),
        "settingPresets: none must omit ASSETCATALOG_COMPILER_APPICON_NAME preset"
    );
    assert!(
        kit_none.current_project_version.is_empty(),
        "settingPresets: none must omit framework CURRENT_PROJECT_VERSION preset"
    );

    // `options.settingPresets: targets` applies target presets (rpath, family, AppIcon) while
    // omitting project Configs/debug.yml presets, and has zero spec-guard errors.
    let yml_targets = r#"
name: PresetTargets
options:
  settingPresets: targets
targets:
  App:
    type: application
    platform: iOS
    sources: [App]
  ExtKit:
    type: extensionkit-extension
    platform: iOS
    sources: [Ext]
"#;
    let plan_targets = parse_xcodegen_str(
        yml_targets,
        root,
        &root.join("project.yml"),
        "Debug",
        Some("18.0"),
    )
    .unwrap();
    assert!(
        plan_targets.unsupported_inputs.is_empty(),
        "settingPresets: targets must be accepted cleanly: {:?}",
        plan_targets.unsupported_inputs
    );
    let app_t = plan_targets
        .targets
        .iter()
        .find(|t| t.name == "App")
        .unwrap();
    assert_eq!(
        app_t
            .build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/Frameworks")
    );
    assert_eq!(
        app_t
            .build_settings
            .get("TARGETED_DEVICE_FAMILY")
            .map(String::as_str),
        Some("1,2")
    );
    assert_eq!(
        app_t
            .build_settings
            .get("ASSETCATALOG_COMPILER_APPICON_NAME")
            .map(String::as_str),
        Some("AppIcon")
    );
    assert!(
        !app_t
            .build_settings
            .contains_key("SWIFT_ACTIVE_COMPILATION_CONDITIONS"),
        "settingPresets: targets must NOT apply project Configs/debug.yml presets"
    );
    let extkit = plan_targets
        .targets
        .iter()
        .find(|t| t.name == "ExtKit")
        .unwrap();
    assert_eq!(
        extkit
            .build_settings
            .get("LD_RUNPATH_SEARCH_PATHS")
            .map(String::as_str),
        Some("@executable_path/Frameworks"),
        "extensionkit-extension has no Products/ preset in XcodeGen 2.46.0 (only Platforms/iOS.yml)"
    );

    // `options.settingPresets: project` applies Configs/debug.yml only, omitting target presets.
    let yml_project = r#"
name: PresetProject
options:
  settingPresets: project
targets:
  App:
    type: application
    platform: iOS
    sources: [App]
"#;
    let plan_proj = parse_xcodegen_str(
        yml_project,
        root,
        &root.join("project.yml"),
        "Debug",
        Some("18.0"),
    )
    .unwrap();
    assert!(plan_proj.unsupported_inputs.is_empty());
    let app_p = plan_proj.targets.iter().find(|t| t.name == "App").unwrap();
    assert_eq!(
        app_p
            .build_settings
            .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
            .map(String::as_str),
        Some("DEBUG")
    );
    assert!(!app_p.build_settings.contains_key("LD_RUNPATH_SEARCH_PATHS"));
    assert!(!app_p.build_settings.contains_key("TARGETED_DEVICE_FAMILY"));
    assert!(!app_p
        .build_settings
        .contains_key("ASSETCATALOG_COMPILER_APPICON_NAME"));

    // Invalid `options.settingPresets: product` must fail closed via spec_guard.
    let yml_bad = r#"
name: PresetBad
options:
  settingPresets: product
targets:
  App:
    type: application
    platform: iOS
    sources: [App]
"#;
    let plan_bad = parse_xcodegen_str(
        yml_bad,
        root,
        &root.join("project.yml"),
        "Debug",
        Some("18.0"),
    )
    .unwrap();
    assert!(
        plan_bad
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "xcodegen-spec" && u.item.contains("settingPresets")),
        "invalid settingPresets: product must fail closed: {:?}",
        plan_bad.unsupported_inputs
    );
}

#[test]
fn xcodegen_lproj_directory_confines_bundle_resources_including_node_modules() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("Repo");
    let outside = td.path().join("Outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "top-secret").unwrap();

    fs::create_dir_all(root.join("Res/en.lproj/Assets.xcassets/node_modules/pkg")).unwrap();
    fs::create_dir_all(root.join("Res/en.lproj/.build")).unwrap();
    fs::write(
        root.join("Res/en.lproj/Localizable.strings"),
        "\"a\" = \"b\";\n",
    )
    .unwrap();
    fs::write(
        root.join("Res/en.lproj/Assets.xcassets/node_modules/pkg/ok.txt"),
        "ok",
    )
    .unwrap();
    fs::write(root.join("Res/en.lproj/.build/ok.txt"), "ok").unwrap();

    let yml = "name: LprojConfine\ntargets:\n  App:\n    type: application\n    sources: [Res]\n";
    let ok = parse_xcodegen_str(yml, &root, &root.join("project.yml"), "Release", None);
    assert!(
        ok.is_ok(),
        "in-repo .lproj contents must pass confinement: {ok:?}"
    );

    #[cfg(unix)]
    {
        let xcassets_escape = root.join("Res/en.lproj/Assets.xcassets/node_modules/pkg/escape.txt");
        std::os::unix::fs::symlink(outside.join("secret.txt"), &xcassets_escape).unwrap();
        let err = parse_xcodegen_str(yml, &root, &root.join("project.yml"), "Release", None)
            .expect_err(
                "escaping symlink inside .lproj Assets.xcassets/node_modules must fail closed",
            );
        assert!(
            format!("{err:#}").contains("resolves outside source_root"),
            "expected confinement error for .lproj nested node_modules symlink, got: {err:#}"
        );
        fs::remove_file(&xcassets_escape).unwrap();

        let lproj_build_escape = root.join("Res/en.lproj/.build/escape.txt");
        std::os::unix::fs::symlink(outside.join("secret.txt"), &lproj_build_escape).unwrap();
        let err_build = parse_xcodegen_str(yml, &root, &root.join("project.yml"), "Release", None)
            .expect_err("escaping symlink inside .lproj/.build must fail closed");
        assert!(
            format!("{err_build:#}").contains("resolves outside source_root"),
            "expected confinement error for .lproj .build symlink, got: {err_build:#}"
        );
    }
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_xcodegen_parser_never_panics_on_arbitrary_bounded_yaml(
        body in "[a-zA-Z0-9_:\\n ./\"\\[\\]{}-]{0,512}"
    ) {
        let _ = parse_xcodegen_str(
            &body,
            Path::new("/tmp/nonexistent_xcgen_prop"),
            Path::new("/tmp/nonexistent_xcgen_prop/project.yml"),
            "Release",
            Some("26.0"),
        );
    }
}
