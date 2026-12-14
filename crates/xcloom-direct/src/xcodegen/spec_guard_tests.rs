use super::spec_guard::xcodegen_scheme_unsupported_inputs_from_str;
use super::*;
use crate::direct_macos::{preflight_direct_macos_eligibility, DirectAutoPreflight};
use crate::pbxproj_build::LinuxProjectKind;
use crate::xcscheme::SchemeUse;
use std::path::PathBuf;
use xcloom_core::config::ApplePlatform;

fn write_minimal_app(dir: &Path, yml: &str) -> PathBuf {
    fs::create_dir_all(dir.join("Sources")).unwrap();
    fs::write(
        dir.join("Sources/App.swift"),
        "@main struct DemoApp { static func main() {} }\n",
    )
    .unwrap();
    let yml_path = dir.join("project.yml");
    fs::write(&yml_path, yml).unwrap();
    yml_path
}

fn minimal_app_yml(extra_top: &str, extra_target: &str) -> String {
    format!(
        r#"name: Demo
options:
  bundleIdPrefix: com.example
{extra_top}targets:
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: Sources
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo
{extra_target}"#
    )
}

#[test]
fn include_directives_record_fail_closed_unsupported_input_and_preserve_clean_specs() {
    let td = tempfile::tempdir().unwrap();

    // Clean spec without include or unsupported schemes parses with zero `xcodegen-spec` issues.
    let clean_dir = td.path().join("clean");
    let clean_yml = write_minimal_app(&clean_dir, &minimal_app_yml("", ""));
    let plan = parse_xcodegen_file(&clean_yml, "Debug", Some("26.0")).unwrap();
    assert!(
        plan.unsupported_inputs.is_empty(),
        "expected clean project.yml to have no unsupported inputs: {:?}",
        plan.unsupported_inputs
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &clean_dir,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );

    // Include-only project.yml (zero inline targets) reports `[xcodegen-spec]` before the
    // "declares zero targets" check.
    let inc_only_dir = td.path().join("inc_only");
    fs::create_dir_all(&inc_only_dir).unwrap();
    let inc_only_yml = inc_only_dir.join("project.yml");
    fs::write(&inc_only_yml, "name: IncOnly\ninclude:\n  - base.yml\n").unwrap();
    let err = parse_xcodegen_file(&inc_only_yml, "Debug", Some("26.0")).unwrap_err();
    assert!(
        format!("{err:#}").contains("[xcodegen-spec]") && format!("{err:#}").contains("include"),
        "include-only project.yml must emit [xcodegen-spec], got: {err:#}"
    );
    let pf_inc_only = preflight_direct_macos_eligibility(
        &inc_only_dir,
        None,
        "IncOnly",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(
        matches!(
            pf_inc_only,
            DirectAutoPreflight::Fallback { ref reason }
                if reason.starts_with("unsupported direct-engine build rule [xcodegen-spec]:")
                    && reason.contains("include")
        ),
        "include-only preflight must fail closed with [xcodegen-spec], got {pf_inc_only:?}"
    );

    // Bare string, list, and `{path, relativePaths: false}` object `include:` all record
    // fail-closed `xcodegen-spec` unsupported inputs.
    for (label, inc_yaml) in [
        ("string", "include: base.yml\n"),
        ("list", "include:\n  - base.yml\n  - extra.yml\n"),
        (
            "object",
            "include:\n  - path: base.yml\n    relativePaths: false\n",
        ),
    ] {
        let d = td.path().join(format!("inc_{label}"));
        let yml = write_minimal_app(&d, &minimal_app_yml(inc_yaml, ""));
        let plan = parse_xcodegen_file(&yml, "Debug", Some("26.0")).unwrap();
        assert!(
            plan.unsupported_inputs
                .iter()
                .any(|u| u.category == "xcodegen-spec" && u.item.contains("include")),
            "{label}: expected xcodegen-spec include unsupported input, got {:?}",
            plan.unsupported_inputs
        );
        let pf = preflight_direct_macos_eligibility(
            &d,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        assert!(
            matches!(
                pf,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.contains("xcodegen-spec") && reason.contains("include")
            ),
            "{label}: expected preflight Fallback for include, got {pf:?}"
        );
    }

    // `audit_xcodegen_untrusted_project` must fail closed on a mapping `include:` entry missing a
    // non-empty string `path`.
    let bad_dir = td.path().join("bad_inc_obj");
    let bad_yml = write_minimal_app(
        &bad_dir,
        &minimal_app_yml("include:\n  - relativePaths: false\n", ""),
    );
    let err = audit_xcodegen_for_untrusted_pr(&bad_yml, &bad_dir).unwrap_err();
    assert!(
        format!("{err:#}").contains("path"),
        "expected audit error on mapping include without string path, got: {err:#}"
    );
}

#[test]
fn checked_in_xcodegen_fixtures_and_standard_schemes_stay_eligible_for_build() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // All three checked-in XcodeGen fixtures (`kitchen`, `hosted-test-parity`, `bench-showcase`)
    // must remain Eligible for Build under Direct Engine preflight.
    for (rel_dir, scheme) in [
        ("tests/differential/fixtures/engine/kitchen", "Kitchen"),
        ("tests/fixtures/hosted-test-parity", "HostedParityApp"),
        ("tests/fixtures/bench-showcase", "BenchShowcase"),
    ] {
        let dir = repo_root.join(rel_dir);
        let pf = preflight_direct_macos_eligibility(
            &dir,
            None,
            scheme,
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        if !cfg!(target_os = "macos") && scheme == "Kitchen" {
            // `kitchen` includes a Core Data `.xcdatamodeld` whose `momc` compiler exists only in
            // macOS Xcode `DEVELOPER_DIR`, so non-macOS hosts must fail closed on `momc`.
            assert!(
                matches!(
                    pf,
                    DirectAutoPreflight::Fallback { ref reason } if reason.contains("momc")
                ),
                "non-macOS host must fall back honestly on Kitchen's .xcdatamodeld (momc), got {pf:?}"
            );
            continue;
        }
        if !cfg!(target_os = "macos") && scheme == "BenchShowcase" {
            // `bench-showcase` imports AppIntents whose `appintentsmetadataprocessor` tool exists
            // only in macOS Xcode `DEVELOPER_DIR`, so non-macOS hosts must fail closed.
            assert!(
                matches!(
                    pf,
                    DirectAutoPreflight::Fallback { ref reason }
                        if reason.contains("appintentsmetadataprocessor")
                ),
                "non-macOS host must fall back honestly on BenchShowcase's AppIntents (appintentsmetadataprocessor), got {pf:?}"
            );
            continue;
        }
        assert_eq!(
            pf,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeGen,
            },
            "checked-in fixture {rel_dir} (scheme '{scheme}') must stay Eligible for Build"
        );
    }

    let td = tempfile::tempdir().unwrap();

    // Scheme name differing from target name (`Demo-Staging` -> `Demo`), plus `run.environmentVariables`,
    // `management:`, `test.targets`, `archive.config`, and an unrelated sibling scheme with
    // unsupported test/sanitizer flags must all stay Eligible for `Build`.
    let d = td.path().join("staging_and_siblings");
    let yml = minimal_app_yml(
        r#"schemes:
  Demo-Staging:
    management:
      shared: true
      orderHint: 0
    build:
      parallelizeBuild: true
      buildImplicitDependencies: true
      targets:
        Demo: all
    run:
      config: Debug
      environmentVariables:
        - variable: LOG_LEVEL
          value: debug
    test:
      config: Debug
      gatherCoverageData: true
      targets:
        - DemoTests
    archive:
      config: Release
      postActions:
        - script: echo post-archive
  Demo-BrokenSibling:
    build:
      preActions:
        - script: echo sibling-only
    run:
      enableAddressSanitizer: true
"#,
        "",
    );
    write_minimal_app(&d, &yml);
    assert_eq!(
        preflight_direct_macos_eligibility(
            &d,
            None,
            "Demo-Staging",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );

    // Target shorthand `targets.<name>.scheme` with `management:`, `buildImplicitDependencies: true`,
    // and benign `testTargets:` stays Eligible for `Build` (and `Test`).
    let sh_dir = td.path().join("target_shorthand_benign");
    let sh_yml = r#"name: ShortApp
targets:
  ShortApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.shortapp
    scheme:
      management:
        shared: true
      buildImplicitDependencies: true
      testTargets:
        - ShortAppTests
        - name: ShortAppTests
          parallelizable: true
  ShortAppTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Tests]
    dependencies:
      - target: ShortApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.shortapp.tests
        TEST_HOST: "$(BUILT_PRODUCTS_DIR)/ShortApp.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/ShortApp"
        BUNDLE_LOADER: "$(TEST_HOST)"
"#;
    fs::create_dir_all(sh_dir.join("Sources")).unwrap();
    fs::create_dir_all(sh_dir.join("Tests")).unwrap();
    fs::write(
        sh_dir.join("Sources/App.swift"),
        "@main struct S { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        sh_dir.join("Tests/T.swift"),
        "import XCTest\nfinal class T: XCTestCase {}\n",
    )
    .unwrap();
    fs::write(sh_dir.join("project.yml"), sh_yml).unwrap();
    assert_eq!(
        preflight_direct_macos_eligibility(
            &sh_dir,
            None,
            "ShortApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );
    let test_issues = xcodegen_scheme_unsupported_inputs_from_str(
        sh_yml,
        "ShortApp",
        &["ShortApp", "ShortAppTests"],
        SchemeUse::Test,
    );
    assert!(
        test_issues.is_empty(),
        "benign target shorthand scheme must pass SchemeUse::Test, got {test_issues:?}"
    );
}

#[test]
fn schemes_guard_fails_closed_for_active_scheme_and_use_on_sanitizers_coverage_actions_and_templates(
) {
    let td = tempfile::tempdir().unwrap();

    // 1. Active scheme `Build` fail-closed cases (build pre/postActions, buildImplicitDependencies: false,
    //    run sanitizers, extra target outside active graph).
    for (label, extra_top, expected_cat, expected_needle) in [
        (
            "build_pre_actions",
            "schemes:\n  Demo:\n    build:\n      preActions:\n        - script: echo hi\n",
            "scheme-action",
            "build.preActions",
        ),
        (
            "build_implicit_deps_false",
            "schemes:\n  Demo:\n    build:\n      buildImplicitDependencies: false\n",
            "scheme-build-setting",
            "buildImplicitDependencies",
        ),
        (
            "run_asan",
            "schemes:\n  Demo:\n    run:\n      enableAddressSanitizer: true\n",
            "scheme-build-setting",
            "enableAddressSanitizer",
        ),
        (
            "run_tsan",
            "schemes:\n  Demo:\n    run:\n      enableThreadSanitizer: true\n",
            "scheme-build-setting",
            "enableThreadSanitizer",
        ),
        (
            "run_ubsan",
            "schemes:\n  Demo:\n    run:\n      enableUndefinedBehaviorSanitizer: true\n",
            "scheme-build-setting",
            "enableUndefinedBehaviorSanitizer",
        ),
        (
            "build_extra_unrelated_target",
            "schemes:\n  Demo:\n    build:\n      targets:\n        Demo: all\n        Extra: all\n",
            "xcodegen-spec",
            "Extra",
        ),
    ] {
        let extra_tgt = if label == "build_extra_unrelated_target" {
            "  Extra:\n    type: framework\n    platform: iOS\n    sources: [Sources]\n"
        } else {
            ""
        };
        let yml = minimal_app_yml(extra_top, extra_tgt);
        let issues = xcodegen_scheme_unsupported_inputs_from_str(
            &yml,
            "Demo",
            &["Demo"],
            SchemeUse::Build,
        );
        assert!(
            issues
                .iter()
                .any(|u| u.category == expected_cat && u.item.contains(expected_needle)),
            "{label}: expected ({expected_cat}, *{expected_needle}*) in {issues:?}"
        );
    }

    // 2. Active scheme `Test` fail-closed cases (coverage, sanitizers, preActions, testPlans,
    //    test.environmentVariables, skippedTests, randomExecutionOrder).
    for (label, extra_top, extra_tgt, expected_cat, expected_needle) in [
        (
            "test_coverage",
            "schemes:\n  Demo:\n    test:\n      gatherCoverageData: true\n",
            "",
            "test-option",
            "gatherCoverageData",
        ),
        (
            "test_asan",
            "schemes:\n  Demo:\n    test:\n      enableAddressSanitizer: true\n",
            "",
            "scheme-build-setting",
            "enableAddressSanitizer",
        ),
        (
            "test_main_thread_checker",
            "schemes:\n  Demo:\n    test:\n      enableMainThreadChecker: true\n",
            "",
            "test-option",
            "enableMainThreadChecker",
        ),
        (
            "test_pre_actions",
            "schemes:\n  Demo:\n    test:\n      preActions:\n        - script: echo pre\n",
            "",
            "scheme-action",
            "test.preActions",
        ),
        (
            "test_plans",
            "schemes:\n  Demo:\n    test:\n      testPlans:\n        - path: Demo.xctestplan\n",
            "",
            "test-plan",
            "testPlans",
        ),
        (
            "test_env",
            "schemes:\n  Demo:\n    test:\n      environmentVariables:\n        - variable: FOO\n          value: bar\n",
            "",
            "test-environment",
            "environmentVariables",
        ),
        (
            "test_skipped_tests",
            "schemes:\n  Demo:\n    test:\n      targets:\n        - name: DemoTests\n          skippedTests:\n            - SlowTests/testSlow\n",
            "",
            "test-selection",
            "skippedTests",
        ),
        (
            "target_shorthand_coverage",
            "",
            "    scheme:\n      gatherCoverageData: true\n",
            "test-option",
            "gatherCoverageData",
        ),
    ] {
        let yml = minimal_app_yml(extra_top, extra_tgt);
        // Must NOT trigger during Build (except test/shorthand flags that don't affect build).
        let build_issues =
            xcodegen_scheme_unsupported_inputs_from_str(&yml, "Demo", &["Demo"], SchemeUse::Build);
        assert!(
            build_issues.is_empty(),
            "{label}: test-only setting must not fail SchemeUse::Build: {build_issues:?}"
        );
        // MUST trigger during Test!
        let test_issues =
            xcodegen_scheme_unsupported_inputs_from_str(&yml, "Demo", &["Demo"], SchemeUse::Test);
        assert!(
            test_issues
                .iter()
                .any(|u| u.category == expected_cat && u.item.contains(expected_needle)),
            "{label}: expected ({expected_cat}, *{expected_needle}*) in SchemeUse::Test, got {test_issues:?}"
        );
    }

    // 3. `Archive` postActions fails closed ONLY in SchemeUse::Archive (not SchemeUse::Build).
    let arch_yml = minimal_app_yml(
        "schemes:\n  Demo:\n    archive:\n      postActions:\n        - script: echo post\n",
        "",
    );
    assert!(xcodegen_scheme_unsupported_inputs_from_str(
        &arch_yml,
        "Demo",
        &["Demo"],
        SchemeUse::Build
    )
    .is_empty());
    let arch_issues = xcodegen_scheme_unsupported_inputs_from_str(
        &arch_yml,
        "Demo",
        &["Demo"],
        SchemeUse::Archive,
    );
    assert!(
        arch_issues
            .iter()
            .any(|u| u.category == "scheme-action" && u.item.contains("archive.postActions")),
        "expected archive.postActions to fail SchemeUse::Archive, got {arch_issues:?}"
    );

    // 4. Project-wide templates and preGenCommand fail closed at parse/preflight time.
    for (label, extra_top) in [
        ("pre_gen_cmd", "  preGenCommand: echo gen\n"),
        (
            "target_templates",
            "targetTemplates:\n  Base:\n    type: framework\n",
        ),
        (
            "scheme_templates",
            "schemeTemplates:\n  Base:\n    build: {}\n",
        ),
    ] {
        let d = td.path().join(label);
        let yml_src = if label == "pre_gen_cmd" {
            format!(
                "name: Demo\noptions:\n{extra_top}targets:\n  Demo:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources: [Sources]\n"
            )
        } else {
            minimal_app_yml(extra_top, "")
        };
        let yml = write_minimal_app(&d, &yml_src);
        let plan = parse_xcodegen_file(&yml, "Debug", Some("26.0")).unwrap();
        assert!(
            plan.unsupported_inputs
                .iter()
                .any(|u| u.category == "xcodegen-spec"),
            "{label}: expected project-wide xcodegen-spec issue, got {:?}",
            plan.unsupported_inputs
        );
    }
}

#[test]
fn test_scheme_inherits_run_env_and_args_and_empty_scheme_name_checks_host_app_shorthand() {
    // 1. `run.environmentVariables` and `run.commandLineArguments` are allowed in `Build`,
    //    but fail closed with `[test-environment]` in `Test` when `test:` omits its own env/args
    //    (XcodeGen sets `shouldUseLaunchSchemeArgsEnv = "YES"`).
    for (label, run_block, expected_needle) in [
        (
            "run_env_map",
            "      environmentVariables:\n        API_ENV: staging\n",
            "run.environmentVariables",
        ),
        (
            "run_env_enabled_list",
            "      environmentVariables:\n        - variable: API_ENV\n          value: staging\n          isEnabled: true\n",
            "run.environmentVariables",
        ),
        (
            "run_cli_args_enabled",
            "      commandLineArguments:\n        \"-ui_testing\": true\n",
            "run.commandLineArguments",
        ),
    ] {
        let yml = minimal_app_yml(
            &format!(
                "schemes:\n  Demo:\n    build:\n      targets:\n        Demo: all\n        DemoTests: [test]\n    run:\n{run_block}    test:\n      targets: [DemoTests]\n"
            ),
            "  DemoTests:\n    type: bundle.unit-test\n    platform: iOS\n    sources: [Sources]\n    dependencies:\n      - target: Demo\n",
        );
        assert!(
            xcodegen_scheme_unsupported_inputs_from_str(
                &yml,
                "Demo",
                &["Demo"],
                SchemeUse::Build,
            )
            .is_empty(),
            "{label}: Build must ignore run env/args"
        );
        let test_issues = xcodegen_scheme_unsupported_inputs_from_str(
            &yml,
            "Demo",
            &["Demo", "DemoTests"],
            SchemeUse::Test,
        );
        assert!(
            test_issues
                .iter()
                .any(|u| u.category == "test-environment" && u.item.contains(expected_needle)),
            "{label}: expected Test [test-environment] mentioning {expected_needle}, got {test_issues:?}"
        );
    }

    // 2. Disabled run env/args (`isEnabled: false` / `false`) stay clean in `Test`.
    let disabled_yml = minimal_app_yml(
        "schemes:\n  Demo:\n    build:\n      targets:\n        Demo: all\n        DemoTests: [test]\n    run:\n      environmentVariables:\n        - variable: FOO\n          value: bar\n          isEnabled: false\n      commandLineArguments:\n        \"-flag\": false\n    test:\n      targets: [DemoTests]\n",
        "  DemoTests:\n    type: bundle.unit-test\n    platform: iOS\n    sources: [Sources]\n    dependencies:\n      - target: Demo\n",
    );
    assert!(
        xcodegen_scheme_unsupported_inputs_from_str(
            &disabled_yml,
            "Demo",
            &["Demo", "DemoTests"],
            SchemeUse::Test,
        )
        .is_empty(),
        "disabled run env/args must not fail Test"
    );

    // 3. When `test:` defines its own non-empty `environmentVariables`, `[test-environment]`
    //    reports `test.environmentVariables` (XcodeGen sets `shouldUseLaunchSchemeArgsEnv = "NO"`).
    let override_yml = minimal_app_yml(
        "schemes:\n  Demo:\n    build:\n      targets:\n        Demo: all\n        DemoTests: [test]\n    run:\n      environmentVariables:\n        RUN_VAR: '1'\n    test:\n      targets: [DemoTests]\n      environmentVariables:\n        TEST_VAR: '2'\n",
        "  DemoTests:\n    type: bundle.unit-test\n    platform: iOS\n    sources: [Sources]\n    dependencies:\n      - target: Demo\n",
    );
    let override_issues = xcodegen_scheme_unsupported_inputs_from_str(
        &override_yml,
        "Demo",
        &["Demo", "DemoTests"],
        SchemeUse::Test,
    );
    assert!(
        override_issues
            .iter()
            .any(|u| u.category == "test-environment" && u.item.contains("test.environmentVariables"))
            && !override_issues
                .iter()
                .any(|u| u.item.contains("run.environmentVariables")),
        "explicit test.environmentVariables should report test.* without duplicate run.*, got {override_issues:?}"
    );

    // 4. Direct call with empty `scheme_name == ""` in `SchemeUse::Test` where
    //    `active_targets.last()` is `DemoTests` must still inspect host app `targets.Demo.scheme`.
    let host_shorthand_yml = r#"name: Demo
targets:
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    scheme:
      testTargets:
        - DemoTests
      gatherCoverageData: true
  DemoTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - target: Demo
"#;
    let shorthand_issues = xcodegen_scheme_unsupported_inputs_from_str(
        host_shorthand_yml,
        "",
        &["Demo", "DemoTests"],
        SchemeUse::Test,
    );
    assert!(
        shorthand_issues
            .iter()
            .any(|u| u.category == "test-option" && u.item.contains("gatherCoverageData")),
        "empty scheme_name in SchemeUse::Test must check host app targets.Demo.scheme, got {shorthand_issues:?}"
    );

    // Unrelated non-application dependency target's own `targets.CoreLib.scheme` must NOT be
    // pulled in by the empty `scheme_name` Test fallback when host app `Demo` has no scheme issue.
    let unrelated_lib_scheme_yml = r#"name: Demo
targets:
  CoreLib:
    type: framework
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    scheme:
      gatherCoverageData: true
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - target: CoreLib
  DemoTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - target: Demo
"#;
    assert!(
        xcodegen_scheme_unsupported_inputs_from_str(
            unrelated_lib_scheme_yml,
            "",
            &["CoreLib", "Demo", "DemoTests"],
            SchemeUse::Test,
        )
        .is_empty(),
        "empty scheme_name in SchemeUse::Test must not inspect unrelated library target scheme"
    );
}

#[test]
fn xcodegen_unknown_and_unmodeled_target_keys_fail_closed_scoped_to_active_targets() {
    use crate::pbxproj_build::collect_plan_unsupported_inputs;

    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("App")).unwrap();
    fs::create_dir_all(td.path().join("Unused")).unwrap();
    fs::write(
        td.path().join("App/App.swift"),
        "@main struct Demo { static func main() {} }\n",
    )
    .unwrap();
    fs::write(td.path().join("Unused/Unused.swift"), "struct Unused {}\n").unwrap();

    // 1. Unknown key (`futureXcodeGenFeature: true`) on an unrelated target outside the active
    //    scheme is ignored, while benign `attributes` and default-off boolean keys stay clean.
    let yml_unrelated = r#"name: Demo
targets:
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    attributes:
      ProvisioningStyle: Manual
    transitivelyLinkDependencies: false
    directlyEmbedCarthageDependencies: false
    onlyCopyFilesOnInstall: false
    putResourcesBeforeSources: false
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo
  UnusedSibling:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Unused]
    futureXcodeGenFeature: true
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.unused
"#;
    let yml_path = td.path().join("project.yml");
    let plan_unrel =
        parse_xcodegen_str(yml_unrelated, td.path(), &yml_path, "Debug", Some("17.0")).unwrap();
    let demo_tgt = plan_unrel
        .targets
        .iter()
        .find(|t| t.name == "Demo")
        .unwrap();
    let demo_order = plan_unrel.topological_build_order(&demo_tgt.id).unwrap();
    let demo_issues = collect_plan_unsupported_inputs(&plan_unrel, demo_tgt, &demo_order);
    assert!(
        demo_issues.is_empty(),
        "unknown key on unrelated sibling target must not block active target Demo: {demo_issues:?}"
    );
    // Selecting `UnusedSibling` directly MUST fail closed on `futureXcodeGenFeature`.
    let unused_tgt = plan_unrel
        .targets
        .iter()
        .find(|t| t.name == "UnusedSibling")
        .unwrap();
    let unused_order = plan_unrel.topological_build_order(&unused_tgt.id).unwrap();
    let unused_issues = collect_plan_unsupported_inputs(&plan_unrel, unused_tgt, &unused_order);
    assert!(
        unused_issues.iter().any(|u| u.category == "xcodegen-spec"
            && u.target.as_deref() == Some("UnusedSibling")
            && u.item.contains("futureXcodeGenFeature")),
        "unknown target key on active target must fail closed: {unused_issues:?}"
    );

    // 2. Active target with unknown key or build-changing unmodeled key fails closed across all
    //    unmodeled keys (`futureXcodeGenFeature`, `supportedDestinations`, `legacy`,
    //    `templateAttributes`, `transitivelyLinkDependencies: true`, `onlyCopyFilesOnInstall: true`,
    //    `requiresObjCLinking: false`, `directlyEmbedCarthageDependencies: true`).
    for (yaml_snippet, expected_key) in [
        ("    futureXcodeGenFeature: true", "futureXcodeGenFeature"),
        ("    futureXcodeGenFeature: false", "futureXcodeGenFeature"),
        (
            "    supportedDestinations: [iOS, macOS]",
            "supportedDestinations",
        ),
        ("    legacy:\n      toolPath: /usr/bin/make", "legacy"),
        (
            "    templateAttributes:\n      moduleName: Foo",
            "templateAttributes",
        ),
        (
            "    transitivelyLinkDependencies: true",
            "transitivelyLinkDependencies",
        ),
        ("    onlyCopyFilesOnInstall: true", "onlyCopyFilesOnInstall"),
        (
            "    directlyEmbedCarthageDependencies: true",
            "directlyEmbedCarthageDependencies",
        ),
        ("    requiresObjCLinking: false", "requiresObjCLinking"),
        (
            "    putResourcesBeforeSources: true",
            "putResourcesBeforeSources",
        ),
        ("    attributes: \"bad\"", "attributes"),
        ("    attributes:\n      - ProvisioningStyle", "attributes"),
        (
            "    prebuildScripts:\n      - script: echo pwn",
            "prebuildScripts",
        ),
        (
            "    postbuildScripts:\n      - script: echo pwn",
            "postbuildScripts",
        ),
    ] {
        let yml = format!(
            r#"name: Demo
targets:
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
{yaml_snippet}
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo
"#
        );
        let plan = parse_xcodegen_str(&yml, td.path(), &yml_path, "Debug", Some("17.0")).unwrap();
        let app = plan.targets.iter().find(|t| t.name == "Demo").unwrap();
        let order = plan.topological_build_order(&app.id).unwrap();
        let issues = collect_plan_unsupported_inputs(&plan, app, &order);
        assert!(
            issues.iter().any(|u| u.category == "xcodegen-spec"
                && u.target.as_deref() == Some("Demo")
                && u.item.contains(expected_key)),
            "expected `{expected_key}` to fail closed on active target Demo, got {issues:?}"
        );
    }
}

#[test]
fn xcodegen_untrusted_audit_catches_deprecated_script_aliases_and_legacy_targets() {
    use super::audit_xcodegen_for_untrusted_pr;

    let td = tempfile::tempdir().unwrap();
    let yml_path = td.path().join("project.yml");
    for (section, field, snippet) in [
        (
            "targets",
            "prebuildScripts",
            "targets:\n  Demo:\n    type: application\n    platform: iOS\n    prebuildScripts:\n      - script: id\n",
        ),
        (
            "targets",
            "postbuildScripts",
            "targets:\n  Demo:\n    type: application\n    platform: iOS\n    postbuildScripts:\n      - script: id\n",
        ),
        (
            "targets",
            "legacy",
            "targets:\n  Demo:\n    type: application\n    platform: iOS\n    legacy:\n      toolPath: /bin/sh\n      arguments: -c id\n",
        ),
        (
            "targetTemplates",
            "prebuildScripts",
            "targetTemplates:\n  Base:\n    prebuildScripts:\n      - script: id\ntargets:\n  Demo:\n    type: application\n    platform: iOS\n",
        ),
        (
            "aggregateTargets",
            "buildScripts",
            "aggregateTargets:\n  All:\n    buildScripts:\n      - script: id\ntargets:\n  Demo:\n    type: application\n    platform: iOS\n",
        ),
    ] {
        fs::write(&yml_path, format!("name: Demo\n{snippet}")).unwrap();
        let audit = audit_xcodegen_for_untrusted_pr(&yml_path, td.path()).unwrap();
        let expected_suffix = format!(".{field}");
        assert!(
            audit
                .forbidden_features
                .iter()
                .any(|f| f.starts_with(section) && f.ends_with(&expected_suffix)),
            "{section}.{field} must be rejected by zero-trust audit, got {:?}",
            audit.forbidden_features
        );
    }
}

#[test]
fn xcodegen_options_and_dependency_extra_keys_fail_closed_with_allowlisted_ide_options() {
    use crate::pbxproj_build::collect_plan_unsupported_inputs;

    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("App")).unwrap();
    fs::create_dir_all(td.path().join("Lib")).unwrap();
    fs::write(
        td.path().join("App/App.swift"),
        "@main struct Demo { static func main() {} }\n",
    )
    .unwrap();
    fs::write(td.path().join("Lib/Lib.swift"), "public struct Lib {}\n").unwrap();
    let yml_path = td.path().join("project.yml");

    // 1. Allowlisted IDE layout options + benign dependency defaults produce zero issues.
    let yml_clean = r#"name: Demo
options:
  bundleIdPrefix: com.example
  deploymentTarget:
    iOS: "17.0"
  createIntermediateGroups: true
  groupSortPosition: bottom
  usesTabs: false
  useTabs: false
  indentWidth: 4
  tabWidth: 4
  xcodeVersion: 26.0
  minimumXcodeGenVersion: "2.38.0"
  generateEmptyDirectories: false
  developmentLanguage: en
  useBaseInternationalization: true
  transitivelyLinkDependencies: false
  findCarthageFrameworks: false
targets:
  Lib:
    type: framework
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Lib]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.lib
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    dependencies:
      - target: Lib
        removeHeaders: false
        weak: false
        implicit: false
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo
  UnusedSibling:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    dependencies:
      - target: Lib
        embed: false
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.unused
"#;
    let plan_clean =
        parse_xcodegen_str(yml_clean, td.path(), &yml_path, "Debug", Some("17.0")).unwrap();
    let demo = plan_clean
        .targets
        .iter()
        .find(|t| t.name == "Demo")
        .unwrap();
    let order = plan_clean.topological_build_order(&demo.id).unwrap();
    let issues = collect_plan_unsupported_inputs(&plan_clean, demo, &order);
    assert!(
        issues.is_empty(),
        "allowlisted IDE options, default-off dependency flags, and unrelated sibling dep keys must stay clean: {issues:?}"
    );
    // Selecting `UnusedSibling` must fail closed on `embed: false`.
    let unused = plan_clean
        .targets
        .iter()
        .find(|t| t.name == "UnusedSibling")
        .unwrap();
    let unused_order = plan_clean.topological_build_order(&unused.id).unwrap();
    let unused_issues = collect_plan_unsupported_inputs(&plan_clean, unused, &unused_order);
    assert!(
        unused_issues.iter().any(|u| u.category == "xcodegen-spec"
            && u.target.as_deref() == Some("UnusedSibling")
            && u.item.contains("embed")),
        "active UnusedSibling must fail closed on unmodeled dependency `embed`, got {unused_issues:?}"
    );

    // 2. Unmodeled or build-changing `options:` keys fail closed project-wide.
    for (opt_line, expected_key) in [
        (
            "  transitivelyLinkDependencies: true",
            "transitivelyLinkDependencies",
        ),
        ("  findCarthageFrameworks: true", "findCarthageFrameworks"),
        ("  findCarthageFrameworks: null", "findCarthageFrameworks"),
        ("  carthageBuildPath: Carthage/Build", "carthageBuildPath"),
        ("  settingPresets: bogus", "settingPresets"),
        ("  settingPresets: product", "settingPresets"),
        ("  settingPresets: true", "settingPresets"),
        ("  developmentLanguage: fr", "developmentLanguage"),
        (
            "  useBaseInternationalization: false",
            "useBaseInternationalization",
        ),
        (
            "  createIntermediateGroups: bogus",
            "createIntermediateGroups",
        ),
        ("  useTabs: bogus", "useTabs"),
        ("  xcodeVersion: true", "xcodeVersion"),
        ("  xcodeVersion: -1", "xcodeVersion"),
        ("  xcodeVersion: 0", "xcodeVersion"),
        ("  xcodeVersion: 0.0", "xcodeVersion"),
        ("  xcodeVersion: \"\"", "xcodeVersion"),
        (
            "  minimumXcodeGenVersion: \"99.0.0\"",
            "minimumXcodeGenVersion",
        ),
        (
            "  minimumXcodeGenVersion: \"2.46.1\"",
            "minimumXcodeGenVersion",
        ),
        (
            "  minimumXcodeGenVersion: \"notaversion\"",
            "minimumXcodeGenVersion",
        ),
        (
            "  minimumXcodeGenVersion: \"2.0.0.1\"",
            "minimumXcodeGenVersion",
        ),
        ("  minimumXcodeGenVersion: -1", "minimumXcodeGenVersion"),
        ("  minimumXcodeGenVersion: true", "minimumXcodeGenVersion"),
        (
            "  fileTypes:\n    custom:\n      buildPhase: resources",
            "fileTypes",
        ),
        ("  postGenCommand: echo hi", "postGenCommand"),
        ("  preGenCommand: echo hi", "preGenCommand"),
        ("  futureOption: true", "futureOption"),
    ] {
        let yml = format!(
            r#"name: Demo
options:
  bundleIdPrefix: com.example
{opt_line}
targets:
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo
"#
        );
        let plan = parse_xcodegen_str(&yml, td.path(), &yml_path, "Debug", Some("17.0")).unwrap();
        let app = plan.targets.iter().find(|t| t.name == "Demo").unwrap();
        let order = plan.topological_build_order(&app.id).unwrap();
        let issues = collect_plan_unsupported_inputs(&plan, app, &order);
        assert!(
            issues
                .iter()
                .any(|u| u.category == "xcodegen-spec" && u.item.contains(expected_key)),
            "expected options.{expected_key} to fail closed, got {issues:?}"
        );
    }

    // 3. Unmodeled or build-changing target dependency keys fail closed target-scoped.
    for (dep_block, expected_key) in [
        ("      - carthage: Alamofire", "carthage"),
        ("      - target: Lib\n        weak: true", "weak"),
        ("      - target: Lib\n        embed: false", "embed"),
        ("      - target: Lib\n        codeSign: false", "codeSign"),
        ("      - target: Lib\n        link: false", "link"),
        ("      - target: Lib\n        implicit: true", "implicit"),
        (
            "      - target: Lib\n        copy:\n          destination: resources",
            "copy",
        ),
        (
            "      - target: Lib\n        platformFilter: iOS",
            "platformFilter",
        ),
        (
            "      - target: Lib\n        futureDepKey: true",
            "futureDepKey",
        ),
    ] {
        let yml = format!(
            r#"name: Demo
targets:
  Lib:
    type: framework
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Lib]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.lib
  Demo:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    dependencies:
{dep_block}
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo
"#
        );
        let plan = parse_xcodegen_str(&yml, td.path(), &yml_path, "Debug", Some("17.0")).unwrap();
        let app = plan.targets.iter().find(|t| t.name == "Demo").unwrap();
        let order = plan.topological_build_order(&app.id).unwrap();
        let issues = collect_plan_unsupported_inputs(&plan, app, &order);
        assert!(
            issues.iter().any(|u| u.category == "xcodegen-spec"
                && u.target.as_deref() == Some("Demo")
                && u.item.contains(expected_key)),
            "expected dependency `{expected_key}` to fail closed on Demo, got {issues:?}"
        );
    }
}

#[test]
fn minimum_xcodegen_version_guard_uses_injected_installed_version_ceiling() {
    let val_2_42 = YamlValue::String("2.42.0".into());
    // Older injected host xcodegen caps ceiling below DIRECT_SUPPORTED_XCODEGEN_VERSION (2.46.0).
    let older_ceiling = spec_guard::effective_xcodegen_version_ceiling_for(Some("2.40.0"));
    assert_eq!(older_ceiling, (2, 40, 0));
    assert!(
        spec_guard::validate_minimum_xcodegen_version_against(&val_2_42, older_ceiling).is_err(),
        "2.42.0 must fail closed when injected installed xcodegen is 2.40.0"
    );

    // Newer injected host xcodegen or None stays capped at DIRECT_SUPPORTED_XCODEGEN_VERSION.
    let newer_ceiling = spec_guard::effective_xcodegen_version_ceiling_for(Some("2.50.0"));
    assert_eq!(newer_ceiling, (2, 46, 0));
    assert!(
        spec_guard::validate_minimum_xcodegen_version_against(&val_2_42, newer_ceiling).is_ok()
    );
    assert_eq!(
        spec_guard::effective_xcodegen_version_ceiling_for(None),
        (2, 46, 0)
    );
}

#[test]
fn empty_xcodegen_test_list_does_not_authorize_implicit_tests() {
    let sole = minimal_app_yml("schemes:\n  Suite:\n    test:\n      targets: []\n", "");
    let issues = xcodegen_scheme_unsupported_inputs_from_str(&sole, "", &["Demo"], SchemeUse::Test);
    assert!(issues.iter().any(|i| i.category == "test-selection"));
    let dir = tempfile::tempdir().unwrap();
    let path = write_minimal_app(
        dir.path(),
        &sole.replace("targets: []", "targets: [ChosenTests]"),
    );
    assert_eq!(
        xcodegen_resolve_scheme_testable_names(&path, dir.path(), ""),
        ["ChosenTests"]
    );
    for yml in [
        minimal_app_yml("schemes:\n  Demo:\n    test:\n      targets: []\n", ""),
        minimal_app_yml("", "    scheme:\n      testTargets: []\n"),
    ] {
        let issues =
            |mode| xcodegen_scheme_unsupported_inputs_from_str(&yml, "Demo", &["Demo"], mode);
        assert!(issues(SchemeUse::Build).is_empty());
        assert!(issues(SchemeUse::Test)
            .iter()
            .any(|i| i.category == "test-selection"));
    }
}

#[test]
fn xcodegen_implicit_shorthand_keeps_only_the_declared_test_target() {
    let dir = tempfile::tempdir().unwrap();
    let yml = minimal_app_yml("", "    scheme:\n      testTargets: [FastTests]\n  FastTests:\n    type: bundle.unit-test\n    platform: iOS\n  SlowTests:\n    type: bundle.unit-test\n    platform: iOS\n");
    let file = write_minimal_app(dir.path(), &yml);
    assert_eq!(
        xcodegen_resolve_scheme_testable_names(&file, dir.path(), ""),
        ["FastTests"]
    );
}
