use super::*;
use crate::pbxproj_build::PbxProject;
use crate::xcscheme::parse_xcscheme_xml;
use plist::Value as PlistValue;
use std::fs;

#[test]
fn parses_netnewswire_ios_and_minimal_xctestplan_cleanly() {
    let raw = r#"{
      "configurations" : [
        {
          "id" : "46DF7BE7-2FD7-4D94-A536-30BB8603C906",
          "name" : "Configuration 1",
          "options" : {}
        }
      ],
      "defaultOptions" : {
        "codeCoverage" : false,
        "targetForVariableExpansion" : {
          "containerPath" : "container:NetNewsWire.xcodeproj",
          "identifier" : "840D617B2029031C009BC708",
          "name" : "NetNewsWire-iOS"
        }
      },
      "testTargets" : [
        {
          "parallelizable" : true,
          "target" : {
            "containerPath" : "container:NetNewsWire.xcodeproj",
            "identifier" : "518B2ED12351B3DD00400001",
            "name" : "NetNewsWire-iOSTests"
          }
        }
      ],
      "version" : 1
    }"#;
    let parsed = parse_xctestplan_json(raw, "NetNewsWire-iOS.xctestplan").unwrap();
    assert!(
        parsed.unsupported_issues.is_empty(),
        "unexpected issues: {:?}",
        parsed.unsupported_issues
    );
    assert_eq!(parsed.version, Some(1));
    assert_eq!(parsed.configurations.len(), 1);
    assert_eq!(parsed.test_targets.len(), 1);
    assert_eq!(parsed.test_targets[0].target.name, "NetNewsWire-iOSTests");
    assert_eq!(
        parsed
            .default_options
            .target_for_variable_expansion
            .as_ref()
            .map(|t| t.name.as_str()),
        Some("NetNewsWire-iOS")
    );
}

#[test]
fn parses_skipped_and_selected_tests_arrays_and_swift_testing_suites_object() {
    let raw = r#"{
      "configurations": [{"id": "1", "name": "Default", "options": {}}],
      "defaultOptions": {},
      "testTargets": [
        {
          "target": {"containerPath": "container:App.xcodeproj", "identifier": "T1", "name": "AppTests"},
          "skippedTests": ["SlowTests", "FastTests/testFlaky()"]
        },
        {
          "target": {"containerPath": "container:App.xcodeproj", "identifier": "T2", "name": "SuiteTests"},
          "skippedTests": {
            "suites": [
              {"name": "ColorTests"},
              {"name": "AccountTests", "testFunctions": ["autoconfig()", "imapClient()"]}
            ]
          }
        },
        {
          "target": {"containerPath": "container:App.xcodeproj", "identifier": "T3", "name": "DisabledTests"},
          "enabled": false
        }
      ],
      "version": 1
    }"#;
    let parsed = parse_xctestplan_json(raw, "Suite.xctestplan").unwrap();
    assert!(parsed.unsupported_issues.is_empty());
    assert_eq!(
        parsed.test_targets[0].skipped_tests,
        vec!["SlowTests", "FastTests/testFlaky()"]
    );
    assert_eq!(
        parsed.test_targets[1].skipped_tests,
        vec![
            "ColorTests",
            "AccountTests/autoconfig()",
            "AccountTests/imapClient()"
        ]
    );
    assert!(!parsed.test_targets[2].enabled);
}

#[test]
fn fails_closed_on_unsupported_xctestplan_options_unknown_keys_and_multi_config() {
    let bad_cases = [
        (
            "unknown top-level field",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}],"futureField":true}"#,
            "futureField",
        ),
        (
            "codeCoverage true",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"codeCoverage":true},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "codeCoverage",
        ),
        (
            "codeCoverage targets object",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"codeCoverage":{"targets":[{"name":"App"}]}},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "codeCoverage",
        ),
        (
            "addressSanitizer enabled",
            r#"{"configurations":[{"id":"1","name":"C1","options":{"addressSanitizer":{"enabled":true}}}],"defaultOptions":{},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "addressSanitizer",
        ),
        (
            "threadSanitizerEnabled",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"threadSanitizerEnabled":true},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "threadSanitizerEnabled",
        ),
        (
            "mainThreadCheckerEnabled",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"mainThreadCheckerEnabled":true},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "mainThreadCheckerEnabled",
        ),
        (
            "guardMalloc",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"guardMalloc":true},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "guardMalloc",
        ),
        (
            "language override",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"language":"en"},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "language",
        ),
        (
            "region override",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"region":"US"},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "region",
        ),
        (
            "random execution order",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"testExecutionOrdering":"random"},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "testExecutionOrdering",
        ),
        (
            "retryOnFailure repetition",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{"testRepetitionMode":"retryOnFailure"},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"}}]}"#,
            "testRepetitionMode",
        ),
        (
            "unknown per-target field",
            r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"},"customTargetOpt":1}]}"#,
            "customTargetOpt",
        ),
    ];

    for (label, raw, needle) in bad_cases {
        let parsed = parse_xctestplan_json(raw, "Bad.xctestplan").unwrap();
        assert!(
            parsed
                .unsupported_issues
                .iter()
                .any(|u| u.category == "test-plan" && u.item.contains(needle)),
            "{label}: expected unsupported issue naming '{needle}', got {:?}",
            parsed.unsupported_issues
        );
    }

    // Multi-configuration fan-out fails closed during scheme resolution.
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let sdir = root.join("App.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    let scheme_file = sdir.join("App.xcscheme");
    let scheme_xml = r#"<Scheme version="1.7"><TestAction><TestPlans><TestPlanReference reference="container:Multi.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#;
    fs::write(&scheme_file, scheme_xml).unwrap();
    fs::write(
        root.join("Multi.xctestplan"),
        r#"{
            "configurations": [
                {"id": "1", "name": "Light", "options": {}},
                {"id": "2", "name": "Dark", "options": {}}
            ],
            "defaultOptions": {},
            "testTargets": [{"target": {"containerPath": "container:App.xcodeproj", "identifier": "1", "name": "AppTests"}}],
            "version": 1
        }"#,
    )
    .unwrap();
    let parsed_scheme = parse_xcscheme_xml(scheme_xml);
    let resolved =
        resolve_scheme_test_config_for_file(&scheme_file, &parsed_scheme, Some(&root), None);
    assert!(
        resolved
            .unsupported_issues
            .iter()
            .any(|u| u.category == "test-plan" && u.item.contains("2 active configurations")),
        "expected multi-config fail-closed, got {:?}",
        resolved.unsupported_issues
    );
    let plan = root.join("Multi.xctestplan");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    value["configurations"][0]["options"] = serde_json::json!({"language":"en","region":"GB"});
    value["configurations"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name":"Inactive","id":"3","enabled":false,"options":{}}));
    fs::write(&plan, value.to_string()).unwrap();
    let selection = || {
        crate::xcscheme::container_test_config(&root.join("App.xcodeproj"), "App", &root).unwrap()
    };
    let resolved = selection();
    assert_eq!(resolved.active_configurations, ["Light", "Dark"]);
    let initial = resolved.retry_inputs();
    assert_eq!(initial.len(), 2);
    assert_ne!(initial["Light"], initial["Dark"]);
    assert!(!initial.contains_key("Inactive"));
    assert_eq!(resolved.testable_names, ["AppTests"]);
    assert!(resolved.unsupported_issues.is_empty());
    let direct =
        resolve_scheme_test_config_for_file(&scheme_file, &parsed_scheme, Some(&root), None);
    assert!(direct
        .unsupported_issues
        .iter()
        .any(|i| i.item.contains("localization override")));
    assert!(direct
        .unsupported_issues
        .iter()
        .any(|i| i.item.contains("2 active configurations")));
    value["defaultOptions"]["codeCoverage"] = serde_json::json!(true);
    fs::write(&plan, value.to_string()).unwrap();
    assert!(selection().unsupported_issues.is_empty());
    assert_eq!(selection().retry_inputs(), initial);
    let direct =
        resolve_scheme_test_config_for_file(&scheme_file, &parsed_scheme, Some(&root), None);
    assert!(direct
        .unsupported_issues
        .iter()
        .any(|i| i.item.contains("codeCoverage")));
    value["testTargets"][0]["selectedTests"] = serde_json::json!({"future":"schema"});
    fs::write(&plan, value.to_string()).unwrap();
    assert!(!selection().unsupported_issues.is_empty());
}

#[test]
fn confines_xctestplan_path_against_symlinks_and_parent_escape() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let outside = td.path().join("outside.xctestplan");
    fs::write(
        &outside,
        r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{},"testTargets":[{"target":{"containerPath":"container:App.xcodeproj","identifier":"1","name":"AppTests"}}]}"#,
    )
    .unwrap();
    let sdir = root.join("App.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    let scheme_file = sdir.join("App.xcscheme");

    // 1. Parent traversal `../outside.xctestplan` must fail closed with confinement reason.
    let xml_escape = r#"<Scheme version="1.7"><TestAction><TestPlans><TestPlanReference reference="container:../outside.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#;
    fs::write(&scheme_file, xml_escape).unwrap();
    let res_escape = resolve_scheme_test_config_for_file(
        &scheme_file,
        &parse_xcscheme_xml(xml_escape),
        Some(&root),
        None,
    );
    assert!(
        res_escape.unsupported_issues.iter().any(|u| {
            u.category == "test-plan" && u.item.contains("resolves outside the project root")
        }),
        "expected confinement error for ../ escape, got {:?}",
        res_escape.unsupported_issues
    );

    // 1b. Oversized (> 2 MiB) `.xctestplan` file fails closed cleanly.
    let huge = root.join("Huge.xctestplan");
    let huge_body = format!(
        "{{\"pad\":\"{}\"}}",
        "a".repeat((MAX_XCTESTPLAN_BYTES as usize) + 64)
    );
    fs::write(&huge, huge_body).unwrap();
    let xml_huge = r#"<Scheme version="1.7"><TestAction><TestPlans><TestPlanReference reference="container:Huge.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#;
    fs::write(&scheme_file, xml_huge).unwrap();
    let res_huge = resolve_scheme_test_config_for_file(
        &scheme_file,
        &parse_xcscheme_xml(xml_huge),
        Some(&root),
        None,
    );
    assert!(
        res_huge
            .unsupported_issues
            .iter()
            .any(|u| u.category == "test-plan" && u.item.contains("over the 2097152-byte limit")),
        "expected size-cap refusal for > 2 MiB .xctestplan, got {:?}",
        res_huge.unsupported_issues
    );

    // 2. Symlink inside repo root must fail closed.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("Link.xctestplan")).unwrap();
        let xml_link = r#"<Scheme version="1.7"><TestAction><TestPlans><TestPlanReference reference="container:Link.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#;
        fs::write(&scheme_file, xml_link).unwrap();
        let res_link = resolve_scheme_test_config_for_file(
            &scheme_file,
            &parse_xcscheme_xml(xml_link),
            Some(&root),
            None,
        );
        assert!(
            res_link
                .unsupported_issues
                .iter()
                .any(|u| u.category == "test-plan" && u.item.contains("symbolic link")),
            "expected symlink refusal, got {:?}",
            res_link.unsupported_issues
        );
    }
}

#[test]
fn macro_expansion_uses_target_build_settings_and_never_reads_ambient_env() {
    let mut vars = BTreeMap::new();
    vars.insert("SOURCE_ROOT".to_string(), "/work/Demo".to_string());
    vars.insert("PROJECT_NAME".to_string(), "Demo".to_string());

    let (ok_val, ok_unres) =
        expand_safe_build_macros("$(SOURCE_ROOT)/$(PROJECT_NAME)Tests/Ref", &vars);
    assert_eq!(ok_val, "/work/Demo/DemoTests/Ref");
    assert!(ok_unres.is_empty());

    // Even if `SECRET_API_TOKEN` is set in ambient host env, macro expansion MUST fail closed.
    let mut env_guard = xcloom_test_support::EnvGuard::new();
    env_guard.set("SECRET_API_TOKEN", "top-secret-value");
    let (bad_val, bad_unres) =
        expand_safe_build_macros("https://api/${SECRET_API_TOKEN}/$(MISSING_VAR)", &vars);
    assert_eq!(bad_val, "https://api/${SECRET_API_TOKEN}/$(MISSING_VAR)");
    assert_eq!(bad_unres, vec!["SECRET_API_TOKEN", "MISSING_VAR"]);
}

#[test]
fn partitions_xctest_and_swift_testing_selection_ids_including_xcode_trailing_parens() {
    let ids = vec![
        "AppTests/AlphaTests/testOne()".to_string(),
        "AppTests/BetaTests".to_string(),
        "MathSuite/adds(a:b:)".to_string(),
        "GammaTests/testTwo".to_string(),
        "AuthTests/login()".to_string(),
    ];
    let aliases = ("AppTests", "AppTests", "AppTests");

    // 2-segment `Target/Class` strips target prefix; 2-segment `Target/testFoo` keeps class/method.
    assert_eq!(
        normalize_target_relative_test_id("AppTests/BetaTests", aliases),
        "BetaTests"
    );
    assert_eq!(
        normalize_target_relative_test_id("AppTests/testFoo", aliases),
        "AppTests/testFoo"
    );
    assert_eq!(
        normalize_target_relative_test_id("AppTests/login()", aliases),
        "AppTests/login()"
    );

    // XCTest-only bundle: `AppTests/AlphaTests/testOne()` strips target prefix & `()`.
    let (xct, st) = partition_selection_ids_for_bundle(&ids, aliases, true, false);
    assert_eq!(
        xct,
        vec!["AlphaTests/testOne", "BetaTests", "GammaTests/testTwo"]
    );
    assert!(st.is_empty());

    // Mixed bundle: Swift Testing gets exact anchored regexes that do not collide on prefixes
    // while matching Swift Testing's `/<File.swift>:<line>:<col>` Test.ID suffix.
    let (xct_m, st_m) = partition_selection_ids_for_bundle(&ids, aliases, true, true);
    assert_eq!(
        xct_m,
        vec!["AlphaTests/testOne", "BetaTests", "GammaTests/testTwo"]
    );
    assert!(st_m.contains(&r"(?:^|[./])AlphaTests[./]testOne\(\)(?:/|$)".to_string()));
    assert!(st_m.contains(&r"(?:^|[./])BetaTests(?:[./]|$)".to_string()));
    assert!(st_m.contains(&r"(?:^|[./])MathSuite[./]adds\(a:b:\)(?:/|$)".to_string()));
    assert!(st_m.contains(&r"(?:^|[./])AuthTests[./]login\(\)(?:/|$)".to_string()));
}

#[test]
fn classify_hosted_launch_outcome_never_trusts_zero_simctl_exit_code_alone() {
    // 1. simctl exited 0, but status file is absent (host crashed before testBundleDidFinish).
    let crashed = classify_hosted_launch_outcome(true, None, 0, false);
    assert!(!crashed.succeeded);
    assert!(crashed.crashed_or_fatal);
    assert_eq!(crashed.exit_code, None);

    // 2. simctl exited 0, status completed with 1 failure.
    let failed_st = HostedTestStatus {
        runner: "xctest".to_string(),
        completed: true,
        passed: 1,
        failed: 1,
        skipped: 0,
        exit_code: 1,
        load_error: None,
    };
    let failed = classify_hosted_launch_outcome(true, Some(&failed_st), 1, false);
    assert!(!failed.succeeded);
    assert!(!failed.crashed_or_fatal);
    assert_eq!(failed.exit_code, Some(1));

    // 3. simctl exited 0, Swift Testing completed with exit_code 69 (zero-match).
    let no_match_st = HostedTestStatus {
        runner: "swift-testing".to_string(),
        completed: true,
        passed: 0,
        failed: 0,
        skipped: 0,
        exit_code: crate::direct_macos::SWIFT_TESTING_NO_MATCH_EXIT_CODE,
        load_error: None,
    };
    let no_match = classify_hosted_launch_outcome(true, Some(&no_match_st), 0, false);
    assert!(!no_match.succeeded);
    assert!(!no_match.crashed_or_fatal);
    assert!(no_match.is_swift_testing_no_match);

    // 4. simctl exited 0, status completed with 0 failures and 0 console failures.
    let ok_st = HostedTestStatus {
        runner: "xctest".to_string(),
        completed: true,
        passed: 2,
        failed: 0,
        skipped: 1,
        exit_code: 0,
        load_error: None,
    };
    let ok = classify_hosted_launch_outcome(true, Some(&ok_st), 0, false);
    assert!(ok.succeeded);
    assert!(!ok.crashed_or_fatal);
    assert_eq!(ok.exit_code, Some(0));

    // 5. Status file reports load_error -> fatal failure.
    let load_err_st = HostedTestStatus {
        runner: "xctest".to_string(),
        completed: true,
        passed: 0,
        failed: 0,
        skipped: 0,
        exit_code: 2,
        load_error: Some("dlopen failed".to_string()),
    };
    let load_err = classify_hosted_launch_outcome(true, Some(&load_err_st), 0, false);
    assert!(!load_err.succeeded);
    assert!(load_err.crashed_or_fatal);

    // 6. Valid completed status file with 0 failures MUST NOT be overridden by crash-like
    //    substrings in passing test names or console logs.
    let ok_despite_log = classify_hosted_launch_outcome(true, Some(&ok_st), 0, true);
    assert!(ok_despite_log.succeeded);
    assert!(!ok_despite_log.crashed_or_fatal);
    assert_eq!(ok_despite_log.exit_code, Some(0));

    // 7. Failing completed status file (`exit_code != 0`) still preserves `console_indicates_crash`.
    let fail_with_crash_log = classify_hosted_launch_outcome(true, Some(&failed_st), 1, true);
    assert!(!fail_with_crash_log.succeeded);
    assert!(fail_with_crash_log.crashed_or_fatal);
}

#[cfg(unix)]
#[test]
fn passing_tests_with_crash_like_names_or_logs_never_false_fail_non_hosted_or_hosted() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    let tricky_console = b"Test Suite 'CrashTests.xctest' started at 2026-12-08.\n\
Test Case '-[CrashTests testSIGABRTSignalHandlerIsInstalled]' started.\n\
Test passed: Security policy issue check\n\
Test Case '-[CrashTests testSIGABRTSignalHandlerIsInstalled]' passed (0.001 seconds).\n\
\t Executed 1 test, with 0 failures (0 unexpected) in 0.001 (0.001) seconds\n\
Test Suite 'CrashTests.xctest' passed at 2026-12-08.\n";
    assert!(
        console_indicates_crash_or_launch_failure(&String::from_utf8_lossy(tricky_console)),
        "precondition: test fixture output must trigger crash-keyword scanner"
    );

    // Non-hosted exit 0 pass must succeed and never set `crashed_or_fatal`.
    let non_hosted = super::runner::finalize_direct_pass(
        Output {
            status: ExitStatus::from_raw(0),
            stdout: tricky_console.to_vec(),
            stderr: Vec::new(),
        },
        None,
        "XCTest",
        "direct",
    );
    assert!(
        non_hosted.succeeded && !non_hosted.crashed_or_fatal && non_hosted.passed == 1,
        "non-hosted exit 0 pass must not false-fail on crash-like test name/log: succeeded={} crashed={} passed={}",
        non_hosted.succeeded,
        non_hosted.crashed_or_fatal,
        non_hosted.passed
    );

    // Non-hosted non-zero exit with crash marker must still classify as `crashed_or_fatal`.
    let non_hosted_fail = super::runner::finalize_direct_pass(
        Output {
            status: ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: b"dyld: Library not loaded: @rpath/Missing.framework\n".to_vec(),
        },
        None,
        "XCTest",
        "direct",
    );
    assert!(!non_hosted_fail.succeeded && non_hosted_fail.crashed_or_fatal);

    // Hosted pass with valid completed status JSON must succeed and never set `crashed_or_fatal`.
    let td = tempfile::tempdir().unwrap();
    let status_path = td.path().join("hosted-status.json");
    fs::write(
        &status_path,
        r#"{"runner":"xctest","completed":true,"passed":1,"failed":0,"skipped":0,"exit_code":0}"#,
    )
    .unwrap();
    let hosted = super::runner::finalize_direct_pass(
        Output {
            status: ExitStatus::from_raw(0),
            stdout: tricky_console.to_vec(),
            stderr: Vec::new(),
        },
        Some(&status_path),
        "XCTest",
        "launch",
    );
    assert!(
        hosted.succeeded && !hosted.crashed_or_fatal && hosted.passed == 1,
        "hosted pass with valid completion status must not false-fail on crash-like test name/log: succeeded={} crashed={} passed={}",
        hosted.succeeded,
        hosted.crashed_or_fatal,
        hosted.passed
    );
}

#[cfg(unix)]
#[test]
fn non_hosted_swift_testing_no_match_with_crash_banner_is_not_crashed() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    let banner = b"crash monitor: SIGABRT handler installed\nTest run with 0 tests in 0 suites passed after 0.001 seconds.\n";
    assert!(
        console_indicates_crash_or_launch_failure(&String::from_utf8_lossy(banner)),
        "precondition: banner must match crash-keyword scanner"
    );
    let exit_69 = crate::direct_macos::SWIFT_TESTING_NO_MATCH_EXIT_CODE << 8;
    let pass = super::runner::finalize_direct_pass(
        Output {
            status: ExitStatus::from_raw(exit_69),
            stdout: banner.to_vec(),
            stderr: Vec::new(),
        },
        None,
        "Swift Testing",
        "direct",
    );
    assert!(
        !pass.succeeded && pass.is_swift_testing_no_match && !pass.crashed_or_fatal,
        "clean Swift Testing exit 69 no-match must not be misclassified as crash: succeeded={} no_match={} crashed={}",
        pass.succeeded,
        pass.is_swift_testing_no_match,
        pass.crashed_or_fatal
    );
}

#[cfg(unix)]
#[test]
fn hosted_swift_testing_no_match_with_crash_banner_is_not_crashed() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    let banner = b"crash monitor: SIGABRT handler installed\nTest run with 0 tests in 0 suites passed after 0.001 seconds.\n";
    assert!(
        console_indicates_crash_or_launch_failure(&String::from_utf8_lossy(banner)),
        "precondition: banner must match crash-keyword scanner"
    );
    let td = tempfile::tempdir().unwrap();
    let status_path = td.path().join("hosted-st-no-match.json");
    fs::write(
        &status_path,
        format!(
            r#"{{"runner":"swift-testing","completed":true,"passed":0,"failed":0,"skipped":0,"exit_code":{}}}"#,
            crate::direct_macos::SWIFT_TESTING_NO_MATCH_EXIT_CODE
        ),
    )
    .unwrap();
    let pass = super::runner::finalize_direct_pass(
        Output {
            status: ExitStatus::from_raw(0),
            stdout: banner.to_vec(),
            stderr: Vec::new(),
        },
        Some(&status_path),
        "Swift Testing",
        "launch",
    );
    assert!(
        !pass.succeeded && pass.is_swift_testing_no_match && !pass.crashed_or_fatal,
        "hosted Swift Testing exit 69 no-match with valid status file must not be misclassified as crash: succeeded={} no_match={} crashed={}",
        pass.succeeded,
        pass.is_swift_testing_no_match,
        pass.crashed_or_fatal
    );
}

#[test]
fn writes_valid_binary_xctestconfiguration_archive() {
    let td = tempfile::tempdir().unwrap();
    let cfg = td.path().join("run.xctestconfiguration");
    let bundle = td.path().join("Space Dir/DemoTests.xctest");
    write_xctest_configuration_file(
        &cfg,
        &bundle,
        Some(&["AlphaTests/testOne()".to_string()]),
        Some(&["AlphaTests/testTwo".to_string(), "BetaTests".to_string()]),
    )
    .unwrap();
    let val = PlistValue::from_file(&cfg).expect("valid binary plist");
    let dict = val.as_dictionary().unwrap();
    assert_eq!(
        dict.get("$archiver").and_then(PlistValue::as_string),
        Some("NSKeyedArchiver")
    );
    let objs = dict.get("$objects").and_then(PlistValue::as_array).unwrap();
    assert!(
        objs.iter().any(|o| {
            o.as_string()
                .is_some_and(|s| s.contains("Space%20Dir/DemoTests.xctest"))
        }),
        "expected percent-encoded bundle URL in $objects"
    );

    // Relative test bundle path is absolutized before emitting `file:///...`.
    let rel_cfg = td.path().join("rel.xctestconfiguration");
    write_xctest_configuration_file(&rel_cfg, Path::new("rel-dir/RelTests.xctest"), None, None)
        .unwrap();
    let rel_val = PlistValue::from_file(&rel_cfg).expect("valid relative binary plist");
    let rel_objs = rel_val
        .as_dictionary()
        .unwrap()
        .get("$objects")
        .and_then(PlistValue::as_array)
        .unwrap();
    assert!(
        rel_objs.iter().any(|o| {
            o.as_string().is_some_and(|s| {
                s.starts_with("file:///") && s.ends_with("/rel-dir/RelTests.xctest")
            })
        }),
        "expected absolutized file:/// URL for relative test_bundle_path"
    );
}

#[test]
fn config_options_replace_default_options_env_and_args_matching_xcode() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let sdir = root.join("App.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    let scheme_file = sdir.join("App.xcscheme");
    let scheme_xml = r#"<Scheme version="1.7"><TestAction><TestPlans><TestPlanReference reference="container:Cfg.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#;
    fs::write(&scheme_file, scheme_xml).unwrap();
    let parsed_scheme = parse_xcscheme_xml(scheme_xml);

    let resolve_plan = |cfg_opts_json: &str| {
        let raw = format!(
            r#"{{
              "configurations": [{{"id": "11111111-2222-3333-4444-555555555555", "name": "C1", "options": {cfg_opts_json}}}],
              "defaultOptions": {{
                "environmentVariableEntries": [
                  {{"key": "DEF_ONLY", "value": "def"}},
                  {{"key": "BOTH", "value": "from_def"}}
                ],
                "commandLineArgumentEntries": [
                  {{"argument": "-DefArg defval"}}
                ]
              }},
              "testTargets": [{{"target": {{"containerPath": "container:App.xcodeproj", "identifier": "1", "name": "AppTests"}}}}],
              "version": 1
            }}"#
        );
        fs::write(root.join("Cfg.xctestplan"), raw).unwrap();
        resolve_scheme_test_config_for_file(&scheme_file, &parsed_scheme, Some(&root), None)
    };

    // 1. Omitted in configuration -> inherits defaultOptions.
    let inherited = resolve_plan("{}");
    assert!(inherited.unsupported_issues.is_empty());
    assert_eq!(
        inherited.raw_environment,
        vec![
            ("DEF_ONLY".to_string(), "def".to_string()),
            ("BOTH".to_string(), "from_def".to_string()),
        ]
    );
    assert_eq!(inherited.raw_arguments, vec!["-DefArg defval".to_string()]);

    // 2. Specified in configuration -> REPLACES defaultOptions completely (DEF_ONLY absent).
    let replaced = resolve_plan(
        r#"{
            "environmentVariableEntries": [
                {"key": "CFG_ONLY", "value": "cfg"},
                {"key": "BOTH", "value": "from_cfg"}
            ],
            "commandLineArgumentEntries": [
                {"argument": "-CfgArg \"\""}
            ]
        }"#,
    );
    assert!(replaced.unsupported_issues.is_empty());
    assert_eq!(
        replaced.raw_environment,
        vec![
            ("CFG_ONLY".to_string(), "cfg".to_string()),
            ("BOTH".to_string(), "from_cfg".to_string()),
        ]
    );
    assert_eq!(replaced.raw_arguments, vec!["-CfgArg \"\"".to_string()]);

    // 3. Explicit empty arrays `[]` in configuration -> REPLACES with empty lists.
    let cleared =
        resolve_plan(r#"{"environmentVariableEntries": [], "commandLineArgumentEntries": []}"#);
    assert!(cleared.unsupported_issues.is_empty());
    assert!(cleared.raw_environment.is_empty());
    assert!(cleared.raw_arguments.is_empty());

    // 4. All entries `enabled: false` in configuration -> REPLACES with empty active lists.
    let all_disabled = resolve_plan(
        r#"{
            "environmentVariableEntries": [{"key": "CFG_ONLY", "value": "cfg", "enabled": false}],
            "commandLineArgumentEntries": [{"argument": "-CfgDis", "enabled": false}]
        }"#,
    );
    assert!(all_disabled.unsupported_issues.is_empty());
    assert!(all_disabled.raw_environment.is_empty());
    assert!(all_disabled.raw_arguments.is_empty());
}

#[test]
fn rejects_malformed_suites_reserved_env_invalid_keys_nul_bytes_and_bad_quoting() {
    // 1. Object-form skippedTests missing `suites` or suite entry missing `name` fails closed.
    let missing_suites = parse_xctestplan_json(
        r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"},"skippedTests":{}}]}"#,
        "EmptyObj.xctestplan",
    )
    .unwrap();
    assert!(
        missing_suites
            .unsupported_issues
            .iter()
            .any(|u| u.category == "test-plan" && u.item.contains("missing required 'suites'")),
        "expected missing suites failure, got {:?}",
        missing_suites.unsupported_issues
    );

    let missing_name = parse_xctestplan_json(
        r#"{"configurations":[{"id":"1","name":"C1","options":{}}],"defaultOptions":{},"testTargets":[{"target":{"containerPath":"container:A.xcodeproj","identifier":"1","name":"ATests"},"skippedTests":{"suites":[{"testFunctions":["a()"]}]}}]}"#,
        "NoName.xctestplan",
    )
    .unwrap();
    assert!(
        missing_name
            .unsupported_issues
            .iter()
            .any(|u| u.category == "test-plan" && u.item.contains("missing required 'name'")),
        "expected missing suite name failure, got {:?}",
        missing_name.unsupported_issues
    );

    // 2. Harness-reserved env blocklist (all DYLD_*, SWIFT_TESTING_ENABLED, XCTestSessionIdentifier)
    //    plus invalid env keys (`=`, whitespace, control byte) and NUL bytes.
    let td = tempfile::tempdir().unwrap();
    let scheme_file = td.path().join("Env.xcscheme");
    for (bad_key, needle) in [
        ("DYLD_PRINT_STATISTICS", "harness-reserved"),
        ("DYLD_SHARED_CACHE_DIR", "harness-reserved"),
        ("SWIFT_TESTING_ENABLED", "harness-reserved"),
        ("XCTestSessionIdentifier", "harness-reserved"),
        ("BAD=KEY", "invalid test environment variable key"),
        ("BAD KEY", "invalid test environment variable key"),
    ] {
        let xml = format!(
            r#"<Scheme version="1.7"><TestAction shouldUseLaunchSchemeArgsEnv="NO"><EnvironmentVariables><EnvironmentVariable key="{bad_key}" value="1" isEnabled="YES"/></EnvironmentVariables></TestAction></Scheme>"#
        );
        let resolved = resolve_scheme_test_config_for_file(
            &scheme_file,
            &parse_xcscheme_xml(&xml),
            None,
            None,
        );
        assert!(
            resolved
                .unsupported_issues
                .iter()
                .any(|u| u.category == "test-environment" && u.item.contains(needle)),
            "expected '{needle}' for key '{bad_key}', got {:?}",
            resolved.unsupported_issues
        );
    }

    // 3. Shell splitting preserves empty quoted args & literal backslash in single quotes,
    //    and fails closed on unclosed quotes or NUL bytes.
    let proj = PbxProject {
        pbxproj_path: td.path().join("Demo.xcodeproj/project.pbxproj"),
        source_root: td.path().to_path_buf(),
        targets: Vec::new(),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".to_string()],
        test_target_ids: BTreeMap::new(),
    };
    let cfg_ok = ResolvedSchemeTestConfig {
        raw_arguments: vec![r#"-Empty "" -Single 'a\b' -Pair two"#.to_string()],
        ..Default::default()
    };
    let (_, args_ok, issues_ok) = expand_scheme_test_args_env(&cfg_ok, &proj, "Debug", None, "S");
    assert!(issues_ok.is_empty(), "unexpected issues: {issues_ok:?}");
    assert_eq!(
        args_ok,
        vec!["-Empty", "", "-Single", r"a\b", "-Pair", "two"]
    );

    let cfg_bad = ResolvedSchemeTestConfig {
        raw_environment: vec![
            ("K".to_string(), "val\0nul".to_string()),
            (
                "NO_TARGET_MACRO".to_string(),
                "$(SOURCE_ROOT)/ref".to_string(),
            ),
        ],
        raw_arguments: vec![r#"-Unclosed "quote"#.to_string(), "arg\0nul".to_string()],
        ..Default::default()
    };
    let (_, _, issues_bad) = expand_scheme_test_args_env(&cfg_bad, &proj, "Debug", None, "S");
    assert!(
        issues_bad.iter().any(|u| u.item.contains("NUL byte")),
        "expected NUL byte rejection, got {issues_bad:?}"
    );
    assert!(
        issues_bad
            .iter()
            .any(|u| u.item.contains("unbalanced shell quoting")),
        "expected unbalanced quote rejection, got {issues_bad:?}"
    );
    assert!(
        issues_bad
            .iter()
            .any(|u| u.item.contains("unresolved macro 'SOURCE_ROOT'")),
        "macros without variable_expansion_target must fail closed (Xcode leaves them unexpanded), got {issues_bad:?}"
    );
}

#[test]
fn retry_inputs_use_effective_settings_without_retaining_plaintext() {
    let settings = |opts: serde_json::Value| {
        let raw = serde_json::json!({
            "version":1,
            "defaultOptions": {
                "language":"fr","region":"FR",
                "environmentVariableEntries":[{"key":"MODE","value":"original"}],
                "commandLineArgumentEntries":[{"argument":"--locale-test"}]
            },
            "configurations":[{"id":"1","name":"Gold","options":opts}]
        });
        let plan = parse_plan(&raw.to_string(), "Sample", PlanUse::XcodeSelection).unwrap();
        assert!(plan.unsupported_issues.is_empty());
        let resolved = ResolvedSchemeTestConfig {
            plan_options: Some((plan.default_options, plan.configurations)),
            ..Default::default()
        };
        resolved.retry_inputs()["Gold"].clone()
    };
    let base = settings(serde_json::json!({}));
    assert_eq!(base.len(), 64);
    assert!(!base.contains("original"));
    assert_eq!(
        settings(serde_json::json!({
            "environmentVariableEntries":[{"key":"IGNORED","value":"1","enabled":false},{"key":"MODE","value":"original","enabled":true}],
            "language":"fr","region":"FR","codeCoverage":true
        })),
        base
    );
    for changed in [
        serde_json::json!({"environmentVariableEntries":[]}),
        serde_json::json!({"environmentVariableEntries":[{"key":"MODE","value":"replacement"}]}),
        serde_json::json!({"commandLineArgumentEntries":[]}),
        serde_json::json!({"language":"en"}),
        serde_json::json!({"region":"CA"}),
    ] {
        assert_ne!(settings(changed), base);
    }
}

fn scheme_test_project() -> PbxProject {
    let target = |name: &str, kind: &str| crate::pbxproj_build::ResolvedPbxTarget {
        name: name.into(),
        id: name.into(),
        product_name: name.into(),
        product_type: format!("com.apple.product-type.{kind}"),
        ..Default::default()
    };
    PbxProject {
        targets: vec![
            target("Unit", "bundle.unit-test"),
            target("UI", "bundle.ui-testing"),
            target("App", "application"),
        ],
        ..Default::default()
    }
}

#[test]
fn shared_scheme_cannot_substitute_tests_for_disabled_or_missing_targets() {
    let mut project = scheme_test_project();
    project.targets[0].product_name = "Retired".into();
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("Demo.xcscheme");
    let resolve = |path| {
        resolve_scheme_test_execution_for_project(path, Some(tmp.path()), &project, "Debug", None)
    };
    assert!(resolve(None).unsupported_issues.is_empty());
    let reference = |name: &str, skipped: &str| {
        format!(
            r#"<TestableReference skipped="{skipped}"><BuildableReference BlueprintIdentifier="{name}" BlueprintName="{name}"/></TestableReference>"#
        )
    };
    let active = reference("Unit", "NO");
    let absent = reference("Missing", "NO");
    for (refs, allowed) in [
        (String::new(), false),
        (reference("Unit", "YES"), false),
        (absent.clone(), false),
        (format!("{active}{absent}"), false),
        (reference("App", "NO"), false),
        (reference("Retired", "NO"), false),
        (format!("{active}{}", reference("Missing", "YES")), true),
        (format!("{active}{}", reference("UI", "NO")), true),
    ] {
        fs::write(
            &file,
            format!("<Scheme><TestAction><Testables>{refs}</Testables></TestAction></Scheme>"),
        )
        .unwrap();
        let issues = resolve(Some(&file)).unsupported_issues;
        assert_eq!(
            issues.is_empty(),
            allowed,
            "refs: {refs} issues: {issues:?}"
        );
    }
}

#[test]
fn explicit_testables_never_expand_to_unrelated_unit_tests() {
    let project = scheme_test_project();
    for name in ["UI", "Missing", "App"] {
        assert!(
            project
                .select_unit_test_targets(Some("Unit"), &[name.into()])
                .is_empty(),
            "{name}"
        );
    }
    assert_eq!(
        project.select_unit_test_targets(None, &["Unit".into()])[0].name,
        "Unit"
    );
    assert_eq!(project.select_unit_test_targets(Some("Unit"), &[]).len(), 1);
}

#[test]
fn explicit_target_name_excludes_bundles_with_the_same_product_name() {
    let mut project = scheme_test_project();
    let mut other = project.targets[0].clone();
    other.name = "Other".into();
    other.id = "Other".into();
    project.targets[1].product_name = "Unit".into();
    project.targets.push(other);
    let names = ["Unit".to_owned()];
    let selected = project.select_unit_test_targets(None, &names);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name, "Unit");
    assert!(project.select_ui_test_targets(None, &names).is_empty());
}
