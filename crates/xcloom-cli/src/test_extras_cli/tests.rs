use super::*;
use crate::devux::{StructuredTestReport, TestArgs, TestFailureEntry};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use xcloom_worker::test_flakes::{
    render_flake_summary_human, run_with_flake_retries, run_with_flake_retries_and_persist,
    select_only_failed_from_store, FlakeRetryOptions, TestPassResult,
};

#[test]
fn parse_test_pass_result_extracts_xctest_and_swift_testing_cases() {
    let log = r#"
Test Suite 'All tests' started at 2026-11-22 10:00:00.000
Test Case '-[AuthTests testLogin]' passed (0.014 seconds).
Test Case '-[AuthTests testRefresh]' failed (0.042 seconds).
/repo/Tests/AuthTests.swift:42: error: -[AuthTests testRefresh] : XCTAssertEqual failed: ("200") is not equal to ("401")
Test Case '-[AuthTests testBiometric]' skipped (0.001 seconds).
✔ Test "tokenParsing" passed after 0.003 seconds.
✘ Test "rateLimit" recorded an issue at RateTests.swift:19:5: expected true
"#;
    let parsed = parse_test_pass_result(false, log, 0.25);
    assert!(!parsed.ok);
    assert_eq!(
        parsed.passed_tests,
        vec!["AuthTests/testLogin", "tokenParsing"]
    );
    assert_eq!(
        parsed.failed_tests,
        vec!["AuthTests/testRefresh", "rateLimit"]
    );
    assert_eq!(parsed.skipped_tests, vec!["AuthTests/testBiometric"]);
    assert!(parsed
        .failure_messages
        .get("AuthTests/testRefresh")
        .unwrap()
        .contains("XCTAssertEqual"));
    assert!((parsed.durations_ms["AuthTests/testLogin"] - 14.0).abs() < 0.01);
}

#[test]
fn format_swiftpm_filter_arg_handles_single_and_multiple_ids() {
    assert_eq!(format_swiftpm_filter_arg(&[]), None);
    assert_eq!(
        format_swiftpm_filter_arg(&["AuthTests/testLogin".to_string()]),
        Some(r"(?:^|[./])(?:AuthTests[./]testLogin(?:\([^()]*\))?)(?:[./]|$)".to_string())
    );
    assert_eq!(
        format_swiftpm_filter_arg(&["AuthTests/testA".to_string(), "CartTests/testB".to_string()]),
        Some(r"(?:^|[./])(?:AuthTests[./]testA(?:\([^()]*\))?)(?:[./]|$)|(?:^|[./])(?:CartTests[./]testB(?:\([^()]*\))?)(?:[./]|$)".to_string())
    );
}

#[test]
fn swiftpm_filters_preserve_signatures_and_literal_metacharacters() {
    assert_eq!(
        format_swiftpm_filter_arg(&["App.Tests/Suite/load()".into(), "B/Suite/load(_:)".into()]),
        Some(r"(?:^|[./])(?:App\.Tests[./]Suite[./]load(?:\(\))?)(?:[./]|$)|(?:^|[./])(?:B[./]Suite[./]load\(_:\))(?:[./]|$)".into())
    );
    assert_eq!(
        format_swiftpm_filter_arg(&["Demo/A+B/test[0]".into()]),
        Some(r"(?:^|[./])(?:Demo[./]A\+B[./]test\[0\](?:\([^()]*\))?)(?:[./]|$)".into())
    );
}

#[test]
fn flake_retries_and_only_failed_render_honest_pass_flaky_and_error_when_empty() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path();
    let repo_id = "demo_repo";

    // No history -> clean error for `--only-failed`.
    let err = select_only_failed_from_store(cache, repo_id)
        .expect_err("must error when no prior history exists");
    assert!(format!("{err:#}").contains("no test history found"));

    // Run with 1 retry where testFlaky fails on pass 1 and passes on pass 2.
    let mut attempt = 0u32;
    let (rep, _hist) = run_with_flake_retries_and_persist(
        cache,
        repo_id,
        &FlakeRetryOptions {
            max_retries: 1,
            initial_tests: Vec::new(),
        },
        |_filter| {
            attempt += 1;
            if attempt == 1 {
                Ok(TestPassResult {
                    ok: false,
                    passed_tests: vec!["Suite/testStable".into()],
                    failed_tests: vec!["Suite/testFlaky".into()],
                    duration_ms: 45.0,
                    ..Default::default()
                })
            } else {
                Ok(TestPassResult {
                    ok: true,
                    passed_tests: vec!["Suite/testFlaky".into()],
                    duration_ms: 20.0,
                    ..Default::default()
                })
            }
        },
    )
    .unwrap();

    assert_eq!(flake_status_banner(&rep), "PASS (FLAKY)");
    let human = render_flake_summary_human(&rep);
    assert!(human.contains("status: PASS (FLAKY)"), "{human}");
    assert!(human.contains("Suite/testFlaky"), "{human}");
}

#[test]
fn test_args_from_mcp_maps_workspace_root() {
    let a = test_args_from_mcp(&json!({"workspace_root": " /mono "})).unwrap();
    assert_eq!(a.workspace_root, Some(PathBuf::from("/mono")));
    assert!(test_args_from_mcp(&json!({}))
        .unwrap()
        .workspace_root
        .is_none());
    assert!(test_args_from_mcp(&json!({"workspace_root": 3})).is_err());
}

#[test]
fn test_args_from_mcp_validates_types_strictly() {
    let ok = test_args_from_mcp(&json!({
        "repo_dir": "/tmp/app",
        "affected": "main..HEAD",
        "only_failed": false,
        "retry_flakes": 2,
        "dry_run": true
    }))
    .unwrap();
    assert_eq!(ok.affected.as_deref(), Some("main..HEAD"));
    assert_eq!(ok.retry_flakes, 2);
    assert!(ok.dry_run);

    let ok_bool = test_args_from_mcp(&json!({ "affected": true })).unwrap();
    assert_eq!(ok_bool.affected.as_deref(), Some("HEAD~1..HEAD"));

    assert!(test_args_from_mcp(&json!({ "retry_flakes": "2" })).is_err());
    assert!(test_args_from_mcp(&json!({ "retry_flakes": 11 })).is_err());

    let sim = test_args_from_mcp(&json!({
        "udid": " 7B7B7B7B-1111-4222-8333-944455556666 ",
        "shutdown_after": true
    }))
    .unwrap();
    assert_eq!(sim.udid, "7B7B7B7B-1111-4222-8333-944455556666");
    assert!(sim.shutdown_after);
    assert!(!test_args_from_mcp(&json!({})).unwrap().shutdown_after);
    assert!(test_args_from_mcp(&json!({ "shutdown_after": "yes" })).is_err());
    assert!(test_args_from_mcp(&json!({ "udid": 7 })).is_err());
    assert_eq!(
        test_args_from_mcp(&json!({ "retry_flakes": 10 }))
            .unwrap()
            .retry_flakes,
        10
    );
    assert!(test_args_from_mcp(&json!({ "only_failed": "yes" })).is_err());
    assert!(test_args_from_mcp(&json!({ "dry_run": 1 })).is_err());
}

#[test]
fn canonical_ids_cover_objc_swift_xctest_and_swift_testing_suites() {
    let log = r#"
Test Suite 'All tests' started at 2026-11-22 10:00:00.000
Test Suite 'LegacyObjCTests.xctest' started at 2026-11-22 10:00:00.001
Test Case '-[AuthObjCTests testRefresh]' failed (0.012 seconds).
/repo/Tests/AuthObjCTests.m:31: error: -[AuthObjCTests testRefresh] : XCTAssertTrue failed
Test Suite 'LegacyObjCTests.xctest' failed at 2026-11-22 10:00:00.020
Test Suite 'AppSwiftTests.xctest' started at 2026-11-22 10:00:00.025
Test Case '-[AppSwiftTests.CartTests testTotals]' passed (0.004 seconds).
Test Case '-[AppSwiftTests.CartTests testCheckout]' failed (0.019 seconds).
◇ Suite "RateLimitSuite" started.
✔ Test "burstAllowed()" passed after 0.002 seconds.
✘ Test "rateLimit()" recorded an issue at RateTests.swift:19:5: expected true
✘ Test "rateLimit()" failed after 0.003 seconds with 1 issue.
✘ Suite "RateLimitSuite" failed after 0.005 seconds with 1 issue.
Test Suite 'AppSwiftTests.xctest' failed at 2026-11-22 10:00:00.060
"#;
    let (parsed, st_ids) = parse_test_pass_result_with_meta(false, log, 0.06, None);
    assert_eq!(
        parsed.passed_tests,
        vec![
            "AppSwiftTests/CartTests/testTotals",
            "AppSwiftTests/RateLimitSuite/burstAllowed()",
        ]
    );
    assert_eq!(
        parsed.failed_tests,
        vec![
            "LegacyObjCTests/AuthObjCTests/testRefresh",
            "AppSwiftTests/CartTests/testCheckout",
            "AppSwiftTests/RateLimitSuite/rateLimit()",
        ]
    );
    assert!(st_ids.contains("AppSwiftTests/RateLimitSuite/rateLimit()"));
    assert!(!st_ids.contains("AppSwiftTests/CartTests/testCheckout"));
    assert!(parsed
        .failure_messages
        .get("LegacyObjCTests/AuthObjCTests/testRefresh")
        .unwrap()
        .contains("XCTAssertTrue"));
    assert!(parsed
        .failure_messages
        .get("AppSwiftTests/RateLimitSuite/rateLimit()")
        .unwrap()
        .contains("RateTests.swift:19:5"));

    // xcodebuild receives canonical Target/Class/method for XCTest and Target/Suite/func()
    // for qualified Swift Testing: without the `()` xcodebuild selects no Swift Testing test.
    let xc = format_xcodebuild_filter_args(&parsed.failed_tests, &st_ids);
    assert_eq!(
        xc.only_testing_args,
        vec![
            "LegacyObjCTests/AuthObjCTests/testRefresh",
            "AppSwiftTests/CartTests/testCheckout",
            "AppSwiftTests/RateLimitSuite/rateLimit()",
        ]
    );
    assert!(xc.diagnostics.is_empty());

    // Bare Swift Testing ID without target falls back cleanly instead of passing `-only-testing:rateLimit`.
    let bare_st = BTreeSet::from(["rateLimit".to_string()]);
    let xc_bare = format_xcodebuild_filter_args(&["rateLimit".to_string()], &bare_st);
    assert!(xc_bare.only_testing_args.is_empty());
    assert!(!xc_bare.diagnostics.is_empty());
}

#[test]
fn direct_bundle_scoping_filters_xctest_and_swift_testing_directly() {
    let bundles = vec![
        DirectBundleMeta {
            stem: "AppTests".to_string(),
            target_name: "AppTests".to_string(),
            module_name: "AppTests".to_string(),
            uses_xctest: true,
            uses_swift_testing: true,
            has_test_host: false,
        },
        DirectBundleMeta {
            stem: "CoreTests".to_string(),
            target_name: "CoreTests".to_string(),
            module_name: "CoreTests".to_string(),
            uses_xctest: true,
            uses_swift_testing: false,
            has_test_host: false,
        },
        DirectBundleMeta {
            stem: "HostedTests".to_string(),
            target_name: "HostedTests".to_string(),
            module_name: "HostedTests".to_string(),
            uses_xctest: true,
            uses_swift_testing: true,
            has_test_host: true,
        },
    ];
    let filters = vec![
        "AppTests/AuthTests/testRefresh".to_string(),
        "AppTests/CartTests/testTotal".to_string(),
        "CoreTests.MathTests/testSum".to_string(),
    ];
    let plans = plan_direct_bundle_filters(&bundles, &filters, &BTreeSet::new(), true, true);
    assert_eq!(
        plans,
        vec![
            DirectBundleFilterPlan::Filtered {
                xctest_spec: Some("AuthTests/testRefresh,CartTests/testTotal".to_string()),
                swift_testing_filters: vec![
                    r"(?:^|[./])(?:AppTests[./]AuthTests[./]testRefresh(?:\([^()]*\))?)(?:[./]|$)"
                        .to_string(),
                    r"(?:^|[./])(?:AppTests[./]CartTests[./]testTotal(?:\([^()]*\))?)(?:[./]|$)"
                        .to_string(),
                ],
                diagnostic: None,
            },
            DirectBundleFilterPlan::Filtered {
                xctest_spec: Some("MathTests/testSum".to_string()),
                swift_testing_filters: Vec::new(),
                diagnostic: None,
            },
            DirectBundleFilterPlan::Skip,
        ]
    );

    // Qualified Swift Testing `@Test` filters directly on unhosted bundle (zero fallback!).
    let st_ids = BTreeSet::from(["AppTests/RateSuite/rateLimit()".to_string()]);
    let st_plans = plan_direct_bundle_filters(
        &bundles,
        &["AppTests/RateSuite/rateLimit()".to_string()],
        &st_ids,
        true,
        true,
    );
    assert_eq!(
        st_plans,
        vec![
            DirectBundleFilterPlan::Filtered {
                xctest_spec: None,
                swift_testing_filters: vec![
                    r"(?:^|[./])(?:AppTests[./]RateSuite[./]rateLimit(?:\(\))?)(?:[./]|$)"
                        .to_string()
                ],
                diagnostic: None,
            },
            DirectBundleFilterPlan::Skip,
            DirectBundleFilterPlan::Skip,
        ]
    );

    // Mixed retry (XCTest + Swift Testing in same bundle) filters BOTH cleanly.
    let mixed_plans = plan_direct_bundle_filters(
        &bundles,
        &[
            "AppTests/AuthTests/testRefresh".to_string(),
            "AppTests/RateSuite/rateLimit()".to_string(),
        ],
        &st_ids,
        true,
        true,
    );
    assert_eq!(
        mixed_plans[0],
        DirectBundleFilterPlan::Filtered {
            xctest_spec: Some("AuthTests/testRefresh".to_string()),
            swift_testing_filters: vec![
                r"(?:^|[./])(?:AppTests[./]AuthTests[./]testRefresh(?:\([^()]*\))?)(?:[./]|$)"
                    .to_string(),
                r"(?:^|[./])(?:AppTests[./]RateSuite[./]rateLimit(?:\(\))?)(?:[./]|$)".to_string(),
            ],
            diagnostic: None,
        }
    );

    // Hosted (`TEST_HOST`) Swift Testing bundle filters genuinely when inject dylib exists.
    let hosted_st = BTreeSet::from(["HostedTests/RateSuite/rateLimit()".to_string()]);
    let hosted_plans = plan_direct_bundle_filters(
        &bundles,
        &["HostedTests/RateSuite/rateLimit()".to_string()],
        &hosted_st,
        true,
        true,
    );
    assert_eq!(
        hosted_plans[2],
        DirectBundleFilterPlan::Filtered {
            xctest_spec: None,
            swift_testing_filters: vec![
                r"(?:^|[./])(?:HostedTests[./]RateSuite[./]rateLimit(?:\(\))?)(?:[./]|$)"
                    .to_string()
            ],
            diagnostic: None,
        }
    );
    assert_eq!(hosted_plans[0], DirectBundleFilterPlan::Skip);
    assert_eq!(hosted_plans[1], DirectBundleFilterPlan::Skip);

    // When inject dylib is unavailable, hosted Swift Testing filter refuses with Unsupported
    // instead of silently running the full bundle and reporting a false pass.
    let hosted_unavail = plan_direct_bundle_filters(
        &bundles,
        &["HostedTests/RateSuite/rateLimit()".to_string()],
        &hosted_st,
        true,
        false,
    );
    match &hosted_unavail[2] {
        DirectBundleFilterPlan::Unsupported { reason } => {
            assert!(reason.contains("HostedTests"), "{reason}");
        }
        other => {
            panic!("expected Unsupported for HostedTests without inject dylib, got {other:?}")
        }
    }

    // Bare Swift Testing `@Test` name routes ONLY to Swift Testing bundles, never `-XCTest`.
    let bare_st = BTreeSet::from(["rateLimit".to_string()]);
    let bare_plans =
        plan_direct_bundle_filters(&bundles, &["rateLimit".to_string()], &bare_st, true, true);
    assert_eq!(
        bare_plans[0],
        DirectBundleFilterPlan::Filtered {
            xctest_spec: None,
            swift_testing_filters: vec![
                r"(?:^|[./])(?:rateLimit(?:\([^()]*\))?)(?:[./]|$)".to_string()
            ],
            diagnostic: None,
        }
    );
    assert_eq!(bare_plans[1], DirectBundleFilterPlan::Skip);
    assert_eq!(
        bare_plans[2],
        DirectBundleFilterPlan::Filtered {
            xctest_spec: None,
            swift_testing_filters: vec![
                r"(?:^|[./])(?:rateLimit(?:\([^()]*\))?)(?:[./]|$)".to_string()
            ],
            diagnostic: None,
        }
    );
}

#[test]
fn swift_testing_parser_handles_aka_symbolic_names_and_arrow_skipped() {
    let log = "\
Test Suite 'DemoTests.xctest' started at direct.
◇ Suite \"Custom Suite Display\" (aka 'MathSuite') started.
◇ Test \"Multiplies values\" (aka 'multipliesCorrectly()') started.
✘ Test \"Multiplies values\" (aka 'multipliesCorrectly()') recorded an issue at Tests.swift:9:9: Expectation failed: 3 * 4 == 11
✘ Test \"Multiplies values\" (aka 'multipliesCorrectly()') failed after 0.002 seconds with 1 issue.
➜ Test skippedCheck() skipped: \"demo skip\"
✔ Test addsCorrectly() passed after 0.001 seconds.
✔ Suite \"Custom Suite Display\" (aka 'MathSuite') passed after 0.003 seconds.
Test Suite 'DemoTests.xctest' passed at direct.
";
    let (pass, st_ids) = parse_test_pass_result_with_meta(false, log, 0.1, None);
    assert_eq!(
        pass.passed_tests,
        vec!["DemoTests/MathSuite/addsCorrectly()"]
    );
    assert_eq!(
        pass.failed_tests,
        vec!["DemoTests/MathSuite/multipliesCorrectly()"]
    );
    assert_eq!(
        pass.skipped_tests,
        vec!["DemoTests/MathSuite/skippedCheck()"]
    );
    assert!(st_ids.contains("DemoTests/MathSuite/multipliesCorrectly()"));
    assert!(st_ids.contains("DemoTests/MathSuite/skippedCheck()"));
}

#[test]
fn changed_files_are_rebased_onto_the_confine_root() {
    let td = tempfile::tempdir().unwrap();
    let top = fs::canonicalize(td.path()).unwrap();
    fs::create_dir_all(top.join("apps/a/ios")).unwrap();
    let files = vec![
        "apps/a/ios/App/View.swift".to_string(),
        "packages/Core/Sources/Core/Model.swift".to_string(),
    ];
    // Monorepo root == git root: paths are unchanged.
    assert_eq!(rebase_changed_files(&top, &top, files.clone()), files);
    // Confine root below the git root: paths become relative to it, outside ones drop.
    assert_eq!(
        rebase_changed_files(&top, &top.join("apps/a/ios"), files),
        vec!["App/View.swift".to_string()]
    );
}

#[test]
fn affected_and_filter_intersection_never_drops_filter() {
    let affected = vec!["AppTests".to_string()];
    let all = vec!["AppTests".to_string(), "CoreTests".to_string()];

    // Unqualified class/method scopes onto affected target.
    assert_eq!(
        intersect_affected_and_user_filters(&affected, &all, "AuthTests/testLogin"),
        vec!["AppTests/AuthTests/testLogin"]
    );
    // Target-qualified filter inside affected target is preserved.
    assert_eq!(
        intersect_affected_and_user_filters(&affected, &all, "AppTests/AuthTests/testLogin"),
        vec!["AppTests/AuthTests/testLogin"]
    );
    // Legacy dot form `AppTests.AuthTests/testLogin` is normalized and kept.
    assert_eq!(
        intersect_affected_and_user_filters(&affected, &all, "AppTests.AuthTests/testLogin"),
        vec!["AppTests/AuthTests/testLogin"]
    );
    // Filter targeting an UNAFFECTED target yields empty intersection (honest skip).
    assert!(intersect_affected_and_user_filters(&affected, &all, "CoreTests").is_empty());
    assert!(
        intersect_affected_and_user_filters(&affected, &all, "CoreTests/MathTests/testAdd")
            .is_empty()
    );
}

fn bare_report() -> StructuredTestReport {
    StructuredTestReport {
        ok: true,
        runner: "xcodebuild".to_string(),
        ..Default::default()
    }
}

fn crash(app: &str) -> xcloom_sim::telemetry::SymbolicatedCrashSummary {
    xcloom_sim::telemetry::SymbolicatedCrashSummary {
        ips_path: PathBuf::from(format!("{app}.ips")),
        app_name: app.to_string(),
        exception_summary: "EXC_BREAKPOINT".to_string(),
        faulting_thread: Some(0),
        symbolicated_with_dsym: false,
        top_frames: Vec::new(),
        full_report: None,
    }
}

#[test]
fn passing_retry_keeps_first_pass_incomplete_report_and_crashes() {
    let mut first = bare_report();
    first.ok = false;
    first.completeness.expected = Some(3);
    first.completeness.missing_tests = vec!["AuthTests/testLogout".to_string()];
    first.completeness.report_incomplete = Some("1 of 3 expected tests got no result".to_string());
    first.crashes.push(crash("Host"));

    let mut earlier = EarlierPassProblems::default();
    earlier.record(1, first);
    let mut last = bare_report();
    last.completeness.expected = Some(1);
    last.crashes.push(crash("Retry"));
    earlier.carry_into(&mut last);

    assert!(last.completeness.is_incomplete());
    assert_eq!(
        last.completeness.missing_tests,
        vec!["AuthTests/testLogout"]
    );
    assert_eq!(last.completeness.expected, Some(3));
    assert!(last.diagnostics[0]
        .message
        .starts_with("test_report_incomplete: an earlier pass was incomplete"));
    let apps: Vec<&str> = last.crashes.iter().map(|c| c.app_name.as_str()).collect();
    assert_eq!(apps, vec!["Host", "Retry"]);
}

#[test]
fn retries_keep_initial_scope_and_known_issues_even_when_the_total_is_unknown() {
    for expected in [Some(209), None] {
        let mut first = bare_report();
        first.completeness.expected = expected;
        first.completeness.expected_failures = 1;
        first
            .completeness
            .configuration_results
            .entry("Gold".into())
            .or_default()
            .add(xcloom_core::test_results::Outcome::Skipped);
        let mut retry = bare_report();
        retry.completeness.expected = Some(2);
        let mut earlier = EarlierPassProblems::default();
        earlier.record(1, first);
        earlier.record(2, retry);
        let mut last = bare_report();
        last.completeness.expected = Some(1);
        earlier.carry_into(&mut last);
        assert_eq!(last.completeness.expected, expected);
        assert_eq!(last.completeness.expected_failures, 1);
        assert_eq!(last.completeness.configuration_results["Gold"].skipped, 1);
        assert!(!last.completeness.is_incomplete());
    }
}

#[test]
fn complete_earlier_passes_leave_last_report_untouched() {
    let mut earlier = EarlierPassProblems::default();
    earlier.record(1, bare_report());
    let mut last = bare_report();
    earlier.carry_into(&mut last);
    assert!(!last.completeness.is_incomplete());
    assert!(last.diagnostics.is_empty() && last.crashes.is_empty());
}

#[test]
fn retry_pass_crash_preserves_pass1_file_line_failure_entries() {
    let mut accumulated = BTreeMap::new();
    let pass1_failures = vec![TestFailureEntry {
        test_case: "AppTests/AuthTests/testRefresh".to_string(),
        file: Some("/repo/Tests/AuthTests.swift".to_string()),
        line: Some(42),
        message: "XCTAssertEqual failed: (200) != (401)".to_string(),
        label: None,
    }];
    record_pass_failures(&mut accumulated, &pass1_failures);

    // Pass 2 crashes before emitting any file:line assertion (`latest_failures` is empty
    // or lacks file/line).
    let pass2_crash_failures = vec![TestFailureEntry {
        test_case: "AppTests/AuthTests/testRefresh".to_string(),
        file: None,
        line: None,
        message: "Test Case failed (crash)".to_string(),
        label: None,
    }];
    record_pass_failures(&mut accumulated, &pass2_crash_failures);

    let flake_report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 1,
            initial_tests: Vec::new(),
        },
        {
            let mut n = 0u32;
            move |_| {
                n += 1;
                if n == 1 {
                    Ok(TestPassResult {
                        ok: false,
                        failed_tests: vec!["AppTests/AuthTests/testRefresh".to_string()],
                        ..Default::default()
                    })
                } else {
                    // Pass 2 crashed before reporting pass/fail for the retried test.
                    Ok(TestPassResult {
                        ok: false,
                        ..Default::default()
                    })
                }
            }
        },
    )
    .unwrap();

    let merged = merge_retry_failures(&accumulated, &flake_report, &[]);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].test_case, "AppTests/AuthTests/testRefresh");
    assert_eq!(
        merged[0].file.as_deref(),
        Some("/repo/Tests/AuthTests.swift")
    );
    assert_eq!(merged[0].line, Some(42));
    assert!(merged[0].message.contains("XCTAssertEqual"));
}

#[test]
fn slim_suspect_report_tags_pass_on_stock_failures_and_parses_mcp_flag() {
    let mut rep = bare_report();
    rep.ok = false;
    rep.failed = 2;
    rep.executed = 2;
    rep.failures = vec![
        TestFailureEntry {
            test_case: "AppTests/PushTests/testRegister".to_string(),
            file: None,
            line: None,
            message: "timed out waiting for APNs".to_string(),
            label: None,
        },
        TestFailureEntry {
            test_case: "AppTests/MathTests/testAdd".to_string(),
            file: None,
            line: None,
            message: "expected 4 got 5".to_string(),
            label: None,
        },
    ];

    let suspect = xcloom_sim::classify_slim_vs_stock_rerun(
        &[
            "AppTests/PushTests/testRegister".to_string(),
            "AppTests/MathTests/testAdd".to_string(),
        ],
        &["AppTests/PushTests/testRegister".to_string()],
        &["AppTests/MathTests/testAdd".to_string()],
        false,
    );
    apply_slim_suspect_report(&mut rep, suspect);

    assert!(!rep.ok, "slim_suspect labeling must keep ok=false honestly");
    assert_eq!(rep.failures[0].label.as_deref(), Some("slim_suspect"));
    assert_eq!(rep.failures[1].label, None);
    assert!(rep.slim_suspect.is_some());

    let human = render_test_human_report(&TestArgs::default(), &rep);
    assert!(human.contains("stock_rerun: 1/2 slim_suspect"), "{human}");
    assert!(
        human.contains("[FAIL] [slim_suspect] AppTests/PushTests/testRegister"),
        "{human}"
    );
    assert!(
        human.contains("[FAIL] AppTests/MathTests/testAdd"),
        "{human}"
    );

    let parsed = test_args_from_mcp(&serde_json::json!({
        "rerun_failed_stock": true
    }))
    .unwrap();
    assert!(parsed.rerun_failed_stock);
}

#[test]
fn stock_rerun_detects_actual_slim_state_and_isolates_caller_udid_and_lease() {
    // 1. No simulator (e.g. macOS host tests) -> not slim.
    let mut rep = bare_report();
    assert!(!report_ran_in_slim_mode(&rep));

    // 2. Simulator present, but XCLOOM_SIM_NO_SLIM=1 / stock boot (`slim: false`, `slim_plan: None`) -> not slim.
    rep.simulator = Some(crate::devux::TestSimulatorReport {
        udid: "SIM-STOCK-1".into(),
        booted_by_xcloom: true,
        boot_backend: "sim-boot".into(),
        shut_down: true,
        slim: false,
        ..Default::default()
    });
    assert!(!report_ran_in_slim_mode(&rep));

    // 3. Simulator present with observed/truncated `slim_plan` having `disabled_daemon_count == 0` -> not slim.
    rep.slim_plan = Some(xcloom_sim::SlimPlanSummary {
        mode: "observed".into(),
        disabled_daemon_count: 0,
        ..Default::default()
    });
    assert!(!report_ran_in_slim_mode(&rep));

    // 4. Simulator present with `disabled_daemon_count > 0` -> slim.
    rep.slim_plan = Some(xcloom_sim::SlimPlanSummary {
        mode: "observed".into(),
        disabled_daemon_count: 140,
        ..Default::default()
    });
    assert!(report_ran_in_slim_mode(&rep));

    // 5. `build_stock_rerun_args` clears caller's slim `--udid` and `--lease-token`, skips
    //    pre-existing warm caller leases, preserves pass-1 simulator device/runtime parity,
    //    and forces an isolated stock run that shuts down its temporary simulator afterwards.
    let base = TestArgs {
        udid: "CALLER-SLIM-UDID".into(),
        lease_token: Some("tok-caller-secret".into()),
        keep_sim: true,
        shutdown_after: false,
        stock: false,
        rerun_failed_stock: true,
        retry_flakes: 3,
        only_testing: vec!["AppTests".into()],
        ..TestArgs::default()
    };
    let failed = vec!["AppTests/PushTests/testRegister".to_string()];
    let swift_ids = BTreeSet::from(["AppTests/PushTests/testRegister".to_string()]);
    let pass1_kept = crate::devux::TestSimulatorReport {
        udid: "CALLER-SLIM-UDID".into(),
        device_name: Some("iPad Pro 13-inch (M4)".into()),
        runtime: Some("iOS.27.3".into()),
        booted_by_xcloom: false,
        boot_backend: "already-booted".into(),
        shut_down: false,
        slim: true,
        ..Default::default()
    };
    let stock = build_stock_rerun_args(&base, Some(&pass1_kept), &failed, &swift_ids);
    assert!(stock.stock);
    assert!(!stock.rerun_failed_stock);
    assert_eq!(stock.retry_flakes, 0);
    assert!(
        stock.udid.is_empty(),
        "stock rerun must clear caller's slim --udid"
    );
    assert!(
        stock.lease_token.is_none(),
        "stock rerun must clear caller's --lease-token"
    );
    assert!(
        !stock.keep_sim,
        "stock rerun must not keep temporary stock sim"
    );
    assert!(
        stock.shutdown_after,
        "stock rerun must shut down its temporary stock sim"
    );
    assert!(
        stock.skip_warm_caller_lease,
        "stock rerun must bypass pre-existing warm caller leases"
    );
    assert_eq!(stock.device_type.as_deref(), Some("ipad"));
    assert_eq!(stock.runtime.as_deref(), Some("iOS.27.3"));
    assert!(stock.only_testing.is_empty());
    assert_eq!(stock.filter, failed);
    assert_eq!(stock.extra_filters, failed);

    // 6. When pass 1 shut down its simulator, exact device model and runtime are preserved;
    //    explicit caller `--device-type` / `--runtime` overrides are never overwritten.
    let pass1_shutdown = crate::devux::TestSimulatorReport {
        udid: "SIM-DUO-1".into(),
        device_name: Some("iPhone Duo".into()),
        runtime: Some("iOS.27.3".into()),
        shut_down: true,
        slim: true,
        ..Default::default()
    };
    let stock_exact = build_stock_rerun_args(&base, Some(&pass1_shutdown), &failed, &swift_ids);
    assert_eq!(stock_exact.device_type.as_deref(), Some("iPhone Duo"));
    assert_eq!(stock_exact.runtime.as_deref(), Some("iOS.27.3"));
    assert_eq!(
        format_simulator_identity(&pass1_shutdown),
        "iPhone Duo (iOS.27.3, SIM-DUO-1)"
    );

    let mut explicit = base.clone();
    explicit.device_type = Some("iphone-se".into());
    explicit.runtime = Some("26.2".into());
    let stock_explicit =
        build_stock_rerun_args(&explicit, Some(&pass1_shutdown), &failed, &swift_ids);
    assert_eq!(stock_explicit.device_type.as_deref(), Some("iphone-se"));
    assert_eq!(stock_explicit.runtime.as_deref(), Some("26.2"));
}

#[tokio::test]
async fn affected_worktree_distinguishes_local_edits_range_and_empty_plan() {
    use crate::scanner::tests::{committed_repo, git};
    let (_td, repo, _) = committed_repo(&[
        (
            "Package.swift",
            concat!(
                "// swift-tools-version: 5.9\nimport PackageDescription\n",
                "let package = Package(name: \"Pair\", targets: [",
                ".target(name: \"A\"), .target(name: \"B\"), ",
                ".testTarget(name: \"ATests\", dependencies: [\"A\"]), ",
                ".testTarget(name: \"BTests\", dependencies: [\"B\"])])\n"
            ),
        ),
        ("Sources/A/A.swift", "public let a = 1"),
        ("Sources/B/B.swift", "public let b = 1"),
        ("Tests/ATests/A.swift", "import XCTest"),
        ("Tests/BTests/B.swift", "import XCTest"),
    ]);
    fs::write(repo.join("Tests/ATests/A.swift"), "import A").unwrap();
    git(&repo, &["commit", "-qam", "only A"]);
    let mut args = test_args_from_mcp(&json!({
        "repo_dir": repo, "affected_worktree": true, "dry_run": true
    }))
    .unwrap();
    let empty = execute_test_with_extras(&args).await.unwrap();
    assert!(empty.ok && empty.dry_run && empty.would_run.is_empty());
    assert_eq!(empty.runner, "affected-skip");
    assert!(empty.diagnostics[0].message.contains("No changed files"));
    assert_eq!(empty.platform.as_deref(), Some("macos"));
    assert!(!render_test_human_report(&args, &empty).contains("all tests"));
    args.dry_run = false;
    let skipped = execute_test_with_extras(&args).await.unwrap();
    assert!(!skipped.ok && skipped.executed == 0);
    assert_eq!(skipped.to_json_document().unwrap()["platform"], "macos");
    assert_eq!(
        skipped.to_json_document().unwrap()["error"]["code"],
        "no_affected_tests"
    );
    assert!(render_test_human_report(&args, &skipped).contains("[NOT RUN]"));
    args.dry_run = true;
    fs::write(repo.join("Sources/B/B.swift"), "public let b = 2").unwrap();
    let local = execute_test_with_extras(&args)
        .await
        .unwrap()
        .affected_tests
        .unwrap();
    assert!(local.worktree && local.git_range.is_none());
    assert_eq!(local.report.affected_targets, ["BTests"]);
    args.filter = vec!["ATests".into()];
    let disjoint = execute_test_with_extras(&args).await.unwrap();
    assert_eq!(disjoint.runner, "affected-skip");
    assert!(disjoint.diagnostics[0].message.contains("filters"));
    args.filter.clear();
    args.affected = Some("HEAD~1..HEAD".into());
    let combined = execute_test_with_extras(&args)
        .await
        .unwrap()
        .affected_tests
        .unwrap();
    assert_eq!(combined.report.affected_targets, ["ATests", "BTests"]);
    assert_eq!(combined.git_range.as_deref(), Some("HEAD~1..HEAD"));
    assert!(combined.worktree);
    args.affected_worktree = false;
    let committed = execute_test_with_extras(&args)
        .await
        .unwrap()
        .affected_tests
        .unwrap();
    assert_eq!(committed.report.affected_targets, ["ATests"]);
    args.only_failed = true;
    let err = execute_test_with_extras(&args).await.unwrap_err();
    assert!(err.to_string().contains("--only-failed"));
}

#[test]
fn worktree_changes_preserve_both_rename_paths_and_hidden_inputs() {
    use crate::scanner::tests::{committed_repo, git};
    let (_td, repo, _) = committed_repo(&[
        ("old.swift", "a"),
        ("staged.swift", "b"),
        ("deleted.swift", "c"),
        ("hidden.swift", "d"),
    ]);
    git(&repo, &["mv", "old.swift", "new file.swift"]);
    fs::write(repo.join("staged.swift"), "edited").unwrap();
    git(&repo, &["add", "staged.swift"]);
    git(
        &repo,
        &["update-index", "--assume-unchanged", "hidden.swift"],
    );
    fs::write(repo.join("hidden.swift"), "edited").unwrap();
    fs::remove_file(repo.join("deleted.swift")).unwrap();
    fs::create_dir(repo.join(".build")).unwrap();
    fs::write(repo.join(".build/ignored.swift"), "").unwrap();
    fs::write(repo.join("new\ninput.swift"), "new").unwrap();
    let stamp = xcloom_worker::GEN_STAMP_FILENAME;
    fs::write(repo.join(stamp), "generated").unwrap();
    let mut paths = crate::scanner::worktree_changed_paths(&repo, &repo).unwrap();
    paths.sort();
    assert_eq!(
        paths,
        [
            "deleted.swift",
            "hidden.swift",
            "new\ninput.swift",
            "new file.swift",
            "old.swift",
            "staged.swift"
        ]
    );
    git(&repo, &["add", "-f", stamp]);
    assert!(crate::scanner::worktree_changed_paths(&repo, &repo)
        .unwrap()
        .iter()
        .any(|p| p == stamp));
}

#[tokio::test]
async fn affected_scheme_uses_requested_platform_unless_named() {
    let scheme = |name: &str| {
        format!(
            r#"<Scheme version="1.7"><TestAction><Testables>
        <TestableReference skipped="NO"><BuildableReference BuildableName="{name}.xctest"
        BlueprintName="{name}" ReferencedContainer="container:Ledger.xcodeproj"/>
        </TestableReference></Testables></TestAction></Scheme>"#
        )
    };
    let (_td, repo, _) = crate::scanner::tests::committed_repo(&[
        (
            "Ledger.xcodeproj/project.pbxproj",
            r#"{
            archiveVersion = 1; objectVersion = 56;
            objects = {
                G = { isa = PBXGroup; children = (F,); sourceTree = "<group>"; };
                CFG = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SWIFT_VERSION = 5.0; }; };
                CL = { isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
                F = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Check.swift; sourceTree = "<group>"; };
                B = { isa = PBXBuildFile; fileRef = F; };
                S = { isa = PBXSourcesBuildPhase; files = (B,); };
                M = { isa = PBXNativeTarget; buildConfigurationList = CL; name = DesktopTests; productType = "com.apple.product-type.bundle.unit-test"; buildPhases = (S,); };
                I = { isa = PBXNativeTarget; buildConfigurationList = CL; name = PhoneTests; productType = "com.apple.product-type.bundle.unit-test"; buildPhases = (); };
                P = { isa = PBXProject; mainGroup = G; buildConfigurationList = CL; targets = (M, I,); };
            };
            rootObject = P;
        }"#,
        ),
        (
            "Ledger.xcodeproj/xcshareddata/xcschemes/Ledger macOS.xcscheme",
            &scheme("DesktopTests"),
        ),
        (
            "Ledger.xcodeproj/xcshareddata/xcschemes/Ledger iOS.xcscheme",
            &scheme("PhoneTests"),
        ),
        ("Check.swift", "import XCTest"),
        (".xcloom.json", r#"{"platform":"macos"}"#),
    ]);
    let repo = crate::project_detect::resolve_repo_dir(&repo).unwrap();
    fs::write(repo.join("Check.swift"), "import XCTest\n").unwrap();
    let from_config = test_args_from_mcp(&json!({
        "repo_dir": repo, "dry_run": true, "engine": "xcodebuild", "affected_worktree":true,
    }))
    .unwrap();
    let plan = execute_test_with_extras(&from_config).await.unwrap();
    assert_eq!(plan.platform.as_deref(), Some("macos"));
    let affected = plan.affected_tests.unwrap();
    assert_eq!(affected.scheme.as_deref(), Some("Ledger macOS"));
    assert_eq!(affected.report.affected_targets, ["DesktopTests"]);
    for (platform, hint, selected) in [
        ("macos", "", true),
        ("ios-simulator", "", false),
        ("macos", "Ledger iOS", false),
        ("ios-simulator", "Ledger macOS", true),
    ] {
        let args = test_args_from_mcp(&json!({
            "repo_dir": repo, "affected_worktree": true, "platform": platform, "scheme": hint,
            "engine": "xcodebuild", "dry_run": true,
        }))
        .unwrap();
        let sel = execute_test_with_extras(&args)
            .await
            .unwrap()
            .affected_tests
            .unwrap();
        assert_eq!(sel.report.changed_files_analyzed, 1);
        if selected {
            assert_eq!(sel.scheme.as_deref(), Some("Ledger macOS"));
            assert_eq!(sel.report.affected_targets, ["DesktopTests"], "{sel:?}");
        } else {
            assert_eq!(sel.scheme.as_deref(), Some("Ledger iOS"));
            assert!(sel.report.affected_targets.is_empty());
            assert_eq!(sel.not_in_scheme[0].target, "DesktopTests");
        }
    }
}

#[tokio::test]
async fn configured_test_platform_is_used_unless_overridden() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path();
    let config = repo.join(".xcloom.json");
    fs::write(repo.join("Package.swift"), "// swift-tools-version: 6.0").unwrap();
    let mut args = test_args_from_mcp(&json!({
        "repo_dir": repo, "dry_run": true, "engine": "xcodebuild",
    }))
    .unwrap();
    for (configured, explicit, dest, engine) in [
        ("", "", "macos", "swiftpm"),
        ("ios", "", "ios-simulator", "xcodebuild"),
        ("ios-simulator", "macos", "macos", "swiftpm"),
        ("macos", "ios-simulator", "ios-simulator", "xcodebuild"),
    ] {
        fs::write(&config, json!({"platform": configured}).to_string()).unwrap();
        args.platform = explicit.to_string();
        let plan = execute_test_with_extras(&args).await.unwrap();
        assert_eq!(
            plan.platform.as_deref(),
            Some(dest),
            "{configured}/{explicit}"
        );
        if cfg!(target_os = "macos") {
            assert_eq!(plan.engine.as_deref(), Some(engine));
        } else {
            assert_eq!(plan.engine.as_deref(), Some("swiftpm"));
        }
    }
    args.platform = "ios".into();
    let invalid = execute_test_with_extras(&args).await.unwrap_err();
    assert!(invalid.to_string().contains("ios-simulator"));
    args.platform.clear();
    for unsupported in ["watchos", "macoss"] {
        fs::write(&config, json!({"platform": unsupported}).to_string()).unwrap();
        let err = execute_test_with_extras(&args).await.unwrap_err();
        assert!(format!("{err:#}").contains(unsupported));
    }
}

#[test]
fn retry_artifacts_preserve_original_numbers_and_last_pass() {
    use xcloom_core::test_results::TestRunDir;
    let temp = tempfile::tempdir().unwrap();
    let recorded = |message: &str| {
        let mut dir = TestRunDir::create(temp.path(), 20).unwrap();
        dir.write_raw_log(message).unwrap();
        let mut rep = bare_report();
        rep.completeness.artifacts = Some(dir.artifacts());
        rep
    };
    let mut earlier = EarlierPassProblems::default();
    let first = recorded("assertion failed");
    let third = recorded("second failure");
    let mut last = recorded("passed");
    assert!(last
        .to_json_document()
        .unwrap()
        .get("previous_attempt_artifacts")
        .is_none());
    earlier.record(1, first);
    earlier.record(2, bare_report());
    earlier.record(3, third);
    earlier.carry_into(&mut last);
    let doc = last.to_json_document().unwrap();
    let prior = &doc["previous_attempt_artifacts"];
    let raw = |v: &serde_json::Value| fs::read_to_string(v["raw_log"].as_str().unwrap()).unwrap();
    assert!(prior.is_object(), "retry report lost the earlier artifacts");
    assert_eq!(raw(&prior["1"]), "assertion failed");
    assert!(prior.get("2").is_none());
    assert_eq!(raw(&prior["3"]), "second failure");
    assert!(prior.get("4").is_none());
    assert_eq!(raw(&doc["artifacts"]), "passed");
}

#[test]
fn retry_artifacts_stay_live_until_the_report_is_delivered() {
    use xcloom_core::test_results::TestRunDir;
    let cache = tempfile::tempdir().unwrap();
    let record = |message: &str| {
        let mut dir = TestRunDir::create(cache.path(), 2).unwrap();
        let log = dir.write_raw_log(message).unwrap();
        let mut report = bare_report();
        report.completeness.artifacts = Some(dir.artifacts());
        report.retained_runs.push(dir);
        (report, log)
    };
    let (first, original) = record("failed");
    let (mut last, retry) = record("passed");
    let churn = || {
        for _ in 0..4 {
            TestRunDir::create(cache.path(), 2).unwrap();
        }
    };
    churn();
    assert!(original.is_file() && retry.is_file());
    let mut earlier = EarlierPassProblems::default();
    earlier.record(1, first);
    earlier.carry_into(&mut last);
    churn();
    let doc = last.to_json_document().unwrap();
    assert_eq!(
        doc["previous_attempt_artifacts"]["1"]["raw_log"],
        json!(original)
    );
    assert_eq!(doc["artifacts"]["raw_log"], json!(retry));
    assert_eq!(fs::read_to_string(&original).unwrap(), "failed");
    assert_eq!(fs::read_to_string(&retry).unwrap(), "passed");
    drop(last);
    churn();
    assert!(!original.exists() && !retry.exists());
}

#[test]
fn artifactless_retry_never_advertises_an_earlier_log_as_its_own() {
    let tmp = tempfile::tempdir().unwrap();
    let mut dir = xcloom_core::test_results::TestRunDir::create(tmp.path(), 2).unwrap();
    let log = dir.write_raw_log("partial run").unwrap();
    let mut initial = bare_report();
    initial.completeness.artifacts = Some(dir.artifacts());
    initial.completeness.report_incomplete = Some("missing result".into());
    let mut previous = EarlierPassProblems::default();
    previous.record(1, initial);
    let mut last = bare_report();
    previous.carry_into(&mut last);
    let json = last.to_json_document().unwrap();
    assert_eq!(json["error"]["code"], "test_report_incomplete");
    assert!(json.get("artifacts").is_none());
    assert_eq!(
        json["previous_attempt_artifacts"]["1"]["raw_log"],
        json!(log)
    );
}

#[tokio::test]
async fn affected_generation_precedes_the_graph_but_not_git_validation() {
    let (_tmp, repo, _) = crate::scanner::tests::committed_repo(&[
        (
            ".xcloom.json",
            r#"{"project":"Generated.xcodeproj","project_generator":"echo invoked > marker; exit 23","platform":"macos"}"#,
        ),
        ("Test.swift", "import XCTest"),
    ]);
    fs::write(repo.join("Test.swift"), "import XCTest\n").unwrap();
    let mut args = test_args_from_mcp(&json!({
        "repo_dir":repo, "affected_worktree":true, "dry_run":true
    }))
    .unwrap();
    let marker = repo.join("marker");
    let plan = execute_test_with_extras(&args).await.unwrap_err();
    assert!(!marker.exists());
    assert_eq!(
        crate::output::error_code(&plan),
        "affected_generation_required"
    );
    args.dry_run = false;
    args.affected = Some("no-such-base..HEAD".into());
    let invalid = execute_test_with_extras(&args).await.unwrap_err();
    assert!(invalid.to_string().contains("git diff"));
    assert!(!marker.exists());
    args.affected = None;
    args.untrusted_pr = true;
    let err = execute_test_with_extras(&args).await.unwrap_err();
    assert_eq!(
        crate::output::error_code(&err),
        "affected_graph_unavailable"
    );
    assert!(!marker.exists());
    args.untrusted_pr = false;
    let err = execute_test_with_extras(&args).await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "generator_failed");
    assert_eq!(fs::read_to_string(marker).unwrap().trim(), "invoked");
}

#[tokio::test]
async fn affected_selection_distinguishes_a_project_without_test_targets() {
    let (_temp, repo, _) = crate::scanner::tests::committed_repo(&[
        (
            "Package.swift",
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Only\", targets: [.target(name: \"Only\")])\n",
        ),
        ("Sources/Only/Only.swift", "public let answer = 40"),
    ]);
    fs::write(
        repo.join("Sources/Only/Only.swift"),
        "public let answer = 42",
    )
    .unwrap();
    let args = test_args_from_mcp(&json!({"repo_dir":repo,"affected_worktree":true})).unwrap();
    let report = execute_test_with_extras(&args).await.unwrap();
    assert!(!report.ok && report.executed == 0);
    let mut doc = report.to_json_document().unwrap();
    assert_eq!(doc["affected_tests"]["changed_files_analyzed"], 1);
    assert_eq!(doc["affected_tests"]["all_test_targets"], json!([]));
    let err = doc["error"].as_object_mut().unwrap();
    assert_eq!(err["code"], "no_affected_tests");
    crate::error_guidance::complete_error_object(err, Some("test"));
    assert!(err["message"].as_str().unwrap().contains("No test targets"));
    assert!(!err["next_command"].as_str().unwrap().contains("full suite"));
    assert!(render_test_human_report(&args, &report).contains("No test targets"));
}

#[tokio::test]
async fn affected_empty_fails_closed_by_default_and_passes_with_allow_empty() {
    use crate::scanner::tests::{committed_repo, git};
    let (_td, repo, _) = committed_repo(&[
        (
            "Package.swift",
            concat!(
                "// swift-tools-version: 5.9\nimport PackageDescription\n",
                "let package = Package(name: \"Docs\", targets: [",
                ".target(name: \"App\"), ",
                ".testTarget(name: \"AppTests\", dependencies: [\"App\"]), ",
                ".testTarget(name: \"OtherTests\")])\n"
            ),
        ),
        ("Sources/App/App.swift", "public let app = 1"),
        ("Tests/AppTests/AppTests.swift", "import XCTest"),
        ("Tests/OtherTests/OtherTests.swift", "import XCTest"),
        ("README.md", "# Docs\n"),
    ]);
    // Docs-only commit: changed_files_analyzed == 1, affected_targets == [].
    fs::write(repo.join("README.md"), "# Updated docs\n").unwrap();
    git(&repo, &["commit", "-qam", "docs only"]);

    // Default (allow_empty == false): fails closed with ok == false and no_affected_tests.
    let fail_args = test_args_from_mcp(&json!({
        "repo_dir": repo,
        "affected": "HEAD~1..HEAD",
    }))
    .unwrap();
    assert!(!fail_args.allow_empty);
    let failed = execute_test_with_extras(&fail_args).await.unwrap();
    assert!(!failed.ok);
    assert_eq!(failed.runner, "affected-skip");
    assert_eq!(failed.executed, 0);
    assert_eq!(failed.diagnostics[0].severity, "error");
    assert!(
        failed.diagnostics[0].message.contains("--allow-empty"),
        "diagnostic should mention --allow-empty: {}",
        failed.diagnostics[0].message
    );
    let mut fail_doc = failed.to_json_document().unwrap();
    let err = fail_doc["error"].as_object_mut().unwrap();
    assert_eq!(err["code"], "no_affected_tests");
    crate::error_guidance::complete_error_object(err, Some("test"));
    assert!(
        err["next_command"]
            .as_str()
            .unwrap()
            .contains("--allow-empty"),
        "guidance should mention --allow-empty: {err:?}"
    );
    assert!(render_test_human_report(&fail_args, &failed).contains("[NOT RUN]"));

    // Opt-in (allow_empty == true): exits 0 (ok == true) with warning diagnostic and affected-skip.
    let allow_args = test_args_from_mcp(&json!({
        "repo_dir": repo,
        "affected": "HEAD~1..HEAD",
        "allow_empty": true,
    }))
    .unwrap();
    assert!(allow_args.allow_empty);
    let allowed = execute_test_with_extras(&allow_args).await.unwrap();
    assert!(allowed.ok);
    assert!(!allowed.dry_run);
    assert_eq!(allowed.runner, "affected-skip");
    assert_eq!(allowed.executed, 0);
    assert_eq!(allowed.diagnostics[0].severity, "warning");
    let allow_doc = allowed.to_json_document().unwrap();
    assert_eq!(allow_doc["ok"], true);
    assert!(
        allow_doc.get("error").is_none(),
        "allowed empty affected run must not attach error object: {allow_doc}"
    );
    assert!(render_test_human_report(&allow_args, &allowed).contains("[SKIP]"));

    // Negative check (N2): when code IS affected (`AppTests`) but an explicit `--filter OtherTests`
    // matches no affected target, `--allow-empty` MUST NOT mask the filter mismatch as success.
    fs::write(repo.join("Sources/App/App.swift"), "public let app = 2").unwrap();
    git(&repo, &["commit", "-qam", "code change"]);
    let mismatch_args = test_args_from_mcp(&json!({
        "repo_dir": repo,
        "affected": "HEAD~1..HEAD",
        "filter": ["OtherTests"],
        "allow_empty": true,
    }))
    .unwrap();
    let mismatch = execute_test_with_extras(&mismatch_args).await.unwrap();
    assert!(
        !mismatch.ok,
        "--allow-empty must stay fail-closed when --filter misses affected targets"
    );
    assert_eq!(mismatch.diagnostics[0].severity, "error");
}
