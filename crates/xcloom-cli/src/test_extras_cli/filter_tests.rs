use super::*;
use crate::devux::TestArgs;
use std::collections::BTreeSet;
use std::path::Path;
use xcloom_core::test_results::console;

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn filter_token_resolution_accepts_bare_method_and_unique_prefix_only() {
    let recorded = ids(&[
        "AppTests/AuthTests/testLogin",
        "AppTests/AuthTests/testLogout",
        "AppTests/CartTests/testCheckout",
        "AppTests/CartTests/testCheckoutWithCoupon",
        "Sample Suite/Totals add up across currencies",
    ]);

    // Names a recorded test or scope: unchanged.
    for t in [
        "AppTests",
        "AppTests/AuthTests",
        "AppTests/AuthTests/testLogin",
    ] {
        assert_eq!(
            resolve_filter_token(t, &recorded),
            FilterTokenResolution::AsGiven,
            "{t}"
        );
    }
    // Bare method, id without its target, truncated leaf, Swift Testing display-name prefix.
    for (t, want) in [
        ("testLogin", "AppTests/AuthTests/testLogin"),
        ("testLogin()", "AppTests/AuthTests/testLogin"),
        ("AuthTests/testLogout", "AppTests/AuthTests/testLogout"),
        (
            "CartTests/testCheckoutW",
            "AppTests/CartTests/testCheckoutWithCoupon",
        ),
        (
            "Totals add up",
            "Sample Suite/Totals add up across currencies",
        ),
    ] {
        assert_eq!(
            resolve_filter_token(t, &recorded),
            FilterTokenResolution::Unique(want.to_string()),
            "{t}"
        );
    }
    // Several matches, or nothing.
    assert_eq!(
        resolve_filter_token("testLog", &recorded),
        FilterTokenResolution::Candidates(ids(&[
            "AppTests/AuthTests/testLogin",
            "AppTests/AuthTests/testLogout"
        ]))
    );
    // A class name without its target selects the class (never collapsed onto one test).
    assert_eq!(
        resolve_filter_token("AuthTests", &recorded),
        FilterTokenResolution::Scopes(ids(&["AppTests/AuthTests"]))
    );
    assert_eq!(
        resolve_filter_token("NoSuchTest", &recorded),
        FilterTokenResolution::Candidates(Vec::new())
    );
    assert_eq!(
        resolve_filter_token("testLogin", &[]),
        FilterTokenResolution::AsGiven
    );

    let (resolved, notes) = resolve_user_filters(&ids(&["testLogout", "NoSuchTest"]), &recorded);
    assert_eq!(
        resolved,
        ids(&["AppTests/AuthTests/testLogout", "NoSuchTest"])
    );
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("`testLogout`"), "{}", notes[0]);
}

#[test]
fn class_or_suite_without_target_expands_to_recorded_scopes() {
    let recorded = ids(&[
        "AppTests/ParserTests/testZero",
        "AppTests/ParserTests/testOne",
        "UITests/ParserTests/testTap",
        "AppTests/Outer/Inner/check()",
        "AppTests/ParserTestsExtra/testTwo",
    ]);
    assert_eq!(
        resolve_filter_token("ParserTests", &recorded),
        FilterTokenResolution::Scopes(ids(&["AppTests/ParserTests", "UITests/ParserTests"]))
    );
    assert_eq!(
        resolve_filter_token("Inner", &recorded),
        FilterTokenResolution::Scopes(ids(&["AppTests/Outer/Inner"]))
    );
    assert_eq!(
        resolve_filter_token("Outer/Inner", &recorded),
        FilterTokenResolution::Scopes(ids(&["AppTests/Outer/Inner"]))
    );
    let (resolved, notes) = resolve_user_filters(&ids(&["ParserTests", "testTwo"]), &recorded);
    assert_eq!(
        resolved,
        ids(&[
            "AppTests/ParserTests",
            "UITests/ParserTests",
            "AppTests/ParserTestsExtra/testTwo"
        ])
    );
    assert_eq!(notes.len(), 2);
    assert!(notes[0].contains("`AppTests/ParserTests`"), "{}", notes[0]);
}

#[test]
fn zero_test_message_names_the_selection_and_lists_ids() {
    let recorded: Vec<String> = (0..10).map(|i| format!("AppTests/T/test{i}")).collect();
    let msg =
        zero_tests_selected_message("`--filter NoSuchTest`", &ids(&["NoSuchTest"]), &recorded);
    assert!(
        msg.starts_with("`--filter NoSuchTest` matched 0 tests"),
        "{msg}"
    );
    assert!(msg.contains("`AppTests/T/test0`"), "{msg}");
    assert!(msg.contains("(and 2 more)"), "{msg}");

    let ambiguous = ids(&["AppTests/A/testLogin", "AppTests/B/testLogin"]);
    let msg = zero_tests_selected_message("`--filter testLogin`", &ids(&["testLogin"]), &ambiguous);
    assert!(msg.contains("could mean several recorded tests"), "{msg}");
    assert!(msg.contains("`AppTests/B/testLogin`"), "{msg}");

    let msg = zero_tests_selected_message("`--filter X`", &ids(&["X"]), &[]);
    assert!(msg.contains("no test ids are recorded"), "{msg}");
}

#[test]
fn parameterized_swift_testing_result_after_zero_width_space_counts_once() {
    // xcodebuild output: per-argument case lines, then the result line prefixed with U+200B.
    let raw = "\
◇ Suite \"Pitch\" started.\n\
◇ Test \"tracks sine waves\" started.\n\
◇ Test case passing 1 argument frequency → 220.0 to \"tracks sine waves\" started.\n\
\u{200B}◇ Test case passing 1 argument frequency → 440.0 to \"tracks sine waves\" started.\n\
\u{200B}✔ Test \"tracks sine waves\" with 2 test cases passed after 0.008 seconds.\n\
◇ Test \"ignores noise\" started.\n\
✔ Test \"ignores noise\" passed after 0.001 seconds.\n\
✔ Suite \"Pitch\" passed after 0.010 seconds.\n\
✔ Test run with 2 tests in 1 suite passed after 0.011 seconds.\n";
    assert_eq!(console::clean_line("\u{200B}✔ Test x "), "✔ Test x");
    let pass = parse_test_pass_result(true, raw, 0.1);
    assert_eq!(
        pass.passed_tests,
        ids(&["Pitch/tracks sine waves", "Pitch/ignores noise"])
    );
    let rep = crate::devux::parse_test_output("xcodebuild", true, raw, 0.1, Vec::new(), None);
    assert_eq!((rep.passed, rep.failed, rep.executed), (2, 0, 2));
}

#[test]
fn failed_run_without_test_failures_prints_its_error_diagnostics() {
    let raw = "\
Testing failed:\n\
\tTests in the target “NoSuchTest” can’t be run because “NoSuchTest” isn’t a member of the specified test plan or scheme.\n\
** TEST FAILED **\n";
    let rep = crate::devux::parse_test_output("xcodebuild", false, raw, 1.0, Vec::new(), None);
    assert!(runner_reported_unknown_test_target(&rep));
    let txt = render_test_human_report(&TestArgs::default(), &rep);
    assert!(
        txt.starts_with("xcloom test [FAIL] (xcodebuild): 0 passed"),
        "{txt}"
    );
    assert!(
        txt.contains("  [ERROR] Tests in the target “NoSuchTest” can’t be run"),
        "{txt}"
    );

    // A passing run prints no diagnostics block.
    let ok = crate::devux::parse_test_output(
        "xcodebuild",
        true,
        "✔ Test \"a\" passed after 0.001 seconds.\n",
        0.1,
        Vec::new(),
        None,
    );
    assert!(!render_test_human_report(&TestArgs::default(), &ok).contains("[ERROR]"));
}

/// xcodebuild's Swift Testing block for an unfiltered run: no bundle line, display names only.
const XCODEBUILD_SWIFT_TESTING_LOG: &str = "\
Test Suite 'All tests' started at 2026-11-24 10:00:00.000.\n\
Test Suite 'All tests' passed at 2026-11-24 10:00:00.001.\n\
◇ Test run started.\n\
◇ Suite \"Sample Core & Runtime\" started.\n\
✔ Test \"Routes sample://item/<id> into Detail\" passed after 0.001 seconds.\n\
✘ Test \"day 1 / day 2 parity\" recorded an issue at SampleTests.swift:20:9: Expectation failed\n\
✘ Test \"day 1 / day 2 parity\" failed after 0.002 seconds with 1 issue.\n\
✘ Suite \"Sample Core & Runtime\" failed after 0.004 seconds with 1 issue.\n\
✘ Test run with 2 tests in 1 suite failed after 0.005 seconds with 1 issue.\n";

#[test]
fn swift_testing_ids_use_declared_function_names_and_target() {
    let mut index = crate::swift_testing_index::SwiftTestingIndex::default();
    index.add_source(
        "@Suite(\"Sample Core & Runtime\") struct SampleCoreTests {\n\
         @Test(\"Routes sample://item/<id> into Detail\") func deepLinkRouting() {}\n\
         @Test(\"day 1 / day 2 parity\") func parity() {}\n}\n",
        "SampleTests/SampleCoreTests.swift",
    );
    index.set_file_targets(&[(
        "SampleTests/SampleCoreTests.swift".to_string(),
        "SampleTests".to_string(),
    )]);
    let (pass, st_ids) =
        parse_test_pass_result_with_meta(false, XCODEBUILD_SWIFT_TESTING_LOG, 0.1, Some(&index));
    assert_eq!(
        pass.passed_tests,
        ids(&["SampleTests/SampleCoreTests/deepLinkRouting()"])
    );
    assert_eq!(
        pass.failed_tests,
        ids(&["SampleTests/SampleCoreTests/parity()"])
    );
    assert!(st_ids.contains("SampleTests/SampleCoreTests/parity()"));
    let rep = crate::devux::parse_test_output(
        "xcodebuild",
        false,
        XCODEBUILD_SWIFT_TESTING_LOG,
        0.1,
        Vec::new(),
        Some(&index),
    );
    assert_eq!(
        rep.failures[0].test_case,
        "SampleTests/SampleCoreTests/parity()"
    );

    // Without the declarations the printed names stay whole: `/` is escaped, spaces and the
    // suite are kept.
    let pass = parse_test_pass_result(false, XCODEBUILD_SWIFT_TESTING_LOG, 0.1);
    assert_eq!(
        pass.passed_tests,
        ids(&["Sample Core & Runtime/Routes sample:%2F%2Fitem%2F<id> into Detail"])
    );
    assert_eq!(
        pass.failed_tests,
        ids(&["Sample Core & Runtime/day 1 %2F day 2 parity"])
    );
}

#[test]
fn apple_swift_testing_ids_reach_xcodebuild_unchanged() {
    let recorded = ids(&[
        "AppTests/SampleSuiteTests/addsItem()",
        "AppTests/SampleSuiteTests/run(value:)",
    ]);
    // Apple's own form names a recorded test: passed on as given, `()` included.
    assert_eq!(
        resolve_filter_token("AppTests/SampleSuiteTests/addsItem()", &recorded),
        FilterTokenResolution::AsGiven
    );
    // Without the `()`, the recorded spelling is used.
    assert_eq!(
        resolve_filter_token("AppTests/SampleSuiteTests/addsItem", &recorded),
        FilterTokenResolution::Unique("AppTests/SampleSuiteTests/addsItem()".into())
    );
    // A suite type name selects the suite.
    assert_eq!(
        resolve_filter_token("SampleSuiteTests", &recorded),
        FilterTokenResolution::Scopes(ids(&["AppTests/SampleSuiteTests"]))
    );
    let plan = format_xcodebuild_filter_args(&recorded, &BTreeSet::new());
    assert_eq!(plan.only_testing_args, recorded);
    assert!(plan.diagnostics.is_empty());
}

#[test]
fn xcodebuild_keeps_spaced_targets_in_method_suite_and_retry_filters() {
    let filters = ids(&[
        "Reader Tests/HeaderTests/testClear",
        "Reader Tests/OtherTests",
        "Reader Tests/RateSuite/check(value:)",
        "LedgerTests/Invoice/testCost",
    ]);
    for known in [BTreeSet::new(), BTreeSet::from([filters[2].clone()])] {
        let plan = format_xcodebuild_filter_args(&filters, &known);
        assert_eq!(plan.only_testing_args, filters);
        assert!(plan.diagnostics.is_empty());
    }
    let targets = ids(&["Reader Tests", "OtherTests"]);
    for args in [
        TestArgs {
            filter: targets.clone(),
            ..Default::default()
        },
        TestArgs {
            only_testing: targets.clone(),
            ..Default::default()
        },
    ] {
        let plan =
            format_xcodebuild_filter_args(&effective_runner_filters(&args), &BTreeSet::new());
        assert_eq!(plan.only_testing_args, targets);
        assert!(plan.diagnostics.is_empty());
    }

    let display = ids(&["Reader Tests/Stats/one and two"]);
    let plan = format_xcodebuild_filter_args(&display, &BTreeSet::new());
    assert_eq!(plan.only_testing_args, ["Reader Tests/Stats"]);
    assert_eq!(plan.diagnostics.len(), 1);
    let bare = ids(&[
        "one and two",
        "Sample Core & Runtime/day 1 %2F day 2 parity",
    ]);
    let plan = format_xcodebuild_filter_args(&bare, &bare.iter().cloned().collect());
    assert!(plan.only_testing_args.is_empty());
    assert_eq!(plan.diagnostics.len(), 2);
}

#[test]
fn xcodebuild_preserves_escaped_swift_names_in_selections_and_retries() {
    let methods = ids(&[
        "Reader Tests/SyncUpFormTests/`add attendee`()",
        "Reader Tests/`Form controls`/`add attendee (host)`(number:)",
    ]);
    for known in [BTreeSet::new(), methods.iter().cloned().collect()] {
        let plan = format_xcodebuild_filter_args(&methods, &known);
        assert_eq!(plan.only_testing_args, methods);
        assert!(plan.diagnostics.is_empty());
    }
    let suite = ids(&["Reader Tests/`Form controls`"]);
    let plan = format_xcodebuild_filter_args(&suite, &BTreeSet::new());
    assert_eq!(plan.only_testing_args, suite);
    assert!(plan.diagnostics.is_empty());

    // Dropping the backticks selects nothing in Xcode, not the entire suite.
    let missing = ids(&["Reader Tests/SyncUpFormTests/add attendee()"]);
    let plan = format_xcodebuild_filter_args(&missing, &BTreeSet::new());
    assert_eq!(plan.only_testing_args, missing);
    assert!(plan.diagnostics.is_empty());
}

#[test]
fn cli_test_parses_repeatable_filter_only_testing_stock_and_no_cache() {
    use clap::Parser;

    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "test",
        "--local",
        "--stock",
        "--no-cache",
        "--filter",
        "AppTests",
        "--filter",
        "AppIntentTests",
        "--only-testing",
        "AppUITests/LaunchTests",
        "--shutdown-after",
        "--json",
    ])
    .expect("repeatable --filter / --only-testing + --stock + --no-cache must parse");

    match cli.cmd {
        crate::Commands::Test(args) => {
            assert!(args.local);
            assert!(args.stock);
            assert!(args.no_cache);
            assert!(args.shutdown_after);
            assert_eq!(args.filter, ids(&["AppTests", "AppIntentTests"]));
            assert_eq!(args.only_testing, ids(&["AppUITests/LaunchTests"]));
            assert_eq!(
                effective_runner_filters(&args),
                ids(&["AppTests", "AppIntentTests", "AppUITests/LaunchTests"])
            );
            assert_eq!(
                effective_direct_filter_specs(&args),
                vec![
                    xcloom_direct::DirectTestFilterSpec::filter("AppTests"),
                    xcloom_direct::DirectTestFilterSpec::filter("AppIntentTests"),
                    xcloom_direct::DirectTestFilterSpec::only_testing("AppUITests/LaunchTests"),
                ]
            );
        }
        _ => panic!("expected Commands::Test"),
    }

    // Comma-separated filters stay backwards compatible and deduplicate cleanly.
    let comma_cli = crate::Cli::try_parse_from([
        "xcloom",
        "test",
        "--only-testing",
        "AppTests,AppIntentTests",
        "--only-testing",
        "AppTests",
    ])
    .expect("comma-separated --only-testing must parse");
    match comma_cli.cmd {
        crate::Commands::Test(args) => {
            assert_eq!(
                effective_runner_filters(&args),
                ids(&["AppTests", "AppIntentTests"])
            );
        }
        _ => panic!("expected Commands::Test"),
    }
}

#[test]
fn xcodebuild_test_args_disable_parallel_testing_on_single_udid_and_honor_no_cache() {
    let dd = Path::new("/tmp/dd");
    let container = ids(&["-project", "Demo.xcodeproj"]);
    let filters = ids(&["DemoTests", "DemoIntentTests"]);
    let cas = vec![(
        "COMPILATION_CACHE_ENABLE_CACHING".to_string(),
        "YES".to_string(),
    )];

    let sim_cached = build_xcodebuild_test_args(
        &container,
        "Demo",
        Some("Staging"),
        "platform=iOS Simulator,id=SIM-123",
        dd,
        true,
        &[],
        &filters,
        false,
        &cas,
        true,
    );
    assert_eq!(sim_cached[0], "test");
    assert!(sim_cached
        .windows(2)
        .any(|w| w == ["-configuration", "Staging"]));
    assert!(sim_cached
        .windows(2)
        .any(|w| w == ["-parallel-testing-enabled", "NO"]));
    assert!(sim_cached.contains(&"-only-testing:DemoTests".to_string()));
    assert!(sim_cached.contains(&"-only-testing:DemoIntentTests".to_string()));
    assert!(sim_cached.contains(&"COMPILATION_CACHE_ENABLE_CACHING=YES".to_string()));
    assert!(sim_cached.contains(&"-skipPackagePluginValidation".to_string()));
    assert!(sim_cached.contains(&"-skipMacroValidation".to_string()));

    let sim_no_cache = build_xcodebuild_test_args(
        &container,
        "Demo",
        None,
        "platform=iOS Simulator,id=SIM-123",
        dd,
        true,
        &[],
        &filters,
        true,
        &cas,
        false,
    );
    assert!(!sim_no_cache.contains(&"-configuration".to_string()));
    assert!(sim_no_cache.contains(&"COMPILATION_CACHE_ENABLE_CACHING=NO".to_string()));
    assert!(!sim_no_cache.contains(&"COMPILATION_CACHE_ENABLE_CACHING=YES".to_string()));
    assert!(sim_no_cache.contains(&"ENABLE_USER_SCRIPT_SANDBOXING=YES".to_string()));
    assert!(sim_no_cache.contains(&"-disableAutomaticPackageResolution".to_string()));
    assert!(sim_no_cache.contains(&"-onlyUsePackageVersionsFromResolvedFile".to_string()));
    assert!(sim_no_cache.contains(&"-skipPackageUpdates".to_string()));
    assert!(sim_no_cache.contains(&"ONLY_ACTIVE_ARCH=YES".to_string()));
    assert!(sim_no_cache.iter().any(|a| a.starts_with("ARCHS=")));
    assert!(!sim_no_cache.contains(&"-skipPackagePluginValidation".to_string()));
    assert!(!sim_no_cache.contains(&"-skipMacroValidation".to_string()));

    // macOS runs without a single simulator UDID omit `-parallel-testing-enabled NO`.
    let mac = build_xcodebuild_test_args(
        &container,
        "Demo",
        None,
        "platform=macOS",
        dd,
        false,
        &["CODE_SIGNING_ALLOWED=NO"],
        &[],
        false,
        &[],
        true,
    );
    assert!(!mac.contains(&"-parallel-testing-enabled".to_string()));
    assert!(mac.contains(&"CODE_SIGNING_ALLOWED=NO".to_string()));

    // Two-phase UI-test builders emit `build-for-testing` and `test-without-building`.
    let bft = build_xcodebuild_build_for_testing_args(
        &container,
        "Demo",
        Some("Staging"),
        "platform=iOS Simulator,id=SIM-123",
        dd,
        true,
        &["CODE_SIGNING_ALLOWED=NO"],
        &filters,
        false,
        &cas,
        true,
    );
    assert_eq!(bft[0], "build-for-testing");
    assert!(bft.windows(2).any(|w| w == ["-configuration", "Staging"]));
    assert!(bft
        .windows(2)
        .any(|w| w == ["-parallel-testing-enabled", "NO"]));
    assert!(bft.contains(&"-only-testing:DemoIntentTests".to_string()));
    assert!(bft.contains(&"COMPILATION_CACHE_ENABLE_CACHING=YES".to_string()));
    assert!(bft.contains(&"-skipPackagePluginValidation".to_string()));

    let twb = build_xcodebuild_test_without_building_args(
        &container,
        "Demo",
        Some("Staging"),
        "platform=iOS Simulator,id=SIM-123",
        dd,
        true,
        &["CODE_SIGNING_ALLOWED=NO"],
        &filters,
        false,
    );
    assert_eq!(twb[0], "test-without-building");
    assert!(twb.windows(2).any(|w| w == ["-configuration", "Staging"]));
    assert!(twb
        .windows(2)
        .any(|w| w == ["-parallel-testing-enabled", "NO"]));
    assert!(twb.contains(&"-only-testing:DemoIntentTests".to_string()));
    assert!(!twb
        .iter()
        .any(|a| a.starts_with("COMPILATION_CACHE_ENABLE_CACHING=")));
    assert!(twb.contains(&"ENABLE_USER_SCRIPT_SANDBOXING=YES".to_string()));
    assert!(!twb.contains(&"-skipPackagePluginValidation".to_string()));
    assert!(!twb.contains(&"-skipMacroValidation".to_string()));
}

#[test]
fn mcp_test_args_accept_filter_array_stock_and_no_cache() {
    let parsed = test_args_from_mcp(&serde_json::json!({
        "filter": ["DemoTests", "DemoIntentTests"],
        "stock": true,
        "no_cache": true
    }))
    .unwrap();
    assert_eq!(parsed.filter, ids(&["DemoTests", "DemoIntentTests"]));
    assert!(parsed.stock);
    assert!(parsed.no_cache);

    let single = test_args_from_mcp(&serde_json::json!({ "filter": "DemoTests" })).unwrap();
    assert_eq!(single.filter, ids(&["DemoTests"]));
    assert!(!single.stock);
    assert!(!single.no_cache);

    assert!(test_args_from_mcp(&serde_json::json!({ "filter": [123] })).is_err());
    assert!(test_args_from_mcp(&serde_json::json!({ "stock": "yes" })).is_err());
    assert!(test_args_from_mcp(&serde_json::json!({ "no_cache": 1 })).is_err());
}

#[test]
fn direct_bundle_filter_validation_rejects_unmatched_only_testing_targets_and_allows_valid_scopes()
{
    use clap::Parser;
    use xcloom_direct::DirectTestFilterSpec;

    let bundles = vec![DirectBundleMeta {
        stem: "AppTests".to_string(),
        target_name: "AppTests".to_string(),
        module_name: "AppTests".to_string(),
        uses_xctest: true,
        uses_swift_testing: true,
        has_test_host: false,
    }];
    let empty_st = BTreeSet::new();

    // Valid target, target/suite, target/suite/test, leading-slash, and legacy dot-target forms pass.
    for valid in [
        vec![DirectTestFilterSpec::only_testing("AppTests")],
        vec![DirectTestFilterSpec::only_testing("/AppTests")],
        vec![DirectTestFilterSpec::only_testing("AppTests/SomeSuite")],
        vec![DirectTestFilterSpec::only_testing(
            "AppTests/SomeSuite/testFoo",
        )],
        vec![DirectTestFilterSpec::only_testing(
            "AppTests.SomeSuite/testFoo",
        )],
    ] {
        validate_direct_bundle_filter_targets(&bundles, &valid, &empty_st)
            .unwrap_or_else(|e| panic!("expected {valid:?} to pass, got {e:#}"));
    }

    // Pass-1 Swift Testing IDs (including 3-segment nested suites and display names) MUST pass
    // even when swift_testing_ids is empty, for both --filter and --only-testing.
    for st_spec in [
        DirectTestFilterSpec::only_testing("RateSuite/rateLimit()"),
        DirectTestFilterSpec::only_testing("Outer/Inner/test()"),
        DirectTestFilterSpec::only_testing("Sample Suite/Totals add up"),
        DirectTestFilterSpec::filter("RateSuite/rateLimit()"),
        DirectTestFilterSpec::filter("Outer/Inner/test()"),
    ] {
        validate_direct_bundle_filter_targets(&bundles, std::slice::from_ref(&st_spec), &empty_st)
            .unwrap_or_else(|e| {
                panic!("expected Pass-1 Swift Testing spec {st_spec:?} to pass, got {e:#}")
            });
    }

    // Bare --filter ClassName and ClassName/testMethod pass permissively without requiring a target prefix.
    for permissive in [
        vec![DirectTestFilterSpec::filter("AuthTests")],
        vec![DirectTestFilterSpec::filter("AuthTests/testLogin")],
    ] {
        validate_direct_bundle_filter_targets(&bundles, &permissive, &empty_st)
            .unwrap_or_else(|e| panic!("expected bare --filter {permissive:?} to pass, got {e:#}"));
    }

    // Bare recorded Swift Testing ID without target prefix passes when present in swift_testing_ids
    // (including 3-segment nested IDs recorded from discovery).
    let bare_st = BTreeSet::from(["rateLimit".to_string(), "Outer/Inner/deepCase".to_string()]);
    validate_direct_bundle_filter_targets(
        &bundles,
        &[
            DirectTestFilterSpec::only_testing("rateLimit"),
            DirectTestFilterSpec::only_testing("Outer/Inner/deepCase"),
        ],
        &bare_st,
    )
    .unwrap();

    // Unmatched strict --only-testing (single, Target/Suite/testFoo, mixed valid+unmatched) and
    // 3-segment non-ST --filter Target/Suite/testFoo MUST fail closed.
    for (filters, expected_missing) in [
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
            vec![
                DirectTestFilterSpec::only_testing("AppTests"),
                DirectTestFilterSpec::only_testing("PackageCoreTests"),
            ],
            "PackageCoreTests",
        ),
        (
            vec![DirectTestFilterSpec::filter(
                "MissingTarget/SomeSuite/testFoo",
            )],
            "MissingTarget",
        ),
    ] {
        let err = validate_direct_bundle_filter_targets(&bundles, &filters, &empty_st).expect_err(
            &format!("expected unmatched filter {filters:?} to fail closed"),
        );
        let msg = format!("{err:#}");
        assert!(
            msg.contains(expected_missing) && msg.contains("AppTests"),
            "error must name unmatched target '{expected_missing}' and available target 'AppTests': {msg}"
        );
    }

    // Alias symmetry: target_name (with dot) != product stem != PRODUCT_MODULE_NAME must match
    // across CLI parsing (`effective_direct_filter_specs`), `validate_direct_bundle_filter_targets`,
    // and `plan_direct_bundle_filters`, and Swift Testing filters must rewrite any matched alias
    // prefix to module_name.
    let dotted_cli = crate::Cli::try_parse_from([
        "xcloom",
        "test",
        "--only-testing",
        "App.Tests",
        "--only-testing",
        "App.Tests/AuthSuite",
        "--only-testing",
        "App.Tests/AuthSuite/testLogin",
        "--only-testing",
        "App.Tests/RateSuite/rateLimit()",
    ])
    .expect("dotted target --only-testing flags must parse");
    match dotted_cli.cmd {
        crate::Commands::Test(args) => {
            assert_eq!(
                effective_direct_filter_specs(&args),
                vec![
                    DirectTestFilterSpec::only_testing("App.Tests"),
                    DirectTestFilterSpec::only_testing("App.Tests/AuthSuite"),
                    DirectTestFilterSpec::only_testing("App.Tests/AuthSuite/testLogin"),
                    DirectTestFilterSpec::only_testing("App.Tests/RateSuite/rateLimit()"),
                ]
            );
        }
        _ => panic!("expected Commands::Test"),
    }

    let aliased_bundles = vec![DirectBundleMeta {
        stem: "CustomProductTests".to_string(),
        target_name: "App.Tests".to_string(),
        module_name: "CustomModuleTests".to_string(),
        uses_xctest: true,
        uses_swift_testing: true,
        has_test_host: false,
    }];
    for alias in ["App.Tests", "CustomProductTests", "CustomModuleTests"] {
        let suite_filter = format!("{alias}/AuthSuite/testLogin");
        let st_filter = format!("{alias}/RateSuite/rateLimit()");
        validate_direct_bundle_filter_targets(
            &aliased_bundles,
            &[
                DirectTestFilterSpec::only_testing(alias),
                DirectTestFilterSpec::only_testing(&suite_filter),
                DirectTestFilterSpec::only_testing(&st_filter),
            ],
            &empty_st,
        )
        .unwrap_or_else(|e| panic!("expected alias '{alias}' to validate, got {e:#}"));

        let plan = plan_direct_bundle_filters(
            &aliased_bundles,
            &[suite_filter.clone(), st_filter.clone()],
            &empty_st,
            true,
            true,
        );
        assert_eq!(
            plan.len(),
            1,
            "alias '{alias}' must route to the one bundle"
        );
        match &plan[0] {
            DirectBundleFilterPlan::Filtered {
                xctest_spec,
                swift_testing_filters,
                ..
            } => {
                assert_eq!(
                    xctest_spec.as_deref(),
                    Some("AuthSuite/testLogin"),
                    "alias '{alias}' XCTest scope must strip alias prefix"
                );
                assert!(
                    swift_testing_filters
                        .iter()
                        .any(|f| f.contains("CustomModuleTests") && f.contains("rateLimit")),
                    "alias '{alias}' Swift Testing regex must use module_name 'CustomModuleTests': {swift_testing_filters:?}"
                );
            }
            other => panic!("alias '{alias}' expected RunFiltered, got {other:?}"),
        }
    }
}
