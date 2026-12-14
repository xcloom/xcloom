use super::runner::{
    append_security_policy_signing_hint, classify_xctest_pass_failure,
    count_direct_test_output_lines, evaluate_mixed_bundle_outcome,
    xctest_output_shows_clean_zero_match, DirectTestPassOutcome, XctestFailureKind,
};
use super::{run_direct_bundles_for_test_suite, DirectTestRunOptions};
use crate::direct_macos::{
    BuiltDirectTestBundle, DirectTestFilterSpec, MacosDirectTestBuildResult,
    SWIFT_TESTING_NO_MATCH_EXIT_CODE,
};
use crate::pbxproj_build::LinuxProjectKind;
use crate::xctestplan::{stage_bundle_storekit_if_needed, DirectTestPassContext};
use anyhow::bail;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

fn dummy_built_result(platform: &str) -> MacosDirectTestBuildResult {
    MacosDirectTestBuildResult {
        engine: "direct".to_string(),
        project_kind: LinuxProjectKind::XcodeProj,
        platform: platform.to_string(),
        developer_dir: PathBuf::from("/tmp/dev"),
        sdk_path: PathBuf::from("/tmp/sdk"),
        products_dir: PathBuf::from("/tmp/products"),
        xctest_agent_bin: PathBuf::from("/usr/bin/false"),
        swift_testing_runner_bin: None,
        swift_testing_inject_dylib: None,
        xctest_host_inject_dylib: None,
        platform_frameworks_dir: PathBuf::from("/tmp/fw"),
        platform_private_frameworks_dir: PathBuf::from("/tmp/pfw"),
        platform_usr_lib_dir: PathBuf::from("/tmp/lib"),
        bundles: Vec::new(),
        test_env: Default::default(),
        test_args: Vec::new(),
        build_seconds: 0.0,
        cas_hits: 0,
        cas_misses: 0,
        warnings: Vec::new(),
        used_global_cas_entries: Default::default(),
        compiled_spm_targets: 0,
        cached_spm_targets: 0,
        diagnostics: Vec::new(),
        delegated_targets: Vec::new(),
    }
}

#[test]
fn ios_simulator_run_fails_closed_without_caller_supplied_udid() {
    let built = dummy_built_result("ios-simulator");
    let opts = DirectTestRunOptions::default();
    let err = match run_direct_bundles_for_test_suite(&built, &opts, None, |_, _| {
        panic!("must fail before spawning any subprocess")
    }) {
        Ok(_) => panic!("ios-simulator run without sim_udid must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("requires a caller-supplied simulator UDID"),
        "unexpected error: {err:#}"
    );

    // Whitespace-only UDID also fails closed.
    let blank_opts = DirectTestRunOptions::default().with_sim_udid(Some("   "));
    assert!(
        run_direct_bundles_for_test_suite(&built, &blank_opts, None, |_, _| {
            panic!("must fail before spawning any subprocess")
        })
        .is_err()
    );
}

#[test]
fn storekit_staging_fails_closed_when_callback_missing_and_delegates_when_present() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn ok_stager(_udid: &str, _bid: &str, sk: &Path) -> anyhow::Result<PathBuf> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(sk.to_path_buf())
    }
    fn err_stager(_udid: &str, _bid: &str, _sk: &Path) -> anyhow::Result<PathBuf> {
        bail!("simulated storekit staging failure")
    }

    let sk = Path::new("/tmp/Config.storekit");

    // No StoreKit config -> succeeds even without a callback.
    stage_bundle_storekit_if_needed("SIM-1", "dev.acme.App", "AppTests", None, None)
        .expect("no storekit path should not require callback");

    // StoreKit config present + no callback -> fails closed with actionable error.
    let err = stage_bundle_storekit_if_needed("SIM-1", "dev.acme.App", "AppTests", Some(sk), None)
        .expect_err("missing storekit callback must fail closed");
    assert!(
        err.to_string()
            .contains("no StoreKit staging callback was supplied"),
        "unexpected error: {err:#}"
    );

    // StoreKit config present + ok callback -> invoked.
    let before = CALLS.load(Ordering::SeqCst);
    stage_bundle_storekit_if_needed(
        "SIM-1",
        "dev.acme.App",
        "AppTests",
        Some(sk),
        Some(ok_stager),
    )
    .expect("provided stager should succeed");
    assert_eq!(CALLS.load(Ordering::SeqCst), before + 1);

    // StoreKit config present + failing callback -> error propagated.
    let prop_err = stage_bundle_storekit_if_needed(
        "SIM-1",
        "dev.acme.App",
        "AppTests",
        Some(sk),
        Some(err_stager),
    )
    .expect_err("callback error must propagate");
    assert!(prop_err
        .to_string()
        .contains("simulated storekit staging failure"));
}

#[test]
fn counts_xctest_and_swift_testing_pass_fail_and_arrow_skipped() {
    let log = "\
Test Case '-[DemoTests.LegacyTests testOne]' passed (0.001 seconds).
Test Case '-[DemoTests.LegacyTests testTwo]' failed (0.002 seconds).
Test Case '-[DemoTests.LegacyTests testThree]' skipped (0.000 seconds).
✔ Test addsCorrectly() passed after 0.001 seconds.
✘ Test willFail() recorded an issue at Tests.swift:10:5: Expectation failed
✘ Test willFail() failed after 0.001 seconds with 1 issue.
➜ Test skippedCheck() skipped: \"demo skip\"
◇ Test legacySkipped() skipped: \"older swift-testing\"
✔ Test run with 4 tests in 1 suite passed after 0.002 seconds.
";
    assert_eq!(count_direct_test_output_lines(log), (2, 2, 3));
}

#[test]
fn security_policy_issue_output_gets_signing_hint() {
    let mut failed = "The operation couldn't be completed. Security policy issue.\n".to_string();
    append_security_policy_signing_hint(&mut failed, false);
    assert!(
        failed.contains("code-signing error"),
        "expected signing hint, got: {failed}"
    );
    assert!(failed.contains("TeamIdentifier=not set"));

    let mut passed = "Test passed: Security policy issue check\n".to_string();
    let before = passed.clone();
    append_security_policy_signing_hint(&mut passed, true);
    assert_eq!(passed, before);

    let mut unrelated = "XCTAssertEqual failed: (1) is not equal to (2)\n".to_string();
    let before_unrelated = unrelated.clone();
    append_security_policy_signing_hint(&mut unrelated, false);
    assert_eq!(unrelated, before_unrelated);
}

#[test]
fn with_filter_csv_splits_normalizes_and_deduplicates_tokens() {
    let opts = DirectTestRunOptions::default().with_filter_csv(
        "MixedTests/MathSuite/addsCorrectly(), -[LegacyXCTests testAdd], MixedTests/MathSuite/addsCorrectly()",
    );
    assert_eq!(
        opts.filters,
        vec![
            "MixedTests/MathSuite/addsCorrectly()",
            "LegacyXCTests/testAdd",
        ]
    );
    assert_eq!(opts.filter_specs.len(), 2);
    assert!(opts.filter_specs.iter().all(|s| !s.strict_target_prefix));
}

#[test]
fn xctest_clean_zero_match_requires_positive_evidence_and_no_started_cases() {
    assert!(xctest_output_shows_clean_zero_match(
        "Test Suite 'Selected tests' started at 2026-12-11.\n\
         Test Suite 'Selected tests' passed at 2026-12-11.\n\
         \t Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.000) seconds\n"
    ));
    assert!(xctest_output_shows_clean_zero_match(
        "Executed 0 tests, with 0 failures\n"
    ));
    // Mid-test exit(1) after starting a test case must NEVER be classified as clean zero-match.
    assert!(!xctest_output_shows_clean_zero_match(
        "Test Suite 'Selected tests' started.\n\
         Test Case '-[MixedTests.LoginTests testRefresh]' started.\n"
    ));
    // Even if test output printed "Executed 0 tests", a started test case disqualifies it.
    assert!(!xctest_output_shows_clean_zero_match(
        "Test Case '-[MixedTests.LoginTests testRefresh]' started.\n\
         Executed 0 tests, with 0 failures\n"
    ));
    // Bundle load / setup error lacking "Executed 0 tests" must fail.
    assert!(!xctest_output_shows_clean_zero_match(
        "xctest: failed to load bundle MixedTests.xctest\n"
    ));
    // Non-zero failure count on 0 tests must fail.
    assert!(!xctest_output_shows_clean_zero_match(
        "\t Executed 0 tests, with 1 failure (0 unexpected) in 0.000 (0.000) seconds\n"
    ));
}

#[test]
fn mixed_bundle_with_filter_passes_when_swift_testing_matches_and_xctest_has_zero_matches() {
    let xct_no_match = DirectTestPassOutcome {
        ran: true,
        succeeded: false,
        exit_code: Some(1),
        passed: 0,
        failed: 0,
        skipped: 0,
        crashed_or_fatal: false,
        xctest_clean_zero_match: true,
        swift_testing_no_match: false,
    };
    let st_passed = DirectTestPassOutcome {
        ran: true,
        succeeded: true,
        exit_code: Some(0),
        passed: 2,
        failed: 0,
        skipped: 0,
        crashed_or_fatal: false,
        xctest_clean_zero_match: false,
        swift_testing_no_match: false,
    };
    let xct_passed = DirectTestPassOutcome {
        ran: true,
        succeeded: true,
        exit_code: Some(0),
        passed: 1,
        failed: 0,
        skipped: 0,
        crashed_or_fatal: false,
        xctest_clean_zero_match: false,
        swift_testing_no_match: false,
    };
    let st_no_match = DirectTestPassOutcome {
        ran: true,
        succeeded: false,
        exit_code: Some(SWIFT_TESTING_NO_MATCH_EXIT_CODE),
        passed: 0,
        failed: 0,
        skipped: 0,
        crashed_or_fatal: false,
        xctest_clean_zero_match: false,
        swift_testing_no_match: true,
    };
    let xct_crashed = DirectTestPassOutcome {
        crashed_or_fatal: true,
        exit_code: None,
        ..xct_no_match
    };
    let xct_no_clean_marker = DirectTestPassOutcome {
        xctest_clean_zero_match: false,
        ..xct_no_match
    };

    assert_eq!(
        classify_xctest_pass_failure(true, xct_no_match),
        XctestFailureKind::CleanFilteredZeroMatch
    );
    assert_eq!(
        classify_xctest_pass_failure(false, xct_no_match),
        XctestFailureKind::Failed
    );
    assert_eq!(
        classify_xctest_pass_failure(true, xct_no_clean_marker),
        XctestFailureKind::Failed
    );

    let cases = [
        // 1. Filtered run: XCTest matched 0 cleanly, Swift Testing matched and passed -> PASS.
        (
            "filtered_xct_clean_zero_st_passed",
            true,
            true,
            Some(xct_no_match),
            Some(st_passed),
            true,
        ),
        // 2. Unfiltered / RunAll run: XCTest failing with 0 tests must still FAIL.
        (
            "run_all_xct_failed_st_passed",
            false,
            false,
            Some(xct_no_match),
            Some(st_passed),
            false,
        ),
        // 3. XCTest crashed / hit a dyld/signing error -> FAIL even if Swift Testing passed.
        (
            "filtered_xct_crashed_st_passed",
            true,
            true,
            Some(xct_crashed),
            Some(st_passed),
            false,
        ),
        // 4. Reverse case: XCTest matched and passed while Swift Testing exited 69 (no match) -> PASS.
        (
            "filtered_xct_passed_st_no_match",
            true,
            true,
            Some(xct_passed),
            Some(st_no_match),
            true,
        ),
        // 5. Both matched 0 -> FAIL.
        (
            "filtered_both_zero_match",
            true,
            true,
            Some(xct_no_match),
            Some(st_no_match),
            false,
        ),
        // 6. Filtered XCTest exited non-zero WITHOUT clean zero-match marker (mid-test exit(1) / load error) -> FAIL.
        (
            "filtered_xct_unclean_exit_st_passed",
            true,
            true,
            Some(xct_no_clean_marker),
            Some(st_passed),
            false,
        ),
    ];

    for (name, xct_filtered, st_may_no_match, xct, st, expected) in cases {
        assert_eq!(
            evaluate_mixed_bundle_outcome(xct_filtered, st_may_no_match, xct, st),
            expected,
            "case {name}"
        );
    }
}

#[cfg(unix)]
fn dummy_mixed_bundle(dir: &Path, name: &str) -> BuiltDirectTestBundle {
    BuiltDirectTestBundle {
        target_name: name.into(),
        module_name: name.into(),
        xctest_bundle_path: dir.join(format!("{name}.xctest")),
        xctest_executable_path: dir.join(format!("{name}.xctest/Contents/MacOS/{name}")),
        test_host_app_path: None,
        test_host_bundle_id: None,
        test_host_executable_path: None,
        storekit_configuration_path: None,
        products_dir: dir.to_path_buf(),
        uses_xctest: true,
        uses_swift_testing: true,
        skipped_tests: Vec::new(),
        selected_tests: Vec::new(),
        selection_is_allowlist: false,
    }
}

#[cfg(unix)]
#[test]
fn run_all_target_filter_never_masks_xctest_failure_when_swift_testing_passes() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    let td = tempfile::tempdir().unwrap();
    let mut built = dummy_built_result("macos");
    built.swift_testing_runner_bin = Some(PathBuf::from("/usr/bin/true"));
    built
        .bundles
        .push(dummy_mixed_bundle(td.path(), "MixedTests"));

    // `--affected` / `--only-testing MixedTests` selects the whole target (`RunAll`), so XCTest
    // runs unfiltered; even a clean "Executed 0 tests" non-zero exit or mid-test exit(1) must FAIL.
    let opts = DirectTestRunOptions {
        filters: vec!["MixedTests".into()],
        filter_specs: vec![DirectTestFilterSpec::filter("MixedTests".to_string())],
        ..Default::default()
    };

    for xct_stdout in [
        &b"Test Suite 'All tests' started.\nTest Case '-[MixedTests.LoginTests testRefresh]' started.\n"[..],
        &b"Test Suite 'All tests' started.\n\t Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.000) seconds\n"[..],
    ] {
        let run = run_direct_bundles_for_test_suite(&built, &opts, None, |_cmd, label| {
            if label.contains("Swift Testing") {
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout: b"\xe2\x9c\x94 Test loginWorks() passed after 0.001 seconds.\n".to_vec(),
                    stderr: Vec::new(),
                })
            } else {
                Ok(Output {
                    status: ExitStatus::from_raw(1 << 8),
                    stdout: xct_stdout.to_vec(),
                    stderr: Vec::new(),
                })
            }
        })
        .expect("runner");
        assert!(
            !run.all_ok,
            "RunAll target filter must never mask XCTest failure (stdout={:?})",
            String::from_utf8_lossy(xct_stdout)
        );
    }
}

#[cfg(unix)]
#[test]
fn filtered_xctest_mid_test_exit_or_load_error_fails_while_clean_zero_match_passes() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    let td = tempfile::tempdir().unwrap();
    let mut built = dummy_built_result("macos");
    built.swift_testing_runner_bin = Some(PathBuf::from("/usr/bin/true"));
    built
        .bundles
        .push(dummy_mixed_bundle(td.path(), "MixedTests"));

    let opts = DirectTestRunOptions {
        filters: vec!["MixedTests/LoginTests".into()],
        filter_specs: vec![DirectTestFilterSpec::filter(
            "MixedTests/LoginTests".to_string(),
        )],
        ..Default::default()
    };

    // 1. Mid-test exit(1) after `Test Case '...' started.` -> MUST fail.
    let run_mid_exit = run_direct_bundles_for_test_suite(&built, &opts, None, |_cmd, label| {
        if label.contains("Swift Testing") {
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: b"\xe2\x9c\x94 Test loginWorks() passed after 0.001 seconds.\n".to_vec(),
                stderr: Vec::new(),
            })
        } else {
            Ok(Output {
                status: ExitStatus::from_raw(1 << 8),
                stdout: b"Test Suite 'Selected tests' started.\nTest Case '-[MixedTests.LoginTests testRefresh]' started.\n".to_vec(),
                stderr: Vec::new(),
            })
        }
    })
    .expect("runner");
    assert!(
        !run_mid_exit.all_ok,
        "mid-test exit(1) after Test Case started must fail"
    );

    // 2. Bundle load error lacking `"Executed 0 tests"` -> MUST fail.
    let run_load_err = run_direct_bundles_for_test_suite(&built, &opts, None, |_cmd, label| {
        if label.contains("Swift Testing") {
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: b"\xe2\x9c\x94 Test loginWorks() passed after 0.001 seconds.\n".to_vec(),
                stderr: Vec::new(),
            })
        } else {
            Ok(Output {
                status: ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: b"The bundle MixedTests.xctest couldn't be loaded.\n".to_vec(),
            })
        }
    })
    .expect("runner");
    assert!(
        !run_load_err.all_ok,
        "bundle load error lacking 'Executed 0 tests' must fail"
    );

    // 3. Clean filtered zero-match (`Executed 0 tests, with 0 failures`) + Swift Testing pass -> PASS.
    let run_clean = run_direct_bundles_for_test_suite(&built, &opts, None, |_cmd, label| {
        if label.contains("Swift Testing") {
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: b"\xe2\x9c\x94 Test loginWorks() passed after 0.001 seconds.\n".to_vec(),
                stderr: Vec::new(),
            })
        } else {
            Ok(Output {
                status: ExitStatus::from_raw(1 << 8),
                stdout: b"Test Suite 'Selected tests' started at 2026-12-11.\nTest Suite 'Selected tests' passed at 2026-12-11.\n\t Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.000) seconds\n".to_vec(),
                stderr: Vec::new(),
            })
        }
    })
    .expect("runner");
    assert!(
        run_clean.all_ok,
        "clean filtered XCTest zero-match paired with Swift Testing pass must succeed"
    );
}

#[test]
fn hosted_ios_bundle_with_storekit_fails_closed_before_simctl_install_or_exec_fn() {
    let td = tempfile::tempdir().unwrap();
    let sk_path = td.path().join("Config.storekit");
    let mut built = dummy_built_result("ios-simulator");
    built.bundles.push(BuiltDirectTestBundle {
        target_name: "ShopTests".into(),
        module_name: "ShopTests".into(),
        xctest_bundle_path: td.path().join("ShopTests.xctest"),
        xctest_executable_path: td.path().join("ShopTests.xctest/ShopTests"),
        test_host_app_path: Some(td.path().join("Shop.app")),
        test_host_bundle_id: Some("dev.acme.Shop".into()),
        test_host_executable_path: Some(td.path().join("Shop.app/Shop")),
        storekit_configuration_path: Some(sk_path),
        products_dir: td.path().to_path_buf(),
        uses_xctest: true,
        uses_swift_testing: false,
        skipped_tests: Vec::new(),
        selected_tests: Vec::new(),
        selection_is_allowlist: false,
    });

    let opts = DirectTestRunOptions::default().with_sim_udid(Some("FAKE-SIM-UDID"));
    let err = run_direct_bundles_for_test_suite(&built, &opts, None, |_, _| {
        panic!("must fail closed before touching simulator or invoking exec_fn")
    })
    .expect_err(
        "hosted iOS bundle with StoreKit and no stager must fail closed before simctl install",
    );
    assert!(
        err.to_string()
            .contains("no StoreKit staging callback was supplied"),
        "expected StoreKit fail-closed error before simctl install, got: {err:#}"
    );

    // Direct call to `ensure_sim_host_installed` must also fail before `xcrun simctl install`.
    let pass_ctx = DirectTestPassContext {
        built: &built,
        sim_udid: Some("FAKE-SIM-UDID"),
        fw_path: "",
        lib_path: "",
        untrusted_env: None,
        stage_storekit: None,
    };
    let mut installed_bid = None;
    let direct_err = pass_ctx
        .ensure_sim_host_installed(&built.bundles[0], "ShopTests", &mut installed_bid)
        .expect_err(
            "ensure_sim_host_installed must validate StoreKit stager before simctl install",
        );
    assert!(
        direct_err
            .to_string()
            .contains("no StoreKit staging callback was supplied"),
        "expected StoreKit error before simctl install, got: {direct_err:#}"
    );
    assert!(installed_bid.is_none());
}
