use super::*;

#[test]
fn retry_flakes_reruns_only_failed_and_classifies_flaky_honestly() {
    let mut seen_filters: Vec<Vec<String>> = Vec::new();
    let mut attempt = 0u32;

    let report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 2,
            initial_tests: Vec::new(),
        },
        |filter| {
            attempt += 1;
            seen_filters.push(filter.to_vec());
            match attempt {
                1 => Ok(TestPassResult {
                    ok: false,
                    passed_tests: vec!["Suite/testStable".into()],
                    failed_tests: vec!["Suite/testFlakyOnce".into(), "Suite/testFlakyTwice".into()],
                    skipped_tests: vec!["Suite/testSkipped".into()],
                    durations_ms: BTreeMap::from([
                        ("Suite/testStable".into(), 12.0),
                        ("Suite/testFlakyOnce".into(), 45.0),
                        ("Suite/testFlakyTwice".into(), 80.0),
                    ]),
                    failure_messages: BTreeMap::from([
                        ("Suite/testFlakyOnce".into(), "transient timeout".into()),
                        ("Suite/testFlakyTwice".into(), "race condition".into()),
                    ]),
                    duration_ms: 150.0,
                }),
                2 => Ok(TestPassResult {
                    ok: false,
                    passed_tests: vec!["Suite/testFlakyOnce".into()],
                    failed_tests: vec!["Suite/testFlakyTwice".into()],
                    durations_ms: BTreeMap::from([
                        ("Suite/testFlakyOnce".into(), 38.0),
                        ("Suite/testFlakyTwice".into(), 92.0),
                    ]),
                    failure_messages: BTreeMap::from([(
                        "Suite/testFlakyTwice".into(),
                        "still racing".into(),
                    )]),
                    duration_ms: 130.0,
                    ..Default::default()
                }),
                3 => Ok(TestPassResult {
                    ok: true,
                    passed_tests: vec!["Suite/testFlakyTwice".into()],
                    durations_ms: BTreeMap::from([("Suite/testFlakyTwice".into(), 77.0)]),
                    duration_ms: 80.0,
                    ..Default::default()
                }),
                _ => panic!("unexpected extra retry attempt"),
            }
        },
    )
    .unwrap();

    assert_eq!(seen_filters.len(), 3);
    assert!(seen_filters[0].is_empty());
    assert_eq!(
        seen_filters[1],
        vec!["Suite/testFlakyOnce", "Suite/testFlakyTwice"]
    );
    assert_eq!(seen_filters[2], vec!["Suite/testFlakyTwice"]);

    assert!(report.overall_ok);
    assert!(
        !report.clean_pass,
        "flaky tests must never be disguised as a clean pass"
    );
    assert_eq!(report.attempts_executed, 3);
    assert_eq!(report.passed_count, 1);
    assert_eq!(report.flaky_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.skipped_count, 1);
    assert_eq!(report.passed_tests, vec!["Suite/testStable"]);
    assert_eq!(
        report.flaky_tests,
        vec!["Suite/testFlakyOnce", "Suite/testFlakyTwice"]
    );

    let once = report
        .outcomes
        .iter()
        .find(|o| o.test_id == "Suite/testFlakyOnce")
        .unwrap();
    assert_eq!(
        once.classification,
        FlakeClassification::Flaky {
            failed_attempts: 1,
            passed_on_attempt: 2,
        }
    );

    let twice = report
        .outcomes
        .iter()
        .find(|o| o.test_id == "Suite/testFlakyTwice")
        .unwrap();
    assert_eq!(
        twice.classification,
        FlakeClassification::Flaky {
            failed_attempts: 2,
            passed_on_attempt: 3,
        }
    );

    let human = render_flake_summary_human(&report);
    assert!(human.contains("status: PASS (FLAKY)"));
    assert!(human.contains("Suite/testFlakyOnce"));
    assert!(human.contains("failed 2x, passed on attempt 3"));
}

#[test]
fn persistent_failure_stays_failed_and_sets_overall_ok_false() {
    let mut attempts = 0u32;
    let report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 2,
            initial_tests: Vec::new(),
        },
        |_filter| {
            attempts += 1;
            Ok(TestPassResult {
                ok: false,
                passed_tests: if attempts == 1 {
                    vec!["Suite/testOk".into()]
                } else {
                    Vec::new()
                },
                failed_tests: vec!["Suite/testBroken".into()],
                failure_messages: BTreeMap::from([(
                    "Suite/testBroken".into(),
                    "XCTAssertEqual failed: 1 != 2".into(),
                )]),
                duration_ms: 40.0,
                ..Default::default()
            })
        },
    )
    .unwrap();

    assert!(!report.overall_ok);
    assert!(!report.clean_pass);
    assert_eq!(report.attempts_executed, 3);
    assert_eq!(report.failed_tests, vec!["Suite/testBroken"]);
    let broken = report
        .outcomes
        .iter()
        .find(|o| o.test_id == "Suite/testBroken")
        .unwrap();
    assert_eq!(
        broken.classification,
        FlakeClassification::Failed { failed_attempts: 3 }
    );
    let human = render_flake_summary_human(&report);
    assert!(human.contains("status: FAIL"));
    assert!(human.contains("XCTAssertEqual failed"));
}

#[test]
fn retry_pass_omitting_test_outcome_does_not_mark_it_passed() {
    let mut attempt = 0u32;
    let report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 1,
            initial_tests: Vec::new(),
        },
        |_filter| {
            attempt += 1;
            if attempt == 1 {
                Ok(TestPassResult {
                    ok: false,
                    failed_tests: vec!["Suite/testCrashy".into()],
                    duration_ms: 20.0,
                    ..Default::default()
                })
            } else {
                // Crashed mid-retry before reporting pass or fail for testCrashy
                Ok(TestPassResult {
                    ok: false,
                    duration_ms: 10.0,
                    ..Default::default()
                })
            }
        },
    )
    .unwrap();

    assert!(!report.overall_ok);
    assert_eq!(report.failed_tests, vec!["Suite/testCrashy"]);
}

#[test]
fn unconfirmed_auto_retry_needs_a_completed_pass() {
    let id = "LedgerTests/LedgerTests/testSubtotal";
    for max_retries in [1, 2] {
        let mut attempt = 0;
        let report = run_with_flake_retries(
            &FlakeRetryOptions {
                max_retries,
                initial_tests: vec![],
            },
            |filter| {
                attempt += 1;
                let mut pass = TestPassResult::default();
                if attempt == 1 {
                    pass.failed_tests.push(id.into());
                    pass.failure_messages.insert(id.into(), "42 != 43".into());
                } else {
                    assert_eq!(filter, [id]);
                    pass.passed_tests.push(id.into());
                    // The second runner exited during class teardown.
                    pass.ok = attempt == 3;
                }
                Ok(pass)
            },
        )
        .unwrap();
        assert_eq!(report.attempts_executed, max_retries + 1);
        assert!(!report.clean_pass);
        if max_retries == 1 {
            assert!(!report.overall_ok);
            assert!(report.unattributed_failure_reason.is_some());
            assert_eq!(report.failed_tests, [id]);
            assert!(report.flaky_tests.is_empty());
            assert_eq!(
                report.outcomes[0].last_failure_message.as_deref(),
                Some("42 != 43")
            );
        } else {
            assert!(report.overall_ok);
            assert_eq!(report.flaky_tests, [id]);
            assert_eq!(
                report.outcomes[0].classification,
                FlakeClassification::Flaky {
                    failed_attempts: 1,
                    passed_on_attempt: 3
                }
            );
        }
    }
}

#[test]
fn unconfirmed_explicit_retry_keeps_the_last_failure_selection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let id = "Tests/Invoice/testCost";
    let run = |pass: TestPassResult| {
        run_with_flake_retries(&FlakeRetryOptions::default(), |_| Ok(pass.clone())).unwrap()
    };
    let first = run(TestPassResult {
        failed_tests: vec![id.into()],
        ..Default::default()
    });
    let previous = record_flake_run_into_history(root, "app", &first, Some(100), true).unwrap();
    let (ids, prior) = select_failed_with_configurations(root, "app").unwrap();
    let mut retry = run(TestPassResult {
        passed_tests: ids,
        ..Default::default()
    });
    prior.finish(&mut retry);
    assert!(!retry.overall_ok);
    assert_eq!(retry.passed_tests, [id]);
    assert!(retry.failed_tests.is_empty());
    assert_eq!(retry.persist_history(root, "app", false), None);
    let saved = load_test_run_history(root, "app").unwrap().unwrap();
    assert_eq!(saved.selection_revision, previous.selection_revision);
    assert_eq!(saved.last_run_unix, 100);
    assert_eq!(saved.rolling_stats[id].last_seen_unix, 100);
    let (ids, prior) = select_failed_with_configurations(root, "app").unwrap();
    assert_eq!(ids, [id]);
    let mut done = run(TestPassResult {
        ok: true,
        passed_tests: ids,
        ..Default::default()
    });
    prior.finish(&mut done);
    assert_eq!(done.persist_history(root, "app", false), None);
    assert!(select_only_failed_from_store(root, "app").is_err());
}

#[test]
fn unattributed_runner_failure_never_reports_green() {
    let mut calls = 0u32;
    let report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 3,
            initial_tests: Vec::new(),
        },
        |_filter| {
            calls += 1;
            Ok(TestPassResult {
                ok: false,
                duration_ms: 50.0,
                ..Default::default()
            })
        },
    )
    .unwrap();

    assert_eq!(calls, 1, "must not retry an empty failure list");
    assert!(!report.overall_ok);
    assert!(report.unattributed_failure_reason.is_some());
}

#[test]
fn tests_missing_from_the_last_full_run_are_no_longer_listed() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path();
    let repo_id = "history-prune";
    let run = |passed: &[&str], filter: &[&str]| {
        run_with_flake_retries(
            &FlakeRetryOptions {
                max_retries: 0,
                initial_tests: filter.iter().map(|s| s.to_string()).collect(),
            },
            |_| {
                Ok(TestPassResult {
                    ok: true,
                    passed_tests: passed.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                })
            },
        )
        .unwrap()
    };
    let full = run(&["AppTests/testKept", "AppTests/testDeleted"], &[]);
    record_flake_run_into_history(cache_base, repo_id, &full, Some(100), true).unwrap();
    // A filtered run does not say anything about the tests it did not select.
    let filtered = run(&["AppTests/testKept"], &["AppTests/testKept"]);
    let hist =
        record_flake_run_into_history(cache_base, repo_id, &filtered, Some(200), false).unwrap();
    assert_eq!(hist.current_test_ids().len(), 2);
    // A full run that ran nothing (build error) does not either.
    let empty = run(&[], &[]);
    let hist = record_flake_run_into_history(cache_base, repo_id, &empty, Some(250), true).unwrap();
    assert_eq!(hist.last_full_run_unix, Some(100));
    // The next full run no longer sees the deleted test.
    let full2 = run(&["AppTests/testKept"], &[]);
    let hist = record_flake_run_into_history(cache_base, repo_id, &full2, Some(300), true).unwrap();
    assert_eq!(
        hist.current_test_ids(),
        vec!["AppTests/testKept".to_string()]
    );
    assert!(hist.rolling_stats.contains_key("AppTests/testDeleted"));
}

#[test]
fn only_failed_keeps_independent_test_selections_in_one_worktree() {
    use xcloom_core::config::{
        ApplePlatform::{IosSimulator, MacOs},
        XCLoomRepoConfig,
    };
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    let run = |id: &str, ok: bool| {
        run_with_flake_retries_and_persist(
            dir,
            id,
            &FlakeRetryOptions {
                max_retries: 0,
                initial_tests: Vec::new(),
            },
            |_| {
                let mut result = TestPassResult {
                    ok,
                    ..Default::default()
                };
                let tests = if ok {
                    &mut result.passed_tests
                } else {
                    &mut result.failed_tests
                };
                tests.push("LedgerTests/testTotal".into());
                Ok(result)
            },
        )
        .unwrap();
    };
    let scheme = Some("Ledger-Mac");
    let cfg = Some("Debug");
    let desktop = test_history_id(dir, MacOs, None, scheme, cfg, None).unwrap();
    let archive = test_history_id(dir, MacOs, None, Some("Archive"), cfg, None).unwrap();
    let project = XCLoomRepoConfig {
        project: "Other.xcodeproj".into(),
        ..Default::default()
    };
    let workspace = XCLoomRepoConfig {
        workspace: "Other.xcworkspace".into(),
        ..Default::default()
    };
    run(&desktop, false);
    for other in [
        archive.clone(),
        test_history_id(dir, IosSimulator, None, scheme, cfg, None).unwrap(),
        test_history_id(dir, MacOs, None, scheme, Some("Release"), None).unwrap(),
        test_history_id(dir, MacOs, None, Some("Ledger"), Some("Mac-Debug"), None).unwrap(),
        test_history_id(dir, MacOs, None, None, cfg, None).unwrap(),
        test_history_id(dir, MacOs, None, scheme, None, None).unwrap(),
        test_history_id(dir, MacOs, Some(&project), scheme, cfg, None).unwrap(),
        test_history_id(dir, MacOs, Some(&workspace), scheme, cfg, None).unwrap(),
        test_history_id(&dir.join("other"), MacOs, None, scheme, cfg, None).unwrap(),
    ] {
        assert!(load_test_run_history(dir, &other).unwrap().is_none());
    }
    run(&archive, true);
    assert_eq!(
        select_only_failed_from_store(dir, &desktop).unwrap(),
        ["LedgerTests/testTotal"]
    );
    run(&desktop, true);
    assert!(select_only_failed_from_store(dir, &desktop).is_err());
}

#[test]
fn parallel_work_dirs_keep_failures_separate_before_and_after_creation() {
    use xcloom_core::config::ApplePlatform::MacOs;
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let key = |dir| test_history_id(root, MacOs, None, Some("Ledger"), None, dir).unwrap();
    let a = root.join("a");
    let b = root.join("b");
    let alias = a.join(".");
    let cost = key(Some(&a));
    let tax = key(Some(&b));
    let mut history = TestRunHistory::empty(cost, 1);
    history.failed_tests.push("LedgerTests/testCost".into());
    save_test_run_history(root, &history).unwrap();
    let mut other = TestRunHistory::empty(tax, 1);
    other.failed_tests.push("LedgerTests/testTax".into());
    save_test_run_history(root, &other).unwrap();
    assert!(!a.exists() && !b.exists());
    fs::create_dir(&a).unwrap();
    let retry = |path| select_only_failed_from_store(root, &key(path));
    assert_eq!(retry(Some(&alias)).unwrap(), ["LedgerTests/testCost"]);
    assert_eq!(retry(Some(&b)).unwrap(), ["LedgerTests/testTax"]);
    assert!(retry(None).is_err());
    history.failed_tests.clear();
    save_test_run_history(root, &history).unwrap();
    assert!(retry(Some(&a)).is_err());
    assert_eq!(retry(Some(&b)).unwrap(), ["LedgerTests/testTax"]);
}

#[test]
fn durable_history_roundtrip_and_only_failed_selection() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path();
    let repo_id = "demo-app-12345678";

    // No history yet -> clear error on `--only-failed`
    let missing_err = select_only_failed_from_store(cache_base, repo_id).unwrap_err();
    assert!(missing_err.to_string().contains("no test history found"));

    // Run 1: 1 pass, 1 flake, 1 hard fail
    let (rep1, hist1) = run_with_flake_retries_and_persist(
        cache_base,
        repo_id,
        &FlakeRetryOptions {
            max_retries: 1,
            initial_tests: Vec::new(),
        },
        |filter| {
            if filter.is_empty() {
                Ok(TestPassResult {
                    ok: false,
                    passed_tests: vec!["AppTests/testFast".into()],
                    failed_tests: vec!["AppTests/testFlaky".into(), "AppTests/testHardFail".into()],
                    durations_ms: BTreeMap::from([
                        ("AppTests/testFast".into(), 10.0),
                        ("AppTests/testFlaky".into(), 25.0),
                        ("AppTests/testHardFail".into(), 30.0),
                    ]),
                    duration_ms: 65.0,
                    ..Default::default()
                })
            } else {
                Ok(TestPassResult {
                    ok: false,
                    passed_tests: vec!["AppTests/testFlaky".into()],
                    failed_tests: vec!["AppTests/testHardFail".into()],
                    duration_ms: 40.0,
                    ..Default::default()
                })
            }
        },
    )
    .unwrap();
    assert!(!rep1.overall_ok);
    assert_eq!(hist1.total_runs, 1);
    assert_eq!(hist1.rolling_stats["AppTests/testFlaky"].flake_count, 1);
    assert_eq!(hist1.rolling_stats["AppTests/testHardFail"].fail_count, 1);

    // `--only-failed` selects exact failing test from Run 1
    let selected = select_only_failed_from_store(cache_base, repo_id).unwrap();
    assert_eq!(selected, vec!["AppTests/testHardFail"]);

    // A compile error while fixing the failure prevents the test runner from starting.
    let (blocked, unchanged) = run_with_flake_retries_and_persist(
        cache_base,
        repo_id,
        &FlakeRetryOptions {
            max_retries: 0,
            initial_tests: selected.clone(),
        },
        |_| {
            Ok(TestPassResult {
                ok: false,
                ..Default::default()
            })
        },
    )
    .unwrap();
    assert!(!blocked.overall_ok);
    assert!(blocked.outcomes.is_empty());
    assert_eq!(unchanged, hist1);
    assert_eq!(
        select_only_failed_from_store(cache_base, repo_id).unwrap(),
        selected
    );

    // The next retry can still run testHardFail.
    let (rep2, hist2) = run_with_flake_retries_and_persist(
        cache_base,
        repo_id,
        &FlakeRetryOptions {
            max_retries: 0,
            initial_tests: selected,
        },
        |filter| {
            assert_eq!(filter, &["AppTests/testHardFail"]);
            Ok(TestPassResult {
                ok: true,
                passed_tests: vec!["AppTests/testHardFail".into()],
                durations_ms: BTreeMap::from([("AppTests/testHardFail".into(), 22.0)]),
                duration_ms: 22.0,
                ..Default::default()
            })
        },
    )
    .unwrap();
    assert!(rep2.overall_ok);
    assert!(rep2.clean_pass);
    assert_eq!(hist2.total_runs, 2);
    assert_eq!(hist2.rolling_stats["AppTests/testHardFail"].fail_count, 1);
    assert_eq!(hist2.rolling_stats["AppTests/testHardFail"].pass_count, 1);

    // Subsequent `--only-failed` must refuse to run 0 tests and report clear error
    let no_failed_err = select_only_failed_from_store(cache_base, repo_id).unwrap_err();
    assert!(no_failed_err.to_string().contains("no failed tests"));
}

#[test]
fn failure_precedence_zero_retries_and_symlink_safety() {
    // When a parameterized test reports both a pass and a failure in the same pass, failure wins.
    let mut calls = 0u32;
    let report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 0,
            initial_tests: Vec::new(),
        },
        |_| {
            calls += 1;
            Ok(TestPassResult {
                ok: false,
                passed_tests: vec!["Suite/testParam".into()],
                failed_tests: vec!["Suite/testParam".into()],
                duration_ms: 15.0,
                ..Default::default()
            })
        },
    )
    .unwrap();
    assert_eq!(calls, 1);
    assert!(!report.overall_ok);
    assert!(report.passed_tests.is_empty());
    assert_eq!(report.failed_tests, vec!["Suite/testParam"]);

    #[cfg(unix)]
    {
        let td = tempfile::tempdir().unwrap();
        let cache_base = td.path().join("cache");
        fs::create_dir_all(cache_base.join("test-history")).unwrap();
        let outside = td.path().join("outside.json");
        fs::write(&outside, b"{}").unwrap();
        let link = test_history_path(&cache_base, "symlinked-repo");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert!(load_test_run_history(&cache_base, "symlinked-repo").is_err());
        let hist = TestRunHistory::empty("symlinked-repo", 1_700_000_000);
        assert!(save_test_run_history(&cache_base, &hist).is_err());
    }
}

#[test]
fn skipped_failure_stays_pending_across_auto_retry_and_saved_selection() {
    let dir = tempfile::tempdir().unwrap();
    let id = "CreditTests/Invoice/testCost";
    let mut pending = ConfigurationRetries::default();
    let mut results = ReportCompleteness::default();
    results
        .configuration_results
        .entry("Blue".into())
        .or_default()
        .add(Outcome::Passed);
    results
        .configuration_results
        .entry("Gold".into())
        .or_default()
        .add(Outcome::Failed);
    let mut report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 1,
            initial_tests: vec![],
        },
        |filter| {
            let mut pass = TestPassResult::default();
            let outcome = if filter.is_empty() {
                pass.failed_tests.push(id.into());
                Outcome::Failed
            } else {
                assert_eq!(filter, [id]);
                pass.ok = true;
                pass.passed_tests.push(id.into());
                Outcome::Skipped
            };
            results
                .configuration_exceptions
                .entry(id.into())
                .or_default()
                .insert("Gold".into(), outcome);
            let attempt = if filter.is_empty() { 1 } else { 2 };
            let problem =
                check_configuration_retries(&mut pending, &mut pass, &results, attempt, filter);
            if !filter.is_empty() {
                assert!(problem.unwrap().contains("Gold"));
                assert!(!pass.ok);
                assert!(pass.passed_tests.is_empty());
            }
            Ok(pass)
        },
    )
    .unwrap();
    assert!(!report.overall_ok);
    assert_eq!(report.failed_tests, [id]);
    assert_eq!(report.flaky_count, 0);
    pending.finish(&mut report);
    record_flake_run_into_history(dir.path(), "demo", &report, None, true).unwrap();
    let (ids, mut prior) = select_failed_with_configurations(dir.path(), "demo").unwrap();
    assert_eq!(ids, [id]);
    assert_eq!(prior.required[id], BTreeSet::from(["Gold".into()]));
    let mut pass = TestPassResult {
        ok: true,
        passed_tests: ids,
        ..Default::default()
    };
    results.configuration_exceptions.clear();
    // Both configurations printed a pass, but teardown did not finish.
    pass.ok = false;
    assert!(check_configuration_retries(&mut prior, &mut pass, &results, 1, &[]).is_none());
    assert_eq!(prior.required[id], BTreeSet::from(["Gold".into()]));
    pass.ok = true;
    results.configuration_results.remove("Gold");
    assert!(check_configuration_retries(&mut prior, &mut pass, &results, 1, &[]).is_some());
    assert!(!pass.ok && pass.failed_tests.is_empty());
    assert_eq!(pass.passed_tests, [id]);
    assert_eq!(prior.required[id], BTreeSet::from(["Gold".into()]));
    let mut recovered = TestPassResult {
        ok: true,
        passed_tests: vec![id.into()],
        ..Default::default()
    };
    results
        .configuration_results
        .entry("Gold".into())
        .or_default()
        .add(Outcome::Passed);
    results
        .configuration_exceptions
        .entry(id.into())
        .or_default()
        .insert("Blue".into(), Outcome::Skipped);
    assert!(check_configuration_retries(&mut prior, &mut recovered, &results, 1, &[]).is_none());
    assert!(prior.required.is_empty());
    assert!(recovered.ok);
}

#[test]
fn a_missing_configuration_retry_stays_selectable_without_counting_an_absent_method() {
    let id = "Tests/Invoice/testCost";
    let absent = "Tests/Invoice/testTax";
    let required: FailedConfigurations = [id, absent]
        .into_iter()
        .map(|id| (id.to_owned(), BTreeSet::from(["Gold".into()])))
        .collect();
    let mut pass = TestPassResult {
        ok: true,
        passed_tests: vec![id.into()],
        ..Default::default()
    };
    let mut results = ReportCompleteness {
        report_incomplete: Some("testTax missing".into()),
        missing_tests: vec![absent.into()],
        ..Default::default()
    };
    results
        .configuration_results
        .entry("Gold".into())
        .or_default()
        .add(Outcome::ExpectedFailure);
    results
        .configuration_exceptions
        .entry(id.into())
        .or_default()
        .insert("Gold".into(), Outcome::ExpectedFailure);
    let mut pending = ConfigurationRetries {
        required,
        ..Default::default()
    };
    let reason = check_configuration_retries(&mut pending, &mut pass, &results, 1, &[]).unwrap();
    assert!(reason.contains(absent) && !reason.contains(id));
    assert!(!pass.ok);
    assert!(pass.failed_tests.is_empty());
    assert_eq!(pass.passed_tests, [id]);
    let mut history = TestRunHistory::empty("demo", 0);
    history.failed_configurations = pending.required;
    assert_eq!(select_only_failed_tests(&history).unwrap(), [absent]);
}

#[test]
fn same_name_cannot_clear_a_failure_in_another_environment() {
    let dir = tempfile::tempdir().unwrap();
    let id = "CreditTests/Invoice/testCost";
    let mut retries = ConfigurationRetries::default();
    let mut results = ReportCompleteness::default();
    let mut report = run_with_flake_retries(&FlakeRetryOptions::default(), |_| {
        let mut pass = TestPassResult::from_failures(
            false,
            1.0,
            [(id.to_string(), "wrong mode".to_string())].into_iter(),
        );
        results
            .configuration_results
            .entry("Gold".into())
            .or_default()
            .add(Outcome::Failed);
        results
            .configuration_exceptions
            .entry(id.into())
            .or_default()
            .insert("Gold".into(), Outcome::Failed);
        results
            .configuration_inputs
            .insert("Gold".into(), "original".into());
        assert!(check_configuration_retries(&mut retries, &mut pass, &results, 1, &[]).is_none());
        Ok(pass)
    })
    .unwrap();
    retries.finish(&mut report);
    let history = record_flake_run_into_history(dir.path(), "demo", &report, None, true).unwrap();
    assert_eq!(
        history
            .failed_configuration_inputs
            .get("Gold")
            .map(String::as_str),
        Some("original")
    );
    assert!(!serde_json::to_string(&report).unwrap().contains("original"));
    let (_, mut prior) = select_failed_with_configurations(dir.path(), "demo").unwrap();
    results.configuration_exceptions.clear();
    results.configuration_results.clear();
    results
        .configuration_results
        .entry("Gold".into())
        .or_default()
        .add(Outcome::Passed);
    for input in [Some("new"), None, Some("original")] {
        results.configuration_inputs.clear();
        if let Some(input) = input {
            results
                .configuration_inputs
                .insert("Gold".into(), input.into());
        }
        let mut pass = TestPassResult {
            ok: true,
            passed_tests: vec![id.into()],
            ..Default::default()
        };
        let issue = check_configuration_retries(&mut prior, &mut pass, &results, 1, &[]);
        if input == Some("original") {
            assert!(pass.ok && issue.is_none() && prior.required.is_empty());
        } else {
            assert!(
                !pass.ok
                    && issue
                        .as_deref()
                        .is_some_and(|s| s.contains("Gold") && s.contains("inputs"))
            );
            assert!(pass.failed_tests.is_empty());
            assert_eq!(pass.passed_tests, [id]);
            assert_eq!(prior.required[id], BTreeSet::from(["Gold".into()]));
        }
    }
    prior.finish(&mut report);
    assert!(report.failed_configuration_inputs.is_empty());
}

#[test]
fn concurrent_completed_passes_each_contribute_to_the_same_history() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let run = |id: &str| {
        run_with_flake_retries(&FlakeRetryOptions::default(), |_| {
            Ok(TestPassResult {
                ok: true,
                passed_tests: vec![id.into()],
                ..Default::default()
            })
        })
        .unwrap()
    };
    let count = 8;
    let start = std::sync::Barrier::new(count);
    let start = &start;
    std::thread::scope(|scope| {
        for i in 0..count {
            scope.spawn(move || {
                let pass = run(&format!("Tests/Cart/testItem{i}"));
                start.wait();
                record_flake_run_into_history(root, "shared", &pass, Some(100), false).unwrap();
            });
        }
    });
    let history = load_test_run_history(root, "shared").unwrap().unwrap();
    assert_eq!(history.total_runs, count as u64);
    assert_eq!(history.rolling_stats.len(), count);
    for i in 0..count {
        let stats = &history.rolling_stats[&format!("Tests/Cart/testItem{i}")];
        assert_eq!((stats.total_runs, stats.pass_count), (1, 1));
    }
    assert_eq!(history.passed_tests.len(), 1);
}

#[test]
fn late_retry_preserves_the_newer_selection_and_its_own_observations() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let make_report = |id: &str, ok| {
        run_with_flake_retries(&FlakeRetryOptions::default(), |_| {
            let mut pass = TestPassResult {
                ok,
                ..Default::default()
            };
            if ok {
                pass.passed_tests.push(id.into());
            } else {
                pass.failed_tests.push(id.into());
            }
            Ok(pass)
        })
        .unwrap()
    };
    let first = make_report("Tests/Cost", false);
    let mut next = make_report("Tests/Tax", false);
    next.failed_configurations
        .insert("Tests/Tax".into(), BTreeSet::from(["Gold".into()]));
    next.failed_configuration_inputs
        .insert("Gold".into(), "original".into());
    record_flake_run_into_history(root, "app", &first, Some(100), true).unwrap();
    let (_, earlier) = select_failed_with_configurations(root, "app").unwrap();
    let mut late = make_report("Tests/Cost", true);
    earlier.finish(&mut late);
    record_flake_run_into_history(root, "app", &next, Some(200), true).unwrap();
    let (ids, current) = select_failed_with_configurations(root, "app").unwrap();
    assert_eq!(ids, ["Tests/Tax"]);
    assert_eq!(
        late.persist_history(root, "app", false),
        Some(HistoryWarning::Superseded)
    );
    assert!(late.overall_ok);
    let h = load_test_run_history(root, "app").unwrap().unwrap();
    assert_eq!(h.total_runs, 3);
    assert_eq!(h.current_test_ids(), ["Tests/Tax"]);
    assert_eq!(h.last_full_run_unix, Some(200));
    assert_eq!(h.rolling_stats["Tests/Cost"].last_seen_unix, 100);
    assert_eq!(h.rolling_stats["Tests/Cost"].pass_count, 1);
    assert_eq!(h.rolling_stats["Tests/Cost"].fail_count, 1);
    assert_eq!(h.failed_tests, next.failed_tests);
    assert_eq!(h.failed_configurations, next.failed_configurations);
    assert_eq!(
        h.failed_configuration_inputs,
        next.failed_configuration_inputs
    );
    let mut resolved = make_report("Tests/Tax", true);
    let mut current = current;
    current.required.clear();
    current.finish(&mut resolved);
    assert_eq!(resolved.persist_history(root, "app", false), None);
    assert!(select_only_failed_from_store(root, "app").is_err());
    let path = test_history_path(root, "app");
    fs::remove_file(&path).unwrap();
    assert_eq!(
        late.persist_history(root, "app", false),
        Some(HistoryWarning::Superseded)
    );
    assert!(!path.exists());
    assert_eq!(next.persist_history(root, "app", true), None);
    assert_eq!(
        late.persist_history(root, "app", false),
        Some(HistoryWarning::Superseded)
    );
    assert_eq!(
        select_only_failed_from_store(root, "app").unwrap(),
        ["Tests/Tax"]
    );
    let mut failed = make_report("Tests/Cost", false);
    assert_eq!(
        failed.persist_history(&path, "other", true),
        Some(HistoryWarning::WriteFailed)
    );
    assert!(!failed.overall_ok);
}

#[test]
fn unrelated_pending_configuration_does_not_corrupt_passing_flake_retry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let test_x = "Suite/Tests/testX";
    let test_y = "Suite/Tests/testY";

    // Seed prior history where X failed normally and Y failed in configuration "Gold".
    let mut prior_history = TestRunHistory::empty("app", 100);
    prior_history.failed_tests = vec![test_x.into(), test_y.into()];
    prior_history
        .failed_configurations
        .insert(test_y.into(), BTreeSet::from(["Gold".into()]));
    prior_history
        .failed_configuration_inputs
        .insert("Gold".into(), "gold-env".into());
    save_test_run_history(root, &prior_history).unwrap();

    let (selected, mut pending) = select_failed_with_configurations(root, "app").unwrap();
    assert_eq!(selected, vec![test_x, test_y]);

    let mut attempt = 0u32;
    let mut report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 2,
            initial_tests: selected,
        },
        |pass_filters| {
            attempt += 1;
            let mut results = ReportCompleteness::default();
            results
                .configuration_results
                .entry("Blue".into())
                .or_default()
                .add(Outcome::Passed);
            results
                .configuration_inputs
                .insert("Blue".into(), "blue-env".into());

            if attempt == 1 {
                // Pass 1: X fails; Y passes in Blue only (Gold missing -> Y stays pending).
                let mut pass = TestPassResult {
                    ok: false,
                    passed_tests: vec![test_y.into()],
                    failed_tests: vec![test_x.into()],
                    failure_messages: BTreeMap::from([(test_x.into(), "transient flake".into())]),
                    durations_ms: BTreeMap::from([(test_x.into(), 20.0), (test_y.into(), 15.0)]),
                    duration_ms: 35.0,
                    ..Default::default()
                };
                let issue = check_configuration_retries(
                    &mut pending,
                    &mut pass,
                    &results,
                    attempt,
                    pass_filters,
                );
                assert!(
                    issue
                        .as_deref()
                        .is_some_and(|m| m.contains(test_y) && m.contains("Gold")),
                    "pass 1 must flag Y's missing Gold configuration, got {issue:?}"
                );
                Ok(pass)
            } else {
                // Pass 2: retry only X; Y is NOT in pass_filters. X passes cleanly.
                assert_eq!(pass_filters, [test_x]);
                let mut pass = TestPassResult {
                    ok: true,
                    passed_tests: vec![test_x.into()],
                    durations_ms: BTreeMap::from([(test_x.into(), 18.0)]),
                    duration_ms: 18.0,
                    ..Default::default()
                };
                let issue = check_configuration_retries(
                    &mut pending,
                    &mut pass,
                    &results,
                    attempt,
                    pass_filters,
                );
                assert!(
                    issue.is_none(),
                    "unrelated pending Y must not corrupt passing retry of X: {issue:?}"
                );
                assert!(pass.ok, "passing retry of X must remain confirmed");
                Ok(pass)
            }
        },
    )
    .unwrap();

    // X must be classified Flaky (failed 1x, passed attempt 2), NOT Failed with bumped fail_count.
    assert_eq!(
        attempt, 2,
        "must not waste attempt 3 after X passed on attempt 2"
    );
    assert_eq!(report.flaky_tests, vec![test_x]);
    assert!(report.failed_tests.is_empty());
    let x_outcome = report
        .outcomes
        .iter()
        .find(|o| o.test_id == test_x)
        .expect("outcome for X");
    assert_eq!(
        x_outcome.classification,
        FlakeClassification::Flaky {
            failed_attempts: 1,
            passed_on_attempt: 2,
        }
    );

    // Accumulated unresolved reason for Y is preserved across pass 2 (never overwritten by None).
    let unresolved = pending
        .unresolved_reason()
        .expect("Y's unresolved configuration reason must survive pass 2");
    assert!(unresolved.contains(test_y) && unresolved.contains("Gold"));
    pending.finish(&mut report);
    report.overall_ok = false;
    report.clean_pass = false;
    report.unattributed_failure_reason = Some(unresolved);

    // Persisting records X as flaky (flake_count == 1, fail_count == 0), never bumping fail_count.
    assert_eq!(report.persist_history(root, "app", false), None);
    let saved = load_test_run_history(root, "app").unwrap().unwrap();
    assert_eq!(saved.rolling_stats[test_x].flake_count, 1);
    assert_eq!(saved.rolling_stats[test_x].fail_count, 0);
    assert_eq!(
        saved.failed_configurations[test_y],
        BTreeSet::from(["Gold".into()])
    );
}

#[test]
fn only_failed_partial_crash_and_narrowed_filter_preserve_unrun_prior_failures() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = "Suite/Tests/testA";
    let b = "Suite/Tests/testB";
    let c = "Suite/Tests/testC";

    // Prior history has failed [A, B, C] plus a failing configuration on C.
    let mut initial = TestRunHistory::empty("app", 100);
    initial.failed_tests = vec![a.into(), b.into(), c.into()];
    initial
        .failed_configurations
        .insert(c.into(), BTreeSet::from(["Gold".into()]));
    initial
        .failed_configuration_inputs
        .insert("Gold".into(), "gold-env".into());
    save_test_run_history(root, &initial).unwrap();

    // Crash mid-run during --only-failed: only A reports failure before runner exits; B & C never run.
    let (selected, pending) = select_failed_with_configurations(root, "app").unwrap();
    assert_eq!(selected, vec![a, b, c]);
    let mut crash_report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 0,
            initial_tests: selected.clone(),
        },
        |_| {
            Ok(TestPassResult {
                ok: false,
                failed_tests: vec![a.into()],
                failure_messages: BTreeMap::from([(a.into(), "assertion failed".into())]),
                ..Default::default()
            })
        },
    )
    .unwrap();
    let missing = missing_requested_test_ids(
        &selected,
        &TestPassResult {
            ok: false,
            failed_tests: vec![a.into()],
            ..Default::default()
        },
    );
    assert_eq!(missing, vec![b, c]);
    pending.finish(&mut crash_report);
    assert_eq!(crash_report.persist_history(root, "app", false), None);

    // Persisted history MUST retain [A, B, C] (never shrink to [A]) and C's failed configuration.
    let after_crash = load_test_run_history(root, "app").unwrap().unwrap();
    assert_eq!(after_crash.failed_tests, vec![a, b, c]);
    assert_eq!(
        after_crash.failed_configurations[c],
        BTreeSet::from(["Gold".into()])
    );
    assert_eq!(
        after_crash
            .failed_configuration_inputs
            .get("Gold")
            .map(String::as_str),
        Some("gold-env")
    );

    // Narrowed --only-failed --filter A where A passes -> A is cleared, unrun [B, C] + C config stay.
    let (_, mut narrowed_pending) = select_failed_with_configurations(root, "app").unwrap();
    narrowed_pending.required.retain(|id, _| id == a);
    let mut narrowed_report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 0,
            initial_tests: vec![a.into()],
        },
        |_| {
            Ok(TestPassResult {
                ok: true,
                passed_tests: vec![a.into()],
                ..Default::default()
            })
        },
    )
    .unwrap();
    narrowed_pending.finish(&mut narrowed_report);
    assert_eq!(narrowed_report.persist_history(root, "app", false), None);

    let after_narrow = load_test_run_history(root, "app").unwrap().unwrap();
    assert_eq!(after_narrow.failed_tests, vec![b, c]);
    assert_eq!(
        after_narrow.failed_configurations[c],
        BTreeSet::from(["Gold".into()])
    );
    assert_eq!(
        select_only_failed_from_store(root, "app").unwrap(),
        vec![b, c]
    );
}

#[test]
fn retry_pass_error_preserves_pass_one_failures_and_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = "Suite/Tests/testA";
    let ok_id = "Suite/Tests/testStable";
    let mut attempt = 0u32;

    let report = run_with_flake_retries(
        &FlakeRetryOptions {
            max_retries: 2,
            initial_tests: Vec::new(),
        },
        |filter| {
            attempt += 1;
            if attempt == 1 {
                Ok(TestPassResult {
                    ok: false,
                    passed_tests: vec![ok_id.into()],
                    failed_tests: vec![a.into()],
                    durations_ms: BTreeMap::from([(ok_id.into(), 11.5), (a.into(), 42.25)]),
                    failure_messages: BTreeMap::from([(a.into(), "expected 200, got 500".into())]),
                    duration_ms: 53.75,
                    ..Default::default()
                })
            } else {
                assert_eq!(filter, [a]);
                Err(anyhow::anyhow!("sim lease failed"))
            }
        },
    )
    .expect("retry error must return Ok(report) preserving pass 1 failures");

    assert_eq!(attempt, 2, "retry loop must stop immediately on runner Err");
    assert!(!report.overall_ok);
    assert!(!report.clean_pass);
    assert_eq!(report.failed_tests, vec![a]);
    assert_eq!(report.passed_tests, vec![ok_id]);
    let reason = report
        .unattributed_failure_reason
        .as_deref()
        .expect("unattributed_failure_reason must record retry Err");
    assert!(
        reason.contains("sim lease failed") && reason.contains("attempt 2"),
        "unexpected reason: {reason}"
    );
    let a_outcome = report
        .outcomes
        .iter()
        .find(|o| o.test_id == a)
        .expect("pass 1 failed outcome preserved");
    assert_eq!(
        a_outcome.classification,
        FlakeClassification::Failed { failed_attempts: 1 }
    );
    assert_eq!(a_outcome.duration_ms, 42.25);
    assert_eq!(
        a_outcome.last_failure_message.as_deref(),
        Some("expected 200, got 500")
    );

    // Persisting preserves pass 1's failure so `--only-failed` still sees A.
    let saved = record_flake_run_into_history(root, "app", &report, Some(200), true).unwrap();
    assert_eq!(saved.failed_tests, vec![a]);
    assert_eq!(select_only_failed_from_store(root, "app").unwrap(), vec![a]);
}
