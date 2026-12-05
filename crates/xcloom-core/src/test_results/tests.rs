use super::console::{self, classify, clean_line, logical_lines, scrape, ConsoleLine};
use super::event_stream::{self, canonical_id};
use super::xcresult::{self, decode_enumeration, select};
use super::*;
use proptest::prelude::*;

// Recorded from real runs: a SwiftPM package with XCTest and Swift Testing cases (pass, fail,
// skip, `XCTExpectFailure`, `withKnownIssue`, parameterized, nested and disabled suites) run
// with `xcodebuild test` and `swift test --event-stream-output-path`; and an excerpt of an
// iOS app's `xcodebuild test` console where an app log line without a newline swallowed the
// start of a result line. Local paths were replaced.
const LIB_SUMMARY: &str = include_str!("fixtures/lib_xcresult_summary.json");
const LIB_TESTS: &str = include_str!("fixtures/lib_xcresult_tests.json");
const LIB_ENUMERATION: &str = include_str!("fixtures/lib_enumerate_tests.json");
const LIB_EVENTS: &str = include_str!("fixtures/lib_swift_testing_events.jsonl");
const LIB_SWIFTPM_CONSOLE: &str = include_str!("fixtures/lib_swiftpm_console.txt");
const APP_CONSOLE: &str = include_str!("fixtures/scamp_lock_screen_console.txt");
// The same app's `-enumerate-tests` output and `.xctestrun` (trimmed to its test selection
// keys) for a scheme with `<SkippedTests>`.
const APP_ENUMERATION: &str = include_str!("fixtures/scamp_enumerate_tests.json");
const APP_XCTESTRUN: &str = include_str!("fixtures/scamp_skip.xctestrun");

fn ids(results: &RunResults) -> Vec<&str> {
    let mut v: Vec<&str> = results.cases.iter().map(|c| c.id.as_str()).collect();
    v.sort();
    v
}

fn case<'a>(results: &'a RunResults, id: &str) -> &'a CaseResult {
    results
        .cases
        .iter()
        .find(|c| c.id.as_str() == id)
        .unwrap_or_else(|| panic!("no result for {id}: {:?}", ids(results)))
}

#[test]
fn clean_line_strips_ansi_and_invisible_format_characters() {
    assert_eq!(
        clean_line("\u{1b}[1;32m✔\u{1b}[0m Test foo() passed after 0.001 seconds."),
        "✔ Test foo() passed after 0.001 seconds."
    );
    assert_eq!(
        clean_line("\u{1b}]8;;file:///x\u{7}link\u{1b}]8;;\u{1b}\\ tail"),
        "link tail"
    );
    assert_eq!(
        clean_line("\u{200B}\u{FEFF}✔\u{FE0F} Test\u{2060} foo()\u{200D} passed"),
        "✔ Test foo() passed"
    );
    assert_eq!(
        clean_line("  \t Executed 1 test, with 0 failures  "),
        "Executed 1 test, with 0 failures"
    );
}

#[test]
fn logical_lines_split_a_result_line_off_an_unterminated_log_line() {
    let raw = "2026-11-28 14:12:42.140896+0700 App[1:2] [logging] BUG IN CLIENT OF libsqlite3.dyl✔ Test \"Walk\" passed after 0.106 seconds.\nnext";
    assert_eq!(
        logical_lines(raw),
        vec![
            "2026-11-28 14:12:42.140896+0700 App[1:2] [logging] BUG IN CLIENT OF libsqlite3.dyl",
            "✔ Test \"Walk\" passed after 0.106 seconds.",
            "next",
        ]
    );
    // XCTest lines, carriage returns, and a marker inside an issue message.
    let raw = "noise Test Case '-[A.B testX]' passed (0.001 seconds).\rprogress\n✘ Test a() recorded an issue at a.swift:1:2: Expectation failed: s == \"✔ Test b()\"";
    let lines = logical_lines(raw);
    assert_eq!(lines[1], "Test Case '-[A.B testX]' passed (0.001 seconds).");
    assert_eq!(lines[2], "progress");
    assert!(
        lines[3].starts_with("✘ Test a() recorded an issue"),
        "{lines:?}"
    );
    assert_eq!(lines.len(), 4);
}

#[test]
fn logical_lines_take_a_log_line_out_of_the_result_line_it_interrupted() {
    // Recorded: an app log line written into the middle of a Swift Testing result line.
    let raw = "\
✔ Test \"Disabling local agent bridge d2026-11-28 14:59:35.173525+0700 Scamp[96675:289855115] [logging] invalidated open fd: 81 (0x11)
eletes the projection file cleanly and resets write toggle\" passed after 0.044 seconds.
2026-11-28 14:59:35.173517+0700 Scamp[96675:289858261] [logging] invalidated open fd: 88 (0x11)
✔ Suite ScampLocalAgentBridgeTests passed after 0.430 seconds.
";
    let lines = logical_lines(raw);
    assert_eq!(
        lines[0],
        "✔ Test \"Disabling local agent bridge deletes the projection file cleanly and resets write toggle\" passed after 0.044 seconds."
    );
    assert!(lines[1].starts_with("2026-11-28 14:59:35.173525+0700 Scamp[96675"));
    assert_eq!(scrape(raw).swift_testing.passed, 1);
    // A date inside an issue message is not a log line.
    let issue = "✘ Test d() recorded an issue at a.swift:1:2: Expectation failed: s == \"2026-11-28 14:59:35 UTC\"\n✘ Test d() failed after 0.001 seconds with 1 issue.\n";
    assert_eq!(logical_lines(issue).len(), 3);
}

#[test]
fn classify_reads_every_result_form() {
    let st = |line: &str| match classify(line) {
        ConsoleLine::SwiftTest { name, outcome, .. } => Some((name, outcome)),
        _ => None,
    };
    assert_eq!(
        st("✔ Test \"adds correctly\" passed after 0.001 seconds."),
        Some(("adds correctly".into(), Outcome::Passed))
    );
    assert_eq!(
        st("✔ Test \"Display\" (aka 'symbolic()') passed after 0.001 seconds."),
        Some(("symbolic()".into(), Outcome::Passed))
    );
    assert_eq!(
        st("✔ Test param(_:) with 3 test cases passed after 0.001 seconds."),
        Some(("param(_:)".into(), Outcome::Passed))
    );
    assert_eq!(
        st("━ Test knownIssuePasses() passed after 0.001 seconds with 1 known issue."),
        Some(("knownIssuePasses()".into(), Outcome::ExpectedFailure))
    );
    assert_eq!(
        st("✘ Test failing() failed after 0.001 seconds with 1 issue."),
        Some(("failing()".into(), Outcome::Failed))
    );
    assert_eq!(
        st("➜ Test skipped() skipped: \"not today\""),
        Some(("skipped()".into(), Outcome::Skipped))
    );
    // A test named `skipped()` starting is not a skip.
    assert!(matches!(
        classify("◇ Test skipped() started."),
        ConsoleLine::SwiftTestStarted { .. }
    ));
    match classify("━ Test knownIssuePasses() recorded a known issue at LibTests.swift:8:52: Expectation failed: add(1, 1) == 3") {
        ConsoleLine::SwiftIssue(issue) => {
            assert!(issue.known);
            assert_eq!(issue.line, Some(8));
            assert_eq!(issue.message, "Expectation failed: add(1, 1) == 3");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        classify("◇ Test case passing 1 argument x → 1 to param(_:) started."),
        ConsoleLine::SwiftArgumentCase
    ));
    assert_eq!(
        classify("✘ Test run with 10 tests in 4 suites failed after 0.001 seconds with 3 issues (including 1 known issue)."),
        ConsoleLine::SwiftRunSummary { tests: 10 }
    );
    assert_eq!(classify("◇ Test run started."), ConsoleLine::SwiftRun);
    assert_eq!(
        classify("Test case '-[AppTests.LoginTests testLogin]' passed on 'Clone 1 of iPhone 18 Pro - App (123)' (0.250 seconds)"),
        ConsoleLine::XcTestCase {
            raw_id: "-[AppTests.LoginTests testLogin]",
            outcome: Outcome::Passed,
            duration_ms: Some(250.0),
        }
    );
    assert_eq!(
        classify("Executed 7 tests, with 7 tests skipped and 7 failures (7 unexpected) in 1.340 (1.348) seconds"),
        ConsoleLine::XcTestExecuted { tests: 7, skipped: 7, failures: 7 }
    );
    assert_eq!(
        classify("Executed 1 test, with 0 failures (0 unexpected) in 0.001 (0.001) seconds"),
        ConsoleLine::XcTestExecuted {
            tests: 1,
            skipped: 0,
            failures: 0
        }
    );
    assert_eq!(
        console::extract_xctest_bundle_suite_event(
            "Test Suite 'AppTests.xctest' started at 2026-11-28"
        ),
        Some(("AppTests".into(), true))
    );
}

#[test]
fn scrape_counts_the_result_an_app_log_line_swallowed() {
    let s = scrape(APP_CONSOLE);
    assert_eq!(s.swift_testing.total, 9, "{s:?}");
    assert_eq!(s.swift_testing.passed, 9);
    let lines = logical_lines(APP_CONSOLE);
    assert!(lines
        .iter()
        .any(|l| l.starts_with("✔ Test \"Walk button intent")));
    // The excerpt holds one suite of the run, so the run total disagrees.
    assert_eq!(s.swift_testing_stated, Some(41));
    assert!(s.stated_mismatch().is_some());
}

#[test]
fn scrape_matches_both_framework_totals_on_a_swiftpm_run() {
    let s = scrape(LIB_SWIFTPM_CONSOLE);
    assert_eq!(s.xctest.total, 3);
    assert_eq!(s.xctest_stated, Some(3));
    assert_eq!(s.swift_testing_stated, Some(10));
    assert_eq!(
        s.swift_testing,
        SummaryCounts {
            total: 10,
            passed: 5,
            failed: 2,
            skipped: 2,
            expected_failures: 1
        }
    );
    assert_eq!(s.stated_mismatch(), None);

    let dropped: String = LIB_SWIFTPM_CONSOLE
        .lines()
        .filter(|l| !l.contains("✔ Test nested() passed"))
        .map(|l| format!("{l}\n"))
        .collect();
    let mismatch = scrape(&dropped)
        .stated_mismatch()
        .expect("a lost line shows");
    assert!(mismatch.contains("Test run with 10 tests"), "{mismatch}");
}

#[test]
fn scrape_handles_interleaved_parallel_suites() {
    let raw = "\
◇ Test run started.
◇ Suite A started.
◇ Suite B started.
◇ Test one() started.
◇ Test two() started.
✔ Suite B passed after 0.1 seconds.
✔ Test one() passed after 0.1 seconds.
✘ Test two() failed after 0.1 seconds with 1 issue.
✔ Suite A passed after 0.1 seconds.
✘ Test run with 2 tests in 2 suites failed after 0.2 seconds with 1 issue.
";
    let s = scrape(raw);
    assert_eq!(s.swift_testing.total, 2);
    assert_eq!(s.swift_testing.failed, 1);
    assert_eq!(s.stated_mismatch(), None);
}

#[test]
fn xcresult_decodes_every_outcome_of_a_real_run() {
    let r = xcresult::decode(LIB_SUMMARY, LIB_TESTS).unwrap();
    assert_eq!(r.sources, vec![ResultSource::Xcresult]);
    assert!(r.inconsistencies.is_empty(), "{:?}", r.inconsistencies);
    assert_eq!(
        r.counts(),
        SummaryCounts {
            total: 13,
            passed: 6,
            failed: 2,
            skipped: 3,
            expected_failures: 2
        }
    );
    let adds = case(&r, "LibTests/MathSuite/addsCorrectly()");
    assert_eq!(adds.display_name.as_deref(), Some("adds correctly"));
    assert_eq!(adds.outcome, Outcome::Passed);
    assert_eq!(
        case(&r, "LibTests/MathSuite/knownIssuePasses()").outcome,
        Outcome::ExpectedFailure
    );
    assert_eq!(
        case(&r, "LibTests/LegacyTests/testLegacyExpectedFailure()").outcome,
        Outcome::ExpectedFailure
    );
    assert_eq!(
        case(&r, "LibTests/Outer/Inner/nested()").outcome,
        Outcome::Passed
    );
    assert_eq!(case(&r, "LibTests/freeFunction()").outcome, Outcome::Passed);
    let failing = case(&r, "LibTests/MathSuite/failing()");
    assert_eq!(failing.outcome, Outcome::Failed);
    assert_eq!(failing.failures[0].line, Some(7));
    assert!(
        failing.failures[0].message.contains("add(1, 2) == 4"),
        "{:?}",
        failing.failures
    );
}

#[test]
fn xcresult_summary_that_disagrees_with_its_tree_is_inconsistent() {
    let tampered = LIB_SUMMARY.replace("\"totalTestCount\" : 13", "\"totalTestCount\" : 14");
    assert_ne!(tampered, LIB_SUMMARY);
    let r = xcresult::decode(&tampered, LIB_TESTS).unwrap();
    assert_eq!(r.inconsistencies.len(), 2, "{:?}", r.inconsistencies);
    let rec = reconcile(None, &r, None);
    assert!(!rec.is_complete());
}

#[test]
fn enumeration_lists_the_ids_xcresult_reports() {
    let expected = decode_enumeration(LIB_ENUMERATION).unwrap();
    assert_eq!(expected.len(), 13);
    let r = xcresult::decode(LIB_SUMMARY, LIB_TESTS).unwrap();
    let rec = reconcile(Some(&expected), &r, None);
    assert!(rec.is_complete(), "{rec:?}");
    assert_eq!(rec.expected, Some(13));
    assert!(rec.unexpected.is_empty());

    let math = select(expected.clone(), &["LibTests/MathSuite".into()], &[]);
    assert_eq!(math.len(), 7);
    let skipped = select(
        expected.clone(),
        &["LibTests".into()],
        &[
            "LibTests/LegacyTests/testLegacySkip".into(),
            "LibTests/Outer".into(),
        ],
    );
    assert_eq!(skipped.len(), 11);
    assert!(select(expected, &["LibTests/Math".into()], &[]).is_empty());
}

#[test]
fn xctestrun_skips_and_selections_trim_the_enumerated_list() {
    // A scheme that skips one test in each target; xcodebuild still enumerates all 48.
    let enumerated = decode_enumeration(APP_ENUMERATION).unwrap();
    assert_eq!(enumerated.len(), 48);
    let configs = xcresult::decode_xctestrun(APP_XCTESTRUN.as_bytes()).unwrap();
    assert_eq!(configs.len(), 1);
    let kept = xcresult::apply_xctestrun(enumerated, &configs);
    assert_eq!(kept.len(), 46);
    assert!(!kept
        .iter()
        .any(|t| t.as_str() == "ScampTests/ScampLockScreenTests/focusBySpecies()"));
    assert!(!kept.iter().any(|t| t
        .as_str()
        .ends_with("testUndoCareEventIntentRemovesLoggedEvent()")));

    // Format 2 (test plans): one entry per configuration; a test counts when any runs it.
    let v2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>TestConfigurations</key><array>
 <dict><key>Name</key><string>English</string><key>TestTargets</key><array>
  <dict><key>BlueprintName</key><string>AppTests</string>
   <key>OnlyTestIdentifiers</key><array><string>LoginTests</string></array></dict>
 </array></dict>
 <dict><key>Name</key><string>German</string><key>TestTargets</key><array>
  <dict><key>BlueprintName</key><string>AppTests</string>
   <key>SkipTestIdentifiers</key><array><string>LoginTests/testSlow</string></array></dict>
 </array></dict>
</array>
<key>__xctestrun_metadata__</key><dict><key>FormatVersion</key><integer>2</integer></dict>
</dict></plist>"#;
    let configs = xcresult::decode_xctestrun(v2.as_bytes()).unwrap();
    assert_eq!(configs.len(), 2);
    let ids = vec![
        TestId::new("AppTests/LoginTests/testSlow()"),
        TestId::new("AppTests/CartTests/testTotal()"),
        TestId::new("OtherTests/X/testY()"),
    ];
    let kept = xcresult::apply_xctestrun(ids, &configs);
    assert_eq!(
        kept,
        vec![
            TestId::new("AppTests/LoginTests/testSlow()"),
            TestId::new("AppTests/CartTests/testTotal()")
        ]
    );
}

#[test]
fn event_stream_reports_known_issues_as_expected_failures() {
    let d = event_stream::decode(LIB_EVENTS, Some("LibTests")).unwrap();
    assert_eq!(d.planned.len(), 10);
    let r = &d.results;
    assert!(r.inconsistencies.is_empty(), "{:?}", r.inconsistencies);
    assert!(r.run_failures.is_empty());
    assert_eq!(
        r.counts(),
        SummaryCounts {
            total: 10,
            passed: 5,
            failed: 2,
            skipped: 2,
            expected_failures: 1
        }
    );
    assert_eq!(
        case(r, "LibTests/MathSuite/knownIssuePasses()").outcome,
        Outcome::ExpectedFailure
    );
    assert_eq!(
        case(r, "LibTests/MathSuite/knownIssueIntermittentNotRecorded()").outcome,
        Outcome::Passed
    );
    let not_recorded = case(r, "LibTests/MathSuite/knownIssueNotRecordedFails()");
    assert_eq!(not_recorded.outcome, Outcome::Failed);
    assert_eq!(
        not_recorded.failures[0].message,
        "Known issue was not recorded"
    );
    let failing = case(r, "LibTests/MathSuite/failing()");
    assert_eq!(failing.failures[0].line, Some(7));
    assert!(failing.failures[0]
        .message
        .starts_with("Expectation failed: add(1, 2) == 4"));
    assert_eq!(
        case(r, "LibTests/DisabledSuite/insideDisabled()").outcome,
        Outcome::Skipped
    );
    assert_eq!(
        case(r, "LibTests/Outer/Inner/nested()").outcome,
        Outcome::Passed
    );
    assert_eq!(
        case(r, "LibTests/MathSuite/param(_:)").outcome,
        Outcome::Passed
    );
    assert_eq!(
        case(r, "LibTests/MathSuite/addsCorrectly()")
            .display_name
            .as_deref(),
        Some("adds correctly")
    );
    let rec = reconcile(Some(&d.planned), r, Some(10));
    assert!(
        rec.is_complete() && rec.console_mismatch.is_none(),
        "{rec:?}"
    );
}

#[test]
fn event_stream_cut_short_reports_missing_tests() {
    let cut: String = LIB_EVENTS
        .lines()
        .take_while(|l| !l.contains("\"testEnded\"") || !l.contains("nested()"))
        .map(|l| format!("{l}\n"))
        .collect();
    let d = event_stream::decode(&cut, Some("LibTests")).unwrap();
    let rec = reconcile(Some(&d.planned), &d.results, None);
    assert!(!rec.is_complete());
    assert!(
        rec.missing
            .iter()
            .any(|t| t.as_str() == "LibTests/Outer/Inner/nested()"),
        "{rec:?}"
    );
    let reason = rec.incomplete_reason().unwrap();
    assert!(reason.contains("runEnded"), "{reason}");
    assert!(reason.contains("expected tests have no result"), "{reason}");

    assert!(
        event_stream::decode("{\"version\":1,\"kind\":\"event\",\"payload\":{}}", None).is_err()
    );
}

#[test]
fn a_cut_off_last_line_keeps_the_results_before_it() {
    let whole = event_stream::decode(LIB_EVENTS, Some("LibTests")).unwrap();
    // Everything up to the nested test's end, then half of that line without its newline.
    let lines: Vec<&str> = LIB_EVENTS.lines().collect();
    let end = lines
        .iter()
        .position(|l| l.contains("\"testEnded\"") && l.contains("nested()"))
        .unwrap();
    let mut cut: String = lines[..end].iter().map(|l| format!("{l}\n")).collect();
    cut.push_str(&lines[end][..lines[end].len() / 2]);

    let d = event_stream::decode(&cut, Some("LibTests")).unwrap();
    assert_eq!(d.planned, whole.planned);
    assert!(!d.results.cases.is_empty());
    assert!(
        d.results
            .inconsistencies
            .iter()
            .any(|i| i.contains("cut off")),
        "{:?}",
        d.results.inconsistencies
    );
    let rec = reconcile(Some(&d.planned), &d.results, None);
    assert!(!rec.is_complete());

    // A malformed line that was written whole is still an error.
    let mut bad = cut.clone();
    bad.push('\n');
    assert!(event_stream::decode(&bad, Some("LibTests")).is_err());
}

#[test]
fn canonical_ids_drop_the_source_location_and_rename_the_module() {
    assert_eq!(
        canonical_id(
            "LibTests.MathSuite/addsCorrectly()/LibTests.swift:6:4",
            Some("Lib Tests")
        ),
        "Lib Tests/MathSuite/addsCorrectly()"
    );
    assert_eq!(
        canonical_id("LibTests.freeFunction()/LibTests.swift:14:2", None),
        "LibTests/freeFunction()"
    );
    assert_eq!(
        canonical_id("LibTests.Outer/Inner/nested()/LibTests.swift:25:6", None),
        "LibTests/Outer/Inner/nested()"
    );
    assert_eq!(
        canonical_id("LibTests.Outer/Inner", None),
        "LibTests/Outer/Inner"
    );
}

#[test]
fn reconcile_matches_xctest_spellings_and_flags_console_gaps() {
    let mut r = RunResults::empty(ResultSource::Xcresult);
    for (id, outcome) in [
        ("App/LoginTests/testLogin()", Outcome::Passed),
        ("App/Suite/check()", Outcome::Failed),
    ] {
        r.push(CaseResult {
            id: TestId::new(id),
            display_name: None,
            outcome,
            framework: TestFramework::Unknown,
            duration_ms: None,
            failures: Vec::new(),
        });
    }
    let expected = vec![
        TestId::new("App/LoginTests/testLogin"),
        TestId::new("App/Suite/check()"),
        TestId::new("App/Suite/never()"),
    ];
    let rec = reconcile(Some(&expected), &r, Some(1));
    assert_eq!(rec.missing, vec![TestId::new("App/Suite/never()")]);
    assert_eq!(rec.reported, 2);
    assert!(rec
        .console_mismatch
        .as_deref()
        .unwrap()
        .contains("console output shows 1"));
    assert_eq!(
        rec.incomplete_reason().unwrap(),
        "1 of 3 expected tests have no result: App/Suite/never()"
    );
    let meta = ReportCompleteness::from_reconciliation(&rec, &r);
    assert!(meta.is_incomplete());
    assert_eq!(meta.missing_tests, vec!["App/Suite/never()".to_string()]);
    assert_eq!(meta.result_source.as_deref(), Some("xcresult"));

    let mut xctest_only = RunResults::empty(ResultSource::Console);
    xctest_only.stated_xctest = Some(2);
    xctest_only.push(CaseResult {
        id: TestId::new("App/LoginTests/testLogin"),
        display_name: None,
        outcome: Outcome::Passed,
        framework: TestFramework::XcTest,
        duration_ms: None,
        failures: Vec::new(),
    });
    let rec = reconcile(None, &xctest_only, None);
    assert!(rec.summary_mismatch.unwrap().contains("Executed N tests"));
}

#[test]
fn console_results_scope_xctest_ids_to_the_bundle() {
    let raw = "Test Suite 'AppTests.xctest' started at x\nTest Case '-[LoginTests testLogin]' passed (0.002 seconds).\nTest Suite 'AppTests.xctest' passed at x\n\t Executed 1 test, with 0 failures (0 unexpected) in 0.002 (0.002) seconds\n";
    let r = console::console_results(raw, None);
    assert_eq!(ids(&r), vec!["AppTests/LoginTests/testLogin"]);
    assert_eq!(r.stated_xctest, Some(1));
    assert!(reconcile(None, &r, None).is_complete());
    assert_eq!(
        console::xctest_console_id("LoginTests.testLogin()", Some("App")),
        "App/LoginTests/testLogin"
    );
}

#[test]
fn run_dirs_rotate_and_name_their_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let mut last = None;
    for _ in 0..4 {
        last = Some(TestRunDir::create(tmp.path(), 3).unwrap());
    }
    let mut run = last.unwrap();
    let runs = std::fs::read_dir(tmp.path().join("test-runs"))
        .unwrap()
        .count();
    assert_eq!(runs, 3);
    let bundle = run.result_bundle_path().unwrap();
    assert!(bundle
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("xcloom-test-"));
    std::fs::create_dir(&bundle).unwrap();
    assert_eq!(run.result_bundle_path().unwrap(), bundle);
    assert!(!bundle.exists(), "a stale bundle is removed");
    let stream = run.event_stream_path("App Tests");
    std::fs::write(&stream, "").unwrap();
    run.write_raw_log("log").unwrap();
    let a = run.artifacts();
    assert_eq!(a.xcresult, None);
    assert_eq!(a.event_streams, vec![stream]);
    assert!(a.raw_log.unwrap().ends_with("console.log"));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 40, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn a_result_line_after_any_log_prefix_is_recovered(prefix in "[a-zA-Z0-9 :\\[\\].+-]{0,60}", n in 0u32..1000) {
        let result = format!("✔ Test t{n}() passed after 0.001 seconds.");
        let raw = format!("{prefix}\u{200B}{result}\n");
        let lines = logical_lines(&raw);
        prop_assert!(lines.contains(&result), "{:?}", lines);
        prop_assert_eq!(scrape(&raw).swift_testing.passed, 1);
    }
}
