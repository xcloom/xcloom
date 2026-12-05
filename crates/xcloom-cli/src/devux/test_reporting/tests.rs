use super::*;
use crate::devux::parse_test_output;
use xcloom_core::test_results::{event_stream, xcresult};

// Recorded from one real package run (see xcloom-core's test_results fixtures).
const SUMMARY: &str =
    include_str!("../../../../xcloom-core/src/test_results/fixtures/lib_xcresult_summary.json");
const TESTS: &str =
    include_str!("../../../../xcloom-core/src/test_results/fixtures/lib_xcresult_tests.json");
const ENUMERATION: &str =
    include_str!("../../../../xcloom-core/src/test_results/fixtures/lib_enumerate_tests.json");
const EVENTS: &str = include_str!(
    "../../../../xcloom-core/src/test_results/fixtures/lib_swift_testing_events.jsonl"
);
const CONSOLE: &str =
    include_str!("../../../../xcloom-core/src/test_results/fixtures/lib_swiftpm_console.txt");

/// The console with one result line lost, as when an app log line swallows it.
fn console_missing_nested() -> String {
    CONSOLE
        .lines()
        .filter(|l| !l.contains("✔ Test nested() passed"))
        .map(|l| format!("{l}\n"))
        .collect()
}

#[test]
fn xcresult_counts_replace_a_console_that_lost_a_line() {
    let raw = console_missing_nested();
    let mut rep = parse_test_output("xcodebuild", false, &raw, 1.0, Vec::new(), None);
    assert_eq!(rep.executed, 12, "the console alone misses one test");
    assert!(
        rep.completeness.is_incomplete(),
        "the console's own totals disagree"
    );

    let results = xcresult::decode(SUMMARY, TESTS).unwrap();
    let expected = xcresult::decode_enumeration(ENUMERATION).unwrap();
    rep.completeness = Default::default();
    apply_authoritative(
        &mut rep,
        AuthoritativeRun {
            results: &results,
            expected: Some(&expected),
            exit_ok: false,
            artifacts: None,
        },
    );
    assert_eq!(
        (rep.executed, rep.passed, rep.failed, rep.skipped),
        (13, 8, 2, 3)
    );
    assert_eq!(rep.completeness.expected, Some(13));
    assert_eq!(rep.completeness.expected_failures, 2);
    assert_eq!(rep.completeness.result_source.as_deref(), Some("xcresult"));
    assert!(!rep.completeness.is_incomplete());
    assert!(!rep.ok, "two tests failed");
    assert!(rep
        .diagnostics
        .iter()
        .any(|d| d.severity == "warning" && d.message.contains("console output shows 12")));

    let failing = rep
        .failures
        .iter()
        .find(|f| f.test_case == "LibTests/MathSuite/failing()")
        .unwrap_or_else(|| panic!("{:?}", rep.failures));
    assert_eq!(failing.line, Some(7));
    assert_eq!(rep.failures.len(), 2);

    let pass = rep.pass_result.as_ref().unwrap();
    assert!(pass
        .passed_tests
        .contains(&"LibTests/LegacyTests/testLegacyPass".to_string()));
    assert!(pass
        .passed_tests
        .contains(&"LibTests/MathSuite/knownIssuePasses()".to_string()));
    assert!(pass
        .skipped_tests
        .contains(&"LibTests/DisabledSuite/insideDisabled()".to_string()));
    assert_eq!(pass.failed_tests.len(), 2);
    assert!(!pass.ok);
}

#[test]
fn a_missing_expected_test_fails_closed_with_its_own_code() {
    let mut rep = parse_test_output("xcodebuild", true, CONSOLE, 1.0, Vec::new(), None);
    let results = xcresult::decode(SUMMARY, TESTS).unwrap();
    let mut expected = xcresult::decode_enumeration(ENUMERATION).unwrap();
    expected.push(TestId::new("LibTests/MathSuite/neverRan()"));
    apply_authoritative(
        &mut rep,
        AuthoritativeRun {
            results: &results,
            expected: Some(&expected),
            exit_ok: true,
            artifacts: None,
        },
    );
    assert!(!rep.ok);
    assert_eq!(
        rep.completeness.missing_tests,
        vec!["LibTests/MathSuite/neverRan()"]
    );
    assert_eq!(rep.completeness.expected, Some(14));
    assert!(!rep.pass_result.as_ref().unwrap().ok);
    let doc = rep.to_json_document().unwrap();
    assert_eq!(doc["error"]["code"], TEST_REPORT_INCOMPLETE);
    assert_eq!(doc["missing_tests"][0], "LibTests/MathSuite/neverRan()");
    assert_eq!(doc["expected"], 14);
    assert_eq!(doc["executed"], 13);
    assert_eq!(doc["result_source"], "xcresult");
    assert!(rep.diagnostics[0]
        .message
        .starts_with("test_report_incomplete: 1 of 14"));
}

#[test]
fn an_unreadable_result_bundle_fails_a_passing_run() {
    let mut rep = parse_test_output("xcodebuild", true, CONSOLE, 1.0, Vec::new(), None);
    mark_unverifiable(&mut rep, "result bundle was not written".into(), None);
    assert!(!rep.ok);
    let doc = rep.to_json_document().unwrap();
    assert_eq!(doc["error"]["code"], TEST_REPORT_INCOMPLETE);
    assert_eq!(doc["report_incomplete"], "result bundle was not written");
}

#[test]
fn console_failures_leave_out_known_issues_and_expected_failures() {
    let rep = parse_test_output("swiftpm", false, CONSOLE, 1.0, Vec::new(), None);
    let names: Vec<&str> = rep.failures.iter().map(|f| f.test_case.as_str()).collect();
    assert_eq!(names.len(), 2, "{:?}", rep.failures);
    assert!(names.iter().any(|n| n.ends_with("/failing()")), "{names:?}");
    assert!(
        names
            .iter()
            .any(|n| n.ends_with("/knownIssueNotRecordedFails()")),
        "{names:?}"
    );
    assert_eq!(
        (rep.executed, rep.failed, rep.completeness.expected_failures),
        (13, 2, 1)
    );
    assert!(!rep.completeness.is_incomplete());
}

#[test]
fn event_stream_results_count_known_issues_as_passing() {
    let decoded = event_stream::decode(EVENTS, Some("LibTests")).unwrap();
    let mut rep = parse_test_output("direct", false, CONSOLE, 1.0, Vec::new(), None);
    apply_authoritative(
        &mut rep,
        AuthoritativeRun {
            results: &decoded.results,
            expected: Some(&decoded.planned),
            exit_ok: false,
            artifacts: None,
        },
    );
    assert_eq!(
        (rep.executed, rep.passed, rep.failed, rep.skipped),
        (10, 6, 2, 2)
    );
    assert_eq!(rep.completeness.expected_failures, 1);
    assert_eq!(
        rep.completeness.result_source.as_deref(),
        Some("swift_testing_event_stream")
    );
    assert!(rep
        .swift_testing_ids
        .contains("LibTests/MathSuite/knownIssuePasses()"));
    assert!(!rep
        .failures
        .iter()
        .any(|f| f.test_case.contains("knownIssuePasses")));
}

#[test]
fn incomplete_results_carry_their_code_in_every_json_document() {
    // The CLI and MCP both call `to_json_document`; incomplete results win over failed tests,
    // since the failure count of an incomplete run is not the whole story.
    let mut rep = parse_test_output("xcodebuild", false, CONSOLE, 1.0, Vec::new(), None);
    let failed_doc = rep.to_json_document().unwrap();
    assert_eq!(failed_doc["error"]["code"], "test_failed");
    mark_unverifiable(&mut rep, "result bundle was not written".into(), None);
    let doc = rep.to_json_document().unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"]["code"], TEST_REPORT_INCOMPLETE);
    assert_eq!(doc["error"]["message"], "result bundle was not written");
}

#[test]
fn a_hung_test_process_fails_the_run_as_incomplete() {
    let mut cmd = std::process::Command::new("/usr/bin/tail");
    cmd.args(["-f", "/dev/null"]);
    let err = run_test_process_within(cmd, Some(std::time::Duration::from_millis(30)), "tail")
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), TEST_REPORT_INCOMPLETE);
    assert!(err.to_string().contains(TEST_TIMEOUT_ENV), "{err}");
}

#[test]
fn test_process_timeout_defaults_and_can_be_turned_off() {
    let default = Some(std::time::Duration::from_secs(DEFAULT_TEST_TIMEOUT_SECS));
    assert_eq!(test_process_timeout(None), default);
    assert_eq!(test_process_timeout(Some("junk")), default);
    assert_eq!(
        test_process_timeout(Some("90")),
        Some(std::time::Duration::from_secs(90))
    );
    assert_eq!(test_process_timeout(Some("0")), None);
}
