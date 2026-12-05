use super::*;

// Swift Testing prints the comment passed to `#expect(..., "comment")` or
// `Issue.record("comment")` on a `↳` line under the issue.
const RUN_WITH_COMMENTS: &str = "\
◇ Test alwaysFails() started.
✘ Test alwaysFails() recorded an issue at SampleTests.swift:7:5: Expectation failed: 1 + 1 == 3
↳ deliberate failure
↳ 1 + 1 == 3 → false
  ↳ 1 + 1 → 2
✘ Test alwaysFails() failed after 0.002 seconds with 1 issue.
◇ Test recordsIssue() started.
✘ Test recordsIssue() recorded an issue at SampleTests.swift:16:9: Issue recorded
↳ first attempt fails
↳ second line of the comment
✘ Test recordsIssue() failed after 0.001 seconds with 1 issue.
◇ Test passes() started.
↳ a detail with no issue before it is ignored
✔ Test passes() passed after 0.001 seconds.
";

#[test]
fn swift_testing_failure_messages_keep_the_issue_comment() {
    let rep = crate::devux::parse_test_output("swift", false, RUN_WITH_COMMENTS, 0.1, vec![], None);
    let by_name = |needle: &str| {
        rep.failures
            .iter()
            .find(|f| f.test_case.contains(needle))
            .unwrap_or_else(|| panic!("no failure for {needle}: {:?}", rep.failures))
    };
    let expect = by_name("alwaysFails");
    assert_eq!(expect.file.as_deref(), Some("SampleTests.swift"));
    assert_eq!(expect.line, Some(7));
    assert_eq!(
        expect.message,
        "Expectation failed: 1 + 1 == 3: deliberate failure (values: 1 + 1 == 3 → false, 1 + 1 → 2)"
    );
    let recorded = by_name("recordsIssue");
    assert_eq!(recorded.line, Some(16));
    assert_eq!(
        recorded.message,
        "Issue recorded: first attempt fails: second line of the comment"
    );
    assert_eq!(rep.failed, 2);
    assert_eq!(rep.passed, 1);

    let pass = parse_test_pass_result(false, RUN_WITH_COMMENTS, 0.1);
    let msg = pass
        .failure_messages
        .iter()
        .find(|(id, _)| id.contains("alwaysFails"))
        .map(|(_, m)| m.as_str())
        .unwrap_or_default();
    assert!(
        msg.contains("1 + 1 == 3: deliberate failure (values: "),
        "{msg}"
    );
}

#[test]
fn swift_testing_issue_line_parses_location_and_text() {
    let ConsoleLine::SwiftIssue(issue) = console::classify(
        "✘ Test \"Totals add up\" (aka 'totals()') recorded an issue at CartTests.swift:12:3: Expectation failed: a: b",
    ) else {
        panic!("not an issue line");
    };
    assert_eq!(issue.raw_name, "totals()");
    assert_eq!(issue.file.as_deref(), Some("CartTests.swift"));
    assert_eq!(issue.line, Some(12));
    assert_eq!(issue.message, "Expectation failed: a: b");
    assert!(!issue.known);
    assert!(!matches!(
        console::classify("✔ Test totals() passed"),
        ConsoleLine::SwiftIssue(_)
    ));
    assert_eq!(console::classify("↳ why"), ConsoleLine::Detail("why"));
    assert_eq!(console::classify("↳ "), ConsoleLine::Other);
}
