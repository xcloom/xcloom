use super::*;
use xcloom_core::test_results::console::{self, ConsoleLine};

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

#[cfg(unix)]
#[test]
fn scheme_testable_names_workspace_matches_project_repo_confinement() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    let ios_dir = repo.join("ios");
    let ws = ios_dir.join("App.xcworkspace");
    let in_repo_shared = repo.join("shared/xcshareddata");
    let out_shared = outside.join("shared/xcshareddata");

    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(in_repo_shared.join("xcschemes")).unwrap();
    std::fs::create_dir_all(out_shared.join("xcschemes")).unwrap();
    std::fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?><Workspace version = "1.0"></Workspace>"#,
    )
    .unwrap();
    let scheme_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <TestAction><Testables><TestableReference skipped = "NO">
      <BuildableReference BuildableName = "AppTests.xctest" BlueprintName = "AppTests"
         ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
   </TestableReference></Testables></TestAction>
</Scheme>"#;
    std::fs::write(in_repo_shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();
    std::fs::write(out_shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();

    symlink("../../shared/xcshareddata", ws.join("xcshareddata")).unwrap();
    let args = vec!["-workspace".to_string(), "ios/App.xcworkspace".to_string()];
    assert_eq!(
        scheme_testable_names(&repo, &repo, &args, "App"),
        vec!["AppTests".to_string()]
    );
    // Narrower `ios_dir` confinement rejects the sibling-dir symlink, while wider `&repo` accepts it.
    let sub_args = vec!["-workspace".to_string(), "App.xcworkspace".to_string()];
    assert_eq!(
        scheme_testable_names(&ios_dir, &repo, &sub_args, "App"),
        vec!["AppTests".to_string()]
    );
    assert!(scheme_testable_names(&ios_dir, &ios_dir, &sub_args, "App").is_empty());

    std::fs::remove_file(ws.join("xcshareddata")).unwrap();
    symlink(&out_shared, ws.join("xcshareddata")).unwrap();
    assert!(scheme_testable_names(&repo, &repo, &args, "App").is_empty());
}
