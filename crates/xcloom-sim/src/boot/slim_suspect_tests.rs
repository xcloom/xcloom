use super::*;

#[test]
fn pass_on_stock_labels_slim_suspect_and_fail_on_stock_confirms_failure() {
    let failed = vec![
        "AppTests/PushTests/testRemotePush".to_string(),
        "AppTests/MathTests/testOverflow".to_string(),
        "AppTests/WidgetTests/testTimeline".to_string(),
    ];
    let rep = run_with_slim_suspect_stock_rerun(true, true, &failed, |ids| {
        assert_eq!(ids, failed.as_slice());
        Ok((
            vec!["PushTests/testRemotePush".to_string()],
            vec!["AppTests/MathTests/testOverflow".to_string()],
            false,
        ))
    })
    .expect("rerun should execute");

    assert!(rep.rerun_executed);
    assert!(!rep.stock_rerun_ok);
    assert_eq!(
        rep.slim_suspect_tests,
        vec!["AppTests/PushTests/testRemotePush"]
    );
    assert_eq!(
        rep.confirmed_failure_tests,
        vec!["AppTests/MathTests/testOverflow"]
    );
    assert_eq!(
        rep.inconclusive_tests,
        vec!["AppTests/WidgetTests/testTimeline"]
    );
    assert!(rep.is_slim_suspect("AppTests/PushTests/testRemotePush"));
    assert!(!rep.is_slim_suspect("AppTests/MathTests/testOverflow"));
    assert_eq!(rep.cases[0].verdict, SlimSuspectVerdict::SlimSuspect);
    assert_eq!(rep.cases[0].label, SLIM_SUSPECT_LABEL);
    assert_eq!(rep.cases[1].verdict, SlimSuspectVerdict::ConfirmedFailure);
    assert_eq!(rep.cases[2].verdict, SlimSuspectVerdict::Inconclusive);

    let human = render_slim_suspect_summary_human(&rep);
    assert!(human.contains("1/3 slim_suspect"));
    assert!(human.contains("[SLIM SUSPECT]"));
}

#[test]
fn skipped_when_disabled_already_stock_or_no_failures() {
    let failed = vec!["AppTests/PushTests/testPush".to_string()];
    let mut called = false;
    assert!(
        run_with_slim_suspect_stock_rerun(false, true, &failed, |_| {
            called = true;
            Ok((vec![], vec![], true))
        })
        .is_none()
    );
    assert!(
        run_with_slim_suspect_stock_rerun(true, false, &failed, |_| {
            called = true;
            Ok((vec![], vec![], true))
        })
        .is_none()
    );
    assert!(run_with_slim_suspect_stock_rerun(true, true, &[], |_| {
        called = true;
        Ok((vec![], vec![], true))
    })
    .is_none());
    assert!(!called);
}

#[test]
fn stock_rerun_runner_error_marks_cases_inconclusive_without_panicking() {
    let failed = vec!["AppTests/StoreTests/testPurchase".to_string()];
    let rep = run_with_slim_suspect_stock_rerun(true, true, &failed, |_| {
        anyhow::bail!("simctl boot failed")
    })
    .expect("rerun report should capture error");

    assert!(rep.rerun_executed);
    assert!(!rep.stock_rerun_ok);
    assert!(rep.slim_suspect_tests.is_empty());
    assert_eq!(rep.inconclusive_tests, failed);
    assert!(rep
        .error
        .as_deref()
        .unwrap_or("")
        .contains("simctl boot failed"));
}
