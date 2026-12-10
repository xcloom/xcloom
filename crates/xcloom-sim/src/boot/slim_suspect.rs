//! Pure slim-vs-stock failure triage for iOS Simulator test runs.
//!
//! When a simulator test suite fails under slim mode, rerunning only the failing test cases under
//! `--stock` separates genuine regressions (`confirmed_failure`) from failures caused by a paused
//! background daemon (`slim_suspect`).

use super::backend::env_truthy;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Canonical label attached to a test failure that failed under slim simulator mode and passed
/// when rerun under stock simulator mode.
pub const SLIM_SUSPECT_LABEL: &str = "slim_suspect";

/// Environment variable that opts `xcloom test` into automatic stock rerun triage when a slim
/// simulator test run fails (`1`, `true`, `yes`, `on`).
pub const TEST_RERUN_FAILED_STOCK_ENV: &str = "XCLOOM_TEST_RERUN_FAILED_STOCK";

/// Returns `true` when [`TEST_RERUN_FAILED_STOCK_ENV`] is set to a truthy value.
pub fn rerun_failed_stock_env_enabled() -> bool {
    env_truthy(TEST_RERUN_FAILED_STOCK_ENV)
}

/// Classification of one slim-mode test failure after rerunning it under stock simulator mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlimSuspectVerdict {
    /// Failed under slim mode and passed when rerun under stock mode.
    SlimSuspect,
    /// Failed under both slim mode and the stock rerun.
    ConfirmedFailure,
    /// Failed under slim mode, but the stock rerun did not report a pass or fail for this test.
    Inconclusive,
}

impl SlimSuspectVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::SlimSuspect => SLIM_SUSPECT_LABEL,
            Self::ConfirmedFailure => "confirmed_failure",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Per-test outcome from a slim-vs-stock failure triage rerun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimSuspectCase {
    pub test_id: String,
    pub verdict: SlimSuspectVerdict,
    pub label: String,
}

/// Structured summary of a stock-mode rerun triggered after slim-mode simulator test failures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimSuspectReport {
    pub rerun_executed: bool,
    pub stock_rerun_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_simulator: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rerun_test_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slim_suspect_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_failure_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inconclusive_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<SlimSuspectCase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SlimSuspectReport {
    /// Returns `true` when `test_id` was labeled [`SLIM_SUSPECT_LABEL`] by this rerun.
    pub fn is_slim_suspect(&self, test_id: &str) -> bool {
        self.slim_suspect_tests
            .iter()
            .any(|candidate| test_ids_match(candidate, test_id))
    }
}

/// Decide whether a test runner should perform a single stock-mode rerun of the failing tests.
pub fn should_attempt_slim_stock_rerun(
    rerun_enabled: bool,
    ran_in_slim_mode: bool,
    slim_failed_tests: &[String],
) -> bool {
    rerun_enabled && ran_in_slim_mode && !dedup_non_empty_ids(slim_failed_tests).is_empty()
}

fn dedup_non_empty_ids(ids: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn normalize_id_for_match(id: &str) -> &str {
    let trimmed = id.trim();
    trimmed.strip_suffix("()").unwrap_or(trimmed)
}

fn test_ids_match(a: &str, b: &str) -> bool {
    let na = normalize_id_for_match(a);
    let nb = normalize_id_for_match(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    // Allow target-qualified vs target-omitted forms (`AppTests/Suite/test` vs `Suite/test`)
    // when the shorter identifier still contains a suite/class separator.
    (nb.contains('/') && na.ends_with(&format!("/{nb}")))
        || (na.contains('/') && nb.ends_with(&format!("/{na}")))
}

/// Classify each test that failed under slim mode against the pass/fail lists of a stock rerun.
pub fn classify_slim_vs_stock_rerun(
    slim_failed_tests: &[String],
    stock_passed_tests: &[String],
    stock_failed_tests: &[String],
    stock_rerun_ok: bool,
) -> SlimSuspectReport {
    let rerun_test_ids = dedup_non_empty_ids(slim_failed_tests);
    let mut slim_suspect_tests = Vec::new();
    let mut confirmed_failure_tests = Vec::new();
    let mut inconclusive_tests = Vec::new();
    let mut cases = Vec::with_capacity(rerun_test_ids.len());

    for test_id in &rerun_test_ids {
        let failed_on_stock = stock_failed_tests
            .iter()
            .any(|id| test_ids_match(id, test_id));
        let passed_on_stock = !failed_on_stock
            && stock_passed_tests
                .iter()
                .any(|id| test_ids_match(id, test_id));

        let verdict = if passed_on_stock {
            slim_suspect_tests.push(test_id.clone());
            SlimSuspectVerdict::SlimSuspect
        } else if failed_on_stock {
            confirmed_failure_tests.push(test_id.clone());
            SlimSuspectVerdict::ConfirmedFailure
        } else {
            inconclusive_tests.push(test_id.clone());
            SlimSuspectVerdict::Inconclusive
        };

        cases.push(SlimSuspectCase {
            test_id: test_id.clone(),
            verdict,
            label: verdict.label().to_string(),
        });
    }

    SlimSuspectReport {
        rerun_executed: true,
        stock_rerun_ok,
        stock_simulator: None,
        rerun_test_ids,
        slim_suspect_tests,
        confirmed_failure_tests,
        inconclusive_tests,
        cases,
        error: None,
    }
}

/// Orchestrate a single stock-mode rerun for failing slim-mode tests using an injected runner
/// closure returning `(stock_passed_tests, stock_failed_tests, stock_rerun_ok)`.
///
/// Returns `None` when rerun triage is disabled, the initial run already ran under stock mode,
/// or there were no failing tests to triage.
pub fn run_with_slim_suspect_stock_rerun<F>(
    rerun_enabled: bool,
    ran_in_slim_mode: bool,
    slim_failed_tests: &[String],
    mut run_stock_rerun: F,
) -> Option<SlimSuspectReport>
where
    F: FnMut(&[String]) -> Result<(Vec<String>, Vec<String>, bool)>,
{
    if !should_attempt_slim_stock_rerun(rerun_enabled, ran_in_slim_mode, slim_failed_tests) {
        return None;
    }
    let rerun_test_ids = dedup_non_empty_ids(slim_failed_tests);
    match run_stock_rerun(&rerun_test_ids) {
        Ok((passed, failed, stock_ok)) => Some(classify_slim_vs_stock_rerun(
            &rerun_test_ids,
            &passed,
            &failed,
            stock_ok,
        )),
        Err(err) => {
            let cases = rerun_test_ids
                .iter()
                .map(|id| SlimSuspectCase {
                    test_id: id.clone(),
                    verdict: SlimSuspectVerdict::Inconclusive,
                    label: SlimSuspectVerdict::Inconclusive.label().to_string(),
                })
                .collect();
            Some(SlimSuspectReport {
                rerun_executed: true,
                stock_rerun_ok: false,
                stock_simulator: None,
                rerun_test_ids: rerun_test_ids.clone(),
                slim_suspect_tests: Vec::new(),
                confirmed_failure_tests: Vec::new(),
                inconclusive_tests: rerun_test_ids,
                cases,
                error: Some(format!("{err:#}")),
            })
        }
    }
}

/// Render a concise plain-text summary of a [`SlimSuspectReport`] for terminal output.
pub fn render_slim_suspect_summary_human(report: &SlimSuspectReport) -> String {
    if let Some(ref err) = report.error {
        return format!("  stock_rerun: failed to execute ({err})\n");
    }
    let total = report.rerun_test_ids.len();
    let suspect = report.slim_suspect_tests.len();
    let confirmed = report.confirmed_failure_tests.len();
    let inconclusive = report.inconclusive_tests.len();
    let sim_suffix = report
        .stock_simulator
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" (on {s})"))
        .unwrap_or_default();
    let mut out = format!(
        "  stock_rerun: {suspect}/{total} {SLIM_SUSPECT_LABEL}, {confirmed} confirmed_failure, {inconclusive} inconclusive{sim_suffix}\n"
    );
    if !report.slim_suspect_tests.is_empty() {
        out.push_str(&format!(
            "    [SLIM SUSPECT] passed on --stock rerun: {} (rerun with `--stock` or keep the required simulator category)\n",
            report.slim_suspect_tests.join(", ")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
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
}
