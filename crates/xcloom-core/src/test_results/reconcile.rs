use super::{RunResults, SummaryCounts, TestFramework, TestId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Expected tests compared with the results a run reported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reconciliation {
    /// Size of the expected set, when one was known before the run.
    pub expected: Option<usize>,
    /// Tests the authoritative source reported a result for.
    pub reported: usize,
    /// Expected tests without a result.
    pub missing: Vec<TestId>,
    /// Results for tests outside the expected set.
    pub unexpected: Vec<TestId>,
    /// The authoritative source contradicts itself or stops early.
    pub summary_mismatch: Option<String>,
    /// The console counted a different number of results than the authoritative source.
    /// A warning: the console shares its stream with app logs.
    pub console_mismatch: Option<String>,
}

impl Reconciliation {
    /// Every expected test has a result and the source agrees with itself.
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.summary_mismatch.is_none()
    }

    /// Why the report is incomplete, for an error message.
    pub fn incomplete_reason(&self) -> Option<String> {
        if self.is_complete() {
            return None;
        }
        let mut parts = Vec::new();
        if !self.missing.is_empty() {
            let shown: Vec<&str> = self.missing.iter().take(10).map(|t| t.as_str()).collect();
            let more = self.missing.len().saturating_sub(shown.len());
            parts.push(format!(
                "{} of {} expected tests have no result: {}{}",
                self.missing.len(),
                self.expected.unwrap_or(self.reported + self.missing.len()),
                shown.join(", "),
                if more > 0 {
                    format!(" (and {more} more)")
                } else {
                    String::new()
                }
            ));
        }
        if let Some(ref m) = self.summary_mismatch {
            parts.push(m.clone());
        }
        Some(parts.join("; "))
    }
}

/// Compare the expected test set (when known) with the authoritative results, check the
/// authoritative source against its own stated totals, and compare the console's count.
///
/// Ids are matched by [`TestId::match_key`]. XCTest results the console alone recorded (no
/// expected set) are checked against the `Executed N tests` totals instead.
pub fn reconcile(
    expected: Option<&[TestId]>,
    authoritative: &RunResults,
    console_total: Option<usize>,
) -> Reconciliation {
    let reported_keys: BTreeSet<&str> = authoritative
        .cases
        .iter()
        .map(|c| c.id.match_key())
        .collect();
    let mut out = Reconciliation {
        expected: expected.map(|e| {
            e.iter()
                .map(TestId::match_key)
                .collect::<BTreeSet<_>>()
                .len()
        }),
        reported: reported_keys.len(),
        ..Reconciliation::default()
    };
    if let Some(expected) = expected {
        let expected_keys: BTreeSet<&str> = expected.iter().map(TestId::match_key).collect();
        out.missing = expected
            .iter()
            .filter(|id| !reported_keys.contains(id.match_key()))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        out.unexpected = authoritative
            .cases
            .iter()
            .filter(|c| !expected_keys.contains(c.id.match_key()))
            .map(|c| c.id.clone())
            .collect();
    }
    let mut problems = authoritative.inconsistencies.clone();
    for (framework, stated, banner) in [
        (
            TestFramework::XcTest,
            authoritative.stated_xctest,
            "Executed N tests",
        ),
        (
            TestFramework::SwiftTesting,
            authoritative.stated_swift_testing,
            "Test run with N tests",
        ),
    ] {
        let counted = authoritative.count_of(framework);
        if let Some(stated) = stated.filter(|s| *s != counted) {
            problems.push(format!(
                "the console's `{banner}` lines total {stated} but {counted} results were read"
            ));
        }
    }
    if !problems.is_empty() {
        out.summary_mismatch = Some(problems.join("; "));
    }
    if let Some(console) = console_total {
        // The console counts configuration runs. xcresult groups them by method.
        let runs: usize = authoritative
            .configuration_results
            .values()
            .map(|c| c.total)
            .sum();
        let observed = if runs == 0 { out.reported } else { runs };
        if console != observed {
            out.console_mismatch = Some(format!(
                "console output shows {console} test results, {} reports {observed}",
                authoritative.source_label(),
            ));
        }
    }
    out
}

/// What the JSON report says about how complete its results are.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReportCompleteness {
    /// Number of tests expected before the run, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<usize>,
    /// Per-configuration counts for the initial selection, before flake retries.
    #[serde(default, skip_serializing_if = "no_configuration_breakdown")]
    pub configuration_results: BTreeMap<String, SummaryCounts>,
    #[serde(skip)]
    pub configuration_exceptions: BTreeMap<String, BTreeMap<String, super::Outcome>>,
    /// Fingerprints of effective plan inputs, only needed when matching retries.
    #[serde(skip)]
    pub configuration_inputs: BTreeMap<String, String>,
    /// Expected tests that got no result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_tests: Vec<String>,
    /// `xcresult`, `swift_testing_event_stream`, `console`, joined with `+` when the results
    /// come from several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_source: Option<String>,
    /// Tests that failed as they declared they would (`XCTExpectFailure`, `withKnownIssue`);
    /// included in `passed`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expected_failures: usize,
    /// Why the results are incomplete; set means `ok: false` with `test_report_incomplete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_incomplete: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<super::TestRunArtifacts>,
}

// Single-configuration results are used for retries. The method counts
// already describe them in the public report.
fn no_configuration_breakdown(counts: &BTreeMap<String, SummaryCounts>) -> bool {
    counts.len() < 2
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl ReportCompleteness {
    pub fn from_reconciliation(rec: &Reconciliation, results: &RunResults) -> Self {
        Self {
            expected: rec.expected,
            configuration_results: results.configuration_results.clone(),
            configuration_exceptions: results.configuration_exceptions.clone(),
            configuration_inputs: BTreeMap::new(),
            missing_tests: rec.missing.iter().map(|t| t.to_string()).collect(),
            result_source: Some(results.source_label()),
            expected_failures: results.counts().expected_failures,
            report_incomplete: rec.incomplete_reason(),
            artifacts: None,
        }
    }

    pub fn is_incomplete(&self) -> bool {
        self.report_incomplete.is_some()
    }
}
