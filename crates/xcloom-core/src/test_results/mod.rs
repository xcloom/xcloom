//! Per-test results of a test run, read from the records the runner leaves behind, and the
//! check that every expected test has a result.
//!
//! Sources, most trusted first:
//! - [`xcresult`]: the `.xcresult` bundle `xcodebuild` writes, read with
//!   `xcrun xcresulttool get test-results summary|tests`.
//! - [`event_stream`]: Swift Testing's JSON Lines event stream (ABI version 0), written when the
//!   runner is given `--event-stream-output-path`.
//! - [`console`]: the runner's console output. Results scraped from it are authoritative only on
//!   paths that have neither of the other two; elsewhere it supplies failure messages.
//!
//! [`reconcile`] compares the expected test set with the authoritative results and the
//! console, and reports tests that never got a result.

mod artifacts;
pub mod console;
pub mod event_stream;
mod reconcile;
pub mod xcresult;

pub use artifacts::{TestRunArtifacts, TestRunDir, TEST_RUNS_KEEP};
pub use reconcile::{reconcile, Reconciliation, ReportCompleteness};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canonical test identifier: `<Target>/<Suite>.../<name>`. XCTest methods are named without
/// parentheses (`AppTests/LoginTests/testLogin`), Swift Testing functions with their argument
/// labels (`AppTests/LoginSuite/rejectsEmpty()`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TestId(String);

impl TestId {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Key two spellings of one test share: Xcode writes XCTest methods as `testLogin()` in
    /// `.xcresult` and test enumerations, the console as `testLogin`.
    pub fn match_key(&self) -> &str {
        self.0.strip_suffix("()").unwrap_or(&self.0)
    }
}

impl std::fmt::Display for TestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Result of one test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    Skipped,
    /// Failed in a way the test declared in advance (`XCTExpectFailure`, Swift Testing
    /// `withKnownIssue`). Counts as passing.
    ExpectedFailure,
}

impl Outcome {
    /// Worst of two results for one test reported twice (test plan configurations,
    /// repetitions).
    fn worst(self, other: Outcome) -> Outcome {
        let rank = |o: Outcome| match o {
            Outcome::Failed => 3,
            Outcome::ExpectedFailure => 2,
            Outcome::Passed => 1,
            Outcome::Skipped => 0,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Which framework ran a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestFramework {
    XcTest,
    SwiftTesting,
    #[default]
    Unknown,
}

/// Where an issue was recorded, with its text.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CaseFailure {
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// One test and its result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseResult {
    pub id: TestId,
    /// Name the runner printed, when it differs from the last id segment (Swift Testing
    /// display names).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub outcome: Outcome,
    #[serde(default)]
    pub framework: TestFramework,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<CaseFailure>,
}

impl CaseResult {
    /// A retry has a single key per method. Keep the first location in the
    /// usual fields and include the other assertions with their own locations.
    pub fn failure_summary(&self) -> Option<CaseFailure> {
        let (first, rest) = self.failures.split_first()?;
        let mut summary = first.clone();
        for issue in rest {
            summary.message.push('\n');
            if let (Some(path), Some(line)) = (&issue.file, issue.line) {
                summary.message.push_str(&format!("{path}:{line}: "));
            }
            summary.message.push_str(&issue.message);
        }
        Some(summary)
    }
}

/// Per-outcome counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SummaryCounts {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub expected_failures: usize,
}

impl SummaryCounts {
    pub fn add(&mut self, outcome: Outcome) {
        self.total += 1;
        match outcome {
            Outcome::Passed => self.passed += 1,
            Outcome::Failed => self.failed += 1,
            Outcome::Skipped => self.skipped += 1,
            Outcome::ExpectedFailure => self.expected_failures += 1,
        }
    }

    pub fn merge(&mut self, other: &SummaryCounts) {
        self.total += other.total;
        self.passed += other.passed;
        self.failed += other.failed;
        self.skipped += other.skipped;
        self.expected_failures += other.expected_failures;
    }
}

/// Source a [`RunResults`] was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultSource {
    Xcresult,
    SwiftTestingEventStream,
    Console,
}

impl ResultSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xcresult => "xcresult",
            Self::SwiftTestingEventStream => "swift_testing_event_stream",
            Self::Console => "console",
        }
    }
}

/// Results of one run as one source recorded them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunResults {
    pub sources: Vec<ResultSource>,
    pub cases: Vec<CaseResult>,
    /// Xcode omits configuration children when a single configuration runs.
    #[serde(skip)]
    pub single_configuration: Option<String>,
    /// Per-configuration observations below Xcode's method-level results.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub configuration_results: BTreeMap<String, SummaryCounts>,
    /// Sparse exceptions to a configuration pass, keyed by method and configuration.
    #[serde(skip)]
    pub configuration_exceptions: BTreeMap<String, BTreeMap<String, Outcome>>,
    /// `Executed N tests` totals the console printed for the XCTest cases in `cases`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stated_xctest: Option<usize>,
    /// `Test run with N tests` totals the console printed for the Swift Testing cases in
    /// `cases`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stated_swift_testing: Option<usize>,
    /// Issues recorded outside any test (a suite trait, a crash between tests). Each fails the
    /// run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run_failures: Vec<CaseFailure>,
    /// Ways the source contradicts itself or stops early (an event stream without `runEnded`,
    /// an xcresult summary that disagrees with its test tree).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inconsistencies: Vec<String>,
}

impl RunResults {
    pub fn empty(source: ResultSource) -> Self {
        Self {
            sources: vec![source],
            cases: Vec::new(),
            single_configuration: None,
            configuration_results: BTreeMap::new(),
            configuration_exceptions: BTreeMap::new(),
            stated_xctest: None,
            stated_swift_testing: None,
            run_failures: Vec::new(),
            inconsistencies: Vec::new(),
        }
    }

    /// Record a result, keeping the worst outcome when the id was already reported.
    pub fn push(&mut self, case: CaseResult) {
        match self.cases.iter_mut().find(|c| c.id == case.id) {
            Some(existing) => {
                existing.outcome = existing.outcome.worst(case.outcome);
                existing.failures.extend(case.failures);
                if existing.duration_ms.is_none() {
                    existing.duration_ms = case.duration_ms;
                }
            }
            None => self.cases.push(case),
        }
    }

    /// Fold another source's results into this one (one Swift Testing event stream per test
    /// bundle, XCTest cases from the console).
    pub fn extend(&mut self, other: RunResults) {
        self.single_configuration = None;
        for s in other.sources {
            if !self.sources.contains(&s) {
                self.sources.push(s);
            }
        }
        let sum = |a: Option<usize>, b: Option<usize>| match (a, b) {
            (Some(a), Some(b)) => Some(a + b),
            (a, b) => a.or(b),
        };
        self.stated_xctest = sum(self.stated_xctest, other.stated_xctest);
        self.stated_swift_testing = sum(self.stated_swift_testing, other.stated_swift_testing);
        for (name, counts) in other.configuration_results {
            self.configuration_results
                .entry(name)
                .or_default()
                .merge(&counts);
        }
        for (id, outcomes) in other.configuration_exceptions {
            self.configuration_exceptions
                .entry(id)
                .or_default()
                .extend(outcomes);
        }
        self.run_failures.extend(other.run_failures);
        self.inconsistencies.extend(other.inconsistencies);
        for c in other.cases {
            self.push(c);
        }
    }

    pub fn count_of(&self, framework: TestFramework) -> usize {
        self.cases
            .iter()
            .filter(|c| c.framework == framework)
            .count()
    }

    pub fn counts(&self) -> SummaryCounts {
        let mut counts = SummaryCounts::default();
        for c in &self.cases {
            counts.add(c.outcome);
        }
        counts
    }

    /// `xcresult`, `swift_testing_event_stream+console`, ...
    pub fn source_label(&self) -> String {
        self.sources
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("+")
    }

    /// Cases by [`TestId::match_key`].
    pub fn by_key(&self) -> BTreeMap<&str, &CaseResult> {
        self.cases.iter().map(|c| (c.id.match_key(), c)).collect()
    }
}

#[cfg(test)]
mod tests;
