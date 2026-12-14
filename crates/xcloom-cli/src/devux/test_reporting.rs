//! Put authoritative test results (`.xcresult`, Swift Testing event streams) into the
//! `xcloom test` report. Keep the test ID stable across retries even when
//! several configurations or assertions fail for the same method.

use super::{StructuredTestReport, TestFailureEntry};
use crate::test_extras_cli::test_level_diagnostic as diagnostic;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use xcloom_core::test_results::console;
use xcloom_core::test_results::event_stream::SwiftTestingEventStream;
use xcloom_core::test_results::{
    reconcile, CaseFailure, Outcome, ReportCompleteness, RunResults, TestFramework, TestId,
    TestRunArtifacts, TestRunDir, TEST_RUNS_KEEP,
};
use xcloom_worker::test_flakes::TestPassResult;

/// Error code of a run whose results do not cover every expected test.
pub(crate) const TEST_REPORT_INCOMPLETE: &str = "test_report_incomplete";

/// Environment variable with the wall-clock limit, in seconds, of one test process
/// (`swift test`, `xcodebuild`, or one Direct test bundle); `0` turns
/// the limit off.
pub(crate) const TEST_TIMEOUT_ENV: &str = "XCLOOM_TEST_TIMEOUT_SECS";
const DEFAULT_TEST_TIMEOUT_SECS: u64 = 2 * 3600;

fn test_process_timeout(raw: Option<&str>) -> Option<std::time::Duration> {
    let secs = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_TEST_TIMEOUT_SECS);
    (secs > 0).then(|| std::time::Duration::from_secs(secs))
}

/// Run one test process under [`TEST_TIMEOUT_ENV`]. A process killed at the limit fails the run
/// with [`TEST_REPORT_INCOMPLETE`]: the tests it had not finished have no result.
pub(crate) fn run_test_process(
    cmd: std::process::Command,
    label: &str,
) -> anyhow::Result<std::process::Output> {
    let timeout = test_process_timeout(std::env::var(TEST_TIMEOUT_ENV).ok().as_deref());
    run_test_process_within(cmd, timeout, label)
}

fn run_test_process_within(
    mut cmd: std::process::Command,
    timeout: Option<std::time::Duration>,
    label: &str,
) -> anyhow::Result<std::process::Output> {
    use anyhow::Context;
    let Some(timeout) = timeout else {
        return cmd.output().with_context(|| format!("running {label}"));
    };
    xcloom_core::process_guard::output_within(cmd, timeout, false, label).map_err(|err| {
        match xcloom_core::process_guard::CommandTimedOut::find(&err) {
            Some(t) => crate::output::CliError::err(
                TEST_REPORT_INCOMPLETE,
                format!(
                    "{TEST_REPORT_INCOMPLETE}: {t}; tests it had not finished have no result (raise {TEST_TIMEOUT_ENV}, or set it to 0 for no limit)"
                ),
            ),
            None => err,
        }
    })
}

/// What the authoritative source said about a run.
pub(crate) struct AuthoritativeRun<'a> {
    pub(crate) results: &'a RunResults,
    /// Tests expected before the run (`-enumerate-tests`, the event stream's test records).
    pub(crate) expected: Option<&'a [TestId]>,
    pub(crate) exit_ok: bool,
    pub(crate) artifacts: Option<TestRunArtifacts>,
}

/// Replace the console-derived counts, failures, and per-test lists in `rep` with `run`'s.
pub(crate) fn apply_authoritative(rep: &mut StructuredTestReport, run: AuthoritativeRun<'_>) {
    let console_total = rep.executed;
    let rec = reconcile(run.expected, run.results, Some(console_total));
    let counts = run.results.counts();
    let ids = report_ids(rep, run.results);

    let console_failures: BTreeMap<String, TestFailureEntry> = rep
        .failures
        .drain(..)
        .map(|f| (TestId::new(f.test_case.clone()).match_key().to_string(), f))
        .collect();
    let mut failures = Vec::new();
    for case in &run.results.cases {
        if case.outcome != Outcome::Failed {
            continue;
        }
        let id = &ids[&case.id];
        // A console entry can preserve Swift Testing comments but represents
        // only one assertion. Prefer complete xcresult and multi-issue records.
        let console = console_failures.get(case.id.match_key()).filter(|entry| {
            match case.failures.as_slice() {
                [] => true,
                [one] => {
                    entry.file.is_some()
                        && (one.file.is_none() || case.framework == TestFramework::SwiftTesting)
                }
                _ => false,
            }
        });
        failures.push(match console {
            Some(entry) => TestFailureEntry {
                test_case: id.clone(),
                ..entry.clone()
            },
            None => failure_entry(id, case.failure_summary()),
        });
    }
    failures.extend(
        run.results
            .run_failures
            .iter()
            .map(|f| failure_entry("(run)", Some(f.clone()))),
    );

    let complete = rec.is_complete();
    rep.passed = counts.passed + counts.expected_failures;
    rep.failed = counts.failed;
    rep.skipped = counts.skipped;
    rep.executed = counts.total;
    rep.ok = run.exit_ok
        && counts.failed == 0
        && run.results.run_failures.is_empty()
        && rep.crashes.is_empty()
        && complete;
    rep.pass_result = Some(pass_result(rep, run.results, &ids, &failures));
    rep.swift_testing_ids.extend(
        run.results
            .cases
            .iter()
            .filter(|c| c.framework == TestFramework::SwiftTesting)
            .map(|c| ids[&c.id].clone()),
    );
    rep.failures = failures;

    let mut completeness = ReportCompleteness::from_reconciliation(&rec, run.results);
    completeness.artifacts = run.artifacts;
    if let Some(ref reason) = completeness.report_incomplete {
        rep.diagnostics.insert(
            0,
            diagnostic("error", format!("{TEST_REPORT_INCOMPLETE}: {reason}")),
        );
    }
    if let Some(warning) = rec.console_mismatch {
        rep.diagnostics.push(diagnostic("warning", warning));
    }
    if !rec.unexpected.is_empty() {
        let shown: Vec<&str> = rec.unexpected.iter().take(10).map(|t| t.as_str()).collect();
        rep.diagnostics.push(diagnostic(
            "warning",
            format!(
                "{} results are for tests the expected list does not name: {}",
                rec.unexpected.len(),
                shown.join(", ")
            ),
        ));
    }
    rep.completeness = completeness;
}

/// Results of a Direct Engine run: Swift Testing from each bundle's event stream, XCTest
/// from the console (Xcode's `xctest` agent writes no other record), checked against the
/// tests each stream planned and the console's `Executed N tests` totals. Runs whose Swift
/// Testing tests ran inside XCTest keep the console parse and its own totals check.
pub(crate) fn apply_direct_results(
    rep: &mut StructuredTestReport,
    run: &xcloom_direct::DirectSuiteRun,
    artifacts: TestRunArtifacts,
) {
    rep.host_launch = run.host_launch.clone();
    if run.event_streams.is_empty() || run.swift_testing_without_stream {
        rep.completeness.artifacts = Some(artifacts);
        return;
    }
    apply_event_streams(
        rep,
        run.event_streams
            .iter()
            .map(|(path, target)| (path.as_path(), Some(target.as_str()))),
        &run.console,
        run.all_ok,
        artifacts,
    );
}

/// SwiftPM preserves the module in each event. Direct supplies the owning target per bundle.
pub(crate) fn apply_event_streams<'a>(
    rep: &mut StructuredTestReport,
    streams: impl IntoIterator<Item = (&'a Path, Option<&'a str>)>,
    console: &str,
    exit_ok: bool,
    artifacts: TestRunArtifacts,
) {
    let mut results =
        RunResults::empty(xcloom_core::test_results::ResultSource::SwiftTestingEventStream);
    let mut expected: Vec<TestId> = Vec::new();
    for (path, target) in streams {
        match (SwiftTestingEventStream { jsonl: path }).load(target) {
            Ok(decoded) => {
                expected.extend(decoded.planned);
                results.extend(decoded.results);
            }
            Err(err) => results.inconsistencies.push(format!("{err:#}")),
        }
    }
    let xctest = console::console_results(console, None);
    if !xctest.cases.is_empty() || xctest.stated_xctest.is_some_and(|n| n > 0) {
        expected.extend(xctest.cases.iter().map(|c| c.id.clone()));
        results.extend(xctest);
    }
    // Concurrent suites can print the same name. Discard provisional console ids.
    rep.swift_testing_ids.clear();
    apply_authoritative(
        rep,
        AuthoritativeRun {
            results: &results,
            expected: Some(&expected),
            exit_ok,
            artifacts: Some(artifacts),
        },
    );
}

/// Mark a run whose authoritative record could not be read. Passing runs fail: without the
/// record, nothing shows every test ran.
pub(crate) fn mark_unverifiable(
    rep: &mut StructuredTestReport,
    reason: String,
    artifacts: Option<TestRunArtifacts>,
) {
    rep.ok = false;
    if let Some(ref mut pass) = rep.pass_result {
        pass.ok = false;
    }
    rep.diagnostics.insert(
        0,
        diagnostic("error", format!("{TEST_REPORT_INCOMPLETE}: {reason}")),
    );
    rep.completeness.report_incomplete = Some(reason);
    rep.completeness.artifacts = artifacts;
}

/// The id each case gets in the report: the console's spelling when the console printed the
/// test (XCTest methods without `()`), else the authoritative id with XCTest-looking methods
/// (`testLogin()` in an xcresult) written without `()`.
fn report_ids(rep: &StructuredTestReport, results: &RunResults) -> BTreeMap<TestId, String> {
    let mut console: BTreeMap<String, (String, bool)> = BTreeMap::new();
    if let Some(ref pass) = rep.pass_result {
        for id in pass
            .passed_tests
            .iter()
            .chain(&pass.failed_tests)
            .chain(&pass.skipped_tests)
        {
            let st = rep.swift_testing_ids.contains(id);
            console.insert(
                TestId::new(id.clone()).match_key().to_string(),
                (id.clone(), st),
            );
        }
    }
    results
        .cases
        .iter()
        .map(|c| {
            let key = c.id.match_key();
            let id = match console.get(key) {
                Some((printed, _)) if c.framework != TestFramework::SwiftTesting => printed.clone(),
                Some((_, true)) => c.id.to_string(),
                _ if c.framework == TestFramework::Unknown && looks_like_xctest_method(&c.id) => {
                    key.to_string()
                }
                _ => c.id.to_string(),
            };
            (c.id.clone(), id)
        })
        .collect()
}

/// `Target/Class/testName()`: Xcode's spelling of an XCTest method.
fn looks_like_xctest_method(id: &TestId) -> bool {
    let segs: Vec<&str> = id.as_str().split('/').collect();
    segs.len() >= 3
        && segs
            .last()
            .is_some_and(|m| m.starts_with("test") && m.ends_with("()") && !m.contains(':'))
}

fn failure_entry(id: &str, detail: Option<CaseFailure>) -> TestFailureEntry {
    let detail = detail.unwrap_or_else(|| CaseFailure {
        message: "failed".to_owned(),
        ..Default::default()
    });
    TestFailureEntry {
        test_case: id.to_owned(),
        file: detail.file,
        line: detail.line,
        message: detail.message,
        label: None,
    }
}

fn pass_result(
    rep: &StructuredTestReport,
    results: &RunResults,
    ids: &BTreeMap<TestId, String>,
    failures: &[TestFailureEntry],
) -> TestPassResult {
    let mut out = TestPassResult {
        ok: rep.ok,
        passed_tests: Vec::new(),
        failed_tests: Vec::new(),
        skipped_tests: Vec::new(),
        durations_ms: BTreeMap::new(),
        failure_messages: BTreeMap::new(),
        duration_ms: rep
            .pass_result
            .as_ref()
            .map(|p| p.duration_ms)
            .unwrap_or(rep.duration_secs * 1000.0),
    };
    let mut seen = BTreeSet::new();
    for c in &results.cases {
        let id = ids[&c.id].clone();
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(ms) = c.duration_ms {
            out.durations_ms.insert(id.clone(), ms);
        }
        match c.outcome {
            Outcome::Passed | Outcome::ExpectedFailure => out.passed_tests.push(id),
            Outcome::Skipped => out.skipped_tests.push(id),
            Outcome::Failed => out.failed_tests.push(id),
        }
    }
    for f in failures {
        out.failure_messages
            .insert(f.test_case.clone(), f.message.clone());
    }
    out
}

pub(super) fn test_run_directory() -> anyhow::Result<TestRunDir> {
    let root = std::path::absolute(crate::test_extras_cli::resolve_test_cache_base())?;
    TestRunDir::create(&root, TEST_RUNS_KEEP)
}

pub(super) fn save_test_log(rep: &mut StructuredTestReport, dir: &mut TestRunDir, console: &str) {
    if let Err(err) = dir.write_raw_log(console) {
        rep.diagnostics.push(diagnostic(
            "warning",
            format!("could not keep the raw test log: {err:#}"),
        ));
    }
}

#[cfg(test)]
mod tests;
