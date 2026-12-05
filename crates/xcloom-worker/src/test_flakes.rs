//! Durable test failure history store, `--only-failed` selector, and honest
//! `--retry-flakes <N>` orchestrator for `xcloom test`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current schema version for `<cache_base>/test-history/<repo_id>.json`.
pub const TEST_HISTORY_SCHEMA_VERSION: u32 = 1;

static HISTORY_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Final per-test classification after the initial pass and any `--retry-flakes` reruns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FlakeClassification {
    /// Passed on the initial attempt with zero retries needed.
    Passed,
    /// Explicitly skipped by the test runner.
    Skipped,
    /// Failed initially, then passed on a retry attempt (NEVER disguised as clean pass).
    Flaky {
        failed_attempts: u32,
        passed_on_attempt: u32,
    },
    /// Failed on the initial attempt and every subsequent retry attempt.
    Failed { failed_attempts: u32 },
}

/// Outcome record for a single test identifier in a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestCaseOutcome {
    pub test_id: String,
    pub classification: FlakeClassification,
    #[serde(default)]
    pub duration_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_message: Option<String>,
}

/// Cumulative rolling counters for a single test identifier across historical runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TestRollingStats {
    pub total_runs: u64,
    pub pass_count: u64,
    pub fail_count: u64,
    pub flake_count: u64,
    #[serde(default)]
    pub last_duration_ms: f64,
    #[serde(default)]
    pub last_seen_unix: u64,
}

/// Durable per-repo test run history persisted under `<cache_base>/test-history/<repo_id>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestRunHistory {
    pub schema_version: u32,
    pub repo_id: String,
    pub last_run_unix: u64,
    #[serde(default)]
    pub passed_tests: Vec<String>,
    #[serde(default)]
    pub failed_tests: Vec<String>,
    #[serde(default)]
    pub flaky_tests: Vec<String>,
    #[serde(default)]
    pub durations_ms: BTreeMap<String, f64>,
    #[serde(default)]
    pub rolling_stats: BTreeMap<String, TestRollingStats>,
    #[serde(default)]
    pub total_runs: u64,
    /// When the last run without a test selection (no filter, no affected subset, no
    /// `--only-failed`) finished. Tests it did not see may have been deleted; see
    /// [`TestRunHistory::current_test_ids`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_full_run_unix: Option<u64>,
}

impl TestRunHistory {
    /// Recorded test ids that still exist as far as the history can tell, most recently seen
    /// first: ids seen in or after the last full run. Without a full run every recorded id is
    /// returned.
    pub fn current_test_ids(&self) -> Vec<String> {
        let since = self.last_full_run_unix.unwrap_or(0);
        let mut ids: Vec<(&String, u64)> = self
            .rolling_stats
            .iter()
            .filter(|(_, stats)| stats.last_seen_unix >= since)
            .map(|(id, stats)| (id, stats.last_seen_unix))
            .collect();
        ids.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        ids.into_iter().map(|(id, _)| id.clone()).collect()
    }

    pub fn empty(repo_id: impl Into<String>, now_unix: u64) -> Self {
        Self {
            schema_version: TEST_HISTORY_SCHEMA_VERSION,
            repo_id: repo_id.into(),
            last_run_unix: now_unix,
            passed_tests: Vec::new(),
            failed_tests: Vec::new(),
            flaky_tests: Vec::new(),
            durations_ms: BTreeMap::new(),
            rolling_stats: BTreeMap::new(),
            total_runs: 0,
            last_full_run_unix: None,
        }
    }
}

/// Result returned by a single invocation of the caller's test-runner callback.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TestPassResult {
    /// Whether the runner exited with status 0 and zero crashes/build failures.
    pub ok: bool,
    #[serde(default)]
    pub passed_tests: Vec<String>,
    #[serde(default)]
    pub failed_tests: Vec<String>,
    #[serde(default)]
    pub skipped_tests: Vec<String>,
    #[serde(default)]
    pub durations_ms: BTreeMap<String, f64>,
    #[serde(default)]
    pub failure_messages: BTreeMap<String, String>,
    #[serde(default)]
    pub duration_ms: f64,
}

/// Configuration for [`run_with_flake_retries`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlakeRetryOptions {
    /// Number of retry passes allowed for failing tests (`0` runs only the initial pass).
    pub max_retries: u32,
    /// Optional explicit test filter for attempt 1 (e.g. from `--only-failed`).
    /// Empty means "run the caller's full requested test suite".
    pub initial_tests: Vec<String>,
}

/// Structured summary returned by [`run_with_flake_retries`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlakeRunReport {
    /// `true` only when every failed test passed on retry (or none failed) and no unattributed
    /// runner error occurred.
    pub overall_ok: bool,
    /// `true` only when `overall_ok` is `true` and zero tests were classified as `Flaky`.
    pub clean_pass: bool,
    pub attempts_executed: u32,
    pub max_retries: u32,
    pub passed_count: usize,
    pub flaky_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub total_duration_ms: f64,
    pub outcomes: Vec<TestCaseOutcome>,
    pub passed_tests: Vec<String>,
    pub flaky_tests: Vec<String>,
    pub failed_tests: Vec<String>,
    pub skipped_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unattributed_failure_reason: Option<String>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn round_ms(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

fn sanitize_repo_id(repo_id: &str) -> String {
    let cleaned: String = repo_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "repo".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Return `<cache_base>/test-history/<repo_id>.json`.
pub fn test_history_path(cache_base: &Path, repo_id: &str) -> PathBuf {
    cache_base
        .join("test-history")
        .join(format!("{}.json", sanitize_repo_id(repo_id)))
}

/// Load a repository's durable test run history, returning `Ok(None)` if none exists yet.
pub fn load_test_run_history(cache_base: &Path, repo_id: &str) -> Result<Option<TestRunHistory>> {
    let path = test_history_path(cache_base, repo_id);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting test history {}", path.display()))
        }
    };
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to read symlinked test history file {}",
            path.display()
        );
    }
    let raw = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let history: TestRunHistory = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing test history JSON {}", path.display()))?;
    Ok(Some(history))
}

/// Atomically persist `history` to `<cache_base>/test-history/<repo_id>.json` via a sibling temp
/// file and `fs::rename` (refusing symlinks at the target path).
pub fn save_test_run_history(cache_base: &Path, history: &TestRunHistory) -> Result<PathBuf> {
    let dest = test_history_path(cache_base, &history.repo_id);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating test history directory {}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked test history file {}",
            dest.display()
        );
    }
    let seq = HISTORY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_extension(format!("json.tmp-{}-{seq}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(history).context("serializing test run history")?;
    fs::write(&tmp, bytes).with_context(|| format!("writing temp history {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| {
            format!(
                "atomically replacing test history {} -> {}",
                tmp.display(),
                dest.display()
            )
        });
    }
    Ok(dest)
}

/// Return exact failing test identifiers from the previous run for `--only-failed`.
///
/// Explicitly returns an error when no failing tests exist in history so callers never silently
/// execute 0 tests and report a green pass.
pub fn select_only_failed_tests(history: &TestRunHistory) -> Result<Vec<String>> {
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in &history.failed_tests {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            selected.push(trimmed.to_string());
        }
    }
    if selected.is_empty() {
        bail!(
            "no failed tests recorded in previous run for '{}' (last run: {} passed, {} flaky); refusing to run 0 tests under `--only-failed`",
            history.repo_id,
            history.passed_tests.len(),
            history.flaky_tests.len()
        );
    }
    Ok(selected)
}

/// Convenience helper loading `<cache_base>/test-history/<repo_id>.json` and returning its failing
/// test identifiers for `--only-failed`.
pub fn select_only_failed_from_store(cache_base: &Path, repo_id: &str) -> Result<Vec<String>> {
    let Some(history) = load_test_run_history(cache_base, repo_id)? else {
        bail!(
            "no test history found for '{}' under {}; run `xcloom test` at least once before using `--only-failed`",
            repo_id,
            test_history_path(cache_base, repo_id).display()
        );
    };
    select_only_failed_tests(&history)
}

fn normalize_unique_ids(ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Execute tests with honest `--retry-flakes <N>` orchestration.
///
/// - Attempt 1 calls `run_pass(&opts.initial_tests)`.
/// - If any tests fail and `opts.max_retries > 0`, subsequent attempts rerun ONLY the still-failing
///   test identifiers up to `opts.max_retries` additional passes.
/// - A test that fails initially and passes on retry is recorded as
///   [`FlakeClassification::Flaky`] (never disguised as a clean pass).
/// - A test that still fails (or fails to report a passing outcome) after all retries remains
///   [`FlakeClassification::Failed`] and forces `overall_ok = false`.
pub fn run_with_flake_retries<F>(
    opts: &FlakeRetryOptions,
    mut run_pass: F,
) -> Result<FlakeRunReport>
where
    F: FnMut(&[String]) -> Result<TestPassResult>,
{
    let initial_filter = normalize_unique_ids(&opts.initial_tests);
    let pass1 = run_pass(&initial_filter).context("executing initial test pass")?;

    let mut attempts_executed: u32 = 1;
    let mut total_duration_ms = round_ms(pass1.duration_ms);
    let mut durations: BTreeMap<String, f64> = BTreeMap::new();
    let mut failure_messages: BTreeMap<String, String> = BTreeMap::new();

    for (k, &v) in &pass1.durations_ms {
        durations.insert(k.trim().to_string(), round_ms(v));
    }
    for (k, v) in &pass1.failure_messages {
        failure_messages.insert(k.trim().to_string(), v.clone());
    }

    let initial_failed = normalize_unique_ids(&pass1.failed_tests);
    let initial_failed_set: BTreeSet<String> = initial_failed.iter().cloned().collect();

    let mut clean_passed: BTreeSet<String> = BTreeSet::new();
    for id in normalize_unique_ids(&pass1.passed_tests) {
        if !initial_failed_set.contains(&id) {
            clean_passed.insert(id);
        }
    }

    let mut skipped: BTreeSet<String> = BTreeSet::new();
    for id in normalize_unique_ids(&pass1.skipped_tests) {
        if !initial_failed_set.contains(&id) && !clean_passed.contains(&id) {
            skipped.insert(id);
        }
    }

    // Track failed attempts per failing test ID.
    let mut pending_failed: Vec<String> = initial_failed;
    let mut fail_counts: BTreeMap<String, u32> = BTreeMap::new();
    for id in &pending_failed {
        fail_counts.insert(id.clone(), 1);
    }
    let mut flaky_map: BTreeMap<String, (u32, u32)> = BTreeMap::new();

    let mut unattributed_failure_reason: Option<String> = None;
    if !pass1.ok && pending_failed.is_empty() {
        unattributed_failure_reason = Some(
            "test runner exited non-zero without reporting individual failing test identifiers"
                .to_string(),
        );
    }

    // Retry ONLY the failing test identifiers up to `opts.max_retries` times.
    for retry_idx in 1..=opts.max_retries {
        if pending_failed.is_empty() {
            break;
        }
        let attempt_num = retry_idx + 1;
        let retry_res = run_pass(&pending_failed)
            .with_context(|| format!("executing flake retry attempt {attempt_num}"))?;
        attempts_executed = attempt_num;
        total_duration_ms = round_ms(total_duration_ms + round_ms(retry_res.duration_ms));

        for (k, &v) in &retry_res.durations_ms {
            durations.insert(k.trim().to_string(), round_ms(v));
        }
        for (k, v) in &retry_res.failure_messages {
            failure_messages.insert(k.trim().to_string(), v.clone());
        }

        let retry_failed_set: BTreeSet<String> = normalize_unique_ids(&retry_res.failed_tests)
            .into_iter()
            .collect();
        let retry_passed_set: BTreeSet<String> = normalize_unique_ids(&retry_res.passed_tests)
            .into_iter()
            .collect();

        let mut next_pending = Vec::new();
        for id in pending_failed {
            if retry_passed_set.contains(&id) && !retry_failed_set.contains(&id) {
                let prior_fails = *fail_counts.get(&id).unwrap_or(&1);
                flaky_map.insert(id, (prior_fails, attempt_num));
            } else {
                let entry = fail_counts.entry(id.clone()).or_insert(1);
                *entry += 1;
                if !retry_failed_set.contains(&id) {
                    failure_messages.entry(id.clone()).or_insert_with(|| {
                        format!(
                            "test did not report a passing outcome on retry attempt {attempt_num}"
                        )
                    });
                }
                next_pending.push(id);
            }
        }
        pending_failed = next_pending;
    }

    let passed_tests: Vec<String> = clean_passed.iter().cloned().collect();
    let flaky_tests: Vec<String> = flaky_map.keys().cloned().collect();
    let mut failed_tests: Vec<String> = pending_failed;
    failed_tests.sort();
    let skipped_tests: Vec<String> = skipped.iter().cloned().collect();

    let mut outcomes: Vec<TestCaseOutcome> = Vec::with_capacity(
        passed_tests.len() + flaky_tests.len() + failed_tests.len() + skipped_tests.len(),
    );

    for id in &failed_tests {
        outcomes.push(TestCaseOutcome {
            test_id: id.clone(),
            classification: FlakeClassification::Failed {
                failed_attempts: *fail_counts.get(id).unwrap_or(&1),
            },
            duration_ms: durations.get(id).copied().unwrap_or(0.0),
            last_failure_message: failure_messages.get(id).cloned(),
        });
    }
    for (id, &(failed_attempts, passed_on_attempt)) in &flaky_map {
        outcomes.push(TestCaseOutcome {
            test_id: id.clone(),
            classification: FlakeClassification::Flaky {
                failed_attempts,
                passed_on_attempt,
            },
            duration_ms: durations.get(id).copied().unwrap_or(0.0),
            last_failure_message: failure_messages.get(id).cloned(),
        });
    }
    for id in &passed_tests {
        outcomes.push(TestCaseOutcome {
            test_id: id.clone(),
            classification: FlakeClassification::Passed,
            duration_ms: durations.get(id).copied().unwrap_or(0.0),
            last_failure_message: None,
        });
    }
    for id in &skipped_tests {
        outcomes.push(TestCaseOutcome {
            test_id: id.clone(),
            classification: FlakeClassification::Skipped,
            duration_ms: durations.get(id).copied().unwrap_or(0.0),
            last_failure_message: None,
        });
    }

    let overall_ok = failed_tests.is_empty() && unattributed_failure_reason.is_none();
    let clean_pass = overall_ok && flaky_tests.is_empty();

    Ok(FlakeRunReport {
        overall_ok,
        clean_pass,
        attempts_executed,
        max_retries: opts.max_retries,
        passed_count: passed_tests.len(),
        flaky_count: flaky_tests.len(),
        failed_count: failed_tests.len(),
        skipped_count: skipped_tests.len(),
        total_duration_ms,
        outcomes,
        passed_tests,
        flaky_tests,
        failed_tests,
        skipped_tests,
        unattributed_failure_reason,
    })
}

/// Merge a completed [`FlakeRunReport`] into the repository's durable test history and atomically
/// save it under `<cache_base>/test-history/<repo_id>.json`. `full_run` is `true` when the run had
/// no test selection; when it also ran to the end it saw every test that exists.
pub fn record_flake_run_into_history(
    cache_base: &Path,
    repo_id: &str,
    report: &FlakeRunReport,
    now_unix: Option<u64>,
    full_run: bool,
) -> Result<TestRunHistory> {
    let ts = now_unix.unwrap_or_else(now_unix_secs);
    let mut history = load_test_run_history(cache_base, repo_id)?
        .unwrap_or_else(|| TestRunHistory::empty(repo_id, ts));

    history.schema_version = TEST_HISTORY_SCHEMA_VERSION;
    history.repo_id = repo_id.to_string();
    history.last_run_unix = ts;
    history.total_runs = history.total_runs.saturating_add(1);
    // A selection-free run only proves which tests exist when it ran tests and the runner did
    // not stop early (a build error or crash leaves tests unreported).
    if full_run && !report.outcomes.is_empty() && report.unattributed_failure_reason.is_none() {
        history.last_full_run_unix = Some(ts);
    }
    history.passed_tests = report.passed_tests.clone();
    history.failed_tests = report.failed_tests.clone();
    history.flaky_tests = report.flaky_tests.clone();

    for outcome in &report.outcomes {
        history
            .durations_ms
            .insert(outcome.test_id.clone(), round_ms(outcome.duration_ms));
        let stats = history
            .rolling_stats
            .entry(outcome.test_id.clone())
            .or_default();
        stats.total_runs = stats.total_runs.saturating_add(1);
        stats.last_duration_ms = round_ms(outcome.duration_ms);
        stats.last_seen_unix = ts;
        match outcome.classification {
            FlakeClassification::Passed => {
                stats.pass_count = stats.pass_count.saturating_add(1);
            }
            FlakeClassification::Flaky { .. } => {
                stats.flake_count = stats.flake_count.saturating_add(1);
            }
            FlakeClassification::Failed { .. } => {
                stats.fail_count = stats.fail_count.saturating_add(1);
            }
            FlakeClassification::Skipped => {}
        }
    }

    save_test_run_history(cache_base, &history)?;
    Ok(history)
}

/// Execute tests with [`run_with_flake_retries`] and atomically persist the updated history.
pub fn run_with_flake_retries_and_persist<F>(
    cache_base: &Path,
    repo_id: &str,
    opts: &FlakeRetryOptions,
    run_pass: F,
) -> Result<(FlakeRunReport, TestRunHistory)>
where
    F: FnMut(&[String]) -> Result<TestPassResult>,
{
    let report = run_with_flake_retries(opts, run_pass)?;
    let full_run = opts.initial_tests.is_empty();
    let history = record_flake_run_into_history(cache_base, repo_id, &report, None, full_run)?;
    Ok((report, history))
}

/// Render a crisp, honest plain-text summary of a [`FlakeRunReport`] (zero emojis).
pub fn render_flake_summary_human(report: &FlakeRunReport) -> String {
    let mut out = String::new();
    let status = if !report.overall_ok {
        "FAIL"
    } else if !report.clean_pass {
        "PASS (FLAKY)"
    } else {
        "PASS"
    };
    let _ = writeln!(
        out,
        "xcloom test | status: {status} | attempts: {} | passed: {} | flaky: {} | failed: {} | skipped: {} | duration: {:.2}s",
        report.attempts_executed,
        report.passed_count,
        report.flaky_count,
        report.failed_count,
        report.skipped_count,
        report.total_duration_ms / 1000.0
    );

    if let Some(ref reason) = report.unattributed_failure_reason {
        let _ = writeln!(out, "Runner error: {reason}");
    }

    let flaky_outcomes: Vec<&TestCaseOutcome> = report
        .outcomes
        .iter()
        .filter(|o| matches!(o.classification, FlakeClassification::Flaky { .. }))
        .collect();
    if !flaky_outcomes.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Flaky tests (failed initially, passed on retry):");
        for o in flaky_outcomes {
            if let FlakeClassification::Flaky {
                failed_attempts,
                passed_on_attempt,
            } = o.classification
            {
                let _ = writeln!(
                    out,
                    "  - {} (failed {}x, passed on attempt {}, {:.1} ms)",
                    o.test_id, failed_attempts, passed_on_attempt, o.duration_ms
                );
            }
        }
    }

    let failed_outcomes: Vec<&TestCaseOutcome> = report
        .outcomes
        .iter()
        .filter(|o| matches!(o.classification, FlakeClassification::Failed { .. }))
        .collect();
    if !failed_outcomes.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Failed tests:");
        for o in failed_outcomes {
            if let FlakeClassification::Failed { failed_attempts } = o.classification {
                match o.last_failure_message.as_deref() {
                    Some(msg) if !msg.trim().is_empty() => {
                        let _ = writeln!(
                            out,
                            "  - {} (failed {}x, {:.1} ms): {}",
                            o.test_id,
                            failed_attempts,
                            o.duration_ms,
                            msg.trim()
                        );
                    }
                    _ => {
                        let _ = writeln!(
                            out,
                            "  - {} (failed {}x, {:.1} ms)",
                            o.test_id, failed_attempts, o.duration_ms
                        );
                    }
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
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
                        failed_tests: vec![
                            "Suite/testFlakyOnce".into(),
                            "Suite/testFlakyTwice".into(),
                        ],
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
        let hist = record_flake_run_into_history(cache_base, repo_id, &filtered, Some(200), false)
            .unwrap();
        assert_eq!(hist.current_test_ids().len(), 2);
        // A full run that ran nothing (build error) does not either.
        let empty = run(&[], &[]);
        let hist =
            record_flake_run_into_history(cache_base, repo_id, &empty, Some(250), true).unwrap();
        assert_eq!(hist.last_full_run_unix, Some(100));
        // The next full run no longer sees the deleted test.
        let full2 = run(&["AppTests/testKept"], &[]);
        let hist =
            record_flake_run_into_history(cache_base, repo_id, &full2, Some(300), true).unwrap();
        assert_eq!(
            hist.current_test_ids(),
            vec!["AppTests/testKept".to_string()]
        );
        assert!(hist.rolling_stats.contains_key("AppTests/testDeleted"));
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
                        failed_tests: vec![
                            "AppTests/testFlaky".into(),
                            "AppTests/testHardFail".into(),
                        ],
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

        // Run 2 (`--only-failed`): now testHardFail passes!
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
}
