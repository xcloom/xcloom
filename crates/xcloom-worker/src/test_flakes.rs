//! Durable test failure history store, `--only-failed` selector, and honest
//! `--retry-flakes <N>` orchestrator for `xcloom test`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use xcloom_core::fs_safe::{atomic_write_bytes, LockedFile};
use xcloom_core::test_results::{Outcome, ReportCompleteness};

/// Current schema version for `<cache_base>/test-history/<repo_id>.json`.
pub const TEST_HISTORY_SCHEMA_VERSION: u32 = 1;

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

/// Durable per-selection test run history persisted under `<cache_base>/test-history/<repo_id>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestRunHistory {
    pub schema_version: u32,
    pub repo_id: String,
    /// Changes only when a run replaces the selection for --only-failed.
    #[serde(default)]
    pub selection_revision: u64,
    pub last_run_unix: u64,
    #[serde(default)]
    pub passed_tests: Vec<String>,
    #[serde(default)]
    pub failed_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failed_configurations: FailedConfigurations,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failed_configuration_inputs: BTreeMap<String, String>,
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
            selection_revision: 0,
            last_run_unix: now_unix,
            passed_tests: Vec::new(),
            failed_tests: Vec::new(),
            failed_configurations: FailedConfigurations::new(),
            failed_configuration_inputs: BTreeMap::new(),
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

impl TestPassResult {
    // A case can print "passed" before the host exits during teardown.
    fn unconfirmed(&self) -> bool {
        !self.ok && self.failed_tests.iter().all(|id| id.trim().is_empty())
    }

    /// A runner without a test inventory can still provide individual failures.
    pub fn from_failures(
        ok: bool,
        duration_ms: f64,
        failures: impl Iterator<Item = (String, String)>,
    ) -> Self {
        let mut pass = Self {
            ok,
            duration_ms,
            ..Default::default()
        };
        for (id, message) in failures {
            if pass.failure_messages.insert(id.clone(), message).is_none() {
                pass.failed_tests.push(id);
            }
        }
        pass
    }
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failed_configurations: FailedConfigurations,
    #[serde(skip)]
    pub failed_configuration_inputs: BTreeMap<String, String>,
    #[serde(skip)]
    pub retry_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_warning: Option<HistoryWarning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryWarning {
    Superseded,
    WriteFailed,
}

impl HistoryWarning {
    pub fn message(self) -> &'static str {
        match self {
            Self::Superseded => "Test history changed during this retry. The newer selection was preserved. Use --only-testing with exact IDs from this report or a separate --work-dir for parallel jobs.",
            Self::WriteFailed => "Could not save the test history. Use --only-testing with exact IDs from this report instead of --only-failed.",
        }
    }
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

/// Scope both retries and filter suggestions to the same test request. Keep
/// source edits, filters, engine changes and simulator leases out of the key.
/// The caller supplies the canonical project directory and normalized options.
/// Parallel jobs can use separate work directories in one checkout. Only
/// explicit directories count, so temporary runner directories never affect retries.
/// Automatic scheme/configuration selection stays distinct from a named request.
pub fn test_history_id(
    repo: &Path,
    platform: xcloom_core::config::ApplePlatform,
    config: Option<&xcloom_core::config::XCLoomRepoConfig>,
    scheme: Option<&str>,
    configuration: Option<&str>,
    work_dir: Option<&Path>,
) -> Result<String> {
    use sha2::{Digest, Sha256};

    let work_dir = work_dir
        .map(xcloom_core::fs_safe::resolve_canonical_prefix)
        .transpose()?;
    let mut hash = Sha256::new();
    for field in [
        repo.as_os_str().as_encoded_bytes(),
        config.map_or("", |c| c.workspace.trim()).as_bytes(),
        config.map_or("", |c| c.project.trim()).as_bytes(),
        scheme.unwrap_or_default().as_bytes(),
        configuration.unwrap_or_default().as_bytes(),
        work_dir
            .as_deref()
            .map_or(&[][..], |p| p.as_os_str().as_encoded_bytes()),
    ] {
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    Ok(format!(
        "{}-{}",
        platform.as_str(),
        hex::encode(hash.finalize())
    ))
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

// Lock a stable sibling. The JSON inode changes on every publish. Readers
// need only the atomic rename and test execution never holds this lock.
fn lock_history(dest: &Path) -> Result<LockedFile> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(dest.with_extension("lock"))?;
    if !file.metadata()?.is_file() {
        bail!("test history lock is not a regular file");
    }
    Ok(LockedFile::lock_exclusive(file)?)
}

fn replace_history(dest: &Path, history: &TestRunHistory) -> Result<()> {
    atomic_write_bytes(dest, &serde_json::to_vec(history)?)
}

fn next_revision(previous: u64) -> u64 {
    // An evicted and re-created history can have the same run count.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (now.as_nanos() as u64).max(previous.saturating_add(1))
}

/// Replace a complete snapshot. Normal test runs merge under the same lock below.
pub fn save_test_run_history(cache_base: &Path, history: &TestRunHistory) -> Result<PathBuf> {
    let dest = test_history_path(cache_base, &history.repo_id);
    let _guard = lock_history(&dest)?;
    let mut snapshot = history.clone();
    snapshot.selection_revision = next_revision(snapshot.selection_revision);
    replace_history(&dest, &snapshot)?;
    Ok(dest)
}

/// Return exact failing test identifiers from the previous run for `--only-failed`.
///
/// Explicitly returns an error when no failing tests exist in history so callers never silently
/// execute 0 tests and report a green pass.
pub fn select_only_failed_tests(history: &TestRunHistory) -> Result<Vec<String>> {
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in history
        .failed_tests
        .iter()
        .chain(history.failed_configurations.keys())
    {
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
    Ok(select_failed_with_configurations(cache_base, repo_id)?.0)
}

/// Read method IDs and the configurations that failed from the same history snapshot.
pub fn select_failed_with_configurations(
    cache_base: &Path,
    repo_id: &str,
) -> Result<(Vec<String>, ConfigurationRetries)> {
    let Some(history) = load_test_run_history(cache_base, repo_id)? else {
        bail!(
            "no test history found for this selection. Use the same project, platform, scheme, configuration and --work-dir as the failed run or run without `--only-failed` first."
        );
    };
    Ok((
        select_only_failed_tests(&history)?,
        ConfigurationRetries {
            revision: Some(history.selection_revision),
            required: history.failed_configurations,
            inputs: history.failed_configuration_inputs,
            unresolved: BTreeMap::new(),
        },
    ))
}

/// Each method stays pending until its failing configurations pass together.
pub type FailedConfigurations = BTreeMap<String, BTreeSet<String>>;

/// Preserve the original input of each failing configuration across attempts.
/// Only configuration names are part of the public failure report.
#[derive(Default)]
pub struct ConfigurationRetries {
    revision: Option<u64>,
    pub required: FailedConfigurations,
    inputs: BTreeMap<String, String>,
    unresolved: BTreeMap<String, String>,
}

impl ConfigurationRetries {
    /// Combined unresolved configuration retry diagnostics accumulated across passes,
    /// excluding any methods whose required configurations later resolved or failed explicitly.
    pub fn unresolved_reason(&self) -> Option<String> {
        if self.unresolved.is_empty() {
            None
        } else {
            Some(
                self.unresolved
                    .values()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        }
    }

    pub fn finish(mut self, report: &mut FlakeRunReport) {
        self.inputs
            .retain(|name, _| self.required.values().any(|names| names.contains(name)));
        report.retry_revision = self.revision;
        report.failed_configurations = self.required;
        report.failed_configuration_inputs = self.inputs;
    }
}

fn normalize_test_id_key(id: &str) -> &str {
    let trimmed = id.trim();
    trimmed.strip_suffix("()").unwrap_or(trimmed)
}

fn pending_id_requested(id: &str, attempt: u32, pass_filters: &[String]) -> bool {
    if pass_filters.is_empty() {
        return attempt == 1;
    }
    let norm_id = normalize_test_id_key(id);
    pass_filters.iter().any(|filter| {
        let norm_filter = normalize_test_id_key(filter);
        !norm_filter.is_empty()
            && (norm_filter == norm_id
                || norm_id
                    .strip_prefix(norm_filter)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

/// Return exact requested test identifiers that reported no outcome (neither passed, failed,
/// nor skipped) during `pass`.
pub fn missing_requested_test_ids(requested: &[String], pass: &TestPassResult) -> Vec<String> {
    let reported: BTreeSet<&str> = pass
        .passed_tests
        .iter()
        .chain(&pass.failed_tests)
        .chain(&pass.skipped_tests)
        .map(|id| normalize_test_id_key(id))
        .filter(|id| !id.is_empty())
        .collect();
    requested
        .iter()
        .filter(|id| {
            let norm = normalize_test_id_key(id);
            !norm.is_empty() && !reported.contains(norm)
        })
        .cloned()
        .collect()
}

/// Xcode can mark a method passed when one configuration passes and the other
/// is skipped. Keep such a retry pending if the skipped configuration failed.
pub fn check_configuration_retries(
    retry: &mut ConfigurationRetries,
    pass: &mut TestPassResult,
    results: &ReportCompleteness,
    attempt: u32,
    pass_filters: &[String],
) -> Option<String> {
    let ConfigurationRetries {
        required: pending,
        inputs,
        unresolved: tracked_unresolved,
        ..
    } = retry;
    for id in &pass.failed_tests {
        tracked_unresolved.remove(id);
        let key = id.strip_suffix("()").unwrap_or(id);
        if let Some(outcomes) = results.configuration_exceptions.get(key) {
            for (name, outcome) in outcomes {
                if *outcome == Outcome::Failed
                    && pending.entry(id.clone()).or_default().insert(name.clone())
                    && let Some(input) = results.configuration_inputs.get(name)
                {
                    inputs.entry(name.clone()).or_insert_with(|| input.clone());
                }
            }
        }
    }
    // An incomplete inventory with named missing tests can still confirm
    // the other configurations. An unexplained runner exit cannot.
    if pending.is_empty() || (pass.unconfirmed() && results.missing_tests.is_empty()) {
        if pending.is_empty() {
            tracked_unresolved.clear();
        }
        return None;
    }
    let mut unresolved = Vec::new();
    for ids in [&mut pass.passed_tests, &mut pass.skipped_tests] {
        ids.retain(|id| {
            let key = id.strip_suffix("()").unwrap_or(id);
            let Some(required) = pending.get(id) else {
                return true;
            };
            let exceptions = results.configuration_exceptions.get(key);
            let mut inputs_changed = false;
            let missing: Vec<_> = required
                .iter()
                .filter(|name| {
                    if !results.configuration_results.contains_key(*name) {
                        return true;
                    }
                    if inputs.get(*name) != results.configuration_inputs.get(*name) {
                        inputs_changed = true;
                        return true;
                    }
                    matches!(
                            exceptions.and_then(|m| m.get(*name)),
                            Some(Outcome::Skipped | Outcome::Failed)
                        )
                        || (results.is_incomplete() && results.missing_tests.is_empty())
                })
                .cloned()
                .collect();
            if missing.is_empty() {
                pending.remove(id);
                tracked_unresolved.remove(id);
                return true;
            }
            let mut message = format!(
                "{id} did not pass in previously failing configurations: {}",
                missing.join(", ")
            );
            if inputs_changed {
                message.push_str(". Plan inputs changed or could not be matched. Restore the original settings or run the full selection without --only-failed.");
            }
            tracked_unresolved.insert(id.clone(), message.clone());
            // A new invocation reports the methods Xcode actually ran. Only
            // an automatic retry can reclassify a failure in this invocation.
            if attempt == 1 {
                unresolved.push(message);
                return true;
            }
            pass.failure_messages.insert(id.clone(), message.clone());
            pass.failed_tests.push(id.clone());
            unresolved.push(message);
            false
        });
    }
    // A missing method has no outcome to count. Keep its exact retry ID
    // in the history even when other methods were reported successfully.
    // On retry or filtered passes, only check pending methods that were
    // requested in this pass so an unrelated pending method does not turn
    // a passing retry of another test into an unconfirmed failure.
    for id in pending.keys() {
        if pending_id_requested(id, attempt, pass_filters)
            && !pass.failed_tests.contains(id)
            && !pass.passed_tests.contains(id)
            && !pass.skipped_tests.contains(id)
        {
            let message = format!("{id} has no result for a previously failing configuration");
            tracked_unresolved.insert(id.clone(), message.clone());
            unresolved.push(message);
        }
    }
    if unresolved.is_empty() {
        return None;
    }
    pass.ok = false;
    Some(unresolved.join("\n"))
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

    let runner_error = |pass: &TestPassResult, attempt| {
        pass.unconfirmed().then(|| {
            format!("test run failed on attempt {attempt} without identifying a failing test")
        })
    };
    let mut unattributed_failure_reason = runner_error(&pass1, 1);

    // Retry ONLY the failing test identifiers up to `opts.max_retries` times.
    for retry_idx in 1..=opts.max_retries {
        if pending_failed.is_empty() {
            break;
        }
        let attempt_num = retry_idx + 1;
        let retry_res = match run_pass(&pending_failed) {
            Ok(res) => res,
            Err(err) => {
                unattributed_failure_reason = Some(format!(
                    "executing flake retry attempt {attempt_num}: {err:#}"
                ));
                break;
            }
        };
        attempts_executed = attempt_num;
        total_duration_ms = round_ms(total_duration_ms + round_ms(retry_res.duration_ms));

        for (k, &v) in &retry_res.durations_ms {
            durations.insert(k.trim().to_string(), round_ms(v));
        }
        for (k, v) in &retry_res.failure_messages {
            failure_messages.insert(k.trim().to_string(), v.clone());
        }

        unattributed_failure_reason = runner_error(&retry_res, attempt_num);
        if unattributed_failure_reason.is_some() {
            // No confirmed outcome. Keep the previous failures and try the
            // same selection if there is another attempt left.
            continue;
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
        failed_configurations: FailedConfigurations::new(),
        failed_configuration_inputs: BTreeMap::new(),
        retry_revision: None,
        history_warning: None,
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
    Ok(commit_history(cache_base, repo_id, report, now_unix, full_run)?.0)
}

impl FlakeRunReport {
    /// A history conflict does not change the result of the methods that actually ran.
    pub fn persist_history(
        &mut self,
        cache_base: &Path,
        repo_id: &str,
        full_run: bool,
    ) -> Option<HistoryWarning> {
        self.history_warning = match commit_history(cache_base, repo_id, self, None, full_run) {
            Ok((_, warning)) => warning,
            Err(_) => Some(HistoryWarning::WriteFailed),
        };
        self.history_warning
    }
}

fn commit_history(
    cache_base: &Path,
    repo_id: &str,
    report: &FlakeRunReport,
    now_unix: Option<u64>,
    full_run: bool,
) -> Result<(TestRunHistory, Option<HistoryWarning>)> {
    let dest = test_history_path(cache_base, repo_id);
    let _guard = if report.outcomes.is_empty() {
        None
    } else {
        Some(lock_history(&dest)?)
    };
    let ts = now_unix.unwrap_or_else(now_unix_secs);
    let previous = load_test_run_history(cache_base, repo_id)?;
    let stale = report
        .retry_revision
        .is_some_and(|rev| previous.as_ref().map(|h| h.selection_revision) != Some(rev));
    let cleared = stale && previous.is_none();
    let mut history = previous.unwrap_or_else(|| TestRunHistory::empty(repo_id, ts));
    let warning = stale.then_some(HistoryWarning::Superseded);
    if report.outcomes.is_empty() || cleared {
        return Ok((history, warning));
    }
    history.schema_version = TEST_HISTORY_SCHEMA_VERSION;
    history.repo_id = repo_id.to_string();
    history.total_runs = history.total_runs.saturating_add(1);
    // Preserve observations from late or interrupted runs without replacing
    // the selection. A partial configuration retry may still narrow it.
    let update_selection = !stale
        && (report.unattributed_failure_reason.is_none()
            || !report.failed_tests.is_empty()
            || (!report.failed_configurations.is_empty()
                && report.failed_configurations != history.failed_configurations));
    if update_selection {
        history.selection_revision = next_revision(history.selection_revision);
        history.last_run_unix = ts;
        if full_run && report.unattributed_failure_reason.is_none() {
            history.last_full_run_unix = Some(ts);
        }
        history.passed_tests.clone_from(&report.passed_tests);
        if report.retry_revision.is_some() {
            let reported_ids: BTreeSet<&str> = report
                .passed_tests
                .iter()
                .chain(&report.flaky_tests)
                .chain(&report.failed_tests)
                .chain(&report.skipped_tests)
                .map(|id| normalize_test_id_key(id))
                .filter(|id| !id.is_empty())
                .collect();
            let mut merged_failed: BTreeSet<String> = report.failed_tests.iter().cloned().collect();
            for prior_id in &history.failed_tests {
                let norm = normalize_test_id_key(prior_id);
                if !norm.is_empty() && !reported_ids.contains(norm) {
                    merged_failed.insert(prior_id.clone());
                }
            }
            history.failed_tests = merged_failed.into_iter().collect();

            let mut merged_configs = report.failed_configurations.clone();
            let mut merged_inputs = report.failed_configuration_inputs.clone();
            for (prior_id, prior_cfgs) in &history.failed_configurations {
                let norm = normalize_test_id_key(prior_id);
                if !norm.is_empty() && !reported_ids.contains(norm) {
                    merged_configs
                        .entry(prior_id.clone())
                        .or_default()
                        .extend(prior_cfgs.iter().cloned());
                    for cfg in prior_cfgs {
                        if !merged_inputs.contains_key(cfg)
                            && let Some(input) = history.failed_configuration_inputs.get(cfg)
                        {
                            merged_inputs.insert(cfg.clone(), input.clone());
                        }
                    }
                }
            }
            merged_inputs
                .retain(|name, _| merged_configs.values().any(|names| names.contains(name)));
            history.failed_configurations = merged_configs;
            history.failed_configuration_inputs = merged_inputs;
        } else {
            history.failed_tests.clone_from(&report.failed_tests);
            history
                .failed_configurations
                .clone_from(&report.failed_configurations);
            history
                .failed_configuration_inputs
                .clone_from(&report.failed_configuration_inputs);
        }
        history.flaky_tests.clone_from(&report.flaky_tests);
    }

    for outcome in &report.outcomes {
        let stats = history
            .rolling_stats
            .entry(outcome.test_id.clone())
            .or_default();
        stats.total_runs = stats.total_runs.saturating_add(1);
        // Last-seen times drive short-name expansion. An old result cannot
        // bring back a test that disappeared from a newer full run.
        if update_selection {
            stats.last_duration_ms = round_ms(outcome.duration_ms);
            stats.last_seen_unix = ts;
            history
                .durations_ms
                .insert(outcome.test_id.clone(), stats.last_duration_ms);
        }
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

    replace_history(&dest, &history)?;
    Ok((history, warning))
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
#[path = "test_flakes_tests.rs"]
mod tests;
