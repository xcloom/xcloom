//! Selective test targeting (`--affected`), prior-failure re-runs (`--only-failed`),
//! honest flake retries (`--retry-flakes`), and durable per-repo test history for
//! `xcloom test` and MCP `xcloom_test`.

use crate::devux::{StructuredTestReport, TestArgs, TestFailureEntry};
use crate::output::CliError;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_canvas::parse_diff_ui_range;
use xcloom_core::config::{repo_id_for_dir, ApplePlatform, XCLoomRepoConfig};
use xcloom_core::test_results::console::{self, ConsoleLine};
use xcloom_core::test_results::Outcome;
use xcloom_direct::{
    compute_affected_test_targets, render_affected_tests_human, AffectedTestsMode,
    AffectedTestsRequest,
};

mod affected_scope;
pub(crate) use affected_scope::AffectedSelection;
mod direct_filters;
mod direct_run;
mod test_dry_run;
pub(crate) use direct_filters::{
    plan_direct_bundle_filters, validate_direct_bundle_filter_targets, DirectBundleFilterPlan,
    DirectBundleMeta,
};
pub(crate) use direct_run::{run_direct_bundles_for_test_suite, DirectSuiteRun};
use xcloom_worker::test_flakes::{
    load_test_run_history, record_flake_run_into_history, render_flake_summary_human,
    run_with_flake_retries, select_only_failed_from_store, FlakeRetryOptions, FlakeRunReport,
    TestPassResult,
};

/// Upper bound on `--retry-flakes` / MCP `retry_flakes` retries (`0..=10`).
pub(crate) const MAX_RETRY_FLAKES: u32 = 10;

/// Enforce the `0..=10` retry bound shared by CLI and MCP `xcloom_test`.
pub(crate) fn validate_retry_flakes(n: u32) -> Result<u32> {
    if n > MAX_RETRY_FLAKES {
        bail!("retry_flakes must be between 0 and {MAX_RETRY_FLAKES} (got {n})");
    }
    Ok(n)
}

/// Resolve the XCLoom local cache base directory (see [`xcloom_core::cache_root::cache_root`]).
pub(crate) fn resolve_test_cache_base() -> PathBuf {
    xcloom_core::cache_root::cache_root()
}

/// Resolve the Apple project/workspace/Package.swift container passed to `compute_affected_test_targets`.
fn resolve_affected_container_path(repo_real: &Path, vcfg: Option<&XCLoomRepoConfig>) -> PathBuf {
    if let Some(cfg) = vcfg {
        if !cfg.workspace.trim().is_empty() {
            let p = repo_real.join(cfg.workspace.trim());
            if p.exists() {
                return p;
            }
        }
        if !cfg.project.trim().is_empty() {
            let p = repo_real.join(cfg.project.trim());
            if p.exists() {
                return p;
            }
        }
    }
    repo_real.to_path_buf()
}

/// Collect repo-relative changed file paths for a validated git ref range (e.g. `HEAD~1..HEAD`,
/// `main..HEAD`, `main...HEAD`, or `<base>`).
pub(crate) fn collect_git_changed_files(repo_real: &Path, raw_range: &str) -> Result<Vec<String>> {
    let trimmed = raw_range.trim();
    let range_spec = if trimmed.is_empty() {
        "HEAD~1..HEAD"
    } else {
        trimmed
    };
    let parsed = parse_diff_ui_range(range_spec)
        .with_context(|| format!("validating `--affected` git range '{range_spec}'"))?;
    let diff_spec = match parsed.kind {
        xcloom_canvas::DiffRangeKind::ThreeDot => {
            format!("{}...{}", parsed.base_ref, parsed.head_ref)
        }
        xcloom_canvas::DiffRangeKind::TwoDot | xcloom_canvas::DiffRangeKind::SingleBase => {
            format!("{}..{}", parsed.base_ref, parsed.head_ref)
        }
    };

    // Outside a work tree `git diff` falls back to `--no-index` and prints its whole usage text.
    let in_work_tree = Command::new("git")
        .arg("-C")
        .arg(repo_real)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !in_work_tree {
        return Err(crate::output::CliError::err(
            "usage_error",
            format!(
                "--affected needs a git repository: '{}' is not inside a git work tree (run without --affected, or from a git checkout)",
                repo_real.display()
            ),
        ));
    }

    let out = Command::new("git")
        .arg("-C")
        .arg(repo_real)
        .args(["diff", "--name-only", &diff_spec])
        .output()
        .with_context(|| format!("running `git diff --name-only {diff_spec}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "git diff --name-only {diff_spec} failed in '{}': {stderr}",
            repo_real.display()
        );
    }

    let files = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    Ok(files)
}

/// The canonical top-level directory of the git work tree holding `dir`.
fn git_toplevel(dir: &Path) -> Result<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("running `git rev-parse --show-toplevel`")?;
    if !out.status.success() {
        bail!(
            "git rev-parse --show-toplevel failed in '{}': {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let top = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    Ok(fs::canonicalize(&top).unwrap_or(top))
}

/// `git diff --name-only` prints paths relative to the work tree top level; the affected-tests
/// graph keys files relative to the confine root. Re-express each path against `root` and drop
/// files outside it, which no target of this build can read.
pub(crate) fn rebase_changed_files(
    toplevel: &Path,
    root: &Path,
    files: Vec<String>,
) -> Vec<String> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    files
        .into_iter()
        .filter_map(|f| {
            toplevel
                .join(&f)
                .strip_prefix(&root)
                .ok()
                .map(|rel| rel.to_string_lossy().into_owned())
        })
        .collect()
}

/// Compute the selective affected test targets report for `repo_real` across `range_spec`,
/// kept to the testables of the scheme the run uses.
pub(crate) fn compute_affected_for_args(
    repo_real: &Path,
    args: &TestArgs,
    range_spec: &str,
) -> Result<AffectedSelection> {
    let mut req = affected_request(repo_real, args)?;
    let root = fs::canonicalize(&req.repo_root).unwrap_or_else(|_| req.repo_root.clone());
    let changed = rebase_changed_files(
        &git_toplevel(repo_real)?,
        &root,
        collect_git_changed_files(repo_real, range_spec)?,
    );
    let (kept, ignored) = affected_scope::split_other_project_changes(&root, repo_real, changed);
    req.changed_files = kept;
    let mut sel = AffectedSelection::unscoped(compute_affected_test_targets(&req)?);
    sel.ignored_changed_files = ignored;
    let hint = req.scheme.clone().unwrap_or_default();
    if let Ok((container_args, scheme)) = xcloom_worker::discover_xcode_target(repo_real, &hint) {
        let testables = scheme_testable_names(repo_real, &root, &container_args, &scheme);
        let dropped = affected_scope::restrict_to_scheme(&mut sel.report, &testables);
        if !testables.is_empty() || !dropped.is_empty() {
            sel.scheme = Some(scheme);
        }
        sel.not_in_scheme = affected_scope::describe_not_in_scheme(&root, &dropped);
    } else if !sel.report.excluded_affected_targets.is_empty() {
        let dropped = std::mem::take(&mut sel.report.excluded_affected_targets);
        sel.scheme = req.scheme.clone();
        sel.not_in_scheme = affected_scope::describe_not_in_scheme(&root, &dropped);
    }
    Ok(sel)
}

/// The affected-tests graph request for `repo_real` with no changed files yet. Its `repo_root`
/// is the boundary the build uses, so local packages a monorepo app references with `../`
/// paths are part of the graph instead of an `outside source_root` error.
fn affected_request(repo_real: &Path, args: &TestArgs) -> Result<AffectedTestsRequest> {
    let vcfg = XCLoomRepoConfig::with_workspace_root_override(
        XCLoomRepoConfig::load_optional(repo_real).ok().flatten(),
        args.workspace_root.as_deref(),
    )?;
    let container = resolve_affected_container_path(repo_real, vcfg.as_ref());
    let confine_root = xcloom_direct::resolve_trusted_project_confine_root(
        repo_real,
        &container,
        vcfg.as_ref(),
        args.untrusted_pr,
    );
    let scheme = if !args.scheme.trim().is_empty() {
        Some(args.scheme.trim().to_string())
    } else {
        vcfg.as_ref()
            .map(|c| c.scheme.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let platform = [
        args.platform.as_str(),
        vcfg.as_ref().map_or("", |c| c.platform.as_str()),
    ]
    .into_iter()
    .find(|p| !p.trim().is_empty())
    .map_or(Ok(ApplePlatform::IosSimulator), str::parse)?;
    Ok(AffectedTestsRequest::new(
        confine_root,
        container,
        scheme,
        platform,
        Vec::new(),
    ))
}

/// Swift Testing declarations of the project at `repo_real`, each tied to the test target that
/// compiles its file: from the project graph `--affected` uses, else from the scheme's
/// `testables` (the only one, or the one named like a folder the file is in).
pub(crate) fn swift_testing_index_for_repo(
    repo_real: &Path,
    args: &TestArgs,
    testables: &[String],
) -> crate::swift_testing_index::SwiftTestingIndex {
    let mut index = crate::swift_testing_index::SwiftTestingIndex::scan_repo(repo_real);
    let files = index.files();
    if files.is_empty() {
        return index;
    }
    let repo_canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    let mut owners: Vec<(String, String)> = Vec::new();
    if let Ok(mut req) = affected_request(repo_real, args) {
        // Graph paths are relative to the request root; keep each file's repo-relative name.
        let graph_names: Vec<(String, String)> = files
            .iter()
            .filter_map(|f| {
                rebase_changed_files(&repo_canon, &req.repo_root, vec![f.clone()])
                    .pop()
                    .map(|g| (f.clone(), g))
            })
            .collect();
        req.changed_files = graph_names.iter().map(|(_, g)| g.clone()).collect();
        if let Ok(report) = compute_affected_test_targets(&req) {
            // A test file compiled by target T is reported as `<file> -> T`.
            for (target, lines) in &report.reasons {
                for (f, g) in &graph_names {
                    if lines.contains(&format!("{g} -> {target}")) {
                        owners.push((f.clone(), target.clone()));
                    }
                }
            }
        }
    }
    for f in &files {
        if owners.iter().any(|(owned, _)| owned == f) {
            continue;
        }
        let in_folder: Vec<&String> = testables
            .iter()
            .filter(|t| {
                Path::new(f)
                    .components()
                    .any(|c| c.as_os_str() == t.as_str())
            })
            .collect();
        let owner = match (testables, in_folder.as_slice()) {
            ([only], _) => Some(only),
            (_, [only]) => Some(*only),
            _ => None,
        };
        if let Some(t) = owner {
            owners.push((f.clone(), t.clone()));
        }
    }
    index.set_file_targets(&owners);
    index
}

/// Test targets `scheme` runs, from its `.xcscheme` in the `-project` or `-workspace`
/// container xcodebuild is given, confined to `confine_root`.
pub(crate) fn scheme_testable_names(
    repo_real: &Path,
    confine_root: &Path,
    container_args: &[String],
    scheme: &str,
) -> Vec<String> {
    match container_args {
        [flag, path] if flag == "-project" => xcloom_direct::resolve_scheme_testable_names(
            &repo_real.join(path),
            scheme,
            Some(confine_root),
        ),
        [flag, path] if flag == "-workspace" => {
            xcloom_direct::parse_xcworkspace_confined(&repo_real.join(path), confine_root)
                .ok()
                .and_then(|ws| xcloom_direct::resolve_workspace_scheme(&ws, scheme))
                .map(|s| s.testable_names)
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// Qualify a Swift Testing `@Test` name with the enclosing `.xctest` target and `@Suite` stack
/// when available, preserving `<Target>/<Suite>/<test>` structure without duplicating prefixes.
/// Printed names are kept as they are, with `/` written as `%2F` so a display name never
/// splits into extra id segments.
pub(crate) fn qualify_swift_testing_id(
    raw_name: &str,
    current_target: Option<&str>,
    suite_stack: &[String],
) -> String {
    let name = raw_name.trim();
    if name.is_empty() {
        return String::new();
    }
    let target = current_target.map(str::trim).filter(|s| !s.is_empty());
    let mut parts: Vec<String> = target.map(str::to_string).into_iter().collect();
    for suite in suite_stack {
        let s = suite.trim();
        if s.is_empty() {
            continue;
        }
        if !s.contains(' ') && s.contains('.') && !s.contains('/') {
            for seg in s.split('.').map(str::trim).filter(|x| !x.is_empty()) {
                if parts.len() == 1 && parts[0] == seg {
                    continue;
                }
                parts.push(seg.to_string());
            }
        } else {
            let seg = escape_id_segment(s);
            if parts.last() != Some(&seg) {
                parts.push(seg);
            }
        }
    }
    parts.push(escape_id_segment(name));
    parts.join("/")
}

/// A printed Swift Testing name as one test id segment.
fn escape_id_segment(name: &str) -> String {
    name.replace('/', "%2F")
}

/// Normalize an XCTest or Swift Testing test identifier into canonical `<TestTarget>/<Class>/<method>`
/// (when target/module context is available) or `<Class>/<method>` form.
pub(crate) fn normalize_test_identifier(raw: &str) -> String {
    normalize_test_identifier_with_target(raw, None)
}

/// Normalize an XCTest identifier using optional enclosing `.xctest` bundle target context
/// (required for ObjC `XCTestCase` lines `-[AuthTests testRefresh]` that omit the module prefix).
pub(crate) fn normalize_test_identifier_with_target(
    raw: &str,
    current_target: Option<&str>,
) -> String {
    let s = raw.trim();
    let target_opt = current_target.map(str::trim).filter(|t| !t.is_empty());

    // 1. Apple XCTest bracket form: `-[AppTests.AuthTests testRefresh]` or `-[AuthTests testRefresh]`
    if let Some(inner) = s.strip_prefix("-[").and_then(|r| r.strip_suffix(']'))
        && let Some((suite_raw, method_raw)) = inner.split_once(' ')
    {
        let suite = suite_raw.trim();
        let method = method_raw.trim();
        if let Some((module, class_name)) = suite.split_once('.') {
            return format!("{}/{}/{}", module.trim(), class_name.trim(), method);
        }
        if let Some(target) = target_opt {
            return format!("{target}/{suite}/{method}");
        }
        return format!("{suite}/{method}");
    }

    // 2. Slash-delimited form: upgrade `AppTests.AuthTests/testRefresh` -> `AppTests/AuthTests/testRefresh`
    //    Only split `lhs` on `.` when `rhs` is a leaf test name (`!rhs.contains('/')` and `test*`
    //    or Swift Testing `(...)`) so dotted target names like `App.Tests/AuthSuite` and
    //    `App.Tests/AuthSuite/testLogin` stay intact.
    if let Some((lhs, rhs)) = s.split_once('/') {
        let lhs_t = lhs.trim();
        let rhs_t = rhs.trim();
        if !lhs_t.contains(' ')
            && lhs_t.contains('.')
            && !rhs_t.contains('/')
            && (rhs_t.starts_with("test") || rhs_t.contains('('))
            && let Some((module, class_name)) = lhs_t.split_once('.')
        {
            return format!("{}/{}/{}", module.trim(), class_name.trim(), rhs_t);
        }
        if !rhs_t.contains('/')
            && let Some(target) = target_opt
            && lhs_t != target
        {
            return format!("{target}/{lhs_t}/{rhs_t}");
        }
        return format!("{lhs_t}/{rhs_t}");
    }

    // 3. Dot-delimited SwiftPM/Linux XCTest form: `AppTests.AuthTests.testLogin` or `AuthTests.testLogin`
    //    For 2 dot-separated segments, require `segs[1]` to look like an XCTest method (`test*`)
    //    so dotted target names like `App.Tests` are not split into `App/Tests`.
    if !s.contains(' ') && !s.contains('(') && s.contains('.') {
        let segs: Vec<&str> = s.split('.').map(str::trim).collect();
        if segs.len() == 3 && segs.iter().all(|p| !p.is_empty()) {
            return format!("{}/{}/{}", segs[0], segs[1], segs[2]);
        }
        if segs.len() == 2 && segs.iter().all(|p| !p.is_empty()) && segs[1].starts_with("test") {
            if let Some(target) = target_opt {
                return format!("{target}/{}/{}", segs[0], segs[1]);
            }
            return format!("{}/{}", segs[0], segs[1]);
        }
    }

    s.to_string()
}

pub(crate) use xcloom_direct::looks_like_swift_testing_id;

/// Test target and Swift Testing suite context of a test-runner log, followed line by line.
pub(crate) struct RunnerLogContext<'a> {
    /// Target of the `Test Suite '<Target>.xctest'` block the log is inside.
    bundle: Option<String>,
    /// Most recent target block, kept after it ends: xcodebuild prints a bundle's Swift Testing
    /// results after that bundle's XCTest block closes.
    last_bundle: Option<String>,
    /// Swift Testing suites open at this point of the log. Suites run in parallel, so this
    /// is a set of open suites, not the nesting of the test on the next line.
    suites: Vec<String>,
    /// Id each Swift Testing name got when the log first mentioned it, per bundle: the issue
    /// and result lines of one test print while other suites open and close, and must name
    /// the same test.
    bound: BTreeMap<(Option<String>, String), String>,
    index: Option<&'a crate::swift_testing_index::SwiftTestingIndex>,
}

impl<'a> RunnerLogContext<'a> {
    pub(crate) fn new(index: Option<&'a crate::swift_testing_index::SwiftTestingIndex>) -> Self {
        Self {
            bundle: None,
            last_bundle: None,
            suites: Vec::new(),
            bound: BTreeMap::new(),
            index,
        }
    }

    /// Follow a classified log line. Returns `true` for lines that only carry context (case
    /// lines of parameterized tests, bundle and suite start/end, Swift Testing run banners).
    pub(crate) fn observe(&mut self, line: &ConsoleLine<'_>) -> bool {
        match line {
            ConsoleLine::SwiftArgumentCase
            | ConsoleLine::SwiftRun
            | ConsoleLine::SwiftRunSummary { .. } => true,
            ConsoleLine::XcTestSuite { name, started } => {
                if let Some(target) = name.strip_suffix(".xctest").map(str::trim) {
                    if *started {
                        self.last_bundle = Some(target.to_string());
                        self.bundle = Some(target.to_string());
                    } else {
                        self.bundle = None;
                    }
                }
                true
            }
            ConsoleLine::SwiftSuite { name, started } => {
                if *started {
                    self.suites.push(name.clone());
                } else if let Some(pos) = self.suites.iter().rposition(|s| s == name) {
                    self.suites.remove(pos);
                }
                true
            }
            ConsoleLine::SwiftTestStarted { name } => {
                self.swift_testing_id(name);
                true
            }
            _ => false,
        }
    }

    /// Target for XCTest case ids (`-[Class method]` lines omit the module).
    pub(crate) fn xctest_target(&self) -> Option<&str> {
        self.bundle.as_deref()
    }

    /// Canonical id of the Swift Testing test printed as `raw_name`. xcodebuild and XCTest
    /// print display names; when the index knows the declaration, the id uses its type and
    /// function names (`<Target>/<Suite>/<function>()`), the form `-only-testing:` takes.
    ///
    /// The first resolution of a name in a bundle is reused for its later lines.
    pub(crate) fn swift_testing_id(&mut self, raw_name: &str) -> String {
        let fallback = self.bundle.as_deref().or(self.last_bundle.as_deref());
        let key = (fallback.map(str::to_string), raw_name.trim().to_string());
        if let Some(id) = self.bound.get(&key) {
            return id.clone();
        }
        let id = self
            .index
            .and_then(|ix| ix.symbolic_id(self.bundle.as_deref(), fallback, &self.suites, raw_name))
            .unwrap_or_else(|| qualify_swift_testing_id(raw_name, fallback, &self.suites));
        self.bound.insert(key, id.clone());
        id
    }
}

/// Extract per-test pass/fail/skip identifiers and timings from raw XCTest / Swift Testing logs.
#[cfg(test)]
pub(crate) fn parse_test_pass_result(
    exit_ok: bool,
    raw: &str,
    duration_secs: f64,
) -> TestPassResult {
    parse_test_pass_result_with_meta(exit_ok, raw, duration_secs, None).0
}

/// Extract per-test results together with the exact set of Swift Testing (`@Test`) identifiers seen
/// in the raw runner log so retry passes format per-runner filters cleanly.
pub(crate) fn parse_test_pass_result_with_meta(
    exit_ok: bool,
    raw: &str,
    duration_secs: f64,
    index: Option<&crate::swift_testing_index::SwiftTestingIndex>,
) -> (TestPassResult, BTreeSet<String>) {
    let mut passed_tests = Vec::new();
    let mut failed_tests = Vec::new();
    let mut skipped_tests = Vec::new();
    let mut durations_ms = BTreeMap::new();
    let mut failure_messages = BTreeMap::new();
    let mut swift_testing_ids = BTreeSet::new();
    let mut ctx = RunnerLogContext::new(index);
    // The test whose message came from the last issue line; its `↳` detail lines follow it.
    let mut detail_target: Option<String> = None;
    let push_unique = |list: &mut Vec<String>, id: &str| {
        if !list.iter().any(|x| x == id) {
            list.push(id.to_string());
        }
    };

    for line in console::logical_lines(raw) {
        let parsed = console::classify(&line);
        if ctx.observe(&parsed) {
            continue;
        }
        if let ConsoleLine::Detail(detail) = parsed {
            if let Some(msg) = detail_target
                .as_ref()
                .and_then(|id| failure_messages.get_mut(id))
            {
                append_issue_detail(msg, detail);
            }
            continue;
        }
        detail_target = None;
        match parsed {
            ConsoleLine::XcTestCase {
                raw_id,
                outcome,
                duration_ms,
            } => {
                let id = normalize_test_identifier_with_target(raw_id, ctx.xctest_target());
                if let Some(ms) = duration_ms {
                    durations_ms.insert(id.clone(), ms);
                }
                match outcome {
                    Outcome::Passed | Outcome::ExpectedFailure => {
                        push_unique(&mut passed_tests, &id)
                    }
                    Outcome::Skipped => push_unique(&mut skipped_tests, &id),
                    Outcome::Failed => {
                        push_unique(&mut failed_tests, &id);
                        failure_messages.entry(id).or_insert_with(|| line.clone());
                    }
                }
            }
            ConsoleLine::SwiftTest {
                name,
                outcome,
                duration_ms,
            } => {
                let id = ctx.swift_testing_id(&name);
                swift_testing_ids.insert(id.clone());
                match outcome {
                    Outcome::Passed | Outcome::ExpectedFailure => {
                        if let Some(ms) = duration_ms {
                            durations_ms.insert(id.clone(), ms);
                        }
                        push_unique(&mut passed_tests, &id);
                    }
                    Outcome::Skipped => push_unique(&mut skipped_tests, &id),
                    Outcome::Failed => {
                        push_unique(&mut failed_tests, &id);
                        failure_messages.entry(id).or_insert_with(|| line.clone());
                    }
                }
            }
            ConsoleLine::SwiftIssue(issue) if !issue.known => {
                let id = ctx.swift_testing_id(&issue.raw_name);
                swift_testing_ids.insert(id.clone());
                push_unique(&mut failed_tests, &id);
                failure_messages.insert(id.clone(), line.clone());
                detail_target = Some(id);
            }
            _ => {
                if let Some((id, msg)) = xctest_assertion_message(&line, ctx.xctest_target()) {
                    failure_messages.insert(id, msg);
                }
            }
        }
    }

    (
        TestPassResult {
            ok: exit_ok && failed_tests.is_empty(),
            passed_tests,
            failed_tests,
            skipped_tests,
            durations_ms,
            failure_messages,
            duration_ms: (duration_secs * 1000.0).max(0.0),
        },
        swift_testing_ids,
    )
}

/// `(<test id>, <message>)` of an XCTest assertion line
/// `<file>:<line>: error: -[Mod.Class method] : <message>`.
fn xctest_assertion_message(line: &str, target: Option<&str>) -> Option<(String, String)> {
    if !line.contains(": error: -[") {
        return None;
    }
    let idx = line.find("-[")?;
    let end = line[idx..].find(']')?;
    let id = normalize_test_identifier_with_target(&line[idx..idx + end + 1], target);
    let msg = line[idx + end + 1..].trim_start_matches([' ', ':']).trim();
    (!msg.is_empty()).then(|| (id, msg.to_string()))
}

/// Appends an issue's detail line to its message. A comment follows the issue text after `: `;
/// the expression values Swift Testing prints as `<expression> → <value>` are grouped:
/// `Expectation failed: total == 10: comment (values: total == 10 → false, total → 7)`.
pub(crate) fn append_issue_detail(message: &mut String, detail: &str) {
    if message.contains(detail) {
        return;
    }
    if !detail.contains(" → ") {
        message.push_str(": ");
        message.push_str(detail);
    } else if message.ends_with(')') && message.contains(" (values: ") {
        message.pop();
        message.push_str(&format!(", {detail})"));
    } else {
        message.push_str(&format!(" (values: {detail})"));
    }
}

pub(crate) fn split_user_filter_slice(raw_filters: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in raw_filters {
        for part in raw.split(',') {
            let norm = normalize_test_identifier(part);
            if !norm.is_empty() && !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

fn has_user_filters(raw_filters: &[String]) -> bool {
    !split_user_filter_slice(raw_filters).is_empty()
}

fn format_user_filter_display(raw_filters: &[String]) -> String {
    raw_filters
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn combined_user_filter_raws(args: &TestArgs) -> Vec<String> {
    let mut out = Vec::with_capacity(args.filter.len() + args.only_testing.len());
    out.extend(args.filter.iter().cloned());
    out.extend(args.only_testing.iter().cloned());
    out
}

/// Resolve the active filter list for a single test-runner invocation.
pub(crate) fn effective_runner_filters(args: &TestArgs) -> Vec<String> {
    if !args.extra_filters.is_empty() {
        return args
            .extra_filters
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(normalize_test_identifier)
            .collect();
    }
    split_user_filter_slice(&combined_user_filter_raws(args))
}

/// Resolve typed Direct Engine filter specs preserving whether each token came from strict
/// `--only-testing` (`strict_target_prefix = true`) or permissive `--filter` (`false`).
pub(crate) fn effective_direct_filter_specs(
    args: &TestArgs,
) -> Vec<xcloom_direct::DirectTestFilterSpec> {
    if !args.extra_filter_specs.is_empty() {
        return args.extra_filter_specs.clone();
    }
    if !args.extra_filters.is_empty() {
        return args
            .extra_filters
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| xcloom_direct::DirectTestFilterSpec::filter(normalize_test_identifier(s)))
            .collect();
    }
    let mut specs: Vec<xcloom_direct::DirectTestFilterSpec> = Vec::new();
    for norm in split_user_filter_slice(&args.filter) {
        if !specs.iter().any(|s| s.raw == norm) {
            specs.push(xcloom_direct::DirectTestFilterSpec::filter(norm));
        }
    }
    for norm in split_user_filter_slice(&args.only_testing) {
        if let Some(existing) = specs.iter_mut().find(|s| s.raw == norm) {
            existing.strict_target_prefix = true;
        } else {
            specs.push(xcloom_direct::DirectTestFilterSpec::only_testing(norm));
        }
    }
    specs
}

/// Build the argv passed to `/usr/bin/xcodebuild` for a test-related action
/// (`"test"`, `"build-for-testing"`, or `"test-without-building"`).
///
/// Always passes `-parallel-testing-enabled NO` when targeting a single iOS Simulator UDID so
/// `xcodebuild` does not clone extra simulators for unit or `bundle.ui-testing` suites.
/// Appends `xcloom_worker::xcodebuild_plugin_validation_args(allow_untrusted_plugins)` matching
/// `local_pipeline/xcodebuild.rs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_action_args(
    action: &str,
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    no_cache: bool,
    cas_env: &[(String, String)],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    let mut argv = vec![action.to_string()];
    argv.extend(container_args.iter().cloned());
    argv.extend(["-scheme".to_string(), scheme.to_string()]);
    if let Some(cfg) = configuration.map(str::trim).filter(|s| !s.is_empty()) {
        argv.push("-configuration".to_string());
        argv.push(cfg.to_string());
    }
    argv.extend([
        "-destination".to_string(),
        dest.to_string(),
        "-derivedDataPath".to_string(),
        dd_dir.to_string_lossy().into_owned(),
    ]);
    if single_sim_udid {
        argv.push("-parallel-testing-enabled".to_string());
        argv.push("NO".to_string());
    }
    argv.extend(unsigned_overrides.iter().map(|s| (*s).to_string()));
    for arg in only_testing_args {
        argv.push(format!("-only-testing:{arg}"));
    }
    if action != "test-without-building" {
        if no_cache {
            argv.push("COMPILATION_CACHE_ENABLE_CACHING=NO".to_string());
        } else {
            for (k, v) in cas_env {
                argv.push(format!("{k}={v}"));
            }
        }
    }
    if !allow_untrusted_plugins {
        let active_arch = if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "x86_64"
        };
        argv.push("-disableAutomaticPackageResolution".to_string());
        argv.push("-onlyUsePackageVersionsFromResolvedFile".to_string());
        argv.push("-skipPackageUpdates".to_string());
        argv.push("ONLY_ACTIVE_ARCH=YES".to_string());
        argv.push(format!("ARCHS={active_arch}"));
    }
    argv.extend(xcloom_worker::xcodebuild_plugin_validation_args(
        allow_untrusted_plugins,
    ));
    argv
}

/// Build the argv passed to `/usr/bin/xcodebuild test` for `xcloom test`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_test_args(
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    no_cache: bool,
    cas_env: &[(String, String)],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    build_xcodebuild_action_args(
        "test",
        container_args,
        scheme,
        configuration,
        dest,
        dd_dir,
        single_sim_udid,
        unsigned_overrides,
        only_testing_args,
        no_cache,
        cas_env,
        allow_untrusted_plugins,
    )
}

/// Build the argv passed to `/usr/bin/xcodebuild build-for-testing` when pre-installing a
/// `bundle.ui-testing` host `.app` before running tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_build_for_testing_args(
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    no_cache: bool,
    cas_env: &[(String, String)],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    build_xcodebuild_action_args(
        "build-for-testing",
        container_args,
        scheme,
        configuration,
        dest,
        dd_dir,
        single_sim_udid,
        unsigned_overrides,
        only_testing_args,
        no_cache,
        cas_env,
        allow_untrusted_plugins,
    )
}

/// Build the argv passed to `/usr/bin/xcodebuild test-without-building` after installing a
/// `bundle.ui-testing` host `.app` onto the target simulator.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_test_without_building_args(
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    build_xcodebuild_action_args(
        "test-without-building",
        container_args,
        scheme,
        configuration,
        dest,
        dd_dir,
        single_sim_udid,
        unsigned_overrides,
        only_testing_args,
        false,
        &[],
        allow_untrusted_plugins,
    )
}

/// Intersect `--affected` target names with an explicit user `--filter` specification.
///
/// - Target-qualified filters (`Target`, `Target/Class`, `Target/Class/method`) are kept only when
///   `Target` is in `affected_targets`.
/// - Unqualified filters (`Class` or `Class/method` whose first segment is NOT a known test target)
///   are scoped onto each affected target (`<Target>/<Class>` or `<Target>/<Class>/<method>`).
#[cfg(test)]
pub(crate) fn intersect_affected_and_user_filters(
    affected_targets: &[String],
    all_test_targets: &[String],
    raw_filter: &str,
) -> Vec<String> {
    intersect_affected_and_user_filters_slice(
        affected_targets,
        all_test_targets,
        &[raw_filter.to_string()],
    )
}

pub(crate) fn intersect_affected_and_user_filters_slice(
    affected_targets: &[String],
    all_test_targets: &[String],
    raw_filters: &[String],
) -> Vec<String> {
    let user_tokens = split_user_filter_slice(raw_filters);
    if user_tokens.is_empty() {
        return affected_targets.to_vec();
    }
    if affected_targets.is_empty() {
        return Vec::new();
    }
    let affected_set: BTreeSet<&str> = affected_targets.iter().map(String::as_str).collect();
    let all_set: BTreeSet<&str> = all_test_targets.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    let mut push_unique = |item: String| {
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    };

    for tok in user_tokens {
        let segs: Vec<&str> = tok
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        match segs.len() {
            0 => {}
            1 => {
                let s0 = segs[0];
                if affected_set.contains(s0) {
                    push_unique(s0.to_string());
                } else if all_set.contains(s0) {
                    // Explicit unaffected target: excluded by intersection.
                } else {
                    for target in affected_targets {
                        push_unique(format!("{target}/{s0}"));
                    }
                }
            }
            2 => {
                let (s0, s1) = (segs[0], segs[1]);
                if affected_set.contains(s0) {
                    push_unique(format!("{s0}/{s1}"));
                } else if all_set.contains(s0) {
                    // Explicit unaffected target: excluded by intersection.
                } else {
                    for target in affected_targets {
                        push_unique(format!("{target}/{s0}/{s1}"));
                    }
                }
            }
            _ => {
                if affected_set.contains(segs[0]) {
                    push_unique(segs.join("/"));
                }
            }
        }
    }
    out
}

/// Intersect `--only-failed` history IDs with an explicit user `--filter` specification.
pub(crate) fn intersect_only_failed_and_user_filters_slice(
    failed_ids: &[String],
    raw_filters: &[String],
) -> Vec<String> {
    let user_tokens = split_user_filter_slice(raw_filters);
    if user_tokens.is_empty() {
        return failed_ids
            .iter()
            .map(|id| normalize_test_identifier(id))
            .collect();
    }
    let mut out = Vec::new();
    for raw_id in failed_ids {
        let id = normalize_test_identifier(raw_id);
        let matched = user_tokens
            .iter()
            .any(|uf| filter_token_matches_id(uf, &id));
        if matched && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// Whether test `id` is selected by filter `token`: the same test, a test inside the `token`
/// scope (`Target`, `Target/Class`), a test whose id ends in `token`, or one with `token` as a
/// segment.
fn filter_token_matches_id(token: &str, id: &str) -> bool {
    id == token
        || id.starts_with(&format!("{token}/"))
        || id.ends_with(&format!("/{token}"))
        || id.split('/').any(|seg| seg == token)
}

/// How a `--filter` token relates to the test ids recorded by earlier runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FilterTokenResolution {
    /// The token names a recorded test or scope, or nothing is recorded: pass it on unchanged.
    AsGiven,
    /// A bare method name, an id without its target, or a truncated leaf name that matches
    /// exactly one recorded test.
    Unique(String),
    /// A class or suite named without its target (`CartTests`, `Suite/Nested`): the recorded
    /// scopes (`AppTests/CartTests`) that end in the token, one per target that has it.
    Scopes(Vec<String>),
    /// Recorded tests the token could mean (empty when it matches none). Passed on unchanged.
    Candidates(Vec<String>),
}

fn strip_call_parens(s: &str) -> &str {
    s.strip_suffix("()").unwrap_or(s)
}

/// Match `token` against `recorded` test ids. A token equal to whole segments in the middle of
/// an id (a class or suite without its target) selects that scope. Otherwise an id is a
/// candidate when, starting at one of its segment boundaries, it equals the token or continues
/// the token inside its last segment (so a class name never collapses onto one of its tests).
pub(crate) fn resolve_filter_token(token: &str, recorded: &[String]) -> FilterTokenResolution {
    let t = strip_call_parens(token.trim());
    if t.is_empty() || recorded.is_empty() {
        return FilterTokenResolution::AsGiven;
    }
    let scope_prefix = format!("{t}/");
    let mut scopes: Vec<String> = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    for id in recorded {
        let k = strip_call_parens(id.trim());
        if k == t && id.trim() != token.trim() {
            // `Suite/test` for the recorded `Suite/test()`: run it by the recorded spelling,
            // since xcodebuild needs the `()` of a Swift Testing function.
            return FilterTokenResolution::Unique(id.clone());
        }
        if k == t || k.starts_with(&scope_prefix) {
            return FilterTokenResolution::AsGiven;
        }
        for (i, _) in k.match_indices('/') {
            if k[i + 1..].starts_with(&scope_prefix) {
                let scope = k[..i + 1 + t.len()].to_string();
                if !scopes.contains(&scope) {
                    scopes.push(scope);
                }
            }
        }
        let mut tails = std::iter::once(k).chain(k.match_indices('/').map(|(i, _)| &k[i + 1..]));
        let hit = tails.any(|tail| {
            tail.strip_prefix(t)
                .is_some_and(|rest| rest.is_empty() || !rest.contains('/'))
        });
        if hit && !candidates.contains(id) {
            candidates.push(id.clone());
        }
    }
    if !scopes.is_empty() {
        FilterTokenResolution::Scopes(scopes)
    } else if candidates.len() == 1 {
        FilterTokenResolution::Unique(candidates.remove(0))
    } else {
        FilterTokenResolution::Candidates(candidates)
    }
}

/// Test ids recorded for `repo_id` by earlier runs, most recently seen first, leaving out ids
/// the last full run did not see (tests deleted since).
pub(crate) fn recorded_test_ids(cache_base: &Path, repo_id: &str) -> Vec<String> {
    let Ok(Some(history)) = load_test_run_history(cache_base, repo_id) else {
        return Vec::new();
    };
    history.current_test_ids()
}

/// Replace each filter token that matches exactly one recorded test with that test's id, and a
/// class or suite named without its target with its recorded scopes. Returns the filters to run
/// and one note per replacement.
pub(crate) fn resolve_user_filters(
    tokens: &[String],
    recorded: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(tokens.len());
    let mut notes = Vec::new();
    for tok in tokens {
        let resolved = match resolve_filter_token(tok, recorded) {
            FilterTokenResolution::Unique(id) => {
                notes.push(format!(
                    "--filter `{tok}` matches one recorded test; running `{id}`"
                ));
                vec![id]
            }
            FilterTokenResolution::Scopes(scopes) => {
                notes.push(format!(
                    "--filter `{tok}` names a recorded class or suite; running {}",
                    list_some_ids(&scopes)
                ));
                scopes
            }
            _ => vec![tok.clone()],
        };
        for r in resolved {
            if !out.contains(&r) {
                out.push(r);
            }
        }
    }
    (out, notes)
}

const MAX_LISTED_TEST_IDS: usize = 8;

fn list_some_ids(ids: &[String]) -> String {
    let shown = ids
        .iter()
        .take(MAX_LISTED_TEST_IDS)
        .map(|id| format!("`{id}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if ids.len() > MAX_LISTED_TEST_IDS {
        format!("{shown} (and {} more)", ids.len() - MAX_LISTED_TEST_IDS)
    } else {
        shown
    }
}

/// Error text for a test selection that ran zero tests, naming the selection and listing
/// recorded test ids the user may have meant.
pub(crate) fn zero_tests_selected_message(
    selection: &str,
    tokens: &[String],
    recorded: &[String],
) -> String {
    let mut msg = format!("{selection} matched 0 tests");
    let mut ambiguous: Vec<String> = Vec::new();
    for tok in tokens {
        if let FilterTokenResolution::Candidates(c) = resolve_filter_token(tok, recorded) {
            for id in c {
                if !ambiguous.contains(&id) {
                    ambiguous.push(id);
                }
            }
        }
    }
    if ambiguous.len() > 1 {
        msg.push_str(&format!(
            "; it could mean several recorded tests, pass one of: {}",
            list_some_ids(&ambiguous)
        ));
    } else if recorded.is_empty() {
        msg.push_str(
            "; no test ids are recorded for this project yet (run `xcloom test` once without a filter to record them)",
        );
    } else {
        msg.push_str(&format!(
            "; recorded test ids include: {}",
            list_some_ids(recorded)
        ));
    }
    msg
}

/// A diagnostic about the test run as a whole (no source location).
pub(crate) fn test_level_diagnostic(
    severity: &str,
    message: String,
) -> xcloom_core::diagnostics::CompilerDiagnostic {
    xcloom_core::diagnostics::CompilerDiagnostic {
        severity: severity.to_string(),
        file: None,
        line: None,
        column: None,
        message,
        snippet: None,
    }
}

/// xcodebuild's own error for an `-only-testing:` target that is not in the scheme or test plan.
fn runner_reported_unknown_test_target(rep: &StructuredTestReport) -> bool {
    rep.diagnostics
        .iter()
        .any(|d| d.severity == "error" && d.message.contains("a member of the specified test plan"))
}

/// Formatted `xcodebuild test` `-only-testing:` arguments plus any honest fallback diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XcodebuildFilterPlan {
    pub(crate) only_testing_args: Vec<String>,
    pub(crate) diagnostics: Vec<String>,
}

/// Format canonical filter IDs into valid `xcodebuild -only-testing:<Target>[/<Class>[/<method>]]`
/// arguments, handling Swift Testing `@Test` IDs cleanly without passing invalid bare names.
pub(crate) fn format_xcodebuild_filter_args(
    filters: &[String],
    swift_testing_ids: &BTreeSet<String>,
) -> XcodebuildFilterPlan {
    let mut only_testing_args: Vec<String> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let mut bare_swift_testing_fallback = false;

    for raw in filters {
        let norm = normalize_test_identifier(raw);
        if norm.is_empty() {
            continue;
        }
        let is_st = swift_testing_ids.contains(&norm) || looks_like_swift_testing_id(&norm);
        if is_st {
            let parts: Vec<&str> = norm
                .split('/')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.len() >= 2 {
                let prefix_clean = parts[..parts.len() - 1]
                    .iter()
                    .all(|p| !p.contains(char::is_whitespace) && !p.contains('"'));
                if is_swift_function_name(parts[parts.len() - 1]) && prefix_clean {
                    // Swift Testing ids keep their `()`: xcodebuild selects nothing without it.
                    let spec = parts.join("/");
                    if !only_testing_args.contains(&spec) {
                        only_testing_args.push(spec);
                    }
                } else {
                    // Display name with spaces/punctuation cannot be passed verbatim to
                    // `-only-testing:`; fall back to the enclosing target/suite scope cleanly.
                    let fallback_segs: Vec<&str> = parts[..parts.len() - 1]
                        .iter()
                        .copied()
                        .take_while(|p| !p.contains(char::is_whitespace) && !p.contains('"'))
                        .collect();
                    if !fallback_segs.is_empty() {
                        let scope = fallback_segs.join("/");
                        diagnostics.push(format!(
                            "Swift Testing display name '{norm}' cannot be passed directly to xcodebuild -only-testing; narrowing to '{scope}'"
                        ));
                        if !only_testing_args.contains(&scope) {
                            only_testing_args.push(scope);
                        }
                    } else {
                        bare_swift_testing_fallback = true;
                        diagnostics.push(format!(
                            "Swift Testing test '{norm}' has no target prefix for xcodebuild -only-testing; falling back to unfiltered scheme run"
                        ));
                    }
                }
            } else {
                bare_swift_testing_fallback = true;
                diagnostics.push(format!(
                    "Bare Swift Testing test '{norm}' lacks a test target prefix for xcodebuild -only-testing; falling back to unfiltered scheme run"
                ));
            }
        } else if !only_testing_args.contains(&norm) {
            only_testing_args.push(norm);
        }
    }

    if bare_swift_testing_fallback {
        // An unqualified Swift Testing retry must not silently omit itself because other filters
        // were present; fall back cleanly to running the scheme with the explicit diagnostic.
        only_testing_args.clear();
    }

    XcodebuildFilterPlan {
        only_testing_args,
        diagnostics,
    }
}

/// `name`, `name()` or `name(label:_:)`: a Swift function as test ids spell it.
fn is_swift_function_name(leaf: &str) -> bool {
    let is_ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_');
    match leaf.split_once('(') {
        None => is_ident(leaf),
        Some((name, rest)) => {
            is_ident(name)
                && rest.strip_suffix(')').is_some_and(|labels| {
                    labels.is_empty()
                        || labels
                            .strip_suffix(':')
                            .is_some_and(|l| l.split(':').all(is_ident))
                })
        }
    }
}

/// Record per-test failure entries across retry passes without letting a bare crash/retry pass
/// erase an earlier pass's `file:line` assertion diagnostic.
pub(crate) fn record_pass_failures(
    accumulated: &mut BTreeMap<String, TestFailureEntry>,
    failures: &[TestFailureEntry],
) {
    for entry in failures {
        let key = normalize_test_identifier(&entry.test_case);
        if key.is_empty() {
            continue;
        }
        let mut normalized_entry = entry.clone();
        normalized_entry.test_case = key.clone();
        match accumulated.get_mut(&key) {
            Some(existing) => {
                let prefer_new = (normalized_entry.file.is_some() && existing.file.is_none())
                    || (normalized_entry.file.is_some() == existing.file.is_some()
                        && !normalized_entry.message.trim().is_empty());
                if prefer_new {
                    *existing = normalized_entry;
                }
            }
            None => {
                accumulated.insert(key, normalized_entry);
            }
        }
    }
}

/// Reconcile accumulated per-test `TestFailureEntry` diagnostics with the final `FlakeRunReport`
/// so flakes that passed on retry are cleared while persistently failing tests retain earlier
/// `file:line` diagnostics even if the final retry attempt crashed before printing an assertion.
pub(crate) fn merge_retry_failures(
    accumulated: &BTreeMap<String, TestFailureEntry>,
    flake_report: &FlakeRunReport,
    latest_failures: &[TestFailureEntry],
) -> Vec<TestFailureEntry> {
    if flake_report.failed_tests.is_empty() {
        return if flake_report.overall_ok {
            Vec::new()
        } else {
            latest_failures.to_vec()
        };
    }

    let mut out = Vec::with_capacity(flake_report.failed_tests.len());
    for failed_id in &flake_report.failed_tests {
        let norm_failed = normalize_test_identifier(failed_id);
        let matched = accumulated
            .get(&norm_failed)
            .or_else(|| accumulated.get(failed_id))
            .or_else(|| {
                accumulated
                    .iter()
                    .find(|(k, _)| {
                        norm_failed.ends_with(&format!("/{k}"))
                            || k.ends_with(&format!("/{norm_failed}"))
                    })
                    .map(|(_, v)| v)
            });
        if let Some(entry) = matched {
            let mut preserved = entry.clone();
            preserved.test_case = failed_id.clone();
            out.push(preserved);
        } else {
            let fallback_msg = flake_report
                .outcomes
                .iter()
                .find(|o| o.test_id == *failed_id)
                .and_then(|o| o.last_failure_message.clone())
                .unwrap_or_else(|| format!("test '{failed_id}' failed"));
            out.push(TestFailureEntry {
                test_case: failed_id.clone(),
                file: None,
                line: None,
                message: fallback_msg,
                label: None,
            });
        }
    }
    out
}

/// What an earlier `--retry-flakes` pass reported that a later, passing retry must not erase.
/// A retry reruns only the tests that failed, so tests an earlier pass never reported stay
/// unreported, and an app crash in an earlier pass stays in the report.
#[derive(Default)]
pub(crate) struct EarlierPassProblems {
    incomplete: Option<xcloom_core::test_results::ReportCompleteness>,
    crashes: Vec<xcloom_sim::telemetry::SymbolicatedCrashSummary>,
}

impl EarlierPassProblems {
    /// Record a pass that is not the last one.
    pub(crate) fn record(&mut self, pass: &StructuredTestReport) {
        if self.incomplete.is_none() && pass.completeness.is_incomplete() {
            self.incomplete = Some(pass.completeness.clone());
        }
        self.crashes.extend(pass.crashes.iter().cloned());
    }

    /// Fold the recorded problems into the report built from the last pass.
    pub(crate) fn carry_into(self, last: &mut StructuredTestReport) {
        if let Some(earlier) = self.incomplete {
            for id in earlier.missing_tests {
                if !last.completeness.missing_tests.contains(&id) {
                    last.completeness.missing_tests.push(id);
                }
            }
            if last.completeness.expected.is_none() {
                last.completeness.expected = earlier.expected;
            }
            if !last.completeness.is_incomplete() {
                let reason = format!(
                    "an earlier pass was incomplete and retries rerun only failed tests: {}",
                    earlier.report_incomplete.unwrap_or_default()
                );
                last.diagnostics.insert(
                    0,
                    test_level_diagnostic(
                        "error",
                        format!(
                            "{}: {reason}",
                            crate::devux::test_reporting::TEST_REPORT_INCOMPLETE
                        ),
                    ),
                );
                last.completeness.report_incomplete = Some(reason);
                if last.completeness.artifacts.is_none() {
                    last.completeness.artifacts = earlier.artifacts;
                }
            }
        }
        let mut crashes = self.crashes;
        crashes.append(&mut last.crashes);
        last.crashes = crashes;
    }
}

/// Convert a filter identifier list into a SwiftPM `swift test --filter` regex pattern.
pub(crate) fn format_swiftpm_filter_arg(filters: &[String]) -> Option<String> {
    let clean: Vec<String> = filters
        .iter()
        .map(|s| s.trim().trim_end_matches("()"))
        .filter(|s| !s.is_empty())
        .map(|s| {
            // Escape regex metacharacters except `/` -> `.` which matches `Target.Suite/test`.
            let mut out = String::with_capacity(s.len() + 8);
            for ch in s.chars() {
                match ch {
                    '/' => out.push('.'),
                    '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
                    | '\\' => {
                        out.push('\\');
                        out.push(ch);
                    }
                    _ => out.push(ch),
                }
            }
            out
        })
        .collect();
    if clean.is_empty() {
        None
    } else if clean.len() == 1 {
        Some(clean[0].clone())
    } else {
        Some(format!("({})", clean.join("|")))
    }
}

/// Outcome of `execute_test_with_extras` supporting dry-run plans, affected target filtering,
/// `--only-failed` history loading, honest `--retry-flakes`, and history persistence.
pub(crate) async fn execute_test_with_extras(args: &TestArgs) -> Result<StructuredTestReport> {
    validate_retry_flakes(args.retry_flakes)?;

    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        crate::project_detect::resolve_repo_dir(&args.repo)?,
    );
    crate::project_detect::require_local_project(
        &repo_real,
        XCLoomRepoConfig::load_optional(&repo_real)
            .ok()
            .flatten()
            .as_ref(),
        "test",
    )?;
    let repo_id = repo_id_for_dir(&repo_real);
    let cache_base = resolve_test_cache_base();

    let affected_report = if let Some(ref raw_range) = args.affected {
        Some(compute_affected_for_args(&repo_real, args, raw_range)?)
    } else {
        None
    };

    let only_failed_ids = if args.only_failed {
        let ids = select_only_failed_from_store(&cache_base, &repo_id)
            .map_err(|e| CliError::err("no_prior_failures", format!("{e:#}")))?;
        Some(ids)
    } else {
        None
    };

    // Determine initial target/test filters from `--only-failed`, `--affected`, `--filter`, and
    // `--only-testing`. When both `--affected` and `--filter`/`--only-testing` (or `--only-failed`
    // and user filters) are provided, intersect them instead of silently dropping user filters.
    let user_filter_raws = combined_user_filter_raws(args);
    let strict_only_testing_set: BTreeSet<String> = split_user_filter_slice(&args.only_testing)
        .into_iter()
        .collect();
    let user_has_filters = has_user_filters(&user_filter_raws);
    let mut initial_filters: Vec<String> = Vec::new();
    let mut affected_filter_disjoint = false;
    let affected_is_selected = affected_report
        .as_ref()
        .is_some_and(|sel| sel.report.mode == AffectedTestsMode::Selected);
    if let Some(ref failed_ids) = only_failed_ids {
        let intersected =
            intersect_only_failed_and_user_filters_slice(failed_ids, &user_filter_raws);
        if intersected.is_empty() && user_has_filters {
            return Err(CliError::err(
                "no_prior_failures",
                format!(
                    "none of the prior failed tests ({}) matched `--filter {}`",
                    failed_ids.join(", "),
                    format_user_filter_display(&user_filter_raws)
                ),
            ));
        }
        initial_filters.extend(intersected);
    } else if let Some(ref sel) = affected_report {
        let aff = &sel.report;
        if aff.mode == AffectedTestsMode::Selected {
            let intersected = intersect_affected_and_user_filters_slice(
                &aff.affected_targets,
                &aff.all_test_targets,
                &user_filter_raws,
            );
            if intersected.is_empty() {
                affected_filter_disjoint = true;
            }
            initial_filters.extend(intersected);
        } else if user_has_filters {
            initial_filters.extend(split_user_filter_slice(&user_filter_raws));
        }
    } else if user_has_filters {
        initial_filters.extend(split_user_filter_slice(&user_filter_raws));
    }

    // Plain `--filter` tokens that match exactly one recorded test (a bare method name, an id
    // without its target, a truncated name) run that test.
    let recorded_ids = recorded_test_ids(&cache_base, &repo_id);
    let mut filter_notes: Vec<String> = Vec::new();
    let plain_user_filter = only_failed_ids.is_none()
        && user_has_filters
        && affected_report
            .as_ref()
            .is_none_or(|sel| sel.report.mode != AffectedTestsMode::Selected);
    if plain_user_filter {
        let (resolved, notes) = resolve_user_filters(&initial_filters, &recorded_ids);
        initial_filters = resolved;
        filter_notes = notes;
        if !args.json {
            for note in &filter_notes {
                eprintln!("xcloom test: note: {note}");
            }
        }
    }

    // Dry-run mode: run real read-only preflight and print the engine/platform/target/filter plan
    // without building or executing tests.
    if args.dry_run {
        let vcfg = XCLoomRepoConfig::with_workspace_root_override(
            XCLoomRepoConfig::load_optional_with_policy(&repo_real, args.untrusted_pr)
                .ok()
                .flatten(),
            args.workspace_root.as_deref(),
        )?;
        let initial_filter_specs: Vec<xcloom_direct::DirectTestFilterSpec> = initial_filters
            .iter()
            .map(|raw| {
                let norm = normalize_test_identifier(raw);
                let strict = strict_only_testing_set.contains(&norm)
                    || (affected_is_selected && only_failed_ids.is_none());
                xcloom_direct::DirectTestFilterSpec {
                    raw: norm,
                    strict_target_prefix: strict,
                }
            })
            .collect();
        return test_dry_run::plan_local_test_dry_run(
            args,
            &repo_real,
            vcfg.as_ref(),
            initial_filters,
            &initial_filter_specs,
            affected_report,
        );
    }

    // Selective affected mode with 0 affected targets in the scheme (or disjoint `--affected` +
    // `--filter`): skip running tests honestly.
    if only_failed_ids.is_none()
        && let Some(ref sel) = affected_report
    {
        let aff = &sel.report;
        if aff.mode == AffectedTestsMode::Selected
            && (aff.affected_targets.is_empty() || affected_filter_disjoint)
        {
            let diagnostics = sel
                .warnings()
                .into_iter()
                .map(|w| test_level_diagnostic("warning", w))
                .collect();
            return Ok(StructuredTestReport {
                ok: true,
                runner: "affected-skip".to_string(),
                engine: Some("affected".to_string()),
                engine_fallback_reason: None,
                host_launch: None,
                passed: 0,
                failed: 0,
                skipped: 0,
                flaky: 0,
                executed: 0,
                duration_secs: 0.0,
                duration_seconds: 0.0,
                build_seconds: None,
                run_seconds: None,
                cas_hits: None,
                cas_misses: None,
                remote_cas_pulled: None,
                remote_cas_pull_ms: None,
                remote_cas_pushed: None,
                remote_cas_push_ms: None,
                slim_plan: None,
                simulator: None,
                dry_run: false,
                platform: None,
                project: None,
                package: None,
                would_run: Vec::new(),
                selected_filters: Vec::new(),
                affected_tests: affected_report,
                flake_report: None,
                slim_suspect: None,
                failures: Vec::new(),
                diagnostics,
                crashes: Vec::new(),
                pass_result: None,
                swift_testing_ids: BTreeSet::new(),
                cloud_upload: None,
                completeness: Default::default(),
            });
        }
    }

    let retry_opts = FlakeRetryOptions {
        max_retries: args.retry_flakes,
        initial_tests: initial_filters.clone(),
    };

    let mut latest_raw_report: Option<StructuredTestReport> = None;
    let mut earlier_problems = EarlierPassProblems::default();
    let mut accumulated_failures: BTreeMap<String, TestFailureEntry> = BTreeMap::new();
    let mut known_swift_testing_ids: BTreeSet<String> = BTreeSet::new();
    let mut attempt_idx: u32 = 0;

    let mut run_one_pass = |pass_filters: &[String]| -> Result<TestPassResult> {
        attempt_idx += 1;
        let mut pass_args = args.clone();
        pass_args.extra_filters = pass_filters.to_vec();
        pass_args.extra_filter_specs = pass_filters
            .iter()
            .map(|raw| {
                let norm = normalize_test_identifier(raw);
                let strict = attempt_idx == 1
                    && (strict_only_testing_set.contains(&norm)
                        || (affected_is_selected && only_failed_ids.is_none()));
                xcloom_direct::DirectTestFilterSpec {
                    raw: norm,
                    strict_target_prefix: strict,
                }
            })
            .collect();
        pass_args.swift_testing_filter_ids = known_swift_testing_ids.clone();
        if !pass_filters.is_empty() {
            pass_args.filter = pass_filters.to_vec();
            pass_args.only_testing.clear();
        }
        let pass_rep = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(crate::devux::execute_test_suite_single_pass(&pass_args))
        })?;
        record_pass_failures(&mut accumulated_failures, &pass_rep.failures);
        known_swift_testing_ids.extend(pass_rep.swift_testing_ids.iter().cloned());
        let pass_result = pass_rep.pass_result.clone().unwrap_or_else(|| {
            let mut failed_ids = Vec::new();
            let mut fail_msgs = BTreeMap::new();
            for f in &pass_rep.failures {
                let id = normalize_test_identifier(&f.test_case);
                if !failed_ids.contains(&id) {
                    failed_ids.push(id.clone());
                }
                fail_msgs.insert(id, f.message.clone());
            }
            TestPassResult {
                ok: pass_rep.ok,
                passed_tests: Vec::new(),
                failed_tests: failed_ids,
                skipped_tests: Vec::new(),
                durations_ms: BTreeMap::new(),
                failure_messages: fail_msgs,
                duration_ms: pass_rep.duration_secs * 1000.0,
            }
        });
        if let Some(previous) = latest_raw_report.replace(pass_rep) {
            earlier_problems.record(&previous);
        }
        Ok(pass_result)
    };

    let mut flake_report = run_with_flake_retries(&retry_opts, &mut run_one_pass)?;

    let mut final_rep = latest_raw_report.unwrap_or_else(|| StructuredTestReport {
        ok: flake_report.overall_ok,
        runner: "unknown".to_string(),
        engine: None,
        engine_fallback_reason: None,
        host_launch: None,
        passed: flake_report.passed_count,
        failed: flake_report.failed_count,
        skipped: flake_report.skipped_count,
        flaky: flake_report.flaky_count,
        executed: flake_report.passed_count
            + flake_report.flaky_count
            + flake_report.failed_count
            + flake_report.skipped_count,
        duration_secs: flake_report.total_duration_ms / 1000.0,
        duration_seconds: flake_report.total_duration_ms / 1000.0,
        build_seconds: None,
        run_seconds: None,
        cas_hits: None,
        cas_misses: None,
        remote_cas_pulled: None,
        remote_cas_pull_ms: None,
        remote_cas_pushed: None,
        remote_cas_push_ms: None,
        slim_plan: None,
        simulator: None,
        dry_run: false,
        platform: None,
        project: None,
        package: None,
        would_run: Vec::new(),
        selected_filters: initial_filters.clone(),
        affected_tests: None,
        flake_report: None,
        slim_suspect: None,
        failures: Vec::new(),
        diagnostics: Vec::new(),
        crashes: Vec::new(),
        pass_result: None,
        swift_testing_ids: BTreeSet::new(),
        cloud_upload: None,
        completeness: Default::default(),
    });

    earlier_problems.carry_into(&mut final_rep);
    final_rep.ok = flake_report.overall_ok
        && final_rep.crashes.is_empty()
        && final_rep.simulator_ok(args.shutdown_after)
        && !final_rep.completeness.is_incomplete();
    final_rep.flaky = flake_report.flaky_count;
    if attempt_idx > 1 {
        final_rep.passed = flake_report.passed_count;
        final_rep.failed = flake_report.failed_count;
        final_rep.skipped = flake_report.skipped_count;
        final_rep.executed = flake_report.passed_count
            + flake_report.flaky_count
            + flake_report.failed_count
            + flake_report.skipped_count;
        final_rep.duration_secs = flake_report.total_duration_ms / 1000.0;
        final_rep.duration_seconds = final_rep.duration_secs;
        final_rep.failures =
            merge_retry_failures(&accumulated_failures, &flake_report, &final_rep.failures);
    }

    // An explicit selection (`--filter`, `--only-failed`) that ran no test fails the run with
    // the same message for every engine, unless the run failed for another reason (a build
    // error) first. Such a run is not recorded, so it cannot erase the last real run's results.
    let explicit_selection = user_has_filters || only_failed_ids.is_some();
    let ran_nothing = flake_report.passed_count
        + flake_report.flaky_count
        + flake_report.failed_count
        + flake_report.skipped_count
        == 0;
    let selection_matched_nothing = explicit_selection
        && ran_nothing
        && (final_rep.ok || runner_reported_unknown_test_target(&final_rep));
    if selection_matched_nothing {
        let selection = if !user_has_filters {
            format!("`--only-failed` ({})", initial_filters.join(", "))
        } else {
            format!(
                "`--filter {}`",
                format_user_filter_display(&user_filter_raws)
            )
        };
        let msg = zero_tests_selected_message(&selection, &initial_filters, &recorded_ids);
        final_rep.ok = false;
        flake_report.overall_ok = false;
        flake_report.clean_pass = false;
        flake_report.unattributed_failure_reason = Some(msg.clone());
        final_rep
            .diagnostics
            .insert(0, test_level_diagnostic("error", msg));
    } else if let Err(err) = record_flake_run_into_history(
        &cache_base,
        &repo_id,
        &flake_report,
        None,
        initial_filters.is_empty() && args.extra_filters.is_empty(),
    ) && !args.json
    {
        eprintln!("xcloom test: warning: failed to persist test history: {err:#}");
    }
    for note in filter_notes {
        final_rep
            .diagnostics
            .push(test_level_diagnostic("warning", note));
    }

    if let Some(ref sel) = affected_report {
        for w in sel.warnings() {
            final_rep
                .diagnostics
                .push(test_level_diagnostic("warning", w));
        }
    }
    final_rep.selected_filters = initial_filters;
    final_rep.affected_tests = affected_report;

    let rerun_failed_stock =
        args.rerun_failed_stock || xcloom_sim::rerun_failed_stock_env_enabled();
    let ran_in_slim_mode = report_ran_in_slim_mode(&final_rep);
    let pass1_sim = final_rep.simulator.clone();
    let mut stock_sim_identity: Option<String> = None;
    if let Some(mut suspect) = xcloom_sim::run_with_slim_suspect_stock_rerun(
        rerun_failed_stock,
        ran_in_slim_mode,
        &flake_report.failed_tests,
        |failed_ids| {
            let stock_args = build_stock_rerun_args(
                args,
                pass1_sim.as_ref(),
                failed_ids,
                &known_swift_testing_ids,
            );
            let stock_rep = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(crate::devux::execute_test_suite_single_pass(&stock_args))
            })?;
            stock_sim_identity = stock_rep.simulator.as_ref().map(format_simulator_identity);
            let (passed, failed) = if let Some(ref pr) = stock_rep.pass_result {
                (pr.passed_tests.clone(), pr.failed_tests.clone())
            } else {
                let failed: Vec<String> = stock_rep
                    .failures
                    .iter()
                    .map(|f| normalize_test_identifier(&f.test_case))
                    .collect();
                (Vec::new(), failed)
            };
            Ok((passed, failed, stock_rep.ok))
        },
    ) {
        suspect.stock_simulator = stock_sim_identity;
        apply_slim_suspect_report(&mut final_rep, suspect);
    }

    final_rep.flake_report = Some(flake_report);
    if args.upload && !args.dry_run {
        let uploaded = crate::cloud_cli::upload_build_test_summary(
            args.url.as_deref(),
            args.build_id.as_deref(),
            &final_rep,
        )
        .await?;
        final_rep.cloud_upload = Some(uploaded);
    }
    Ok(final_rep)
}

/// Returns `true` only when the completed simulator test pass actually ran with daemons disabled
/// (rather than `--stock`, `XCLOOM_SIM_NO_SLIM=1`, a truncated all-categories plan, or a host
/// `sim-boot --stock` escalation).
fn report_ran_in_slim_mode(rep: &StructuredTestReport) -> bool {
    if rep.simulator.is_none() {
        return false;
    }
    if let Some(ref plan) = rep.slim_plan {
        return plan.disabled_daemon_count > 0;
    }
    rep.simulator.as_ref().is_some_and(|s| s.slim)
}

fn format_simulator_identity(sim: &crate::devux::TestSimulatorReport) -> String {
    let name = sim
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let runtime = sim
        .runtime
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (name, runtime) {
        (Some(n), Some(rt)) => format!("{n} ({rt}, {})", sim.udid),
        (Some(n), None) => format!("{n} ({})", sim.udid),
        (None, Some(rt)) => format!("{} ({rt})", sim.udid),
        (None, None) => sim.udid.clone(),
    }
}

fn family_query_for_device_name(name: &str) -> String {
    let low = name.trim().to_ascii_lowercase();
    if low.contains("duo") {
        "iphone-duo".to_string()
    } else if low.contains("ipad") {
        "ipad".to_string()
    } else if low.contains("iphone se") {
        "iphone-se".to_string()
    } else if low.contains("iphone") && low.contains("pro") {
        "iphone-pro".to_string()
    } else if low.contains("iphone") {
        "iphone".to_string()
    } else {
        name.trim().to_string()
    }
}

/// Build the pass-2 stock rerun `TestArgs`: clears any caller-supplied slim `--udid` /
/// `--lease-token`, skips pre-existing warm caller leases, preserves the pass-1 simulator's
/// device model/family and OS runtime, and forces `stock = true`, `keep_sim = false`, and
/// `shutdown_after = true` so pass 2 leases a clean Shutdown simulator, runs stock, and shuts it
/// down without colliding with or shutting down any simulator the caller already held.
fn build_stock_rerun_args(
    args: &TestArgs,
    pass1_sim: Option<&crate::devux::TestSimulatorReport>,
    failed_ids: &[String],
    known_swift_testing_ids: &BTreeSet<String>,
) -> TestArgs {
    let mut stock_args = args.clone();
    stock_args.stock = true;
    stock_args.rerun_failed_stock = false;
    stock_args.retry_flakes = 0;
    stock_args.udid.clear();
    stock_args.lease_token = None;
    stock_args.keep_sim = false;
    stock_args.shutdown_after = true;
    stock_args.skip_warm_caller_lease = true;
    if let Some(sim) = pass1_sim {
        if stock_args
            .device_type
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && let Some(name) = sim
                .device_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            // When pass 1 shut down its simulator, match its exact model; when pass 1 left its
            // simulator booted (--keep-sim or caller-owned --udid), match the same device family
            // so pass 2 does not collide with the still-booted slim instance or drift to another
            // device family (e.g. iPad/Duo -> iPhone).
            stock_args.device_type = Some(if sim.shut_down {
                name.to_string()
            } else {
                family_query_for_device_name(name)
            });
        }
        if stock_args
            .runtime
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && let Some(rt) = sim
                .runtime
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            stock_args.runtime = Some(rt.to_string());
        }
    }
    stock_args.extra_filters = failed_ids.to_vec();
    stock_args.extra_filter_specs = failed_ids
        .iter()
        .map(|raw| xcloom_direct::DirectTestFilterSpec::filter(normalize_test_identifier(raw)))
        .collect();
    stock_args.swift_testing_filter_ids = known_swift_testing_ids.clone();
    stock_args.filter = failed_ids.to_vec();
    stock_args.only_testing.clear();
    stock_args
}

/// Render human-readable output for `xcloom test` including affected impact, dry-run plans,
/// and honest `PASS (FLAKY)` flake summaries.
pub(crate) fn render_test_human_report(args: &TestArgs, rep: &StructuredTestReport) -> String {
    let mut out = String::new();

    if let Some(ref sel) = rep.affected_tests {
        out.push_str(&render_affected_tests_human(&sel.report));
        out.push('\n');
        out.push_str(&sel.render_human());
    }

    if rep.dry_run {
        out.push_str(&test_dry_run::render_test_dry_run_human(args, rep));
        return out;
    }

    if rep.runner == "affected-skip" {
        match rep.affected_tests.as_ref() {
            Some(sel) if sel.nothing_runnable() => out.push_str(&format!(
                "xcloom test [NOT RUN] (affected): no affected test target is in scheme '{}'; run the targets listed above as shown\n",
                sel.scheme.as_deref().unwrap_or("?")
            )),
            _ => out.push_str(
                "xcloom test [PASS] (affected): 0 affected test targets; nothing to run\n",
            ),
        }
        return out;
    }

    if let Some(ref fr) = rep.flake_report
        && (args.retry_flakes > 0 || fr.flaky_count > 0)
    {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&render_flake_summary_human(fr));
        if let Some(ref sp) = rep.slim_plan {
            out.push_str(&format!("  slim_plan: {}\n", sp.format_inline()));
        }
        if let Some(ref ss) = rep.slim_suspect {
            out.push_str(&xcloom_sim::render_slim_suspect_summary_human(ss));
        }
        push_run_error_diagnostics(&mut out, rep);
        return out;
    }

    let tag = if rep.ok { "PASS" } else { "FAIL" };
    let expected = match rep.completeness.expected {
        Some(n) => format!(" of {n} expected"),
        None => String::new(),
    };
    out.push_str(&format!(
        "xcloom test [{tag}] ({}): {} passed, {} failed, {} skipped{expected} in {:.2}s\n",
        rep.runner, rep.passed, rep.failed, rep.skipped, rep.duration_secs
    ));
    if let Some(ref reason) = rep.completeness.report_incomplete {
        out.push_str(&format!("  [INCOMPLETE] {reason}\n"));
    }
    if let Some(ref sp) = rep.slim_plan {
        out.push_str(&format!("  slim_plan: {}\n", sp.format_inline()));
    }
    if let Some(ref ss) = rep.slim_suspect {
        out.push_str(&xcloom_sim::render_slim_suspect_summary_human(ss));
    }
    for f in &rep.failures {
        let loc = match (&f.file, f.line) {
            (Some(fp), Some(ln)) => format!(" ({fp}:{ln})"),
            _ => String::new(),
        };
        let label = match f.label.as_deref() {
            Some(l) if !l.trim().is_empty() => format!(" [{l}]"),
            _ => String::new(),
        };
        out.push_str(&format!(
            "  [FAIL]{label} {}{loc}: {}\n",
            f.test_case, f.message
        ));
    }
    push_run_error_diagnostics(&mut out, rep);
    out
}

/// Apply a slim-vs-stock rerun report onto `rep`, tagging failures that passed on stock with
/// `label = Some("slim_suspect")` without rewriting `rep.ok`.
pub(crate) fn apply_slim_suspect_report(
    rep: &mut StructuredTestReport,
    suspect: xcloom_sim::SlimSuspectReport,
) {
    for failure in &mut rep.failures {
        if suspect.is_slim_suspect(&failure.test_case) {
            failure.label = Some(xcloom_sim::SLIM_SUSPECT_LABEL.to_string());
        }
    }
    rep.slim_suspect = Some(suspect);
}

/// For a failed run without per-test failures (a build error, a runner that never started, a
/// selection that ran no test), print the error diagnostics the way `xcloom build` does.
fn push_run_error_diagnostics(out: &mut String, rep: &StructuredTestReport) {
    if rep.ok || !rep.failures.is_empty() {
        return;
    }
    let human = xcloom_core::diagnostics::format_diagnostics_human(&rep.diagnostics, 10);
    if !human.is_empty() {
        out.push_str(&human);
        out.push('\n');
    }
}

/// Build `TestArgs` from MCP `xcloom_test` JSON arguments with strict type checks.
pub(crate) fn test_args_from_mcp(args_obj: &Value) -> Result<TestArgs> {
    let repo = match args_obj.get("repo_dir") {
        None | Some(Value::Null) => PathBuf::from("."),
        Some(Value::String(s)) if !s.trim().is_empty() => PathBuf::from(s.trim()),
        Some(Value::String(_)) => PathBuf::from("."),
        Some(_) => bail!("xcloom_test: argument `repo_dir` must be a string"),
    };
    let scheme = match args_obj.get("scheme") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(_) => bail!("xcloom_test: argument `scheme` must be a string"),
    };
    let filter = match args_obj.get("filter") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("xcloom_test: argument `filter` array elements must be strings");
                };
                let t = s.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
            out
        }
        Some(_) => bail!("xcloom_test: argument `filter` must be a string or array of strings"),
    };
    let only_testing = match args_obj.get("only_testing") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("xcloom_test: argument `only_testing` array elements must be strings");
                };
                let t = s.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
            out
        }
        Some(_) => bail!("xcloom_test: argument `only_testing` must be an array of strings"),
    };
    let affected = match args_obj.get("affected") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) => Some("HEAD~1..HEAD".to_string()),
        Some(Value::String(s)) => {
            let t = s.trim();
            Some(if t.is_empty() {
                "HEAD~1..HEAD".to_string()
            } else {
                t.to_string()
            })
        }
        Some(_) => {
            bail!("xcloom_test: argument `affected` must be a boolean or git range string")
        }
    };
    let only_failed = match args_obj.get("only_failed") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("xcloom_test: argument `only_failed` must be a boolean"),
    };
    let retry_flakes = match args_obj.get("retry_flakes") {
        None | Some(Value::Null) => 0u32,
        Some(Value::Number(n)) => {
            let parsed = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_test: argument `retry_flakes` must be a non-negative integer"
                    )
                })?;
            validate_retry_flakes(parsed).map_err(|e| anyhow::anyhow!("xcloom_test: {e}"))?
        }
        Some(_) => bail!("xcloom_test: argument `retry_flakes` must be a non-negative integer"),
    };
    let dry_run = match args_obj.get("dry_run") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("xcloom_test: argument `dry_run` must be a boolean"),
    };
    let engine = match args_obj.get("engine") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::String(_)) => None,
        Some(_) => bail!("xcloom_test: argument `engine` must be a string"),
    };
    let platform = match args_obj.get("platform") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(_) => bail!("xcloom_test: argument `platform` must be a string"),
    };
    let workspace_root = match args_obj.get("workspace_root") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(PathBuf::from(s.trim())),
        Some(Value::String(_)) => None,
        Some(_) => bail!("xcloom_test: argument `workspace_root` must be a string"),
    };
    let udid = match args_obj.get("udid") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(_) => bail!("xcloom_test: argument `udid` must be a string"),
    };
    let shutdown_after = match args_obj.get("shutdown_after") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("xcloom_test: argument `shutdown_after` must be a boolean"),
    };
    let keep_sim = match args_obj.get("keep_sim") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("xcloom_test: argument `keep_sim` must be a boolean"),
    };
    if shutdown_after && keep_sim {
        bail!("xcloom_test: `shutdown_after` and `keep_sim` cannot both be true");
    }
    let stock = match args_obj.get("stock") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("xcloom_test: argument `stock` must be a boolean"),
    };
    let no_cache = match args_obj.get("no_cache") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("xcloom_test: argument `no_cache` must be a boolean"),
    };
    use crate::mcp_args::{parse_flag, parse_opt_path, parse_opt_str};
    const TOOL: &str = "xcloom_test";

    Ok(TestArgs {
        local: parse_flag(args_obj, TOOL, "local")?,
        cloned_source_packages_dir: parse_opt_path(args_obj, TOOL, "cloned_source_packages_dir")?,
        developer_dir: parse_opt_path(args_obj, TOOL, "developer_dir")?,
        cache_dir: parse_opt_path(args_obj, TOOL, "cache_dir")?,
        work_dir: parse_opt_path(args_obj, TOOL, "work_dir")?,
        remote_cas: parse_opt_str(args_obj, TOOL, "remote_cas")?,
        remote_cas_read_only: parse_flag(args_obj, TOOL, "remote_cas_read_only")?,
        untrusted_pr: parse_flag(args_obj, TOOL, "untrusted_pr")?,
        repo,
        scheme,
        configuration: parse_opt_str(args_obj, TOOL, "configuration")?.unwrap_or_default(),
        filter,
        only_testing,
        engine,
        platform,
        workspace_root,
        udid,
        device_type: parse_opt_str(args_obj, TOOL, "device_type")?,
        runtime: parse_opt_str(args_obj, TOOL, "runtime")?,
        min_os: parse_opt_str(args_obj, TOOL, "min_os")?,
        lease_token: parse_opt_str(args_obj, TOOL, "lease_token")?,
        shutdown_after,
        keep_sim,
        stock,
        rerun_failed_stock: parse_flag(args_obj, TOOL, "rerun_failed_stock")?,
        no_cache,
        affected,
        only_failed,
        retry_flakes,
        dry_run,
        upload: parse_flag(args_obj, TOOL, "upload")?,
        build_id: parse_opt_str(args_obj, TOOL, "build_id")?,
        url: parse_opt_str(args_obj, TOOL, "url")?,
        json: true,
        ..Default::default()
    })
}

/// JSON helper exposing `FlakeRunReport` status banner (`PASS`, `PASS (FLAKY)`, `FAIL`).
#[cfg(test)]
pub(crate) fn flake_status_banner(
    report: &xcloom_worker::test_flakes::FlakeRunReport,
) -> &'static str {
    if !report.overall_ok {
        "FAIL"
    } else if !report.clean_pass {
        "PASS (FLAKY)"
    } else {
        "PASS"
    }
}

#[cfg(test)]
mod filter_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use xcloom_worker::test_flakes::run_with_flake_retries_and_persist;

    #[test]
    fn parse_test_pass_result_extracts_xctest_and_swift_testing_cases() {
        let log = r#"
Test Suite 'All tests' started at 2026-11-22 10:00:00.000
Test Case '-[AuthTests testLogin]' passed (0.014 seconds).
Test Case '-[AuthTests testRefresh]' failed (0.042 seconds).
/repo/Tests/AuthTests.swift:42: error: -[AuthTests testRefresh] : XCTAssertEqual failed: ("200") is not equal to ("401")
Test Case '-[AuthTests testBiometric]' skipped (0.001 seconds).
✔ Test "tokenParsing" passed after 0.003 seconds.
✘ Test "rateLimit" recorded an issue at RateTests.swift:19:5: expected true
"#;
        let parsed = parse_test_pass_result(false, log, 0.25);
        assert!(!parsed.ok);
        assert_eq!(
            parsed.passed_tests,
            vec!["AuthTests/testLogin", "tokenParsing"]
        );
        assert_eq!(
            parsed.failed_tests,
            vec!["AuthTests/testRefresh", "rateLimit"]
        );
        assert_eq!(parsed.skipped_tests, vec!["AuthTests/testBiometric"]);
        assert!(parsed
            .failure_messages
            .get("AuthTests/testRefresh")
            .unwrap()
            .contains("XCTAssertEqual"));
        assert!((parsed.durations_ms["AuthTests/testLogin"] - 14.0).abs() < 0.01);
    }

    #[test]
    fn format_swiftpm_filter_arg_handles_single_and_multiple_ids() {
        assert_eq!(format_swiftpm_filter_arg(&[]), None);
        assert_eq!(
            format_swiftpm_filter_arg(&["AuthTests/testLogin".to_string()]),
            Some("AuthTests.testLogin".to_string())
        );
        assert_eq!(
            format_swiftpm_filter_arg(&[
                "AuthTests/testA".to_string(),
                "CartTests/testB".to_string()
            ]),
            Some("(AuthTests.testA|CartTests.testB)".to_string())
        );
    }

    #[test]
    fn flake_retries_and_only_failed_render_honest_pass_flaky_and_error_when_empty() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path();
        let repo_id = "demo_repo";

        // No history -> clean error for `--only-failed`.
        let err = select_only_failed_from_store(cache, repo_id)
            .expect_err("must error when no prior history exists");
        assert!(format!("{err:#}").contains("no test history found"));

        // Run with 1 retry where testFlaky fails on pass 1 and passes on pass 2.
        let mut attempt = 0u32;
        let (rep, _hist) = run_with_flake_retries_and_persist(
            cache,
            repo_id,
            &FlakeRetryOptions {
                max_retries: 1,
                initial_tests: Vec::new(),
            },
            |_filter| {
                attempt += 1;
                if attempt == 1 {
                    Ok(TestPassResult {
                        ok: false,
                        passed_tests: vec!["Suite/testStable".into()],
                        failed_tests: vec!["Suite/testFlaky".into()],
                        duration_ms: 45.0,
                        ..Default::default()
                    })
                } else {
                    Ok(TestPassResult {
                        ok: true,
                        passed_tests: vec!["Suite/testFlaky".into()],
                        duration_ms: 20.0,
                        ..Default::default()
                    })
                }
            },
        )
        .unwrap();

        assert_eq!(flake_status_banner(&rep), "PASS (FLAKY)");
        let human = render_flake_summary_human(&rep);
        assert!(human.contains("status: PASS (FLAKY)"), "{human}");
        assert!(human.contains("Suite/testFlaky"), "{human}");
    }

    #[test]
    fn test_args_from_mcp_maps_workspace_root() {
        let a = test_args_from_mcp(&json!({"workspace_root": " /mono "})).unwrap();
        assert_eq!(a.workspace_root, Some(PathBuf::from("/mono")));
        assert!(test_args_from_mcp(&json!({}))
            .unwrap()
            .workspace_root
            .is_none());
        assert!(test_args_from_mcp(&json!({"workspace_root": 3})).is_err());
    }

    #[test]
    fn test_args_from_mcp_validates_types_strictly() {
        let ok = test_args_from_mcp(&json!({
            "repo_dir": "/tmp/app",
            "affected": "main..HEAD",
            "only_failed": false,
            "retry_flakes": 2,
            "dry_run": true
        }))
        .unwrap();
        assert_eq!(ok.affected.as_deref(), Some("main..HEAD"));
        assert_eq!(ok.retry_flakes, 2);
        assert!(ok.dry_run);

        let ok_bool = test_args_from_mcp(&json!({ "affected": true })).unwrap();
        assert_eq!(ok_bool.affected.as_deref(), Some("HEAD~1..HEAD"));

        assert!(test_args_from_mcp(&json!({ "retry_flakes": "2" })).is_err());
        assert!(test_args_from_mcp(&json!({ "retry_flakes": 11 })).is_err());

        let sim = test_args_from_mcp(&json!({
            "udid": " 7B7B7B7B-1111-4222-8333-944455556666 ",
            "shutdown_after": true
        }))
        .unwrap();
        assert_eq!(sim.udid, "7B7B7B7B-1111-4222-8333-944455556666");
        assert!(sim.shutdown_after);
        assert!(!test_args_from_mcp(&json!({})).unwrap().shutdown_after);
        assert!(test_args_from_mcp(&json!({ "shutdown_after": "yes" })).is_err());
        assert!(test_args_from_mcp(&json!({ "udid": 7 })).is_err());
        assert_eq!(
            test_args_from_mcp(&json!({ "retry_flakes": 10 }))
                .unwrap()
                .retry_flakes,
            10
        );
        assert!(test_args_from_mcp(&json!({ "only_failed": "yes" })).is_err());
        assert!(test_args_from_mcp(&json!({ "dry_run": 1 })).is_err());
    }

    #[test]
    fn canonical_ids_cover_objc_swift_xctest_and_swift_testing_suites() {
        let log = r#"
Test Suite 'All tests' started at 2026-11-22 10:00:00.000
Test Suite 'LegacyObjCTests.xctest' started at 2026-11-22 10:00:00.001
Test Case '-[AuthObjCTests testRefresh]' failed (0.012 seconds).
/repo/Tests/AuthObjCTests.m:31: error: -[AuthObjCTests testRefresh] : XCTAssertTrue failed
Test Suite 'LegacyObjCTests.xctest' failed at 2026-11-22 10:00:00.020
Test Suite 'AppSwiftTests.xctest' started at 2026-11-22 10:00:00.025
Test Case '-[AppSwiftTests.CartTests testTotals]' passed (0.004 seconds).
Test Case '-[AppSwiftTests.CartTests testCheckout]' failed (0.019 seconds).
◇ Suite "RateLimitSuite" started.
✔ Test "burstAllowed()" passed after 0.002 seconds.
✘ Test "rateLimit()" recorded an issue at RateTests.swift:19:5: expected true
✘ Test "rateLimit()" failed after 0.003 seconds with 1 issue.
✘ Suite "RateLimitSuite" failed after 0.005 seconds with 1 issue.
Test Suite 'AppSwiftTests.xctest' failed at 2026-11-22 10:00:00.060
"#;
        let (parsed, st_ids) = parse_test_pass_result_with_meta(false, log, 0.06, None);
        assert_eq!(
            parsed.passed_tests,
            vec![
                "AppSwiftTests/CartTests/testTotals",
                "AppSwiftTests/RateLimitSuite/burstAllowed()",
            ]
        );
        assert_eq!(
            parsed.failed_tests,
            vec![
                "LegacyObjCTests/AuthObjCTests/testRefresh",
                "AppSwiftTests/CartTests/testCheckout",
                "AppSwiftTests/RateLimitSuite/rateLimit()",
            ]
        );
        assert!(st_ids.contains("AppSwiftTests/RateLimitSuite/rateLimit()"));
        assert!(!st_ids.contains("AppSwiftTests/CartTests/testCheckout"));
        assert!(parsed
            .failure_messages
            .get("LegacyObjCTests/AuthObjCTests/testRefresh")
            .unwrap()
            .contains("XCTAssertTrue"));
        assert!(parsed
            .failure_messages
            .get("AppSwiftTests/RateLimitSuite/rateLimit()")
            .unwrap()
            .contains("RateTests.swift:19:5"));

        // xcodebuild receives canonical Target/Class/method for XCTest and Target/Suite/func()
        // for qualified Swift Testing: without the `()` xcodebuild selects no Swift Testing test.
        let xc = format_xcodebuild_filter_args(&parsed.failed_tests, &st_ids);
        assert_eq!(
            xc.only_testing_args,
            vec![
                "LegacyObjCTests/AuthObjCTests/testRefresh",
                "AppSwiftTests/CartTests/testCheckout",
                "AppSwiftTests/RateLimitSuite/rateLimit()",
            ]
        );
        assert!(xc.diagnostics.is_empty());

        // Bare Swift Testing ID without target falls back cleanly instead of passing `-only-testing:rateLimit`.
        let bare_st = BTreeSet::from(["rateLimit".to_string()]);
        let xc_bare = format_xcodebuild_filter_args(&["rateLimit".to_string()], &bare_st);
        assert!(xc_bare.only_testing_args.is_empty());
        assert!(!xc_bare.diagnostics.is_empty());
    }

    #[test]
    fn direct_bundle_scoping_filters_xctest_and_swift_testing_directly() {
        let bundles = vec![
            DirectBundleMeta {
                stem: "AppTests".to_string(),
                target_name: "AppTests".to_string(),
                module_name: "AppTests".to_string(),
                uses_xctest: true,
                uses_swift_testing: true,
                has_test_host: false,
            },
            DirectBundleMeta {
                stem: "CoreTests".to_string(),
                target_name: "CoreTests".to_string(),
                module_name: "CoreTests".to_string(),
                uses_xctest: true,
                uses_swift_testing: false,
                has_test_host: false,
            },
            DirectBundleMeta {
                stem: "HostedTests".to_string(),
                target_name: "HostedTests".to_string(),
                module_name: "HostedTests".to_string(),
                uses_xctest: true,
                uses_swift_testing: true,
                has_test_host: true,
            },
        ];
        let filters = vec![
            "AppTests/AuthTests/testRefresh".to_string(),
            "AppTests/CartTests/testTotal".to_string(),
            "CoreTests.MathTests/testSum".to_string(),
        ];
        let plans = plan_direct_bundle_filters(&bundles, &filters, &BTreeSet::new(), true, true);
        assert_eq!(
            plans,
            vec![
                DirectBundleFilterPlan::Filtered {
                    xctest_spec: Some("AuthTests/testRefresh,CartTests/testTotal".to_string()),
                    swift_testing_filters: vec![
                        "AppTests[./]AuthTests[./]testRefresh".to_string(),
                        "AppTests[./]CartTests[./]testTotal".to_string(),
                    ],
                    diagnostic: None,
                },
                DirectBundleFilterPlan::Filtered {
                    xctest_spec: Some("MathTests/testSum".to_string()),
                    swift_testing_filters: Vec::new(),
                    diagnostic: None,
                },
                DirectBundleFilterPlan::Skip,
            ]
        );

        // Qualified Swift Testing `@Test` filters directly on unhosted bundle (zero fallback!).
        let st_ids = BTreeSet::from(["AppTests/RateSuite/rateLimit()".to_string()]);
        let st_plans = plan_direct_bundle_filters(
            &bundles,
            &["AppTests/RateSuite/rateLimit()".to_string()],
            &st_ids,
            true,
            true,
        );
        assert_eq!(
            st_plans,
            vec![
                DirectBundleFilterPlan::Filtered {
                    xctest_spec: None,
                    swift_testing_filters: vec!["AppTests[./]RateSuite[./]rateLimit".to_string()],
                    diagnostic: None,
                },
                DirectBundleFilterPlan::Skip,
                DirectBundleFilterPlan::Skip,
            ]
        );

        // Mixed retry (XCTest + Swift Testing in same bundle) filters BOTH cleanly.
        let mixed_plans = plan_direct_bundle_filters(
            &bundles,
            &[
                "AppTests/AuthTests/testRefresh".to_string(),
                "AppTests/RateSuite/rateLimit()".to_string(),
            ],
            &st_ids,
            true,
            true,
        );
        assert_eq!(
            mixed_plans[0],
            DirectBundleFilterPlan::Filtered {
                xctest_spec: Some("AuthTests/testRefresh".to_string()),
                swift_testing_filters: vec![
                    "AppTests[./]AuthTests[./]testRefresh".to_string(),
                    "AppTests[./]RateSuite[./]rateLimit".to_string(),
                ],
                diagnostic: None,
            }
        );

        // Hosted (`TEST_HOST`) Swift Testing bundle filters genuinely when inject dylib exists.
        let hosted_st = BTreeSet::from(["HostedTests/RateSuite/rateLimit()".to_string()]);
        let hosted_plans = plan_direct_bundle_filters(
            &bundles,
            &["HostedTests/RateSuite/rateLimit()".to_string()],
            &hosted_st,
            true,
            true,
        );
        assert_eq!(
            hosted_plans[2],
            DirectBundleFilterPlan::Filtered {
                xctest_spec: None,
                swift_testing_filters: vec!["HostedTests[./]RateSuite[./]rateLimit".to_string()],
                diagnostic: None,
            }
        );
        assert_eq!(hosted_plans[0], DirectBundleFilterPlan::Skip);
        assert_eq!(hosted_plans[1], DirectBundleFilterPlan::Skip);

        // When inject dylib is unavailable, hosted Swift Testing filter refuses with Unsupported
        // instead of silently running the full bundle and reporting a false pass.
        let hosted_unavail = plan_direct_bundle_filters(
            &bundles,
            &["HostedTests/RateSuite/rateLimit()".to_string()],
            &hosted_st,
            true,
            false,
        );
        match &hosted_unavail[2] {
            DirectBundleFilterPlan::Unsupported { reason } => {
                assert!(reason.contains("HostedTests"), "{reason}");
            }
            other => {
                panic!("expected Unsupported for HostedTests without inject dylib, got {other:?}")
            }
        }

        // Bare Swift Testing `@Test` name routes ONLY to Swift Testing bundles, never `-XCTest`.
        let bare_st = BTreeSet::from(["rateLimit".to_string()]);
        let bare_plans =
            plan_direct_bundle_filters(&bundles, &["rateLimit".to_string()], &bare_st, true, true);
        assert_eq!(
            bare_plans[0],
            DirectBundleFilterPlan::Filtered {
                xctest_spec: None,
                swift_testing_filters: vec!["rateLimit".to_string()],
                diagnostic: None,
            }
        );
        assert_eq!(bare_plans[1], DirectBundleFilterPlan::Skip);
        assert_eq!(
            bare_plans[2],
            DirectBundleFilterPlan::Filtered {
                xctest_spec: None,
                swift_testing_filters: vec!["rateLimit".to_string()],
                diagnostic: None,
            }
        );
    }

    #[test]
    fn swift_testing_parser_handles_aka_symbolic_names_and_arrow_skipped() {
        let log = "\
Test Suite 'DemoTests.xctest' started at direct.
◇ Suite \"Custom Suite Display\" (aka 'MathSuite') started.
◇ Test \"Multiplies values\" (aka 'multipliesCorrectly()') started.
✘ Test \"Multiplies values\" (aka 'multipliesCorrectly()') recorded an issue at Tests.swift:9:9: Expectation failed: 3 * 4 == 11
✘ Test \"Multiplies values\" (aka 'multipliesCorrectly()') failed after 0.002 seconds with 1 issue.
➜ Test skippedCheck() skipped: \"demo skip\"
✔ Test addsCorrectly() passed after 0.001 seconds.
✔ Suite \"Custom Suite Display\" (aka 'MathSuite') passed after 0.003 seconds.
Test Suite 'DemoTests.xctest' passed at direct.
";
        let (pass, st_ids) = parse_test_pass_result_with_meta(false, log, 0.1, None);
        assert_eq!(
            pass.passed_tests,
            vec!["DemoTests/MathSuite/addsCorrectly()"]
        );
        assert_eq!(
            pass.failed_tests,
            vec!["DemoTests/MathSuite/multipliesCorrectly()"]
        );
        assert_eq!(
            pass.skipped_tests,
            vec!["DemoTests/MathSuite/skippedCheck()"]
        );
        assert!(st_ids.contains("DemoTests/MathSuite/multipliesCorrectly()"));
        assert!(st_ids.contains("DemoTests/MathSuite/skippedCheck()"));
    }

    #[test]
    fn changed_files_are_rebased_onto_the_confine_root() {
        let td = tempfile::tempdir().unwrap();
        let top = fs::canonicalize(td.path()).unwrap();
        fs::create_dir_all(top.join("apps/a/ios")).unwrap();
        let files = vec![
            "apps/a/ios/App/View.swift".to_string(),
            "packages/Core/Sources/Core/Model.swift".to_string(),
        ];
        // Monorepo root == git root: paths are unchanged.
        assert_eq!(rebase_changed_files(&top, &top, files.clone()), files);
        // Confine root below the git root: paths become relative to it, outside ones drop.
        assert_eq!(
            rebase_changed_files(&top, &top.join("apps/a/ios"), files),
            vec!["App/View.swift".to_string()]
        );
    }

    #[test]
    fn affected_and_filter_intersection_never_drops_filter() {
        let affected = vec!["AppTests".to_string()];
        let all = vec!["AppTests".to_string(), "CoreTests".to_string()];

        // Unqualified class/method scopes onto affected target.
        assert_eq!(
            intersect_affected_and_user_filters(&affected, &all, "AuthTests/testLogin"),
            vec!["AppTests/AuthTests/testLogin"]
        );
        // Target-qualified filter inside affected target is preserved.
        assert_eq!(
            intersect_affected_and_user_filters(&affected, &all, "AppTests/AuthTests/testLogin"),
            vec!["AppTests/AuthTests/testLogin"]
        );
        // Legacy dot form `AppTests.AuthTests/testLogin` is normalized and kept.
        assert_eq!(
            intersect_affected_and_user_filters(&affected, &all, "AppTests.AuthTests/testLogin"),
            vec!["AppTests/AuthTests/testLogin"]
        );
        // Filter targeting an UNAFFECTED target yields empty intersection (honest skip).
        assert!(intersect_affected_and_user_filters(&affected, &all, "CoreTests").is_empty());
        assert!(intersect_affected_and_user_filters(
            &affected,
            &all,
            "CoreTests/MathTests/testAdd"
        )
        .is_empty());
    }

    fn bare_report() -> StructuredTestReport {
        StructuredTestReport {
            ok: true,
            runner: "xcodebuild".to_string(),
            engine: None,
            engine_fallback_reason: None,
            host_launch: None,
            passed: 0,
            failed: 0,
            skipped: 0,
            flaky: 0,
            executed: 0,
            duration_secs: 0.0,
            duration_seconds: 0.0,
            build_seconds: None,
            run_seconds: None,
            cas_hits: None,
            cas_misses: None,
            remote_cas_pulled: None,
            remote_cas_pull_ms: None,
            remote_cas_pushed: None,
            remote_cas_push_ms: None,
            slim_plan: None,
            simulator: None,
            dry_run: false,
            platform: None,
            project: None,
            package: None,
            would_run: Vec::new(),
            selected_filters: Vec::new(),
            affected_tests: None,
            flake_report: None,
            slim_suspect: None,
            failures: Vec::new(),
            diagnostics: Vec::new(),
            crashes: Vec::new(),
            pass_result: None,
            swift_testing_ids: BTreeSet::new(),
            cloud_upload: None,
            completeness: Default::default(),
        }
    }

    fn crash(app: &str) -> xcloom_sim::telemetry::SymbolicatedCrashSummary {
        xcloom_sim::telemetry::SymbolicatedCrashSummary {
            ips_path: PathBuf::from(format!("{app}.ips")),
            app_name: app.to_string(),
            exception_summary: "EXC_BREAKPOINT".to_string(),
            faulting_thread: Some(0),
            symbolicated_with_dsym: false,
            top_frames: Vec::new(),
            full_report: None,
        }
    }

    #[test]
    fn passing_retry_keeps_first_pass_incomplete_report_and_crashes() {
        let mut first = bare_report();
        first.ok = false;
        first.completeness.expected = Some(3);
        first.completeness.missing_tests = vec!["AuthTests/testLogout".to_string()];
        first.completeness.report_incomplete =
            Some("1 of 3 expected tests got no result".to_string());
        first.crashes.push(crash("Host"));

        let mut earlier = EarlierPassProblems::default();
        earlier.record(&first);
        let mut last = bare_report();
        last.crashes.push(crash("Retry"));
        earlier.carry_into(&mut last);

        assert!(last.completeness.is_incomplete());
        assert_eq!(
            last.completeness.missing_tests,
            vec!["AuthTests/testLogout"]
        );
        assert_eq!(last.completeness.expected, Some(3));
        assert!(last.diagnostics[0]
            .message
            .starts_with("test_report_incomplete: an earlier pass was incomplete"));
        let apps: Vec<&str> = last.crashes.iter().map(|c| c.app_name.as_str()).collect();
        assert_eq!(apps, vec!["Host", "Retry"]);
    }

    #[test]
    fn complete_earlier_passes_leave_last_report_untouched() {
        let mut earlier = EarlierPassProblems::default();
        earlier.record(&bare_report());
        let mut last = bare_report();
        earlier.carry_into(&mut last);
        assert!(!last.completeness.is_incomplete());
        assert!(last.diagnostics.is_empty() && last.crashes.is_empty());
    }

    #[test]
    fn retry_pass_crash_preserves_pass1_file_line_failure_entries() {
        let mut accumulated = BTreeMap::new();
        let pass1_failures = vec![TestFailureEntry {
            test_case: "AppTests/AuthTests/testRefresh".to_string(),
            file: Some("/repo/Tests/AuthTests.swift".to_string()),
            line: Some(42),
            message: "XCTAssertEqual failed: (200) != (401)".to_string(),
            label: None,
        }];
        record_pass_failures(&mut accumulated, &pass1_failures);

        // Pass 2 crashes before emitting any file:line assertion (`latest_failures` is empty
        // or lacks file/line).
        let pass2_crash_failures = vec![TestFailureEntry {
            test_case: "AppTests/AuthTests/testRefresh".to_string(),
            file: None,
            line: None,
            message: "Test Case failed (crash)".to_string(),
            label: None,
        }];
        record_pass_failures(&mut accumulated, &pass2_crash_failures);

        let flake_report = run_with_flake_retries(
            &FlakeRetryOptions {
                max_retries: 1,
                initial_tests: Vec::new(),
            },
            {
                let mut n = 0u32;
                move |_| {
                    n += 1;
                    if n == 1 {
                        Ok(TestPassResult {
                            ok: false,
                            failed_tests: vec!["AppTests/AuthTests/testRefresh".to_string()],
                            ..Default::default()
                        })
                    } else {
                        // Pass 2 crashed before reporting pass/fail for the retried test.
                        Ok(TestPassResult {
                            ok: false,
                            ..Default::default()
                        })
                    }
                }
            },
        )
        .unwrap();

        let merged = merge_retry_failures(&accumulated, &flake_report, &[]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].test_case, "AppTests/AuthTests/testRefresh");
        assert_eq!(
            merged[0].file.as_deref(),
            Some("/repo/Tests/AuthTests.swift")
        );
        assert_eq!(merged[0].line, Some(42));
        assert!(merged[0].message.contains("XCTAssertEqual"));
    }

    #[test]
    fn slim_suspect_report_tags_pass_on_stock_failures_and_parses_mcp_flag() {
        let mut rep = bare_report();
        rep.ok = false;
        rep.failed = 2;
        rep.executed = 2;
        rep.failures = vec![
            TestFailureEntry {
                test_case: "AppTests/PushTests/testRegister".to_string(),
                file: None,
                line: None,
                message: "timed out waiting for APNs".to_string(),
                label: None,
            },
            TestFailureEntry {
                test_case: "AppTests/MathTests/testAdd".to_string(),
                file: None,
                line: None,
                message: "expected 4 got 5".to_string(),
                label: None,
            },
        ];

        let suspect = xcloom_sim::classify_slim_vs_stock_rerun(
            &[
                "AppTests/PushTests/testRegister".to_string(),
                "AppTests/MathTests/testAdd".to_string(),
            ],
            &["AppTests/PushTests/testRegister".to_string()],
            &["AppTests/MathTests/testAdd".to_string()],
            false,
        );
        apply_slim_suspect_report(&mut rep, suspect);

        assert!(!rep.ok, "slim_suspect labeling must keep ok=false honestly");
        assert_eq!(rep.failures[0].label.as_deref(), Some("slim_suspect"));
        assert_eq!(rep.failures[1].label, None);
        assert!(rep.slim_suspect.is_some());

        let human = render_test_human_report(&TestArgs::default(), &rep);
        assert!(human.contains("stock_rerun: 1/2 slim_suspect"), "{human}");
        assert!(
            human.contains("[FAIL] [slim_suspect] AppTests/PushTests/testRegister"),
            "{human}"
        );
        assert!(
            human.contains("[FAIL] AppTests/MathTests/testAdd"),
            "{human}"
        );

        let parsed = test_args_from_mcp(&serde_json::json!({
            "rerun_failed_stock": true
        }))
        .unwrap();
        assert!(parsed.rerun_failed_stock);
    }

    #[test]
    fn stock_rerun_detects_actual_slim_state_and_isolates_caller_udid_and_lease() {
        // 1. No simulator (e.g. macOS host tests) -> not slim.
        let mut rep = bare_report();
        assert!(!report_ran_in_slim_mode(&rep));

        // 2. Simulator present, but XCLOOM_SIM_NO_SLIM=1 / stock boot (`slim: false`, `slim_plan: None`) -> not slim.
        rep.simulator = Some(crate::devux::TestSimulatorReport {
            udid: "SIM-STOCK-1".into(),
            booted_by_xcloom: true,
            boot_backend: "sim-boot".into(),
            shut_down: true,
            slim: false,
            ..Default::default()
        });
        assert!(!report_ran_in_slim_mode(&rep));

        // 3. Simulator present with observed/truncated `slim_plan` having `disabled_daemon_count == 0` -> not slim.
        rep.slim_plan = Some(xcloom_sim::SlimPlanSummary {
            mode: "observed".into(),
            disabled_daemon_count: 0,
            ..Default::default()
        });
        assert!(!report_ran_in_slim_mode(&rep));

        // 4. Simulator present with `disabled_daemon_count > 0` -> slim.
        rep.slim_plan = Some(xcloom_sim::SlimPlanSummary {
            mode: "observed".into(),
            disabled_daemon_count: 140,
            ..Default::default()
        });
        assert!(report_ran_in_slim_mode(&rep));

        // 5. `build_stock_rerun_args` clears caller's slim `--udid` and `--lease-token`, skips
        //    pre-existing warm caller leases, preserves pass-1 simulator device/runtime parity,
        //    and forces an isolated stock run that shuts down its temporary simulator afterwards.
        let base = TestArgs {
            udid: "CALLER-SLIM-UDID".into(),
            lease_token: Some("tok-caller-secret".into()),
            keep_sim: true,
            shutdown_after: false,
            stock: false,
            rerun_failed_stock: true,
            retry_flakes: 3,
            only_testing: vec!["AppTests".into()],
            ..TestArgs::default()
        };
        let failed = vec!["AppTests/PushTests/testRegister".to_string()];
        let swift_ids = BTreeSet::from(["AppTests/PushTests/testRegister".to_string()]);
        let pass1_kept = crate::devux::TestSimulatorReport {
            udid: "CALLER-SLIM-UDID".into(),
            device_name: Some("iPad Pro 13-inch (M4)".into()),
            runtime: Some("iOS.27.3".into()),
            booted_by_xcloom: false,
            boot_backend: "already-booted".into(),
            shut_down: false,
            slim: true,
            ..Default::default()
        };
        let stock = build_stock_rerun_args(&base, Some(&pass1_kept), &failed, &swift_ids);
        assert!(stock.stock);
        assert!(!stock.rerun_failed_stock);
        assert_eq!(stock.retry_flakes, 0);
        assert!(
            stock.udid.is_empty(),
            "stock rerun must clear caller's slim --udid"
        );
        assert!(
            stock.lease_token.is_none(),
            "stock rerun must clear caller's --lease-token"
        );
        assert!(
            !stock.keep_sim,
            "stock rerun must not keep temporary stock sim"
        );
        assert!(
            stock.shutdown_after,
            "stock rerun must shut down its temporary stock sim"
        );
        assert!(
            stock.skip_warm_caller_lease,
            "stock rerun must bypass pre-existing warm caller leases"
        );
        assert_eq!(stock.device_type.as_deref(), Some("ipad"));
        assert_eq!(stock.runtime.as_deref(), Some("iOS.27.3"));
        assert!(stock.only_testing.is_empty());
        assert_eq!(stock.filter, failed);
        assert_eq!(stock.extra_filters, failed);

        // 6. When pass 1 shut down its simulator, exact device model and runtime are preserved;
        //    explicit caller `--device-type` / `--runtime` overrides are never overwritten.
        let pass1_shutdown = crate::devux::TestSimulatorReport {
            udid: "SIM-DUO-1".into(),
            device_name: Some("iPhone Duo".into()),
            runtime: Some("iOS.27.3".into()),
            shut_down: true,
            slim: true,
            ..Default::default()
        };
        let stock_exact = build_stock_rerun_args(&base, Some(&pass1_shutdown), &failed, &swift_ids);
        assert_eq!(stock_exact.device_type.as_deref(), Some("iPhone Duo"));
        assert_eq!(stock_exact.runtime.as_deref(), Some("iOS.27.3"));
        assert_eq!(
            format_simulator_identity(&pass1_shutdown),
            "iPhone Duo (iOS.27.3, SIM-DUO-1)"
        );

        let mut explicit = base.clone();
        explicit.device_type = Some("iphone-se".into());
        explicit.runtime = Some("26.2".into());
        let stock_explicit =
            build_stock_rerun_args(&explicit, Some(&pass1_shutdown), &failed, &swift_ids);
        assert_eq!(stock_explicit.device_type.as_deref(), Some("iphone-se"));
        assert_eq!(stock_explicit.runtime.as_deref(), Some("26.2"));
    }
}

#[cfg(test)]
mod issue_detail_tests;
