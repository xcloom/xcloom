//! Single-command AI coding agent PR verification loop (`xcloom verify pr` / MCP `xcloom_verify` `action: "pr"`).
//!
//! Pure functional core (types, planner, verdict reducer, base/scheme resolution, orchestration,
//! formatting, CLI/MCP entrypoints) delegating concrete gate execution to `verify_pr::steps`.

mod steps;

use crate::diff_ui_cli::DiffUiCommandOutput;
use crate::matrix_cli::MatrixCommandReport;
use crate::output::{error_code, CliError, Output};
use crate::project_detect::{choose_scheme, find_container, shared_scheme_names};
use crate::verify_cli::{env_truthy, mcp_report_text, resolve_base_commit};
use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use steps::{
    run_build_step, run_diff_ui_step, run_matrix_step, run_preflight_step, run_test_step,
    run_upload_step,
};
#[cfg(test)]
use steps::{run_checklist_step, run_xray_step, working_tree_dirty_files};
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_xray::XrayReport;

pub const DEFAULT_PR_BASE_REF: &str = "origin/main";
pub const DEFAULT_PR_BASE_CANDIDATES: &[&str] = &[
    DEFAULT_PR_BASE_REF,
    "origin/HEAD",
    "origin/master",
    "main",
    "master",
];
pub const FALLBACK_PR_BASE_REF: &str = "HEAD~1";

/// CLI arguments for `xcloom verify pr`.
#[derive(Args, Clone, Debug)]
pub struct VerifyPrArgs {
    /// Git repository root to verify
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Base git ref to diff and verify against (default: origin/main, origin/HEAD, origin/master, main, master; fallback: HEAD~1)
    #[arg(long, value_name = "REF")]
    pub base: Option<String>,
    /// Xcode scheme to build and test (auto-discovered from .xcloom.json or workspace when omitted)
    #[arg(long, value_name = "NAME")]
    pub scheme: Option<String>,
    /// Run the build via remote XCLoom Cloud / cluster instead of locally
    #[arg(long, visible_alias = "cloud")]
    pub remote: bool,
    /// Skip running the test suite (required to opt out of tests when using `--remote`/`--cloud`)
    #[arg(long = "no-test")]
    pub no_test: bool,
    /// Run 4-state simulator matrix capture (fails explicitly if unavailable)
    #[arg(long)]
    pub matrix: bool,
    /// Run visual, layout, and size regression diff (`xcloom diff-ui`) against `--base` (requires clean working tree)
    #[arg(long = "diff-ui")]
    pub diff_ui: bool,
    /// Collect an informational binary size and dead-code report (`xcloom xray`) on the built `.app` (no size budget gate; tool/artifact failure still sets ok=false without aborting later gates under `--fail-fast`)
    #[arg(long)]
    pub xray: bool,
    /// Run App Store ITMS and Guideline 2.5.2 preflight on the built `.app` (simulator builds defer device-signing checks)
    #[arg(long)]
    pub preflight: bool,
    /// Upload visual/xray report artifacts (`/a/:id`) to XCLoom Cloud (fails explicitly if unauthenticated)
    #[arg(long)]
    pub upload: bool,
    /// Optional iOS Simulator UDID (honors an existing booted simulator or boots through sim-boot/lease)
    #[arg(long, value_name = "UDID")]
    pub udid: Option<String>,
    /// Stop executing remaining steps after the first failed or unavailable gate step (`report` steps such as `--xray` do not abort subsequent gates)
    #[arg(long = "fail-fast")]
    pub fail_fast: bool,
    /// Print the verification report as JSON
    #[arg(long)]
    pub json: bool,
}

/// Shared Clap-free options struct deserialized by MCP `xcloom_verify(action="pr")` and converted
/// from CLI [`VerifyPrArgs`]. Intentionally omits `allow_local_rules` so PR verification honors
/// only the host `XCLOOM_ALLOW_RULE_EDIT` environment variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifyPrOptions {
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(alias = "cloud")]
    pub remote: bool,
    pub no_test: bool,
    pub matrix: bool,
    pub diff_ui: bool,
    pub xray: bool,
    pub preflight: bool,
    pub upload: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    pub fail_fast: bool,
    pub json: bool,
}

impl Default for VerifyPrOptions {
    fn default() -> Self {
        Self {
            repo: PathBuf::from("."),
            base: None,
            scheme: None,
            remote: false,
            no_test: false,
            matrix: false,
            diff_ui: false,
            xray: false,
            preflight: false,
            upload: false,
            udid: None,
            fail_fast: false,
            json: false,
        }
    }
}

impl From<VerifyPrArgs> for VerifyPrOptions {
    fn from(a: VerifyPrArgs) -> Self {
        Self {
            repo: a.repo,
            base: a.base,
            scheme: a.scheme,
            remote: a.remote,
            no_test: a.no_test,
            matrix: a.matrix,
            diff_ui: a.diff_ui,
            xray: a.xray,
            preflight: a.preflight,
            upload: a.upload,
            udid: a.udid,
            fail_fast: a.fail_fast,
            json: a.json,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPrExecutionMode {
    Local,
    Remote,
}

impl VerifyPrExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPrStepKind {
    Checklist,
    Build,
    Test,
    Xray,
    Matrix,
    DiffUi,
    Preflight,
    Upload,
}

impl VerifyPrStepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Checklist => "checklist",
            Self::Build => "build",
            Self::Test => "test",
            Self::Xray => "xray",
            Self::Matrix => "matrix",
            Self::DiffUi => "diff_ui",
            Self::Preflight => "preflight",
            Self::Upload => "upload",
        }
    }

    pub fn role(self) -> VerifyPrStepRole {
        match self {
            Self::Xray => VerifyPrStepRole::Report,
            _ => VerifyPrStepRole::Gate,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPrStepRole {
    /// Blocking verification gate; a failure or unavailable status marks the run failed and aborts
    /// subsequent steps when `--fail-fast` is enabled.
    Gate,
    /// Informational report (e.g. `--xray`, which evaluates no size budget gate when it succeeds).
    /// Because the caller explicitly opted in, a tool/artifact failure still sets overall `ok: false`,
    /// but a failed `Report` never triggers `--fail-fast` to abort later `Gate` steps.
    Report,
}

impl VerifyPrStepRole {
    pub fn is_gate(self) -> bool {
        matches!(self, Self::Gate)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPrStepStatus {
    Passed,
    Failed,
    Unavailable,
    SkippedFailFast,
}

impl VerifyPrStepStatus {
    pub fn is_passed(self) -> bool {
        matches!(self, Self::Passed)
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Passed => "PASS",
            Self::Failed => "FAIL",
            Self::Unavailable => "UNAVAILABLE",
            Self::SkippedFailFast => "SKIP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPrPlannedStep {
    pub kind: VerifyPrStepKind,
    pub role: VerifyPrStepRole,
    pub name: String,
    pub mode: String,
    pub command_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPrPlan {
    pub repo: PathBuf,
    pub base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub execution_mode: VerifyPrExecutionMode,
    pub no_test: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    pub fail_fast: bool,
    pub steps: Vec<VerifyPrPlannedStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPrStepResult {
    pub kind: VerifyPrStepKind,
    pub role: VerifyPrStepRole,
    pub name: String,
    pub status: VerifyPrStepStatus,
    pub ok: bool,
    pub duration_ms: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl VerifyPrStepResult {
    fn new(
        kind: VerifyPrStepKind,
        status: VerifyPrStepStatus,
        duration_ms: u64,
        summary: String,
        error_code: Option<String>,
        error: Option<String>,
        details: Option<Value>,
    ) -> Self {
        Self {
            kind,
            role: kind.role(),
            name: kind.as_str().to_string(),
            ok: status.is_passed(),
            status,
            duration_ms,
            summary,
            error_code,
            error,
            details,
        }
    }

    pub(crate) fn passed(
        kind: VerifyPrStepKind,
        duration_ms: u64,
        summary: String,
        details: Option<Value>,
    ) -> Self {
        Self::new(
            kind,
            VerifyPrStepStatus::Passed,
            duration_ms,
            summary,
            None,
            None,
            details,
        )
    }

    pub(crate) fn failed(
        kind: VerifyPrStepKind,
        duration_ms: u64,
        summary: String,
        code: impl Into<String>,
        error: String,
        details: Option<Value>,
    ) -> Self {
        Self::new(
            kind,
            VerifyPrStepStatus::Failed,
            duration_ms,
            summary,
            Some(code.into()),
            Some(error),
            details,
        )
    }

    pub(crate) fn unavailable(
        kind: VerifyPrStepKind,
        duration_ms: u64,
        code: impl Into<String>,
        message: String,
        details: Option<Value>,
    ) -> Self {
        Self::new(
            kind,
            VerifyPrStepStatus::Unavailable,
            duration_ms,
            message.clone(),
            Some(code.into()),
            Some(message),
            details,
        )
    }

    pub(crate) fn from_error(
        kind: VerifyPrStepKind,
        duration_ms: u64,
        err: &anyhow::Error,
    ) -> Self {
        let code = error_code(err).to_string();
        let msg = format!("{err:#}");
        Self::new(
            kind,
            classify_error_step_status(&code, &msg),
            duration_ms,
            format!("{} failed: {msg}", kind.as_str()),
            Some(code),
            Some(msg),
            None,
        )
    }

    fn skipped_fail_fast(kind: VerifyPrStepKind, failed_step: &str) -> Self {
        Self::new(
            kind,
            VerifyPrStepStatus::SkippedFailFast,
            0,
            format!("skipped due to --fail-fast after `{failed_step}` failed"),
            Some("skipped_fail_fast".to_string()),
            None,
            None,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyPrOutcomeCounts {
    pub ok: bool,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub unavailable: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPrBase {
    pub base_ref: String,
    pub base_tip_commit: String,
    pub merge_base_commit: String,
    pub used_fallback_base: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPrReport {
    pub ok: bool,
    pub passed: bool,
    pub repo: String,
    pub base: String,
    pub base_commit: String,
    pub merge_base_commit: String,
    #[serde(default)]
    pub used_fallback_base: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub execution_mode: VerifyPrExecutionMode,
    #[serde(default)]
    pub no_test: bool,
    pub fail_fast: bool,
    pub total_steps: usize,
    pub passed_steps: usize,
    pub failed_steps: usize,
    pub unavailable_steps: usize,
    pub skipped_steps: usize,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub plan: VerifyPrPlan,
    pub steps: Vec<VerifyPrStepResult>,
}

pub(crate) fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn elapsed_ms_since(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn classify_error_step_status(code: &str, message: &str) -> VerifyPrStepStatus {
    let lower = message.to_ascii_lowercase();
    if matches!(
        code,
        "unavailable"
            | "project_not_found"
            | "build_capacity_unavailable"
            | "simulator_unavailable"
            | "artifact_unavailable"
            | "upload_unavailable"
            | "dirty_working_tree"
            | "remote_tests_unavailable"
    ) || lower.contains("requires macos")
        || lower.contains("no available simulator")
        || lower.contains("no simulator")
    {
        VerifyPrStepStatus::Unavailable
    } else {
        VerifyPrStepStatus::Failed
    }
}

/// Pure, zero-I/O planner for `xcloom verify pr`.
pub fn build_verify_pr_plan(
    opts: &VerifyPrOptions,
    resolved_base: &str,
    resolved_scheme: Option<&str>,
) -> VerifyPrPlan {
    let scheme =
        non_empty_trimmed(resolved_scheme).or_else(|| non_empty_trimmed(opts.scheme.as_deref()));
    let udid = non_empty_trimmed(opts.udid.as_deref());
    let execution_mode = if opts.remote {
        VerifyPrExecutionMode::Remote
    } else {
        VerifyPrExecutionMode::Local
    };
    let sf = scheme
        .as_deref()
        .map(|s| format!(" --scheme {s}"))
        .unwrap_or_default();
    let uf = udid
        .as_deref()
        .map(|u| format!(" --udid {u}"))
        .unwrap_or_default();

    let mut steps = Vec::with_capacity(8);
    let mut add = |kind: VerifyPrStepKind, mode: &str, preview: String| {
        steps.push(VerifyPrPlannedStep {
            kind,
            role: kind.role(),
            name: kind.as_str().to_string(),
            mode: mode.to_string(),
            command_preview: preview,
        });
    };

    add(
        VerifyPrStepKind::Checklist,
        "local",
        format!("xcloom verify checklist --base {resolved_base} --json"),
    );
    if opts.remote {
        let dl = if opts.xray || opts.matrix || opts.preflight {
            " --download-app <dir>"
        } else {
            ""
        };
        add(
            VerifyPrStepKind::Build,
            "remote",
            format!("xcloom build --remote --dirty{sf}{dl} --json"),
        );
    } else {
        add(
            VerifyPrStepKind::Build,
            "local",
            format!("xcloom build --local{sf} --json"),
        );
    }
    if !opts.no_test {
        let (mode, cmd) = if opts.remote {
            (
                "remote",
                "remote cloud tests unavailable (pass --no-test to opt out or run local tests)"
                    .to_string(),
            )
        } else {
            (
                "local",
                format!("xcloom test --local{sf}{uf} --shutdown-after --json"),
            )
        };
        add(VerifyPrStepKind::Test, mode, cmd);
    }
    if opts.xray {
        add(
            VerifyPrStepKind::Xray,
            "local",
            "xcloom xray <app_path> --summary --json (informational size/dead-code report)"
                .to_string(),
        );
    }
    if opts.matrix {
        add(
            VerifyPrStepKind::Matrix,
            "local",
            format!("xcloom matrix --app <app_path>{uf} --json"),
        );
    }
    if opts.diff_ui {
        add(
            VerifyPrStepKind::DiffUi,
            "local",
            format!("xcloom diff-ui {resolved_base}..HEAD{sf}{uf} --json"),
        );
    }
    if opts.preflight {
        add(
            VerifyPrStepKind::Preflight,
            "local",
            "xcloom preflight <app_path> --method app-store --json".to_string(),
        );
    }
    if opts.upload {
        add(
            VerifyPrStepKind::Upload,
            "cloud",
            "upload visual/xray artifacts to XCLoom Cloud (/a/:id, /v1/builds/:id/xray)"
                .to_string(),
        );
    }

    VerifyPrPlan {
        repo: opts.repo.clone(),
        base: resolved_base.to_string(),
        scheme,
        execution_mode,
        no_test: opts.no_test,
        udid,
        fail_fast: opts.fail_fast,
        steps,
    }
}

/// Decide whether a step result should short-circuit remaining steps under `--fail-fast`.
///
/// Only failing or unavailable [`VerifyPrStepRole::Gate`] steps abort later steps;
/// [`VerifyPrStepRole::Report`] steps (such as `--xray`) never short-circuit subsequent gates
/// (`matrix`, `diff_ui`, `preflight`, `upload`).
pub fn should_abort_fail_fast(fail_fast: bool, step: &VerifyPrStepResult) -> bool {
    fail_fast && step.role.is_gate() && !step.ok
}

/// Pure verdict reducer: `ok` is `true` only when at least one step ran and every requested step
/// (including explicitly opted-in `Report` steps such as `--xray`) finished with
/// [`VerifyPrStepStatus::Passed`]. A successful `Report` enforces no budget gate; a failed or
/// unavailable `Report` still marks overall `ok: false` without short-circuiting later gates under
/// `--fail-fast`.
pub fn summarize_verify_pr_outcome(steps: &[VerifyPrStepResult]) -> VerifyPrOutcomeCounts {
    let count = |st| steps.iter().filter(|s| s.status == st).count();
    let total = steps.len();
    let passed = count(VerifyPrStepStatus::Passed);
    let failed = count(VerifyPrStepStatus::Failed);
    let unavailable = count(VerifyPrStepStatus::Unavailable);
    let skipped = count(VerifyPrStepStatus::SkippedFailFast);
    VerifyPrOutcomeCounts {
        ok: total > 0 && passed == total && failed == 0 && unavailable == 0 && skipped == 0,
        total,
        passed,
        failed,
        unavailable,
        skipped,
    }
}

fn compute_merge_base(repo: &Path, base_sha: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", base_sha, "HEAD"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn git_symbolic_ref_short(repo: &Path, ref_name: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["symbolic-ref", "--quiet", "--short", ref_name])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_default_pr_base_candidate(repo: &Path) -> Option<(String, String)> {
    let current_branch = git_symbolic_ref_short(repo, "HEAD");
    let head_sha = resolve_base_commit(repo, "HEAD").ok();

    for &candidate in DEFAULT_PR_BASE_CANDIDATES {
        let Ok(sha) = resolve_base_commit(repo, candidate) else {
            continue;
        };
        let is_local_branch = !candidate.contains('/');
        if is_local_branch
            && (current_branch.as_deref() == Some(candidate)
                || (current_branch.is_none() && head_sha.as_deref() == Some(sha.as_str())))
        {
            continue;
        }
        let display_ref = if candidate == "origin/HEAD" {
            git_symbolic_ref_short(repo, "refs/remotes/origin/HEAD")
                .unwrap_or_else(|| candidate.to_string())
        } else {
            candidate.to_string()
        };
        return Some((display_ref, sha));
    }
    None
}

/// Resolve the PR base ref and its `git merge-base <base> HEAD` commit.
///
/// Explicit `--base` fails closed if unresolvable. Omitted `--base` probes
/// `origin/main`, `origin/HEAD`, `origin/master`, `main`, `master` in order (skipping a local
/// branch that is itself checked out at `HEAD`) before falling back to `HEAD~1` with an explicit
/// warning; if none resolves, it fails closed.
pub fn resolve_pr_base_ref(repo: &Path, explicit_base: Option<&str>) -> Result<ResolvedPrBase> {
    let mut warnings = Vec::new();
    let (base_ref, base_tip_commit, used_fallback_base) = if let Some(raw) = explicit_base {
        let trimmed = raw.trim();
        (
            trimmed.to_string(),
            resolve_base_commit(repo, trimmed)?,
            false,
        )
    } else if let Some((resolved_ref, sha)) = resolve_default_pr_base_candidate(repo) {
        (resolved_ref, sha, false)
    } else if let Ok(sha) = resolve_base_commit(repo, FALLBACK_PR_BASE_REF) {
        warnings.push(format!(
            "no default base ref ({}) was found; fell back to '{FALLBACK_PR_BASE_REF}' (single-commit comparison; pass --base <REF> to compare against your target branch)",
            DEFAULT_PR_BASE_CANDIDATES.join(", ")
        ));
        (FALLBACK_PR_BASE_REF.to_string(), sha, true)
    } else {
        return Err(CliError::err(
            "invalid_base_ref",
            format!(
                "cannot resolve default base ref ({} or `{FALLBACK_PR_BASE_REF}`) in {}; pass `--base <REF>`",
                DEFAULT_PR_BASE_CANDIDATES.join(", "),
                repo.display()
            ),
        ));
    };

    let merge_base_commit = compute_merge_base(repo, &base_tip_commit).unwrap_or_else(|| {
        warnings.push(format!(
            "could not compute git merge-base between '{base_ref}' and HEAD; diffing directly against {base_tip_commit}"
        ));
        base_tip_commit.clone()
    });

    Ok(ResolvedPrBase {
        base_ref,
        base_tip_commit,
        merge_base_commit,
        used_fallback_base,
        warnings,
    })
}

/// Auto-discover scheme from explicit override, `.xcloom.json`, or workspace/project container.
pub fn discover_pr_scheme(repo: &Path, explicit_scheme: Option<&str>) -> Option<String> {
    if let Some(s) = non_empty_trimmed(explicit_scheme) {
        return Some(s);
    }
    if let Ok(Some(cfg)) = XCLoomRepoConfig::load_optional(repo)
        && let Some(s) = non_empty_trimmed(Some(cfg.scheme.as_str()))
    {
        return Some(s);
    }
    let container = find_container(repo)?;
    let candidates = shared_scheme_names(&container);
    choose_scheme(&candidates, container.stem())
        .ok()
        .map(|choice| choice.scheme)
}

/// Execute the full `xcloom verify pr` verification loop and return a structured report.
pub async fn execute_verify_pr(
    opts: &VerifyPrOptions,
    allow_local_rules: bool,
) -> Result<VerifyPrReport> {
    let t0 = Instant::now();
    let repo_real = crate::project_detect::resolve_repo_dir(&opts.repo)?;

    let resolved = resolve_pr_base_ref(&repo_real, opts.base.as_deref())?;
    let resolved_scheme = discover_pr_scheme(&repo_real, opts.scheme.as_deref());
    let plan = build_verify_pr_plan(opts, &resolved.base_ref, resolved_scheme.as_deref());

    let mut warnings = resolved.warnings;
    if opts.no_test {
        warnings.push("test gate skipped via --no-test".to_string());
    }

    let mut steps: Vec<VerifyPrStepResult> = Vec::with_capacity(plan.steps.len());
    let mut app_path: Option<PathBuf> = None;
    let mut build_id: Option<String> = None;
    let mut xray_report: Option<XrayReport> = None;
    let mut matrix_report: Option<MatrixCommandReport> = None;
    let mut diff_ui_output: Option<DiffUiCommandOutput> = None;
    let mut artifact_urls: Vec<String> = Vec::new();
    let mut aborted_after: Option<String> = None;

    for planned in &plan.steps {
        if let Some(ref failed_step) = aborted_after {
            steps.push(VerifyPrStepResult::skipped_fail_fast(
                planned.kind,
                failed_step,
            ));
            continue;
        }

        let step_res = match planned.kind {
            VerifyPrStepKind::Checklist => steps::run_checklist_step(
                &repo_real,
                &resolved.merge_base_commit,
                allow_local_rules,
            ),
            VerifyPrStepKind::Build => {
                let out = run_build_step(&repo_real, opts, resolved_scheme.as_deref()).await;
                app_path = out.app_path;
                build_id = out.build_id;
                out.step
            }
            VerifyPrStepKind::Test => {
                run_test_step(
                    &repo_real,
                    opts.remote,
                    resolved_scheme.as_deref(),
                    plan.udid.as_deref(),
                )
                .await
            }
            VerifyPrStepKind::Xray => {
                let (res, rep) = steps::run_xray_step(app_path.as_deref());
                xray_report = rep;
                res
            }
            VerifyPrStepKind::Matrix => {
                let (res, rep) = run_matrix_step(
                    &repo_real,
                    resolved_scheme.as_deref(),
                    plan.udid.as_deref(),
                    app_path.as_deref(),
                )
                .await;
                matrix_report = rep;
                res
            }
            VerifyPrStepKind::DiffUi => {
                let (res, out) = run_diff_ui_step(
                    &repo_real,
                    &resolved.merge_base_commit,
                    resolved_scheme.as_deref(),
                    plan.udid.as_deref(),
                )
                .await;
                diff_ui_output = out;
                res
            }
            VerifyPrStepKind::Preflight => {
                let (res, warn) = run_preflight_step(app_path.as_deref());
                if let Some(w) = warn {
                    warnings.push(w);
                }
                res
            }
            VerifyPrStepKind::Upload => {
                let (res, urls) = run_upload_step(
                    &repo_real,
                    &resolved.base_ref,
                    build_id.as_deref(),
                    xray_report.as_ref(),
                    matrix_report.as_ref(),
                    diff_ui_output.as_ref(),
                )
                .await;
                artifact_urls.extend(urls);
                res
            }
        };

        if should_abort_fail_fast(opts.fail_fast, &step_res) {
            aborted_after = Some(step_res.name.clone());
        }
        steps.push(step_res);
    }

    let counts = summarize_verify_pr_outcome(&steps);
    Ok(VerifyPrReport {
        ok: counts.ok,
        passed: counts.ok,
        repo: repo_real.display().to_string(),
        base: resolved.base_ref,
        base_commit: resolved.base_tip_commit,
        merge_base_commit: resolved.merge_base_commit,
        used_fallback_base: resolved.used_fallback_base,
        scheme: resolved_scheme,
        execution_mode: plan.execution_mode,
        no_test: opts.no_test,
        fail_fast: opts.fail_fast,
        total_steps: counts.total,
        passed_steps: counts.passed,
        failed_steps: counts.failed,
        unavailable_steps: counts.unavailable,
        skipped_steps: counts.skipped,
        duration_ms: elapsed_ms_since(t0),
        app_path: app_path.map(|p| p.display().to_string()),
        build_id,
        artifact_urls,
        warnings,
        plan,
        steps,
    })
}

pub fn format_verify_pr_human(report: &VerifyPrReport) -> String {
    let badge = if report.passed { "PASS" } else { "FAIL" };
    let mut lines = Vec::with_capacity(report.steps.len() + report.warnings.len() + 4);
    lines.push(format!(
        "xcloom verify pr [{badge}] (base={}, mode={}, {}/{} passed, {} failed, {} unavailable, {} skipped, {}ms)",
        report.base,
        report.execution_mode.as_str(),
        report.passed_steps,
        report.total_steps,
        report.failed_steps,
        report.unavailable_steps,
        report.skipped_steps,
        report.duration_ms
    ));
    for warning in &report.warnings {
        lines.push(format!("  [WARN] {warning}"));
    }
    for step in &report.steps {
        lines.push(format!(
            "  [{}] {} ({}ms): {}",
            step.status.tag(),
            step.name,
            step.duration_ms,
            step.summary
        ));
    }
    if !report.artifact_urls.is_empty() {
        lines.push("  artifacts:".to_string());
        for url in &report.artifact_urls {
            lines.push(format!("    {url}"));
        }
    }
    lines.join("\n")
}

fn verify_pr_failure_message(report: &VerifyPrReport) -> Option<String> {
    if report.passed {
        return None;
    }
    let bad: Vec<String> = report
        .steps
        .iter()
        .filter(|s| !s.status.is_passed())
        .map(|s| format!("{}={}", s.name, s.status.tag().to_ascii_lowercase()))
        .collect();
    Some(format!(
        "xcloom verify pr failed ({}/{} passed; {})",
        report.passed_steps,
        report.total_steps,
        bad.join(", ")
    ))
}

/// CLI entrypoint for `xcloom verify pr`.
pub async fn run_verify_pr_cmd(args: VerifyPrArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let opts: VerifyPrOptions = args.into();
    let allow_local_rules = env_truthy("XCLOOM_ALLOW_RULE_EDIT");
    let report = execute_verify_pr(&opts, allow_local_rules).await?;
    let failure = verify_pr_failure_message(&report);

    if as_json {
        crate::output::emit_json_report(
            &report,
            failure.as_deref().map(|m| ("verify_pr_failed", m)),
        )?;
    } else {
        println!("{}", format_verify_pr_human(&report));
    }

    match failure {
        Some(msg) => Err(CliError::err("verify_pr_failed", msg)),
        None => Ok(()),
    }
}

/// Deserialize MCP `xcloom_verify(action="pr")` arguments into the shared [`VerifyPrOptions`].
///
/// `allow_local_rules` is strictly ignored for `action: "pr"` — only host `XCLOOM_ALLOW_RULE_EDIT`
/// can authorize governance rule edits, preventing an agent from bypassing PR governance checks.
pub fn parse_mcp_verify_pr_options(args_obj: &Value) -> Result<(VerifyPrOptions, Vec<String>)> {
    let mut opts: VerifyPrOptions =
        serde_json::from_value(args_obj.clone()).context("parsing xcloom_verify pr arguments")?;
    opts.base = non_empty_trimmed(opts.base.as_deref());
    opts.scheme = non_empty_trimmed(opts.scheme.as_deref());
    opts.udid = non_empty_trimmed(opts.udid.as_deref());
    opts.json = true;
    if !opts.repo.is_dir() {
        bail!(
            "xcloom_verify pr: `repo_dir` '{}' does not exist or is not a directory",
            opts.repo.display()
        );
    }
    let mut extra_warnings = Vec::new();
    if args_obj.get("allow_local_rules").and_then(Value::as_bool) == Some(true) {
        extra_warnings.push(
            "allow_local_rules is ignored for xcloom_verify(action=pr); set host XCLOOM_ALLOW_RULE_EDIT=1 if authorized"
                .to_string(),
        );
    }
    Ok((opts, extra_warnings))
}

/// MCP entrypoint for `xcloom_verify` with `action: "pr"`.
pub async fn run_mcp_verify_pr(args_obj: &Value) -> Result<String> {
    let (opts, extra_warnings) = parse_mcp_verify_pr_options(args_obj)?;
    let allow_local_rules = env_truthy("XCLOOM_ALLOW_RULE_EDIT");
    let mut report = execute_verify_pr(&opts, allow_local_rules).await?;
    report.warnings.extend(extra_warnings);
    let failure = verify_pr_failure_message(&report);
    mcp_report_text(&report, failure.as_deref().map(|m| ("verify_pr_failed", m)))
}

#[cfg(test)]
#[path = "verify_pr_tests.rs"]
mod tests;
