//! `xcloom ci lint`: checks GitHub Actions workflows that call `xcloom` for setups that break or
//! waste work. [`lint_workflow`] is a pure function over one workflow's text; [`lint_workflows`]
//! reads the files.
//!
//! Rules:
//! - `products-path-hardcoded` (error): a step after `xcloom build` reads `DerivedData` or
//!   `Build/Products` paths, but that build has no `--products-dir`. Where the `.app` lands
//!   depends on the engine that ran, so such paths break when the engine changes.
//! - `pull-request-without-untrusted` (error): a workflow triggered by `pull_request` or
//!   `pull_request_target` runs `xcloom build` or `xcloom test` without `--untrusted-pr` and
//!   without `XCLOOM_UNTRUSTED_PR`.
//! - `duplicate-compile` (warning): a job runs `xcloom build` and also `xcodebuild build`,
//!   `test`, or `build-for-testing`, so the project is compiled twice.
//! - `invalid-workflow` (error): the file is not a readable workflow.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_saphyr::Spanned;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub file: String,
    /// 1-based line in `file`.
    pub line: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    pub message: String,
    pub fix: String,
}

/// Result of linting one workflow.
#[derive(Debug, Default)]
pub struct WorkflowLint {
    pub findings: Vec<Finding>,
    pub jobs: usize,
    pub xcloom_build_steps: usize,
}

#[derive(Debug, Serialize)]
pub struct CiLintReport {
    pub ok: bool,
    pub files_checked: Vec<String>,
    pub jobs_checked: usize,
    pub xcloom_build_steps: usize,
    pub errors: usize,
    pub warnings: usize,
    pub findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct Workflow {
    #[serde(rename = "on", default)]
    on: Option<Value>,
    #[serde(default)]
    env: BTreeMap<String, Value>,
    #[serde(default)]
    jobs: BTreeMap<String, Job>,
}

#[derive(Deserialize)]
struct Job {
    #[serde(default)]
    env: BTreeMap<String, Value>,
    #[serde(default)]
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    #[serde(default)]
    run: Option<Spanned<String>>,
    #[serde(default)]
    with: BTreeMap<String, Spanned<Value>>,
    #[serde(default)]
    env: BTreeMap<String, Value>,
}

/// One shell command of a `run:` block, with its words and the file line it starts on.
struct Command {
    line: u64,
    words: Vec<String>,
}

const UNTRUSTED_ENV: &str = "XCLOOM_UNTRUSTED_PR";
/// `xcodebuild` actions that compile the project.
const COMPILING_ACTIONS: &[&str] = &["build", "test", "build-for-testing"];
/// `xcodebuild` options that take no value, so a word after them can be an action.
const XCODEBUILD_SWITCHES: &[&str] = &[
    "-quiet",
    "-verbose",
    "-json",
    "-allowProvisioningUpdates",
    "-allowProvisioningDeviceRegistration",
    "-skipMacroValidation",
    "-skipPackagePluginValidation",
    "-disableAutomaticPackageResolution",
    "-onlyUsePackageVersionsFromResolvedFile",
    "-skipPackageUpdates",
    "-parallelizeTargets",
    "-hideShellScriptEnvironment",
    "-showBuildTimingSummary",
];

/// Split `run` text into commands: continuation lines are joined, comments dropped, and
/// `&&`, `||`, `;` and `|` end a command. `first_line` is the file line of the text's first line.
fn shell_commands(run: &str, first_line: u64) -> Vec<Command> {
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut start: Option<u64> = None;
    for (idx, raw) in run.lines().enumerate() {
        let line_no = first_line + idx as u64;
        let mut text = raw.trim();
        if let Some(pos) = text.find(" #") {
            text = &text[..pos];
        }
        if text.starts_with('#') {
            text = "";
        }
        let continued = text.ends_with('\\');
        let text = text.trim_end_matches('\\');
        for w in text.split_whitespace() {
            let mut w = w;
            let mut ends = matches!(w, "&&" | "||" | ";" | "|");
            if !ends && w.ends_with(';') {
                w = w.trim_end_matches(';');
                ends = true;
            } else if ends {
                w = "";
            }
            if !w.is_empty() {
                start.get_or_insert(line_no);
                words.push(w.trim_matches(['"', '\'']).to_string());
            }
            if ends && !words.is_empty() {
                out.push(Command {
                    line: start.take().unwrap_or(line_no),
                    words: std::mem::take(&mut words),
                });
            }
        }
        if !continued && !words.is_empty() {
            out.push(Command {
                line: start.take().unwrap_or(line_no),
                words: std::mem::take(&mut words),
            });
        }
    }
    if !words.is_empty() {
        out.push(Command {
            line: start.unwrap_or(first_line),
            words,
        });
    }
    out
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The `xcloom` subcommand and its arguments, if `cmd` runs `xcloom`.
fn xcloom_invocation(cmd: &Command) -> Option<(&str, &[String])> {
    let at = cmd.words.iter().position(|w| basename(w) == "xcloom")?;
    let rest = &cmd.words[at + 1..];
    let sub = rest.iter().position(|w| !w.starts_with('-'))?;
    Some((rest[sub].as_str(), &rest[sub + 1..]))
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter()
        .any(|a| a == flag || a.strip_prefix(flag).is_some_and(|r| r.starts_with('=')))
}

/// The compiling `xcodebuild` action `cmd` runs, if any.
fn xcodebuild_compile_action(cmd: &Command) -> Option<&str> {
    let at = cmd.words.iter().position(|w| basename(w) == "xcodebuild")?;
    let args = &cmd.words[at + 1..];
    args.iter().enumerate().find_map(|(i, w)| {
        let after_value = i > 0
            && args[i - 1].starts_with('-')
            && !XCODEBUILD_SWITCHES.contains(&args[i - 1].as_str());
        (!after_value && COMPILING_ACTIONS.contains(&w.as_str())).then_some(w.as_str())
    })
}

fn env_sets_untrusted(env: &BTreeMap<String, Value>) -> bool {
    match env.get(UNTRUSTED_ENV) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::String(s)) => !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        ),
        Some(_) => true,
    }
}

fn shell_sets_untrusted(cmd: &Command) -> bool {
    cmd.words.iter().any(|w| {
        w.strip_prefix(UNTRUSTED_ENV)
            .and_then(|r| r.strip_prefix('='))
            .is_some_and(|v| !matches!(v, "" | "0" | "false" | "no" | "off"))
    })
}

fn triggers_on_pull_request(on: Option<&Value>) -> bool {
    let is_pr = |s: &str| matches!(s, "pull_request" | "pull_request_target");
    match on {
        Some(Value::String(s)) => is_pr(s),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).any(is_pr),
        Some(Value::Object(m)) => m.keys().any(|k| is_pr(k)),
        _ => false,
    }
}

fn mentions_products_path(text: &str) -> bool {
    text.contains("DerivedData") || text.contains("Build/Products")
}

fn string_values(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| string_values(x, out)),
        Value::Object(m) => m.values().for_each(|x| string_values(x, out)),
        _ => {}
    }
}

/// Lint one workflow. `file` is the name printed in findings.
pub fn lint_workflow(file: &str, text: &str) -> WorkflowLint {
    let mut lint = WorkflowLint::default();
    let wf: Workflow = match serde_saphyr::from_str(text) {
        Ok(wf) => wf,
        Err(e) => {
            let line = e.location().map_or(1, |l| l.line().max(1));
            let msg = e.to_string();
            lint.findings.push(Finding {
                rule: "invalid-workflow",
                severity: Severity::Error,
                file: file.to_string(),
                line,
                job: None,
                message: format!(
                    "cannot read the workflow: {}",
                    msg.lines().next().unwrap_or("invalid YAML")
                ),
                fix: "Fix the YAML so GitHub Actions can load the workflow".to_string(),
            });
            return lint;
        }
    };
    let on_pr = triggers_on_pull_request(wf.on.as_ref());
    let workflow_untrusted = env_sets_untrusted(&wf.env);
    lint.jobs = wf.jobs.len();
    for (job_name, job) in &wf.jobs {
        lint_job(&mut lint, file, job_name, job, on_pr, workflow_untrusted);
    }
    lint.findings.sort_by_key(|f| f.line);
    lint
}

fn lint_job(
    lint: &mut WorkflowLint,
    file: &str,
    job_name: &str,
    job: &Job,
    on_pr: bool,
    workflow_untrusted: bool,
) {
    let finding = |rule, severity, line, message: String, fix: &str| Finding {
        rule,
        severity,
        file: file.to_string(),
        line,
        job: Some(job_name.to_string()),
        message,
        fix: fix.to_string(),
    };
    let mut untrusted = workflow_untrusted || env_sets_untrusted(&job.env);
    // Line of the first `xcloom build` without `--products-dir` seen so far in this job.
    let mut unplaced_build: Option<u64> = None;
    let mut first_build: Option<u64> = None;
    let mut compiles: Vec<(u64, String)> = Vec::new();
    let mut products_refs: Vec<u64> = Vec::new();
    for step in &job.steps {
        // `export` lasts for the rest of the step; a line appended to $GITHUB_ENV, for the
        // rest of the job.
        let mut step_untrusted = untrusted || env_sets_untrusted(&step.env);
        let commands = step
            .run
            .as_ref()
            .map(|r| shell_commands(&r.value, r.referenced.line()))
            .unwrap_or_default();
        for cmd in &commands {
            if shell_sets_untrusted(cmd) {
                if cmd.words.iter().any(|w| w.contains("GITHUB_ENV")) {
                    untrusted = true;
                    step_untrusted = true;
                } else if cmd.words.first().is_some_and(|w| w == "export") {
                    step_untrusted = true;
                }
            }
            if let Some((sub, args)) = xcloom_invocation(cmd) {
                let is_build = sub == "build";
                if is_build {
                    lint.xcloom_build_steps += 1;
                    first_build.get_or_insert(cmd.line);
                    if !has_flag(args, "--products-dir") {
                        unplaced_build.get_or_insert(cmd.line);
                    }
                }
                if (is_build || sub == "test")
                    && on_pr
                    && !step_untrusted
                    && !shell_sets_untrusted(cmd)
                    && !has_flag(args, "--untrusted-pr")
                {
                    lint.findings.push(finding(
                        "pull-request-without-untrusted",
                        Severity::Error,
                        cmd.line,
                        format!("`xcloom {sub}` runs on pull requests without --untrusted-pr, so pull request code runs with full repository hooks, plugins and caches"),
                        "Add --untrusted-pr to the command, or set XCLOOM_UNTRUSTED_PR: 1 in the job's env",
                    ));
                }
                if is_build {
                    continue;
                }
            }
            if let Some(action) = xcodebuild_compile_action(cmd) {
                compiles.push((cmd.line, action.to_string()));
            }
            if unplaced_build.is_some() && cmd.words.iter().any(|w| mentions_products_path(w)) {
                products_refs.push(cmd.line);
            }
        }
        if unplaced_build.is_some() {
            for v in step.with.values() {
                let mut texts = Vec::new();
                string_values(&v.value, &mut texts);
                if texts.iter().any(|t| mentions_products_path(t)) {
                    products_refs.push(v.referenced.line());
                }
            }
        }
    }
    if let Some(build_line) = unplaced_build {
        for line in products_refs {
            lint.findings.push(finding(
                "products-path-hardcoded",
                Severity::Error,
                line,
                format!("this step reads a DerivedData or Build/Products path, but `xcloom build` (line {build_line}) has no --products-dir; where the .app lands depends on the build engine"),
                "Add --products-dir build/products to `xcloom build` and read build/products/<Configuration>-<sdk>/App.app, or read `app_path` from `xcloom build --json`",
            ));
        }
    }
    if let Some(build_line) = first_build {
        for (line, action) in compiles {
            lint.findings.push(finding(
                "duplicate-compile",
                Severity::Warning,
                line,
                format!("`xcodebuild {action}` compiles the project again after `xcloom build` (line {build_line}) in the same job"),
                "Run tests with `xcloom test`, or use `xcodebuild test-without-building` against the products of one build",
            ));
        }
    }
}

/// Workflow files to lint: each path in `paths` (a file, or a directory whose `*.yml` and
/// `*.yaml` files are taken), relative paths resolved against `repo`; with no paths,
/// `<repo>/.github/workflows`. Fails when no file is found.
pub fn workflow_files(repo: &Path, paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let roots: Vec<PathBuf> = if paths.is_empty() {
        vec![repo.join(".github").join("workflows")]
    } else {
        paths
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    repo.join(p)
                }
            })
            .collect()
    };
    let mut files = Vec::new();
    for root in &roots {
        if root.is_dir() {
            // `file_type()` does not follow symlinks: a symlinked workflow is skipped, so a
            // listing never reads a file outside the directory it was pointed at.
            let mut found: Vec<PathBuf> = fs::read_dir(root)
                .with_context(|| format!("reading {}", root.display()))?
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "yml" || e == "yaml"))
                .collect();
            found.sort();
            files.extend(found);
        } else if root.is_file() {
            files.push(root.clone());
        } else {
            bail!("{} does not exist", root.display());
        }
    }
    if files.is_empty() {
        bail!(
            "no workflow files (*.yml, *.yaml) found in {}",
            roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(files)
}

/// Lint the workflow files [`workflow_files`] selects. File names in the report are relative
/// to `repo` when they are inside it.
pub fn lint_workflows(repo: &Path, paths: &[PathBuf]) -> Result<CiLintReport> {
    let files = workflow_files(repo, paths)?;
    let mut report = CiLintReport {
        ok: true,
        files_checked: Vec::new(),
        jobs_checked: 0,
        xcloom_build_steps: 0,
        errors: 0,
        warnings: 0,
        findings: Vec::new(),
    };
    for f in &files {
        let text = fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        let name = f
            .strip_prefix(repo)
            .unwrap_or(f)
            .to_string_lossy()
            .into_owned();
        let lint = lint_workflow(&name, &text);
        report.jobs_checked += lint.jobs;
        report.xcloom_build_steps += lint.xcloom_build_steps;
        report.findings.extend(lint.findings);
        report.files_checked.push(name);
    }
    report.errors = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    report.warnings = report.findings.len() - report.errors;
    report.ok = report.errors == 0;
    Ok(report)
}

#[cfg(test)]
#[path = "ci_lint_tests.rs"]
mod tests;
