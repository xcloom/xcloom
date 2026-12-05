use crate::canvas_cli::confine_mcp_out_dir;
use crate::devux::{preflight_artifact, PreflightReport};
use crate::{run_build_flow, BuildArgs};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use xcloom_canvas::{CanvasWorkspace, LayoutAuditReport};
use xcloom_core::config::home_dir;
use xcloom_core::units::{format_bytes, format_signed_bytes};
use xcloom_xray::{analyze_target_with_linkmap, diff_reports, XrayDiffReport, XrayReport};

#[cfg(feature = "cloud-server")]
const CI_URL_HELP: &str = "Build server URL (defaults to the URL saved by `xcloom login`)";
#[cfg(not(feature = "cloud-server"))]
const CI_URL_HELP: &str =
    "Build server URL (defaults to XCLOOM_URL or ~/.config/xcloom/config.json)";
#[cfg(feature = "cloud-server")]
const CI_TOKEN_HELP: &str =
    "Slot token for the build server (defaults to the token saved by `xcloom login`)";
#[cfg(not(feature = "cloud-server"))]
const CI_TOKEN_HELP: &str =
    "Slot token for the build server (defaults to XCLOOM_TOKEN or ~/.config/xcloom/config.json)";

#[derive(Subcommand)]
pub enum CiSub {
    /// Watch a GitHub repository's default branch and open PRs, build new commits, and post commit statuses (uses the `gh` CLI)
    Github {
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = "GitHub repository to watch, as owner/repo (required)"
        )]
        repo: String,
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = "Build slot to submit builds to (defaults to the slot in .xcloom.json or the saved login)"
        )]
        slot: String,
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = CI_URL_HELP
        )]
        url: String,
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = CI_TOKEN_HELP
        )]
        token: String,
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = "SSH host to tunnel through to reach the build server"
        )]
        ssh: String,
        #[arg(
            long = "fallback-config",
            help = "Fallback .xcloom.json path when checked-out repo lacks .xcloom.json and .velox.json"
        )]
        fallback_config: Option<PathBuf>,
        #[arg(
            long,
            default_value = "xcloom/ios-build",
            help = "Primary GitHub commit status context"
        )]
        context: String,
        #[arg(
            long = "also-context",
            help = "Optional secondary GitHub commit status context to mirror"
        )]
        also_context: Option<String>,
        #[arg(
            long = "allow-fork-prs",
            help = "Allow building external fork PRs under untrusted-PR script/plugin confinement (refused by default)"
        )]
        allow_fork_prs: bool,
        #[arg(
            long,
            help = "Check once, build what changed, and exit (non-zero if a build failed)"
        )]
        once: bool,
        #[arg(
            long,
            default_value_t = 30.0,
            help = "Seconds between checks when running continuously (minimum 5)"
        )]
        interval: f64,
        #[arg(
            long = "install-launchd",
            help = "Install and start a user-space macOS LaunchAgent for GitHub CI polling"
        )]
        install_launchd: bool,
        #[arg(
            long = "uninstall-launchd",
            help = "Unload and remove the macOS GitHub CI LaunchAgent"
        )]
        uninstall_launchd: bool,
        #[arg(
            long = "status-launchd",
            help = "Inspect macOS GitHub CI LaunchAgent status"
        )]
        status_launchd: bool,
    },
    /// Write one pull-request report combining App Store preflight checks, app size changes, and an optional Canvas layout audit
    Report(Box<CiReportArgs>),
    /// Check GitHub Actions workflows that call xcloom: hardcoded DerivedData/Build/Products paths, projects compiled twice, and pull-request builds without --untrusted-pr
    Lint(CiLintArgs),
}

#[derive(Args, Clone, Debug, Default)]
pub struct CiLintArgs {
    /// Workflow files or directories to check (default: .github/workflows/*.yml and *.yaml under --repo); relative paths are resolved against --repo
    pub paths: Vec<PathBuf>,
    /// Repository root
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Emit structured JSON (`ok`, `findings`, and what was checked)
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug, Default)]
pub struct CiReportArgs {
    /// Target `.ipa`, `.xcarchive`, or `.app` bundle to audit
    pub target: PathBuf,
    /// Optional baseline `.ipa`, `.xcarchive`, or `.app` for PR size/module/symbol diff
    #[arg(long)]
    pub baseline: Option<PathBuf>,
    /// Export method for ITMS-* preflight validation (`app-store`, `development`, `ad-hoc`, `enterprise`)
    #[arg(long, default_value = "app-store", value_parser = crate::args::ExportMethodValueParser { allow_strict: true })]
    pub method: String,
    /// Optional Xcode LinkMap.txt path for candidate artifact
    #[arg(long)]
    pub linkmap: Option<PathBuf>,
    /// Optional Xcode LinkMap.txt path for baseline artifact
    #[arg(long = "baseline-linkmap")]
    pub baseline_linkmap: Option<PathBuf>,
    /// Optional repository directory containing `.xcloom/canvas` for HIG layout audit
    #[arg(long, visible_alias = "canvas-repo")]
    pub repo: Option<PathBuf>,
    /// Optional Canvas node ID (e.g. `root` or `node-1`) to include Apple HIG & geometry audit
    #[arg(long = "canvas-node")]
    pub canvas_node: Option<String>,
    /// Optional maximum allowed install-size increase in bytes against `--baseline`
    #[arg(long = "max-size-delta-bytes")]
    pub max_size_delta_bytes: Option<i64>,
    /// Emit GitHub Pull Request Markdown report (default when `--json` is omitted)
    #[arg(long)]
    pub markdown: bool,
    /// Emit structured JSON report
    #[arg(long)]
    pub json: bool,
    /// Write rendered report (`--json` or Markdown) to this file path
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Exit non-zero if preflight fails, HIG audit reports errors, or size budget is exceeded
    #[arg(long = "fail-on-error")]
    pub fail_on_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiGateReport {
    #[serde(default)]
    pub ok: bool,
    pub passed: bool,
    pub target: String,
    pub method: String,
    pub preflight: PreflightReport,
    pub xray: XrayReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xray_diff: Option<XrayDiffReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canvas_audit: Option<LayoutAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas_audit_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_budget_exceeded: Option<String>,
}

/// Execute unified single-command PR CI gate (`preflight` + `xray` + optional `baseline` diff + optional `canvas` HIG audit).
pub fn evaluate_ci_gate(args: &CiReportArgs) -> Result<CiGateReport> {
    let preflight = preflight_artifact(&args.target, &args.method)?;
    let xray = analyze_target_with_linkmap(&args.target, args.linkmap.as_deref())?;
    let xray_diff = if let Some(ref base_path) = args.baseline {
        let base_rep = analyze_target_with_linkmap(base_path, args.baseline_linkmap.as_deref())?;
        Some(diff_reports(&base_rep, &xray))
    } else {
        None
    };

    let mut canvas_audit = None;
    let mut canvas_audit_error = None;
    if let Some(node_id) = args
        .canvas_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let repo_dir = args.repo.clone().unwrap_or_else(|| PathBuf::from("."));
        let ws = CanvasWorkspace::init_or_load(&repo_dir, None)?;
        canvas_audit = Some(ws.audit_node(node_id)?);
    } else if let Some(ref repo_dir) = args.repo {
        let graph_path = repo_dir.join(".xcloom/canvas/canvas_graph.json");
        match fs::symlink_metadata(&graph_path) {
            Ok(_) => match CanvasWorkspace::init_or_load(repo_dir, None).and_then(|ws| {
                let root_id = ws.graph().root_node_id.clone();
                ws.audit_node(&root_id)
            }) {
                Ok(rep) => canvas_audit = Some(rep),
                Err(err) => {
                    canvas_audit_error = Some(format!(
                        "canvas audit failed for {}: {err:#}",
                        repo_dir.display()
                    ));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                canvas_audit_error = Some(format!(
                    "failed inspecting canvas graph at {}: {e}",
                    graph_path.display()
                ));
            }
        }
    }

    let mut size_budget_exceeded = None;
    if let Some(max_delta) = args.max_size_delta_bytes {
        match xray_diff.as_ref() {
            Some(diff) => {
                if diff.delta_uncompressed_bytes > max_delta {
                    size_budget_exceeded = Some(format!(
                        "install size delta {} exceeds budget {}",
                        format_signed_bytes(diff.delta_uncompressed_bytes),
                        format_signed_bytes(max_delta)
                    ));
                }
            }
            None => {
                size_budget_exceeded = Some(format!(
                    "configured --max-size-delta-bytes budget ({}) could not be verified because baseline size diff is missing (pass --baseline <path>)",
                    format_signed_bytes(max_delta)
                ));
            }
        }
    }

    let hig_has_error = canvas_audit
        .as_ref()
        .is_some_and(|a| a.issues.iter().any(|i| i.severity == "error"));
    let passed = preflight.ok
        && !hig_has_error
        && canvas_audit_error.is_none()
        && size_budget_exceeded.is_none();

    Ok(CiGateReport {
        ok: passed,
        passed,
        target: args.target.display().to_string(),
        method: preflight.method.clone(),
        preflight,
        xray,
        xray_diff,
        canvas_audit,
        canvas_audit_error,
        size_budget_exceeded,
    })
}

/// Render a GitHub-flavored Pull Request comment Markdown report from [`CiGateReport`].
pub fn render_ci_gate_markdown(rep: &CiGateReport) -> String {
    let badge = if rep.passed { "PASS" } else { "FAIL" };
    let mut md = String::new();
    md.push_str(&format!(
        "## XCLoom PR Gate Report — `{badge}`\n\n\
         - **Artifact**: `{}` (`{}` v{} #{})\n\
         - **Export Method**: `{}`\n\n",
        rep.target,
        if rep.preflight.bundle_id.is_empty() {
            &rep.xray.bundle_id
        } else {
            &rep.preflight.bundle_id
        },
        rep.preflight.short_version,
        rep.preflight.build_version,
        rep.method
    ));

    if let Some(ref budget_msg) = rep.size_budget_exceeded {
        md.push_str(&format!("> **Size Budget Alert**: {budget_msg}\n\n"));
    }
    if let Some(ref canvas_err) = rep.canvas_audit_error {
        md.push_str(&format!("> **Canvas Audit Error**: {canvas_err}\n\n"));
    }

    // 1. Preflight summary
    let pre_err_cnt = rep
        .preflight
        .issues
        .iter()
        .filter(|i| i.severity == "error")
        .count();
    let pre_warn_cnt = rep
        .preflight
        .issues
        .iter()
        .filter(|i| i.severity != "error")
        .count();
    md.push_str(&format!(
        "### 1. Offline `ITMS-*` Preflight (`{}` — {} passed, {} errors, {} warnings)\n\n",
        if rep.preflight.ok { "PASS" } else { "FAIL" },
        rep.preflight.checks_passed,
        pre_err_cnt,
        pre_warn_cnt
    ));
    if !rep.preflight.issues.is_empty() {
        md.push_str("| Severity | Code | Detail |\n| --- | --- | --- |\n");
        for iss in &rep.preflight.issues {
            md.push_str(&format!(
                "| `{}` | `{}` | {} |\n",
                iss.severity.to_ascii_uppercase(),
                iss.code,
                iss.message.replace('|', "\\|")
            ));
        }
        md.push('\n');
    }

    // 2. Binary X-Ray & Diff summary
    md.push_str("### 2. Binary X-Ray & Dead-Code Audit\n\n");
    if let Some(ref diff) = rep.xray_diff {
        md.push_str("| Metric | Baseline | Candidate | Delta |\n| --- | ---: | ---: | ---: |\n");
        md.push_str(&format!(
            "| Uncompressed Install Size | {} | {} | {} ({:+.2}%) |\n",
            format_bytes(diff.baseline_uncompressed_bytes),
            format_bytes(diff.candidate_uncompressed_bytes),
            format_signed_bytes(diff.delta_uncompressed_bytes),
            diff.delta_uncompressed_pct
        ));
        md.push_str(&format!(
            "| Compressed Download Size | {} | {} | {} |\n",
            format_bytes(diff.baseline_compressed_bytes),
            format_bytes(diff.candidate_compressed_bytes),
            format_signed_bytes(diff.delta_compressed_bytes)
        ));
        md.push_str(&format!(
            "| Static Initializers | {} | {} | {:+} |\n\n",
            diff.baseline_static_initializers,
            diff.candidate_static_initializers,
            diff.candidate_static_initializers as i64 - diff.baseline_static_initializers as i64
        ));
        if !diff.module_deltas.is_empty() {
            md.push_str("**Top Module Deltas:**\n\n| Module | Delta |\n| --- | ---: |\n");
            for (m, d) in diff.module_deltas.iter().take(6) {
                md.push_str(&format!(
                    "| `{}` | {} |\n",
                    m.replace('|', "\\|"),
                    format_signed_bytes(*d)
                ));
            }
            md.push('\n');
        }
    } else {
        md.push_str("| Metric | Value |\n| --- | ---: |\n");
        md.push_str(&format!(
            "| Uncompressed Install Size | {} |\n",
            format_bytes(rep.xray.uncompressed_bytes)
        ));
        md.push_str(&format!(
            "| Compressed Download Size | {} |\n",
            format_bytes(rep.xray.compressed_bytes)
        ));
        md.push_str(&format!(
            "| Unreferenced Code Candidates (static, not proof) | {} (up to {}) |\n",
            rep.xray.dead_strip.dead_function_count,
            format_bytes(rep.xray.dead_strip.estimated_reclaimable_code_bytes)
        ));
        md.push_str(&format!(
            "| Unreferenced `Assets.car` Facets | {} ({}) |\n",
            rep.xray.dead_strip.unused_car_facet_count,
            format_bytes(rep.xray.dead_strip.unused_car_facet_bytes)
        ));
        md.push_str(&format!(
            "| Unreferenced `.symbolset` Vector Glyphs | {} ({}) |\n\n",
            rep.xray.dead_strip.unused_vector_glyph_count,
            format_bytes(rep.xray.dead_strip.unused_vector_glyph_bytes)
        ));
    }

    // 3. Optional Canvas HIG & Geometry Audit
    if let Some(ref audit) = rep.canvas_audit {
        md.push_str(&format!(
            "### 3. Canvas Apple HIG & Layout Audit (`{}` — Score `{}/100` on `{}`)\n\n",
            if audit.passed { "PASS" } else { "WARN/FAIL" },
            audit.score,
            audit.node_id
        ));
        if !audit.issues.is_empty() {
            md.push_str("| Severity | Rule | Element | Issue | Suggested Fix |\n| --- | --- | --- | --- | --- |\n");
            for iss in &audit.issues {
                md.push_str(&format!(
                    "| `{}` | `{}` | `{}` | {} | {} |\n",
                    iss.severity.to_ascii_uppercase(),
                    iss.code,
                    iss.element_id.as_deref().unwrap_or("-"),
                    iss.message.replace('|', "\\|"),
                    iss.suggestion.replace('|', "\\|")
                ));
            }
            md.push('\n');
        }
    }

    md
}

pub fn run_ci_report_cmd(args: &CiReportArgs) -> Result<()> {
    let rep = evaluate_ci_gate(args)?;
    let rendered = if args.json {
        serde_json::to_string_pretty(&rep)?
    } else {
        render_ci_gate_markdown(&rep)
    };

    if let Some(ref out_p) = args.out {
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_p, &rendered)
            .with_context(|| format!("writing CI report to {}", out_p.display()))?;
    }

    let failure = (args.fail_on_error && !rep.passed)
        .then_some("xcloom ci report gate failed (see errors above)");
    if let (true, Some(msg)) = (args.json, failure) {
        crate::output::emit_json_report(&rep, Some(("ci_gate_failed", msg)))?;
    } else if args.json {
        crate::emit_json_line(rendered);
    } else {
        print!("{rendered}");
    }

    if let Some(msg) = failure {
        return Err(crate::output::CliError::err("ci_gate_failed", msg));
    }
    Ok(())
}

fn render_ci_lint_text(rep: &xcloom_core::ci_lint::CiLintReport) -> String {
    let mut s = String::new();
    for f in &rep.findings {
        let severity = match f.severity {
            xcloom_core::ci_lint::Severity::Error => "error",
            xcloom_core::ci_lint::Severity::Warning => "warning",
        };
        let job = f
            .job
            .as_deref()
            .map(|j| format!(" (job {j})"))
            .unwrap_or_default();
        s.push_str(&format!(
            "{}:{}: {severity} [{}]{job} {}\n  fix: {}\n",
            f.file, f.line, f.rule, f.message, f.fix
        ));
    }
    s.push_str(&format!(
        "checked {} workflow file(s), {} job(s), {} `xcloom build` step(s): {} error(s), {} warning(s)\n",
        rep.files_checked.len(),
        rep.jobs_checked,
        rep.xcloom_build_steps,
        rep.errors,
        rep.warnings
    ));
    s
}

pub fn run_ci_lint_cmd(args: &CiLintArgs) -> Result<()> {
    let rep = xcloom_core::ci_lint::lint_workflows(&args.repo, &args.paths)?;
    let failure = (!rep.ok).then(|| {
        format!(
            "xcloom ci lint found {} error(s) in {} workflow file(s)",
            rep.errors,
            rep.files_checked.len()
        )
    });
    if args.json {
        crate::output::emit_json_report(&rep, failure.as_deref().map(|m| ("ci_lint_failed", m)))?;
    } else {
        print!("{}", render_ci_lint_text(&rep));
    }
    if let Some(msg) = failure {
        return Err(crate::output::CliError::err("ci_lint_failed", msg));
    }
    Ok(())
}

/// Resolves an MCP-supplied workflow path strictly inside `repo`: an agent must not read files
/// outside the repository it was pointed at. Absolute paths are accepted only when they lie
/// under `repo`; `..` components and symlinks that leave `repo` are refused.
fn confine_mcp_lint_path(repo: &std::path::Path, raw: &std::path::Path) -> Result<PathBuf> {
    let rel = if raw.is_absolute() {
        let repo_real = std::fs::canonicalize(repo)
            .with_context(|| format!("xcloom_ci: resolving repo_dir {}", repo.display()))?;
        let raw_real = std::fs::canonicalize(raw)
            .with_context(|| format!("xcloom_ci: resolving path {}", raw.display()))?;
        match raw_real.strip_prefix(&repo_real) {
            Ok(rel) if !rel.as_os_str().is_empty() => rel.to_path_buf(),
            _ => bail!(
                "xcloom_ci: path {} is outside repo_dir {}",
                raw.display(),
                repo.display()
            ),
        }
    } else {
        raw.to_path_buf()
    };
    xcloom_core::fs_safe::confined_join(repo, &rel).with_context(|| {
        format!(
            "xcloom_ci: path {} must stay inside repo_dir",
            raw.display()
        )
    })
}

/// `xcloom_ci` with `action: "lint"`: the same options as `xcloom ci lint`, with every path
/// confined to `repo_dir`.
fn ci_lint_args_from_mcp(args_obj: &Value) -> Result<CiLintArgs> {
    let paths = match args_obj.get("paths") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str().map(PathBuf::from).ok_or_else(|| {
                    anyhow::anyhow!("xcloom_ci: `paths` must be an array of strings")
                })
            })
            .collect::<Result<_>>()?,
        Some(_) => bail!("xcloom_ci: `paths` must be an array of strings"),
    };
    let repo = args_obj["repo_dir"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let paths = paths
        .iter()
        .map(|p: &PathBuf| confine_mcp_lint_path(&repo, p))
        .collect::<Result<Vec<_>>>()?;
    Ok(CiLintArgs {
        paths,
        repo,
        json: true,
    })
}

pub fn run_mcp_ci(args_obj: &Value) -> Result<String> {
    match args_obj["action"].as_str().unwrap_or("report") {
        "report" => {}
        "lint" => {
            let args = ci_lint_args_from_mcp(args_obj)?;
            let rep = xcloom_core::ci_lint::lint_workflows(&args.repo, &args.paths)?;
            return Ok(serde_json::to_string_pretty(&rep)?);
        }
        other => bail!("xcloom_ci: unknown action `{other}` (expected report or lint)"),
    }
    let target_s = args_obj["target"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("xcloom_ci requires non-empty `target`"))?;
    let repo_opt = args_obj["repo_dir"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let confine_base = repo_opt.clone().unwrap_or_else(|| PathBuf::from("."));
    let confined_out = match args_obj["out"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw_out) => Some(confine_mcp_out_dir(&confine_base, raw_out)?),
        None => None,
    };
    let args = CiReportArgs {
        target: PathBuf::from(target_s),
        baseline: args_obj["baseline"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from),
        method: args_obj["method"]
            .as_str()
            .unwrap_or("app-store")
            .to_string(),
        linkmap: args_obj["linkmap"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from),
        baseline_linkmap: args_obj["baseline_linkmap"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from),
        repo: repo_opt,
        canvas_node: args_obj["canvas_node"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(String::from),
        max_size_delta_bytes: args_obj["max_size_delta_bytes"].as_i64(),
        markdown: args_obj["markdown"].as_bool().unwrap_or(false),
        json: !args_obj["markdown"].as_bool().unwrap_or(false),
        out: confined_out,
        fail_on_error: args_obj["fail_on_error"].as_bool().unwrap_or(false),
    };
    let rep = evaluate_ci_gate(&args)?;
    if let Some(ref out_p) = args.out {
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let body = if args.markdown {
            render_ci_gate_markdown(&rep)
        } else {
            serde_json::to_string_pretty(&rep)?
        };
        fs::write(out_p, body)?;
    }
    if args.fail_on_error && !rep.passed {
        bail!("xcloom_ci gate failed");
    }
    if args.markdown {
        Ok(render_ci_gate_markdown(&rep))
    } else {
        Ok(serde_json::to_string_pretty(&rep)?)
    }
}

pub fn find_gh_bin() -> Result<String> {
    for cand in ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"] {
        if Path::new(cand).is_file() {
            return Ok(cand.to_string());
        }
    }
    bail!("xcloom ci: GitHub CLI (gh) not found")
}

fn gh_command(gh: &str) -> Command {
    let mut cmd = Command::new(gh);
    let has_gh_tok = std::env::var("GH_TOKEN")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
        || std::env::var("GITHUB_TOKEN")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
    if !has_gh_tok
        && let Ok(xc_tok) = std::env::var("XCLOOM_GITHUB_TOKEN")
        && !xc_tok.trim().is_empty()
    {
        cmd.env("GH_TOKEN", xc_tok.trim());
    }
    cmd
}

pub fn gh_json(gh: &str, endpoint: &str) -> Result<Value> {
    let out = gh_command(gh).args(["api", endpoint]).output()?;
    if !out.status.success() {
        bail!(
            "gh api {endpoint} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

pub fn is_apple_relevant_file(f: &str) -> bool {
    let lower = f.to_ascii_lowercase();
    let apple_exts = [
        ".swift",
        ".m",
        ".mm",
        ".h",
        ".hpp",
        ".c",
        ".cc",
        ".cpp",
        ".metal",
        ".plist",
        ".entitlements",
        ".storyboard",
        ".xib",
        ".xcstrings",
        ".strings",
        ".stringsdict",
        ".pbxproj",
        ".xcscheme",
        ".xcconfig",
    ];
    if apple_exts.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    if lower.contains(".xcodeproj/")
        || lower.contains(".xcworkspace/")
        || lower.contains(".xcassets/")
        || lower.starts_with("ios/")
        || lower.starts_with("apple/")
        || lower.starts_with("macos/")
        || lower.starts_with("watchos/")
    {
        return true;
    }
    let base = f.rsplit('/').next().unwrap_or(f);
    matches!(
        base,
        "Package.swift"
            | "Package.resolved"
            | "Podfile"
            | "Podfile.lock"
            | "Project.swift"
            | "project.yml"
            | ".xcloom.json"
            | ".velox.json"
    )
}

pub fn format_github_ci_status_description(res: &Value) -> String {
    let ok = res["status"] == "succeeded";
    let tot = res["total_seconds"].as_f64().unwrap_or(0.0);
    let q_opt = res["queue_seconds"].as_f64();
    let prep_opt = res["prep_seconds"]
        .as_f64()
        .or_else(|| res["extra"]["prep_seconds"].as_f64());
    let arch_opt = res["archive_seconds"].as_f64();
    let pct = res["cache_hit_rate"]
        .as_f64()
        .map(|r| format!("{:.0}% cache", r * 100.0))
        .unwrap_or_else(|| "n/a".into());
    let wid = res["worker_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("worker");

    let has_stages = q_opt.is_some() || prep_opt.is_some() || arch_opt.is_some();
    let raw = if ok {
        if has_stages {
            format!(
                "{tot:.1}s (q {:.1}s + prep {:.1}s + build {:.1}s, {pct}) on {wid}",
                q_opt.unwrap_or(0.0),
                prep_opt.unwrap_or(0.0),
                arch_opt.unwrap_or(tot)
            )
        } else {
            format!("{tot:.1}s ({pct}) on {wid}")
        }
    } else if has_stages {
        format!(
            "failed in {tot:.1}s (q {:.1}s + prep {:.1}s + build {:.1}s) on {wid}",
            q_opt.unwrap_or(0.0),
            prep_opt.unwrap_or(0.0),
            arch_opt.unwrap_or(tot)
        )
    } else {
        format!("failed after {tot:.1}s on {wid}")
    };
    raw.chars().take(140).collect()
}

pub fn post_gh_status(
    gh: &str,
    repo: &str,
    sha: &str,
    state: &str,
    desc: &str,
    context: &str,
    also_context: Option<&str>,
) -> Result<()> {
    let short_desc: String = desc.chars().take(140).collect();
    let primary_ctx = if context.trim().is_empty() {
        "xcloom/ios-build"
    } else {
        context.trim()
    };
    let endpoint = format!("repos/{repo}/statuses/{sha}");
    let mut errors = Vec::new();
    for ctx in std::iter::once(primary_ctx).chain(
        also_context
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != primary_ctx),
    ) {
        let output = gh_command(gh)
            .args([
                "api",
                "-X",
                "POST",
                &endpoint,
                "-f",
                &format!("state={state}"),
                "-f",
                &format!("context={ctx}"),
                "-f",
                &format!("description={short_desc}"),
            ])
            .output()
            .with_context(|| {
                format!(
                    "running `{gh}` to post GitHub status '{state}' for context '{ctx}' on {endpoint}"
                )
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            errors.push(format!(
                "context '{ctx}' ({}): {}",
                output.status,
                if stderr.is_empty() {
                    "no stderr output"
                } else {
                    stderr
                }
            ));
        }
    }
    if !errors.is_empty() {
        bail!(
            "failed to post GitHub commit status '{state}' for {repo}@{}: {}",
            &sha[..sha.len().min(9)],
            errors.join("; ")
        );
    }
    Ok(())
}

/// Zero-trust external fork PR detector (`redteam` #13).
/// Returns `true` when `head.repo` is `null`/missing (deleted fork), `head.repo.fork == true`,
/// or `head.repo.full_name != base.repo.full_name` (or mismatches `expected_repo`).
pub fn is_external_fork_pr(pr: &Value, expected_repo: &str) -> bool {
    let Some(head_repo) = pr.get("head").and_then(|h| h.get("repo")) else {
        return true;
    };
    if head_repo.is_null() {
        return true;
    }
    if head_repo.get("fork").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let head_full = head_repo
        .get("full_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let base_full = pr
        .get("base")
        .and_then(|b| b.get("repo"))
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (Some(hf), Some(bf)) = (head_full, base_full) else {
        return true;
    };
    if !hf.eq_ignore_ascii_case(bf) {
        return true;
    }
    let exp = expected_repo.trim();
    if !exp.is_empty() && !hf.eq_ignore_ascii_case(exp) {
        return true;
    }
    false
}

/// Evaluate whether a pull request is permitted to build under the configured fork policy.
/// Returns `Ok(true)` (`untrusted_pr = true`) when `pr` is an external fork and `allow_fork_prs` is enabled,
/// `Ok(false)` (`untrusted_pr = false`) for trusted same-repo PRs, or `Err` when a fork PR is refused by default.
pub fn evaluate_pr_fork_policy(
    pr: &Value,
    expected_repo: &str,
    allow_fork_prs: bool,
) -> Result<bool> {
    if !is_external_fork_pr(pr, expected_repo) {
        return Ok(false);
    }
    if allow_fork_prs {
        return Ok(true);
    }
    let pr_num = pr.get("number").and_then(Value::as_u64).unwrap_or(0);
    let head_desc = pr
        .get("head")
        .and_then(|h| h.get("repo"))
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str)
        .unwrap_or("<null-or-deleted-fork>");
    bail!(
        "refusing external fork PR #{pr_num} from '{head_desc}' by default (zero-trust): pass `--allow-fork-prs` to build fork PRs under untrusted-PR script/plugin confinement"
    )
}

pub fn launchd_label_for_repo(repo: &str) -> String {
    if repo.trim().is_empty() {
        "dev.xcloom.ci-github".to_string()
    } else {
        let slug: String = repo
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        format!("dev.xcloom.ci-github.{slug}")
    }
}

#[allow(clippy::too_many_arguments)]
pub fn write_github_ci_launchd_plist_in_dir(
    agents_dir: &Path,
    exe_path: &Path,
    repo: &str,
    slot: &str,
    url: &str,
    token: &str,
    ssh: &str,
    fallback_config: Option<&Path>,
    context: &str,
    also_context: Option<&str>,
    allow_fork_prs: bool,
    interval: f64,
) -> Result<PathBuf> {
    if repo.trim().is_empty() {
        bail!("`--install-launchd` requires `--repo <owner/repo>`");
    }
    if !token.trim().is_empty() {
        #[cfg(feature = "cloud-server")]
        const INLINE_TOKEN_ERR: &str = "refusing inline `--token` when installing LaunchAgent (`ProgramArguments` and `ps` are readable by local processes): store cluster credentials via `xcloom login` (`0600` config) and set `GITHUB_TOKEN` / `XCLOOM_GITHUB_TOKEN` (and optional `XCLOOM_TOKEN`) in a `0600`-restricted LaunchAgent `EnvironmentVariables` dictionary or Keychain";
        #[cfg(not(feature = "cloud-server"))]
        const INLINE_TOKEN_ERR: &str = "refusing inline `--token` when installing LaunchAgent (`ProgramArguments` and `ps` are readable by local processes): store credentials in `~/.config/xcloom/config.json` (`0600`) and set `GITHUB_TOKEN` / `XCLOOM_GITHUB_TOKEN` (and optional `XCLOOM_TOKEN`) in a `0600`-restricted LaunchAgent `EnvironmentVariables` dictionary or Keychain";
        bail!("{INLINE_TOKEN_ERR}");
    }

    if let Ok(dm) = fs::symlink_metadata(agents_dir)
        && dm.file_type().is_symlink()
    {
        bail!(
            "refusing symlinked LaunchAgents directory '{}'",
            agents_dir.display()
        );
    }
    fs::create_dir_all(agents_dir)?;

    let label = launchd_label_for_repo(repo);
    let plist_path = agents_dir.join(format!("{label}.plist"));
    if let Ok(pm) = fs::symlink_metadata(&plist_path)
        && pm.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked LaunchAgent plist '{}'",
            plist_path.display()
        );
    }

    let mut prog_args = vec![
        exe_path.to_string_lossy().into_owned(),
        "ci".into(),
        "github".into(),
        "--repo".into(),
        repo.trim().to_string(),
        "--context".into(),
        context.to_string(),
        "--interval".into(),
        format!("{}", interval.max(5.0)),
    ];
    if !slot.is_empty() {
        prog_args.extend(["--slot".into(), slot.to_string()]);
    }
    if !url.is_empty() {
        prog_args.extend(["--url".into(), url.to_string()]);
    }
    if !ssh.is_empty() {
        prog_args.extend(["--ssh".into(), ssh.to_string()]);
    }
    if let Some(fb) = fallback_config {
        let canon_fb = fs::canonicalize(fb)
            .with_context(|| format!("canonicalizing `--fallback-config` '{}'", fb.display()))?;
        if !canon_fb.is_file() {
            bail!(
                "`--fallback-config` '{}' is not a regular file",
                canon_fb.display()
            );
        }
        prog_args.extend([
            "--fallback-config".into(),
            canon_fb.to_string_lossy().into_owned(),
        ]);
    }
    if let Some(ac) = also_context.filter(|s| !s.trim().is_empty()) {
        prog_args.extend(["--also-context".into(), ac.trim().to_string()]);
    }
    if allow_fork_prs {
        prog_args.push("--allow-fork-prs".into());
    }

    let mut dict = plist::Dictionary::new();
    dict.insert("Label".into(), plist::Value::String(label.clone()));
    dict.insert(
        "ProgramArguments".into(),
        plist::Value::Array(prog_args.into_iter().map(plist::Value::String).collect()),
    );
    dict.insert("RunAtLoad".into(), plist::Value::Boolean(true));
    dict.insert("KeepAlive".into(), plist::Value::Boolean(true));

    let mut xml_bytes = Vec::new();
    plist::Value::Dictionary(dict)
        .to_writer_xml(&mut xml_bytes)
        .context("serializing LaunchAgent plist XML")?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = agents_dir.join(format!(".{label}.plist.tmp.{}.{nonce}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp_path).with_context(|| {
        format!(
            "creating temporary LaunchAgent plist '{}'",
            tmp_path.display()
        )
    })?;
    f.write_all(&xml_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    crate::durable::sync_to_disk(&f)?;
    drop(f);

    if let Err(e) = fs::rename(&tmp_path, &plist_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "atomically renaming LaunchAgent plist into '{}'",
                plist_path.display()
            )
        });
    }
    Ok(plist_path)
}

#[allow(clippy::too_many_arguments)]
pub fn manage_github_ci_launchd(
    repo: &str,
    slot: &str,
    url: &str,
    token: &str,
    ssh: &str,
    fallback_config: Option<&Path>,
    context: &str,
    also_context: Option<&str>,
    allow_fork_prs: bool,
    interval: f64,
    install: bool,
    uninstall: bool,
    status: bool,
) -> Result<()> {
    let agents_dir = home_dir().join("Library").join("LaunchAgents");
    let label = launchd_label_for_repo(repo);
    let plist_path = agents_dir.join(format!("{label}.plist"));

    if status {
        println!(
            "xcloom ci github launchd: label={} installed={} plist={}",
            label,
            plist_path.is_file(),
            plist_path.display()
        );
        return Ok(());
    }
    if uninstall {
        if plist_path.is_file() {
            let _ = Command::new("/bin/launchctl")
                .args(["unload", &plist_path.to_string_lossy()])
                .output();
            fs::remove_file(&plist_path)?;
        }
        println!("xcloom ci github launchd: uninstalled {label}");
        return Ok(());
    }
    if install {
        let exe = std::env::current_exe()
            .context("resolving the xcloom executable path for the LaunchAgent")?;
        let written = write_github_ci_launchd_plist_in_dir(
            &agents_dir,
            &exe,
            repo,
            slot,
            url,
            token,
            ssh,
            fallback_config,
            context,
            also_context,
            allow_fork_prs,
            interval,
        )?;
        let load = Command::new("/bin/launchctl")
            .args(["load", "-w", &written.to_string_lossy()])
            .output();
        check_launchctl_load(load, &written)?;
        println!("xcloom ci github launchd: installed {}", written.display());
    }
    Ok(())
}

/// `launchctl load` can exit 0 while printing `Load failed: ...`, so both the exit status and
/// stderr decide whether the job was really loaded.
fn check_launchctl_load(load: std::io::Result<std::process::Output>, plist: &Path) -> Result<()> {
    let out = load.with_context(|| format!("running launchctl load for {}", plist.display()))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr = stderr.trim();
    let reported_failure = stderr.to_ascii_lowercase().contains("load failed")
        || stderr.to_ascii_lowercase().contains("error");
    if !out.status.success() || reported_failure {
        bail!(
            "launchctl load failed for {} ({}): {}; the plist was written but the job is not running",
            plist.display(),
            out.status,
            if stderr.is_empty() { "no output" } else { stderr }
        );
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct GithubCiBuildTarget {
    key: String,
    sha: String,
    label: String,
    files: Vec<String>,
    pr_num: Option<u64>,
    untrusted_pr: bool,
}

/// Strictly validate a GitHub `--repo` argument as two path-safe segments `<owner>/<name>`.
/// Rejects empty values, leading/trailing `/`, backslashes, `..`, `.`, extra slashes, and any
/// character outside ASCII `[A-Za-z0-9._-]`.
pub(crate) fn validate_github_repo_slug(raw: &str) -> Result<(&str, &str)> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains("..")
    {
        bail!(
            "invalid `--repo` '{raw}': expected `<owner>/<name>` with two path-safe ASCII [A-Za-z0-9._-] segments"
        );
    }
    let mut parts = raw.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        bail!("invalid `--repo` '{raw}': expected `<owner>/<name>` with exactly two segments");
    };
    for seg in [owner, name] {
        if seg.is_empty()
            || seg.len() > 100
            || seg == "."
            || seg == ".."
            || seg.contains("..")
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            bail!(
                "invalid `--repo` '{raw}': segment '{seg}' must be 1..=100 ASCII [A-Za-z0-9._-] chars without '..'"
            );
        }
    }
    Ok((owner, name))
}

/// Resolve and verify that the GitHub CI checkout directory for `repo` stays strictly confined
/// inside `ci_repos_dir` (refusing symlinks and path traversal before any git command runs).
pub(crate) fn resolve_ci_repo_checkout_dir(ci_repos_dir: &Path, repo: &str) -> Result<PathBuf> {
    let (owner, name) = validate_github_repo_slug(repo)?;
    fs::create_dir_all(ci_repos_dir)?;
    let base_real = fs::canonicalize(ci_repos_dir)
        .with_context(|| format!("canonicalizing ci-repos dir {}", ci_repos_dir.display()))?;
    let dirname = format!("{owner}__{name}");
    let mut comps = Path::new(&dirname).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    ) {
        bail!("invalid CI checkout directory name '{dirname}' derived from --repo '{repo}'");
    }
    let checkout_dir = base_real.join(&dirname);
    if let Ok(sm) = fs::symlink_metadata(&checkout_dir) {
        if sm.file_type().is_symlink() {
            bail!(
                "refusing symlinked CI checkout directory '{}'",
                checkout_dir.display()
            );
        }
        let real = fs::canonicalize(&checkout_dir)
            .with_context(|| format!("canonicalizing CI checkout {}", checkout_dir.display()))?;
        if !real.starts_with(&base_real) || real == base_real {
            bail!(
                "CI checkout path '{}' escapes ci-repos directory '{}'",
                real.display(),
                base_real.display()
            );
        }
        return Ok(real);
    }
    if checkout_dir.parent() != Some(base_real.as_path())
        || !checkout_dir.starts_with(&base_real)
        || checkout_dir == base_real
    {
        bail!(
            "CI checkout path '{}' escapes ci-repos directory '{}'",
            checkout_dir.display(),
            base_real.display()
        );
    }
    Ok(checkout_dir)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_github_ci_once(
    repo: &str,
    slot: &str,
    url: &str,
    token: &str,
    ssh: &str,
    fallback_config: Option<&Path>,
    context: &str,
    also_context: Option<&str>,
    allow_fork_prs: bool,
) -> Result<bool> {
    if repo.trim().is_empty() {
        bail!("xcloom ci github requires `--repo <owner/repo>`");
    }
    let (owner, name) = validate_github_repo_slug(repo)?;
    let gh = find_gh_bin()?;
    let slug = format!("{owner}_{name}");
    let state_path = xcloom_core::cache_root::home_state_dir().join(format!("ci-{slug}.json"));
    let ci_repos_dir = xcloom_core::cache_root::cache_root().join("ci-repos");
    fs::create_dir_all(&ci_repos_dir)?;
    let _ = resolve_ci_repo_checkout_dir(&ci_repos_dir, repo)?;

    let mut built_map: BTreeMap<String, String> = fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| serde_json::from_value(v["targets"].clone()).ok())
        .unwrap_or_default();

    let repo_info = gh_json(&gh, &format!("repos/{repo}"))?;
    let default_branch = repo_info["default_branch"]
        .as_str()
        .unwrap_or("main")
        .to_string();
    let main_commit = gh_json(&gh, &format!("repos/{repo}/commits/{default_branch}"))?;
    let pulls = gh_json(&gh, &format!("repos/{repo}/pulls?state=open&per_page=20"))?;

    let mut targets: Vec<GithubCiBuildTarget> = Vec::new();
    let main_sha = main_commit["sha"].as_str().unwrap_or("").to_string();
    let main_files: Vec<String> = main_commit["files"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x["filename"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if !main_sha.is_empty() {
        targets.push(GithubCiBuildTarget {
            key: format!("branch:{default_branch}"),
            sha: main_sha,
            label: default_branch.clone(),
            files: main_files,
            pr_num: None,
            untrusted_pr: false,
        });
    }

    if let Some(arr) = pulls.as_array() {
        for pr in arr {
            let Some(num) = pr["number"].as_u64() else {
                continue;
            };
            let Some(sha) = pr["head"]["sha"].as_str().filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            let untrusted_pr = match evaluate_pr_fork_policy(pr, repo, allow_fork_prs) {
                Ok(flag) => flag,
                Err(refusal) => {
                    let refused_key = format!("refused_fork_pr:{num}");
                    if built_map.get(&refused_key).map(String::as_str) != Some(sha) {
                        eprintln!("xcloom ci: {} (sha={})", refusal, &sha[..sha.len().min(9)]);
                        built_map.insert(refused_key, sha.to_string());
                    }
                    continue;
                }
            };
            let files_val = gh_json(&gh, &format!("repos/{repo}/pulls/{num}/files?per_page=100"))
                .unwrap_or_else(|_| json!([]));
            let files: Vec<String> = files_val
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x["filename"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            targets.push(GithubCiBuildTarget {
                key: format!("pr:{num}"),
                sha: sha.to_string(),
                label: format!("PR #{num}"),
                files,
                pr_num: Some(num),
                untrusted_pr,
            });
        }
    }

    let mut any_failed = false;
    let mut status_errors: Vec<String> = Vec::new();
    for target in targets {
        let GithubCiBuildTarget {
            key,
            sha,
            label,
            files,
            pr_num,
            untrusted_pr,
        } = target;
        if built_map.get(&key) == Some(&sha) {
            continue;
        }
        let relevant = files.is_empty() || files.iter().any(|f| is_apple_relevant_file(f));
        if !relevant {
            built_map.insert(key, sha.clone());
            println!(
                "xcloom ci: skip {label} ({}): no iOS files touched",
                &sha[..sha.len().min(9)]
            );
            continue;
        }

        println!(
            "xcloom ci: building {repo} {label} ({}{})...",
            &sha[..sha.len().min(9)],
            if untrusted_pr {
                ", untrusted-fork-pr"
            } else {
                ""
            }
        );
        if let Err(err) = post_gh_status(
            &gh,
            repo,
            &sha,
            "pending",
            &format!("Building {label} via XCLoom..."),
            context,
            also_context,
        ) {
            any_failed = true;
            eprintln!("xcloom ci: {err:#}");
            status_errors.push(format!("{err:#}"));
        }

        let checkout_dir = resolve_ci_repo_checkout_dir(&ci_repos_dir, repo)?;
        if !checkout_dir.join(".git").exists() {
            let st = gh_command(&gh)
                .args([
                    "repo",
                    "clone",
                    repo,
                    &checkout_dir.to_string_lossy(),
                    "--",
                    "--depth",
                    "1",
                    "--quiet",
                ])
                .status()?;
            if !st.success() {
                any_failed = true;
                if let Err(err) = post_gh_status(
                    &gh,
                    repo,
                    &sha,
                    "failure",
                    "Failed to clone repository",
                    context,
                    also_context,
                ) {
                    eprintln!("xcloom ci: {err:#}");
                    status_errors.push(format!("{err:#}"));
                }
                continue;
            }
        }
        if let Some(num) = pr_num {
            let pr_ref = format!("refs/pull/{num}/head");
            let fetched = Command::new("git")
                .args([
                    "-C",
                    &checkout_dir.to_string_lossy(),
                    "fetch",
                    "--depth",
                    "1",
                    "origin",
                    &pr_ref,
                ])
                .output();
            if fetched.map(|o| !o.status.success()).unwrap_or(true) {
                let _ = Command::new("git")
                    .args([
                        "-C",
                        &checkout_dir.to_string_lossy(),
                        "fetch",
                        "--depth",
                        "1",
                        "origin",
                        &sha,
                    ])
                    .output();
            }
        } else {
            let _ = Command::new("git")
                .args([
                    "-C",
                    &checkout_dir.to_string_lossy(),
                    "fetch",
                    "--depth",
                    "1",
                    "origin",
                    &sha,
                ])
                .output();
        }
        if let Err(clean_msg) = checkout_and_clean_ci_repo(&checkout_dir, &sha) {
            any_failed = true;
            if let Err(err) = post_gh_status(
                &gh,
                repo,
                &sha,
                "failure",
                &clean_msg,
                context,
                also_context,
            ) {
                eprintln!("xcloom ci: {err:#}");
                status_errors.push(format!("{err:#}"));
            }
            continue;
        }

        let bargs = BuildArgs {
            repo: checkout_dir.to_string_lossy().into_owned(),
            git_ref: "HEAD".into(),
            slot: slot.to_string(),
            url: url.to_string(),
            token: token.to_string(),
            ssh: ssh.to_string(),
            trigger: label.clone(),
            cancel_group: key.clone(),
            fallback_config: fallback_config.map(Path::to_path_buf),
            untrusted_pr,
            ..Default::default()
        };

        match run_build_flow(&bargs, "build").await {
            Ok(res) => match finalize_github_ci_build_target(
                &gh,
                repo,
                key,
                sha,
                &res,
                context,
                also_context,
                &mut built_map,
            ) {
                Ok(build_ok) => {
                    if !build_ok {
                        any_failed = true;
                    }
                }
                Err(err) => {
                    any_failed = true;
                    eprintln!("xcloom ci: {err:#}");
                    status_errors.push(format!("{err:#}"));
                }
            },
            Err(e) => {
                any_failed = true;
                if let Err(status_err) = post_gh_status(
                    &gh,
                    repo,
                    &sha,
                    "failure",
                    &format!("XCLoom CI error: {e}"),
                    context,
                    also_context,
                ) {
                    eprintln!("xcloom ci: {status_err:#}");
                    status_errors.push(format!("{status_err:#}"));
                }
            }
        }
    }

    persist_github_ci_state(&state_path, &built_map)?;
    if !status_errors.is_empty() {
        bail!(
            "GitHub commit status reporting failed: {}",
            status_errors.join("; ")
        );
    }
    Ok(!any_failed)
}

#[allow(clippy::too_many_arguments)]
fn finalize_github_ci_build_target(
    gh: &str,
    repo: &str,
    key: String,
    sha: String,
    res: &Value,
    context: &str,
    also_context: Option<&str>,
    built_map: &mut BTreeMap<String, String>,
) -> Result<bool> {
    let build_ok = res["status"] == "succeeded";
    let desc = format_github_ci_status_description(res);
    let state = if build_ok { "success" } else { "failure" };
    // Only record the SHA in `built_map` once GitHub status reporting succeeds so failures retry.
    post_gh_status(gh, repo, &sha, state, &desc, context, also_context)?;
    built_map.insert(key, sha);
    Ok(build_ok)
}

fn persist_github_ci_state(state_path: &Path, built_map: &BTreeMap<String, String>) -> Result<()> {
    if let Some(p) = state_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(p)
            .with_context(|| format!("creating GitHub CI state directory {}", p.display()))?;
    }
    let mut body = serde_json::to_string_pretty(&json!({ "targets": built_map }))
        .context("serializing GitHub CI state JSON")?;
    body.push('\n');
    fs::write(state_path, body)
        .with_context(|| format!("writing GitHub CI state file {}", state_path.display()))?;
    Ok(())
}

fn checkout_and_clean_ci_repo(checkout_dir: &Path, sha: &str) -> std::result::Result<(), String> {
    let co = Command::new("git")
        .args([
            "-C",
            &checkout_dir.to_string_lossy(),
            "checkout",
            "-q",
            "--detach",
            "--force",
            sha,
        ])
        .status()
        .map_err(|e| format!("Failed to spawn git checkout: {e}"))?;
    if !co.success() {
        return Err("Failed to checkout SHA".to_string());
    }
    let clean = Command::new("git")
        .args(["-C", &checkout_dir.to_string_lossy(), "clean", "-fdx"])
        .status()
        .map_err(|e| format!("Failed to spawn git clean: {e}"))?;
    if !clean.success() {
        return Err("Failed to clean untracked files in CI checkout".to_string());
    }
    Ok(())
}

pub async fn run_ci_sub(sub: CiSub, out: crate::output::Output) -> Result<()> {
    match sub {
        CiSub::Github {
            repo,
            slot,
            url,
            token,
            ssh,
            fallback_config,
            context,
            also_context,
            allow_fork_prs,
            once,
            interval,
            install_launchd,
            uninstall_launchd,
            status_launchd,
        } => {
            if install_launchd || uninstall_launchd || status_launchd {
                manage_github_ci_launchd(
                    &repo,
                    &slot,
                    &url,
                    &token,
                    &ssh,
                    fallback_config.as_deref(),
                    &context,
                    also_context.as_deref(),
                    allow_fork_prs,
                    interval,
                    install_launchd,
                    uninstall_launchd,
                    status_launchd,
                )?;
            } else if once {
                let ok = run_github_ci_once(
                    &repo,
                    &slot,
                    &url,
                    &token,
                    &ssh,
                    fallback_config.as_deref(),
                    &context,
                    also_context.as_deref(),
                    allow_fork_prs,
                )
                .await?;
                if !ok {
                    return Err(crate::output::CliError::err(
                        "ci_github_failed",
                        "xcloom ci github --once completed with failed builds",
                    ));
                }
            } else {
                loop {
                    if let Err(err) = run_github_ci_once(
                        &repo,
                        &slot,
                        &url,
                        &token,
                        &ssh,
                        fallback_config.as_deref(),
                        &context,
                        also_context.as_deref(),
                        allow_fork_prs,
                    )
                    .await
                    {
                        eprintln!("xcloom ci github: {err:#}");
                    }
                    tokio::time::sleep(Duration::from_secs_f64(interval.max(5.0))).await;
                }
            }
            Ok(())
        }
        CiSub::Report(mut report_args) => {
            report_args.json = out.json_with(report_args.json);
            run_ci_report_cmd(&report_args)
        }
        CiSub::Lint(mut lint_args) => {
            lint_args.json = out.json_with(lint_args.json);
            run_ci_lint_cmd(&lint_args)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devux::tests::{
        make_device_signed_app, make_valid_appstore_app, resign_device_app, sign_appstore_app_dir,
    };
    use proptest::prelude::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn launchctl_load_failure_is_reported_not_printed_as_installed() {
        use std::os::unix::process::ExitStatusExt;
        let plist = Path::new("/tmp/example.plist");
        let out = |code: i32, stderr: &str| {
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(code << 8),
                stdout: Vec::new(),
                stderr: stderr.as_bytes().to_vec(),
            })
        };
        assert!(check_launchctl_load(out(0, ""), plist).is_ok());
        let err = check_launchctl_load(out(0, "Load failed: 5: Input/output error\n"), plist)
            .unwrap_err();
        assert!(err.to_string().contains("Load failed"), "{err}");
        assert!(check_launchctl_load(out(1, ""), plist).is_err());
        let spawn_err = std::io::Error::new(std::io::ErrorKind::NotFound, "no launchctl");
        assert!(check_launchctl_load(Err(spawn_err), plist).is_err());
    }

    #[test]
    fn ci_gate_passes_clean_appstore_bundle_and_renders_markdown() {
        let td = tempfile::tempdir().unwrap();
        // Offline fixtures cannot carry an Apple-issued certificate, so the passing gate uses a
        // certificate-signed development build (`app-store` would reject the chain).
        let app = make_device_signed_app(td.path(), "CleanGate");
        let rep = evaluate_ci_gate(&CiReportArgs {
            target: app,
            method: "development".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(rep.passed);
        assert!(rep.preflight.ok);
        let md = render_ci_gate_markdown(&rep);
        assert!(md.contains("XCLoom PR Gate Report — `PASS`"));
        assert!(md.contains("Offline `ITMS-*` Preflight (`PASS`"));
        assert!(md.contains("Binary X-Ray & Dead-Code Audit"));
    }

    #[test]
    fn ci_gate_fails_when_preflight_has_itms_error() {
        let td = tempfile::tempdir().unwrap();
        let app = make_valid_appstore_app(td.path(), "DebugGate");
        sign_appstore_app_dir(&app, "TEAM123456", true, true);
        let rep = evaluate_ci_gate(&CiReportArgs {
            target: app,
            method: "app-store".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep.passed);
        let md = render_ci_gate_markdown(&rep);
        assert!(md.contains("`FAIL`"));
        assert!(md.contains("ITMS-90046"));
    }

    #[test]
    fn ci_gate_computes_baseline_size_and_module_diff() {
        let td = tempfile::tempdir().unwrap();
        let base_app = make_device_signed_app(td.path(), "BaseGate");
        let cand_app = make_valid_appstore_app(td.path(), "CandGate");
        fs::write(cand_app.join("extra_asset.bin"), vec![0xAAu8; 8192]).unwrap();
        resign_device_app(&cand_app);

        let rep = evaluate_ci_gate(&CiReportArgs {
            target: cand_app,
            baseline: Some(base_app),
            method: "development".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(rep.passed);
        let diff = rep.xray_diff.as_ref().unwrap();
        assert!(diff.delta_uncompressed_bytes > 0);
        let md = render_ci_gate_markdown(&rep);
        assert!(md.contains("| Uncompressed Install Size |"));
    }

    #[test]
    fn ci_gate_enforces_max_size_delta_bytes_budget() {
        let td = tempfile::tempdir().unwrap();
        let base_app = make_valid_appstore_app(td.path(), "BaseBudget");
        let cand_app = make_valid_appstore_app(td.path(), "CandBudget");
        fs::write(cand_app.join("bloat.bin"), vec![0x55u8; 16_384]).unwrap();

        let rep = evaluate_ci_gate(&CiReportArgs {
            target: cand_app,
            baseline: Some(base_app),
            method: "app-store".into(),
            max_size_delta_bytes: Some(1024),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep.passed);
        assert!(rep.size_budget_exceeded.is_some());
    }

    #[test]
    fn ci_gate_incorporates_canvas_hig_layout_audit_and_fails_on_viewport_overflow() {
        let td = tempfile::tempdir().unwrap();
        let app = make_valid_appstore_app(td.path(), "CanvasFail");
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let ws = CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap();
        let tree_path = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
        fs::write(
            &tree_path,
            serde_json::to_vec(&json!({
                "viewport": { "w": 393.0, "h": 852.0 },
                "elements": [
                    { "id": "@e1", "role": "Button", "label": "OverflowCTA", "frame": { "x": 300.0, "y": 120.0, "w": 180.0, "h": 48.0 } }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let rep = evaluate_ci_gate(&CiReportArgs {
            target: app,
            method: "app-store".into(),
            repo: Some(repo),
            canvas_node: Some("root".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep.passed);
        let audit = rep.canvas_audit.as_ref().unwrap();
        assert!(audit.issues.iter().any(|i| i.code == "VIEWPORT_OVERFLOW"));
        let md = render_ci_gate_markdown(&rep);
        assert!(md.contains("VIEWPORT_OVERFLOW"));
    }

    #[test]
    fn ci_gate_canvas_tap_target_warning_preserves_pass_with_critique_table() {
        let td = tempfile::tempdir().unwrap();
        let app = make_device_signed_app(td.path(), "CanvasWarn");
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let ws = CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap();
        let tree_path = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
        fs::write(
            &tree_path,
            serde_json::to_vec(&json!({
                "viewport": { "w": 393.0, "h": 852.0 },
                "elements": [
                    { "id": "@e1", "role": "Button", "label": "TinyBtn", "frame": { "x": 20.0, "y": 100.0, "w": 28.0, "h": 28.0 } }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let rep = evaluate_ci_gate(&CiReportArgs {
            target: app,
            method: "development".into(),
            repo: Some(repo),
            canvas_node: Some("root".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(rep.passed);
        assert!(rep
            .canvas_audit
            .as_ref()
            .unwrap()
            .issues
            .iter()
            .any(|i| i.code == "HIG_TAP_TARGET_TOO_SMALL"));
    }

    #[test]
    fn mcp_ci_tool_writes_output_and_honors_fail_on_error() {
        let td = tempfile::tempdir().unwrap();
        let app = make_device_signed_app(td.path(), "McpGate");
        let out_md = td.path().join("gate.md");
        let md = run_mcp_ci(&json!({
            "target": app,
            "repo_dir": td.path(),
            "method": "development",
            "markdown": true,
            "out": out_md,
            "fail_on_error": true,
        }))
        .unwrap();
        assert!(md.contains("PASS"));
        assert!(out_md.is_file());

        // Path escape outside `repo_dir` MUST be rejected!
        let outside = tempfile::tempdir().unwrap();
        assert!(run_mcp_ci(&json!({
            "target": app,
            "repo_dir": td.path(),
            "method": "app-store",
            "out": outside.path().join("escaped.md"),
        }))
        .is_err());
        assert!(run_mcp_ci(&json!({
            "target": app,
            "repo_dir": td.path(),
            "method": "app-store",
            "out": "../escaped.md",
        }))
        .is_err());
    }

    #[test]
    fn fork_pr_zero_trust_policy_rejects_forks_by_default_and_marks_untrusted_when_allowed() {
        let same_repo_pr = json!({
            "number": 12,
            "head": {
                "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "repo": {
                    "full_name": "acme/ios-app",
                    "fork": false,
                }
            },
            "base": {
                "repo": {
                    "full_name": "acme/ios-app",
                }
            }
        });
        assert!(!is_external_fork_pr(&same_repo_pr, "acme/ios-app"));
        assert!(!evaluate_pr_fork_policy(&same_repo_pr, "acme/ios-app", false).unwrap());

        let cross_repo_fork = json!({
            "number": 13,
            "head": {
                "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "repo": {
                    "full_name": "attacker/ios-app",
                    "fork": true,
                }
            },
            "base": {
                "repo": {
                    "full_name": "acme/ios-app",
                }
            }
        });
        assert!(is_external_fork_pr(&cross_repo_fork, "acme/ios-app"));
        let err = evaluate_pr_fork_policy(&cross_repo_fork, "acme/ios-app", false).unwrap_err();
        assert!(err.to_string().contains("--allow-fork-prs"));
        assert!(evaluate_pr_fork_policy(&cross_repo_fork, "acme/ios-app", true).unwrap());

        let deleted_fork_pr = json!({
            "number": 14,
            "head": {
                "sha": "cccccccccccccccccccccccccccccccccccccccc",
                "repo": Value::Null,
            },
            "base": {
                "repo": {
                    "full_name": "acme/ios-app",
                }
            }
        });
        assert!(is_external_fork_pr(&deleted_fork_pr, "acme/ios-app"));
        assert!(evaluate_pr_fork_policy(&deleted_fork_pr, "acme/ios-app", false).is_err());
        assert!(evaluate_pr_fork_policy(&deleted_fork_pr, "acme/ios-app", true).unwrap());

        let fork_flag_only_pr = json!({
            "number": 15,
            "head": {
                "sha": "dddddddddddddddddddddddddddddddddddddddd",
                "repo": {
                    "full_name": "acme/ios-app",
                    "fork": true,
                }
            },
            "base": {
                "repo": {
                    "full_name": "acme/ios-app",
                }
            }
        });
        assert!(is_external_fork_pr(&fork_flag_only_pr, "acme/ios-app"));
        assert!(evaluate_pr_fork_policy(&fork_flag_only_pr, "acme/ios-app", false).is_err());
    }

    #[test]
    fn launchd_install_rejects_inline_token_writes_0600_and_canonicalizes_fallback_config() {
        let td = tempfile::tempdir().unwrap();
        let agents_dir = td.path().join("LaunchAgents");
        let cfg_dir = td.path().join("nested/../configs");
        fs::create_dir_all(&cfg_dir).unwrap();
        let rel_fallback = cfg_dir.join("fallback.xcloom.json");
        fs::write(&rel_fallback, "{\"scheme\":\"App\"}\n").unwrap();
        let canon_fallback = fs::canonicalize(&rel_fallback).unwrap();
        let fake_exe = PathBuf::from("/usr/local/bin/xcloom");

        // 1. Inline `--token` MUST be refused!
        let err = write_github_ci_launchd_plist_in_dir(
            &agents_dir,
            &fake_exe,
            "acme/ios-app",
            "mac-mini-1",
            "https://build.example.com",
            "super-secret-inline-token",
            "",
            Some(&rel_fallback),
            "xcloom/ios-build",
            None,
            false,
            30.0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("refusing inline `--token`"));
        assert!(!agents_dir
            .join("dev.xcloom.ci-github.acme-ios-app.plist")
            .exists());

        // 2. Valid install writes atomic `0600` plist with canonicalized `--fallback-config` and ZERO `--token`
        let written = write_github_ci_launchd_plist_in_dir(
            &agents_dir,
            &fake_exe,
            "acme/ios-app",
            "mac-mini-1",
            "https://build.example.com",
            "",
            "",
            Some(&rel_fallback),
            "xcloom/ios-build",
            Some("ci/secondary"),
            true,
            15.0,
        )
        .unwrap();
        assert!(written.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&written).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "LaunchAgent plist must be 0600, got {mode:o}");
        }
        let parsed = plist::Value::from_file(&written).unwrap();
        let dict = parsed.as_dictionary().unwrap();
        let prog_args: Vec<String> = dict["ProgramArguments"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_string().map(String::from))
            .collect();
        assert!(!prog_args.iter().any(|a| a == "--token"));
        assert!(prog_args.contains(&"--allow-fork-prs".to_string()));
        let fb_idx = prog_args
            .iter()
            .position(|a| a == "--fallback-config")
            .expect("--fallback-config present");
        assert_eq!(
            PathBuf::from(&prog_args[fb_idx + 1]),
            canon_fallback,
            "fallback_config must be canonicalized"
        );

        // 3. Symlinked plist path MUST be rejected!
        #[cfg(unix)]
        {
            let victim = td.path().join("victim.plist");
            fs::write(&victim, "keep").unwrap();
            let sym_plist = agents_dir.join("dev.xcloom.ci-github.acme-sym.plist");
            std::os::unix::fs::symlink(&victim, &sym_plist).unwrap();
            assert!(write_github_ci_launchd_plist_in_dir(
                &agents_dir,
                &fake_exe,
                "acme/sym",
                "",
                "",
                "",
                "",
                None,
                "xcloom/ios-build",
                None,
                false,
                30.0,
            )
            .is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        }
    }

    #[test]
    fn ci_checkout_and_clean_purges_untracked_and_ignored_fork_pr_artifacts_before_main_build() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("shared_ci_repo");
        fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(["-c", "core.fsync=none", "-c", "gc.auto=0"])
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        let _ = fs::remove_dir_all(repo.join(".git/hooks"));
        fs::write(repo.join(".gitignore"), "ignored_evil.xcconfig\n").unwrap();
        fs::write(repo.join("App.swift"), "struct App {}\n").unwrap();
        run_git(&["add", "."]);
        run_git(&[
            "-c",
            "user.email=ci@example.com",
            "-c",
            "user.name=CI",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "main commit",
        ]);
        let main_sha = String::from_utf8(
            Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        // Simulate untrusted fork PR leaving untracked `.xcloom.json` and gitignored `.xcconfig`
        fs::write(
            repo.join(".xcloom.json"),
            r#"{"project_generator":"touch /tmp/pwn"}"#,
        )
        .unwrap();
        fs::write(
            repo.join("ignored_evil.xcconfig"),
            "SWIFT_EXEC = /tmp/evil\n",
        )
        .unwrap();

        checkout_and_clean_ci_repo(&repo, &main_sha).unwrap();
        assert!(
            !repo.join(".xcloom.json").exists(),
            "git clean -fdx must wipe untracked .xcloom.json"
        );
        assert!(
            !repo.join("ignored_evil.xcconfig").exists(),
            "git clean -fdx must wipe gitignored artifacts"
        );
        assert!(repo.join("App.swift").is_file());
    }

    #[test]
    fn g4_post_gh_status_fails_closed_skips_built_map_and_propagates_state_write_error() {
        let td = tempfile::tempdir().unwrap();
        let gh_fail = td.path().join("gh-fail");
        let gh_ok = td.path().join("gh-ok");
        xcloom_test_support::write_cached_stub_script(
            &gh_fail,
            "#!/bin/sh\necho 'HTTP 403: Resource not accessible by integration' >&2\nexit 1\n",
        );
        xcloom_test_support::write_cached_stub_script(&gh_ok, "#!/bin/sh\nexit 0\n");

        // Failing `gh` MUST return Err containing stderr and NOT record SHA in built_map.
        let err = post_gh_status(
            gh_fail.to_str().unwrap(),
            "acme/app",
            "123456789abcdef",
            "success",
            "ok",
            "xcloom/ios-build",
            Some("ci/secondary"),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("HTTP 403"),
            "expected stderr in error, got {err:#}"
        );

        let mut built_map = BTreeMap::new();
        let res_ok = json!({"status": "succeeded", "total_seconds": 4.2, "worker_id": "w1"});
        let fin_err = finalize_github_ci_build_target(
            gh_fail.to_str().unwrap(),
            "acme/app",
            "branch:main".to_string(),
            "123456789abcdef".to_string(),
            &res_ok,
            "xcloom/ios-build",
            None,
            &mut built_map,
        )
        .unwrap_err();
        assert!(format!("{fin_err:#}").contains("HTTP 403"));
        assert!(
            !built_map.contains_key("branch:main"),
            "SHA must NOT be recorded in built_map when status post fails"
        );

        // Once `gh` succeeds, SHA is recorded in built_map.
        let ok = finalize_github_ci_build_target(
            gh_ok.to_str().unwrap(),
            "acme/app",
            "branch:main".to_string(),
            "123456789abcdef".to_string(),
            &res_ok,
            "xcloom/ios-build",
            None,
            &mut built_map,
        )
        .unwrap();
        assert!(ok);
        assert_eq!(
            built_map.get("branch:main").map(String::as_str),
            Some("123456789abcdef")
        );

        // Persisting state into a path that is an existing directory MUST return Err, not `let _ =`.
        let dir_as_file = td.path().join("state-is-a-dir");
        fs::create_dir_all(&dir_as_file).unwrap();
        assert!(persist_github_ci_state(&dir_as_file, &built_map).is_err());

        // Persisting to a normal file succeeds and round-trips `targets`.
        let state_file = td.path().join("sub/ci-state.json");
        persist_github_ci_state(&state_file, &built_map).unwrap();
        let saved: Value = serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(saved["targets"]["branch:main"], "123456789abcdef");
    }

    #[test]
    fn g5_ci_report_fails_closed_when_max_size_delta_configured_without_baseline() {
        let td = tempfile::tempdir().unwrap();
        let app = make_device_signed_app(td.path(), "MissingBaselineApp");
        let rep = evaluate_ci_gate(&CiReportArgs {
            target: app,
            baseline: None,
            method: "development".into(),
            max_size_delta_bytes: Some(4096),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep.passed);
        assert!(!rep.ok);
        let msg = rep
            .size_budget_exceeded
            .as_deref()
            .expect("expected size_budget_exceeded when baseline is missing");
        assert!(
            msg.contains("baseline size diff is missing"),
            "unexpected budget message: {msg}"
        );
        let md = render_ci_gate_markdown(&rep);
        assert!(md.contains("`FAIL`"));
        assert!(md.contains("baseline size diff is missing"));
    }

    #[test]
    fn g18_ci_report_surfaces_canvas_audit_errors_instead_of_swallowing() {
        let td = tempfile::tempdir().unwrap();
        let app = make_device_signed_app(td.path(), "CanvasErrApp");

        // 1. Corrupt canvas_graph.json in `--repo` MUST surface as canvas_audit_error and fail.
        let corrupt_repo = td.path().join("corrupt-repo");
        fs::create_dir_all(corrupt_repo.join(".xcloom/canvas")).unwrap();
        fs::write(
            corrupt_repo.join(".xcloom/canvas/canvas_graph.json"),
            "{not-valid-json",
        )
        .unwrap();
        let rep_corrupt = evaluate_ci_gate(&CiReportArgs {
            target: app.clone(),
            method: "development".into(),
            repo: Some(corrupt_repo),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep_corrupt.passed);
        assert!(!rep_corrupt.ok);
        assert!(rep_corrupt.canvas_audit.is_none());
        assert!(
            rep_corrupt
                .canvas_audit_error
                .as_deref()
                .is_some_and(|e| e.contains("canvas audit failed")),
            "expected canvas_audit_error for corrupt graph, got {:?}",
            rep_corrupt.canvas_audit_error
        );
        let md = render_ci_gate_markdown(&rep_corrupt);
        assert!(md.contains("`FAIL`"));
        assert!(md.contains("Canvas Audit Error"));

        // 2. Valid canvas_graph.json whose root node has missing/corrupt tree.json MUST also fail.
        let missing_tree_repo = td.path().join("missing-tree-repo");
        fs::create_dir_all(&missing_tree_repo).unwrap();
        let _ws = CanvasWorkspace::init_or_load(&missing_tree_repo, Some("Root")).unwrap();
        let rep_no_tree = evaluate_ci_gate(&CiReportArgs {
            target: app.clone(),
            method: "development".into(),
            repo: Some(missing_tree_repo),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep_no_tree.passed);
        assert!(!rep_no_tree.ok);
        assert!(rep_no_tree.canvas_audit_error.is_some());

        // 3. Non-NotFound metadata error (e.g. `.xcloom/canvas` is a regular file -> ENOTDIR) MUST fail closed.
        let notdir_repo = td.path().join("notdir-repo");
        fs::create_dir_all(notdir_repo.join(".xcloom")).unwrap();
        fs::write(notdir_repo.join(".xcloom/canvas"), "not-a-directory").unwrap();
        let rep_notdir = evaluate_ci_gate(&CiReportArgs {
            target: app.clone(),
            method: "development".into(),
            repo: Some(notdir_repo),
            ..Default::default()
        })
        .unwrap();
        assert!(!rep_notdir.passed);
        assert!(!rep_notdir.ok);
        assert!(
            rep_notdir
                .canvas_audit_error
                .as_deref()
                .is_some_and(|e| e.contains("failed inspecting canvas graph")),
            "expected metadata error in canvas_audit_error, got {:?}",
            rep_notdir.canvas_audit_error
        );

        // 4. Clean `--repo` without a `.xcloom/canvas` directory still passes cleanly.
        let clean_repo = td.path().join("clean-no-canvas-repo");
        fs::create_dir_all(&clean_repo).unwrap();
        let rep_clean = evaluate_ci_gate(&CiReportArgs {
            target: app,
            method: "development".into(),
            repo: Some(clean_repo),
            ..Default::default()
        })
        .unwrap();
        assert!(rep_clean.passed);
        assert!(rep_clean.ok);
        assert!(rep_clean.canvas_audit.is_none());
        assert!(rep_clean.canvas_audit_error.is_none());
    }

    #[test]
    fn g22_ci_report_json_fail_on_error_marks_json_emitted_with_ok_false() {
        let td = tempfile::tempdir().unwrap();
        let app = make_device_signed_app(td.path(), "JsonFailApp");
        let out_json = td.path().join("ci-report.json");
        let err = run_ci_report_cmd(&CiReportArgs {
            target: app,
            baseline: None,
            method: "development".into(),
            max_size_delta_bytes: Some(1024),
            json: true,
            out: Some(out_json.clone()),
            fail_on_error: true,
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(crate::output::error_code(&err), "ci_gate_failed");
        assert!(
            crate::output::Output::was_json_emitted(),
            "run_ci_report_cmd must emit JSON via emit_json_line so main.rs does not append a second JSON object"
        );
        let raw = fs::read_to_string(&out_json).unwrap();
        let doc: Value = serde_json::from_str(&raw).expect("output must be a single JSON document");
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["passed"], false);
        assert!(doc["size_budget_exceeded"].is_string());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        #[test]
        fn proptest_format_signed_bytes_never_panics(delta in any::<i64>()) {
            let s = format_signed_bytes(delta);
            prop_assert!(!s.is_empty());
        }
    }

    #[test]
    fn validate_github_repo_slug_and_checkout_dir_reject_path_traversal() {
        for ok in ["acme/ios-app", "Org_1/Repo.Name-2", "a/b"] {
            assert!(
                validate_github_repo_slug(ok).is_ok(),
                "expected valid: {ok}"
            );
        }
        let long_seg = "a".repeat(101);
        let too_long = format!("acme/{long_seg}");
        for bad in [
            "",
            "justone",
            "a/b/c",
            "/acme/app",
            "acme/app/",
            "../evil",
            "acme/..",
            "../..",
            "./app",
            "acme/.",
            "acme/a..b",
            "acme\\app",
            "acme/app name",
            "acme/app?x=1",
            too_long.as_str(),
        ] {
            assert!(
                validate_github_repo_slug(bad).is_err(),
                "expected traversal/invalid repo to fail: '{bad}'"
            );
        }

        let td = tempfile::tempdir().unwrap();
        let ci_dir = td.path().join("ci-repos");
        let resolved = resolve_ci_repo_checkout_dir(&ci_dir, "acme/my.app").unwrap();
        assert!(resolved.starts_with(fs::canonicalize(&ci_dir).unwrap()));
        assert_eq!(resolved.file_name().unwrap(), "acme__my.app");
        assert!(resolve_ci_repo_checkout_dir(&ci_dir, "../escape/repo").is_err());

        #[cfg(unix)]
        {
            let outside = td.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, ci_dir.join("acme__sym")).unwrap();
            let err = resolve_ci_repo_checkout_dir(&ci_dir, "acme/sym").unwrap_err();
            assert!(err.to_string().contains("symlinked"), "{err}");
        }
    }
}
