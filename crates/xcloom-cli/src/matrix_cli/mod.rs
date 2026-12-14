//! Zero-config standalone `xcloom matrix` CLI & `xcloom_matrix` MCP handler.
//!
//! Builds an iOS Simulator `.app` (or uses `--app`), acquires an isolated slim `Shutdown` iPhone
//! simulator via `xcloom_sim::SimLeaseGuard`, injects `libxcloom_matrix_probe.dylib` with a fresh
//! per-launch CSPRNG runner token, executes a 4-state `TraitSweepMatrix`, delegates annotation and
//! `2x2` composite PNG stitching to `xcloom_canvas::matrix_act`, and guarantees clean teardown on
//! every exit path.

mod capture;
mod execute;
mod matrix_sim;
mod mcp;
mod types;

pub(crate) use capture::{persist_standalone_matrix_output, run_matrix_capture_on_sim};
pub use execute::execute_standalone_matrix;
#[cfg(test)]
pub(crate) use mcp::parse_mcp_matrix_options;
pub(crate) use mcp::run_mcp_matrix_with_cancel;
pub(crate) use types::{
    build_parallel_matrix_plan, resolve_effective_sim_slim, validate_matrix_states,
    validate_parallel_workers, MatrixCaptureSettings, ParallelCancelContext,
};
pub use types::{
    parse_matrix_devices, parse_matrix_states, MatrixArgs, MatrixCommandReport, MatrixOptions,
};
pub use xcloom_sim::resolve_app_bundle_id;

use crate::output::Output;
use anyhow::Result;
use std::fs;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;
use xcloom_canvas::matrix_act::MATRIX_FAILING_SEVERITY;
use xcloom_sim::{MatrixCellCapture, SimLeaseGuard, SimLeaseTarget};

/// Open an output image or HTML report in the macOS default viewer (`--open`).
pub(crate) fn open_path_on_macos(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        if let Err(err) = Command::new("/usr/bin/open").arg(path).spawn() {
            eprintln!("xcloom: warning: could not open {}: {err}", path.display());
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}

/// Format a concise human-readable summary of a [`MatrixCommandReport`].
pub fn format_matrix_human_summary(rep: &MatrixCommandReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "xcloom matrix: {} ({}x{} px) in {} ms | {} | findings: {} | engine: {} | sim: {}",
        rep.composite_png.display(),
        rep.composite_width_px,
        rep.composite_height_px,
        rep.elapsed_ms,
        if rep.ok {
            "ok"
        } else {
            "FAILED (error findings)"
        },
        rep.findings_count,
        rep.engine,
        rep.simulator.udid,
    ));
    if let Some(ref reason) = rep.engine_fallback_reason {
        lines.push(format!("  engine fallback: {reason}"));
    }
    if let Some(ref plan) = rep.parallel_plan
        && (plan.requested_workers > 1 || plan.throttle_reason.is_some())
    {
        let speed = rep
            .parallel_telemetry
            .as_ref()
            .map(|t| format!(" ({:.2}x speedup)", t.speedup_ratio))
            .unwrap_or_default();
        lines.push(format!(
            "  parallel: {}/{} worker(s) (projected weight {:.2}){speed}",
            plan.actual_workers, plan.requested_workers, plan.projected_effective_weight
        ));
        if let Some(ref why) = plan.throttle_reason {
            lines.push(format!("  throttle_reason: {why}"));
        }
    }
    if let Some(ref sp) = rep.simulator.slim_plan {
        lines.push(format!("  slim_plan: {}", sp.format_inline()));
    }
    if rep.simulator.reused_warm {
        lines.push(format!(
            "  reused warm simulator {} held by the caller",
            rep.simulator.udid
        ));
    }
    if let Some(ref why) = rep.simulator.kept_running_reason {
        lines.push(format!("  kept running: {why}"));
    }
    if let Some(ref cs) = rep.compact_simulator {
        let lifecycle = if cs.created { "temporary" } else { "existing" };
        lines.push(format!(
            "  compact_sim: {} ({}, {lifecycle})",
            cs.udid, cs.device_type
        ));
    }
    if let Some(ref summary) = rep.action_summary {
        lines.push(format!("  action: {summary}"));
    }
    if !rep.device_facets.is_empty() {
        if let Some(ref idx) = rep.devices_index_json {
            lines.push(format!("  devices_index: {}", idx.display()));
        }
        for facet in &rep.device_facets {
            let status = if facet.ok { "ok" } else { "FAILED" };
            let temp_note = if facet.created_temporary {
                ", temporary"
            } else {
                ""
            };
            lines.push(format!(
                "  device {:<20} ({}{temp_note}) | {status} | findings: {} | {}",
                facet.device_name,
                facet.udid,
                facet.findings_count,
                facet.composite_png.display()
            ));
        }
    }
    for cell in &rep.cells {
        let unsettled = if cell.settled == Some(false) {
            ", screen still changing"
        } else {
            ""
        };
        lines.push(format!(
            "  - {:<22} {}x{}pt ({}, {}, {}) [{}{unsettled}] -> {} finding(s)",
            cell.label,
            cell.width_pt,
            cell.height_pt,
            cell.style,
            cell.dynamic_type,
            cell.direction,
            cell.capture.as_str(),
            cell.findings.len(),
        ));
        for finding in &cell.findings {
            lines.push(format!(
                "      [{}] {} ({}): {}",
                finding.code, finding.element_id, finding.severity, finding.message
            ));
        }
        if let Some(note) = cell.counts.truncation_coverage_note() {
            lines.push(format!("      note: {note}"));
        }
    }
    if rep
        .cells
        .iter()
        .any(|c| c.capture == MatrixCellCapture::Offscreen)
    {
        lines.push(
            "  note: offscreen cells are rendered in-process and do not show WKWebView content or Liquid Glass backdrops"
                .to_string(),
        );
    }
    if let Some(ref audit) = rep.cloud_audit {
        if let Some(url) = audit["url"].as_str() {
            lines.push(format!("  hosted_audit: {url}"));
        }
        if let Some(img) = audit["composite_image_url"].as_str() {
            lines.push(format!("  composite_url: {img}"));
        }
    }
    lines.join("\n")
}

/// CLI entrypoint for `xcloom matrix`.
pub async fn run_matrix_cmd(args: MatrixArgs, out: Output) -> Result<()> {
    validate_matrix_states(args.states.as_deref())?;
    let devices = parse_matrix_devices(args.devices.as_deref())
        .map_err(|e| crate::output::CliError::err("usage_error", format!("{e:#}")))?;
    let mut opts = MatrixOptions::from(&args);
    opts.devices = devices;
    opts.json = out.json_with(args.json);
    let cancel_ctx = ParallelCancelContext::new();
    let maybe_rep = {
        let fut = execute::execute_standalone_matrix_with_cancel(&opts, cancel_ctx.clone());
        let shutdown = crate::tunnel_cli::wait_for_shutdown_signal();
        tokio::select! {
            res = fut => Some(res),
            _ = shutdown => {
                cancel_ctx.cancel();
                None
            }
        }
    };
    let mut rep = match maybe_rep {
        Some(res) => res?,
        None => {
            cancel_ctx.wait_workers_idle().await;
            return Err(crate::output::CliError::err(
                "interrupted",
                "xcloom matrix interrupted by signal; leased simulators cleaned up",
            ));
        }
    };
    if opts.upload {
        let (repo_slug, branch, commit_sha) = crate::cloud_cli::detect_git_context(&opts.repo);
        let verdict = if rep.ok { "pass" } else { "fail" };
        let report_json = fs::read_to_string(&rep.manifest_json)
            .unwrap_or_else(|_| serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string()));
        let uploaded =
            crate::cloud_cli::upload_cloud_audit(crate::cloud_cli::CloudAuditUploadRequest {
                kind: "matrix",
                repo: &repo_slug,
                pr_number: opts.pr_number,
                build_id: opts.build_id.as_deref(),
                branch: &branch,
                commit_sha: &commit_sha,
                verdict,
                findings_count: rep.findings_count,
                report_json,
                composite_png: Some(&rep.composite_png),
                base_png: None,
                base_png_name: None,
                head_png: None,
                head_png_name: None,
                diff_png: None,
                diff_png_name: None,
                extra_assets: Vec::new(),
            })
            .await?;
        rep.cloud_audit = Some(uploaded);
    }
    out.emit_or(opts.json, &rep, || {
        println!("{}", format_matrix_human_summary(&rep));
        if opts.open {
            open_path_on_macos(&rep.composite_png);
        }
    })?;
    matrix_exit_status(&rep)
}

/// Turn a report that failed the pass rule (`ok: false`) into a non-zero exit after printing.
pub(crate) fn matrix_exit_status(rep: &MatrixCommandReport) -> Result<()> {
    if rep.ok {
        return Ok(());
    }
    let errors = rep
        .cells
        .iter()
        .flat_map(|c| &c.findings)
        .filter(|f| f.severity == MATRIX_FAILING_SEVERITY)
        .count();
    Err(crate::output::CliError::err(
        "matrix_layout_errors",
        format!(
            "matrix found {errors} error-severity layout finding(s) (manifest: {})",
            rep.manifest_json.display()
        ),
    ))
}

#[cfg(test)]
#[path = "../matrix_cli_exit_tests.rs"]
mod exit_tests;

#[cfg(test)]
#[path = "../matrix_cli_tests.rs"]
mod tests;
