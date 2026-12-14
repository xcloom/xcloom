//! Visual, layout, runtime feel, and binary-size regression diff CLI (`xcloom diff-ui`) and
//! MCP (`xcloom_diff_ui`) handlers.
//!
//! Supports artifact directory comparison (`--base-dir` / `--head-dir`) and detached git-range
//! builds (`main..HEAD`) with baseline masks, Cloud audit uploads, and GitHub PR health cards.

mod compare;
mod fs_safety;
mod git_range;
mod types;

pub(crate) use fs_safety::{
    confine_mcp_output_path, init_baseline_config_file, write_bytes_atomic_nofollow,
};
pub use git_range::execute_diff_ui;
pub(crate) use git_range::execute_diff_ui_with_cancel;
pub use types::{DiffUiArgs, DiffUiCommandOutput, DiffUiOptions};

use crate::matrix_cli::{open_path_on_macos, parse_matrix_devices, ParallelCancelContext};
use crate::output::{CliError, Output};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use xcloom_canvas::diff_ui::DiffUiVerdict;
use xcloom_canvas::diff_ui_baseline::DIFF_UI_BASELINE_FILENAME;

#[cfg(test)]
async fn run_diff_ui_with_shutdown<F, S>(fut: F, shutdown: S) -> Result<DiffUiCommandOutput>
where
    F: std::future::Future<Output = Result<DiffUiCommandOutput>>,
    S: std::future::Future<Output = ()>,
{
    run_diff_ui_with_cancel_and_shutdown(fut, ParallelCancelContext::new(), shutdown).await
}

async fn run_diff_ui_with_cancel_and_shutdown<F, S>(
    fut: F,
    cancel_ctx: ParallelCancelContext,
    shutdown: S,
) -> Result<DiffUiCommandOutput>
where
    F: std::future::Future<Output = Result<DiffUiCommandOutput>>,
    S: std::future::Future<Output = ()>,
{
    let maybe_res = {
        tokio::select! {
            res = fut => Some(res),
            _ = shutdown => {
                cancel_ctx.cancel();
                None
            }
        }
    };
    match maybe_res {
        Some(res) => res,
        None => {
            cancel_ctx.wait_workers_idle().await;
            Err(CliError::err(
                "interrupted",
                "xcloom diff-ui interrupted by signal; temporary worktrees and leased simulator cleaned up",
            ))
        }
    }
}

pub(crate) async fn run_diff_ui_cmd(args: DiffUiArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    if args.init_baseline {
        let written =
            init_baseline_config_file(&args.repo, args.baseline_config.as_deref(), args.force)?;
        let payload = json!({
            "ok": true,
            "initialized": true,
            "path": written,
            "schema_version": xcloom_canvas::diff_ui_baseline::DIFF_UI_BASELINE_SCHEMA_VERSION,
        });
        return out.emit_or(as_json, &payload, || {
            println!("Wrote starter UI baseline config: {}", written.display());
            println!(
                "Next: review presets/ignore_regions, then run `xcloom diff-ui main..HEAD --baseline-config {}`",
                written.display()
            );
        });
    }

    let devices = parse_matrix_devices(args.devices.as_deref())?;
    let mut opts = DiffUiOptions::from(&args);
    opts.devices = devices;
    opts.json = as_json;
    let cancel_ctx = ParallelCancelContext::new();
    let result = run_diff_ui_with_cancel_and_shutdown(
        execute_diff_ui_with_cancel(&opts, cancel_ctx.clone()),
        cancel_ctx,
        crate::tunnel_cli::wait_for_shutdown_signal(),
    )
    .await?;
    if opts.json {
        crate::emit_json_line(serde_json::to_string_pretty(&result)?);
    } else {
        if let Some(ref pr) = result.pr_comment {
            if pr.dry_run {
                print!("{}", pr.body);
                if !pr.body.ends_with('\n') {
                    println!();
                }
                println!();
            } else {
                println!("{}", result.markdown);
            }
        } else {
            println!("{}", result.markdown);
        }
        println!("Artifacts: {}", result.out_dir.display());
        println!("Composite: {}", result.matrix_png.display());
        if let Some(ref md) = result.markdown_path {
            println!("Markdown : {}", md.display());
        }
        if result.baseline_config_path.is_some() || result.masked_pixels_total > 0 {
            let cfg_disp = result
                .baseline_config_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string());
            let masks_disp = if result.active_ignore_regions.is_empty() {
                String::new()
            } else {
                format!("; masks: {}", result.active_ignore_regions.join(", "))
            };
            println!(
                "Baseline : {cfg_disp} (masked {} px{masks_disp})",
                result.masked_pixels_total
            );
        }
        if let Some(ref plan) = result.parallel_plan
            && (plan.requested_workers > 1 || plan.throttle_reason.is_some())
        {
            let speed = result
                .parallel_telemetry
                .as_ref()
                .map(|t| format!(" ({:.2}x speedup)", t.speedup_ratio))
                .unwrap_or_default();
            let throttle = plan
                .throttle_reason
                .as_deref()
                .map(|r| format!(" | throttled: {r}"))
                .unwrap_or_default();
            println!(
                "Parallel : {}/{} worker(s){speed}{throttle}",
                plan.actual_workers, plan.requested_workers
            );
        }
        if let Some(ref audit) = result.cloud_audit
            && let Some(url) = audit["url"].as_str()
        {
            println!("Hosted   : {url}");
        }
        if let Some(ref pr) = result.pr_comment {
            let target = pr
                .comment_url
                .as_deref()
                .unwrap_or(pr.planned_endpoint.as_str());
            println!(
                "PR Card  : {} (PR #{}, {})",
                pr.action.as_str(),
                pr.pr_number,
                target
            );
        }
        if opts.open {
            open_path_on_macos(&result.matrix_png);
        }
    }
    if result.verdict == DiffUiVerdict::Fail {
        return Err(CliError::err(
            "diff_ui_regression",
            format!("diff-ui failed: {}", result.report.fail_reasons.join("; ")),
        ));
    }
    Ok(())
}

/// Dispatch MCP `xcloom_diff_ui` with strict repository confinement on output paths.
#[allow(dead_code)]
pub(crate) async fn run_mcp_diff_ui(args_obj: &Value) -> Result<String> {
    run_mcp_diff_ui_with_cancel(args_obj, ParallelCancelContext::new()).await
}

/// Cooperative-cancellation MCP `xcloom_diff_ui` handler with strict repository confinement.
pub(crate) async fn run_mcp_diff_ui_with_cancel(
    args_obj: &Value,
    cancel_ctx: ParallelCancelContext,
) -> Result<String> {
    let mut opts: DiffUiOptions =
        serde_json::from_value(args_obj.clone()).context("parsing xcloom_diff_ui arguments")?;
    opts.json = true;
    let canon_repo = fs::canonicalize(&opts.repo).with_context(|| {
        format!(
            "xcloom_diff_ui: `repo_dir` '{}' does not exist",
            opts.repo.display()
        )
    })?;
    if !canon_repo.is_dir() {
        bail!(
            "xcloom_diff_ui: `repo_dir` '{}' is not a directory",
            opts.repo.display()
        );
    }
    opts.repo = canon_repo.clone();
    if opts.init_baseline {
        let raw_target = opts
            .baseline_config
            .clone()
            .unwrap_or_else(|| canon_repo.join(DIFF_UI_BASELINE_FILENAME));
        let confined_target = confine_mcp_output_path(
            &canon_repo,
            &raw_target,
            "xcloom_diff_ui",
            "baseline_config",
        )?;
        let written = init_baseline_config_file(&canon_repo, Some(&confined_target), opts.force)?;
        return Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "initialized": true,
            "path": written,
            "schema_version": xcloom_canvas::diff_ui_baseline::DIFF_UI_BASELINE_SCHEMA_VERSION,
        }))?);
    }
    let default_out_dir = canon_repo.join(".xcloom").join("diff-ui");
    opts.out_dir = Some(match opts.out_dir {
        Some(ref raw) => confine_mcp_output_path(&canon_repo, raw, "xcloom_diff_ui", "out_dir")?,
        None => {
            confine_mcp_output_path(&canon_repo, &default_out_dir, "xcloom_diff_ui", "out_dir")?
        }
    });
    if let Some(ref raw_md) = opts.out_md {
        opts.out_md = Some(confine_mcp_output_path(
            &canon_repo,
            raw_md,
            "xcloom_diff_ui",
            "out_md",
        )?);
    }
    let res = execute_diff_ui_with_cancel(&opts, cancel_ctx).await?;
    Ok(serde_json::to_string_pretty(&res)?)
}

#[cfg(test)]
#[path = "../diff_ui_cli_tests.rs"]
mod tests;
