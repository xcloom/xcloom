//! CLI and MCP handlers for `xcloom ux` (Automatic UX Testing System).

use crate::args::{
    UxExploreArgs, UxReportArgs, UxSessionBacktrackArgs, UxSessionCheckpointArgs,
    UxSessionStartArgs, UxSessionStatusArgs, UxSessionStepArgs, UxSessionStopArgs, UxSessionSub,
    UxSub, UxVerifyPackArgs,
};
use crate::output::{CliError, Output};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xcloom_sim::{
    generate_ux_report, run_ux_explore_with_cancel, run_ux_session_backtrack,
    run_ux_session_checkpoint, run_ux_session_start, run_ux_session_status, run_ux_session_step,
    run_ux_session_stop, validate_ux_checkpoint_name, validate_ux_report_output_path,
    validate_ux_repro_pack_path, validate_ux_session_dir, verify_ux_repro_pack_result,
    UxExploreGraph, UxExploreOptions, UxExploreStrategy, UxReportOptions, UxReportResult,
    UxSessionBacktrackResult, UxSessionCheckpointResult, UxSessionStartOptions, UxSessionState,
    UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult, UxSessionStopResult,
    UxVariantKind, UxVerifyPackResult,
};

fn parse_variants(raw: &[String]) -> Result<Vec<UxVariantKind>> {
    let mut out = Vec::new();
    for item in raw {
        for piece in item.split(',') {
            let trimmed = piece.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = UxVariantKind::parse(trimmed)?;
            if !out.contains(&parsed) {
                out.push(parsed);
            }
        }
    }
    Ok(out)
}

/// Reject unsafe `out_dir` targets (NUL bytes, parent traversal, symlinked components,
/// filesystem root, or bare `$HOME`) via the shared `xcloom-sim` validator.
pub(crate) fn validate_ux_out_dir(path: &Path) -> Result<()> {
    validate_ux_report_output_path(path, "out_dir")
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn format_ux_explore_human(graph: &UxExploreGraph) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "xcloom ux explore: {} on {} ({}) — {} node(s), {} edge(s) ({} loop, {} failed), {} ms [stop={}]\n",
        graph.bundle_id,
        graph.device_name,
        graph.udid,
        graph.summary.nodes_discovered,
        graph.summary.edges_explored,
        graph.summary.loop_edges,
        graph.summary.failed_edges,
        graph.elapsed_ms,
        graph.budget.stop_reason
    ));
    out.push_str(&format!(
        "  verdict: {} | dead_taps={} crashes={} oslog_err_edges={} layout_errors={} layout_warnings={} skipped_destructive={}\n",
        graph.verdict.to_uppercase(),
        graph.summary.dead_taps,
        graph.summary.crashes,
        graph.summary.oslog_error_edges,
        graph.summary.layout_errors,
        graph.summary.layout_warnings,
        graph.summary.skipped_destructive
    ));
    out.push_str(&format!(
        "  cow: enabled={} saved={} restores={} clonefile={} replay_steps={} | shared_not_isolated={} ({})\n",
        graph.cow_stats.enabled,
        graph.cow_stats.snapshots_saved,
        graph.cow_stats.restores_performed,
        graph.cow_stats.clonefile_used,
        graph.cow_stats.replay_steps_executed,
        graph.shared_not_isolated.status,
        if graph.shared_not_isolated.app_groups.is_empty() {
            graph
                .shared_not_isolated
                .reason
                .as_deref()
                .unwrap_or("none")
                .to_string()
        } else {
            graph.shared_not_isolated.app_groups.join(", ")
        }
    ));
    out.push_str(&format!("  graph: {}\n", graph.graph_path.display()));
    if graph.released_and_shut_down {
        out.push_str("  simulator: lease released & shut down\n");
    }
    for f in graph.findings.iter().take(15) {
        let loc = f
            .edge_id
            .as_deref()
            .or(f.node_id.as_deref())
            .unwrap_or("root");
        let var = f
            .variant
            .as_deref()
            .map(|v| format!("[{v}] "))
            .unwrap_or_default();
        out.push_str(&format!(
            "  - [{}] {} ({loc}) {var}{}\n",
            f.severity.to_uppercase(),
            f.code,
            f.message
        ));
    }
    if graph.findings.len() > 15 {
        out.push_str(&format!(
            "  ... and {} more finding(s) in {}\n",
            graph.findings.len() - 15,
            graph.graph_path.display()
        ));
    }
    out.push_str(
        "  scope: unattended smoke crawl (dead taps, crashes, OSLog, layout); use `xcloom ux session` for intent-driven flows\n",
    );
    out
}

async fn run_blocking_ux_explore(
    opts: UxExploreOptions,
    watch_signals: bool,
) -> Result<UxExploreGraph> {
    let cancel = Arc::new(AtomicBool::new(false));
    let _drop_guard = CancelOnDrop(Arc::clone(&cancel));

    let worker_cancel = Arc::clone(&cancel);
    let mut handle =
        tokio::task::spawn_blocking(move || run_ux_explore_with_cancel(&opts, Some(worker_cancel)));

    if !watch_signals {
        return handle
            .await
            .map_err(|e| anyhow::anyhow!("ux explore worker join failed: {e}"))?;
    }

    let sig_cancel = Arc::clone(&cancel);
    let sig_task = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    sig_cancel.store(true, Ordering::SeqCst);
                }
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    sig_cancel.store(true, Ordering::SeqCst);
                }
            }
        }
        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_ok() {
                sig_cancel.store(true, Ordering::SeqCst);
            }
        }
    });

    let res = (&mut handle)
        .await
        .map_err(|e| anyhow::anyhow!("ux explore worker join failed: {e}"))?;
    sig_task.abort();
    res
}

fn format_ux_report_human(res: &UxReportResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "xcloom ux report: {} ({}) [verdict={}] — {} node(s), {} edge(s), {} finding(s)\n",
        res.bundle_id,
        res.device_name,
        res.verdict.to_uppercase(),
        res.nodes_rendered,
        res.edges_rendered,
        res.findings_count
    ));
    out.push_str(&format!("  html: {}\n", res.html_path.display()));
    out.push_str(&format!(
        "  replay flows: {} file(s)\n",
        res.replay_flows_written.len()
    ));
    for flow in res.replay_flows_written.iter().take(10) {
        out.push_str(&format!("    - {}\n", flow.display()));
    }
    if res.replay_flows_written.len() > 10 {
        out.push_str(&format!(
            "    ... and {} more replay flow(s)\n",
            res.replay_flows_written.len() - 10
        ));
    }
    if let Some(ref pack) = res.repro_pack_path {
        out.push_str(&format!("  repro pack: {}\n", pack.display()));
    }
    if !res.missing_assets.is_empty() {
        out.push_str(&format!(
            "  missing assets ({}): {}\n",
            res.missing_assets.len(),
            res.missing_assets.join(", ")
        ));
    }
    if !res.warnings.is_empty() {
        out.push_str(&format!(
            "  warnings ({}): {}\n",
            res.warnings.len(),
            res.warnings.join(" | ")
        ));
    }
    out
}

fn format_ux_verify_pack_human(res: &UxVerifyPackResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "xcloom ux verify-pack: OK ({}) — {} [verdict={}]\n",
        res.format,
        res.bundle_id,
        res.verdict.to_uppercase()
    ));
    out.push_str(&format!(
        "  pack: {} ({} file(s) SHA-256 verified, {} node(s), {} edge(s), {} finding(s), {} replay flow(s))\n",
        res.pack_path.display(),
        res.files_verified,
        res.nodes_count,
        res.edges_count,
        res.findings_count,
        res.replay_flows_count
    ));
    if !res.missing_assets.is_empty() {
        out.push_str(&format!(
            "  recorded missing assets ({}): {}\n",
            res.missing_assets.len(),
            res.missing_assets.join(", ")
        ));
    }
    out
}

fn format_ux_session_start_human(res: &UxSessionState) -> String {
    format!(
        "xcloom ux session start: {} ({}) on {} ({})\n  session_dir: {}\n  node: {} | snapshot: {} | findings: {} | interactive elements: {}\n  screenshot: {}\n",
        res.session_id,
        res.bundle_id,
        res.device_name,
        res.udid,
        res.session_dir.display(),
        res.current_node_id,
        res.current_snapshot.as_deref().unwrap_or("none"),
        res.findings.len(),
        res.tree_summary.interactive_count,
        res.screenshot_path.display()
    )
}

fn format_ux_session_step_human(res: &UxSessionStepResult) -> String {
    format!(
        "xcloom ux session step #{}: {} ({} -> {}, edge={} status={})\n  dead_tap={} crashed={} visual_diff={:.2}% tree_diff=+{} -{} ({}) new_findings={}\n  screenshot: {}\n",
        res.step_index,
        res.action,
        res.from_node_id,
        res.to_node_id,
        res.edge_id,
        res.status,
        res.dead_tap,
        res.crashed,
        res.visual_mismatch_pct,
        res.tree_diff.added_elements.len(),
        res.tree_diff.removed_elements.len(),
        res.tree_diff.summary,
        res.new_findings.len(),
        res.screenshot_path.display()
    )
}

fn format_ux_session_checkpoint_human(res: &UxSessionCheckpointResult) -> String {
    let mut out = format!(
        "xcloom ux session checkpoint: '{}' at {} (current={}, clonefile={}, files={})\n  snapshots: {}\n",
        res.checkpoint.name,
        res.checkpoint.node_id,
        res.current_node_id,
        res.checkpoint.clonefile_used,
        res.checkpoint.files_copied,
        res.available_snapshots.join(", ")
    );
    if let Some(ref reset) = res.reset_to_node {
        out.push_str(&format!("  relaunch reset UI to: {reset}\n"));
    }
    if let Some(ref warn) = res.warning {
        out.push_str(&format!("  warning: {warn}\n"));
    }
    out
}

fn check_backtrack_result_ok(res: &UxSessionBacktrackResult) -> Result<()> {
    if !res.ok || res.diverged {
        return Err(CliError::err(
            "ux_backtrack_diverged",
            format!(
                "backtrack to '{}' diverged: expected node {} but landed on {}",
                res.snapshot_name, res.expected_node_id, res.current_node_id
            ),
        ));
    }
    Ok(())
}

fn format_ux_session_backtrack_human(res: &UxSessionBacktrackResult) -> String {
    let mut out = format!(
        "xcloom ux session backtrack: '{}' ({} -> {}, expected={}, diverged={}, restores={})\n  findings: {} | screenshot: {}\n",
        res.snapshot_name,
        res.from_node_id,
        res.current_node_id,
        res.expected_node_id,
        res.diverged,
        res.restores_performed,
        res.findings.len(),
        res.screenshot_path.display()
    );
    if !res.warnings.is_empty() {
        out.push_str(&format!("  warnings: {}\n", res.warnings.join(" | ")));
    }
    out
}

fn format_ux_session_status_human(res: &UxSessionStatusResult) -> String {
    format!(
        "xcloom ux session status: {} ({}) [active={} verdict={}]\n  node: {} | steps: {} | nodes: {} | edges: {} | findings: {} (errors={}, warnings={})\n  checkpoints: {}\n",
        res.session_id,
        res.bundle_id,
        res.active,
        res.verdict.to_uppercase(),
        res.current_node_id,
        res.step_count,
        res.nodes_count,
        res.edges_count,
        res.findings_count,
        res.error_findings,
        res.warning_findings,
        if res.available_snapshots.is_empty() {
            "none".to_string()
        } else {
            res.available_snapshots.join(", ")
        }
    )
}

fn format_ux_session_stop_human(res: &UxSessionStopResult) -> String {
    let mut out = format!(
        "xcloom ux session stop: {} [verdict={}] (restored_root={}, released_sim={})\n  nodes: {} | edges: {} | findings: {} | graph: {}\n",
        res.session_id,
        res.verdict.to_uppercase(),
        res.restored_root,
        res.released_and_shut_down,
        res.nodes_count,
        res.edges_count,
        res.findings_count,
        res.graph_path.display()
    );
    if !res.restore_warnings.is_empty() {
        out.push_str(&format!(
            "  warnings: {}\n",
            res.restore_warnings.join(" | ")
        ));
    }
    out
}

fn parse_cli_session_step_action(
    action: &str,
    value: Option<String>,
    target: Option<String>,
    distance: f64,
) -> Result<UxSessionStepAction> {
    let norm = action.trim().to_ascii_lowercase();
    let parsed = match norm.as_str() {
        "tap" => {
            let t = trim_non_empty(value)
                .or_else(|| trim_non_empty(target))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "ux session step tap requires a selector, @eN ref, or x,y coordinate"
                    )
                })?;
            UxSessionStepAction::Tap { target: t }
        }
        "swipe" => {
            if trim_non_empty(target).is_some() {
                bail!("ux session step swipe does not accept --target");
            }
            let dir = trim_non_empty(value).ok_or_else(|| {
                anyhow::anyhow!(
                    "ux session step swipe requires a direction (up, down, left, or right)"
                )
            })?;
            UxSessionStepAction::Swipe {
                direction: dir,
                distance,
            }
        }
        "type" => {
            let text = value.ok_or_else(|| {
                anyhow::anyhow!("ux session step type requires a text argument to enter")
            })?;
            UxSessionStepAction::Type {
                text,
                target: trim_non_empty(target),
            }
        }
        "back" => {
            if value.is_some() || target.is_some() {
                bail!("ux session step back does not accept a positional value or --target");
            }
            UxSessionStepAction::Back
        }
        "relaunch" => {
            if value.is_some() || target.is_some() {
                bail!("ux session step relaunch does not accept a positional value or --target");
            }
            UxSessionStepAction::Relaunch
        }
        other => bail!(
            "unknown ux session step action '{other}' (expected tap, swipe, type, back, or relaunch)"
        ),
    };
    parsed.validate()?;
    Ok(parsed)
}

pub(crate) async fn run_ux_sub(sub: UxSub, out: Output) -> Result<()> {
    match sub {
        UxSub::Explore(a) => {
            let UxExploreArgs {
                bundle_id,
                app,
                udid,
                device_type,
                runtime,
                min_os,
                stock,
                out: out_dir,
                strategy,
                max_depth,
                max_nodes,
                max_edges,
                max_seconds,
                deny_pattern,
                allow_pattern,
                check_variants,
                display,
                launch_arg,
                dsym,
                no_cow_snapshots,
                keep_snapshots,
                settle_ms,
                wait_secs,
                ttl_secs,
                fail_on_error,
                json: sub_json,
            } = *a;
            let want_json = out.json_with(sub_json);
            validate_ux_out_dir(&out_dir)
                .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            let parsed_strategy = UxExploreStrategy::parse(&strategy)
                .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            let parsed_variants = parse_variants(&check_variants)
                .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            let _ = fail_on_error;
            let opts = UxExploreOptions {
                udid,
                app,
                bundle_id,
                device_type,
                runtime,
                min_os,
                stock,
                out_dir,
                strategy: parsed_strategy,
                max_depth,
                max_nodes,
                max_edges,
                max_seconds,
                deny_patterns: deny_pattern,
                allow_patterns: allow_pattern,
                check_variants: parsed_variants,
                display,
                launch_args: launch_arg,
                dsym,
                use_cow_snapshots: !no_cow_snapshots,
                keep_snapshots,
                settle_ms,
                wait_secs,
                ttl_secs,
                fail_on_error: true,
            };
            let graph = run_blocking_ux_explore(opts, true).await?;
            if want_json {
                crate::emit_json_line(serde_json::to_string_pretty(&graph)?);
            } else {
                print!("{}", format_ux_explore_human(&graph));
            }
            if !graph.passed {
                return Err(CliError::err(
                    if graph.verdict == "unverified" {
                        "ux_explore_unverified"
                    } else {
                        "ux_explore_findings"
                    },
                    format!(
                        "ux explore verdict={}: {} error(s), {} crash(es), {} dead tap(s), {} failed edge(s), {} explored edge(s)",
                        graph.verdict,
                        graph.summary.error_findings,
                        graph.summary.crashes,
                        graph.summary.dead_taps,
                        graph.summary.failed_edges,
                        graph.summary.edges_explored
                    ),
                ));
            }
        }
        UxSub::Report(a) => {
            let UxReportArgs {
                graph,
                out: out_dir,
                inline_images,
                repro_pack,
                open,
                json: sub_json,
            } = *a;
            let want_json = out.json_with(sub_json);
            validate_ux_out_dir(&out_dir)
                .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            if let Some(ref pack) = repro_pack {
                validate_ux_repro_pack_path(pack)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
            }
            let opts = UxReportOptions {
                graph_path: graph,
                out_dir,
                inline_images,
                repro_pack,
            };
            let res = tokio::task::spawn_blocking(move || generate_ux_report(&opts))
                .await
                .map_err(|e| anyhow::anyhow!("ux report worker join failed: {e}"))??;
            if want_json {
                crate::emit_json_line(serde_json::to_string_pretty(&res)?);
            } else {
                print!("{}", format_ux_report_human(&res));
                if open {
                    crate::matrix_cli::open_path_on_macos(&res.html_path);
                }
            }
        }
        UxSub::VerifyPack(a) => {
            let UxVerifyPackArgs {
                pack,
                json: sub_json,
            } = *a;
            let want_json = out.json_with(sub_json);
            let res = tokio::task::spawn_blocking(move || verify_ux_repro_pack_result(&pack))
                .await
                .map_err(|e| anyhow::anyhow!("ux verify-pack worker join failed: {e}"))?
                .map_err(|e| CliError::err("ux_verify_pack_failed", format!("{e:#}")))?;
            if want_json {
                crate::emit_json_line(serde_json::to_string_pretty(&res)?);
            } else {
                print!("{}", format_ux_verify_pack_human(&res));
            }
        }
        UxSub::Session(cmd) => match cmd.sub {
            UxSessionSub::Start(a) => {
                let UxSessionStartArgs {
                    session_dir,
                    bundle_id,
                    app,
                    udid,
                    device_type,
                    runtime,
                    min_os,
                    stock,
                    display,
                    launch_arg,
                    dsym,
                    settle_ms,
                    wait_secs,
                    ttl_secs,
                    owner_pid,
                    json: sub_json,
                } = *a;
                let want_json = out.json_with(sub_json);
                validate_ux_session_dir(&session_dir)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                if owner_pid == Some(0) {
                    return Err(CliError::err(
                        "usage_error",
                        "--owner-pid must be > 0 (omit to default to parent process PID)"
                            .to_string(),
                    ));
                }
                let opts = UxSessionStartOptions {
                    session_dir,
                    bundle_id,
                    app,
                    udid,
                    device_type,
                    runtime,
                    min_os,
                    stock,
                    display,
                    launch_args: launch_arg,
                    dsym,
                    settle_ms,
                    wait_secs,
                    ttl_secs,
                    owner_pid,
                };
                let res = tokio::task::spawn_blocking(move || run_ux_session_start(&opts))
                    .await
                    .map_err(|e| anyhow::anyhow!("ux session start worker join failed: {e}"))??;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", format_ux_session_start_human(&res));
                }
            }
            UxSessionSub::Step(a) => {
                let UxSessionStepArgs {
                    session_dir,
                    action,
                    value,
                    target,
                    distance,
                    json: sub_json,
                } = *a;
                let want_json = out.json_with(sub_json);
                validate_ux_session_dir(&session_dir)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                let parsed_action = parse_cli_session_step_action(&action, value, target, distance)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                let res = tokio::task::spawn_blocking(move || {
                    run_ux_session_step(&session_dir, &parsed_action)
                })
                .await
                .map_err(|e| anyhow::anyhow!("ux session step worker join failed: {e}"))??;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", format_ux_session_step_human(&res));
                }
            }
            UxSessionSub::Checkpoint(a) => {
                let UxSessionCheckpointArgs {
                    session_dir,
                    name,
                    json: sub_json,
                } = *a;
                let want_json = out.json_with(sub_json);
                validate_ux_session_dir(&session_dir)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                validate_ux_checkpoint_name(&name)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                if name == "root" {
                    return Err(CliError::err(
                        "usage_error",
                        "checkpoint name 'root' is reserved for the baseline session snapshot"
                            .to_string(),
                    ));
                }
                let res = tokio::task::spawn_blocking(move || {
                    run_ux_session_checkpoint(&session_dir, &name)
                })
                .await
                .map_err(|e| anyhow::anyhow!("ux session checkpoint worker join failed: {e}"))??;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", format_ux_session_checkpoint_human(&res));
                }
            }
            UxSessionSub::Backtrack(a) => {
                let UxSessionBacktrackArgs {
                    session_dir,
                    snapshot,
                    json: sub_json,
                } = *a;
                let want_json = out.json_with(sub_json);
                validate_ux_session_dir(&session_dir)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                if let Some(ref s) = snapshot {
                    validate_ux_checkpoint_name(s)
                        .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                }
                let res = tokio::task::spawn_blocking(move || {
                    run_ux_session_backtrack(&session_dir, snapshot.as_deref())
                })
                .await
                .map_err(|e| anyhow::anyhow!("ux session backtrack worker join failed: {e}"))??;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", format_ux_session_backtrack_human(&res));
                }
                check_backtrack_result_ok(&res)?;
            }
            UxSessionSub::Status(a) => {
                let UxSessionStatusArgs {
                    session_dir,
                    json: sub_json,
                } = *a;
                let want_json = out.json_with(sub_json);
                validate_ux_session_dir(&session_dir)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                let res = tokio::task::spawn_blocking(move || run_ux_session_status(&session_dir))
                    .await
                    .map_err(|e| anyhow::anyhow!("ux session status worker join failed: {e}"))??;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", format_ux_session_status_human(&res));
                }
            }
            UxSessionSub::Stop(a) => {
                let UxSessionStopArgs {
                    session_dir,
                    restore_root,
                    json: sub_json,
                } = *a;
                let want_json = out.json_with(sub_json);
                validate_ux_session_dir(&session_dir)
                    .map_err(|e| CliError::err("usage_error", e.to_string()))?;
                let res = tokio::task::spawn_blocking(move || {
                    run_ux_session_stop(&session_dir, restore_root)
                })
                .await
                .map_err(|e| anyhow::anyhow!("ux session stop worker join failed: {e}"))??;
                if want_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", format_ux_session_stop_human(&res));
                }
            }
        },
    }
    Ok(())
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "explore"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxExploreParams {
    action: String,
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    udid: Option<String>,
    #[serde(default)]
    device_type: Option<String>,
    #[serde(default)]
    runtime: Option<String>,
    #[serde(default)]
    min_os: Option<String>,
    #[serde(default)]
    stock: bool,
    #[serde(default)]
    out_dir: Option<String>,
    #[serde(default)]
    strategy: Option<String>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    max_nodes: Option<usize>,
    #[serde(default)]
    max_edges: Option<usize>,
    #[serde(default)]
    max_seconds: Option<u64>,
    #[serde(default)]
    deny_patterns: Vec<String>,
    #[serde(default)]
    allow_patterns: Vec<String>,
    #[serde(default)]
    check_variants: Vec<String>,
    #[serde(
        default,
        deserialize_with = "xcloom_sim::display::target::deserialize_opt_display"
    )]
    display: Option<xcloom_sim::display::SimDisplayTarget>,
    #[serde(default)]
    launch_args: Vec<String>,
    #[serde(default)]
    dsym: Option<String>,
    #[serde(default)]
    no_cow_snapshots: bool,
    #[serde(default)]
    keep_snapshots: bool,
    #[serde(default)]
    settle_ms: Option<u64>,
    #[serde(default)]
    wait_secs: Option<u64>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    fail_on_error: Option<bool>,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "report"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxReportParams {
    action: String,
    graph_path: String,
    #[serde(default)]
    out_dir: Option<String>,
    #[serde(default)]
    inline_images: Option<bool>,
    #[serde(default)]
    repro_pack: Option<String>,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "verify_pack"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxVerifyPackParams {
    action: String,
    pack_path: String,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "session_start"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxSessionStartParams {
    action: String,
    #[serde(default)]
    session_dir: Option<String>,
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    udid: Option<String>,
    #[serde(default)]
    device_type: Option<String>,
    #[serde(default)]
    runtime: Option<String>,
    #[serde(default)]
    min_os: Option<String>,
    #[serde(default)]
    stock: bool,
    #[serde(
        default,
        deserialize_with = "xcloom_sim::display::target::deserialize_opt_display"
    )]
    display: Option<xcloom_sim::display::SimDisplayTarget>,
    #[serde(default)]
    launch_args: Vec<String>,
    #[serde(default)]
    dsym: Option<String>,
    #[serde(default)]
    settle_ms: Option<u64>,
    #[serde(default)]
    wait_secs: Option<u64>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    owner_pid: Option<u32>,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "session_step"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxSessionStepParams {
    action: String,
    #[serde(default)]
    session_dir: Option<String>,
    step_action: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    distance: Option<f64>,
    #[serde(default)]
    text: Option<String>,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "session_checkpoint"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxSessionCheckpointParams {
    action: String,
    #[serde(default)]
    session_dir: Option<String>,
    name: String,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "session_backtrack"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxSessionBacktrackParams {
    action: String,
    #[serde(default)]
    session_dir: Option<String>,
    #[serde(default)]
    snapshot_name: Option<String>,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "session_status"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxSessionStatusParams {
    action: String,
    #[serde(default)]
    session_dir: Option<String>,
}

/// Strictly typed MCP parameters for `xcloom_ux` `action: "session_stop"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpUxSessionStopParams {
    action: String,
    #[serde(default)]
    session_dir: Option<String>,
    #[serde(default)]
    restore_root: Option<bool>,
}

#[derive(Debug)]
pub(crate) enum McpUxRequest {
    Explore(Box<UxExploreOptions>),
    Report(UxReportOptions),
    VerifyPack(PathBuf),
    SessionStart(Box<UxSessionStartOptions>),
    SessionStep {
        session_dir: PathBuf,
        step_action: UxSessionStepAction,
    },
    SessionCheckpoint {
        session_dir: PathBuf,
        name: String,
    },
    SessionBacktrack {
        session_dir: PathBuf,
        snapshot_name: Option<String>,
    },
    SessionStatus(PathBuf),
    SessionStop {
        session_dir: PathBuf,
        restore_root: bool,
    },
}

fn trim_non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub(crate) fn parse_mcp_ux_explore_options(args_obj: &Value) -> Result<UxExploreOptions> {
    let params: McpUxExploreParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux parameters (check types and unknown keys)")?;
    if params.action != "explore" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let out_dir = trim_non_empty(params.out_dir)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./ux-explore"));
    validate_ux_out_dir(&out_dir)?;

    let strategy = match trim_non_empty(params.strategy) {
        Some(s) => UxExploreStrategy::parse(&s)?,
        None => UxExploreStrategy::Bfs,
    };
    let check_variants = parse_variants(&params.check_variants)?;
    let defaults = UxExploreOptions::default();

    Ok(UxExploreOptions {
        udid: trim_non_empty(params.udid),
        app: trim_non_empty(params.app).map(PathBuf::from),
        bundle_id: trim_non_empty(params.bundle_id),
        device_type: trim_non_empty(params.device_type),
        runtime: trim_non_empty(params.runtime),
        min_os: trim_non_empty(params.min_os),
        stock: params.stock,
        out_dir,
        strategy,
        max_depth: params.max_depth.unwrap_or(defaults.max_depth),
        max_nodes: params.max_nodes.unwrap_or(defaults.max_nodes),
        max_edges: params.max_edges.unwrap_or(defaults.max_edges),
        max_seconds: params.max_seconds.unwrap_or(defaults.max_seconds),
        deny_patterns: params.deny_patterns,
        allow_patterns: params.allow_patterns,
        check_variants,
        display: params.display,
        launch_args: params.launch_args,
        dsym: trim_non_empty(params.dsym).map(PathBuf::from),
        use_cow_snapshots: !params.no_cow_snapshots,
        keep_snapshots: params.keep_snapshots,
        settle_ms: params.settle_ms.unwrap_or(defaults.settle_ms),
        wait_secs: params.wait_secs.unwrap_or(defaults.wait_secs),
        ttl_secs: params.ttl_secs.unwrap_or(defaults.ttl_secs),
        fail_on_error: params.fail_on_error.unwrap_or(true),
    })
}

pub(crate) fn parse_mcp_ux_report_options(args_obj: &Value) -> Result<UxReportOptions> {
    let params: McpUxReportParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux report parameters (check types and unknown keys)")?;
    if params.action != "report" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let graph_trimmed = params.graph_path.trim();
    if graph_trimmed.is_empty() {
        bail!("graph_path must not be empty");
    }
    let out_dir = trim_non_empty(params.out_dir)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./ux-report"));
    validate_ux_out_dir(&out_dir)?;
    let repro_pack = trim_non_empty(params.repro_pack).map(PathBuf::from);
    if let Some(ref pack) = repro_pack {
        validate_ux_repro_pack_path(pack)?;
    }
    Ok(UxReportOptions {
        graph_path: PathBuf::from(graph_trimmed),
        out_dir,
        inline_images: params.inline_images.unwrap_or(false),
        repro_pack,
    })
}

pub(crate) fn parse_mcp_ux_verify_pack_path(args_obj: &Value) -> Result<PathBuf> {
    let params: McpUxVerifyPackParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux verify_pack parameters (check types and unknown keys)")?;
    if params.action != "verify_pack" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let trimmed = params.pack_path.trim();
    if trimmed.is_empty() {
        bail!("pack_path must not be empty");
    }
    if trimmed.contains('\0') {
        bail!("pack_path must not contain NUL bytes");
    }
    Ok(PathBuf::from(trimmed))
}

fn resolve_mcp_session_dir(raw: Option<String>) -> Result<PathBuf> {
    let dir = trim_non_empty(raw)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./ux-session"));
    validate_ux_session_dir(&dir)?;
    Ok(dir)
}

fn parse_mcp_ux_session_start(args_obj: &Value) -> Result<UxSessionStartOptions> {
    let params: McpUxSessionStartParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux session_start parameters (check types and unknown keys)")?;
    if params.action != "session_start" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let session_dir = resolve_mcp_session_dir(params.session_dir)?;
    if params.owner_pid == Some(0) {
        bail!("owner_pid must be > 0 (omit to default to parent process PID)");
    }
    let defaults = UxSessionStartOptions::default();
    Ok(UxSessionStartOptions {
        session_dir,
        bundle_id: trim_non_empty(params.bundle_id),
        app: trim_non_empty(params.app).map(PathBuf::from),
        udid: trim_non_empty(params.udid),
        device_type: trim_non_empty(params.device_type),
        runtime: trim_non_empty(params.runtime),
        min_os: trim_non_empty(params.min_os),
        stock: params.stock,
        display: params.display,
        launch_args: params.launch_args,
        dsym: trim_non_empty(params.dsym).map(PathBuf::from),
        settle_ms: params.settle_ms.unwrap_or(defaults.settle_ms),
        wait_secs: params.wait_secs.unwrap_or(defaults.wait_secs),
        ttl_secs: params.ttl_secs.unwrap_or(defaults.ttl_secs),
        owner_pid: params.owner_pid,
    })
}

fn parse_mcp_ux_session_step(args_obj: &Value) -> Result<(PathBuf, UxSessionStepAction)> {
    let params: McpUxSessionStepParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux session_step parameters (check types and unknown keys)")?;
    if params.action != "session_step" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let session_dir = resolve_mcp_session_dir(params.session_dir)?;
    let kind = params.step_action.trim().to_ascii_lowercase();
    let step_action = match kind.as_str() {
        "tap" => {
            if params.direction.is_some() || params.distance.is_some() || params.text.is_some() {
                bail!("session_step tap does not accept 'direction', 'distance', or 'text'");
            }
            let target = trim_non_empty(params.target)
                .ok_or_else(|| anyhow::anyhow!("session_step tap requires 'target'"))?;
            UxSessionStepAction::Tap { target }
        }
        "swipe" => {
            if params.target.is_some() || params.text.is_some() {
                bail!("session_step swipe does not accept 'target' or 'text'");
            }
            let direction = trim_non_empty(params.direction)
                .ok_or_else(|| anyhow::anyhow!("session_step swipe requires 'direction'"))?;
            UxSessionStepAction::Swipe {
                direction,
                distance: params.distance.unwrap_or(280.0),
            }
        }
        "type" => {
            if params.direction.is_some() || params.distance.is_some() {
                bail!("session_step type does not accept 'direction' or 'distance'");
            }
            let text = params
                .text
                .ok_or_else(|| anyhow::anyhow!("session_step type requires 'text'"))?;
            UxSessionStepAction::Type {
                text,
                target: trim_non_empty(params.target),
            }
        }
        "back" => {
            if params.target.is_some()
                || params.direction.is_some()
                || params.distance.is_some()
                || params.text.is_some()
            {
                bail!(
                    "session_step back does not accept 'target', 'direction', 'distance', or 'text'"
                );
            }
            UxSessionStepAction::Back
        }
        "relaunch" => {
            if params.target.is_some()
                || params.direction.is_some()
                || params.distance.is_some()
                || params.text.is_some()
            {
                bail!(
                    "session_step relaunch does not accept 'target', 'direction', 'distance', or 'text'"
                );
            }
            UxSessionStepAction::Relaunch
        }
        other => {
            bail!("unknown step_action '{other}' (expected tap, swipe, type, back, or relaunch)")
        }
    };
    step_action.validate()?;
    Ok((session_dir, step_action))
}

fn parse_mcp_ux_session_checkpoint(args_obj: &Value) -> Result<(PathBuf, String)> {
    let params: McpUxSessionCheckpointParams = serde_json::from_value(args_obj.clone()).context(
        "invalid xcloom_ux session_checkpoint parameters (check types and unknown keys)",
    )?;
    if params.action != "session_checkpoint" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let session_dir = resolve_mcp_session_dir(params.session_dir)?;
    validate_ux_checkpoint_name(&params.name)?;
    if params.name == "root" {
        bail!("checkpoint name 'root' is reserved for the baseline session snapshot");
    }
    Ok((session_dir, params.name))
}

fn parse_mcp_ux_session_backtrack(args_obj: &Value) -> Result<(PathBuf, Option<String>)> {
    let params: McpUxSessionBacktrackParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux session_backtrack parameters (check types and unknown keys)")?;
    if params.action != "session_backtrack" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let session_dir = resolve_mcp_session_dir(params.session_dir)?;
    let snapshot_name = trim_non_empty(params.snapshot_name);
    if let Some(ref s) = snapshot_name {
        validate_ux_checkpoint_name(s)?;
    }
    Ok((session_dir, snapshot_name))
}

fn parse_mcp_ux_session_status(args_obj: &Value) -> Result<PathBuf> {
    let params: McpUxSessionStatusParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux session_status parameters (check types and unknown keys)")?;
    if params.action != "session_status" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    resolve_mcp_session_dir(params.session_dir)
}

fn parse_mcp_ux_session_stop(args_obj: &Value) -> Result<(PathBuf, bool)> {
    let params: McpUxSessionStopParams = serde_json::from_value(args_obj.clone())
        .context("invalid xcloom_ux session_stop parameters (check types and unknown keys)")?;
    if params.action != "session_stop" {
        bail!("unknown xcloom_ux action: {}", params.action);
    }
    let session_dir = resolve_mcp_session_dir(params.session_dir)?;
    Ok((session_dir, params.restore_root.unwrap_or(false)))
}

pub(crate) fn parse_mcp_ux_request(args_obj: &Value) -> Result<McpUxRequest> {
    let action = args_obj
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid xcloom_ux parameters: missing string 'action' (expected explore, report, verify_pack, session_start, session_step, session_checkpoint, session_backtrack, session_status, or session_stop)"
            )
        })?;
    match action {
        "explore" => Ok(McpUxRequest::Explore(Box::new(
            parse_mcp_ux_explore_options(args_obj)?,
        ))),
        "report" => Ok(McpUxRequest::Report(parse_mcp_ux_report_options(args_obj)?)),
        "verify_pack" => Ok(McpUxRequest::VerifyPack(parse_mcp_ux_verify_pack_path(
            args_obj,
        )?)),
        "session_start" => Ok(McpUxRequest::SessionStart(Box::new(
            parse_mcp_ux_session_start(args_obj)?,
        ))),
        "session_step" => {
            let (session_dir, step_action) = parse_mcp_ux_session_step(args_obj)?;
            Ok(McpUxRequest::SessionStep {
                session_dir,
                step_action,
            })
        }
        "session_checkpoint" => {
            let (session_dir, name) = parse_mcp_ux_session_checkpoint(args_obj)?;
            Ok(McpUxRequest::SessionCheckpoint { session_dir, name })
        }
        "session_backtrack" => {
            let (session_dir, snapshot_name) = parse_mcp_ux_session_backtrack(args_obj)?;
            Ok(McpUxRequest::SessionBacktrack {
                session_dir,
                snapshot_name,
            })
        }
        "session_status" => Ok(McpUxRequest::SessionStatus(parse_mcp_ux_session_status(
            args_obj,
        )?)),
        "session_stop" => {
            let (session_dir, restore_root) = parse_mcp_ux_session_stop(args_obj)?;
            Ok(McpUxRequest::SessionStop {
                session_dir,
                restore_root,
            })
        }
        other => {
            bail!(
                "unknown xcloom_ux action: {other} (expected explore, report, verify_pack, session_start, session_step, session_checkpoint, session_backtrack, session_status, or session_stop)"
            )
        }
    }
}

pub(crate) async fn run_mcp_ux_with_cancel(
    args_obj: &Value,
    cancel_ctx: crate::matrix_cli::ParallelCancelContext,
) -> Result<String> {
    match parse_mcp_ux_request(args_obj)? {
        McpUxRequest::Explore(opts) => {
            let _drop_guard = CancelOnDrop(Arc::clone(&cancel_ctx.cancel));
            let worker_cancel = Arc::clone(&cancel_ctx.cancel);
            let worker_guard = cancel_ctx.track_worker();
            let graph = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_explore_with_cancel(&opts, Some(worker_cancel))
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux explore worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&graph)?)
        }
        McpUxRequest::Report(opts) => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                generate_ux_report(&opts)
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux report worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::VerifyPack(pack_path) => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                verify_ux_repro_pack_result(&pack_path)
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux verify_pack worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::SessionStart(opts) => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_session_start(&opts)
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux session_start worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::SessionStep {
            session_dir,
            step_action,
        } => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_session_step(&session_dir, &step_action)
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux session_step worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::SessionCheckpoint { session_dir, name } => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_session_checkpoint(&session_dir, &name)
            })
            .await
            .map_err(|e| {
                anyhow::anyhow!("xcloom_ux session_checkpoint worker join failed: {e}")
            })??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::SessionBacktrack {
            session_dir,
            snapshot_name,
        } => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_session_backtrack(&session_dir, snapshot_name.as_deref())
            })
            .await
            .map_err(|e| {
                anyhow::anyhow!("xcloom_ux session_backtrack worker join failed: {e}")
            })??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::SessionStatus(session_dir) => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_session_status(&session_dir)
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux session_status worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        McpUxRequest::SessionStop {
            session_dir,
            restore_root,
        } => {
            let worker_guard = cancel_ctx.track_worker();
            let res = tokio::task::spawn_blocking(move || {
                let _active = worker_guard;
                run_ux_session_stop(&session_dir, restore_root)
            })
            .await
            .map_err(|e| anyhow::anyhow!("xcloom_ux session_stop worker join failed: {e}"))??;
            Ok(serde_json::to_string_pretty(&res)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mcp_ux_rejects_unknown_keys_and_wrong_types() {
        let err = parse_mcp_ux_explore_options(&json!({
            "action": "explore",
            "bundle_id": "com.example.App",
            "bogus_key": true
        }))
        .unwrap_err();
        assert!(err.to_string().contains("invalid xcloom_ux parameters"));

        let err = parse_mcp_ux_explore_options(&json!({
            "action": "explore",
            "bundle_id": "com.example.App",
            "max_depth": "5"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("invalid xcloom_ux parameters"));

        let err = parse_mcp_ux_explore_options(&json!({
            "action": "explore",
            "bundle_id": "com.example.App",
            "check_variants": "dark"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("invalid xcloom_ux parameters"));

        let err = parse_mcp_ux_explore_options(&json!({
            "action": "explore",
            "bundle_id": "com.example.App",
            "out_dir": "../escape"
        }))
        .unwrap_err();
        assert!(err.to_string().contains(".."));

        let opts = parse_mcp_ux_explore_options(&json!({
            "action": "explore",
            "bundle_id": "com.example.App",
            "max_depth": 2,
            "check_variants": ["dark", "ax-xxxl"],
            "out_dir": "./out/ux"
        }))
        .unwrap();
        assert_eq!(opts.max_depth, 2);
        assert_eq!(
            opts.check_variants,
            vec![UxVariantKind::Dark, UxVariantKind::AxXxxl]
        );
    }

    #[test]
    fn mcp_ux_report_and_verify_pack_strict_parsing_rejects_unknown_keys_wrong_types_and_bad_ext() {
        // Valid report payload parses cleanly through request dispatcher.
        let req = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "out_dir": "./ux-report",
            "inline_images": true,
            "repro_pack": "./ux-report/demo.uxpack.tar.gz"
        }))
        .unwrap();
        match req {
            McpUxRequest::Report(opts) => {
                assert_eq!(opts.graph_path, PathBuf::from("./ux-explore/ux-graph.json"));
                assert_eq!(opts.out_dir, PathBuf::from("./ux-report"));
                assert!(opts.inline_images);
                assert_eq!(
                    opts.repro_pack,
                    Some(PathBuf::from("./ux-report/demo.uxpack.tar.gz"))
                );
            }
            _ => panic!("expected Report request"),
        }

        // `inline_images: null` defaults cleanly to false.
        let req_null = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "inline_images": null
        }))
        .unwrap();
        match req_null {
            McpUxRequest::Report(opts) => assert!(!opts.inline_images),
            _ => panic!("expected Report request"),
        }

        // `.xclr` repro pack extension must be rejected (reserved for encrypted `xcloom repro` capsules).
        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "repro_pack": "./ux-report/demo.xclr"
        }))
        .unwrap_err();
        assert!(err.to_string().contains(".tar.gz or .tgz"));

        // Unknown key (and explore-only keys) rejected strictly on action: "report".
        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "bogus_key": 1
        }))
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("invalid xcloom_ux report parameters"));

        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "max_depth": 3
        }))
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("invalid xcloom_ux report parameters"));

        // Wrong type for inline_images (string instead of bool) rejected strictly.
        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "inline_images": "true"
        }))
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("invalid xcloom_ux report parameters"));

        // Missing required graph_path rejected strictly.
        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "out_dir": "./ux-report"
        }))
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("invalid xcloom_ux report parameters"));

        // Path traversal in out_dir or repro_pack rejected strictly.
        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "out_dir": "../escape"
        }))
        .unwrap_err();
        assert!(err.to_string().contains(".."));

        let err = parse_mcp_ux_request(&json!({
            "action": "report",
            "graph_path": "./ux-explore/ux-graph.json",
            "repro_pack": "../escape.tar.gz"
        }))
        .unwrap_err();
        assert!(err.to_string().contains(".."));

        // Valid `verify_pack` payload parses cleanly.
        let req_vp = parse_mcp_ux_request(&json!({
            "action": "verify_pack",
            "pack_path": "./ux-report/demo.uxpack.tar.gz"
        }))
        .unwrap();
        match req_vp {
            McpUxRequest::VerifyPack(p) => {
                assert_eq!(p, PathBuf::from("./ux-report/demo.uxpack.tar.gz"));
            }
            _ => panic!("expected VerifyPack request"),
        }

        // `verify_pack` rejects unknown keys, wrong types, and empty pack_path.
        assert!(parse_mcp_ux_request(&json!({
            "action": "verify_pack",
            "pack_path": "./demo.tar.gz",
            "extra": true
        }))
        .unwrap_err()
        .to_string()
        .contains("invalid xcloom_ux verify_pack parameters"));

        assert!(parse_mcp_ux_request(&json!({
            "action": "verify_pack",
            "pack_path": 123
        }))
        .unwrap_err()
        .to_string()
        .contains("invalid xcloom_ux verify_pack parameters"));

        assert!(parse_mcp_ux_request(&json!({
            "action": "verify_pack",
            "pack_path": "   "
        }))
        .unwrap_err()
        .to_string()
        .contains("pack_path must not be empty"));

        // Unknown action rejected strictly.
        let err = parse_mcp_ux_request(&json!({
            "action": "bogus"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("unknown xcloom_ux action"));
    }

    #[test]
    fn mcp_ux_session_actions_enforce_deny_unknown_fields_and_input_validation() {
        // Valid session_start
        match parse_mcp_ux_request(&json!({
            "action": "session_start",
            "session_dir": "./my-session",
            "bundle_id": "com.example.App",
            "settle_ms": 1200
        }))
        .unwrap()
        {
            McpUxRequest::SessionStart(opts) => {
                assert_eq!(opts.session_dir, PathBuf::from("./my-session"));
                assert_eq!(opts.bundle_id.as_deref(), Some("com.example.App"));
                assert_eq!(opts.settle_ms, 1200);
            }
            _ => panic!("expected SessionStart"),
        }

        // Valid session_step variants
        match parse_mcp_ux_request(&json!({
            "action": "session_step",
            "session_dir": "./my-session",
            "step_action": "tap",
            "target": "@e2"
        }))
        .unwrap()
        {
            McpUxRequest::SessionStep { step_action, .. } => {
                assert_eq!(
                    step_action,
                    UxSessionStepAction::Tap {
                        target: "@e2".to_string()
                    }
                );
            }
            _ => panic!("expected SessionStep"),
        }
        match parse_mcp_ux_request(&json!({
            "action": "session_step",
            "session_dir": "./my-session",
            "step_action": "swipe",
            "direction": "up",
            "distance": 320.0
        }))
        .unwrap()
        {
            McpUxRequest::SessionStep { step_action, .. } => {
                assert_eq!(
                    step_action,
                    UxSessionStepAction::Swipe {
                        direction: "up".to_string(),
                        distance: 320.0
                    }
                );
            }
            _ => panic!("expected SessionStep"),
        }
        match parse_mcp_ux_request(&json!({
            "action": "session_step",
            "step_action": "type",
            "text": "hello",
            "target": "id:email"
        }))
        .unwrap()
        {
            McpUxRequest::SessionStep { step_action, .. } => {
                assert_eq!(
                    step_action,
                    UxSessionStepAction::Type {
                        text: "hello".to_string(),
                        target: Some("id:email".to_string())
                    }
                );
            }
            _ => panic!("expected SessionStep"),
        }
        assert!(matches!(
            parse_mcp_ux_request(&json!({
                "action": "session_checkpoint",
                "session_dir": "./my-session",
                "name": "before_checkout"
            }))
            .unwrap(),
            McpUxRequest::SessionCheckpoint { .. }
        ));
        assert!(matches!(
            parse_mcp_ux_request(&json!({
                "action": "session_backtrack",
                "session_dir": "./my-session",
                "snapshot_name": "before_checkout"
            }))
            .unwrap(),
            McpUxRequest::SessionBacktrack { .. }
        ));
        assert!(matches!(
            parse_mcp_ux_request(&json!({
                "action": "session_status",
                "session_dir": "./my-session"
            }))
            .unwrap(),
            McpUxRequest::SessionStatus(_)
        ));
        assert!(matches!(
            parse_mcp_ux_request(&json!({
                "action": "session_stop",
                "session_dir": "./my-session",
                "restore_root": true
            }))
            .unwrap(),
            McpUxRequest::SessionStop {
                restore_root: true,
                ..
            }
        ));

        // Strict deny_unknown_fields on every session_* action
        for bad_payload in [
            json!({"action": "session_start", "bogus": 1}),
            json!({"action": "session_step", "step_action": "back", "bogus": 1}),
            json!({"action": "session_checkpoint", "name": "ok", "bogus": 1}),
            json!({"action": "session_backtrack", "bogus": 1}),
            json!({"action": "session_status", "bogus": 1}),
            json!({"action": "session_stop", "bogus": 1}),
        ] {
            assert!(
                parse_mcp_ux_request(&bad_payload).is_err(),
                "expected unknown field error for {bad_payload}"
            );
        }

        // Invalid checkpoint name and path traversal rejected strictly
        assert!(parse_mcp_ux_request(&json!({
            "action": "session_checkpoint",
            "name": "../escape"
        }))
        .is_err());
        assert!(parse_mcp_ux_request(&json!({
            "action": "session_status",
            "session_dir": "../escape"
        }))
        .is_err());
        assert!(parse_mcp_ux_request(&json!({
            "action": "session_step",
            "step_action": "swipe",
            "direction": "diagonal"
        }))
        .is_err());

        // `owner_pid` validation on session_start (accepts > 0, rejects 0)
        match parse_mcp_ux_request(&json!({
            "action": "session_start",
            "bundle_id": "com.example.App",
            "owner_pid": 42424
        }))
        .unwrap()
        {
            McpUxRequest::SessionStart(opts) => assert_eq!(opts.owner_pid, Some(42424)),
            _ => panic!("expected SessionStart"),
        }
        assert!(parse_mcp_ux_request(&json!({
            "action": "session_start",
            "bundle_id": "com.example.App",
            "owner_pid": 0
        }))
        .is_err());

        // Reserved checkpoint name `root` rejected strictly
        assert!(parse_mcp_ux_request(&json!({
            "action": "session_checkpoint",
            "name": "root"
        }))
        .is_err());

        // Incompatible fields rejected strictly per `step_action`
        for bad_step in [
            json!({"action": "session_step", "step_action": "tap", "target": "@e1", "direction": "up"}),
            json!({"action": "session_step", "step_action": "tap", "target": "@e1", "distance": 120.0}),
            json!({"action": "session_step", "step_action": "tap", "target": "@e1", "text": "x"}),
            json!({"action": "session_step", "step_action": "swipe", "direction": "up", "target": "@e1"}),
            json!({"action": "session_step", "step_action": "swipe", "direction": "up", "text": "x"}),
            json!({"action": "session_step", "step_action": "type", "text": "hi", "direction": "up"}),
            json!({"action": "session_step", "step_action": "type", "text": "hi", "distance": 120.0}),
            json!({"action": "session_step", "step_action": "back", "target": "@e1"}),
            json!({"action": "session_step", "step_action": "back", "direction": "right"}),
            json!({"action": "session_step", "step_action": "relaunch", "text": "hi"}),
        ] {
            assert!(
                parse_mcp_ux_request(&bad_step).is_err(),
                "expected incompatible field rejection for {bad_step}"
            );
        }

        // Diverged backtrack must map to non-zero CliError (`ux_backtrack_diverged`), while
        // non-diverged backtrack succeeds cleanly.
        let diverged_res = UxSessionBacktrackResult {
            schema_version: 1,
            ok: false,
            session_id: "s1".to_string(),
            session_dir: PathBuf::from("./ux-session"),
            snapshot_name: "typed_form".to_string(),
            from_node_id: "n2".to_string(),
            expected_node_id: "n2".to_string(),
            current_node_id: "unknown".to_string(),
            diverged: true,
            warnings: vec!["diverged".to_string()],
            findings: Vec::new(),
            screenshot_path: PathBuf::from("./ux-session/assets/bt.png"),
            tree_summary: xcloom_sim::UxSessionTreeSummary {
                fingerprint: "s_unknown".to_string(),
                title: "Unknown".to_string(),
                viewport_width: 393.0,
                viewport_height: 852.0,
                element_count: 1,
                interactive_count: 0,
                elements: Vec::new(),
            },
            restores_performed: 1,
        };
        let err = check_backtrack_result_ok(&diverged_res).unwrap_err();
        assert!(err.to_string().contains("diverged"));
        let mut ok_res = diverged_res;
        ok_res.ok = true;
        ok_res.diverged = false;
        ok_res.current_node_id = "n2".to_string();
        assert!(check_backtrack_result_ok(&ok_res).is_ok());
    }

    #[test]
    fn format_ux_explore_human_includes_scope_footer() {
        let graph = UxExploreGraph {
            schema_version: 1,
            ok: true,
            passed: true,
            verdict: "pass".to_string(),
            generated_at_unix: 0,
            udid: "SIM-UDID".to_string(),
            device_name: "iPhone 17 Pro".to_string(),
            bundle_id: "com.example.App".to_string(),
            app_path: None,
            out_dir: PathBuf::from("./ux-explore"),
            graph_path: PathBuf::from("./ux-explore/ux-graph.json"),
            leased_by_explore: false,
            released_and_shut_down: false,
            slim_source: None,
            elapsed_ms: 420,
            budget: xcloom_sim::UxBudgetStatus {
                strategy: "bfs".to_string(),
                max_depth: 3,
                max_nodes: 24,
                max_edges: 64,
                max_seconds: 120,
                stop_reason: "exhausted".to_string(),
            },
            cow_stats: xcloom_sim::UxCowStats::default(),
            shared_not_isolated: xcloom_sim::UxSharedStateIsolation {
                status: "none".to_string(),
                app_groups: Vec::new(),
                reason: None,
            },
            feel_probe: xcloom_sim::UxFeelProbeStatus {
                status: "unavailable".to_string(),
                reason: "not enabled".to_string(),
            },
            variant_nodes_capped_at: None,
            summary: xcloom_sim::UxExploreSummary {
                nodes_discovered: 3,
                edges_explored: 4,
                ..Default::default()
            },
            nodes: Vec::new(),
            edges: Vec::new(),
            findings: Vec::new(),
        };
        let rendered = format_ux_explore_human(&graph);
        assert!(rendered.contains("xcloom ux explore: com.example.App"));
        assert!(rendered.contains(
            "  scope: unattended smoke crawl (dead taps, crashes, OSLog, layout); use `xcloom ux session` for intent-driven flows\n"
        ));
    }
}
