//! Single interactive UX session step execution: action dispatch, crash/OSLog telemetry,
//! visual/tree diffing, dead-tap & layout auditing, and state-graph persistence.

use super::super::audit::{
    audit_ux_tree_with_occlusion, ax_application_name,
    compute_interactive_signature_set_with_occlusion, compute_state_fingerprint_with_occlusion,
    UxBackendTapReceipt, UxExploreEdge, UxExploreGraph, UxFinding, UxForegroundStatus,
    UxReplayStep, UxStateNode, UX_DEAD_TAP_MAX_MISMATCH_PCT,
};
use super::super::report::write_bytes_atomic_nofollow;
use super::super::UxExploreBackend;
use super::storage::{
    ensure_confined_subdir, find_back_button, load_session_graph, load_session_record,
    now_unix_secs, persist_session_and_graph, push_seen_logs, read_confined_file_optional,
    recompute_graph_summary, resolve_existing_session_dir, resolve_tap_target,
    selector_for_element, summarize_tree_with_occlusion, ConfinedRead, SessionFileLock,
};
use super::types::{
    UxSessionRecord, UxSessionStepAction, UxSessionStepResult, UxSessionTreeSummary,
    MAX_SCREENSHOT_BYTES, UX_SESSION_SCHEMA_VERSION,
};
use crate::capture::is_springboard_ax_root;
use crate::occlusion::OcclusionScan;
use crate::png_diff::compare_png_bytes;
use crate::telemetry::{diff_ui_trees, SymbolicatedCrashSummary, TreeDiffSummary};
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct StepContext<'a> {
    canon_session_dir: &'a Path,
    action: &'a UxSessionStepAction,
    step_index: usize,
    edge_id: String,
    from_node_id: String,
    before_rel: String,
    after_rel: String,
    after_shot_abs: PathBuf,
    t0: Instant,
}

struct DispatchedAction {
    target_selector: String,
    target_role: String,
    target_label: String,
    tap_point: [f64; 2],
    action_err_opt: Option<String>,
    receipt: UxBackendTapReceipt,
}

struct StepTelemetry {
    new_crashes: Vec<SymbolicatedCrashSummary>,
    new_error_logs: Vec<String>,
}

struct EvaluatedStepFindings {
    escaped_app: bool,
    dead_tap: bool,
    edge_findings: Vec<UxFinding>,
    new_findings: Vec<UxFinding>,
}

/// Execute one explicit interactive action inside an active UX session, auditing visual diff,
/// AX tree diff, dead taps, crashes, OSLog errors, and layout/HIG issues.
pub fn ux_session_step<B: UxExploreBackend>(
    session_dir: &Path,
    action: &UxSessionStepAction,
    backend: &mut B,
) -> Result<UxSessionStepResult> {
    action.validate()?;
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_step_locked(&canon_session_dir, action, backend)
}

pub(super) fn ux_session_step_locked<B: UxExploreBackend>(
    canon_session_dir: &Path,
    action: &UxSessionStepAction,
    backend: &mut B,
) -> Result<UxSessionStepResult> {
    let mut record = load_session_record(canon_session_dir)?;
    if !record.active {
        bail!(
            "UX session '{}' in '{}' is already stopped; start a new session to run steps",
            record.session_id,
            canon_session_dir.display()
        );
    }
    let mut graph = load_session_graph(canon_session_dir)?;

    let disp = record.display;
    let (before_tree, before_occ) = match record.last_tree.clone() {
        Some(t) => (t, record.last_occlusion.clone()),
        None => backend.capture_tree_with_occlusion(disp)?,
    };
    let before_png = match read_confined_file_optional(
        canon_session_dir,
        &record.current_screenshot_rel,
        MAX_SCREENSHOT_BYTES,
    )? {
        ConfinedRead::Bytes(bytes) => bytes,
        ConfinedRead::NotFound => backend.capture_screenshot(disp)?,
    };

    let step_index = record.step_count + 1;
    let edge_id = format!("e{step_index}");
    let before_rel = format!("assets/{edge_id}_before.png");
    let after_rel = format!("assets/{edge_id}_after.png");
    let ctx = StepContext {
        canon_session_dir,
        action,
        step_index,
        edge_id,
        from_node_id: record.current_node_id.clone(),
        before_rel,
        after_shot_abs: canon_session_dir.join(&after_rel),
        after_rel,
        t0: Instant::now(),
    };

    // Resolve action target BEFORE dispatching or writing artifacts so missing selectors fail
    // closed cleanly without mutating the simulator or polluting ux-graph.json.
    let dispatched = dispatch_step_action(action, &record, &before_tree, ctx.t0, backend)?;

    let after_fg = backend.foreground_app_status(&record.bundle_id);
    let after_tree_res = match &dispatched.action_err_opt {
        None => backend.capture_tree_with_occlusion(disp),
        Some(err_msg) => Err(anyhow::anyhow!("{err_msg}")),
    };

    let needs_flush = matches!(after_fg, UxForegroundStatus::NotRunning)
        || dispatched.action_err_opt.is_some()
        || after_tree_res.is_err();
    let telemetry = collect_step_telemetry(&mut record, backend, needs_flush);

    // Handle action failure or post-step tree capture failure WITHOUT losing crash/OSLog telemetry.
    if dispatched.action_err_opt.is_some() || after_tree_res.is_err() {
        let tree_err = after_tree_res.err().map(|e| format!("{e:#}"));
        let after_png = backend
            .capture_screenshot(disp)
            .unwrap_or_else(|_| before_png.clone());
        return persist_failed_step_result(
            &ctx,
            &mut record,
            &mut graph,
            dispatched,
            telemetry,
            FailedStepAssets {
                tree_err,
                before_tree,
                before_occ,
                before_png,
                after_png,
            },
        );
    }

    let (after_tree, after_occ) = after_tree_res?;
    let after_png = backend.capture_screenshot(disp)?;
    write_bytes_atomic_nofollow(&canon_session_dir.join(&ctx.before_rel), &before_png)?;
    write_bytes_atomic_nofollow(&ctx.after_shot_abs, &after_png)?;

    let visual_mismatch_pct = compare_png_bytes(&before_png, &after_png, 4, 100.0, false)
        .ok()
        .map(|(d, _)| (d.mismatch_pct * 1000.0).round() / 1000.0)
        .filter(|p| p.is_finite());
    let tree_diff = diff_ui_trees(Some(&before_tree), Some(&after_tree));
    let (before_fp, _) =
        compute_state_fingerprint_with_occlusion(&before_tree, before_occ.as_ref());
    let tree_summary = summarize_tree_with_occlusion(&after_tree, after_occ.as_ref());

    let mut evaluated = evaluate_step_findings(
        &ctx,
        &record,
        &dispatched.target_label,
        &telemetry,
        StepEvalInputs {
            after_fg: &after_fg,
            after_tree: &after_tree,
            before_fp: &before_fp,
            tree_summary: &tree_summary,
            tree_diff: &tree_diff,
            visual_mismatch_pct,
        },
    );

    let app_left_or_crashed = !telemetry.new_crashes.is_empty() || evaluated.escaped_app;
    let (to_node_id, is_loop_edge) = resolve_post_step_node(
        &ctx,
        &mut graph,
        &dispatched,
        PostStepNodeInputs {
            app_left_or_crashed,
            disp,
            after_tree: &after_tree,
            after_occ: after_occ.as_ref(),
            after_png: &after_png,
            tree_summary: &tree_summary,
            new_findings: &mut evaluated.new_findings,
        },
    )?;

    let edge_status = if !telemetry.new_crashes.is_empty() {
        "crashed"
    } else if evaluated.escaped_app {
        "app_escaped"
    } else {
        "ok"
    };

    graph.edges.push(UxExploreEdge {
        id: ctx.edge_id.clone(),
        status: edge_status.to_string(),
        from_node: ctx.from_node_id.clone(),
        to_node: to_node_id.clone(),
        is_loop_edge,
        action: action.action_label().to_string(),
        target_selector: dispatched.target_selector,
        target_role: dispatched.target_role,
        target_label: dispatched.target_label,
        tap_point: dispatched.tap_point,
        driver: dispatched.receipt.driver,
        elapsed_ms: dispatched.receipt.elapsed_ms,
        settled_ms: dispatched.receipt.settled_ms,
        visual_mismatch_pct,
        dead_tap: evaluated.dead_tap,
        before_screenshot_rel: ctx.before_rel,
        after_screenshot_rel: ctx.after_rel.clone(),
        tree_diff: tree_diff.clone(),
        oslog_errors: telemetry.new_error_logs.clone(),
        crashes: telemetry.new_crashes.clone(),
        findings: evaluated.edge_findings,
    });
    graph.elapsed_ms = graph
        .elapsed_ms
        .saturating_add(ctx.t0.elapsed().as_millis() as u64);
    recompute_graph_summary(&mut graph);

    record.step_count = ctx.step_index;
    record.current_node_id = to_node_id.clone();
    record.current_screenshot_rel = ctx.after_rel;
    record.updated_at_unix = now_unix_secs();
    record.last_tree = if app_left_or_crashed {
        None
    } else {
        Some(after_tree)
    };
    record.last_occlusion = if app_left_or_crashed { None } else { after_occ };

    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    Ok(UxSessionStepResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        step_index: ctx.step_index,
        edge_id: ctx.edge_id,
        status: edge_status.to_string(),
        action: action.action_label().to_string(),
        from_node_id: ctx.from_node_id,
        to_node_id: to_node_id.clone(),
        current_node_id: to_node_id,
        is_loop_edge,
        dead_tap: evaluated.dead_tap,
        crashed: !telemetry.new_crashes.is_empty(),
        visual_mismatch_pct,
        tree_diff,
        oslog_errors: telemetry.new_error_logs,
        crashes: telemetry.new_crashes,
        new_findings: evaluated.new_findings,
        all_findings_count: graph.findings.len(),
        screenshot_path: ctx.after_shot_abs,
        graph_path: graph.graph_path,
        tree_summary,
    })
}

fn dispatch_step_action<B: UxExploreBackend>(
    action: &UxSessionStepAction,
    record: &UxSessionRecord,
    before_tree: &UiTreeSnapshot,
    t0: Instant,
    backend: &mut B,
) -> Result<DispatchedAction> {
    let disp = record.display;
    let (target_selector, target_role, target_label, tap_point, receipt_res) = match action {
        UxSessionStepAction::Tap { target } => {
            let (sel, role, label, pt) = resolve_tap_target(target, before_tree)?;
            let res = backend.tap_element(&sel, pt, disp, record.settle_ms);
            (sel, role, label, [pt.0, pt.1], res)
        }
        UxSessionStepAction::Swipe {
            direction,
            distance,
        } => {
            let norm = direction.trim().to_ascii_lowercase();
            let res = backend.swipe(&norm, *distance, disp, record.settle_ms);
            (
                format!("swipe:{norm}"),
                "Gesture".to_string(),
                format!("swipe {norm}"),
                [
                    before_tree.viewport_width / 2.0,
                    before_tree.viewport_height / 2.0,
                ],
                res,
            )
        }
        UxSessionStepAction::Type { text, target } => {
            let sel = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let res = backend.type_text(sel.as_deref(), text, disp, record.settle_ms);
            (
                sel.unwrap_or_else(|| "[focused]".to_string()),
                "TextField".to_string(),
                format!("type ({} chars)", text.chars().count()),
                [0.0, 0.0],
                res,
            )
        }
        UxSessionStepAction::Back => {
            if let Some(btn) = find_back_button(before_tree) {
                let sel = selector_for_element(btn);
                let pt = (btn.x + btn.width / 2.0, btn.y + btn.height / 2.0);
                let res = backend.tap_element(&sel, pt, disp, record.settle_ms);
                (
                    sel,
                    btn.role.clone(),
                    if btn.label.is_empty() {
                        "Back".to_string()
                    } else {
                        btn.label.clone()
                    },
                    [pt.0, pt.1],
                    res,
                )
            } else {
                let res = backend.swipe("right", 260.0, disp, record.settle_ms);
                (
                    "swipe:right".to_string(),
                    "Navigation".to_string(),
                    "back (edge swipe)".to_string(),
                    [16.0, before_tree.viewport_height / 2.0],
                    res,
                )
            }
        }
        UxSessionStepAction::Relaunch => {
            let res = backend
                .launch_app(&record.bundle_id, &record.launch_args)
                .map(|()| UxBackendTapReceipt {
                    driver: "simctl_launch".to_string(),
                    settled_ms: Some(t0.elapsed().as_millis() as u64),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                });
            (
                record.bundle_id.clone(),
                "Application".to_string(),
                "relaunch".to_string(),
                [0.0, 0.0],
                res,
            )
        }
    };

    let (action_err_opt, receipt) = match receipt_res {
        Ok(r) => (None, r),
        Err(err) => (
            Some(format!("{err:#}")),
            UxBackendTapReceipt {
                driver: "failed".to_string(),
                settled_ms: None,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            },
        ),
    };

    Ok(DispatchedAction {
        target_selector,
        target_role,
        target_label,
        tap_point,
        action_err_opt,
        receipt,
    })
}

fn collect_step_telemetry<B: UxExploreBackend>(
    record: &mut UxSessionRecord,
    backend: &mut B,
    needs_crash_flush: bool,
) -> StepTelemetry {
    let known_crashes: HashSet<PathBuf> = record.known_crash_paths.iter().cloned().collect();
    let mut new_crashes: Vec<SymbolicatedCrashSummary> = backend
        .recent_crashes(&record.bundle_id, record.dsym.as_deref())
        .unwrap_or_default()
        .into_iter()
        .filter(|c| !known_crashes.contains(&c.ips_path))
        .collect();
    if new_crashes.is_empty() && needs_crash_flush {
        backend.wait_for_crash_flush();
        new_crashes = backend
            .recent_crashes(&record.bundle_id, record.dsym.as_deref())
            .unwrap_or_default()
            .into_iter()
            .filter(|c| !known_crashes.contains(&c.ips_path))
            .collect();
    }
    for c in &new_crashes {
        if !record.known_crash_paths.contains(&c.ips_path) {
            record.known_crash_paths.push(c.ips_path.clone());
        }
    }

    let seen_logs_set: HashSet<String> = record.seen_error_logs.iter().cloned().collect();
    let new_error_logs: Vec<String> = backend
        .recent_error_logs(&record.bundle_id, 10)
        .unwrap_or_default()
        .into_iter()
        .filter(|line| !seen_logs_set.contains(line))
        .take(20)
        .collect();
    push_seen_logs(&mut record.seen_error_logs, &new_error_logs);

    StepTelemetry {
        new_crashes,
        new_error_logs,
    }
}

struct FailedStepAssets {
    tree_err: Option<String>,
    before_tree: UiTreeSnapshot,
    before_occ: Option<OcclusionScan>,
    before_png: Vec<u8>,
    after_png: Vec<u8>,
}

fn persist_failed_step_result(
    ctx: &StepContext<'_>,
    record: &mut UxSessionRecord,
    graph: &mut UxExploreGraph,
    dispatched: DispatchedAction,
    telemetry: StepTelemetry,
    assets: FailedStepAssets,
) -> Result<UxSessionStepResult> {
    write_bytes_atomic_nofollow(
        &ctx.canon_session_dir.join(&ctx.before_rel),
        &assets.before_png,
    )?;
    write_bytes_atomic_nofollow(&ctx.after_shot_abs, &assets.after_png)?;

    let mut edge_findings = Vec::new();
    let mut new_findings = Vec::new();
    let err_detail = dispatched
        .action_err_opt
        .clone()
        .or(assets.tree_err)
        .unwrap_or_else(|| "unknown step error".to_string());

    let (edge_status, primary_finding) = if !telemetry.new_crashes.is_empty() {
        (
            "crashed",
            UxFinding {
                code: "APP_CRASH".to_string(),
                severity: "error".to_string(),
                node_id: Some(ctx.from_node_id.clone()),
                edge_id: Some(ctx.edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(dispatched.target_label.clone()),
                bounds: None,
                message: format!(
                    "App crashed during {} '{}' ({} crash report(s)): {}",
                    ctx.action.action_label(),
                    dispatched.target_label,
                    telemetry.new_crashes.len(),
                    err_detail
                ),
                suggestion:
                    "Inspect symbolicated crash frames and backtrack to the previous checkpoint."
                        .to_string(),
            },
        )
    } else if dispatched.action_err_opt.is_some() {
        (
            "action_failed",
            UxFinding {
                code: "ACTION_FAILED".to_string(),
                severity: "error".to_string(),
                node_id: Some(ctx.from_node_id.clone()),
                edge_id: Some(ctx.edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(dispatched.target_label.clone()),
                bounds: None,
                message: format!(
                    "{} '{}' failed: {}",
                    ctx.action.action_label(),
                    dispatched.target_label,
                    err_detail
                ),
                suggestion: "Check element availability or relaunch/backtrack the app.".to_string(),
            },
        )
    } else {
        (
            "capture_failed",
            UxFinding {
                code: "CAPTURE_FAILED".to_string(),
                severity: "error".to_string(),
                node_id: Some(ctx.from_node_id.clone()),
                edge_id: Some(ctx.edge_id.clone()),
                variant: None,
                element_ref: None,
                element_label: Some(dispatched.target_label.clone()),
                bounds: None,
                message: format!(
                    "Accessibility tree capture failed after {} '{}': {}",
                    ctx.action.action_label(),
                    dispatched.target_label,
                    err_detail
                ),
                suggestion:
                    "Check whether the app hung on the main thread, then relaunch or backtrack."
                        .to_string(),
            },
        )
    };
    edge_findings.push(primary_finding.clone());
    new_findings.push(primary_finding);

    if let Some(oslog_finding) =
        build_oslog_finding(ctx, &dispatched.target_label, &telemetry.new_error_logs)
    {
        edge_findings.push(oslog_finding.clone());
        new_findings.push(oslog_finding);
    }

    graph.edges.push(UxExploreEdge {
        id: ctx.edge_id.clone(),
        status: edge_status.to_string(),
        from_node: ctx.from_node_id.clone(),
        to_node: ctx.from_node_id.clone(),
        is_loop_edge: true,
        action: ctx.action.action_label().to_string(),
        target_selector: dispatched.target_selector,
        target_role: dispatched.target_role,
        target_label: dispatched.target_label,
        tap_point: dispatched.tap_point,
        driver: dispatched.receipt.driver,
        elapsed_ms: dispatched.receipt.elapsed_ms,
        settled_ms: dispatched.receipt.settled_ms,
        visual_mismatch_pct: None,
        dead_tap: false,
        before_screenshot_rel: ctx.before_rel.clone(),
        after_screenshot_rel: ctx.after_rel.clone(),
        tree_diff: TreeDiffSummary::default(),
        oslog_errors: telemetry.new_error_logs.clone(),
        crashes: telemetry.new_crashes.clone(),
        findings: edge_findings,
    });
    graph.elapsed_ms = graph
        .elapsed_ms
        .saturating_add(ctx.t0.elapsed().as_millis() as u64);
    recompute_graph_summary(graph);

    record.step_count = ctx.step_index;
    record.current_screenshot_rel = ctx.after_rel.clone();
    record.updated_at_unix = now_unix_secs();
    record.last_tree = None;
    record.last_occlusion = None;
    persist_session_and_graph(ctx.canon_session_dir, record, graph)?;

    Ok(UxSessionStepResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id.clone(),
        session_dir: ctx.canon_session_dir.to_path_buf(),
        step_index: ctx.step_index,
        edge_id: ctx.edge_id.clone(),
        status: edge_status.to_string(),
        action: ctx.action.action_label().to_string(),
        from_node_id: ctx.from_node_id.clone(),
        to_node_id: ctx.from_node_id.clone(),
        current_node_id: ctx.from_node_id.clone(),
        is_loop_edge: true,
        dead_tap: false,
        crashed: !telemetry.new_crashes.is_empty(),
        visual_mismatch_pct: None,
        tree_diff: TreeDiffSummary::default(),
        oslog_errors: telemetry.new_error_logs,
        crashes: telemetry.new_crashes,
        new_findings,
        all_findings_count: graph.findings.len(),
        screenshot_path: ctx.after_shot_abs.clone(),
        graph_path: graph.graph_path.clone(),
        tree_summary: summarize_tree_with_occlusion(
            &assets.before_tree,
            assets.before_occ.as_ref(),
        ),
    })
}

fn build_oslog_finding(
    ctx: &StepContext<'_>,
    target_label: &str,
    new_error_logs: &[String],
) -> Option<UxFinding> {
    if new_error_logs.is_empty() {
        return None;
    }
    Some(UxFinding {
        code: "OSLOG_ERROR".to_string(),
        severity: "warning".to_string(),
        node_id: Some(ctx.from_node_id.clone()),
        edge_id: Some(ctx.edge_id.clone()),
        variant: None,
        element_ref: None,
        element_label: Some(target_label.to_string()),
        bounds: None,
        message: format!(
            "{} OSLog error/fault line(s) after {} '{}': {}",
            new_error_logs.len(),
            ctx.action.action_label(),
            target_label,
            new_error_logs[0]
        ),
        suggestion: "Inspect simulator logs with `xcloom logs --bundle-id <id> --level error`."
            .to_string(),
    })
}

struct StepEvalInputs<'a> {
    after_fg: &'a UxForegroundStatus,
    after_tree: &'a UiTreeSnapshot,
    before_fp: &'a str,
    tree_summary: &'a UxSessionTreeSummary,
    tree_diff: &'a TreeDiffSummary,
    visual_mismatch_pct: Option<f64>,
}

fn evaluate_step_findings(
    ctx: &StepContext<'_>,
    record: &UxSessionRecord,
    target_label: &str,
    telemetry: &StepTelemetry,
    inputs: StepEvalInputs<'_>,
) -> EvaluatedStepFindings {
    let escaped_app = match inputs.after_fg {
        UxForegroundStatus::RunningOther(_) => true,
        UxForegroundStatus::NotRunning => telemetry.new_crashes.is_empty(),
        _ => {
            is_springboard_ax_root(inputs.after_tree)
                || record
                    .root_app_name
                    .as_deref()
                    .zip(ax_application_name(inputs.after_tree).as_deref())
                    .is_some_and(|(exp, act)| !exp.eq_ignore_ascii_case(act))
        }
    };

    let mut new_findings = Vec::new();
    let mut edge_findings = Vec::new();

    if !telemetry.new_crashes.is_empty() {
        let f = UxFinding {
            code: "APP_CRASH".to_string(),
            severity: "error".to_string(),
            node_id: Some(ctx.from_node_id.clone()),
            edge_id: Some(ctx.edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.to_string()),
            bounds: None,
            message: format!(
                "App crashed during {} '{}' ({} crash report(s))",
                ctx.action.action_label(),
                target_label,
                telemetry.new_crashes.len()
            ),
            suggestion:
                "Inspect symbolicated crash frames and backtrack to the previous checkpoint."
                    .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    if escaped_app && telemetry.new_crashes.is_empty() {
        let f = UxFinding {
            code: "APP_ESCAPED".to_string(),
            severity: "error".to_string(),
            node_id: Some(ctx.from_node_id.clone()),
            edge_id: Some(ctx.edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.to_string()),
            bounds: None,
            message: format!(
                "Target app '{}' left foreground after {} '{}'",
                record.bundle_id,
                ctx.action.action_label(),
                target_label
            ),
            suggestion:
                "Use `ux session step relaunch` or `ux session backtrack` to return to the app."
                    .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    let tree_unchanged = inputs.tree_diff.added_elements.is_empty()
        && inputs.tree_diff.removed_elements.is_empty()
        && inputs.tree_diff.focus_changed_to.is_none()
        && inputs.tree_summary.fingerprint == inputs.before_fp;
    let dead_tap = matches!(ctx.action, UxSessionStepAction::Tap { .. })
        && tree_unchanged
        && matches!(inputs.visual_mismatch_pct, Some(p) if p < UX_DEAD_TAP_MAX_MISMATCH_PCT)
        && telemetry.new_crashes.is_empty()
        && !escaped_app;
    if dead_tap {
        let delta_text = inputs
            .visual_mismatch_pct
            .map(|p| format!("{p:.3}%"))
            .unwrap_or_else(|| "n/a".to_string());
        let f = UxFinding {
            code: "DEAD_TAP".to_string(),
            severity: "warning".to_string(),
            node_id: Some(ctx.from_node_id.clone()),
            edge_id: Some(ctx.edge_id.clone()),
            variant: None,
            element_ref: None,
            element_label: Some(target_label.to_string()),
            bounds: None,
            message: format!(
                "Tapping '{}' produced no UI tree diff and {delta_text} visual change",
                target_label
            ),
            suggestion: "Verify button action wiring, hit-testing frame, and enabled state."
                .to_string(),
        };
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    if let Some(f) = build_oslog_finding(ctx, target_label, &telemetry.new_error_logs) {
        edge_findings.push(f.clone());
        new_findings.push(f);
    }

    EvaluatedStepFindings {
        escaped_app,
        dead_tap,
        edge_findings,
        new_findings,
    }
}

struct PostStepNodeInputs<'a> {
    app_left_or_crashed: bool,
    disp: Option<crate::display::SimDisplayTarget>,
    after_tree: &'a UiTreeSnapshot,
    after_occ: Option<&'a OcclusionScan>,
    after_png: &'a [u8],
    tree_summary: &'a UxSessionTreeSummary,
    new_findings: &'a mut Vec<UxFinding>,
}

fn resolve_post_step_node(
    ctx: &StepContext<'_>,
    graph: &mut UxExploreGraph,
    dispatched: &DispatchedAction,
    inputs: PostStepNodeInputs<'_>,
) -> Result<(String, bool)> {
    if inputs.app_left_or_crashed {
        // Mirror `ux_explore/runner.rs`: never mint a UxStateNode or audit findings from
        // SpringBoard or a crashed/external app surface.
        return Ok((ctx.from_node_id.clone(), true));
    }
    if let Some(existing_id) = graph
        .nodes
        .iter()
        .find(|n| n.fingerprint == inputs.tree_summary.fingerprint)
        .map(|n| n.id.clone())
    {
        return Ok((existing_id, true));
    }

    let new_id = format!("n{}", graph.nodes.len());
    let node_shot_rel = format!("assets/{new_id}.png");
    write_bytes_atomic_nofollow(
        &ctx.canon_session_dir.join(&node_shot_rel),
        inputs.after_png,
    )?;
    let node_findings = audit_ux_tree_with_occlusion(
        inputs.after_tree,
        inputs.after_occ,
        Some(&new_id),
        inputs.disp,
        None,
    );
    inputs.new_findings.extend(node_findings.iter().cloned());

    let parent_node = graph.nodes.iter().find(|n| n.id == ctx.from_node_id);
    let new_depth = parent_node.map(|n| n.depth + 1).unwrap_or(1);
    let parent_has_non_tap = parent_node.is_some_and(|n| n.has_non_tap_ancestry);
    let has_non_tap_ancestry =
        parent_has_non_tap || !matches!(ctx.action, UxSessionStepAction::Tap { .. });
    let mut path_from_root = parent_node
        .map(|n| n.path_from_root.clone())
        .unwrap_or_default();
    if matches!(ctx.action, UxSessionStepAction::Tap { .. }) {
        path_from_root.push(UxReplayStep {
            selector: dispatched.target_selector.clone(),
            label: dispatched.target_label.clone(),
            tap_x: dispatched.tap_point[0],
            tap_y: dispatched.tap_point[1],
        });
    }
    graph.nodes.push(UxStateNode {
        id: new_id.clone(),
        fingerprint: inputs.tree_summary.fingerprint.clone(),
        title: inputs.tree_summary.title.clone(),
        depth: new_depth,
        viewport_width: inputs.after_tree.viewport_width,
        viewport_height: inputs.after_tree.viewport_height,
        element_count: inputs.after_tree.element_count,
        interactive_count: inputs.tree_summary.interactive_count,
        screenshot_rel: node_shot_rel,
        cow_snapshot: None,
        path_from_root,
        has_non_tap_ancestry,
        skipped_actions: Vec::new(),
        findings: node_findings,
        variant_checks: Vec::new(),
        interactive_signatures: compute_interactive_signature_set_with_occlusion(
            inputs.after_tree,
            inputs.after_occ,
        ),
    });
    Ok((new_id, false))
}
