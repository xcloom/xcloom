//! Core deterministic APFS CoW state-tree exploration engine (`ExploreRunner`).
//!
//! Drives BFS/DFS state-tree traversal over any [`UxExploreBackend`], managing root launch
//! verification, CoW restore + path replay, edge/node auditing, multi-trait variant rechecks,
//! and `ux-graph.json` synthesis.

use super::audit::{
    audit_ux_tree_with_occlusion, ax_application_name,
    compute_interactive_signature_set_with_occlusion, compute_state_fingerprint_with_occlusion,
    extract_actionable_candidates_with_occlusion, states_match_for_restore_with_occlusion,
    validate_explore_budgets, UxActionCandidate, UxBackendTapReceipt, UxBudgetStatus, UxCowStats,
    UxExploreEdge, UxExploreGraph, UxExploreOptions, UxExploreStrategy, UxExploreSummary,
    UxFeelProbeStatus, UxFinding, UxForegroundStatus, UxReplayStep, UxSharedStateIsolation,
    UxStateNode, UxVariantCheck, UxVariantKind, UX_DEAD_TAP_MAX_MISMATCH_PCT, UX_MAX_VARIANT_NODES,
};
use super::{write_bytes_atomic, UxExploreBackend};
use crate::capture::{is_app_ui_ready_tree, is_near_uniform_frame, is_springboard_ax_root};
use crate::display::SimDisplayTarget;
use crate::occlusion::OcclusionScan;
use crate::png_diff::compare_png_bytes;
use crate::runtime_launch::AppGroupsInspection;
use crate::telemetry::{diff_ui_trees, SymbolicatedCrashSummary, TreeDiffSummary};
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn is_cancelled(cancel: &Option<Arc<AtomicBool>>) -> bool {
    cancel
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn app_switched_to_other(root_app_name: Option<&str>, tree: &UiTreeSnapshot) -> Option<String> {
    let expected = root_app_name?;
    let actual = ax_application_name(tree)?;
    if !actual.eq_ignore_ascii_case(expected) {
        Some(actual)
    } else {
        None
    }
}

struct FrontierEntry {
    node_idx: usize,
    candidates: Vec<UxActionCandidate>,
}

enum CandidateFlow {
    Continue,
    Stop,
}

struct FailedEdgeSpec {
    edge_id: String,
    status: &'static str,
    code: &'static str,
    message: String,
    suggestion: &'static str,
    driver: String,
    elapsed_ms: u64,
    settled_ms: Option<u64>,
    before_rel: String,
    after_rel: String,
}

struct PostTapSnapshot {
    after_tree: UiTreeSnapshot,
    after_occ: Option<OcclusionScan>,
    after_png: Vec<u8>,
    after_fp: String,
    after_title: String,
}

/// Core explorer with cooperative cancellation support (used by CLI SIGINT/SIGTERM and MCP cancel).
pub fn run_ux_explore_with_backend_and_cancel<B: UxExploreBackend>(
    backend: &mut B,
    bundle_id: &str,
    opts: &UxExploreOptions,
    leased_by_explore: bool,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<UxExploreGraph> {
    ExploreRunner::start(backend, bundle_id, opts, leased_by_explore, cancel)?.run()
}

struct ExploreRunner<'a, B: UxExploreBackend> {
    backend: &'a mut B,
    bundle_id: &'a str,
    opts: &'a UxExploreOptions,
    leased_by_explore: bool,
    cancel: Option<Arc<AtomicBool>>,
    normalized_display: Option<SimDisplayTarget>,
    t0: Instant,
    deadline: Duration,
    explore_deadline: Duration,
    shared_not_isolated: UxSharedStateIsolation,
    cow_stats: UxCowStats,
    extra_findings: Vec<UxFinding>,
    pre_run_logs: BTreeSet<String>,
    root_app_name: Option<String>,
    root_cow_snap: Option<String>,
    nodes: Vec<UxStateNode>,
    fp_to_node_idx: HashMap<String, usize>,
    frontier: VecDeque<FrontierEntry>,
    edges: Vec<UxExploreEdge>,
    current_fp: String,
    current_tree: UiTreeSnapshot,
    current_png: Vec<u8>,
    state_dirty_since_restore: bool,
    stop_reason: String,
    restore_failures: usize,
    replay_divergences: usize,
    capture_failures: usize,
    variant_failures: usize,
    known_crash_paths: BTreeSet<PathBuf>,
}

impl<'a, B: UxExploreBackend> ExploreRunner<'a, B> {
    fn start(
        backend: &'a mut B,
        bundle_id: &'a str,
        opts: &'a UxExploreOptions,
        leased_by_explore: bool,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        if bundle_id.trim().is_empty() {
            bail!("bundle_id must not be empty");
        }
        let normalized_display = validate_explore_budgets(opts)?;

        let t0 = Instant::now();
        let deadline = Duration::from_secs(opts.max_seconds);
        let explore_deadline = if opts.check_variants.is_empty() {
            deadline
        } else {
            let reserve = (opts.max_seconds / 4).clamp(5, 30);
            Duration::from_secs(opts.max_seconds.saturating_sub(reserve).max(5))
        };

        fs::create_dir_all(&opts.out_dir)
            .with_context(|| format!("creating explore output dir {}", opts.out_dir.display()))?;
        fs::create_dir_all(opts.out_dir.join("nodes"))?;
        fs::create_dir_all(opts.out_dir.join("edges"))?;

        let shared_not_isolated = match backend.read_app_groups(bundle_id) {
            AppGroupsInspection::Known(groups) => UxSharedStateIsolation {
                status: "known".to_string(),
                app_groups: groups,
                reason: None,
            },
            AppGroupsInspection::Unknown { reason } => UxSharedStateIsolation {
                status: "unknown".to_string(),
                app_groups: Vec::new(),
                reason: Some(reason),
            },
        };

        let mut cow_stats = UxCowStats {
            enabled: opts.use_cow_snapshots,
            ..Default::default()
        };
        let mut extra_findings: Vec<UxFinding> = Vec::new();

        // Capture baseline logs BEFORE launching so startup errors/faults are not filtered out.
        let pre_run_logs: BTreeSet<String> = backend
            .recent_error_logs(bundle_id, 15)
            .unwrap_or_default()
            .into_iter()
            .collect();

        // Launch root state and verify the target app actually stayed in the foreground with ready UI.
        backend.launch_root_app(bundle_id, &opts.launch_args)?;
        let root_fg = backend.foreground_app_status(bundle_id);
        let (root_tree, root_occ) = backend.capture_tree_with_occlusion(normalized_display)?;
        let root_png = backend.capture_screenshot(normalized_display)?;
        if matches!(
            root_fg,
            UxForegroundStatus::NotRunning | UxForegroundStatus::RunningOther(_)
        ) || is_springboard_ax_root(&root_tree)
            || !is_app_ui_ready_tree(&root_tree, None)
        {
            bail!(
                "target app '{}' did not stay in the foreground with a ready UI tree after launch (foreground status: {:?}, springboard={}); refusing to mint SpringBoard or an unready screen as root n0",
                bundle_id,
                root_fg,
                is_springboard_ax_root(&root_tree)
            );
        }
        if backend.requires_non_blank_screenshots() && is_near_uniform_frame(&root_png) {
            bail!(
                "target app '{}' root screenshot after launch is blank/uniform; refusing to mint blank frame as root n0",
                bundle_id
            );
        }
        let root_app_name = ax_application_name(&root_tree);

        let (root_fp, root_title) =
            compute_state_fingerprint_with_occlusion(&root_tree, root_occ.as_ref());
        let root_interactive_sigs =
            compute_interactive_signature_set_with_occlusion(&root_tree, root_occ.as_ref());
        let (root_candidates, root_skipped) = extract_actionable_candidates_with_occlusion(
            &root_tree,
            root_occ.as_ref(),
            &opts.deny_patterns,
            &opts.allow_patterns,
        );
        let root_findings = audit_ux_tree_with_occlusion(
            &root_tree,
            root_occ.as_ref(),
            Some("n0"),
            normalized_display,
            None,
        );

        let root_shot_rel = "nodes/n0.png".to_string();
        write_bytes_atomic(&opts.out_dir.join(&root_shot_rel), &root_png)?;

        let root_cow_snap = if opts.use_cow_snapshots {
            let snap_res = backend.save_cow_snapshot("ux_n0", bundle_id);
            backend.launch_app(bundle_id, &opts.launch_args)?;
            match snap_res {
                Ok(clonefile_used) => {
                    cow_stats.snapshots_saved += 1;
                    cow_stats.clonefile_used |= clonefile_used;
                    Some("ux_n0".to_string())
                }
                Err(err) => {
                    cow_stats.snapshot_failures += 1;
                    let msg = format!("failed to save root CoW snapshot ux_n0: {err:#}");
                    cow_stats.warnings.push(msg.clone());
                    extra_findings.push(UxFinding {
                        code: "COW_SNAPSHOT_FAILED".to_string(),
                        severity: "warning".to_string(),
                        node_id: Some("n0".to_string()),
                        edge_id: None,
                        variant: None,
                        element_ref: None,
                        element_label: None,
                        bounds: None,
                        message: msg,
                        suggestion: "Check simulator app container access; sibling branches will backtrack by relaunch + replay instead of CoW.".to_string(),
                    });
                    None
                }
            }
        } else {
            None
        };

        let nodes = vec![UxStateNode {
            id: "n0".to_string(),
            fingerprint: root_fp.clone(),
            title: root_title,
            depth: 0,
            viewport_width: root_tree.viewport_width,
            viewport_height: root_tree.viewport_height,
            element_count: root_tree.element_count,
            interactive_count: root_candidates.len(),
            screenshot_rel: root_shot_rel,
            cow_snapshot: root_cow_snap.clone(),
            path_from_root: Vec::new(),
            has_non_tap_ancestry: false,
            skipped_actions: root_skipped,
            findings: root_findings,
            variant_checks: Vec::new(),
            interactive_signatures: root_interactive_sigs,
        }];
        let mut fp_to_node_idx = HashMap::new();
        fp_to_node_idx.insert(root_fp.clone(), 0);

        let mut frontier = VecDeque::new();
        if !root_candidates.is_empty() {
            frontier.push_back(FrontierEntry {
                node_idx: 0,
                candidates: root_candidates,
            });
        }

        let known_crash_paths: BTreeSet<PathBuf> = backend
            .recent_crashes(bundle_id, opts.dsym.as_deref())
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.ips_path)
            .collect();

        Ok(Self {
            backend,
            bundle_id,
            opts,
            leased_by_explore,
            cancel,
            normalized_display,
            t0,
            deadline,
            explore_deadline,
            shared_not_isolated,
            cow_stats,
            extra_findings,
            pre_run_logs,
            root_app_name,
            root_cow_snap,
            nodes,
            fp_to_node_idx,
            frontier,
            edges: Vec::new(),
            current_fp: root_fp,
            current_tree: root_tree,
            current_png: root_png,
            state_dirty_since_restore: false,
            stop_reason: "frontier_exhausted".to_string(),
            restore_failures: 0,
            replay_divergences: 0,
            capture_failures: 0,
            variant_failures: 0,
            known_crash_paths,
        })
    }

    fn run(mut self) -> Result<UxExploreGraph> {
        self.explore_frontier()?;
        let run_wide_oslog_findings = self.collect_run_wide_oslog();
        let variant_checks_run = self.run_variant_checks();
        self.finish(run_wide_oslog_findings, variant_checks_run)
    }

    fn record_restore_warnings(&mut self, node_id: &str, warns: Vec<String>) {
        for w in warns {
            self.cow_stats.warnings.push(w.clone());
            self.extra_findings.push(UxFinding {
                code: "COW_RESTORE_WARNING".to_string(),
                severity: "warning".to_string(),
                node_id: Some(node_id.to_string()),
                edge_id: None,
                variant: None,
                element_ref: None,
                element_label: None,
                bounds: None,
                message: w,
                suggestion: "Inspect simulator UserDefaults synchronization; cached preferences may have leaked across branches.".to_string(),
            });
        }
    }

    fn replay_path_and_verify(
        &mut self,
        target_node: &UxStateNode,
        mode_label: &str,
    ) -> Result<()> {
        let disp = self.normalized_display;
        for step in &target_node.path_from_root {
            if is_cancelled(&self.cancel) {
                bail!("cancelled during path replay");
            }
            let _ = self.backend.tap_element(
                &step.selector,
                (step.tap_x, step.tap_y),
                disp,
                self.opts.settle_ms,
            )?;
            self.cow_stats.replay_steps_executed += 1;
        }
        let (replayed_tree, replayed_occ) = self.backend.capture_tree_with_occlusion(disp)?;
        let (replayed_fp, _) =
            compute_state_fingerprint_with_occlusion(&replayed_tree, replayed_occ.as_ref());
        if !states_match_for_restore_with_occlusion(
            &target_node.fingerprint,
            &target_node.interactive_signatures,
            &replayed_fp,
            &replayed_tree,
            replayed_occ.as_ref(),
        ) {
            bail!(
                "replay_diverged: expected node {} ({}) after {mode_label} + {} replay step(s), got {}",
                target_node.id,
                target_node.fingerprint,
                target_node.path_from_root.len(),
                replayed_fp
            );
        }
        self.current_fp = replayed_fp;
        self.current_tree = replayed_tree;
        self.current_png = self.backend.capture_screenshot(disp)?;
        self.state_dirty_since_restore = false;
        Ok(())
    }

    fn restore_to_node(&mut self, target_node: &UxStateNode) -> Result<()> {
        if !self.state_dirty_since_restore && self.current_fp == target_node.fingerprint {
            return Ok(());
        }
        let disp = self.normalized_display;

        if self.opts.use_cow_snapshots {
            if let Some(snap_name) = target_node.cow_snapshot.as_deref() {
                let warns = self
                    .backend
                    .restore_cow_snapshot(snap_name, self.bundle_id)?;
                self.record_restore_warnings(&target_node.id, warns);
                self.cow_stats.restores_performed += 1;
                self.backend
                    .launch_app(self.bundle_id, &self.opts.launch_args)?;
                let (mut tree_after, mut occ_after) =
                    self.backend.capture_tree_with_occlusion(disp)?;
                let (mut fp_after, _) =
                    compute_state_fingerprint_with_occlusion(&tree_after, occ_after.as_ref());
                if target_node.path_from_root.is_empty()
                    && !states_match_for_restore_with_occlusion(
                        &target_node.fingerprint,
                        &target_node.interactive_signatures,
                        &fp_after,
                        &tree_after,
                        occ_after.as_ref(),
                    )
                {
                    // On cold relaunch of SwiftUI/3D apps, the first tree capture can occasionally
                    // catch the transition frame before root interactive controls mount; re-capture
                    // once after a brief settle before declaring root divergence.
                    self.backend.wait_for_crash_flush();
                    if let Ok((retry_tree, retry_occ)) =
                        self.backend.capture_tree_with_occlusion(disp)
                    {
                        let (retry_fp, _) = compute_state_fingerprint_with_occlusion(
                            &retry_tree,
                            retry_occ.as_ref(),
                        );
                        tree_after = retry_tree;
                        occ_after = retry_occ;
                        fp_after = retry_fp;
                    }
                }
                if states_match_for_restore_with_occlusion(
                    &target_node.fingerprint,
                    &target_node.interactive_signatures,
                    &fp_after,
                    &tree_after,
                    occ_after.as_ref(),
                ) {
                    self.current_fp = fp_after;
                    self.current_tree = tree_after;
                    self.current_png = self.backend.capture_screenshot(disp)?;
                    self.state_dirty_since_restore = false;
                    return Ok(());
                }
                // App resets transient nav stack on cold launch: if we must replay `path_from_root`,
                // first restore the pre-path `root_snap` so path side-effects execute ONCE on clean
                // state instead of twice on top of `snap_name`!
                if !target_node.path_from_root.is_empty() {
                    if let Some(rs) = self.root_cow_snap.clone()
                        && rs != snap_name
                    {
                        let rs_warns = self.backend.restore_cow_snapshot(&rs, self.bundle_id)?;
                        self.record_restore_warnings(&target_node.id, rs_warns);
                        self.cow_stats.restores_performed += 1;
                        self.backend
                            .launch_app(self.bundle_id, &self.opts.launch_args)?;
                    }
                    return self.replay_path_and_verify(target_node, "clean CoW restore");
                }
                bail!(
                    "replay_diverged: expected root node {} ({}) after CoW restore, got {}",
                    target_node.id,
                    target_node.fingerprint,
                    fp_after
                );
            } else if let Some(rs) = self.root_cow_snap.clone() {
                let warns = self.backend.restore_cow_snapshot(&rs, self.bundle_id)?;
                self.record_restore_warnings(&target_node.id, warns);
                self.cow_stats.restores_performed += 1;
            }
        }
        self.backend
            .launch_app(self.bundle_id, &self.opts.launch_args)?;
        self.replay_path_and_verify(target_node, "relaunch")
    }

    fn explore_frontier(&mut self) -> Result<()> {
        'outer: while let Some(entry) = match self.opts.strategy {
            UxExploreStrategy::Bfs => self.frontier.pop_front(),
            UxExploreStrategy::Dfs => self.frontier.pop_back(),
        } {
            if is_cancelled(&self.cancel) {
                self.stop_reason = "cancelled".to_string();
                break 'outer;
            }
            let parent_snapshot_copy = self.nodes[entry.node_idx].clone();
            if parent_snapshot_copy.depth >= self.opts.max_depth {
                continue;
            }

            for cand in entry.candidates {
                if is_cancelled(&self.cancel) {
                    self.stop_reason = "cancelled".to_string();
                    break 'outer;
                }
                if self.edges.len() >= self.opts.max_edges {
                    self.stop_reason = "max_edges_reached".to_string();
                    break 'outer;
                }
                if self.t0.elapsed() >= self.explore_deadline {
                    self.stop_reason = "max_seconds_reached".to_string();
                    break 'outer;
                }
                if matches!(
                    self.explore_candidate(&parent_snapshot_copy, cand)?,
                    CandidateFlow::Stop
                ) {
                    break 'outer;
                }
            }
        }
        Ok(())
    }

    fn push_failed_edge(
        &mut self,
        parent: &UxStateNode,
        cand: &UxActionCandidate,
        spec: FailedEdgeSpec,
    ) {
        let finding = UxFinding {
            code: spec.code.to_string(),
            severity: "error".to_string(),
            node_id: Some(parent.id.clone()),
            edge_id: Some(spec.edge_id.clone()),
            variant: None,
            element_ref: Some(cand.ref_id.clone()),
            element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
            bounds: None,
            message: spec.message,
            suggestion: spec.suggestion.to_string(),
        };
        self.edges.push(UxExploreEdge {
            id: spec.edge_id,
            status: spec.status.to_string(),
            from_node: parent.id.clone(),
            to_node: parent.id.clone(),
            is_loop_edge: true,
            action: "tap".to_string(),
            target_selector: cand.selector.clone(),
            target_role: cand.role.clone(),
            target_label: cand.label.clone(),
            tap_point: [cand.tap_x, cand.tap_y],
            driver: spec.driver,
            elapsed_ms: spec.elapsed_ms,
            settled_ms: spec.settled_ms,
            visual_mismatch_pct: None,
            dead_tap: false,
            before_screenshot_rel: spec.before_rel,
            after_screenshot_rel: spec.after_rel,
            tree_diff: TreeDiffSummary::default(),
            oslog_errors: Vec::new(),
            crashes: Vec::new(),
            findings: vec![finding],
        });
        self.current_fp = "__needs_restore__".to_string();
    }

    fn explore_candidate(
        &mut self,
        parent: &UxStateNode,
        cand: UxActionCandidate,
    ) -> Result<CandidateFlow> {
        let edge_idx = self.edges.len();
        let edge_id = format!("e{edge_idx}");
        let before_rel = format!("edges/edge-{edge_idx}-before.png");
        let after_rel = format!("edges/edge-{edge_idx}-after.png");

        if let Err(restore_err) = self.restore_to_node(parent) {
            if is_cancelled(&self.cancel) {
                self.stop_reason = "cancelled".to_string();
                return Ok(CandidateFlow::Stop);
            }
            let err_str = format!("{restore_err:#}");
            let diverged = err_str.contains("replay_diverged:");
            if diverged {
                self.replay_divergences += 1;
            } else {
                self.restore_failures += 1;
            }
            self.push_failed_edge(
                parent,
                &cand,
                FailedEdgeSpec {
                    edge_id,
                    status: if diverged {
                        "replay_diverged"
                    } else {
                        "restore_failed"
                    },
                    code: if diverged {
                        "REPLAY_DIVERGED"
                    } else {
                        "RESTORE_FAILED"
                    },
                    message: format!(
                        "Could not restore state {} before tapping {:?}: {err_str}",
                        parent.id, cand.label
                    ),
                    suggestion: "Ensure the screen is deterministic across relaunches or enable APFS CoW snapshots.",
                    driver: "none".to_string(),
                    elapsed_ms: 0,
                    settled_ms: None,
                    before_rel: String::new(),
                    after_rel: String::new(),
                },
            );
            self.state_dirty_since_restore = true;
            return Ok(CandidateFlow::Continue);
        }

        write_bytes_atomic(&self.opts.out_dir.join(&before_rel), &self.current_png)?;

        let before_tree = self.current_tree.clone();
        let before_png = self.current_png.clone();
        let before_fp = self.current_fp.clone();

        self.state_dirty_since_restore = true;

        let tap_receipt = match self.backend.tap_element(
            &cand.selector,
            (cand.tap_x, cand.tap_y),
            self.normalized_display,
            self.opts.settle_ms,
        ) {
            Ok(r) => r,
            Err(tap_err) => {
                self.push_failed_edge(
                    parent,
                    &cand,
                    FailedEdgeSpec {
                        edge_id,
                        status: "tap_failed",
                        code: "TAP_FAILED",
                        message: format!(
                            "Failed to tap {} {:?} ({}): {tap_err:#}",
                            cand.role, cand.label, cand.selector
                        ),
                        suggestion: "Inspect simulator daemon/axe responsiveness and verify the control stays visible.",
                        driver: "error".to_string(),
                        elapsed_ms: 0,
                        settled_ms: None,
                        before_rel,
                        after_rel: String::new(),
                    },
                );
                return Ok(CandidateFlow::Continue);
            }
        };

        let after_png = match self.backend.capture_screenshot(self.normalized_display) {
            Ok(png) => png,
            Err(cap_err) => {
                self.capture_failures += 1;
                self.push_failed_edge(
                    parent,
                    &cand,
                    FailedEdgeSpec {
                        edge_id,
                        status: "capture_failed",
                        code: "CAPTURE_FAILED",
                        message: format!(
                            "Screenshot capture failed after tapping {:?}: {cap_err:#}",
                            cand.label
                        ),
                        suggestion: "Check whether the app hung or CoreSimulator stopped responding during screenshot capture.",
                        driver: tap_receipt.driver,
                        elapsed_ms: tap_receipt.elapsed_ms,
                        settled_ms: tap_receipt.settled_ms,
                        before_rel,
                        after_rel: String::new(),
                    },
                );
                return Ok(CandidateFlow::Continue);
            }
        };
        write_bytes_atomic(&self.opts.out_dir.join(&after_rel), &after_png)?;

        let (after_tree, after_occ) = match self
            .backend
            .capture_tree_with_occlusion(self.normalized_display)
        {
            Ok(res) => res,
            Err(cap_err) => {
                self.capture_failures += 1;
                self.push_failed_edge(
                    parent,
                    &cand,
                    FailedEdgeSpec {
                        edge_id,
                        status: "capture_failed",
                        code: "CAPTURE_FAILED",
                        message: format!(
                            "Accessibility tree capture failed after tapping {:?}: {cap_err:#}",
                            cand.label
                        ),
                        suggestion: "Check whether the app froze its main thread or accessibility server timed out.",
                        driver: tap_receipt.driver,
                        elapsed_ms: tap_receipt.elapsed_ms,
                        settled_ms: tap_receipt.settled_ms,
                        before_rel,
                        after_rel,
                    },
                );
                return Ok(CandidateFlow::Continue);
            }
        };

        let (after_fp, after_title) =
            compute_state_fingerprint_with_occlusion(&after_tree, after_occ.as_ref());
        let tree_diff = diff_ui_trees(Some(&before_tree), Some(&after_tree));
        let visual_mismatch_pct = compare_png_bytes(&before_png, &after_png, 4, 100.0, false)
            .ok()
            .map(|(d, _)| (d.mismatch_pct * 1000.0).round() / 1000.0)
            .filter(|p| p.is_finite());

        let post = PostTapSnapshot {
            after_tree,
            after_occ,
            after_png,
            after_fp,
            after_title,
        };
        self.record_completed_edge(
            parent,
            cand,
            CompletedEdgeInputs {
                edge_id,
                before_rel,
                after_rel,
                before_fp,
                tap_receipt,
                tree_diff,
                visual_mismatch_pct,
                post,
            },
        )
    }

    fn record_completed_edge(
        &mut self,
        parent: &UxStateNode,
        cand: UxActionCandidate,
        inputs: CompletedEdgeInputs,
    ) -> Result<CandidateFlow> {
        let fg_status = self.backend.foreground_app_status(self.bundle_id);
        if matches!(fg_status, UxForegroundStatus::NotRunning) {
            self.backend.wait_for_crash_flush();
        }

        let post_crashes = self
            .backend
            .recent_crashes(self.bundle_id, self.opts.dsym.as_deref())
            .unwrap_or_default();
        let new_crashes: Vec<SymbolicatedCrashSummary> = post_crashes
            .into_iter()
            .filter(|c| self.known_crash_paths.insert(c.ips_path.clone()))
            .collect();

        let new_error_logs: Vec<String> = if !new_crashes.is_empty() {
            self.backend
                .recent_error_logs(self.bundle_id, 15)
                .unwrap_or_default()
                .into_iter()
                .filter(|line| !self.pre_run_logs.contains(line))
                .take(20)
                .collect()
        } else {
            Vec::new()
        };

        let switched_ax_app =
            app_switched_to_other(self.root_app_name.as_deref(), &inputs.post.after_tree);
        let escaped_app = matches!(
            fg_status,
            UxForegroundStatus::NotRunning | UxForegroundStatus::RunningOther(_)
        ) || switched_ax_app.is_some()
            || is_springboard_ax_root(&inputs.post.after_tree);

        let tree_unchanged = inputs.tree_diff.added_elements.is_empty()
            && inputs.tree_diff.removed_elements.is_empty()
            && inputs.tree_diff.focus_changed_to.is_none()
            && inputs.post.after_fp == inputs.before_fp;
        let dead_tap = new_crashes.is_empty()
            && !escaped_app
            && tree_unchanged
            && matches!(inputs.visual_mismatch_pct, Some(p) if p < UX_DEAD_TAP_MAX_MISMATCH_PCT);

        let edge_findings = build_edge_findings(
            EdgeFindingInputs {
                bundle_id: self.bundle_id,
                parent_id: &parent.id,
                edge_id: &inputs.edge_id,
                cand: &cand,
                visual_mismatch_pct: inputs.visual_mismatch_pct,
                dead_tap,
                escaped_app,
                fg_status: &fg_status,
                switched_ax_app: switched_ax_app.as_deref(),
            },
            &new_crashes,
            &new_error_logs,
        );

        let (to_node_id, is_loop_edge, snapshot_terminated_app) = self.register_post_tap_node(
            parent,
            &cand,
            &inputs.edge_id,
            &inputs.post,
            escaped_app,
            new_crashes.is_empty(),
        )?;

        let edge_status = if !new_crashes.is_empty() {
            "crashed"
        } else if escaped_app {
            "app_escaped"
        } else {
            "ok"
        };

        self.edges.push(UxExploreEdge {
            id: inputs.edge_id,
            status: edge_status.to_string(),
            from_node: parent.id.clone(),
            to_node: to_node_id,
            is_loop_edge,
            action: "tap".to_string(),
            target_selector: cand.selector,
            target_role: cand.role,
            target_label: cand.label,
            tap_point: [cand.tap_x, cand.tap_y],
            driver: inputs.tap_receipt.driver,
            elapsed_ms: inputs.tap_receipt.elapsed_ms,
            settled_ms: inputs.tap_receipt.settled_ms,
            visual_mismatch_pct: inputs.visual_mismatch_pct,
            dead_tap,
            before_screenshot_rel: inputs.before_rel,
            after_screenshot_rel: inputs.after_rel,
            tree_diff: inputs.tree_diff,
            oslog_errors: new_error_logs,
            crashes: new_crashes.clone(),
            findings: edge_findings,
        });

        if !new_crashes.is_empty() || escaped_app || snapshot_terminated_app {
            self.current_fp = "__needs_restore__".to_string();
        } else {
            self.current_fp = inputs.post.after_fp;
            self.current_tree = inputs.post.after_tree;
            self.current_png = inputs.post.after_png;
        }

        if self.stop_reason == "max_nodes_reached" {
            Ok(CandidateFlow::Stop)
        } else {
            Ok(CandidateFlow::Continue)
        }
    }

    fn register_post_tap_node(
        &mut self,
        parent: &UxStateNode,
        cand: &UxActionCandidate,
        edge_id: &str,
        post: &PostTapSnapshot,
        escaped_app: bool,
        no_crashes: bool,
    ) -> Result<(String, bool, bool)> {
        if escaped_app {
            return Ok((parent.id.clone(), true, false));
        }
        if let Some(&existing_idx) = self.fp_to_node_idx.get(&post.after_fp) {
            return Ok((self.nodes[existing_idx].id.clone(), true, false));
        }
        if self.nodes.len() >= self.opts.max_nodes {
            self.stop_reason = "max_nodes_reached".to_string();
            return Ok((parent.id.clone(), true, false));
        }

        let new_idx = self.nodes.len();
        let new_id = format!("n{new_idx}");
        let new_depth = parent.depth + 1;
        let shot_rel = format!("nodes/{new_id}.png");
        write_bytes_atomic(&self.opts.out_dir.join(&shot_rel), &post.after_png)?;

        let (child_candidates, child_skipped) = extract_actionable_candidates_with_occlusion(
            &post.after_tree,
            post.after_occ.as_ref(),
            &self.opts.deny_patterns,
            &self.opts.allow_patterns,
        );
        let node_findings = audit_ux_tree_with_occlusion(
            &post.after_tree,
            post.after_occ.as_ref(),
            Some(&new_id),
            self.normalized_display,
            None,
        );

        let mut child_path = parent.path_from_root.clone();
        child_path.push(UxReplayStep {
            selector: cand.selector.clone(),
            label: cand.label.clone(),
            tap_x: cand.tap_x,
            tap_y: cand.tap_y,
        });

        let mut snapshot_terminated_app = false;
        let child_cow_snap = if self.opts.use_cow_snapshots
            && new_depth < self.opts.max_depth
            && child_candidates.len() >= 2
            && no_crashes
        {
            let snap_name = format!("ux_{new_id}");
            snapshot_terminated_app = true;
            match self.backend.save_cow_snapshot(&snap_name, self.bundle_id) {
                Ok(clonefile_used) => {
                    self.cow_stats.snapshots_saved += 1;
                    self.cow_stats.clonefile_used |= clonefile_used;
                    Some(snap_name)
                }
                Err(err) => {
                    self.cow_stats.snapshot_failures += 1;
                    let msg = format!("failed to save CoW snapshot {snap_name}: {err:#}");
                    self.cow_stats.warnings.push(msg.clone());
                    self.extra_findings.push(UxFinding {
                        code: "COW_SNAPSHOT_FAILED".to_string(),
                        severity: "warning".to_string(),
                        node_id: Some(new_id.clone()),
                        edge_id: Some(edge_id.to_string()),
                        variant: None,
                        element_ref: None,
                        element_label: None,
                        bounds: None,
                        message: msg,
                        suggestion: "Branches from this node will backtrack via relaunch + replay instead of CoW.".to_string(),
                    });
                    None
                }
            }
        } else {
            None
        };

        self.nodes.push(UxStateNode {
            id: new_id.clone(),
            fingerprint: post.after_fp.clone(),
            title: post.after_title.clone(),
            depth: new_depth,
            viewport_width: post.after_tree.viewport_width,
            viewport_height: post.after_tree.viewport_height,
            element_count: post.after_tree.element_count,
            interactive_count: child_candidates.len(),
            screenshot_rel: shot_rel,
            cow_snapshot: child_cow_snap,
            path_from_root: child_path,
            has_non_tap_ancestry: false,
            skipped_actions: child_skipped,
            findings: node_findings,
            variant_checks: Vec::new(),
            interactive_signatures: compute_interactive_signature_set_with_occlusion(
                &post.after_tree,
                post.after_occ.as_ref(),
            ),
        });
        self.fp_to_node_idx.insert(post.after_fp.clone(), new_idx);

        if new_depth < self.opts.max_depth && !child_candidates.is_empty() && no_crashes {
            self.frontier.push_back(FrontierEntry {
                node_idx: new_idx,
                candidates: child_candidates,
            });
        }
        Ok((new_id, false, snapshot_terminated_app))
    }

    fn collect_run_wide_oslog(&mut self) -> Vec<UxFinding> {
        let mut run_wide_oslog_findings = Vec::new();
        let already_reported_logs: BTreeSet<String> = self
            .edges
            .iter()
            .flat_map(|e| e.oslog_errors.iter().cloned())
            .collect();
        let full_window_secs = (self.t0.elapsed().as_secs() + 5).clamp(15, 600);
        let final_error_logs: Vec<String> = self
            .backend
            .recent_error_logs(self.bundle_id, full_window_secs)
            .unwrap_or_default()
            .into_iter()
            .filter(|line| {
                !self.pre_run_logs.contains(line) && !already_reported_logs.contains(line)
            })
            .take(20)
            .collect();
        if !final_error_logs.is_empty() {
            run_wide_oslog_findings.push(UxFinding {
                code: "OSLOG_ERROR".to_string(),
                severity: "warning".to_string(),
                node_id: Some("n0".to_string()),
                edge_id: None,
                variant: None,
                element_ref: None,
                element_label: None,
                bounds: None,
                message: format!(
                    "{} OSLog error/fault line(s) emitted during exploration ({}s window): {}",
                    final_error_logs.len(),
                    full_window_secs,
                    final_error_logs[0]
                ),
                suggestion:
                    "Inspect simulator logs with `xcloom logs --bundle-id <id> --level error`."
                        .to_string(),
            });
        }
        run_wide_oslog_findings
    }

    fn run_variant_checks(&mut self) -> usize {
        let mut variant_checks_run = 0usize;
        if self.opts.check_variants.is_empty() || is_cancelled(&self.cancel) {
            return 0;
        }
        let check_count = self.nodes.len().min(UX_MAX_VARIANT_NODES);
        for node_idx in 0..check_count {
            if is_cancelled(&self.cancel) {
                self.stop_reason = "cancelled".to_string();
                break;
            }
            if self.t0.elapsed() >= self.deadline {
                break;
            }
            let target_node = self.nodes[node_idx].clone();
            if let Err(restore_err) = self.restore_to_node(&target_node) {
                let msg = format!(
                    "failed to restore node {} before variant checks: {restore_err:#}",
                    target_node.id
                );
                self.variant_failures += 1;
                let finding = UxFinding {
                    code: "VARIANT_CHECK_FAILED".to_string(),
                    severity: "error".to_string(),
                    node_id: Some(target_node.id.clone()),
                    edge_id: None,
                    variant: None,
                    element_ref: None,
                    element_label: None,
                    bounds: None,
                    message: msg.clone(),
                    suggestion: "Ensure the target screen can be cleanly restored before running trait variant checks.".to_string(),
                };
                for &variant in &self.opts.check_variants {
                    self.nodes[node_idx].variant_checks.push(UxVariantCheck {
                        variant: variant.as_str().to_string(),
                        skipped: false,
                        skip_reason: None,
                        error: Some(msg.clone()),
                        screenshot_rel: None,
                        element_count: 0,
                        findings: Vec::new(),
                    });
                }
                self.extra_findings.push(finding);
                continue;
            }
            for &variant in &self.opts.check_variants {
                if is_cancelled(&self.cancel) {
                    self.stop_reason = "cancelled".to_string();
                    break;
                }
                if self.t0.elapsed() >= self.deadline {
                    break;
                }
                let (check, succeeded, escaped) = self.check_single_variant(&target_node, variant);
                if succeeded {
                    variant_checks_run += 1;
                }
                self.nodes[node_idx].variant_checks.push(check);
                if escaped {
                    break;
                }
            }
        }
        let _ = self.backend.restore_baseline_ui();
        variant_checks_run
    }

    fn check_single_variant(
        &mut self,
        target_node: &UxStateNode,
        variant: UxVariantKind,
    ) -> (UxVariantCheck, bool, bool) {
        if variant == UxVariantKind::DuoUnfolded && !self.backend.is_iphone_duo() {
            return (
                UxVariantCheck {
                    variant: variant.as_str().to_string(),
                    skipped: true,
                    skip_reason: Some(
                        "simulator is not an iPhone Duo; duo-unfolded skipped".to_string(),
                    ),
                    error: None,
                    screenshot_rel: None,
                    element_count: 0,
                    findings: Vec::new(),
                },
                false,
                false,
            );
        }
        let variant_display = match self.backend.apply_variant(variant) {
            Ok(d) => d,
            Err(err) => {
                let msg = format!(
                    "failed to apply variant {} on {}: {err:#}",
                    variant.as_str(),
                    target_node.id
                );
                self.variant_failures += 1;
                let finding = UxFinding {
                    code: "VARIANT_CHECK_FAILED".to_string(),
                    severity: "error".to_string(),
                    node_id: Some(target_node.id.clone()),
                    edge_id: None,
                    variant: Some(variant.as_str().to_string()),
                    element_ref: None,
                    element_label: None,
                    bounds: None,
                    message: msg.clone(),
                    suggestion: "Check simulator UI/posture control support for this variant."
                        .to_string(),
                };
                return (
                    UxVariantCheck {
                        variant: variant.as_str().to_string(),
                        skipped: false,
                        skip_reason: None,
                        error: Some(msg),
                        screenshot_rel: None,
                        element_count: 0,
                        findings: vec![finding],
                    },
                    false,
                    false,
                );
            }
        };
        let eff_disp = variant_display.or(self.normalized_display);
        let v_tree = self.backend.capture_tree_with_occlusion(eff_disp);
        let v_png = self.backend.capture_screenshot(eff_disp);
        let v_fg = self.backend.foreground_app_status(self.bundle_id);
        if let Err(rb_err) = self.backend.restore_baseline_ui() {
            self.extra_findings.push(UxFinding {
                code: "BASELINE_UI_RESTORE_FAILED".to_string(),
                severity: "warning".to_string(),
                node_id: Some(target_node.id.clone()),
                edge_id: None,
                variant: Some(variant.as_str().to_string()),
                element_ref: None,
                element_label: None,
                bounds: None,
                message: format!(
                    "failed to restore baseline UI after variant {}: {rb_err:#}",
                    variant.as_str()
                ),
                suggestion: "Inspect simulator appearance/content-size settings.".to_string(),
            });
        }

        match (v_tree, v_png) {
            (Ok((tree, v_occ)), Ok(png)) => {
                let escaped_variant =
                    matches!(
                        v_fg,
                        UxForegroundStatus::NotRunning | UxForegroundStatus::RunningOther(_)
                    ) || app_switched_to_other(self.root_app_name.as_deref(), &tree).is_some()
                        || is_springboard_ax_root(&tree);
                if escaped_variant {
                    let err_msg = format!(
                        "target app '{}' crashed or left foreground during {} variant check (fg={:?})",
                        self.bundle_id,
                        variant.as_str(),
                        v_fg
                    );
                    self.variant_failures += 1;
                    self.current_fp = "__needs_restore__".to_string();
                    self.state_dirty_since_restore = true;
                    let finding = UxFinding {
                        code: "VARIANT_CHECK_FAILED".to_string(),
                        severity: "error".to_string(),
                        node_id: Some(target_node.id.clone()),
                        edge_id: None,
                        variant: Some(variant.as_str().to_string()),
                        element_ref: None,
                        element_label: None,
                        bounds: None,
                        message: err_msg.clone(),
                        suggestion: "Check for crashes or crashes-on-trait-change when toggling appearance, Dynamic Type, or Duo fold state.".to_string(),
                    };
                    return (
                        UxVariantCheck {
                            variant: variant.as_str().to_string(),
                            skipped: false,
                            skip_reason: None,
                            error: Some(err_msg),
                            screenshot_rel: None,
                            element_count: tree.element_count,
                            findings: vec![finding],
                        },
                        false,
                        true,
                    );
                }
                let v_rel = format!("nodes/{}-{}.png", target_node.id, variant.as_str());
                let _ = write_bytes_atomic(&self.opts.out_dir.join(&v_rel), &png);
                let v_findings = audit_ux_tree_with_occlusion(
                    &tree,
                    v_occ.as_ref(),
                    Some(&target_node.id),
                    eff_disp,
                    Some(variant.as_str()),
                );
                (
                    UxVariantCheck {
                        variant: variant.as_str().to_string(),
                        skipped: false,
                        skip_reason: None,
                        error: None,
                        screenshot_rel: Some(v_rel),
                        element_count: tree.element_count,
                        findings: v_findings,
                    },
                    true,
                    false,
                )
            }
            (tree_res, png_res) => {
                let err_msg = match (tree_res, png_res) {
                    (Err(e), _) => format!("tree capture failed: {e:#}"),
                    (_, Err(e)) => format!("screenshot capture failed: {e:#}"),
                    _ => "variant capture failed".to_string(),
                };
                self.variant_failures += 1;
                let finding = UxFinding {
                    code: "VARIANT_CHECK_FAILED".to_string(),
                    severity: "error".to_string(),
                    node_id: Some(target_node.id.clone()),
                    edge_id: None,
                    variant: Some(variant.as_str().to_string()),
                    element_ref: None,
                    element_label: None,
                    bounds: None,
                    message: format!(
                        "Variant {} capture failed on {}: {err_msg}",
                        variant.as_str(),
                        target_node.id
                    ),
                    suggestion: "Check whether the app froze or crashed when switching traits."
                        .to_string(),
                };
                (
                    UxVariantCheck {
                        variant: variant.as_str().to_string(),
                        skipped: false,
                        skip_reason: None,
                        error: Some(err_msg),
                        screenshot_rel: None,
                        element_count: 0,
                        findings: vec![finding],
                    },
                    false,
                    false,
                )
            }
        }
    }

    fn finish(
        self,
        run_wide_oslog_findings: Vec<UxFinding>,
        variant_checks_run: usize,
    ) -> Result<UxExploreGraph> {
        let variant_nodes_capped_at = (!self.opts.check_variants.is_empty()
            && self.nodes.len() > UX_MAX_VARIANT_NODES)
            .then_some(UX_MAX_VARIANT_NODES);

        let mut all_findings = run_wide_oslog_findings;
        all_findings.extend(self.extra_findings);
        let mut skipped_destructive = 0usize;
        for node in &self.nodes {
            all_findings.extend(node.findings.iter().cloned());
            for vc in &node.variant_checks {
                all_findings.extend(vc.findings.iter().cloned());
            }
            skipped_destructive += node
                .skipped_actions
                .iter()
                .filter(|s| {
                    s.reason.starts_with("destructive_guard:")
                        || s.reason.starts_with("custom_deny:")
                })
                .count();
        }
        for edge in &self.edges {
            all_findings.extend(edge.findings.iter().cloned());
        }

        let mut by_code: BTreeMap<&str, usize> = BTreeMap::new();
        let mut error_findings = 0usize;
        let mut warning_findings = 0usize;
        for f in &all_findings {
            *by_code.entry(f.code.as_str()).or_insert(0) += 1;
            match f.severity.as_str() {
                "error" => error_findings += 1,
                "warning" => warning_findings += 1,
                _ => {}
            }
        }

        let failed_edges = self
            .edges
            .iter()
            .filter(|e| {
                matches!(
                    e.status.as_str(),
                    "restore_failed" | "replay_diverged" | "tap_failed" | "capture_failed"
                )
            })
            .count();
        let successful_edges = self.edges.len().saturating_sub(failed_edges);

        let summary = UxExploreSummary {
            nodes_discovered: self.nodes.len(),
            edges_explored: successful_edges,
            failed_edges,
            restore_failures: self.restore_failures,
            replay_divergences: self.replay_divergences,
            capture_failures: self.capture_failures,
            variant_failures: self.variant_failures,
            loop_edges: self.edges.iter().filter(|e| e.is_loop_edge).count(),
            dead_taps: self.edges.iter().filter(|e| e.dead_tap).count(),
            crashes: self.edges.iter().map(|e| e.crashes.len()).sum(),
            oslog_error_edges: self
                .edges
                .iter()
                .filter(|e| !e.oslog_errors.is_empty())
                .count()
                .max(
                    all_findings
                        .iter()
                        .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
                        .count(),
                ),
            layout_warnings: all_findings
                .iter()
                .filter(|f| {
                    f.severity == "warning"
                        && matches!(
                            f.code.as_str(),
                            "HIG_TAP_TARGET_TOO_SMALL"
                                | "TEXT_TRUNCATION"
                                | "SIBLING_OVERLAP"
                                | "CONTROL_OVERLAPS_TEXT"
                                | "VIEWPORT_OVERFLOW"
                                | "DUO_HINGE_CREASE_OCCLUSION"
                        )
                })
                .count(),
            layout_errors: all_findings
                .iter()
                .filter(|f| f.severity == "error" && f.code == "VIEWPORT_OVERFLOW")
                .count(),
            skipped_destructive,
            total_findings: all_findings.len(),
            error_findings,
            warning_findings,
            variant_checks_run,
        };

        // Failures already observed before cancellation still produce `"fail"` rather than `"unverified"`.
        let has_failures = error_findings > 0
            || summary.crashes > 0
            || summary.dead_taps > 0
            || summary.failed_edges > 0
            || summary.variant_failures > 0;
        let verdict = if has_failures {
            "fail".to_string()
        } else if self.stop_reason == "cancelled" || summary.edges_explored == 0 {
            "unverified".to_string()
        } else {
            "pass".to_string()
        };
        let passed = verdict == "pass";

        let graph_path = self.opts.out_dir.join("ux-graph.json");
        let generated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let graph = UxExploreGraph {
            schema_version: 1,
            ok: passed,
            passed,
            verdict,
            generated_at_unix,
            udid: self.backend.udid().to_string(),
            device_name: self.backend.device_name().to_string(),
            bundle_id: self.bundle_id.to_string(),
            app_path: self.opts.app.clone(),
            out_dir: self.opts.out_dir.clone(),
            graph_path: graph_path.clone(),
            leased_by_explore: self.leased_by_explore,
            released_and_shut_down: false,
            slim_source: None,
            elapsed_ms: self.t0.elapsed().as_millis() as u64,
            budget: UxBudgetStatus {
                strategy: self.opts.strategy.as_str().to_string(),
                max_depth: self.opts.max_depth,
                max_nodes: self.opts.max_nodes,
                max_edges: self.opts.max_edges,
                max_seconds: self.opts.max_seconds,
                stop_reason: self.stop_reason,
            },
            cow_stats: self.cow_stats,
            shared_not_isolated: self.shared_not_isolated,
            feel_probe: UxFeelProbeStatus {
                status: "unavailable".to_string(),
                reason: "feel probe dylib not attached in standard explore mode".to_string(),
            },
            variant_nodes_capped_at,
            summary,
            nodes: self.nodes,
            edges: self.edges,
            findings: all_findings,
        };

        write_bytes_atomic(&graph_path, &serde_json::to_vec_pretty(&graph)?)?;
        Ok(graph)
    }
}

struct CompletedEdgeInputs {
    edge_id: String,
    before_rel: String,
    after_rel: String,
    before_fp: String,
    tap_receipt: UxBackendTapReceipt,
    tree_diff: TreeDiffSummary,
    visual_mismatch_pct: Option<f64>,
    post: PostTapSnapshot,
}

struct EdgeFindingInputs<'a> {
    bundle_id: &'a str,
    parent_id: &'a str,
    edge_id: &'a str,
    cand: &'a UxActionCandidate,
    visual_mismatch_pct: Option<f64>,
    dead_tap: bool,
    escaped_app: bool,
    fg_status: &'a UxForegroundStatus,
    switched_ax_app: Option<&'a str>,
}

fn build_edge_findings(
    inputs: EdgeFindingInputs<'_>,
    new_crashes: &[SymbolicatedCrashSummary],
    new_error_logs: &[String],
) -> Vec<UxFinding> {
    let cand = inputs.cand;
    let mut edge_findings = Vec::new();
    if inputs.dead_tap {
        let delta_text = inputs
            .visual_mismatch_pct
            .map(|p| format!("{p:.3}%"))
            .unwrap_or_else(|| "n/a".to_string());
        edge_findings.push(UxFinding {
            code: "DEAD_TAP".to_string(),
            severity: "warning".to_string(),
            node_id: Some(inputs.parent_id.to_string()),
            edge_id: Some(inputs.edge_id.to_string()),
            variant: None,
            element_ref: Some(cand.ref_id.clone()),
            element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
            bounds: Some([
                cand.tap_x - cand.width * 0.5,
                cand.tap_y - cand.height * 0.5,
                cand.width,
                cand.height,
            ]),
            message: format!(
                "Tapping enabled {} {:?} at ({:.0},{:.0}) produced {delta_text} visual delta and zero UI tree change",
                cand.role, cand.label, cand.tap_x, cand.tap_y
            ),
            suggestion: "Verify action handler wiring, hit-testing overlay, or mark the control disabled when inactive.".to_string(),
        });
    }
    for crash in new_crashes {
        edge_findings.push(UxFinding {
            code: "APP_CRASH".to_string(),
            severity: "error".to_string(),
            node_id: Some(inputs.parent_id.to_string()),
            edge_id: Some(inputs.edge_id.to_string()),
            variant: None,
            element_ref: Some(cand.ref_id.clone()),
            element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
            bounds: None,
            message: format!(
                "App crashed after tapping {:?}: {} ({})",
                cand.label,
                crash.exception_summary,
                crash.ips_path.display()
            ),
            suggestion:
                "Inspect the symbolicated crash frames and replay with the recorded path_from_root."
                    .to_string(),
        });
    }
    if inputs.escaped_app && new_crashes.is_empty() {
        let detail = if let Some(other_ax) = inputs.switched_ax_app {
            format!("frontmost accessibility application switched to '{other_ax}'")
        } else {
            match inputs.fg_status {
                UxForegroundStatus::RunningOther(other) => {
                    format!("foreground switched to external app '{other}'")
                }
                UxForegroundStatus::NotRunning => {
                    "target app process exited unexpectedly without a .ips report".to_string()
                }
                _ => "screen transitioned to SpringBoard home screen".to_string(),
            }
        };
        edge_findings.push(UxFinding {
            code: "APP_LEFT_FOREGROUND".to_string(),
            severity: if matches!(inputs.fg_status, UxForegroundStatus::NotRunning) {
                "error".to_string()
            } else {
                "info".to_string()
            },
            node_id: Some(inputs.parent_id.to_string()),
            edge_id: Some(inputs.edge_id.to_string()),
            variant: None,
            element_ref: Some(cand.ref_id.clone()),
            element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
            bounds: None,
            message: format!(
                "Tapping {:?} left target app '{}': {detail}",
                cand.label, inputs.bundle_id
            ),
            suggestion: if matches!(inputs.fg_status, UxForegroundStatus::NotRunning) {
                "Check simulator logs for an abrupt exit or fatal assertion.".to_string()
            } else {
                "External app handoff was bounded so exploration did not click inside system apps."
                    .to_string()
            },
        });
    }
    if !new_error_logs.is_empty() {
        edge_findings.push(UxFinding {
            code: "OSLOG_ERROR".to_string(),
            severity: "warning".to_string(),
            node_id: Some(inputs.parent_id.to_string()),
            edge_id: Some(inputs.edge_id.to_string()),
            variant: None,
            element_ref: Some(cand.ref_id.clone()),
            element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
            bounds: None,
            message: format!(
                "{} OSLog error/fault line(s) emitted after tapping {:?}: {}",
                new_error_logs.len(),
                cand.label,
                new_error_logs[0]
            ),
            suggestion:
                "Inspect the captured OSLog lines on this edge for unhandled runtime faults."
                    .to_string(),
        });
    }
    edge_findings
}
