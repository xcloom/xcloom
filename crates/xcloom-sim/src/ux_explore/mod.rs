//! APFS CoW state-tree UX explorer (`xcloom ux explore`, Automatic UX Testing System Pass 2).
//!
//! Deterministically explores an iOS Simulator app's interactive controls using BFS/DFS with:
//! - Normalized accessibility-tree state fingerprinting (tracking control values & enabled states
//!   while ignoring system scrollbars and ticking timestamps)
//! - APFS `clonefile(2)` + binary-plist `defaults export/import` checkpoints (`SimSnapshotStore`)
//!   with zero double-side-effect replay
//! - Honest App Group reporting via [`read_sim_app_group_entitlements`] (`shared_not_isolated`)
//! - Destructive, billing, and system TCC permission prompt guards (`--deny-pattern` / `--allow-pattern`)
//! - Automatic UX audits per node and edge (`audit.rs`) and honest failure recording
//! - Optional multi-trait variant rechecks (`--check-variants dark,ax-xxxl,duo-unfolded`)
//! - Structured `<out>/ux-graph.json` + node and edge PNG artifacts for Pass 3 Trace Viewer.

use crate::display::SimDisplayTarget;
pub mod audit;
pub mod live_backend;
pub mod report;
mod report_assets;
pub mod session;

pub use audit::{
    audit_ux_tree, audit_ux_tree_with_occlusion, ax_application_name, classify_action_safety,
    compute_state_fingerprint, compute_state_fingerprint_with_occlusion,
    extract_actionable_candidates, extract_actionable_candidates_with_occlusion,
    is_system_scroll_bar, normalize_dynamic_text, screen_has_system_permission_prompt,
    ux_pattern_matches, validate_explore_budgets, ActionSafety, UxActionCandidate,
    UxBackendTapReceipt, UxBudgetStatus, UxCowStats, UxExploreEdge, UxExploreGraph,
    UxExploreOptions, UxExploreStrategy, UxExploreSummary, UxFeelProbeStatus, UxFinding,
    UxForegroundStatus, UxReplayStep, UxSharedStateIsolation, UxSkippedAction, UxStateNode,
    UxVariantCheck, UxVariantKind, DEFAULT_DESTRUCTIVE_PATTERNS, UX_DEAD_TAP_MAX_MISMATCH_PCT,
    UX_DUO_CREASE_WIDTH_PT, UX_MAX_VARIANT_NODES, UX_MIN_HIG_TAP_TARGET_PT,
};
pub use live_backend::{run_ux_explore, run_ux_explore_with_cancel, LiveSimExploreBackend};
pub use report::{
    escape_html, generate_ux_report, scrub_foreign_host_paths, serialize_json_for_html_script,
    validate_ux_report_output_path, validate_ux_repro_pack_path, verify_ux_repro_pack,
    verify_ux_repro_pack_result, UxReportOptions, UxReportResult, UxReproPackEntry,
    UxReproPackManifest, UxVerifyPackResult, MAX_REPRO_PACK_COMPRESSED_BYTES,
    MAX_REPRO_PACK_UNCOMPRESSED_BYTES, UX_REPORT_SCHEMA_VERSION, UX_REPRO_PACK_FORMAT,
};
pub use session::{
    run_ux_session_backtrack, run_ux_session_checkpoint, run_ux_session_start,
    run_ux_session_status, run_ux_session_step, run_ux_session_stop, ux_session_backtrack,
    ux_session_checkpoint, ux_session_start, ux_session_status, ux_session_step, ux_session_stop,
    validate_ux_checkpoint_name, validate_ux_session_dir, UxSessionBacktrackEvent,
    UxSessionBacktrackResult, UxSessionCheckpointMeta, UxSessionCheckpointResult,
    UxSessionElementBrief, UxSessionRecord, UxSessionStartOptions, UxSessionState,
    UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult, UxSessionStopResult,
    UxSessionTreeSummary, UX_SESSION_ROOT_SNAPSHOT, UX_SESSION_SCHEMA_VERSION,
};

use crate::capture::{is_app_ui_ready_tree, is_near_uniform_frame, is_springboard_ax_root};
use crate::png_diff::compare_png_bytes;
use crate::runtime_launch::AppGroupsInspection;
use crate::telemetry::{diff_ui_trees, SymbolicatedCrashSummary, TreeDiffSummary};
use crate::tree::UiTreeSnapshot;
use anyhow::{bail, Context, Result};
use audit::{
    compute_interactive_signature_set_with_occlusion, states_match_for_restore_with_occlusion,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Receipt returned by saving an APFS CoW app-state snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UxSnapshotSaveReceipt {
    pub clonefile_used: bool,
    pub files_copied: usize,
    pub container_bytes: u64,
}

/// Abstract simulator driver backend so `run_ux_explore_with_backend` and interactive UX sessions
/// are 100% unit-testable without booting real simulators or sleeping.
pub trait UxExploreBackend {
    fn udid(&self) -> &str;
    fn device_name(&self) -> &str;
    fn is_iphone_duo(&self) -> bool;
    /// `true` on live simulator backends where blank/uniform root screenshots must fail closed.
    fn requires_non_blank_screenshots(&self) -> bool {
        false
    }
    fn read_app_groups(&self, bundle_id: &str) -> AppGroupsInspection;
    /// Relaunch used for restores mid-exploration; must stay cheap.
    fn launch_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()>;
    /// First launch that produces root n0. Live backends verify ready, non-blank app UI here;
    /// the default just calls [`UxExploreBackend::launch_app`].
    fn launch_root_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()> {
        self.launch_app(bundle_id, launch_args)
    }
    fn capture_tree(&mut self, display: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot>;
    fn capture_tree_with_occlusion(
        &mut self,
        display: Option<SimDisplayTarget>,
    ) -> Result<(UiTreeSnapshot, Option<crate::occlusion::OcclusionScan>)> {
        Ok((self.capture_tree(display)?, None))
    }
    fn capture_screenshot(&mut self, display: Option<SimDisplayTarget>) -> Result<Vec<u8>>;
    fn tap_element(
        &mut self,
        selector: &str,
        fallback_point: (f64, f64),
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt>;
    fn swipe(
        &mut self,
        direction: &str,
        distance: f64,
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let _ = (direction, distance, display, settle_ms);
        bail!("swipe is not supported by this UX backend")
    }
    fn type_text(
        &mut self,
        target: Option<&str>,
        text: &str,
        display: Option<SimDisplayTarget>,
        settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        let _ = (target, text, display, settle_ms);
        bail!("type_text is not supported by this UX backend")
    }
    fn terminate_app(&mut self, bundle_id: &str) -> Result<()> {
        let _ = bundle_id;
        Ok(())
    }
    fn save_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<bool>;
    fn save_cow_snapshot_info(
        &mut self,
        name: &str,
        bundle_id: &str,
    ) -> Result<UxSnapshotSaveReceipt> {
        let clonefile_used = self.save_cow_snapshot(name, bundle_id)?;
        Ok(UxSnapshotSaveReceipt {
            clonefile_used,
            files_copied: 0,
            container_bytes: 0,
        })
    }
    fn restore_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<Vec<String>>;
    fn foreground_app_status(&mut self, bundle_id: &str) -> UxForegroundStatus {
        let _ = bundle_id;
        UxForegroundStatus::RunningTarget
    }
    fn wait_for_crash_flush(&mut self) {}
    fn recent_crashes(
        &mut self,
        bundle_id: &str,
        dsym: Option<&Path>,
    ) -> Result<Vec<SymbolicatedCrashSummary>>;
    fn recent_error_logs(&mut self, bundle_id: &str, window_secs: u64) -> Result<Vec<String>>;
    fn apply_variant(&mut self, variant: UxVariantKind) -> Result<Option<SimDisplayTarget>>;
    fn restore_baseline_ui(&mut self) -> Result<()>;
}

pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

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

/// Core deterministic APFS CoW state-tree explorer driven by any [`UxExploreBackend`].
pub fn run_ux_explore_with_backend<B: UxExploreBackend>(
    backend: &mut B,
    bundle_id: &str,
    opts: &UxExploreOptions,
    leased_by_explore: bool,
) -> Result<UxExploreGraph> {
    run_ux_explore_with_backend_and_cancel(backend, bundle_id, opts, leased_by_explore, None)
}

/// Core explorer with cooperative cancellation support (used by CLI SIGINT/SIGTERM and MCP cancel).
pub fn run_ux_explore_with_backend_and_cancel<B: UxExploreBackend>(
    backend: &mut B,
    bundle_id: &str,
    opts: &UxExploreOptions,
    leased_by_explore: bool,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<UxExploreGraph> {
    if bundle_id.trim().is_empty() {
        bail!("bundle_id must not be empty");
    }
    let normalized_display = validate_explore_budgets(opts)?;

    let t0 = Instant::now();
    let max_nodes = opts.max_nodes;
    let max_edges = opts.max_edges;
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

    let mut nodes: Vec<UxStateNode> = vec![UxStateNode {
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
    let mut fp_to_node_idx: HashMap<String, usize> = HashMap::new();
    fp_to_node_idx.insert(root_fp.clone(), 0);

    let mut frontier: VecDeque<FrontierEntry> = VecDeque::new();
    if !root_candidates.is_empty() {
        frontier.push_back(FrontierEntry {
            node_idx: 0,
            candidates: root_candidates,
        });
    }

    let mut edges: Vec<UxExploreEdge> = Vec::new();
    let mut current_fp = root_fp;
    let mut current_tree = root_tree;
    let mut current_png = root_png;
    let mut state_dirty_since_restore = false;
    let mut stop_reason = "frontier_exhausted".to_string();
    let mut restore_failures = 0usize;
    let mut replay_divergences = 0usize;
    let mut capture_failures = 0usize;
    let mut variant_failures = 0usize;

    let mut known_crash_paths: BTreeSet<PathBuf> = backend
        .recent_crashes(bundle_id, opts.dsym.as_deref())
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.ips_path)
        .collect();

    let restore_to_node = |backend: &mut B,
                           target_node: &UxStateNode,
                           root_snap: Option<&str>,
                           cow_stats: &mut UxCowStats,
                           extra_findings: &mut Vec<UxFinding>,
                           current_fp: &mut String,
                           current_tree: &mut UiTreeSnapshot,
                           current_png: &mut Vec<u8>,
                           state_dirty: &mut bool|
     -> Result<()> {
        if !*state_dirty && *current_fp == target_node.fingerprint {
            return Ok(());
        }
        let disp = normalized_display;
        let mut record_restore_warnings = |warns: Vec<String>| {
            for w in warns {
                cow_stats.warnings.push(w.clone());
                extra_findings.push(UxFinding {
                    code: "COW_RESTORE_WARNING".to_string(),
                    severity: "warning".to_string(),
                    node_id: Some(target_node.id.clone()),
                    edge_id: None,
                    variant: None,
                    element_ref: None,
                    element_label: None,
                    bounds: None,
                    message: w,
                    suggestion: "Inspect simulator UserDefaults synchronization; cached preferences may have leaked across branches.".to_string(),
                });
            }
        };

        if opts.use_cow_snapshots {
            if let Some(snap_name) = target_node.cow_snapshot.as_deref() {
                let warns = backend.restore_cow_snapshot(snap_name, bundle_id)?;
                record_restore_warnings(warns);
                cow_stats.restores_performed += 1;
                backend.launch_app(bundle_id, &opts.launch_args)?;
                let (mut tree_after, mut occ_after) = backend.capture_tree_with_occlusion(disp)?;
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
                    backend.wait_for_crash_flush();
                    if let Ok((retry_tree, retry_occ)) = backend.capture_tree_with_occlusion(disp) {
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
                    *current_fp = fp_after;
                    *current_tree = tree_after;
                    *current_png = backend.capture_screenshot(disp)?;
                    *state_dirty = false;
                    return Ok(());
                }
                // App resets transient nav stack on cold launch: if we must replay `path_from_root`,
                // first restore the pre-path `root_snap` so path side-effects execute ONCE on clean
                // state instead of twice on top of `snap_name`!
                if !target_node.path_from_root.is_empty() {
                    if let Some(rs) = root_snap
                        && rs != snap_name
                    {
                        let rs_warns = backend.restore_cow_snapshot(rs, bundle_id)?;
                        record_restore_warnings(rs_warns);
                        cow_stats.restores_performed += 1;
                        backend.launch_app(bundle_id, &opts.launch_args)?;
                    }
                    for step in &target_node.path_from_root {
                        if is_cancelled(&cancel) {
                            bail!("cancelled during path replay");
                        }
                        let _ = backend.tap_element(
                            &step.selector,
                            (step.tap_x, step.tap_y),
                            disp,
                            opts.settle_ms,
                        )?;
                        cow_stats.replay_steps_executed += 1;
                    }
                    let (replayed_tree, replayed_occ) =
                        backend.capture_tree_with_occlusion(disp)?;
                    let (replayed_fp, _) = compute_state_fingerprint_with_occlusion(
                        &replayed_tree,
                        replayed_occ.as_ref(),
                    );
                    if !states_match_for_restore_with_occlusion(
                        &target_node.fingerprint,
                        &target_node.interactive_signatures,
                        &replayed_fp,
                        &replayed_tree,
                        replayed_occ.as_ref(),
                    ) {
                        bail!(
                            "replay_diverged: expected node {} ({}) after clean CoW restore + {} replay step(s), got {}",
                            target_node.id,
                            target_node.fingerprint,
                            target_node.path_from_root.len(),
                            replayed_fp
                        );
                    }
                    *current_fp = replayed_fp;
                    *current_tree = replayed_tree;
                    *current_png = backend.capture_screenshot(disp)?;
                    *state_dirty = false;
                    return Ok(());
                }
                bail!(
                    "replay_diverged: expected root node {} ({}) after CoW restore, got {}",
                    target_node.id,
                    target_node.fingerprint,
                    fp_after
                );
            } else if let Some(rs) = root_snap {
                let warns = backend.restore_cow_snapshot(rs, bundle_id)?;
                record_restore_warnings(warns);
                cow_stats.restores_performed += 1;
            }
        }
        backend.launch_app(bundle_id, &opts.launch_args)?;
        for step in &target_node.path_from_root {
            if is_cancelled(&cancel) {
                bail!("cancelled during path replay");
            }
            let _ = backend.tap_element(
                &step.selector,
                (step.tap_x, step.tap_y),
                disp,
                opts.settle_ms,
            )?;
            cow_stats.replay_steps_executed += 1;
        }
        let (replayed_tree, replayed_occ) = backend.capture_tree_with_occlusion(disp)?;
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
                "replay_diverged: expected node {} ({}) after relaunch + {} replay step(s), got {}",
                target_node.id,
                target_node.fingerprint,
                target_node.path_from_root.len(),
                replayed_fp
            );
        }
        *current_fp = replayed_fp;
        *current_tree = replayed_tree;
        *current_png = backend.capture_screenshot(disp)?;
        *state_dirty = false;
        Ok(())
    };

    'outer: while let Some(entry) = match opts.strategy {
        UxExploreStrategy::Bfs => frontier.pop_front(),
        UxExploreStrategy::Dfs => frontier.pop_back(),
    } {
        if is_cancelled(&cancel) {
            stop_reason = "cancelled".to_string();
            break 'outer;
        }
        let parent_snapshot_copy = nodes[entry.node_idx].clone();
        if parent_snapshot_copy.depth >= opts.max_depth {
            continue;
        }

        for cand in entry.candidates {
            if is_cancelled(&cancel) {
                stop_reason = "cancelled".to_string();
                break 'outer;
            }
            if edges.len() >= max_edges {
                stop_reason = "max_edges_reached".to_string();
                break 'outer;
            }
            if t0.elapsed() >= explore_deadline {
                stop_reason = "max_seconds_reached".to_string();
                break 'outer;
            }

            let edge_idx = edges.len();
            let edge_id = format!("e{edge_idx}");
            let before_rel = format!("edges/edge-{edge_idx}-before.png");
            let after_rel = format!("edges/edge-{edge_idx}-after.png");

            if let Err(restore_err) = restore_to_node(
                backend,
                &parent_snapshot_copy,
                root_cow_snap.as_deref(),
                &mut cow_stats,
                &mut extra_findings,
                &mut current_fp,
                &mut current_tree,
                &mut current_png,
                &mut state_dirty_since_restore,
            ) {
                if is_cancelled(&cancel) {
                    stop_reason = "cancelled".to_string();
                    break 'outer;
                }
                let err_str = format!("{restore_err:#}");
                let diverged = err_str.contains("replay_diverged:");
                if diverged {
                    replay_divergences += 1;
                } else {
                    restore_failures += 1;
                }
                let code = if diverged {
                    "REPLAY_DIVERGED"
                } else {
                    "RESTORE_FAILED"
                };
                let status = if diverged {
                    "replay_diverged"
                } else {
                    "restore_failed"
                };
                let finding = UxFinding {
                    code: code.to_string(),
                    severity: "error".to_string(),
                    node_id: Some(parent_snapshot_copy.id.clone()),
                    edge_id: Some(edge_id.clone()),
                    variant: None,
                    element_ref: Some(cand.ref_id.clone()),
                    element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
                    bounds: None,
                    message: format!(
                        "Could not restore state {} before tapping {:?}: {err_str}",
                        parent_snapshot_copy.id, cand.label
                    ),
                    suggestion: "Ensure the screen is deterministic across relaunches or enable APFS CoW snapshots.".to_string(),
                };
                edges.push(UxExploreEdge {
                    id: edge_id,
                    status: status.to_string(),
                    from_node: parent_snapshot_copy.id.clone(),
                    to_node: parent_snapshot_copy.id.clone(),
                    is_loop_edge: true,
                    action: "tap".to_string(),
                    target_selector: cand.selector.clone(),
                    target_role: cand.role.clone(),
                    target_label: cand.label.clone(),
                    tap_point: [cand.tap_x, cand.tap_y],
                    driver: "none".to_string(),
                    elapsed_ms: 0,
                    settled_ms: None,
                    visual_mismatch_pct: 0.0,
                    dead_tap: false,
                    before_screenshot_rel: String::new(),
                    after_screenshot_rel: String::new(),
                    tree_diff: TreeDiffSummary::default(),
                    oslog_errors: Vec::new(),
                    crashes: Vec::new(),
                    findings: vec![finding],
                });
                current_fp = "__needs_restore__".to_string();
                state_dirty_since_restore = true;
                continue;
            }

            write_bytes_atomic(&opts.out_dir.join(&before_rel), &current_png)?;

            let before_tree = current_tree.clone();
            let before_png = current_png.clone();
            let before_fp = current_fp.clone();

            state_dirty_since_restore = true;

            let tap_receipt = match backend.tap_element(
                &cand.selector,
                (cand.tap_x, cand.tap_y),
                normalized_display,
                opts.settle_ms,
            ) {
                Ok(r) => r,
                Err(tap_err) => {
                    let finding = UxFinding {
                        code: "TAP_FAILED".to_string(),
                        severity: "error".to_string(),
                        node_id: Some(parent_snapshot_copy.id.clone()),
                        edge_id: Some(edge_id.clone()),
                        variant: None,
                        element_ref: Some(cand.ref_id.clone()),
                        element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
                        bounds: None,
                        message: format!(
                            "Failed to tap {} {:?} ({}): {tap_err:#}",
                            cand.role, cand.label, cand.selector
                        ),
                        suggestion: "Inspect simulator daemon/axe responsiveness and verify the control stays visible.".to_string(),
                    };
                    edges.push(UxExploreEdge {
                        id: edge_id,
                        status: "tap_failed".to_string(),
                        from_node: parent_snapshot_copy.id.clone(),
                        to_node: parent_snapshot_copy.id.clone(),
                        is_loop_edge: true,
                        action: "tap".to_string(),
                        target_selector: cand.selector.clone(),
                        target_role: cand.role.clone(),
                        target_label: cand.label.clone(),
                        tap_point: [cand.tap_x, cand.tap_y],
                        driver: "error".to_string(),
                        elapsed_ms: 0,
                        settled_ms: None,
                        visual_mismatch_pct: 0.0,
                        dead_tap: false,
                        before_screenshot_rel: before_rel,
                        after_screenshot_rel: String::new(),
                        tree_diff: TreeDiffSummary::default(),
                        oslog_errors: Vec::new(),
                        crashes: Vec::new(),
                        findings: vec![finding],
                    });
                    current_fp = "__needs_restore__".to_string();
                    continue;
                }
            };

            let after_png = match backend.capture_screenshot(normalized_display) {
                Ok(png) => png,
                Err(cap_err) => {
                    capture_failures += 1;
                    let finding = UxFinding {
                        code: "CAPTURE_FAILED".to_string(),
                        severity: "error".to_string(),
                        node_id: Some(parent_snapshot_copy.id.clone()),
                        edge_id: Some(edge_id.clone()),
                        variant: None,
                        element_ref: Some(cand.ref_id.clone()),
                        element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
                        bounds: None,
                        message: format!(
                            "Screenshot capture failed after tapping {:?}: {cap_err:#}",
                            cand.label
                        ),
                        suggestion: "Check whether the app hung or CoreSimulator stopped responding during screenshot capture.".to_string(),
                    };
                    edges.push(UxExploreEdge {
                        id: edge_id,
                        status: "capture_failed".to_string(),
                        from_node: parent_snapshot_copy.id.clone(),
                        to_node: parent_snapshot_copy.id.clone(),
                        is_loop_edge: true,
                        action: "tap".to_string(),
                        target_selector: cand.selector.clone(),
                        target_role: cand.role.clone(),
                        target_label: cand.label.clone(),
                        tap_point: [cand.tap_x, cand.tap_y],
                        driver: tap_receipt.driver,
                        elapsed_ms: tap_receipt.elapsed_ms,
                        settled_ms: tap_receipt.settled_ms,
                        visual_mismatch_pct: 0.0,
                        dead_tap: false,
                        before_screenshot_rel: before_rel,
                        after_screenshot_rel: String::new(),
                        tree_diff: TreeDiffSummary::default(),
                        oslog_errors: Vec::new(),
                        crashes: Vec::new(),
                        findings: vec![finding],
                    });
                    current_fp = "__needs_restore__".to_string();
                    continue;
                }
            };
            write_bytes_atomic(&opts.out_dir.join(&after_rel), &after_png)?;

            let (after_tree, after_occ) = match backend
                .capture_tree_with_occlusion(normalized_display)
            {
                Ok(res) => res,
                Err(cap_err) => {
                    capture_failures += 1;
                    let finding = UxFinding {
                        code: "CAPTURE_FAILED".to_string(),
                        severity: "error".to_string(),
                        node_id: Some(parent_snapshot_copy.id.clone()),
                        edge_id: Some(edge_id.clone()),
                        variant: None,
                        element_ref: Some(cand.ref_id.clone()),
                        element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
                        bounds: None,
                        message: format!(
                            "Accessibility tree capture failed after tapping {:?}: {cap_err:#}",
                            cand.label
                        ),
                        suggestion: "Check whether the app froze its main thread or accessibility server timed out.".to_string(),
                    };
                    edges.push(UxExploreEdge {
                        id: edge_id,
                        status: "capture_failed".to_string(),
                        from_node: parent_snapshot_copy.id.clone(),
                        to_node: parent_snapshot_copy.id.clone(),
                        is_loop_edge: true,
                        action: "tap".to_string(),
                        target_selector: cand.selector.clone(),
                        target_role: cand.role.clone(),
                        target_label: cand.label.clone(),
                        tap_point: [cand.tap_x, cand.tap_y],
                        driver: tap_receipt.driver,
                        elapsed_ms: tap_receipt.elapsed_ms,
                        settled_ms: tap_receipt.settled_ms,
                        visual_mismatch_pct: 0.0,
                        dead_tap: false,
                        before_screenshot_rel: before_rel,
                        after_screenshot_rel: after_rel,
                        tree_diff: TreeDiffSummary::default(),
                        oslog_errors: Vec::new(),
                        crashes: Vec::new(),
                        findings: vec![finding],
                    });
                    current_fp = "__needs_restore__".to_string();
                    continue;
                }
            };

            let (after_fp, after_title) =
                compute_state_fingerprint_with_occlusion(&after_tree, after_occ.as_ref());
            let tree_diff = diff_ui_trees(Some(&before_tree), Some(&after_tree));
            let visual_mismatch_pct = compare_png_bytes(&before_png, &after_png, 4, 100.0, false)
                .map(|(d, _)| (d.mismatch_pct * 1000.0).round() / 1000.0)
                .unwrap_or(0.0);

            let fg_status = backend.foreground_app_status(bundle_id);
            if matches!(fg_status, UxForegroundStatus::NotRunning) {
                backend.wait_for_crash_flush();
            }

            let post_crashes = backend
                .recent_crashes(bundle_id, opts.dsym.as_deref())
                .unwrap_or_default();
            let new_crashes: Vec<SymbolicatedCrashSummary> = post_crashes
                .into_iter()
                .filter(|c| known_crash_paths.insert(c.ips_path.clone()))
                .collect();

            let new_error_logs: Vec<String> = if !new_crashes.is_empty() {
                backend
                    .recent_error_logs(bundle_id, 15)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|line| !pre_run_logs.contains(line))
                    .take(20)
                    .collect()
            } else {
                Vec::new()
            };

            let switched_ax_app = app_switched_to_other(root_app_name.as_deref(), &after_tree);
            let escaped_app = matches!(
                fg_status,
                UxForegroundStatus::NotRunning | UxForegroundStatus::RunningOther(_)
            ) || switched_ax_app.is_some()
                || is_springboard_ax_root(&after_tree);

            let tree_unchanged = tree_diff.added_elements.is_empty()
                && tree_diff.removed_elements.is_empty()
                && tree_diff.focus_changed_to.is_none()
                && after_fp == before_fp;
            let dead_tap = new_crashes.is_empty()
                && !escaped_app
                && tree_unchanged
                && visual_mismatch_pct < UX_DEAD_TAP_MAX_MISMATCH_PCT;

            let mut edge_findings = Vec::new();
            if dead_tap {
                edge_findings.push(UxFinding {
                    code: "DEAD_TAP".to_string(),
                    severity: "warning".to_string(),
                    node_id: Some(parent_snapshot_copy.id.clone()),
                    edge_id: Some(edge_id.clone()),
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
                        "Tapping enabled {} {:?} at ({:.0},{:.0}) produced {:.3}% visual delta and zero UI tree change",
                        cand.role, cand.label, cand.tap_x, cand.tap_y, visual_mismatch_pct
                    ),
                    suggestion: "Verify action handler wiring, hit-testing overlay, or mark the control disabled when inactive.".to_string(),
                });
            }
            for crash in &new_crashes {
                edge_findings.push(UxFinding {
                    code: "APP_CRASH".to_string(),
                    severity: "error".to_string(),
                    node_id: Some(parent_snapshot_copy.id.clone()),
                    edge_id: Some(edge_id.clone()),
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
                    suggestion: "Inspect the symbolicated crash frames and replay with the recorded path_from_root.".to_string(),
                });
            }
            if escaped_app && new_crashes.is_empty() {
                let detail = if let Some(ref other_ax) = switched_ax_app {
                    format!("frontmost accessibility application switched to '{other_ax}'")
                } else {
                    match &fg_status {
                        UxForegroundStatus::RunningOther(other) => {
                            format!("foreground switched to external app '{other}'")
                        }
                        UxForegroundStatus::NotRunning => {
                            "target app process exited unexpectedly without a .ips report"
                                .to_string()
                        }
                        _ => "screen transitioned to SpringBoard home screen".to_string(),
                    }
                };
                edge_findings.push(UxFinding {
                    code: "APP_LEFT_FOREGROUND".to_string(),
                    severity: if matches!(fg_status, UxForegroundStatus::NotRunning) {
                        "error".to_string()
                    } else {
                        "info".to_string()
                    },
                    node_id: Some(parent_snapshot_copy.id.clone()),
                    edge_id: Some(edge_id.clone()),
                    variant: None,
                    element_ref: Some(cand.ref_id.clone()),
                    element_label: (!cand.label.trim().is_empty()).then(|| cand.label.clone()),
                    bounds: None,
                    message: format!(
                        "Tapping {:?} left target app '{}': {detail}",
                        cand.label, bundle_id
                    ),
                    suggestion: if matches!(fg_status, UxForegroundStatus::NotRunning) {
                        "Check simulator logs for an abrupt exit or fatal assertion.".to_string()
                    } else {
                        "External app handoff was bounded so exploration did not click inside system apps.".to_string()
                    },
                });
            }
            if !new_error_logs.is_empty() {
                edge_findings.push(UxFinding {
                    code: "OSLOG_ERROR".to_string(),
                    severity: "warning".to_string(),
                    node_id: Some(parent_snapshot_copy.id.clone()),
                    edge_id: Some(edge_id.clone()),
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
                    suggestion: "Inspect the captured OSLog lines on this edge for unhandled runtime faults.".to_string(),
                });
            }

            let mut snapshot_terminated_app = false;
            let (to_node_id, is_loop_edge) = if escaped_app {
                (parent_snapshot_copy.id.clone(), true)
            } else if let Some(&existing_idx) = fp_to_node_idx.get(&after_fp) {
                (nodes[existing_idx].id.clone(), true)
            } else if nodes.len() < max_nodes {
                let new_idx = nodes.len();
                let new_id = format!("n{new_idx}");
                let new_depth = parent_snapshot_copy.depth + 1;
                let shot_rel = format!("nodes/{new_id}.png");
                write_bytes_atomic(&opts.out_dir.join(&shot_rel), &after_png)?;

                let (child_candidates, child_skipped) =
                    extract_actionable_candidates_with_occlusion(
                        &after_tree,
                        after_occ.as_ref(),
                        &opts.deny_patterns,
                        &opts.allow_patterns,
                    );
                let node_findings = audit_ux_tree_with_occlusion(
                    &after_tree,
                    after_occ.as_ref(),
                    Some(&new_id),
                    normalized_display,
                    None,
                );

                let mut child_path = parent_snapshot_copy.path_from_root.clone();
                child_path.push(UxReplayStep {
                    selector: cand.selector.clone(),
                    label: cand.label.clone(),
                    tap_x: cand.tap_x,
                    tap_y: cand.tap_y,
                });

                let child_cow_snap = if opts.use_cow_snapshots
                    && new_depth < opts.max_depth
                    && child_candidates.len() >= 2
                    && new_crashes.is_empty()
                {
                    let snap_name = format!("ux_{new_id}");
                    snapshot_terminated_app = true;
                    match backend.save_cow_snapshot(&snap_name, bundle_id) {
                        Ok(clonefile_used) => {
                            cow_stats.snapshots_saved += 1;
                            cow_stats.clonefile_used |= clonefile_used;
                            Some(snap_name)
                        }
                        Err(err) => {
                            cow_stats.snapshot_failures += 1;
                            let msg = format!("failed to save CoW snapshot {snap_name}: {err:#}");
                            cow_stats.warnings.push(msg.clone());
                            extra_findings.push(UxFinding {
                                code: "COW_SNAPSHOT_FAILED".to_string(),
                                severity: "warning".to_string(),
                                node_id: Some(new_id.clone()),
                                edge_id: Some(edge_id.clone()),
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

                nodes.push(UxStateNode {
                    id: new_id.clone(),
                    fingerprint: after_fp.clone(),
                    title: after_title,
                    depth: new_depth,
                    viewport_width: after_tree.viewport_width,
                    viewport_height: after_tree.viewport_height,
                    element_count: after_tree.element_count,
                    interactive_count: child_candidates.len(),
                    screenshot_rel: shot_rel,
                    cow_snapshot: child_cow_snap,
                    path_from_root: child_path,
                    has_non_tap_ancestry: false,
                    skipped_actions: child_skipped,
                    findings: node_findings,
                    variant_checks: Vec::new(),
                    interactive_signatures: compute_interactive_signature_set_with_occlusion(
                        &after_tree,
                        after_occ.as_ref(),
                    ),
                });
                fp_to_node_idx.insert(after_fp.clone(), new_idx);

                if new_depth < opts.max_depth
                    && !child_candidates.is_empty()
                    && new_crashes.is_empty()
                {
                    frontier.push_back(FrontierEntry {
                        node_idx: new_idx,
                        candidates: child_candidates,
                    });
                }
                (new_id, false)
            } else {
                stop_reason = "max_nodes_reached".to_string();
                (parent_snapshot_copy.id.clone(), true)
            };

            let edge_status = if !new_crashes.is_empty() {
                "crashed"
            } else if escaped_app {
                "app_escaped"
            } else {
                "ok"
            };

            edges.push(UxExploreEdge {
                id: edge_id,
                status: edge_status.to_string(),
                from_node: parent_snapshot_copy.id.clone(),
                to_node: to_node_id,
                is_loop_edge,
                action: "tap".to_string(),
                target_selector: cand.selector.clone(),
                target_role: cand.role.clone(),
                target_label: cand.label.clone(),
                tap_point: [cand.tap_x, cand.tap_y],
                driver: tap_receipt.driver,
                elapsed_ms: tap_receipt.elapsed_ms,
                settled_ms: tap_receipt.settled_ms,
                visual_mismatch_pct,
                dead_tap,
                before_screenshot_rel: before_rel,
                after_screenshot_rel: after_rel,
                tree_diff,
                oslog_errors: new_error_logs,
                crashes: new_crashes.clone(),
                findings: edge_findings,
            });

            if !new_crashes.is_empty() || escaped_app || snapshot_terminated_app {
                current_fp = "__needs_restore__".to_string();
            } else {
                current_fp = after_fp;
                current_tree = after_tree;
                current_png = after_png;
            }

            if stop_reason == "max_nodes_reached" {
                break 'outer;
            }
        }
    }

    // One run-wide OSLog error/fault check covering the entire elapsed exploration window.
    let mut run_wide_oslog_findings: Vec<UxFinding> = Vec::new();
    let already_reported_logs: BTreeSet<String> = edges
        .iter()
        .flat_map(|e| e.oslog_errors.iter().cloned())
        .collect();
    let full_window_secs = (t0.elapsed().as_secs() + 5).clamp(15, 600);
    let final_error_logs: Vec<String> = backend
        .recent_error_logs(bundle_id, full_window_secs)
        .unwrap_or_default()
        .into_iter()
        .filter(|line| !pre_run_logs.contains(line) && !already_reported_logs.contains(line))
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
            suggestion: "Inspect simulator logs with `xcloom logs --bundle-id <id> --level error`."
                .to_string(),
        });
    }

    // Optional multi-trait variant rechecks strictly bounded by `deadline`.
    let mut variant_checks_run = 0usize;
    let variant_nodes_capped_at = (!opts.check_variants.is_empty()
        && nodes.len() > UX_MAX_VARIANT_NODES)
        .then_some(UX_MAX_VARIANT_NODES);
    if !opts.check_variants.is_empty() && !is_cancelled(&cancel) {
        for node in nodes.iter_mut().take(UX_MAX_VARIANT_NODES) {
            if is_cancelled(&cancel) {
                stop_reason = "cancelled".to_string();
                break;
            }
            if t0.elapsed() >= deadline {
                break;
            }
            let target_node = node.clone();
            if let Err(restore_err) = restore_to_node(
                backend,
                &target_node,
                root_cow_snap.as_deref(),
                &mut cow_stats,
                &mut extra_findings,
                &mut current_fp,
                &mut current_tree,
                &mut current_png,
                &mut state_dirty_since_restore,
            ) {
                let msg = format!(
                    "failed to restore node {} before variant checks: {restore_err:#}",
                    target_node.id
                );
                variant_failures += 1;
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
                for &variant in &opts.check_variants {
                    node.variant_checks.push(UxVariantCheck {
                        variant: variant.as_str().to_string(),
                        skipped: false,
                        skip_reason: None,
                        error: Some(msg.clone()),
                        screenshot_rel: None,
                        element_count: 0,
                        findings: Vec::new(),
                    });
                }
                extra_findings.push(finding);
                continue;
            }
            for &variant in &opts.check_variants {
                if is_cancelled(&cancel) {
                    stop_reason = "cancelled".to_string();
                    break;
                }
                if t0.elapsed() >= deadline {
                    break;
                }
                if variant == UxVariantKind::DuoUnfolded && !backend.is_iphone_duo() {
                    node.variant_checks.push(UxVariantCheck {
                        variant: variant.as_str().to_string(),
                        skipped: true,
                        skip_reason: Some(
                            "simulator is not an iPhone Duo; duo-unfolded skipped".to_string(),
                        ),
                        error: None,
                        screenshot_rel: None,
                        element_count: 0,
                        findings: Vec::new(),
                    });
                    continue;
                }
                let variant_display = match backend.apply_variant(variant) {
                    Ok(d) => d,
                    Err(err) => {
                        let msg = format!(
                            "failed to apply variant {} on {}: {err:#}",
                            variant.as_str(),
                            target_node.id
                        );
                        variant_failures += 1;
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
                            suggestion:
                                "Check simulator UI/posture control support for this variant."
                                    .to_string(),
                        };
                        node.variant_checks.push(UxVariantCheck {
                            variant: variant.as_str().to_string(),
                            skipped: false,
                            skip_reason: None,
                            error: Some(msg),
                            screenshot_rel: None,
                            element_count: 0,
                            findings: vec![finding],
                        });
                        continue;
                    }
                };
                let eff_disp = variant_display.or(normalized_display);
                let v_tree = backend.capture_tree_with_occlusion(eff_disp);
                let v_png = backend.capture_screenshot(eff_disp);
                let v_fg = backend.foreground_app_status(bundle_id);
                if let Err(rb_err) = backend.restore_baseline_ui() {
                    extra_findings.push(UxFinding {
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
                        suggestion: "Inspect simulator appearance/content-size settings."
                            .to_string(),
                    });
                }

                match (v_tree, v_png) {
                    (Ok((tree, v_occ)), Ok(png)) => {
                        let escaped_variant =
                            matches!(
                                v_fg,
                                UxForegroundStatus::NotRunning
                                    | UxForegroundStatus::RunningOther(_)
                            ) || app_switched_to_other(root_app_name.as_deref(), &tree).is_some()
                                || is_springboard_ax_root(&tree);
                        if escaped_variant {
                            let err_msg = format!(
                                "target app '{}' crashed or left foreground during {} variant check (fg={:?})",
                                bundle_id,
                                variant.as_str(),
                                v_fg
                            );
                            variant_failures += 1;
                            current_fp = "__needs_restore__".to_string();
                            state_dirty_since_restore = true;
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
                            node.variant_checks.push(UxVariantCheck {
                                variant: variant.as_str().to_string(),
                                skipped: false,
                                skip_reason: None,
                                error: Some(err_msg),
                                screenshot_rel: None,
                                element_count: tree.element_count,
                                findings: vec![finding],
                            });
                            break;
                        }
                        let v_rel = format!("nodes/{}-{}.png", target_node.id, variant.as_str());
                        let _ = write_bytes_atomic(&opts.out_dir.join(&v_rel), &png);
                        let v_findings = audit_ux_tree_with_occlusion(
                            &tree,
                            v_occ.as_ref(),
                            Some(&target_node.id),
                            eff_disp,
                            Some(variant.as_str()),
                        );
                        variant_checks_run += 1;
                        node.variant_checks.push(UxVariantCheck {
                            variant: variant.as_str().to_string(),
                            skipped: false,
                            skip_reason: None,
                            error: None,
                            screenshot_rel: Some(v_rel),
                            element_count: tree.element_count,
                            findings: v_findings,
                        });
                    }
                    (tree_res, png_res) => {
                        let err_msg = match (tree_res, png_res) {
                            (Err(e), _) => format!("tree capture failed: {e:#}"),
                            (_, Err(e)) => format!("screenshot capture failed: {e:#}"),
                            _ => "variant capture failed".to_string(),
                        };
                        variant_failures += 1;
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
                            suggestion:
                                "Check whether the app froze or crashed when switching traits."
                                    .to_string(),
                        };
                        node.variant_checks.push(UxVariantCheck {
                            variant: variant.as_str().to_string(),
                            skipped: false,
                            skip_reason: None,
                            error: Some(err_msg),
                            screenshot_rel: None,
                            element_count: 0,
                            findings: vec![finding],
                        });
                    }
                }
            }
        }
        let _ = backend.restore_baseline_ui();
    }

    // Aggregate all findings & summary counters honestly.
    let mut all_findings = run_wide_oslog_findings;
    all_findings.extend(extra_findings);
    let mut skipped_destructive = 0usize;
    for node in &nodes {
        all_findings.extend(node.findings.iter().cloned());
        for vc in &node.variant_checks {
            all_findings.extend(vc.findings.iter().cloned());
        }
        skipped_destructive += node
            .skipped_actions
            .iter()
            .filter(|s| {
                s.reason.starts_with("destructive_guard:") || s.reason.starts_with("custom_deny:")
            })
            .count();
    }
    for edge in &edges {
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

    let failed_edges = edges
        .iter()
        .filter(|e| {
            matches!(
                e.status.as_str(),
                "restore_failed" | "replay_diverged" | "tap_failed" | "capture_failed"
            )
        })
        .count();
    let successful_edges = edges.len().saturating_sub(failed_edges);

    let summary = UxExploreSummary {
        nodes_discovered: nodes.len(),
        edges_explored: successful_edges,
        failed_edges,
        restore_failures,
        replay_divergences,
        capture_failures,
        variant_failures,
        loop_edges: edges.iter().filter(|e| e.is_loop_edge).count(),
        dead_taps: edges.iter().filter(|e| e.dead_tap).count(),
        crashes: edges.iter().map(|e| e.crashes.len()).sum(),
        oslog_error_edges: edges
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
    } else if stop_reason == "cancelled" || summary.edges_explored == 0 {
        "unverified".to_string()
    } else {
        "pass".to_string()
    };
    let passed = verdict == "pass";

    let graph_path = opts.out_dir.join("ux-graph.json");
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
        udid: backend.udid().to_string(),
        device_name: backend.device_name().to_string(),
        bundle_id: bundle_id.to_string(),
        app_path: opts.app.clone(),
        out_dir: opts.out_dir.clone(),
        graph_path: graph_path.clone(),
        leased_by_explore,
        released_and_shut_down: false,
        slim_source: None,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        budget: UxBudgetStatus {
            strategy: opts.strategy.as_str().to_string(),
            max_depth: opts.max_depth,
            max_nodes,
            max_edges,
            max_seconds: opts.max_seconds,
            stop_reason,
        },
        cow_stats,
        shared_not_isolated,
        feel_probe: UxFeelProbeStatus {
            status: "unavailable".to_string(),
            reason: "feel probe dylib not attached in standard explore mode".to_string(),
        },
        variant_nodes_capped_at,
        summary,
        nodes,
        edges,
        findings: all_findings,
    };

    write_bytes_atomic(&graph_path, &serde_json::to_vec_pretty(&graph)?)?;
    Ok(graph)
}

#[cfg(test)]
#[path = "../ux_explore_tests.rs"]
mod tests;
