//! Session lifecycle operations: `start`, `checkpoint`, `backtrack`, `status`, and `stop`.

use super::super::audit::{
    audit_ux_tree_with_occlusion, ax_application_name,
    compute_interactive_signature_set_with_occlusion, compute_state_fingerprint_with_occlusion,
    states_match_for_restore_with_occlusion, UxBudgetStatus, UxCowStats, UxExploreGraph,
    UxExploreSummary, UxFeelProbeStatus, UxFinding, UxForegroundStatus, UxSharedStateIsolation,
    UxStateNode,
};
use super::super::report::{prepare_confined_out_dir, write_bytes_atomic_nofollow};
use super::super::UxExploreBackend;
use super::storage::{
    cleanup_relocated_session_snapshot_store, ensure_confined_subdir, generate_session_id,
    load_session_graph, load_session_record, now_unix_secs, persist_session_and_graph,
    recompute_graph_summary, resolve_existing_session_dir, resolve_session_snapshot_store,
    summarize_tree_with_occlusion, validate_optional_input_path,
    validate_session_dir_ready_for_start, validate_ux_checkpoint_name, SessionFileLock,
};
use super::types::{
    UxSessionBacktrackEvent, UxSessionBacktrackResult, UxSessionCheckpointMeta,
    UxSessionCheckpointResult, UxSessionRecord, UxSessionStartOptions, UxSessionState,
    UxSessionStatusResult, UxSessionStopResult, GRAPH_FILE, UX_SESSION_ROOT_SNAPSHOT,
    UX_SESSION_SCHEMA_VERSION,
};
use crate::capture::{is_app_ui_ready_tree, is_near_uniform_frame, is_springboard_ax_root};
use crate::lease::SimLease;
use crate::runtime_launch::launch_env::validate_bundle_id;
use crate::runtime_launch::AppGroupsInspection;
use crate::udid::validate_strict_sim_udid;
use anyhow::{bail, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Start a stateful interactive CoW UX session against any [`UxExploreBackend`].
pub fn ux_session_start<B: UxExploreBackend>(
    opts: &UxSessionStartOptions,
    bundle_id: &str,
    backend: &mut B,
    owned_lease: bool,
) -> Result<UxSessionState> {
    ux_session_start_with_owned_lease(opts, bundle_id, backend, owned_lease, None)
}

pub(crate) fn ux_session_start_with_owned_lease<B: UxExploreBackend>(
    opts: &UxSessionStartOptions,
    bundle_id: &str,
    backend: &mut B,
    owned_lease: bool,
    owned: Option<SimLease>,
) -> Result<UxSessionState> {
    let canon_session_dir = prepare_confined_out_dir(&opts.session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _snaps_dir = ensure_confined_subdir(&canon_session_dir, "snapshots")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_start_locked(
        opts,
        bundle_id,
        backend,
        owned_lease,
        owned,
        &canon_session_dir,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn ux_session_start_locked<B: UxExploreBackend>(
    opts: &UxSessionStartOptions,
    bundle_id: &str,
    backend: &mut B,
    owned_lease: bool,
    owned: Option<SimLease>,
    canon_session_dir: &Path,
    snapshot_store_dir: Option<PathBuf>,
    cow_fallback_note: Option<String>,
) -> Result<UxSessionState> {
    let _ = validate_bundle_id(bundle_id)?;
    let _ = validate_strict_sim_udid(backend.udid())?;
    let normalized_display = opts.display;
    validate_optional_input_path(opts.app.as_deref(), "app")?;
    validate_optional_input_path(opts.dsym.as_deref(), "dsym")?;
    validate_session_dir_ready_for_start(canon_session_dir)?;

    let t0 = Instant::now();
    let started_at = now_unix_secs();
    let session_id = generate_session_id(backend.udid());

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

    let seen_error_logs: Vec<String> = backend
        .recent_error_logs(bundle_id, 15)
        .unwrap_or_default()
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let known_crash_paths: Vec<PathBuf> = backend
        .recent_crashes(bundle_id, opts.dsym.as_deref())
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.ips_path)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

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
            "target app '{}' did not stay in the foreground with a ready UI tree after launch (foreground status: {:?}, springboard={}); refusing to start session on SpringBoard or an unready screen",
            bundle_id,
            root_fg,
            is_springboard_ax_root(&root_tree)
        );
    }
    if backend.requires_non_blank_screenshots() && is_near_uniform_frame(&root_png) {
        bail!(
            "target app '{}' root screenshot after launch is blank/uniform; refusing to start session on a blank frame",
            bundle_id
        );
    }

    let root_app_name = ax_application_name(&root_tree);
    let tree_summary = summarize_tree_with_occlusion(&root_tree, root_occ.as_ref());
    let mut root_findings = audit_ux_tree_with_occlusion(
        &root_tree,
        root_occ.as_ref(),
        Some("n0"),
        normalized_display,
        None,
    );

    let root_shot_rel = "assets/n0.png".to_string();
    let root_shot_abs = canon_session_dir.join(&root_shot_rel);
    write_bytes_atomic_nofollow(&root_shot_abs, &root_png)?;

    let mut cow_stats = UxCowStats {
        enabled: true,
        ..Default::default()
    };
    if let Some(note) = cow_fallback_note {
        cow_stats.warnings.push(note);
    }
    let mut checkpoints: Vec<UxSessionCheckpointMeta> = Vec::new();
    let mut root_snap_opt: Option<String> = None;

    match backend.save_cow_snapshot_info(UX_SESSION_ROOT_SNAPSHOT, bundle_id) {
        Ok(receipt) => {
            // Relaunch app immediately because saving a CoW snapshot stops the app to flush cfprefsd.
            backend.launch_app(bundle_id, &opts.launch_args)?;
            cow_stats.snapshots_saved += 1;
            cow_stats.clonefile_used |= receipt.clonefile_used;
            checkpoints.push(UxSessionCheckpointMeta {
                name: UX_SESSION_ROOT_SNAPSHOT.to_string(),
                node_id: "n0".to_string(),
                created_at_unix: started_at,
                clonefile_used: receipt.clonefile_used,
                files_copied: receipt.files_copied,
                container_bytes: receipt.container_bytes,
                step_index: 0,
            });
            root_snap_opt = Some(UX_SESSION_ROOT_SNAPSHOT.to_string());
        }
        Err(err) => {
            // Relaunch app best-effort even when root snapshot save failed.
            if let Err(launch_err) = backend.launch_app(bundle_id, &opts.launch_args) {
                cow_stats.warnings.push(format!(
                    "relaunch after failed root snapshot also failed: {launch_err:#}"
                ));
            }
            cow_stats.snapshot_failures += 1;
            let msg = format!(
                "failed to save baseline CoW snapshot '{}': {err:#}",
                UX_SESSION_ROOT_SNAPSHOT
            );
            cow_stats.warnings.push(msg.clone());
            // Attach to n0 so recompute_graph_summary preserves this finding across subsequent steps/stop.
            root_findings.push(UxFinding {
                code: "COW_SNAPSHOT_FAILED".to_string(),
                severity: "warning".to_string(),
                node_id: Some("n0".to_string()),
                edge_id: None,
                variant: None,
                element_ref: None,
                element_label: None,
                bounds: None,
                message: msg,
                suggestion: "Check simulator app data container permissions before checkpointing or backtracking.".to_string(),
            });
        }
    }

    let root_node = UxStateNode {
        id: "n0".to_string(),
        fingerprint: tree_summary.fingerprint.clone(),
        title: tree_summary.title.clone(),
        depth: 0,
        viewport_width: root_tree.viewport_width,
        viewport_height: root_tree.viewport_height,
        element_count: root_tree.element_count,
        interactive_count: tree_summary.interactive_count,
        screenshot_rel: root_shot_rel.clone(),
        cow_snapshot: root_snap_opt.clone(),
        path_from_root: Vec::new(),
        has_non_tap_ancestry: false,
        skipped_actions: Vec::new(),
        findings: root_findings,
        variant_checks: Vec::new(),
        interactive_signatures: compute_interactive_signature_set_with_occlusion(
            &root_tree,
            root_occ.as_ref(),
        ),
    };

    let graph_path = canon_session_dir.join(GRAPH_FILE);
    let mut graph = UxExploreGraph {
        schema_version: 1,
        ok: true,
        passed: false,
        verdict: "unverified".to_string(),
        generated_at_unix: started_at,
        udid: backend.udid().to_string(),
        device_name: backend.device_name().to_string(),
        bundle_id: bundle_id.to_string(),
        app_path: opts.app.clone(),
        out_dir: canon_session_dir.to_path_buf(),
        graph_path: graph_path.clone(),
        leased_by_explore: owned_lease,
        released_and_shut_down: false,
        slim_source: None,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        budget: UxBudgetStatus {
            strategy: "interactive_session".to_string(),
            max_depth: 0,
            max_nodes: 0,
            max_edges: 0,
            max_seconds: 0,
            stop_reason: "session_active".to_string(),
        },
        cow_stats: cow_stats.clone(),
        shared_not_isolated,
        feel_probe: UxFeelProbeStatus {
            status: "unavailable".to_string(),
            reason: "feel probe dylib not attached in interactive session mode".to_string(),
        },
        variant_nodes_capped_at: None,
        summary: UxExploreSummary::default(),
        nodes: vec![root_node],
        edges: Vec::new(),
        findings: Vec::new(),
    };
    recompute_graph_summary(&mut graph);

    let (lease_owner_pid, lease_owner_start_time, lease_acquired_at, lease_token) = match owned {
        Some(l) => (
            Some(l.owner_pid),
            l.owner_start_time,
            Some(l.acquired_at_epoch_secs),
            Some(l.token).filter(|t| !t.is_empty()),
        ),
        None => (None, None, None, None),
    };

    let available_snapshots: Vec<String> = checkpoints.iter().map(|c| c.name.clone()).collect();
    let record = UxSessionRecord {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        session_id: session_id.clone(),
        session_dir: canon_session_dir.to_path_buf(),
        active: true,
        started_at_unix: started_at,
        updated_at_unix: started_at,
        stopped_at_unix: None,
        udid: backend.udid().to_string(),
        device_name: backend.device_name().to_string(),
        bundle_id: bundle_id.to_string(),
        app_path: opts.app.clone(),
        display: normalized_display,
        launch_args: opts.launch_args.clone(),
        dsym: opts.dsym.clone(),
        settle_ms: opts.settle_ms,
        owned_lease,
        lease_owner_pid,
        lease_owner_start_time,
        lease_acquired_at,
        lease_token,
        lease_ttl_secs: opts.ttl_secs.max(120),
        released_and_shut_down: false,
        current_node_id: "n0".to_string(),
        current_snapshot: root_snap_opt.clone(),
        current_screenshot_rel: root_shot_rel,
        step_count: 0,
        root_app_name,
        known_crash_paths,
        seen_error_logs,
        checkpoints,
        backtrack_events: Vec::new(),
        last_tree: Some(root_tree),
        last_occlusion: root_occ,
        snapshot_store_dir,
    };

    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    Ok(UxSessionState {
        slim_source: None,
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id,
        session_dir: canon_session_dir.to_path_buf(),
        active: true,
        udid: record.udid,
        device_name: record.device_name,
        bundle_id: record.bundle_id,
        owned_lease,
        lease_owner_pid,
        current_node_id: record.current_node_id,
        current_snapshot: root_snap_opt,
        available_snapshots,
        step_count: 0,
        findings: graph.findings,
        screenshot_path: root_shot_abs,
        graph_path,
        tree_summary,
        cow_stats,
    })
}

/// Capture a named APFS CoW container + `cfprefsd` checkpoint inside the session's snapshot store.
pub fn ux_session_checkpoint<B: UxExploreBackend>(
    session_dir: &Path,
    name: &str,
    backend: &mut B,
) -> Result<UxSessionCheckpointResult> {
    validate_ux_checkpoint_name(name)?;
    if name == UX_SESSION_ROOT_SNAPSHOT {
        bail!(
            "checkpoint name '{}' is reserved for the baseline session snapshot and cannot be overwritten",
            UX_SESSION_ROOT_SNAPSHOT
        );
    }
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    let record = load_session_record(&canon_session_dir)?;
    let snaps_dir = resolve_session_snapshot_store(&canon_session_dir, &record)?;
    ux_session_checkpoint_locked(&canon_session_dir, &snaps_dir, name, backend)
}

pub(super) fn ux_session_checkpoint_locked<B: UxExploreBackend>(
    canon_session_dir: &Path,
    snaps_dir: &Path,
    name: &str,
    backend: &mut B,
) -> Result<UxSessionCheckpointResult> {
    let mut record = load_session_record(canon_session_dir)?;
    if !record.active {
        bail!(
            "UX session '{}' is already stopped; cannot create checkpoint '{}'",
            record.session_id,
            name
        );
    }
    let mut graph = load_session_graph(canon_session_dir)?;

    let pre_checkpoint_node_id = record.current_node_id.clone();
    let pre_checkpoint_fp = graph
        .nodes
        .iter()
        .find(|n| n.id == pre_checkpoint_node_id)
        .map(|n| n.fingerprint.clone());

    let save_res = backend.save_cow_snapshot_info(name, &record.bundle_id);
    // ALWAYS relaunch the app even if snapshot save failed, because saving a CoW snapshot stops
    // the app to flush cfprefsd.
    let launch_res = backend.launch_app(&record.bundle_id, &record.launch_args);
    let receipt = save_res?;
    launch_res?;

    // Re-capture post-relaunch tree & screenshot so `last_tree` and `current_node_id` stay
    // truthful if cold relaunch reset transient navigation state (e.g., back to n0).
    let disp = record.display;
    let (post_tree, post_occ) = backend.capture_tree_with_occlusion(disp)?;
    let post_png = backend.capture_screenshot(disp)?;
    let post_shot_rel = format!("assets/checkpoint_{name}.png");
    write_bytes_atomic_nofollow(&canon_session_dir.join(&post_shot_rel), &post_png)?;
    let (post_fp, _) = compute_state_fingerprint_with_occlusion(&post_tree, post_occ.as_ref());

    let mut reset_to_node: Option<String> = None;
    let mut warning: Option<String> = None;
    if pre_checkpoint_fp.as_deref() != Some(post_fp.as_str()) {
        if let Some(matched) = graph.nodes.iter().find(|n| n.fingerprint == post_fp) {
            let matched_id = matched.id.clone();
            if matched_id != pre_checkpoint_node_id {
                warning = Some(format!(
                    "relaunch after saving checkpoint '{}' reset UI from {} to {}",
                    name, pre_checkpoint_node_id, matched_id
                ));
                reset_to_node = Some(matched_id.clone());
                record.current_node_id = matched_id;
            }
        } else {
            warning = Some(format!(
                "relaunch after saving checkpoint '{}' landed on a different screen fingerprint ({})",
                name, post_fp
            ));
        }
    }

    let now = now_unix_secs();
    let meta = UxSessionCheckpointMeta {
        name: name.to_string(),
        node_id: pre_checkpoint_node_id.clone(),
        created_at_unix: now,
        clonefile_used: receipt.clonefile_used,
        files_copied: receipt.files_copied,
        container_bytes: receipt.container_bytes,
        step_index: record.step_count,
    };

    record.checkpoints.retain(|c| c.name != name);
    record.checkpoints.push(meta.clone());
    record.current_snapshot = Some(name.to_string());
    record.current_screenshot_rel = post_shot_rel;
    record.last_tree = Some(post_tree);
    record.last_occlusion = post_occ;
    record.updated_at_unix = now;

    graph.cow_stats.snapshots_saved += 1;
    graph.cow_stats.clonefile_used |= receipt.clonefile_used;
    if let Some(node) = graph
        .nodes
        .iter_mut()
        .find(|n| n.id == pre_checkpoint_node_id)
    {
        node.cow_snapshot = Some(name.to_string());
    }
    graph.generated_at_unix = now;

    persist_session_and_graph(canon_session_dir, &record, &graph)?;
    let available_snapshots = record.checkpoints.iter().map(|c| c.name.clone()).collect();

    Ok(UxSessionCheckpointResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        checkpoint: meta,
        current_node_id: record.current_node_id,
        reset_to_node,
        warning,
        available_snapshots,
        snapshot_dir: snaps_dir.join(name),
    })
}

/// Restore a named CoW checkpoint (default `"root"`), relaunch the app, verify screen capture
/// against the checkpoint's node, and update `current_node_id` truthfully.
pub fn ux_session_backtrack<B: UxExploreBackend>(
    session_dir: &Path,
    snapshot_name: Option<&str>,
    backend: &mut B,
) -> Result<UxSessionBacktrackResult> {
    let target_name = snapshot_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(UX_SESSION_ROOT_SNAPSHOT);
    validate_ux_checkpoint_name(target_name)?;

    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_session_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_backtrack_locked(&canon_session_dir, target_name, backend)
}

pub(super) fn ux_session_backtrack_locked<B: UxExploreBackend>(
    canon_session_dir: &Path,
    target_name: &str,
    backend: &mut B,
) -> Result<UxSessionBacktrackResult> {
    let mut record = load_session_record(canon_session_dir)?;
    if !record.active {
        bail!(
            "UX session '{}' is already stopped; cannot backtrack to '{}'",
            record.session_id,
            target_name
        );
    }
    let cp = record
        .checkpoints
        .iter()
        .find(|c| c.name == target_name)
        .cloned()
        .ok_or_else(|| {
            let avail: Vec<&str> = record.checkpoints.iter().map(|c| c.name.as_str()).collect();
            anyhow::anyhow!(
                "checkpoint '{}' not found in UX session '{}' (available: {})",
                target_name,
                record.session_id,
                if avail.is_empty() {
                    "none".to_string()
                } else {
                    avail.join(", ")
                }
            )
        })?;

    let mut graph = load_session_graph(canon_session_dir)?;
    let mut warnings = backend.restore_cow_snapshot(target_name, &record.bundle_id)?;
    backend.launch_app(&record.bundle_id, &record.launch_args)?;

    let disp = record.display;
    let (mut tree, mut occ) = backend.capture_tree_with_occlusion(disp)?;
    let (mut actual_fp, _) = compute_state_fingerprint_with_occlusion(&tree, occ.as_ref());

    let target_node = graph.nodes.iter().find(|n| n.id == cp.node_id).cloned();
    let mut matched_expected = target_node.as_ref().is_none_or(|tn| {
        states_match_for_restore_with_occlusion(
            &tn.fingerprint,
            &tn.interactive_signatures,
            &actual_fp,
            &tree,
            occ.as_ref(),
        )
    });

    // If cold relaunch reset transient navigation state and we have a tap-only path_from_root,
    // replay the path once to reach the checkpoint's node cleanly.
    if !matched_expected
        && let Some(ref tn) = target_node
        && !tn.path_from_root.is_empty()
        && !tn.has_non_tap_ancestry
    {
        let mut replay_ok = true;
        for step in &tn.path_from_root {
            if let Err(err) = backend.tap_element(
                &step.selector,
                (step.tap_x, step.tap_y),
                disp,
                record.settle_ms,
            ) {
                warnings.push(format!(
                    "backtrack path replay failed on '{}': {err:#}",
                    step.selector
                ));
                replay_ok = false;
                break;
            }
            graph.cow_stats.replay_steps_executed += 1;
        }
        if replay_ok {
            let (replayed_tree, replayed_occ) = backend.capture_tree_with_occlusion(disp)?;
            tree = replayed_tree;
            occ = replayed_occ;
            let (replayed_fp, _) = compute_state_fingerprint_with_occlusion(&tree, occ.as_ref());
            actual_fp = replayed_fp;
            matched_expected = states_match_for_restore_with_occlusion(
                &tn.fingerprint,
                &tn.interactive_signatures,
                &actual_fp,
                &tree,
                occ.as_ref(),
            );
        }
    }

    let png = backend.capture_screenshot(disp)?;
    let bt_idx = record.backtrack_events.len() + 1;
    let shot_rel = format!("assets/backtrack_{bt_idx}_{target_name}.png");
    let shot_abs = canon_session_dir.join(&shot_rel);
    write_bytes_atomic_nofollow(&shot_abs, &png)?;

    let diverged = !matched_expected;
    let landed_node_id = if matched_expected {
        cp.node_id.clone()
    } else if let Some(matched) = graph.nodes.iter().find(|n| n.fingerprint == actual_fp) {
        warnings.push(format!(
            "backtrack to '{}' expected node {} but relaunched onto existing node {} (fingerprint={})",
            target_name, cp.node_id, matched.id, actual_fp
        ));
        matched.id.clone()
    } else {
        warnings.push(format!(
            "backtrack to '{}' diverged: expected node {} but landed on unrecognized screen fingerprint {}",
            target_name, cp.node_id, actual_fp
        ));
        "unknown".to_string()
    };

    let tree_summary = summarize_tree_with_occlusion(&tree, occ.as_ref());
    let findings =
        audit_ux_tree_with_occlusion(&tree, occ.as_ref(), Some(&landed_node_id), disp, None);
    let from_node_id = record.current_node_id.clone();
    let now = now_unix_secs();

    record.current_node_id = landed_node_id.clone();
    record.current_snapshot = if diverged {
        None
    } else {
        Some(target_name.to_string())
    };
    record.current_screenshot_rel = shot_rel;
    record.updated_at_unix = now;
    record.last_tree = Some(tree);
    record.last_occlusion = occ;
    record.backtrack_events.push(UxSessionBacktrackEvent {
        snapshot_name: target_name.to_string(),
        from_node_id: from_node_id.clone(),
        to_node_id: landed_node_id.clone(),
        diverged,
        timestamp_unix: now,
        warnings: warnings.clone(),
    });

    graph.cow_stats.restores_performed += 1;
    for w in &warnings {
        graph.cow_stats.warnings.push(w.clone());
    }
    graph.generated_at_unix = now;

    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    Ok(UxSessionBacktrackResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: !diverged,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        snapshot_name: target_name.to_string(),
        from_node_id,
        expected_node_id: cp.node_id,
        current_node_id: landed_node_id,
        diverged,
        warnings,
        findings,
        screenshot_path: shot_abs,
        tree_summary,
        restores_performed: graph.cow_stats.restores_performed,
    })
}

/// Pure read-only inspection of `<session_dir>/session.json` and `<session_dir>/ux-graph.json`
/// protected by a non-blocking shared file lock (`std::fs::File::try_lock_shared`).
pub fn ux_session_status(session_dir: &Path) -> Result<UxSessionStatusResult> {
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _lock = SessionFileLock::acquire_shared(&canon_session_dir)?;
    let record = load_session_record(&canon_session_dir)?;
    let graph = load_session_graph(&canon_session_dir)?;
    let available_snapshots = record.checkpoints.iter().map(|c| c.name.clone()).collect();
    Ok(UxSessionStatusResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir,
        active: record.active,
        udid: record.udid,
        device_name: record.device_name,
        bundle_id: record.bundle_id,
        owned_lease: record.owned_lease,
        lease_owner_pid: record.lease_owner_pid,
        released_and_shut_down: record.released_and_shut_down,
        current_node_id: record.current_node_id,
        current_snapshot: record.current_snapshot,
        step_count: record.step_count,
        nodes_count: graph.nodes.len(),
        edges_count: graph.edges.len(),
        findings_count: graph.findings.len(),
        error_findings: graph.summary.error_findings,
        warning_findings: graph.summary.warning_findings,
        checkpoints: record.checkpoints,
        available_snapshots,
        backtrack_count: record.backtrack_events.len(),
        verdict: graph.verdict,
        graph_path: graph.graph_path,
    })
}

/// Stop an interactive UX session, optionally restoring the baseline `"root"` CoW snapshot,
/// terminating the app best-effort, and persisting the final Pass-3-compatible `ux-graph.json`.
pub fn ux_session_stop<B: UxExploreBackend>(
    session_dir: &Path,
    backend: &mut B,
    restore_root: bool,
) -> Result<UxSessionStopResult> {
    ux_session_stop_with_lease_releaser(session_dir, Some(backend), restore_root, |_| (false, None))
}

/// Internal testable stop helper holding ONE exclusive `SessionFileLock` across load -> optional
/// restore/terminate -> guaranteed owned-lease release -> atomic persistence.
pub(crate) fn ux_session_stop_with_lease_releaser<B, F>(
    session_dir: &Path,
    backend: Option<&mut B>,
    restore_root: bool,
    mut release_owned_lease: F,
) -> Result<UxSessionStopResult>
where
    B: UxExploreBackend,
    F: FnMut(&UxSessionRecord) -> (bool, Option<String>),
{
    let canon_session_dir = resolve_existing_session_dir(session_dir)?;
    let _lock = SessionFileLock::acquire(&canon_session_dir)?;
    ux_session_stop_locked(
        &canon_session_dir,
        backend,
        restore_root,
        &mut release_owned_lease,
    )
}

pub(super) fn ux_session_stop_locked<B, F>(
    canon_session_dir: &Path,
    backend: Option<&mut B>,
    restore_root: bool,
    release_owned_lease: &mut F,
) -> Result<UxSessionStopResult>
where
    B: UxExploreBackend,
    F: FnMut(&UxSessionRecord) -> (bool, Option<String>),
{
    let mut record = load_session_record(canon_session_dir)?;
    let mut graph = load_session_graph(canon_session_dir)?;

    let mut restored_root = false;
    let mut restore_warnings: Vec<String> = Vec::new();

    if record.active {
        if let Some(b) = backend {
            if restore_root
                && record
                    .checkpoints
                    .iter()
                    .any(|c| c.name == UX_SESSION_ROOT_SNAPSHOT)
            {
                match b.restore_cow_snapshot(UX_SESSION_ROOT_SNAPSHOT, &record.bundle_id) {
                    Ok(warns) => {
                        restored_root = true;
                        graph.cow_stats.restores_performed += 1;
                        for w in warns {
                            graph.cow_stats.warnings.push(w.clone());
                            restore_warnings.push(w);
                        }
                        record.current_node_id = "n0".to_string();
                        record.current_snapshot = Some(UX_SESSION_ROOT_SNAPSHOT.to_string());
                    }
                    Err(err) => {
                        let msg = format!(
                            "failed to restore '{}' snapshot during stop (proceeding with teardown): {err:#}",
                            UX_SESSION_ROOT_SNAPSHOT
                        );
                        graph.cow_stats.warnings.push(msg.clone());
                        restore_warnings.push(msg);
                    }
                }
            }
            if let Err(err) = b.terminate_app(&record.bundle_id) {
                restore_warnings.push(format!("terminate_app warning: {err:#}"));
            }
        } else if restore_root {
            restore_warnings.push(
                "simulator backend unavailable during stop; skipped --restore-root and proceeded with teardown"
                    .to_string(),
            );
        }
    }

    // Always attempt identity-checked owned lease release (even if prior stop failed before
    // releasing, or if restore_root/backend failed above).
    if record.owned_lease && !record.released_and_shut_down {
        let (shut_down, warn) = release_owned_lease(&record);
        if let Some(w) = warn {
            restore_warnings.push(w);
        }
        record.released_and_shut_down = shut_down;
        graph.released_and_shut_down = shut_down;
    }

    let now = now_unix_secs();
    if record.active {
        record.active = false;
        record.stopped_at_unix = Some(now);
        graph.budget.stop_reason = "session_stopped".to_string();
    }
    record.updated_at_unix = now;

    recompute_graph_summary(&mut graph);
    persist_session_and_graph(canon_session_dir, &record, &graph)?;

    // Clean up any relocated external working CoW snapshot store once the session is stopped
    // (stopped sessions refuse further backtracks, so leaving cached container copies wastes space).
    if let Some(ref ext_snap_dir) = record.snapshot_store_dir {
        cleanup_relocated_session_snapshot_store(canon_session_dir, ext_snap_dir);
    }

    Ok(UxSessionStopResult {
        schema_version: UX_SESSION_SCHEMA_VERSION,
        ok: true,
        session_id: record.session_id,
        session_dir: canon_session_dir.to_path_buf(),
        active: false,
        restored_root,
        restore_warnings,
        released_and_shut_down: record.released_and_shut_down,
        verdict: graph.verdict,
        nodes_count: graph.nodes.len(),
        edges_count: graph.edges.len(),
        findings_count: graph.findings.len(),
        graph_path: graph.graph_path,
    })
}
