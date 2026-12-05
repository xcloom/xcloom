//! Node branching routes: fork, multi-environment fanout, iPhone Duo continuity/fold, and prompt variants.

use super::super::http_util::{
    json_error, map_anyhow_error, parse_optional_json, parse_required_json, ApiResult,
};
use super::super::state::CanvasServerState;
use crate::dag::{
    duo_posture_dimensions, normalize_duo_posture, BranchAxis, CanvasEvent, FrameNode,
    NodeEnvProfile,
};
use crate::direct_bridge::{
    detect_direct_macos_eligibility, CanvasDirectEligibility, CanvasNodeDirectBuildRequest,
};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route("/nodes/{id}/fork", post(handle_post_fork))
        .route("/nodes/{id}/fanout", post(handle_post_fanout))
        .route("/nodes/{id}/duo-pair", post(handle_post_duo_pair))
        .route("/nodes/{id}/fold-toggle", post(handle_post_fold_toggle))
        .route("/nodes/{id}/variants", post(handle_post_variants))
}

#[derive(Debug, Deserialize, Default)]
pub struct ForkNodeRequest {
    pub label: Option<String>,
    pub axis: Option<BranchAxis>,
    pub env: Option<NodeEnvProfile>,
    #[serde(default)]
    pub device_model: Option<String>,
    #[serde(default)]
    pub duo_posture: Option<String>,
    pub pos: Option<(f64, f64)>,
    pub x: Option<f64>,
    pub y: Option<f64>,
}

pub(super) fn resolve_requested_env_with_duo(
    base_env: &NodeEnvProfile,
    req_env: Option<NodeEnvProfile>,
    device_model: Option<String>,
    duo_posture: Option<String>,
) -> ApiResult<Option<NodeEnvProfile>> {
    let clean_model = device_model
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let clean_posture = duo_posture
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if req_env.is_none() && clean_model.is_none() && clean_posture.is_none() {
        return Ok(None);
    }

    let had_explicit_env = req_env.is_some();
    let mut env = req_env.unwrap_or_else(|| base_env.clone());
    if let Some(m) = clean_model {
        env.device_model = Some(m);
    }
    if let Some(p) = clean_posture {
        env.duo_posture = Some(p);
    }

    let dims_unchanged_or_default = !had_explicit_env
        || (env.width_pt, env.height_pt) == (base_env.width_pt, base_env.height_pt)
        || (env.width_pt, env.height_pt) == (393, 852);

    let has_non_duo_model = env
        .device_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|m| !xcloom_sim::is_iphone_duo_device_type(m));

    if let Some(raw_posture) = env.duo_posture.clone() {
        let trimmed = raw_posture.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            env.duo_posture = None;
        } else {
            let canonical = normalize_duo_posture(trimmed).ok_or_else(|| {
                json_error(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "unsupported iPhone Duo posture '{trimmed}' (expected folded, unfolded, unfolded_portrait, or tent)"
                    ),
                )
            })?;
            if has_non_duo_model {
                env.duo_posture = None;
            } else {
                env.device_model = Some("iphone-duo".to_string());
                env.duo_posture = Some(canonical.to_string());
                if dims_unchanged_or_default && let Some((w, h)) = duo_posture_dimensions(canonical)
                {
                    env.width_pt = w;
                    env.height_pt = h;
                }
            }
        }
    } else if !has_non_duo_model
        && env
            .device_model
            .as_deref()
            .is_some_and(xcloom_sim::is_iphone_duo_device_type)
        && dims_unchanged_or_default
        && !matches!(
            (env.width_pt, env.height_pt),
            (466, 678) | (951, 669) | (669, 951)
        )
    {
        env.device_model = Some("iphone-duo".to_string());
        env.duo_posture = Some("folded".to_string());
        env.width_pt = 466;
        env.height_pt = 678;
    }

    Ok(Some(env))
}

pub(crate) async fn handle_post_fork(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<FrameNode>)> {
    let req: ForkNodeRequest = parse_optional_json(&body)?;
    let pos_override = req.pos.or_else(|| req.x.zip(req.y));
    let axis = req.axis.unwrap_or(BranchAxis::Variant);
    let node = {
        let mut ws = state.workspace.lock().await;
        let base_env = ws.get_node(&id).map(|n| n.env.clone()).unwrap_or_default();
        let resolved_env =
            resolve_requested_env_with_duo(&base_env, req.env, req.device_model, req.duo_posture)?;
        ws.fork_node(&id, req.label.as_deref(), axis, resolved_env, pos_override)
            .map_err(map_anyhow_error)?
    };
    state.emit(CanvasEvent::NodeAdded { node: node.clone() });
    Ok((StatusCode::CREATED, Json(node)))
}

#[derive(Debug, Default, Deserialize)]
pub struct FanoutNodeRequest {
    #[serde(default)]
    pub include_pseudo_2x: bool,
    #[serde(default)]
    pub include_duo: bool,
}

pub(crate) async fn handle_post_fanout(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Vec<FrameNode>>)> {
    let req: FanoutNodeRequest = parse_optional_json(&body)?;
    let nodes = {
        let mut ws = state.workspace.lock().await;
        ws.fanout_node_with_options(&id, req.include_pseudo_2x, req.include_duo)
            .map_err(map_anyhow_error)?
    };
    for node in &nodes {
        state.emit(CanvasEvent::NodeAdded { node: node.clone() });
    }
    Ok((StatusCode::CREATED, Json(nodes)))
}

pub(crate) async fn handle_post_duo_pair(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (spawned, graph) = {
        let mut ws = state.workspace.lock().await;
        let spawned = ws
            .spawn_duo_continuity_pair(&id)
            .map_err(map_anyhow_error)?;
        (spawned, ws.graph().clone())
    };
    for node in &spawned {
        state.emit(CanvasEvent::NodeAdded { node: node.clone() });
    }
    state.emit(CanvasEvent::GraphReset {
        graph: graph.clone(),
    });
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "nodes": spawned,
            "spawned": spawned,
            "graph": graph,
        })),
    ))
}

#[derive(Debug, Default, Deserialize)]
pub struct FoldToggleRequest {
    pub posture: Option<String>,
}

pub(crate) async fn handle_post_fold_toggle(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: FoldToggleRequest = parse_optional_json(&body)?;
    let updated = {
        let mut ws = state.workspace.lock().await;
        if let Some(explicit_posture) = req.posture.filter(|s| !s.trim().is_empty()) {
            let cur_env = ws.get_node(&id).map(|n| n.env.clone()).ok_or_else(|| {
                json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found"))
            })?;
            let next_env = match normalize_duo_posture(&explicit_posture) {
                Some("folded") => cur_env.iphone_duo_folded_preset(),
                Some("unfolded") => cur_env.iphone_duo_unfolded_preset(),
                Some("unfolded_portrait") => cur_env.iphone_duo_unfolded_portrait_preset(),
                Some("tent") => cur_env.iphone_duo_tent_preset(),
                _ => {
                    return Err(json_error(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "unsupported iPhone Duo posture '{}'",
                            explicit_posture.trim()
                        ),
                    ));
                }
            };
            ws.update_node(&id, None, None, Some(next_env), None)
                .map_err(map_anyhow_error)?
        } else {
            ws.toggle_node_duo_fold(&id).map_err(map_anyhow_error)?
        }
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated.clone(),
    });
    Ok(Json(json!({
        "ok": true,
        "node": updated,
    })))
}

fn default_variant_count() -> usize {
    3
}

#[derive(Debug, Deserialize)]
pub struct SpawnVariantsRequest {
    pub prompt: String,
    #[serde(default = "default_variant_count")]
    pub count: usize,
    /// When `true` and the repository is eligible for `xcloom-linux::direct_macos`, automatically
    /// build each edited variant worktree via the shared cross-worktree Direct CAS.
    #[serde(default)]
    pub auto_build: bool,
}

pub(crate) async fn handle_post_variants(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let req: SpawnVariantsRequest = parse_required_json(&body)?;
    let auto_build = req.auto_build;
    let trusted_cmd = state.default_agent_cmd.as_deref().map(String::as_str);
    // Only the fork step holds the workspace lock; agents run afterwards in the background.
    let (nodes, runs) = {
        let mut ws = state.workspace.lock().await;
        ws.prepare_prompt_variants(&id, &req.prompt, req.count, trusted_cmd)
            .map_err(map_anyhow_error)?
    };
    for node in &nodes {
        state.emit(CanvasEvent::NodeAdded { node: node.clone() });
    }
    let agent_configured = trusted_cmd.is_some();
    if !runs.is_empty() {
        let bg_state = state.clone();
        tokio::spawn(async move {
            for run in &runs {
                let updated = {
                    let mut ws = bg_state.workspace.lock().await;
                    ws.mark_variant_running(&run.node_id)
                };
                if let Ok(node) = updated {
                    bg_state.emit(CanvasEvent::NodeUpdated { node });
                }
            }
            let mut handles = Vec::with_capacity(runs.len());
            for run in runs {
                handles.push(tokio::task::spawn_blocking(move || run.run()));
            }
            for handle in handles {
                let Ok(outcome) = handle.await else {
                    continue;
                };
                let variant_node_id = outcome.node_id.clone();
                let should_direct_build = auto_build && outcome.exit_ok && outcome.changed;
                let updated = {
                    let mut ws = bg_state.workspace.lock().await;
                    ws.finish_prompt_variant(&outcome)
                };
                if let Ok(node) = updated {
                    bg_state.emit(CanvasEvent::NodeUpdated { node });
                }
                if should_direct_build {
                    let prepared_build = {
                        let ws = bg_state.workspace.lock().await;
                        let req_build = CanvasNodeDirectBuildRequest::default();
                        ws.prepare_direct_build(&variant_node_id, &req_build)
                            .ok()
                            .filter(|prep| {
                                matches!(
                                    detect_direct_macos_eligibility(
                                        &prep.worktree_dir,
                                        &prep.direct_work_dir,
                                        ws.repo_root(),
                                        prep.scheme.as_deref(),
                                        Some(prep.platform),
                                    ),
                                    CanvasDirectEligibility::Eligible { .. }
                                )
                            })
                    };
                    if let Some(prep) = prepared_build
                        && let Ok(Ok(build_outcome)) =
                            tokio::task::spawn_blocking(move || prep.execute()).await
                    {
                        let built_node = {
                            let mut ws = bg_state.workspace.lock().await;
                            ws.finish_direct_build(&variant_node_id, &build_outcome)
                        };
                        if let Ok(node) = built_node {
                            bg_state.emit(CanvasEvent::NodeUpdated { node });
                        }
                    }
                }
            }
        });
    }
    let hint = (!agent_configured).then_some(
        "No agent command is configured, so nothing will edit these variants: each node only stores the prompt (status `needs_agent`). Restart `xcloom canvas serve` with XCLOOM_CANVAS_AGENT_CMD='<your agent> {worktree} {prompt}' or run your agent in each node's worktree manually.",
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "nodes": nodes,
            "agent_configured": agent_configured,
            "hint": hint,
        })),
    ))
}
