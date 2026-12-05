//! Pin comments, seed containers, node metadata patching/deletion, version history, promotion, and PR bundles.

use super::super::http_util::{
    bytes_response, is_regular_non_symlink, json_error, map_anyhow_error, parse_optional_json,
    parse_required_json, ApiResult,
};
use super::super::state::CanvasServerState;
use super::branching::resolve_requested_env_with_duo;
use crate::dag::{
    validate_node_id, CanvasEvent, FrameNode, NodeEnvProfile, NodePinComment, NodeTelemetryHud,
    NodeVersionEntry, PrEvidenceBundle, PromoteResult,
};
use crate::motion_video::validate_explicit_simulator_udid;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route(
            "/nodes/{id}/comments",
            get(handle_get_comments).post(handle_post_comment),
        )
        .route("/nodes/{id}/comments/{cid}", patch(handle_patch_comment))
        .route("/nodes/{id}/seed", post(handle_post_save_seed))
        .route("/nodes/{id}/apply-seed", post(handle_post_apply_seed))
        .route(
            "/nodes/{id}",
            patch(handle_patch_node).delete(handle_delete_node),
        )
        .route("/nodes/{id}/versions", get(handle_get_versions))
        .route(
            "/nodes/{id}/versions/{ver}/frame.png",
            get(handle_get_version_frame_png),
        )
        .route(
            "/nodes/{id}/versions/{ver}/restore",
            post(handle_post_restore_version),
        )
        .route("/nodes/{id}/promote", post(handle_post_promote))
        .route("/nodes/{id}/pr-bundle", post(handle_post_pr_bundle))
}

pub(crate) async fn handle_get_comments(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let comments: Vec<NodePinComment> = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .map(|n| n.pin_comments.clone())
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };
    Ok(Json(json!({
        "node_id": id,
        "comments": comments,
    })))
}

#[derive(Debug, Deserialize)]
pub struct AddPinCommentRequest {
    pub x_norm: f64,
    pub y_norm: f64,
    pub element_id: Option<String>,
    pub author: Option<String>,
    pub text: String,
}

pub(crate) async fn handle_post_comment(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let req: AddPinCommentRequest = parse_required_json(&body)?;
    let (comment, updated_node) = {
        let mut ws = state.workspace.lock().await;
        let pin = ws
            .add_pin_comment(
                &id,
                req.x_norm,
                req.y_norm,
                req.element_id,
                req.author.as_deref(),
                &req.text,
            )
            .map_err(map_anyhow_error)?;
        let node = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (pin, node)
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "comment": comment,
            "node": updated_node,
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ResolvePinCommentRequest {
    pub resolved: bool,
}

pub(crate) async fn handle_patch_comment(
    State(state): State<CanvasServerState>,
    AxumPath((id, cid)): AxumPath<(String, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: ResolvePinCommentRequest = parse_required_json(&body)?;
    let (comment, updated_node) = {
        let mut ws = state.workspace.lock().await;
        let pin = ws
            .set_pin_comment_resolved(&id, &cid, req.resolved)
            .map_err(map_anyhow_error)?;
        let node = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (pin, node)
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });
    Ok(Json(json!({
        "ok": true,
        "comment": comment,
        "node": updated_node,
    })))
}

pub(crate) async fn handle_post_save_seed(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let seed_dir = {
        let ws = state.workspace.lock().await;
        ws.save_seed_container(&id).map_err(map_anyhow_error)?
    };
    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "seed_dir": seed_dir,
    })))
}

pub(crate) async fn handle_post_apply_seed(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let (container_dir, updated_node) = {
        let mut ws = state.workspace.lock().await;
        let dst = ws.apply_seed_container(&id).map_err(map_anyhow_error)?;
        let node = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (dst, node)
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });
    Ok(Json(json!({
        "ok": true,
        "container_dir": container_dir,
        "node": updated_node,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PatchNodeMetaRequest {
    pub pos: Option<(f64, f64)>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    pub label: Option<String>,
    pub env: Option<NodeEnvProfile>,
    #[serde(default)]
    pub device_model: Option<String>,
    #[serde(default)]
    pub duo_posture: Option<String>,
    pub telemetry: Option<NodeTelemetryHud>,
    /// Optional booted iOS Simulator UDID bound to this node (pass `""` to clear).
    #[serde(default)]
    pub simulator_udid: Option<String>,
}

pub(crate) async fn handle_patch_node(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<FrameNode>> {
    let req: PatchNodeMetaRequest = parse_required_json(&body)?;
    let validated_udid = match req.simulator_udid.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Some(None)
            } else {
                validate_explicit_simulator_udid(trimmed)
                    .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;
                Some(Some(trimmed.to_string()))
            }
        }
    };
    let pos = req.pos.or_else(|| req.x.zip(req.y));
    let updated = {
        let mut ws = state.workspace.lock().await;
        let base_env = ws
            .get_node(&id)
            .map(|n| n.env.clone())
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        let resolved_env =
            resolve_requested_env_with_duo(&base_env, req.env, req.device_model, req.duo_posture)?;
        let mut node = ws
            .update_node(&id, pos, req.label, resolved_env, req.telemetry)
            .map_err(map_anyhow_error)?;
        if let Some(udid_opt) = validated_udid {
            if let Some(n_mut) = ws.get_node_mut(&id) {
                n_mut.simulator_udid = udid_opt.clone();
                node = n_mut.clone();
            }
            ws.save().map_err(map_anyhow_error)?;
        }
        node
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated.clone(),
    });
    Ok(Json(updated))
}

pub(crate) async fn handle_delete_node(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let _ = state.stop_node_host(&id, false).await;
    {
        let mut ws = state.workspace.lock().await;
        ws.delete_node(&id).map_err(map_anyhow_error)?;
    }
    state.emit(CanvasEvent::NodeDeleted { id: id.clone() });
    Ok(Json(json!({
        "ok": true,
        "deleted": true,
        "id": id,
    })))
}

pub(crate) async fn handle_get_versions(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let versions: Vec<NodeVersionEntry> = {
        let ws = state.workspace.lock().await;
        ws.list_node_versions(&id).map_err(map_anyhow_error)?
    };
    Ok(Json(json!({
        "node_id": id,
        "versions": versions,
    })))
}

pub(crate) async fn handle_get_version_frame_png(
    State(state): State<CanvasServerState>,
    AxumPath((id, ver)): AxumPath<(String, u64)>,
) -> ApiResult<Response> {
    let png_path = {
        let ws = state.workspace.lock().await;
        let entries = ws.list_node_versions(&id).map_err(map_anyhow_error)?;
        entries
            .into_iter()
            .find(|e| e.version == ver)
            .map(|e| e.frame_png_path)
            .ok_or_else(|| {
                json_error(
                    StatusCode::NOT_FOUND,
                    format!("checkpoint v{ver} not found for node '{id}'"),
                )
            })?
    };

    if !is_regular_non_symlink(&png_path) {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            format!("checkpoint v{ver} frame PNG missing"),
        ));
    }
    let bytes = fs::read(&png_path).map_err(|e| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("read error: {e}"),
        )
    })?;
    Ok(bytes_response("image/png", bytes))
}

#[derive(Debug, Default, Deserialize)]
pub struct RestoreNodeVersionRequest {
    #[serde(default)]
    pub fork_instead: bool,
}

pub(crate) async fn handle_post_restore_version(
    State(state): State<CanvasServerState>,
    AxumPath((id, ver)): AxumPath<(String, u64)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: RestoreNodeVersionRequest = parse_optional_json(&body)?;
    let restored = {
        let mut ws = state.workspace.lock().await;
        ws.restore_node_version(&id, ver, req.fork_instead)
            .map_err(map_anyhow_error)?
    };
    if req.fork_instead {
        state.emit(CanvasEvent::NodeAdded {
            node: restored.clone(),
        });
    } else {
        state.emit(CanvasEvent::NodeUpdated {
            node: restored.clone(),
        });
    }
    Ok(Json(json!({
        "ok": true,
        "node": restored,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PromoteNodeRequest {
    pub branch_name: Option<String>,
    #[serde(default)]
    pub apply_to_root: bool,
    /// When `true`, reject promotion unless this node has a passing `xcloom-feel` evaluation.
    #[serde(default)]
    pub require_feel_pass: bool,
}

pub(crate) async fn handle_post_promote(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<PromoteResult>> {
    let req: PromoteNodeRequest = parse_optional_json(&body)?;
    let prepared = {
        let ws = state.workspace.lock().await;
        ws.prepare_promote_node_with_options(
            &id,
            req.branch_name.as_deref(),
            req.apply_to_root,
            req.require_feel_pass,
        )
        .map_err(map_anyhow_error)?
    };

    let res = tokio::task::spawn_blocking(move || prepared.execute())
        .await
        .map_err(|e| map_anyhow_error(anyhow::anyhow!("promote_node task failed: {e}")))?
        .map_err(map_anyhow_error)?;

    let event = {
        let mut ws = state.workspace.lock().await;
        ws.finish_promote_node(&res).map_err(map_anyhow_error)?;
        if res.applied_to_root {
            let _ = ws.rescan_root(None);
            CanvasEvent::GraphReset {
                graph: ws.graph().clone(),
            }
        } else if let Some(n) = ws.get_node(&id).cloned() {
            CanvasEvent::NodeUpdated { node: n }
        } else {
            CanvasEvent::GraphReset {
                graph: ws.graph().clone(),
            }
        }
    };
    state.emit(event);
    Ok(Json(res))
}

pub(crate) async fn handle_post_pr_bundle(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<PrEvidenceBundle>> {
    let bundle = {
        let ws = state.workspace.lock().await;
        ws.export_pr_bundle(&id, None).map_err(map_anyhow_error)?
    };
    Ok(Json(bundle))
}
