//! Per-node Feel probe evaluation and report retrieval routes.

use super::super::http_util::{json_error, map_anyhow_error, parse_required_json, ApiResult};
use super::super::state::CanvasServerState;
use crate::dag::{validate_node_id, CanvasEvent};
use crate::feel_gate::{
    evaluate_node_feel, NodeFeelEvaluateRequest, MAX_NODE_FEEL_PROBE_JSONL_BYTES,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new().route(
        "/nodes/{id}/feel",
        get(handle_get_node_feel)
            .post(handle_post_node_feel)
            .layer(DefaultBodyLimit::max(
                (MAX_NODE_FEEL_PROBE_JSONL_BYTES + 2 * 1024 * 1024) as usize,
            )),
    )
}

pub(crate) async fn handle_post_node_feel(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: NodeFeelEvaluateRequest = parse_required_json(&body)?;
    let worktree_dir = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .map(|n| n.worktree_dir.clone())
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };

    let id_for_eval = id.clone();
    let eval_response =
        tokio::task::spawn_blocking(move || evaluate_node_feel(&id_for_eval, &worktree_dir, &req))
            .await
            .map_err(|e| {
                map_anyhow_error(anyhow::anyhow!("node feel evaluation task failed: {e}"))
            })?
            .map_err(map_anyhow_error)?;

    let updated_node = {
        let mut ws = state.workspace.lock().await;
        ws.record_node_feel(&id, &eval_response)
            .map_err(map_anyhow_error)?
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });

    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "budget_mode": eval_response.budget_mode,
        "measured_domains": eval_response.measured_domains,
        "scroll_samples_processed": eval_response.scroll_samples_processed,
        "frame_samples_processed": eval_response.frame_samples_processed,
        "feel": eval_response.feel,
        "detected_scroll_jumps": eval_response.detected_scroll_jumps,
        "report": eval_response.report,
        "evaluation": eval_response.evaluation,
        "node": updated_node,
    })))
}

pub(crate) async fn handle_get_node_feel(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let (feel_summary, artifact) = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        let summary = node.feel.clone();
        let art = if summary.is_some() {
            ws.read_node_feel_artifact(&id).ok().flatten()
        } else {
            None
        };
        (summary, art)
    };

    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "feel": feel_summary,
        "budget_mode": artifact.as_ref().map(|a| a.budget_mode.clone()),
        "measured_domains": artifact.as_ref().map(|a| a.measured_domains).unwrap_or(0),
        "scroll_samples_processed": artifact.as_ref().map(|a| a.scroll_samples_processed).unwrap_or(0),
        "frame_samples_processed": artifact.as_ref().map(|a| a.frame_samples_processed).unwrap_or(0),
        "detected_scroll_jumps": artifact.as_ref().map(|a| a.detected_scroll_jumps.clone()).unwrap_or_default(),
        "report": artifact.as_ref().and_then(|a| a.report.clone()),
        "evaluation": artifact.as_ref().and_then(|a| a.evaluation.clone()),
    })))
}
