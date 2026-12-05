//! SwiftUI modifier inspection/rewrite, layout audit, file read, live source patch, and direct node build.

use super::super::http_util::{
    infer_swift_module_name, json_error, map_anyhow_error, parse_optional_json,
    parse_required_json, write_artifact_if_safe, ApiResult,
};
use super::super::state::CanvasServerState;
use super::frames::{fetch_agent_png, fetch_agent_tree};
use crate::dag::{validate_node_id, CanvasEvent, DiffStat, FrameNode};
use crate::direct_bridge::CanvasNodeDirectBuildRequest;
use crate::hot_reload::{detect_stored_property_layout_change, StoredLayoutCheck};
use crate::layout_audit::{audit_node_layout, LayoutAuditReport};
use crate::modifiers::{ModifierRewriteRequest, SwiftUiModifier};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use xcloom_core::diagnostics::CompilerDiagnostic;

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route(
            "/nodes/{id}/modifiers",
            get(handle_get_modifiers).post(handle_post_modifiers),
        )
        .route("/nodes/{id}/audit", get(handle_get_audit))
        .route("/nodes/{id}/files", get(handle_get_files))
        .route("/nodes/{id}/file", get(handle_get_file))
        .route("/nodes/{id}/patch", post(handle_post_patch))
        .route("/nodes/{id}/build", post(handle_post_build_node))
}

#[derive(Debug, Default, Deserialize)]
pub struct InspectModifiersQuery {
    pub path: Option<String>,
}

pub(crate) async fn handle_get_modifiers(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<InspectModifiersQuery>,
) -> ApiResult<Json<Value>> {
    let (rel_path, modifiers): (String, Vec<SwiftUiModifier>) = {
        let ws = state.workspace.lock().await;
        ws.inspect_node_modifiers(&id, query.path.as_deref())
            .map_err(map_anyhow_error)?
    };
    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "path": rel_path,
        "modifiers": modifiers,
    })))
}

#[derive(Debug, Deserialize)]
pub struct RewriteNodeModifierHttpRequest {
    pub path: String,
    pub index: Option<usize>,
    pub byte_start: Option<usize>,
    pub byte_end: Option<usize>,
    pub numeric_value: Option<f64>,
    pub secondary_value: Option<f64>,
    pub edge_or_preset: Option<String>,
    #[serde(default)]
    pub auto_compile: bool,
    pub module_name: Option<String>,
}

pub(crate) async fn handle_post_modifiers(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: RewriteNodeModifierHttpRequest = parse_required_json(&body)?;
    let rewrite_spec = ModifierRewriteRequest {
        index: req.index,
        byte_start: req.byte_start,
        byte_end: req.byte_end,
        numeric_value: req.numeric_value,
        secondary_value: req.secondary_value,
        edge_or_preset: req.edge_or_preset,
    };

    let pool_port = state.touch_node_host(&id).await;

    if req.auto_compile {
        let mod_name = req
            .module_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| infer_swift_module_name(&req.path));

        let (updated_src, prepared) = {
            let mut ws = state.workspace.lock().await;
            let current = ws
                .read_node_file(&id, &req.path)
                .map_err(map_anyhow_error)?;
            let (next_src, _) = crate::modifiers::rewrite_swiftui_modifier(&current, &rewrite_spec)
                .map_err(map_anyhow_error)?;
            let prep = ws
                .prepare_hot_patch(
                    &id,
                    &req.path,
                    &next_src,
                    Some(&mod_name),
                    Vec::new(),
                    pool_port,
                )
                .map_err(map_anyhow_error)?;
            (next_src, prep)
        };

        let prep_for_compile = prepared.clone();
        let (raw_res, diff_stat) =
            tokio::task::spawn_blocking(move || prep_for_compile.compile_and_diff())
                .await
                .map_err(|e| {
                    map_anyhow_error(anyhow::anyhow!(
                        "modifier hot-patch compile task failed: {e}"
                    ))
                })?
                .map_err(map_anyhow_error)?;

        let (compile_res, mut updated_node, modifiers, control_port) = {
            let mut ws = state.workspace.lock().await;
            let res = ws
                .finish_hot_patch(prepared, raw_res, diff_stat)
                .map_err(map_anyhow_error)?;
            let (_, mods) = ws
                .inspect_node_modifiers(&id, Some(&req.path))
                .map_err(map_anyhow_error)?;
            let node = ws.get_node(&id).cloned().ok_or_else(|| {
                json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found"))
            })?;
            let port = node.control_port.or(pool_port);
            (res, node, mods, port)
        };

        if compile_res.succeeded
            && let Some(port) = control_port.filter(|&p| p > 0)
        {
            let live_png = fetch_agent_png(&state.http_client, port).await;
            let live_tree = fetch_agent_tree(&state.http_client, port).await;
            if let Some(ref png_bytes) = live_png {
                state.record_live_frame(&id, png_bytes).await;
            }
            if live_tree.is_some() {
                let ws = state.workspace.lock().await;
                if let Some(node) = ws.get_node(&id) {
                    if let (Some(tree_bytes), Some(tree_path)) = (&live_tree, &node.tree_json_path)
                    {
                        write_artifact_if_safe(tree_path, tree_bytes);
                    }
                    updated_node = node.clone();
                }
            }
        }

        state.emit(CanvasEvent::NodeUpdated {
            node: updated_node.clone(),
        });
        return Ok(Json(json!({
            "ok": compile_res.succeeded,
            "node_id": id,
            "path": req.path,
            "content": updated_src,
            "modifiers": modifiers,
            "node": updated_node,
            "compiled": compile_res.succeeded,
            "compile_ms": compile_res.compile_ms,
            "reloaded": compile_res.reloaded,
            "rebound_symbols": compile_res.rebound_symbols,
            "diagnostics": compile_res.diagnostics,
        })));
    }

    let (updated_src, updated_mod, all_mods, updated_node) = {
        let mut ws = state.workspace.lock().await;
        let (src, changed, mods) = ws
            .apply_node_modifier_rewrite(&id, &req.path, &rewrite_spec)
            .map_err(map_anyhow_error)?;
        let snap = {
            let n_mut = ws.get_node_mut(&id).ok_or_else(|| {
                json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found"))
            })?;
            n_mut.patch_gen += 1;
            n_mut.last_diagnostics.clear();
            n_mut.clone()
        };
        let _ = ws.save_node_version_checkpoint(&id, None);
        ws.save().map_err(map_anyhow_error)?;
        (src, changed, mods, snap)
    };

    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });

    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "path": req.path,
        "content": updated_src,
        "updated_modifier": updated_mod,
        "modifiers": all_mods,
        "node": updated_node,
        "compiled": false,
    })))
}

pub(crate) async fn handle_get_audit(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<LayoutAuditReport>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let pool_port = state.touch_node_host(&id).await;
    let node = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };

    if let Some(port) = node.control_port.or(pool_port).filter(|&p| p > 0)
        && let Some(live_tree_bytes) = fetch_agent_tree(&state.http_client, port).await
        && let Ok(tree_val) = serde_json::from_slice::<Value>(&live_tree_bytes)
    {
        if let Some(ref tree_path) = node.tree_json_path {
            write_artifact_if_safe(tree_path, &live_tree_bytes);
        }
        let mut report = audit_node_layout(&node, &tree_val);
        report.evidence = "live_tree".to_string();
        return Ok(Json(report));
    }

    // Without a live host: audit a previously captured tree, or report "no evidence" explicitly.
    let report = {
        let ws = state.workspace.lock().await;
        ws.audit_node_report(&id).map_err(map_anyhow_error)?
    };
    Ok(Json(report))
}

pub(crate) async fn handle_get_files(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let files = {
        let ws = state.workspace.lock().await;
        ws.list_node_swift_files(&id).map_err(map_anyhow_error)?
    };
    Ok(Json(json!({
        "node_id": id,
        "files": files,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ReadNodeFileQuery {
    pub path: String,
}

pub(crate) async fn handle_get_file(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ReadNodeFileQuery>,
) -> ApiResult<Json<Value>> {
    let content = {
        let ws = state.workspace.lock().await;
        ws.read_node_file(&id, &query.path)
            .map_err(map_anyhow_error)?
    };
    Ok(Json(json!({
        "node_id": id,
        "path": query.path,
        "content": content,
    })))
}

#[derive(Debug, Deserialize)]
pub struct NodePatchRequest {
    pub path: String,
    pub content: String,
    pub module_name: Option<String>,
    #[serde(default)]
    pub auto_compile: bool,
    #[serde(default)]
    pub extra_swift_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePatchResponse {
    pub ok: bool,
    pub node: FrameNode,
    pub diff_stat: DiffStat,
    pub compiled: bool,
    pub compile_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_engine: Option<String>,
    pub reloaded: bool,
    pub dylib_path: Option<PathBuf>,
    #[serde(default)]
    pub diagnostics: Vec<CompilerDiagnostic>,
    #[serde(default)]
    pub rebound_symbols: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout_check: Option<StoredLayoutCheck>,
    /// The edit was rebuilt, not patched: relaunch the host (the new app is at
    /// `rebuilt_app_path`) to see it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relaunch_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt_app_path: Option<PathBuf>,
}

pub(crate) async fn handle_post_patch(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<NodePatchResponse>> {
    let req: NodePatchRequest = parse_required_json(&body)?;
    if !req.extra_swift_flags.is_empty() {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "untrusted extra_swift_flags are forbidden over HTTP",
        ));
    }
    let pool_port = state.touch_node_host(&id).await;

    if req.auto_compile {
        let module_name = req
            .module_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| infer_swift_module_name(&req.path));

        let prepared = {
            let mut ws = state.workspace.lock().await;
            ws.prepare_hot_patch(
                &id,
                &req.path,
                &req.content,
                Some(&module_name),
                Vec::new(),
                pool_port,
            )
            .map_err(map_anyhow_error)?
        };

        let prep_for_compile = prepared.clone();
        let (raw_res, diff_stat) =
            tokio::task::spawn_blocking(move || prep_for_compile.compile_and_diff())
                .await
                .map_err(|e| {
                    map_anyhow_error(anyhow::anyhow!("hot-patch compile task failed: {e}"))
                })?
                .map_err(map_anyhow_error)?;

        let (compile_res, mut updated_node, control_port) = {
            let mut ws = state.workspace.lock().await;
            let res = ws
                .finish_hot_patch(prepared, raw_res, diff_stat)
                .map_err(map_anyhow_error)?;
            let node = ws.get_node(&id).cloned().ok_or_else(|| {
                json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found"))
            })?;
            let port = node.control_port.or(pool_port);
            (res, node, port)
        };

        // Only a reloaded patch changed the running host; a rebuild awaiting relaunch did not, and
        // its screen would show the old code.
        let relaunch_required = compile_res.relaunch_required();
        if compile_res.succeeded
            && compile_res.reloaded
            && let Some(port) = control_port.filter(|&p| p > 0)
        {
            let live_png = fetch_agent_png(&state.http_client, port).await;
            let live_tree = fetch_agent_tree(&state.http_client, port).await;
            if let Some(ref png_bytes) = live_png {
                state.record_live_frame(&id, png_bytes).await;
            }
            if live_tree.is_some() {
                let ws = state.workspace.lock().await;
                if let Some(node) = ws.get_node(&id) {
                    if let (Some(tree_bytes), Some(tree_path)) = (&live_tree, &node.tree_json_path)
                    {
                        write_artifact_if_safe(tree_path, tree_bytes);
                    }
                    updated_node = node.clone();
                }
            }
        }

        let diff_stat = updated_node.diff_stat.clone();
        state.emit(CanvasEvent::NodeUpdated {
            node: updated_node.clone(),
        });

        return Ok(Json(NodePatchResponse {
            ok: compile_res.succeeded,
            node: updated_node,
            diff_stat,
            compiled: compile_res.succeeded,
            compile_ms: Some(compile_res.compile_ms),
            compile_engine: compile_res.compile_engine,
            reloaded: compile_res.reloaded,
            rebuilt_app_path: compile_res
                .remote_status
                .as_ref()
                .filter(|_| relaunch_required)
                .and_then(|s| s.get("app_path"))
                .and_then(|v| v.as_str())
                .map(PathBuf::from),
            dylib_path: (compile_res.succeeded && !compile_res.dylib_path.as_os_str().is_empty())
                .then_some(compile_res.dylib_path),
            diagnostics: compile_res.diagnostics,
            rebound_symbols: compile_res.rebound_symbols,
            layout_check: compile_res.layout_check,
            relaunch_required,
        }));
    }

    let (updated_node, layout_check) = {
        let mut ws = state.workspace.lock().await;
        let prev_swift = ws.read_node_file(&id, &req.path).ok();
        let lcheck = prev_swift
            .as_deref()
            .map(|old_src| detect_stored_property_layout_change(old_src, &req.content))
            .unwrap_or_default();
        ws.write_node_file(&id, &req.path, &req.content)
            .map_err(map_anyhow_error)?;

        let snap = {
            let n_mut = ws.get_node_mut(&id).ok_or_else(|| {
                json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found"))
            })?;
            n_mut.patch_gen += 1;
            n_mut.last_diagnostics.clear();
            n_mut.feel = None;
            if lcheck.requires_full_rebuild {
                n_mut.status = "full_rebuild_required".to_string();
            }
            n_mut.clone()
        };
        let _ = ws.save_node_version_checkpoint(&id, None);
        ws.save().map_err(map_anyhow_error)?;
        (snap, lcheck)
    };

    let diff_stat = updated_node.diff_stat.clone();
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });

    Ok(Json(NodePatchResponse {
        ok: true,
        node: updated_node,
        diff_stat,
        compiled: false,
        compile_ms: None,
        compile_engine: None,
        reloaded: false,
        dylib_path: None,
        diagnostics: Vec::new(),
        rebound_symbols: 0,
        layout_check: Some(layout_check),
        relaunch_required: false,
        rebuilt_app_path: None,
    }))
}

pub(crate) async fn handle_post_build_node(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: CanvasNodeDirectBuildRequest = parse_optional_json(&body)?;
    let prepared = {
        let ws = state.workspace.lock().await;
        ws.prepare_direct_build(&id, &req)
            .map_err(map_anyhow_error)?
    };

    let outcome = tokio::task::spawn_blocking(move || prepared.execute())
        .await
        .map_err(|e| map_anyhow_error(anyhow::anyhow!("direct build task failed: {e}")))?
        .map_err(map_anyhow_error)?;

    let updated_node = {
        let mut ws = state.workspace.lock().await;
        ws.finish_direct_build(&id, &outcome)
            .map_err(map_anyhow_error)?
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });

    Ok(Json(json!({
        "ok": true,
        "engine": outcome.summary.engine,
        "node": updated_node,
        "build": outcome.summary,
        "phase_timings_ms": outcome.phase_timings_ms,
        "warnings": outcome.warnings,
        "hot_index_path": outcome.hot_index_path,
    })))
}
