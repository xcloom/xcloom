//! Node preview frames, UI tree inspection, live preview host actions, and motion captures/video.

use super::super::http_util::{
    bytes_response, is_regular_non_symlink, json_error, map_anyhow_error, parse_required_json,
    write_artifact_if_safe, ApiError, ApiResult, PNG_SIGNATURE,
};
use super::super::state::CanvasServerState;
use crate::dag::{validate_node_id, CanvasEvent, MotionFrameMeta, MACOS_PREVIEW_HOST_KIND};
use crate::motion_video::{
    read_motion_video_slice, validate_mp4_bytes, MotionVideoError, MAX_MOTION_VIDEO_HTTP_BODY_BYTES,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::time::Instant;

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route("/nodes/{id}/frame.png", get(handle_get_frame_png))
        .route("/nodes/{id}/tree", get(handle_get_tree))
        .route("/nodes/{id}/act", post(handle_post_act))
        .route("/nodes/{id}/motion", get(handle_get_motion))
        .route(
            "/nodes/{id}/motion/{idx}/frame.png",
            get(handle_get_motion_frame_png),
        )
        .route(
            "/nodes/{id}/motion-video",
            post(handle_post_motion_video)
                .layer(DefaultBodyLimit::max(MAX_MOTION_VIDEO_HTTP_BODY_BYTES))
                .delete(handle_delete_motion_video),
        )
        .route("/nodes/{id}/motion.mp4", get(handle_get_motion_mp4))
}

/// Lightweight HTTP client for talking to a node's local loopback preview host.
pub(crate) struct PreviewHostClient<'a> {
    client: &'a reqwest::Client,
    port: u16,
}

impl<'a> PreviewHostClient<'a> {
    pub(crate) fn new(client: &'a reqwest::Client, port: u16) -> Self {
        Self { client, port }
    }

    fn auth_get(&self, path: &str) -> reqwest::RequestBuilder {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let req = self.client.get(url);
        if let Some(tok) = crate::hot_reload::resolve_hot_agent_token(self.port) {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    pub(crate) async fn fetch_png(&self) -> Option<Vec<u8>> {
        let resp = self.auth_get("/frame").send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = resp.bytes().await.ok()?;
        if bytes.len() > 8 && bytes.starts_with(PNG_SIGNATURE) {
            Some(bytes.to_vec())
        } else {
            None
        }
    }

    pub(crate) async fn fetch_tree(&self) -> Option<Vec<u8>> {
        let resp = self.auth_get("/tree").send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = resp.bytes().await.ok()?;
        if serde_json::from_slice::<Value>(&bytes).is_ok() {
            Some(bytes.to_vec())
        } else {
            None
        }
    }

    pub(crate) async fn fetch_status(&self) -> Option<Value> {
        let resp = self.auth_get("/status").send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    }
}

pub(crate) async fn fetch_agent_png(client: &reqwest::Client, port: u16) -> Option<Vec<u8>> {
    PreviewHostClient::new(client, port).fetch_png().await
}

pub(crate) async fn fetch_agent_tree(client: &reqwest::Client, port: u16) -> Option<Vec<u8>> {
    PreviewHostClient::new(client, port).fetch_tree().await
}

pub(crate) async fn fetch_agent_status(client: &reqwest::Client, port: u16) -> Option<Value> {
    PreviewHostClient::new(client, port).fetch_status().await
}
pub(crate) async fn handle_get_frame_png(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let pool_port = state.touch_node_host(&id).await;
    let node = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };

    if let Some(port) = node.control_port.or(pool_port).filter(|&p| p > 0)
        && let Some(live_png) = PreviewHostClient::new(&state.http_client, port)
            .fetch_png()
            .await
    {
        // Read-only GET must remain side-effect-free: never write to disk or broadcast
        // `PreviewUpdated` inside the global workspace lock here.
        return Ok(bytes_response("image/png", live_png));
    }

    // Only frames captured from a real preview host are served; never a synthesized picture.
    let has_captured = {
        let ws = state.workspace.lock().await;
        ws.captured_frame_meta(&id).is_some()
    };
    if has_captured
        && is_regular_non_symlink(&node.frame_png_path)
        && let Ok(existing) = fs::read(&node.frame_png_path)
        && existing.starts_with(PNG_SIGNATURE)
    {
        return Ok(bytes_response("image/png", existing));
    }

    Err((
        StatusCode::NOT_FOUND,
        Json(json!({
            "ok": false,
            "preview": "none",
            "error": format!("node '{id}' has no live preview and no captured frame; boot a macOS host preview to render it"),
        })),
    ))
}

pub(crate) async fn handle_get_tree(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let pool_port = state.touch_node_host(&id).await;
    let node = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };

    if let Some(port) = node.control_port.or(pool_port).filter(|&p| p > 0)
        && let Some(live_tree) = fetch_agent_tree(&state.http_client, port).await
    {
        if let Some(ref tree_path) = node.tree_json_path {
            write_artifact_if_safe(tree_path, &live_tree);
        }
        return Ok(bytes_response("application/json", live_tree));
    }

    if let Some(ref tree_path) = node.tree_json_path
        && is_regular_non_symlink(tree_path)
        && let Ok(raw) = fs::read(tree_path)
    {
        let is_legacy_sample = std::str::from_utf8(&raw).is_ok_and(|s| {
            s.contains("NavigationStackHeader") && s.contains("HeroSummaryCardView")
        });
        if !is_legacy_sample && serde_json::from_slice::<Value>(&raw).is_ok() {
            return Ok(bytes_response("application/json", raw));
        }
    }

    Err((
        StatusCode::NOT_FOUND,
        Json(json!({
            "ok": false,
            "preview": "none",
            "error": format!("node '{id}' has no captured view tree; boot a macOS host preview first"),
        })),
    ))
}

fn default_act_op() -> String {
    "tap".to_string()
}

#[derive(Debug, Deserialize)]
pub struct NodeActRequest {
    pub target: Option<String>,
    #[serde(default = "default_act_op")]
    pub op: String,
    pub text: Option<String>,
    #[serde(default)]
    pub branch_flow: bool,
    pub label: Option<String>,
    #[serde(default)]
    pub capture_motion: bool,
    #[serde(default)]
    pub motion_frames: Option<usize>,
}

pub(crate) async fn handle_post_act(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: NodeActRequest = parse_required_json(&body)?;
    let burst_target_count = req.motion_frames.unwrap_or(6).clamp(2, 24);
    let pool_port = state.touch_node_host(&id).await;

    let source_node = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };
    let live_port = source_node.control_port.or(pool_port).filter(|&p| p > 0);
    let Some(port) = live_port else {
        let (code, message) = if let Some(ref udid) = source_node.simulator_udid {
            (
                "simulator_requires_gesture_route",
                format!(
                    "POST /act requires an active preview host; node '{id}' is bound to simulator '{udid}' without a preview host — use POST /api/canvas/nodes/{id}/gesture or boot a live preview host first"
                ),
            )
        } else if req.capture_motion {
            (
                "no_active_preview_host",
                format!(
                    "motion capture unavailable: node '{id}' has no live preview host (boot one first)"
                ),
            )
        } else {
            (
                "no_active_preview_host",
                format!(
                    "cannot execute action on node '{id}': no active live preview host is attached (boot a preview host via POST /api/canvas/nodes/{id}/host/boot first)"
                ),
            )
        };
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": code,
                "error": message,
                "node_id": id,
                "simulator_udid": source_node.simulator_udid,
            })),
        ));
    };

    let action_val = json!({
        "op": req.op,
        "target": req.target,
        "text": req.text,
        "ts": Utc::now().to_rfc3339(),
    });

    let live_png: Option<Vec<u8>>;
    let live_tree: Option<Vec<u8>>;
    let mut live_rss: Option<u64> = None;
    let mut live_burst: Vec<(MotionFrameMeta, Vec<u8>)> = Vec::new();
    let agent_response: Option<Value>;

    {
        let act_url = format!("http://127.0.0.1:{port}/act");
        let mut req_builder = state.http_client.post(act_url).json(&action_val);
        if let Some(tok) = crate::hot_reload::resolve_hot_agent_token(port) {
            req_builder = req_builder.bearer_auth(tok);
        }
        let resp = req_builder.send().await.map_err(|e| {
            json_error(
                StatusCode::BAD_GATEWAY,
                format!("live preview host on 127.0.0.1:{port} did not accept the action: {e}"),
            )
        })?;
        let status = resp.status();
        let body_val = resp
            .json::<Value>()
            .await
            .unwrap_or_else(|_| json!({ "ok": status.is_success() }));
        let host_ok =
            status.is_success() && body_val.get("ok").and_then(Value::as_bool) != Some(false);
        if !host_ok {
            let reason = body_val
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("preview host answered HTTP {status}"));
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "ok": false,
                    "error": format!("action rejected by the live preview host: {reason}"),
                    "agent_response": body_val,
                })),
            ));
        }
        agent_response = Some(body_val);

        if req.capture_motion {
            // Poll `/frame` after the action. Intervals are HTTP capture intervals, not render pacing.
            let t_start = Instant::now();
            let mut prev_ms = 0.0f64;
            while live_burst.len() < burst_target_count {
                let Some(png_b) = fetch_agent_png(&state.http_client, port).await else {
                    break;
                };
                let now_ms = t_start.elapsed().as_secs_f64() * 1000.0;
                let interval = if live_burst.is_empty() {
                    0.0
                } else {
                    now_ms - prev_ms
                };
                prev_ms = now_ms;
                let idx = live_burst.len();
                live_burst.push((
                    MotionFrameMeta {
                        index: idx,
                        elapsed_ms: (now_ms * 10.0).round() / 10.0,
                        capture_interval_ms: (interval * 10.0).round() / 10.0,
                    },
                    png_b,
                ));
            }
            if live_burst.len() < 2 {
                return Err(json_error(
                    StatusCode::BAD_GATEWAY,
                    format!("motion capture failed: preview host on 127.0.0.1:{port} returned fewer than 2 frames"),
                ));
            }
            live_png = live_burst.last().map(|(_, p)| p.clone());
        } else {
            live_png = fetch_agent_png(&state.http_client, port).await;
        }

        live_tree = fetch_agent_tree(&state.http_client, port).await;
        if let Some(st) = fetch_agent_status(&state.http_client, port).await {
            live_rss = st.get("rss_bytes").and_then(|v| v.as_u64());
        }
    }

    let (updated_node, motion_metas) = {
        let mut ws = state.workspace.lock().await;
        let mut out_node = ws
            .record_node_action(&id, action_val, req.branch_flow, req.label.as_deref())
            .map_err(map_anyhow_error)?;

        // Frames/trees from the live host belong to the node the host renders (the source node).
        if let Some(ref png_bytes) = live_png {
            let _ = ws.store_captured_frame(&id, png_bytes, "live_host", MACOS_PREVIEW_HOST_KIND);
        }
        if let (Some(tree_bytes), Some(tree_path)) = (&live_tree, &source_node.tree_json_path) {
            write_artifact_if_safe(tree_path, tree_bytes);
        }
        if let Some(new_rss) = live_rss {
            if let Some(n_mut) = ws.get_node_mut(&id) {
                let prev_rss = n_mut.telemetry.rss_bytes.unwrap_or(new_rss);
                n_mut.telemetry.rss_delta_bytes = Some(new_rss as i64 - prev_rss as i64);
                n_mut.telemetry.rss_bytes = Some(new_rss);
                n_mut.telemetry.recompute_health();
                if !req.branch_flow {
                    out_node = n_mut.clone();
                }
            }
            ws.save().map_err(map_anyhow_error)?;
        }

        let motion_out = if req.capture_motion {
            Some(
                ws.save_node_motion_burst(&id, &live_burst)
                    .map_err(map_anyhow_error)?,
            )
        } else {
            None
        };
        out_node = ws.get_node(&out_node.id).cloned().unwrap_or(out_node);
        (out_node, motion_out)
    };

    if req.branch_flow {
        state.emit(CanvasEvent::NodeAdded {
            node: updated_node.clone(),
        });
    } else {
        state.emit(CanvasEvent::NodeUpdated {
            node: updated_node.clone(),
        });
    }

    Ok(Json(json!({
        "ok": true,
        "branched": req.branch_flow,
        "node": updated_node,
        "live_dispatched": true,
        "agent_response": agent_response,
        "note": Value::Null,
        "motion": motion_metas,
    })))
}

pub(crate) async fn handle_get_motion(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let frames: Vec<MotionFrameMeta> = {
        let ws = state.workspace.lock().await;
        ws.list_node_motion_frames(&id).map_err(map_anyhow_error)?
    };
    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "frames": frames,
        "timing": "http_poll",
        "note": "capture_interval_ms is the wall-clock time between two HTTP frame captures from the preview host (round trip + PNG encode), not a render frame interval",
    })))
}

pub(crate) async fn handle_get_motion_frame_png(
    State(state): State<CanvasServerState>,
    AxumPath((id, idx)): AxumPath<(String, usize)>,
) -> ApiResult<Response> {
    let bytes = {
        let ws = state.workspace.lock().await;
        ws.read_node_motion_png(&id, idx)
            .map_err(map_anyhow_error)?
    };
    Ok(bytes_response("image/png", bytes))
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct UploadMotionVideoQuery {
    source: Option<String>,
}

fn map_motion_video_error(err: MotionVideoError) -> Response {
    match err {
        MotionVideoError::BadRequest(msg) => {
            json_error(StatusCode::BAD_REQUEST, msg).into_response()
        }
        MotionVideoError::Forbidden(msg) => json_error(StatusCode::FORBIDDEN, msg).into_response(),
        MotionVideoError::NotFound(msg) => json_error(StatusCode::NOT_FOUND, msg).into_response(),
        MotionVideoError::PayloadTooLarge(msg) => {
            json_error(StatusCode::PAYLOAD_TOO_LARGE, msg).into_response()
        }
        MotionVideoError::RangeNotSatisfiable { total_len, message } => {
            let mut headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
                headers.insert(header::CONTENT_RANGE, v);
            }
            headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            (
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                Json(json!({
                    "ok": false,
                    "error": message,
                })),
            )
                .into_response()
        }
        MotionVideoError::Internal(msg) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, msg).into_response()
        }
    }
}

fn map_motion_video_anyhow(err: anyhow::Error) -> ApiError {
    if let Some(mve) = err.downcast_ref::<MotionVideoError>() {
        let status = match mve {
            MotionVideoError::BadRequest(_) => StatusCode::BAD_REQUEST,
            MotionVideoError::Forbidden(_) => StatusCode::FORBIDDEN,
            MotionVideoError::NotFound(_) => StatusCode::NOT_FOUND,
            MotionVideoError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            MotionVideoError::RangeNotSatisfiable { .. } => StatusCode::RANGE_NOT_SATISFIABLE,
            MotionVideoError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        return json_error(status, mve.to_string());
    }
    map_anyhow_error(err)
}

pub(crate) async fn handle_post_motion_video(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<UploadMotionVideoQuery>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    // Validate MP4 boxes & 16 MiB cap outside the workspace lock.
    validate_mp4_bytes(&body).map_err(|e| match e {
        MotionVideoError::BadRequest(m) => json_error(StatusCode::BAD_REQUEST, m),
        MotionVideoError::Forbidden(m) => json_error(StatusCode::FORBIDDEN, m),
        MotionVideoError::NotFound(m) => json_error(StatusCode::NOT_FOUND, m),
        MotionVideoError::PayloadTooLarge(m) => json_error(StatusCode::PAYLOAD_TOO_LARGE, m),
        MotionVideoError::RangeNotSatisfiable { message, .. } => {
            json_error(StatusCode::RANGE_NOT_SATISFIABLE, message)
        }
        MotionVideoError::Internal(m) => json_error(StatusCode::INTERNAL_SERVER_ERROR, m),
    })?;

    let source = query
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or("http_upload")
        .to_string();

    let (meta, updated_node) = {
        let mut ws = state.workspace.lock().await;
        let meta = ws
            .attach_motion_video_bytes(&id, &body, &source)
            .map_err(map_motion_video_anyhow)?;
        let node = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (meta, node)
    };

    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });

    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "motion_video": meta,
        "node": updated_node,
    })))
}

pub(crate) async fn handle_get_motion_mp4(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = validate_node_id(&id) {
        return map_anyhow_error(err).into_response();
    }

    let video_path = {
        let ws = state.workspace.lock().await;
        let Some(node) = ws.get_node(&id) else {
            return json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found"))
                .into_response();
        };
        if node.motion_video.is_none() {
            return json_error(
                StatusCode::NOT_FOUND,
                format!("node '{id}' has no recorded motion clip"),
            )
            .into_response();
        }
        match ws.node_motion_video_path(&id) {
            Ok(p) => p,
            Err(err) => return map_motion_video_anyhow(err).into_response(),
        }
    };

    // RFC 9110 §14.2: Range is only evaluated on GET; HEAD ignores Range and returns 200 OK
    // with the full representation's Content-Length and empty body.
    if method == Method::HEAD {
        let total_len = match crate::motion_video::open_regular_file_nofollow(
            &video_path,
            crate::motion_video::MAX_MOTION_VIDEO_BYTES,
        ) {
            Ok((_file, len)) if len > 0 => len,
            Ok(_) => {
                return json_error(
                    StatusCode::NOT_FOUND,
                    format!("node '{id}' motion clip is empty"),
                )
                .into_response();
            }
            Err(err) => return map_motion_video_error(err),
        };
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
        resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(len_val) = HeaderValue::from_str(&total_len.to_string()) {
            resp_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        return (StatusCode::OK, resp_headers, Vec::<u8>::new()).into_response();
    }

    let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());

    let slice = match read_motion_video_slice(&video_path, range_header) {
        Ok(s) => s,
        Err(err) => return map_motion_video_error(err),
    };

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
    resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(len_val) = HeaderValue::from_str(&slice.bytes.len().to_string()) {
        resp_headers.insert(header::CONTENT_LENGTH, len_val);
    }

    match slice.partial_range {
        Some((start, end)) => {
            if let Ok(cr) =
                HeaderValue::from_str(&format!("bytes {start}-{end}/{}", slice.total_len))
            {
                resp_headers.insert(header::CONTENT_RANGE, cr);
            }
            (StatusCode::PARTIAL_CONTENT, resp_headers, slice.bytes).into_response()
        }
        None => (StatusCode::OK, resp_headers, slice.bytes).into_response(),
    }
}

pub(crate) async fn handle_delete_motion_video(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let (deleted, updated_node) = {
        let mut ws = state.workspace.lock().await;
        let deleted = ws
            .remove_motion_video(&id)
            .map_err(map_motion_video_anyhow)?;
        let node = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (deleted, node)
    };
    state.emit(CanvasEvent::NodeUpdated {
        node: updated_node.clone(),
    });
    Ok(Json(json!({
        "ok": true,
        "deleted": deleted,
        "node_id": id,
        "node": updated_node,
    })))
}
