//! Canvas Studio UI HTML, SSE event stream, graph/session/screen discovery, and node comparison.

use super::super::http_util::{
    bytes_response, encode_base64, json_error, map_anyhow_error, parse_optional_json, ApiResult,
};
use super::super::state::CanvasServerState;
use crate::dag::{
    validate_node_id, CanvasEvent, CanvasGraph, DiscoveredAppScreen, NodePreviewState,
    ProjectProbe, POPULATE_SCREEN_LIMIT,
};
use crate::web_ui::{render_preview_html, CANVAS_INDEX_HTML};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route("/events", get(handle_sse_events))
        .route("/session", get(handle_get_session))
        .route("/graph", get(handle_get_graph))
        .route("/nodes/{id}/preview", get(handle_get_preview_state))
        .route("/init", post(handle_post_init))
        .route("/layout", post(handle_post_layout))
        .route("/screens", get(handle_get_screens))
        .route("/populate", post(handle_post_populate))
        .route("/compare", get(handle_get_compare))
        .route("/compare.png", get(handle_get_compare_png))
}

pub(crate) async fn handle_index_html() -> Html<&'static str> {
    Html(CANVAS_INDEX_HTML)
}

pub(crate) async fn handle_preview_html(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Html<String>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let (label, width_pt, height_pt) = {
        let ws = state.workspace.lock().await;
        ws.get_node(&id)
            .map(|n| (n.label.clone(), n.env.width_pt, n.env.height_pt))
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?
    };
    Ok(Html(render_preview_html(&id, &label, width_pt, height_pt)))
}

pub(crate) async fn handle_sse_events(
    State(state): State<CanvasServerState>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let rx = state.subscribe_events();
    let stream = BroadcastStream::new(rx).filter_map(|msg| async move {
        match msg {
            Ok(ev) => {
                let name = ev.event_name();
                let sse_ev = Event::default()
                    .event(name)
                    .json_data(&ev)
                    .unwrap_or_else(|_| Event::default().event(name).data("{}"));
                Some(Ok(sse_ev))
            }
            Err(_) => None,
        }
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

/// `GET /api/canvas/graph` payload: the DAG plus truthful per-node preview state and a project probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphResponse {
    #[serde(flatten)]
    pub graph: CanvasGraph,
    pub previews: std::collections::BTreeMap<String, NodePreviewState>,
    pub project: ProjectProbe,
}

pub(crate) async fn handle_get_graph(
    State(state): State<CanvasServerState>,
) -> ApiResult<Json<GraphResponse>> {
    let mut ws = state.workspace.lock().await;
    // A graph file that other processes wrote but that cannot be read is reported, not hidden
    // behind the stale in-memory view.
    ws.reload_from_disk().map_err(map_anyhow_error)?;
    Ok(Json(GraphResponse {
        graph: ws.graph().clone(),
        previews: ws.all_preview_states(),
        project: ws.project_probe(),
    }))
}

/// Best-effort LAN IPv4 address of this machine: connecting a UDP socket only selects a route
/// locally (no packet is sent).
fn detect_lan_ipv4() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

pub(crate) async fn handle_get_session(State(state): State<CanvasServerState>) -> Json<Value> {
    let bind = state.bind_addr;
    let loopback_only = bind.is_none_or(|a| a.ip().is_loopback());
    let lan_base_urls: Vec<String> = match bind {
        Some(a) if !a.ip().is_loopback() => {
            if a.ip().is_unspecified() {
                detect_lan_ipv4()
                    .map(|ip| vec![format!("http://{}", SocketAddr::new(ip, a.port()))])
                    .unwrap_or_default()
            } else {
                vec![format!("http://{a}")]
            }
        }
        _ => Vec::new(),
    };
    Json(json!({
        "ok": true,
        "loopback_only": loopback_only,
        "bind_addr": bind.map(|a| a.to_string()),
        "reads_require_token": state.reads_require_token(),
        "lan_base_urls": lan_base_urls,
    }))
}

pub(crate) async fn handle_get_preview_state(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<NodePreviewState>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let ws = state.workspace.lock().await;
    ws.node_preview_state(&id)
        .map(Json)
        .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))
}

#[derive(Debug, Default, Deserialize)]
pub struct InitCanvasRequest {
    pub label: Option<String>,
}

pub(crate) async fn handle_post_init(
    State(state): State<CanvasServerState>,
    body: Bytes,
) -> ApiResult<Json<CanvasGraph>> {
    let req: InitCanvasRequest = parse_optional_json(&body)?;
    let _ = state.shutdown_all_hosts(false).await;
    let graph = {
        let mut ws = state.workspace.lock().await;
        ws.rescan_root(req.label.as_deref())
            .map_err(map_anyhow_error)?;
        ws.graph().clone()
    };
    state.emit(CanvasEvent::GraphReset {
        graph: graph.clone(),
    });
    Ok(Json(graph))
}

pub(crate) async fn handle_post_layout(
    State(state): State<CanvasServerState>,
) -> ApiResult<Json<CanvasGraph>> {
    let graph = {
        let mut ws = state.workspace.lock().await;
        ws.auto_layout_tree().map_err(map_anyhow_error)?;
        ws.graph().clone()
    };
    state.emit(CanvasEvent::GraphReset {
        graph: graph.clone(),
    });
    Ok(Json(graph))
}

const NO_SCREENS_HINT: &str = "No app screens found. Discovery looks for `#Preview` macros, `PreviewProvider` structs, and `struct …: View` declarations in `*Screen.swift` / `*Page.swift` / `*View.swift` files or files using TabView / NavigationStack.";

pub(crate) async fn handle_get_screens(
    State(state): State<CanvasServerState>,
) -> ApiResult<Json<Value>> {
    let screens: Vec<DiscoveredAppScreen> = {
        let ws = state.workspace.lock().await;
        ws.discover_app_screens().map_err(map_anyhow_error)?
    };
    let hint = screens.is_empty().then_some(NO_SCREENS_HINT);
    Ok(Json(json!({
        "ok": true,
        "screens": screens,
        "populate_limit": POPULATE_SCREEN_LIMIT,
        "hint": hint,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PopulateRequest {
    #[serde(default)]
    pub confirm: bool,
    pub limit: Option<usize>,
}

pub(crate) async fn handle_post_populate(
    State(state): State<CanvasServerState>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let req: PopulateRequest = parse_optional_json(&body)?;
    let limit = req
        .limit
        .unwrap_or(POPULATE_SCREEN_LIMIT)
        .clamp(1, POPULATE_SCREEN_LIMIT);
    let pending = {
        let mut ws = state.workspace.lock().await;
        ws.reload_from_disk().map_err(map_anyhow_error)?;
        ws.screens_pending_population().map_err(map_anyhow_error)?
    };
    if pending.is_empty() {
        return Ok((
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "spawned": [],
                "skipped_over_limit": 0,
                "hint": NO_SCREENS_HINT,
            })),
        ));
    }
    if !req.confirm {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "needs_confirmation": true,
                "would_create": pending.len().min(limit),
                "pending_screens": pending.len(),
                "populate_limit": POPULATE_SCREEN_LIMIT,
                "error": format!(
                    "populate creates one worktree per screen ({} pending, at most {} per run); resend with {{\"confirm\": true}}",
                    pending.len(),
                    limit
                ),
            })),
        ));
    }
    let (spawned, skipped, graph) = {
        let mut ws = state.workspace.lock().await;
        let (spawned, skipped) = ws
            .populate_screen_gallery_limited(limit)
            .map_err(map_anyhow_error)?;
        (spawned, skipped, ws.graph().clone())
    };
    for node in &spawned {
        state.emit(CanvasEvent::NodeAdded { node: node.clone() });
    }
    state.emit(CanvasEvent::GraphReset {
        graph: graph.clone(),
    });
    let hint = (skipped > 0).then(|| {
        format!("{skipped} more screen(s) were not created (limit {limit} per run); run populate again to add them")
    });
    Ok((
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "spawned": spawned,
            "skipped_over_limit": skipped,
            "hint": hint,
            "graph": graph,
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CompareNodesQuery {
    pub a: String,
    pub b: String,
}

pub(crate) async fn handle_get_compare(
    State(state): State<CanvasServerState>,
    Query(query): Query<CompareNodesQuery>,
) -> ApiResult<Json<Value>> {
    let report = {
        let ws = state.workspace.lock().await;
        ws.compare_nodes(&query.a, &query.b)
            .map_err(map_anyhow_error)?
    };
    let data_uri = report.visual_diff.as_ref().map(|_| {
        format!(
            "data:image/png;base64,{}",
            encode_base64(&report.diff_heatmap_png)
        )
    });
    Ok(Json(json!({
        "ok": true,
        "node_a": report.node_a_id,
        "node_b": report.node_b_id,
        "changed_ratio": report.changed_ratio,
        "changed_pixels": report.visual_diff.as_ref().map(|v| v.mismatched_pixels),
        "total_pixels": report.visual_diff.as_ref().map(|v| v.total_pixels),
        "changed_bbox": report.changed_bbox,
        "diff_png_base64": data_uri,
        "visual_unavailable_reason": report.visual_unavailable_reason,
        "unified_diff": report.unified_diff,
        "diff_stat": report.diff_stat,
    })))
}

pub(crate) async fn handle_get_compare_png(
    State(state): State<CanvasServerState>,
    Query(query): Query<CompareNodesQuery>,
) -> ApiResult<Response> {
    let report = {
        let ws = state.workspace.lock().await;
        ws.compare_nodes(&query.a, &query.b)
            .map_err(map_anyhow_error)?
    };
    if report.visual_diff.is_none() {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            report
                .visual_unavailable_reason
                .unwrap_or_else(|| "visual diff unavailable".to_string()),
        ));
    }
    Ok(bytes_response("image/png", report.diff_heatmap_png))
}
