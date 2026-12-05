//! HTTP routes for Agent "One-Action Multi-Screenshot" Matrix (`matrix-act`) and
//! Multi-Branch "Ghost-Hand" Synchronized Gesture Broadcast (`gestures/broadcast`).

use super::super::http_util::{
    bytes_response, is_regular_non_symlink, json_error, map_anyhow_error, parse_required_json,
    ApiResult,
};
use super::super::state::CanvasServerState;
use super::frames::PreviewHostClient;
use crate::dag::validate_node_id;
use crate::gesture_broadcast::{
    annotate_hit_mismatches, compose_and_persist_broadcast_strip, read_latest_broadcast_strip_png,
    resolve_node_broadcast_target, BroadcastHitElement, BroadcastNodeReceipt,
    GestureBroadcastRequest, GestureBroadcastResponse, DEFAULT_BROADCAST_ALIGN_DELAY_MS,
};
use crate::live_stream::{map_gesture_to_simulator_points, GestureKind, NodeGestureRequest};
use crate::matrix_act::{
    finalize_and_persist_matrix_capture, load_persisted_matrix_hashes,
    read_node_matrix_composite_png, resolve_requested_matrix_cells, MatrixActRequest,
    MatrixActionSpec,
};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, Instant};
use xcloom_sim::{
    discover_sim_matrix_probe_endpoint, MatrixProbeClient, MatrixProbeEndpoint, SettleMode,
};

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route("/nodes/{id}/matrix-act", post(handle_post_node_matrix_act))
        .route("/nodes/{id}/matrix.png", get(handle_get_node_matrix_png))
        .route("/gestures/broadcast", post(handle_post_gestures_broadcast))
        .route(
            "/gestures/broadcast/latest.png",
            get(handle_get_broadcast_strip_png),
        )
}

fn apply_requested_probe_token(
    client: MatrixProbeClient,
    probe_token: Option<&str>,
) -> MatrixProbeClient {
    let cleaned = probe_token.map(|raw| {
        raw.trim()
            .chars()
            .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
            .collect::<String>()
    });
    match cleaned.filter(|s| !s.is_empty()) {
        Some(tok) => client.with_token(tok),
        None => client,
    }
}

fn resolve_matrix_probe_client_base(
    req: &MatrixActRequest,
    fallback_udid: Option<&str>,
    fallback_port: Option<u16>,
) -> Result<MatrixProbeClient, (StatusCode, String)> {
    #[cfg(unix)]
    if let Some(ref sock) = req.probe_socket
        && !sock.as_os_str().is_empty()
    {
        return Ok(MatrixProbeClient::new(MatrixProbeEndpoint::UnixSocket(
            sock.clone(),
        )));
    }
    if let Some(port) = req.probe_port.filter(|&p| p > 0) {
        return Ok(MatrixProbeClient::from_tcp_port(port));
    }
    let eff_udid = req
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_udid.map(str::trim).filter(|s| !s.is_empty()));
    if let Some(udid) = eff_udid {
        match discover_sim_matrix_probe_endpoint(udid, req.bundle_id.as_deref()) {
            Ok(ep) => return Ok(MatrixProbeClient::new(ep)),
            Err(err) => {
                if let Some(port) = fallback_port.filter(|&p| p > 0) {
                    return Ok(MatrixProbeClient::from_tcp_port(port));
                }
                return Err((StatusCode::CONFLICT, format!("{err:#}")));
            }
        }
    }
    if let Some(port) = fallback_port.filter(|&p| p > 0) {
        return Ok(MatrixProbeClient::from_tcp_port(port));
    }
    Err((
        StatusCode::CONFLICT,
        "matrix-act requires a Simulator app launched with libxcloom_matrix_probe.dylib (bind simulator_udid or pass probe_port / probe_socket)".to_string(),
    ))
}

fn resolve_matrix_probe_client(
    req: &MatrixActRequest,
    fallback_udid: Option<&str>,
    fallback_port: Option<u16>,
) -> Result<MatrixProbeClient, (StatusCode, String)> {
    let client = resolve_matrix_probe_client_base(req, fallback_udid, fallback_port)?;
    Ok(apply_requested_probe_token(
        client,
        req.probe_token.as_deref(),
    ))
}

fn action_to_gesture_request(action: &MatrixActionSpec) -> Option<NodeGestureRequest> {
    let op_low = action.op.trim().to_ascii_lowercase();
    let kind = match op_low.as_str() {
        "tap" => GestureKind::Tap,
        "long_press" => GestureKind::LongPress,
        "swipe" => GestureKind::Swipe,
        "drag" => GestureKind::Drag,
        "scroll" => GestureKind::Scroll,
        "touch_down" => GestureKind::TouchDown,
        "touch_move" => GestureKind::TouchMove,
        "touch_up" => GestureKind::TouchUp,
        _ => return None,
    };
    if action.x.is_none()
        && action.x_pt.is_none()
        && action.waypoints_pt.is_none()
        && !matches!(kind, GestureKind::Scroll)
    {
        return None;
    }
    Some(NodeGestureRequest {
        kind,
        x: action.x,
        y: action.y,
        end_x: action.end_x,
        end_y: action.end_y,
        x_pt: action.x_pt,
        y_pt: action.y_pt,
        end_x_pt: action.end_x_pt,
        end_y_pt: action.end_y_pt,
        waypoints: None,
        waypoints_pt: action.waypoints_pt.clone(),
        delta_x: action.delta_x,
        delta_y: action.delta_y,
        delta_is_normalized: false,
        scale: None,
        spread_pt: None,
        duration_ms: action.duration_ms,
        udid: None,
        settle: None,
    })
}

pub(crate) async fn handle_post_node_matrix_act(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: MatrixActRequest = if body.is_empty() {
        MatrixActRequest::default()
    } else {
        parse_required_json(&body)?
    };

    let pool_port = state.touch_node_host(&id).await;
    let (node, node_dir) = {
        let ws = state.workspace.lock().await;
        let n = ws
            .get_node(&id)
            .cloned()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        let dir = ws.node_dir_confined(&id).map_err(map_anyhow_error)?;
        (n, dir)
    };

    let probe_client = resolve_matrix_probe_client(
        &req,
        node.simulator_udid.as_deref(),
        node.control_port.or(pool_port),
    )
    .map_err(|(code, msg)| json_error(code, msg))?;

    let eff_udid = req
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(node.simulator_udid.as_deref());

    let has_action = req.action.as_ref().is_some_and(|a| !a.is_noop());
    let settle_mode = req.settle.unwrap_or(if has_action {
        SettleMode::Stable {
            quiet_ms: 100,
            max_wait_ms: 1200,
        }
    } else {
        SettleMode::None
    });

    let mut action_performed = false;
    let mut action_summary: Option<String> = None;
    let mut settle_ms: u64 = 0;

    if let Some(action) = req.action.as_ref().filter(|a| !a.is_noop()) {
        // Prefer accessibility-ID / target resolution inside the live UIWindow when a selector or
        // accessibility identifier is provided; use SimSessionManager HID when explicit coords are given!
        let has_selector = action
            .target_accessibility_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || action
                .target
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

        if has_selector || eff_udid.is_none() {
            let baseline_luma = if let (Some(u), true) = (eff_udid, settle_mode != SettleMode::None)
            {
                match state.sim_sessions.get_or_connect(u).await {
                    Ok(sess) => sess.capture_fresh_png().await.ok().map(|f| f.luma),
                    Err(_) => None,
                }
            } else {
                None
            };

            let act_payload = json!({
                "op": action.op,
                "target_id": action.target_accessibility_id,
                "target": action.target,
                "x": action.x_pt.or_else(|| action.x.map(|nx| nx * f64::from(node.env.width_pt.max(1)))),
                "y": action.y_pt.or_else(|| action.y.map(|ny| ny * f64::from(node.env.height_pt.max(1)))),
                "delta_x": action.delta_x,
                "delta_y": action.delta_y,
                "text": action.text,
            });
            let receipt = probe_client
                .accessibility_act(&act_payload)
                .await
                .map_err(|e| json_error(StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")))?;
            action_performed = receipt.performed;
            action_summary = Some(format!(
                "{} {} '{}' ({})",
                action.op, receipt.hit_element.role, receipt.hit_element.label, receipt.resolved_by
            ));

            if let (Some(u), true) = (eff_udid, settle_mode != SettleMode::None)
                && let Ok(sess) = state.sim_sessions.get_or_connect(u).await
                && let Ok(sr) = sess
                    .wait_for_settle(baseline_luma.as_ref(), settle_mode)
                    .await
            {
                settle_ms = sr.waited_ms;
            }
        } else if let (Some(u), Some(g_req)) = (eff_udid, action_to_gesture_request(action)) {
            let mapped =
                map_gesture_to_simulator_points(&g_req, node.env.width_pt, node.env.height_pt)
                    .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;
            let sess = state
                .sim_sessions
                .get_or_connect(u)
                .await
                .map_err(|e| json_error(StatusCode::CONFLICT, format!("{e:#}")))?;
            let (g_rec, s_rec) = sess
                .dispatch_gesture(mapped.to_sim_session_gesture(), settle_mode)
                .await
                .map_err(|e| json_error(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
            action_performed = true;
            action_summary = Some(g_rec.command_summary);
            if let Some(sr) = s_rec {
                settle_ms = sr.waited_ms;
            }
        } else {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                "matrix-act action requires either target/target_accessibility_id or coordinates (x/y or x_pt/y_pt)",
            ));
        }
    }

    let cells = resolve_requested_matrix_cells(req.cells.as_deref(), node.env.is_iphone_duo());
    let raw_cells = probe_client
        .capture_matrix(&cells)
        .await
        .map_err(|e| json_error(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;

    let prev_hashes = {
        let map = state.matrix_hashes.lock().await;
        match map.get(&id) {
            Some(existing) => existing.clone(),
            None => load_persisted_matrix_hashes(&node_dir),
        }
    };

    let (resp, next_hashes) = tokio::task::spawn_blocking({
        let node_id_owned = id.clone();
        let node_dir_owned = node_dir.clone();
        move || {
            finalize_and_persist_matrix_capture(
                &node_id_owned,
                &node_dir_owned,
                &raw_cells,
                &prev_hashes,
                action_performed,
                action_summary,
                settle_mode,
                settle_ms,
            )
        }
    })
    .await
    .map_err(|e| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("matrix stitch task failed: {e}"),
        )
    })?
    .map_err(map_anyhow_error)?;

    {
        let mut map = state.matrix_hashes.lock().await;
        map.insert(id.clone(), next_hashes);
    }

    let out_val = serde_json::to_value(&resp).map_err(|e| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("serializing MatrixActResponse failed: {e}"),
        )
    })?;
    Ok(Json(out_val))
}

pub(crate) async fn handle_get_node_matrix_png(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let node_dir = {
        let ws = state.workspace.lock().await;
        if ws.get_node(&id).is_none() {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                format!("node '{id}' not found"),
            ));
        }
        ws.node_dir_confined(&id).map_err(map_anyhow_error)?
    };
    let png = read_node_matrix_composite_png(&node_dir)
        .map_err(|e| json_error(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(bytes_response("image/png", png))
}

pub(crate) async fn handle_post_gestures_broadcast(
    State(state): State<CanvasServerState>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: GestureBroadcastRequest = parse_required_json(&body)?;
    if req.node_ids.is_empty() || req.node_ids.len() > 8 {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!(
                "gestures/broadcast requires 1..=8 target node_ids (got {})",
                req.node_ids.len()
            ),
        ));
    }
    let mut seen = BTreeSet::new();
    for nid in &req.node_ids {
        validate_node_id(nid).map_err(map_anyhow_error)?;
        if !seen.insert(nid.as_str()) {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("duplicate node_id '{nid}' in gestures/broadcast"),
            ));
        }
    }

    #[derive(Clone)]
    struct NodeTargetCtx {
        node_id: String,
        node_label: String,
        width_pt: u32,
        height_pt: u32,
        simulator_udid: Option<String>,
        control_port: Option<u16>,
        tree_json_path: Option<std::path::PathBuf>,
    }

    let (canvas_dir, mut targets) = {
        let ws = state.workspace.lock().await;
        let mut list = Vec::with_capacity(req.node_ids.len());
        for nid in &req.node_ids {
            let n = ws.get_node(nid).ok_or_else(|| {
                json_error(StatusCode::NOT_FOUND, format!("node '{nid}' not found"))
            })?;
            list.push(NodeTargetCtx {
                node_id: n.id.clone(),
                node_label: n.label.clone(),
                width_pt: n.env.width_pt,
                height_pt: n.env.height_pt,
                simulator_udid: n.simulator_udid.clone(),
                control_port: n.control_port,
                tree_json_path: n.tree_json_path.clone(),
            });
        }
        (ws.canvas_dir().to_path_buf(), list)
    };

    for t in &mut targets {
        if let Some(pool_port) = state.touch_node_host(&t.node_id).await {
            t.control_port = Some(pool_port);
        }
    }

    // 1. Pre-resolve view trees & mapped coordinates across all target nodes concurrently BEFORE
    // setting the common-start barrier so network/tree lookup jitter never skews gesture start!
    let pre_futs = targets.into_iter().map(|ctx| {
        let http = state.http_client.clone();
        let base_g = req.gesture.clone();
        let tid = req.target_accessibility_id.clone();
        async move {
            let mut tree_val: Option<Value> = None;
            if let Some(port) = ctx.control_port.filter(|&p| p > 0)
                && let Some(raw) = PreviewHostClient::new(&http, port).fetch_tree().await
            {
                tree_val = serde_json::from_slice::<Value>(&raw).ok();
            }
            if tree_val.is_none()
                && let Some(ref udid) = ctx.simulator_udid
                && let Ok(ep) = discover_sim_matrix_probe_endpoint(udid, None)
            {
                tree_val = MatrixProbeClient::new(ep).fetch_tree().await.ok();
            }
            if tree_val.is_none()
                && let Some(ref tp) = ctx.tree_json_path
                && is_regular_non_symlink(tp)
            {
                tree_val = fs::read(tp)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            }
            let (mapped, resolved_by, tree_hit) = resolve_node_broadcast_target(
                &base_g,
                tid.as_deref(),
                tree_val.as_ref(),
                ctx.width_pt,
                ctx.height_pt,
            )?;
            Ok::<_, anyhow::Error>((ctx, mapped, resolved_by, tree_hit))
        }
    });

    let prepared = futures_util::future::join_all(pre_futs)
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;

    let align_delay_ms = req
        .align_delay_ms
        .unwrap_or(DEFAULT_BROADCAST_ALIGN_DELAY_MS)
        .min(500);
    let settle_mode = req.settle.unwrap_or(SettleMode::None);
    let barrier_instant = Instant::now() + Duration::from_millis(align_delay_ms);
    let barrier_tokio = tokio::time::Instant::from_std(barrier_instant);

    // 2. Dispatch across all nodes synchronized to `barrier_tokio` (`now + 25ms`).
    let exec_futs = prepared
        .into_iter()
        .map(|(ctx, mapped, resolved_by, mut hit_element)| {
            let st = state.clone();
            async move {
                tokio::time::sleep_until(barrier_tokio).await;
                let dispatch_skew_ms = Instant::now()
                    .saturating_duration_since(barrier_instant)
                    .as_millis() as u64;

                if let Some(port) = ctx.control_port.filter(|&p| p > 0) {
                    let sx = mapped.start_x_pt.round() as i64;
                    let sy = mapped.start_y_pt.round() as i64;
                    let payload = json!({
                        "target": format!("@({sx},{sy})"),
                        "op": mapped.kind.as_str(),
                        "start_x": mapped.start_x_pt,
                        "start_y": mapped.start_y_pt,
                        "end_x": mapped.end_x_pt,
                        "end_y": mapped.end_y_pt,
                        "duration_ms": mapped.duration_ms,
                    });
                    let t_act = Instant::now();
                    let url = format!("http://127.0.0.1:{port}/act");
                    let mut req_builder = st.http_client.post(url).json(&payload);
                    if let Some(tok) = crate::hot_reload::resolve_hot_agent_token(port) {
                        req_builder = req_builder.bearer_auth(tok);
                    }
                    let resp = req_builder
                        .send()
                        .await
                        .map_err(|e| {
                            json_error(
                                StatusCode::BAD_GATEWAY,
                                format!("preview host on port {port} unreachable: {e}"),
                            )
                        })?;
                    let http_status = resp.status();
                    let body_val = resp.json::<Value>().await.ok();
                    if !http_status.is_success() {
                        return Err(json_error(
                            StatusCode::BAD_GATEWAY,
                            format!(
                                "node '{}' preview host rejected broadcast gesture (HTTP {http_status})",
                                ctx.node_id
                            ),
                        ));
                    }
                    if let Some(ref bv) = body_val
                        && let Some(he) = bv.get("hit_element")
                            && let Ok(parsed_hit) =
                                serde_json::from_value::<BroadcastHitElement>(he.clone())
                            {
                                hit_element = Some(parsed_hit);
                            }

                    let png = PreviewHostClient::new(&st.http_client, port)
                        .fetch_png()
                        .await;
                    let settle_ms = t_act.elapsed().as_millis() as u64;
                    if let Some(ref p) = png {
                        st.record_live_frame(&ctx.node_id, p).await;
                    }
                    let frame_sha256 = png.as_ref().map(|p| hex::encode(Sha256::digest(p)));

                    return Ok::<_, (StatusCode, Json<Value>)>((
                        BroadcastNodeReceipt {
                            node_id: ctx.node_id,
                            node_label: ctx.node_label,
                            driver: "live_preview_host".to_string(),
                            resolved_by,
                            mapped_gesture: mapped,
                            hit_element,
                            hit_mismatch: false,
                            dispatch_skew_ms,
                            settle_ms,
                            frame_sha256,
                        },
                        png,
                    ));
                }

                if let Some(ref udid) = ctx.simulator_udid {
                    let sess = st
                        .sim_sessions
                        .get_or_connect(udid)
                        .await
                        .map_err(|e| json_error(StatusCode::CONFLICT, format!("{e:#}")))?;
                    let (_g_rec, s_rec) = sess
                        .dispatch_gesture(mapped.to_sim_session_gesture(), settle_mode)
                        .await
                        .map_err(|e| json_error(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;

                    let (settle_ms, png) = match s_rec {
                        Some(sr) => {
                            let png_b = sess
                                .frame_to_png_bytes(&sr.frame)
                                .await
                                .ok()
                                .map(|b| b.to_vec());
                            (sr.waited_ms, png_b)
                        }
                        None => {
                            let png_b = sess
                                .latest_or_capture_frame(Duration::from_millis(250))
                                .await
                                .ok()
                                .and_then(|f| {
                                    if f.content_type == "image/png" {
                                        Some(f.bytes.to_vec())
                                    } else {
                                        None
                                    }
                                });
                            (0, png_b)
                        }
                    };
                    let frame_sha256 = png.as_ref().map(|p| hex::encode(Sha256::digest(p)));

                    return Ok((
                        BroadcastNodeReceipt {
                            node_id: ctx.node_id,
                            node_label: ctx.node_label,
                            driver: "simulator_session_axe".to_string(),
                            resolved_by,
                            mapped_gesture: mapped,
                            hit_element,
                            hit_mismatch: false,
                            dispatch_skew_ms,
                            settle_ms,
                            frame_sha256,
                        },
                        png,
                    ));
                }

                Err(json_error(
                    StatusCode::CONFLICT,
                    format!(
                        "node '{}' has neither a running preview host nor a bound simulator_udid",
                        ctx.node_id
                    ),
                ))
            }
        });

    let raw_results = futures_util::future::join_all(exec_futs)
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;

    let (mut receipts, frames): (Vec<_>, Vec<_>) = raw_results.into_iter().unzip();
    let hit_mismatch =
        annotate_hit_mismatches(&mut receipts, req.target_accessibility_id.as_deref());

    let panels: Vec<(BroadcastNodeReceipt, Option<Vec<u8>>)> =
        receipts.iter().cloned().zip(frames).collect();

    let (strip_png_path, strip_width_px, strip_height_px) =
        tokio::task::spawn_blocking(move || {
            compose_and_persist_broadcast_strip(&canvas_dir, &panels)
        })
        .await
        .map_err(|e| {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("broadcast strip task failed: {e}"),
            )
        })?
        .map_err(map_anyhow_error)?;

    let resp = GestureBroadcastResponse {
        ok: true,
        aligned_start_delay_ms: align_delay_ms,
        hit_mismatch,
        strip_png_path,
        strip_width_px,
        strip_height_px,
        nodes: receipts,
    };

    let out_val = serde_json::to_value(&resp).map_err(|e| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("serializing GestureBroadcastResponse failed: {e}"),
        )
    })?;
    Ok(Json(out_val))
}

pub(crate) async fn handle_get_broadcast_strip_png(
    State(state): State<CanvasServerState>,
) -> ApiResult<Response> {
    let canvas_dir = {
        let ws = state.workspace.lock().await;
        ws.canvas_dir().to_path_buf()
    };
    let png = read_latest_broadcast_strip_png(&canvas_dir)
        .map_err(|e| json_error(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(bytes_response("image/png", png))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn resolve_matrix_probe_client_probe_token_overrides_env_and_redacts_debug() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let mut captured_headers = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                captured_headers.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = br#"{"ok":true,"has_window":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
            }
            captured_headers
        });

        let (override_client, fallback_client) = {
            let mut env = xcloom_test_support::EnvGuard::new();
            env.set("XCLOOM_RUNNER_TOKEN", "env-fallback-token-999");

            let req_override: MatrixActRequest = serde_json::from_value(json!({
                "probe_port": port,
                "probe_token": "per-launch-override-secret-42"
            }))
            .expect("deserialize MatrixActRequest with probe_token");
            let dbg = format!("{req_override:?}");
            assert!(
                !dbg.contains("per-launch-override-secret-42"),
                "Debug output must redact probe_token: {dbg}"
            );
            assert!(
                dbg.contains("[REDACTED]"),
                "Debug output should indicate redacted probe_token: {dbg}"
            );

            let c1 = resolve_matrix_probe_client(&req_override, None, None)
                .expect("resolve with explicit probe_token");

            let req_blank: MatrixActRequest = serde_json::from_value(json!({
                "probe_port": port,
                "probe_token": "   \r\n "
            }))
            .expect("deserialize MatrixActRequest with blank probe_token");
            let c2 = resolve_matrix_probe_client(&req_blank, None, None)
                .expect("resolve with blank probe_token falls back to env");
            (c1, c2)
        };

        override_client
            .health()
            .await
            .expect("override client health");
        fallback_client
            .health()
            .await
            .expect("fallback client health");

        let headers = server.await.unwrap();
        assert_eq!(headers.len(), 2);
        assert!(
            headers[0].contains("Authorization: Bearer per-launch-override-secret-42\r\n"),
            "explicit probe_token must override XCLOOM_RUNNER_TOKEN on wire, got:\n{}",
            headers[0]
        );
        assert!(
            headers[0].contains("X-XCLoom-Token: per-launch-override-secret-42\r\n"),
            "explicit probe_token must reach X-XCLoom-Token header, got:\n{}",
            headers[0]
        );
        assert!(
            !headers[0].contains("env-fallback-token-999"),
            "env token must not leak when probe_token is provided, got:\n{}",
            headers[0]
        );
        assert!(
            headers[1].contains("Authorization: Bearer env-fallback-token-999\r\n"),
            "blank probe_token must preserve XCLOOM_RUNNER_TOKEN env fallback, got:\n{}",
            headers[1]
        );
    }
}
