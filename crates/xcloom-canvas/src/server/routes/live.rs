//! Live node video streaming (MJPEG / chunked binary), single-focused-node preemption,
//! continuous gesture forwarding, and multi-surface capture routes.

use super::super::http_util::{json_error, map_anyhow_error, parse_required_json, ApiResult};
use super::super::state::CanvasServerState;
use super::frames::PreviewHostClient;
use crate::dag::{validate_node_id, CanvasEvent};
use crate::live_stream::{
    axe_mjpeg_stream_args, capture_node_multi_surface, capture_simctl_frame_offscreen,
    format_chunked_binary_frame, format_mjpeg_part, latest_frame_channel,
    load_node_surfaces_manifest, locate_axe_binary, map_gesture_to_simulator_points,
    read_node_surface_png, CaptureSurfacesRequest, LiveStreamLease, MjpegFrameScanner,
    NodeGestureRequest, RawStreamFrame, AXE_MAX_STREAM_FPS, DEFAULT_STREAM_JPEG_QUALITY,
    DEFAULT_STREAM_TARGET_HZ, MAX_STREAM_TARGET_HZ, MEDIA_KIND_JPEG, MEDIA_KIND_PNG,
    MJPEG_BOUNDARY,
};
use crate::motion_video::{ensure_simulator_is_booted, validate_explicit_simulator_udid};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, Instant};

pub(crate) fn router() -> Router<CanvasServerState> {
    Router::new()
        .route("/nodes/{id}/stream", get(handle_get_node_stream))
        .route("/nodes/{id}/focus", post(handle_post_node_focus))
        .route("/stream/status", get(handle_get_stream_status))
        .route("/nodes/{id}/gesture", post(handle_post_node_gesture))
        .route("/nodes/{id}/surfaces", get(handle_get_node_surfaces))
        .route(
            "/nodes/{id}/surfaces/capture",
            post(handle_post_node_surfaces_capture).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/nodes/{id}/surfaces/{surface}/frame.png",
            get(handle_get_node_surface_png),
        )
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct NodeStreamQuery {
    #[serde(default)]
    pub(crate) format: Option<String>,
    #[serde(default)]
    pub(crate) fps: Option<u8>,
    #[serde(default)]
    pub(crate) quality: Option<u8>,
    #[serde(default)]
    pub(crate) source: Option<String>,
    #[serde(default)]
    pub(crate) udid: Option<String>,
    #[serde(default)]
    pub(crate) max_frames: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct NodeFocusRequest {
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) reason: Option<String>,
    #[serde(default)]
    pub(crate) clear: bool,
}

pub(crate) async fn handle_get_stream_status(
    State(state): State<CanvasServerState>,
) -> Json<Value> {
    Json(json!({
        "ok": true,
        "stream": state.live_stream.status(),
    }))
}

pub(crate) async fn handle_post_node_focus(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: NodeFocusRequest = if body.is_empty() {
        NodeFocusRequest::default()
    } else {
        parse_required_json(&body)?
    };
    {
        let ws = state.workspace.lock().await;
        if ws.get_node(&id).is_none() {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                format!("node '{id}' not found"),
            ));
        }
    }
    let next_focus = if req.clear { None } else { Some(id.clone()) };
    let change = state.live_stream.focus_node(next_focus);
    state.emit(CanvasEvent::StreamFocusChanged {
        focused_node_id: change.focused_node_id.clone(),
        preempted_node_id: change.preempted_node_id.clone(),
    });
    Ok(Json(json!({
        "ok": true,
        "focused_node_id": change.focused_node_id,
        "preempted_node_id": change.preempted_node_id,
        "stream": state.live_stream.status(),
    })))
}

fn encode_stream_chunk(chunked_binary: bool, frame: &RawStreamFrame, started: Instant) -> Bytes {
    if chunked_binary {
        let ts_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Bytes::from(format_chunked_binary_frame(
            frame.media_kind,
            ts_ms,
            &frame.bytes,
        ))
    } else {
        Bytes::from(format_mjpeg_part(frame.content_type, &frame.bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StreamBackend {
    SimulatorAxe { udid: String, quality: u8 },
    SimulatorSimctl { udid: String },
    LiveHost { control_port: u16 },
}

/// Select the simulator streaming backend in `auto` mode.
///
/// Always prefers `axe stream-video` whenever `axe` is available (including `target_hz` 31..=60
/// and above — never inverting to per-frame `simctl io screenshot` subprocess spawning just
/// because a higher frame rate was requested). Falls back to `simctl` only when `axe` is absent.
pub(crate) fn select_auto_stream_backend(
    udid: String,
    quality: u8,
    _target_hz: u8,
    axe_available: bool,
) -> StreamBackend {
    if axe_available {
        StreamBackend::SimulatorAxe { udid, quality }
    } else {
        StreamBackend::SimulatorSimctl { udid }
    }
}

/// Unified asynchronous frame source implemented by all three live streaming backends.
pub(crate) trait FrameSource: Send + 'static {
    fn next_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Option<RawStreamFrame>> + Send + 'a>>;
}

struct AxeMjpegSource {
    _child: tokio::process::Child,
    stdout: tokio::process::ChildStdout,
    scanner: MjpegFrameScanner,
    pending: VecDeque<Vec<u8>>,
    buf: Vec<u8>,
}

impl AxeMjpegSource {
    /// Spawn `axe stream-video` via the shared canonical argument builder and verify immediate
    /// startup BEFORE HTTP 200 headers are committed.
    fn spawn(axe_bin: &Path, udid: &str, target_hz: u8, quality: u8) -> Result<Self, String> {
        let args = axe_mjpeg_stream_args(udid, target_hz, quality);
        let mut child = tokio::process::Command::new(axe_bin)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("failed to spawn `axe stream-video`: {e}"))?;

        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "`axe stream-video` exited immediately on startup with {status}"
            ));
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "`axe stream-video` stdout pipe was unavailable".to_string())?;

        Ok(Self {
            _child: child,
            stdout,
            scanner: MjpegFrameScanner::new(),
            pending: VecDeque::new(),
            buf: vec![0u8; 32 * 1024],
        })
    }
}

impl FrameSource for AxeMjpegSource {
    fn next_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Option<RawStreamFrame>> + Send + 'a>> {
        use tokio::io::AsyncReadExt;

        Box::pin(async move {
            loop {
                if let Some(jpeg) = self.pending.pop_front() {
                    return Some(RawStreamFrame {
                        content_type: "image/jpeg",
                        media_kind: MEDIA_KIND_JPEG,
                        bytes: jpeg,
                    });
                }
                match self.stdout.read(&mut self.buf).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => {
                        for jpeg in self.scanner.push(&self.buf[..n]) {
                            self.pending.push_back(jpeg);
                        }
                    }
                }
            }
        })
    }
}

struct SimctlPollingSource {
    udid: String,
    ticker: tokio::time::Interval,
    prefetched: Option<RawStreamFrame>,
}

impl SimctlPollingSource {
    async fn start(udid: String, target_hz: u8) -> Result<Self, String> {
        let cap_udid = udid.clone();
        let first =
            tokio::task::spawn_blocking(move || capture_simctl_frame_offscreen(&cap_udid, "jpeg"))
                .await
                .map_err(|e| format!("simctl initial frame capture task failed: {e}"))?
                .map_err(|e| format!("simctl stream startup failed: {e:#}"))?;

        let frame_period = Duration::from_secs_f64(1.0 / f64::from(target_hz));
        let mut ticker = tokio::time::interval(frame_period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick since we already prefetched frame #0.
        ticker.tick().await;

        Ok(Self {
            udid,
            ticker,
            prefetched: Some(RawStreamFrame {
                content_type: "image/jpeg",
                media_kind: MEDIA_KIND_JPEG,
                bytes: first,
            }),
        })
    }
}

impl FrameSource for SimctlPollingSource {
    fn next_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Option<RawStreamFrame>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(frame) = self.prefetched.take() {
                return Some(frame);
            }
            self.ticker.tick().await;
            let cap_udid = self.udid.clone();
            let jpeg = tokio::task::spawn_blocking(move || {
                capture_simctl_frame_offscreen(&cap_udid, "jpeg")
            })
            .await
            .ok()?
            .ok()?;
            Some(RawStreamFrame {
                content_type: "image/jpeg",
                media_kind: MEDIA_KIND_JPEG,
                bytes: jpeg,
            })
        })
    }
}

struct LiveHostPollingSource {
    client: reqwest::Client,
    control_port: u16,
    ticker: tokio::time::Interval,
    prefetched: Option<RawStreamFrame>,
}

impl LiveHostPollingSource {
    async fn start(
        client: reqwest::Client,
        control_port: u16,
        target_hz: u8,
    ) -> Result<Self, String> {
        let first = PreviewHostClient::new(&client, control_port)
            .fetch_png()
            .await
            .ok_or_else(|| {
                format!(
                    "live preview host on 127.0.0.1:{control_port} did not return a valid PNG frame on stream startup"
                )
            })?;

        let frame_period = Duration::from_secs_f64(1.0 / f64::from(target_hz));
        let mut ticker = tokio::time::interval(frame_period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;

        Ok(Self {
            client,
            control_port,
            ticker,
            prefetched: Some(RawStreamFrame {
                content_type: "image/png",
                media_kind: MEDIA_KIND_PNG,
                bytes: first,
            }),
        })
    }
}

impl FrameSource for LiveHostPollingSource {
    fn next_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Option<RawStreamFrame>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(frame) = self.prefetched.take() {
                return Some(frame);
            }
            self.ticker.tick().await;
            let png = PreviewHostClient::new(&self.client, self.control_port)
                .fetch_png()
                .await?;
            Some(RawStreamFrame {
                content_type: "image/png",
                media_kind: MEDIA_KIND_PNG,
                bytes: png,
            })
        })
    }
}

/// Unified pump driving any [`FrameSource`] with immediate preemption cancellation and
/// drop-oldest latest-frame delivery (unbounded live mode) or cancellation-aware bounded
/// delivery (`max_frames` mode).
///
/// Dropping `source` on exit immediately reaps child processes (`kill_on_drop(true)`).
pub(crate) fn spawn_frame_pump<S: FrameSource>(
    mut source: S,
    lease: LiveStreamLease,
    chunked_binary: bool,
    max_frames: Option<usize>,
) -> axum::body::Body {
    if let Some(cap) = max_frames {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, Infallible>>(4);
        tokio::spawn(async move {
            let _lease = lease;
            let mut cancel_rx = _lease.cancel_receiver();
            let started = Instant::now();
            let mut sent_frames: usize = 0;

            while sent_frames < cap {
                if *cancel_rx.borrow() || tx.is_closed() {
                    break;
                }
                let next = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    frame = source.next_frame() => frame,
                };
                let Some(frame) = next else {
                    break;
                };
                let chunk = encode_stream_chunk(chunked_binary, &frame, started);
                // Always select on cancellation around `send` so preemption can never block on a
                // stalled client and leak the child process!
                let send_ok = loop {
                    let mut permit_fut = std::pin::pin!(tx.reserve());
                    let maybe_permit = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                break false;
                            }
                            continue;
                        }
                        res = &mut permit_fut => res,
                    };
                    match maybe_permit {
                        Ok(permit) => {
                            permit.send(Ok(chunk));
                            break true;
                        }
                        Err(_) => break false,
                    }
                };
                if !send_ok {
                    break;
                }
                sent_frames += 1;
            }
        });
        axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
    } else {
        // Unbounded live stream: single-slot drop-oldest latest-frame channel guarantees a slow
        // client never accumulates lag and never stalls the producer / preemption cancellation!
        let (tx, rx) = latest_frame_channel();
        tokio::spawn(async move {
            let _lease = lease;
            let mut cancel_rx = _lease.cancel_receiver();
            let started = Instant::now();

            loop {
                if *cancel_rx.borrow() || tx.is_closed() {
                    break;
                }
                let next = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    frame = source.next_frame() => frame,
                };
                let Some(frame) = next else {
                    break;
                };
                let chunk = encode_stream_chunk(chunked_binary, &frame, started);
                if !tx.push_latest(chunk) {
                    break;
                }
            }
        });
        axum::body::Body::from_stream(rx.into_infallible_stream())
    }
}

pub(crate) async fn handle_get_node_stream(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<NodeStreamQuery>,
) -> ApiResult<Response> {
    validate_node_id(&id).map_err(map_anyhow_error)?;

    let target_hz = query
        .fps
        .unwrap_or(DEFAULT_STREAM_TARGET_HZ)
        .clamp(1, MAX_STREAM_TARGET_HZ);
    let quality = query
        .quality
        .unwrap_or(DEFAULT_STREAM_JPEG_QUALITY)
        .clamp(10, 100);
    let format_str = query
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mjpeg")
        .to_ascii_lowercase();
    let chunked_binary = match format_str.as_str() {
        "mjpeg" | "multipart" => false,
        "chunked" | "binary" => true,
        other => {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("unsupported stream format '{other}' (expected 'mjpeg' or 'chunked')"),
            ));
        }
    };
    let source_pref = query
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_ascii_lowercase();

    let (node_udid, node_port) = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (node.simulator_udid.clone(), node.control_port)
    };
    let warm_port = state.touch_node_host(&id).await.or(node_port);
    let effective_udid = query
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(node_udid);

    let backend = match source_pref.as_str() {
        "host" => {
            let port = warm_port.ok_or_else(|| {
                json_error(
                    StatusCode::CONFLICT,
                    format!(
                        "node '{id}' has no running preview host (boot one via POST /api/canvas/nodes/{id}/host/boot or bind a booted simulator UDID)"
                    ),
                )
            })?;
            StreamBackend::LiveHost { control_port: port }
        }
        "axe" | "simctl" | "auto" => {
            if let Some(udid) = effective_udid {
                validate_explicit_simulator_udid(&udid)
                    .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;
                let check_udid = udid.clone();
                tokio::task::spawn_blocking(move || ensure_simulator_is_booted(&check_udid))
                    .await
                    .map_err(|e| {
                        json_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("simulator check task failed: {e}"),
                        )
                    })?
                    .map_err(|e| json_error(StatusCode::CONFLICT, e.to_string()))?;

                if source_pref == "axe" {
                    if locate_axe_binary().is_none() {
                        return Err(json_error(
                            StatusCode::CONFLICT,
                            "source='axe' requested but `axe` binary was not found",
                        ));
                    }
                    StreamBackend::SimulatorAxe { udid, quality }
                } else if source_pref == "simctl" {
                    StreamBackend::SimulatorSimctl { udid }
                } else {
                    select_auto_stream_backend(
                        udid,
                        quality,
                        target_hz,
                        locate_axe_binary().is_some(),
                    )
                }
            } else if source_pref == "auto" {
                if let Some(port) = warm_port {
                    StreamBackend::LiveHost { control_port: port }
                } else {
                    return Err(json_error(
                        StatusCode::CONFLICT,
                        format!(
                            "live stream unavailable for node '{id}': bind a booted iOS Simulator UDID (PATCH /api/canvas/nodes/{id} or ?udid=<uuid>) or boot a live preview host"
                        ),
                    ));
                }
            } else {
                return Err(json_error(
                    StatusCode::CONFLICT,
                    format!(
                        "source='{source_pref}' requires a booted simulator UDID (bind simulator_udid on node '{id}' or pass ?udid=<uuid>)"
                    ),
                ));
            }
        }
        other => {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!(
                    "unsupported stream source '{other}' (expected auto, axe, simctl, or host)"
                ),
            ));
        }
    };

    let (backend_name, effective_hz) = match &backend {
        StreamBackend::SimulatorAxe { .. } => (
            "simulator_axe_mjpeg",
            target_hz.clamp(1, AXE_MAX_STREAM_FPS),
        ),
        StreamBackend::SimulatorSimctl { .. } => ("simulator_simctl_offscreen", target_hz),
        StreamBackend::LiveHost { .. } => ("live_preview_host", target_hz),
    };

    // Start and validate the backend BEFORE acquiring the stream slot or committing HTTP 200 OK,
    // so startup failures return an explicit 502 error instead of a silent empty 200 stream!
    enum StartedSource {
        Axe(Box<AxeMjpegSource>),
        Simctl(SimctlPollingSource),
        LiveHost(LiveHostPollingSource),
    }

    let started_source = match backend {
        StreamBackend::SimulatorAxe { udid, quality } => {
            let axe_bin = locate_axe_binary().ok_or_else(|| {
                json_error(
                    StatusCode::CONFLICT,
                    "cannot start simulator_axe_mjpeg stream: `axe` binary was not found",
                )
            })?;
            let src = AxeMjpegSource::spawn(&axe_bin, &udid, target_hz, quality)
                .map_err(|msg| json_error(StatusCode::BAD_GATEWAY, msg))?;
            StartedSource::Axe(Box::new(src))
        }
        StreamBackend::SimulatorSimctl { udid } => {
            let src = SimctlPollingSource::start(udid, target_hz)
                .await
                .map_err(|msg| json_error(StatusCode::BAD_GATEWAY, msg))?;
            StartedSource::Simctl(src)
        }
        StreamBackend::LiveHost { control_port } => {
            let src =
                LiveHostPollingSource::start(state.http_client.clone(), control_port, target_hz)
                    .await
                    .map_err(|msg| json_error(StatusCode::BAD_GATEWAY, msg))?;
            StartedSource::LiveHost(src)
        }
    };

    // Enforce single-focused-node exclusive streaming; any prior node's stream terminates immediately.
    let (lease, preempted_node_id) = state
        .live_stream
        .acquire_stream(&id, backend_name, target_hz);
    state.emit(CanvasEvent::StreamFocusChanged {
        focused_node_id: Some(id.clone()),
        preempted_node_id,
    });

    let max_frames = query.max_frames;
    let body = match started_source {
        StartedSource::Axe(src) => spawn_frame_pump(*src, lease, chunked_binary, max_frames),
        StartedSource::Simctl(src) => spawn_frame_pump(src, lease, chunked_binary, max_frames),
        StartedSource::LiveHost(src) => spawn_frame_pump(src, lease, chunked_binary, max_frames),
    };

    let content_type = if chunked_binary {
        "application/octet-stream".to_string()
    } else {
        format!("multipart/x-mixed-replace; boundary={MJPEG_BOUNDARY}")
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-xcloom-stream-backend",
        HeaderValue::from_static(backend_name),
    );
    headers.insert(
        "x-xcloom-stream-target-hz",
        HeaderValue::from_str(&target_hz.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("30")),
    );
    headers.insert(
        "x-xcloom-stream-effective-hz",
        HeaderValue::from_str(&effective_hz.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("30")),
    );

    Ok((StatusCode::OK, headers, body).into_response())
}

pub(crate) async fn handle_post_node_gesture(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: NodeGestureRequest = parse_required_json(&body)?;

    let (width_pt, height_pt, node_udid, node_port) = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        (
            node.env.width_pt,
            node.env.height_pt,
            node.simulator_udid.clone(),
            node.control_port,
        )
    };
    let warm_port = state.touch_node_host(&id).await.or(node_port);

    let mapped = map_gesture_to_simulator_points(&req, width_pt, height_pt)
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, e.to_string()))?;

    let effective_udid = req
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(node_udid);

    if let Some(udid) = effective_udid {
        let sess = state
            .sim_sessions
            .get_or_connect(&udid)
            .await
            .map_err(|e| json_error(StatusCode::CONFLICT, format!("{e:#}")))?;
        let settle = req.settle.unwrap_or(xcloom_sim::SettleMode::None);
        let (dispatch, settle_rec) = sess
            .dispatch_gesture(mapped.to_sim_session_gesture(), settle)
            .await
            .map_err(|e| json_error(StatusCode::CONFLICT, format!("{e:#}")))?;
        let settle_ms = settle_rec.as_ref().map(|s| s.waited_ms);

        return Ok(Json(json!({
            "ok": true,
            "node_id": id,
            "dispatched": true,
            "driver": dispatch.driver,
            "target_udid": dispatch.udid.as_str(),
            "gesture": mapped,
            "command_summary": dispatch.command_summary,
            "settle_ms": settle_ms,
        })));
    }

    if let Some(port) = warm_port {
        let sx = mapped.start_x_pt.round() as i64;
        let sy = mapped.start_y_pt.round() as i64;
        let host_op = mapped.kind.as_str();
        let payload = json!({
            "target": format!("@({sx},{sy})"),
            "op": host_op,
            "start_x": mapped.start_x_pt,
            "start_y": mapped.start_y_pt,
            "end_x": mapped.end_x_pt,
            "end_y": mapped.end_y_pt,
            "duration_ms": mapped.duration_ms,
        });
        let url = format!("http://127.0.0.1:{port}/act");
        let mut req_builder = state.http_client.post(url).json(&payload);
        if let Some(tok) = crate::hot_reload::resolve_hot_agent_token(port) {
            req_builder = req_builder.bearer_auth(tok);
        }
        let resp = req_builder.send().await.map_err(|e| {
            json_error(
                StatusCode::BAD_GATEWAY,
                format!("failed forwarding gesture to live preview host on port {port}: {e}"),
            )
        })?;
        let status = resp.status();
        let agent_response = resp.json::<Value>().await.ok();
        if !status.is_success() {
            return Err(json_error(
                StatusCode::BAD_GATEWAY,
                format!("live preview host rejected gesture with HTTP {status}"),
            ));
        }

        if let Some(png) = PreviewHostClient::new(&state.http_client, port)
            .fetch_png()
            .await
        {
            state.record_live_frame(&id, &png).await;
        }

        return Ok(Json(json!({
            "ok": true,
            "node_id": id,
            "dispatched": true,
            "driver": "live_preview_host",
            "target_udid": Value::Null,
            "gesture": mapped,
            "agent_response": agent_response,
        })));
    }

    Err(json_error(
        StatusCode::CONFLICT,
        format!(
            "gesture forwarding unavailable for node '{id}': bind a booted iOS Simulator UDID (simulator_udid) or boot a live preview host first"
        ),
    ))
}

pub(crate) async fn handle_get_node_surfaces(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let (node_dir, cached_manifest) = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        let dir = node
            .frame_png_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ws.canvas_dir().join("nodes").join(&id));
        (dir, node.surfaces.clone())
    };
    let manifest = cached_manifest.or_else(|| load_node_surfaces_manifest(&node_dir));
    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "manifest": manifest,
    })))
}

pub(crate) async fn handle_post_node_surfaces_capture(
    State(state): State<CanvasServerState>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let req: CaptureSurfacesRequest = if body.is_empty() {
        CaptureSurfacesRequest::default()
    } else {
        parse_required_json(&body)?
    };
    let (node_dir, fallback_udid) = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        let dir = node
            .frame_png_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ws.canvas_dir().join("nodes").join(&id));
        (dir, node.simulator_udid.clone())
    };

    let manifest = tokio::task::spawn_blocking(move || {
        capture_node_multi_surface(&node_dir, &req, fallback_udid.as_deref())
    })
    .await
    .map_err(|e| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("multi-surface capture task failed: {e}"),
        )
    })?
    .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("{e:#}")))?;

    let updated_node = {
        let mut ws = state.workspace.lock().await;
        let mut updated = None;
        if let Some(n_mut) = ws.get_node_mut(&id) {
            n_mut.surfaces = Some(manifest.clone());
            updated = Some(n_mut.clone());
        }
        ws.save().map_err(map_anyhow_error)?;
        updated
    };
    if let Some(ref node) = updated_node {
        state.emit(CanvasEvent::NodeUpdated { node: node.clone() });
    }

    Ok(Json(json!({
        "ok": true,
        "node_id": id,
        "manifest": manifest,
        "node": updated_node,
    })))
}

pub(crate) async fn handle_get_node_surface_png(
    State(state): State<CanvasServerState>,
    AxumPath((id, surface)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    validate_node_id(&id).map_err(map_anyhow_error)?;
    let node_dir = {
        let ws = state.workspace.lock().await;
        let node = ws
            .get_node(&id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("node '{id}' not found")))?;
        node.frame_png_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ws.canvas_dir().join("nodes").join(&id))
    };
    let png_bytes = read_node_surface_png(&node_dir, &surface)
        .map_err(|e| json_error(StatusCode::NOT_FOUND, e.to_string()))?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((StatusCode::OK, headers, png_bytes).into_response())
}
