use crate::motion_video::{
    ensure_simulator_is_booted, read_regular_file_nofollow_bounded,
    validate_explicit_simulator_udid, write_file_atomically_nofollow,
};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::watch;
use xcloom_sandbox::{
    compose_multi_surface_board, crop_rgba_region, BoardComposeOptions, BoardImageFormat,
    MultiSurfaceManifest, RgbaFrame as SandboxRgbaFrame, SurfaceCapture, SurfaceCompanionRecord,
    SurfaceFrameSet, SurfaceKind, SurfaceRect, SurfaceSlotStatus,
};

/// Multipart boundary used by `GET /api/canvas/nodes/:id/stream` (`multipart/x-mixed-replace`).
pub const MJPEG_BOUNDARY: &str = "xcloomframe";

/// 4-byte magic prefix for chunked binary frame streaming (`format=chunked`).
pub const CHUNKED_FRAME_MAGIC: &[u8; 4] = b"XCLF";
pub const CHUNKED_FRAME_VERSION: u8 = 1;
pub const MEDIA_KIND_JPEG: u8 = 1;
pub const MEDIA_KIND_PNG: u8 = 2;

/// Maximum encoded frame size accepted in a single live stream frame (`16 MiB`).
pub const MAX_LIVE_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum persisted PNG file size per companion surface (`32 MiB`).
pub const MAX_SURFACE_PNG_BYTES: u64 = 32 * 1024 * 1024;
/// Upper frame rate cap for focused-node live streaming.
pub const MAX_STREAM_TARGET_HZ: u8 = 60;
/// Default frame rate for focused-node live streaming (`axe` MJPEG streams up to 30 Hz; offscreen
/// `simctl` / live preview host polling scales up to 60 Hz).
pub const DEFAULT_STREAM_TARGET_HZ: u8 = 30;
/// Default JPEG quality passed to `axe stream-video`.
pub const DEFAULT_STREAM_JPEG_QUALITY: u8 = 75;

const JPEG_SOI: [u8; 2] = [0xff, 0xd8];
const JPEG_EOI: [u8; 2] = [0xff, 0xd9];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamFocusChange {
    pub focused_node_id: Option<String>,
    pub preempted_node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStreamStatus {
    pub max_concurrent_streams: usize,
    pub focused_node_id: Option<String>,
    pub active_stream_node_id: Option<String>,
    pub active_backend: Option<String>,
    pub target_rate_hz: Option<u8>,
    pub started_at: Option<String>,
    pub total_streams_started: u64,
    pub total_preemptions: u64,
}

struct ActiveStreamEntry {
    stream_id: u64,
    node_id: String,
    backend: String,
    target_rate_hz: u8,
    started_at: String,
    cancel_tx: watch::Sender<bool>,
}

struct CoordinatorInner {
    focused_node_id: Option<String>,
    active_stream: Option<ActiveStreamEntry>,
    total_streams_started: u64,
    total_preemptions: u64,
}

/// Enforces Canvas Tier 3 single-focused-node exclusive live streaming (`max_concurrent_streams == 1`).
///
/// Whenever a different node acquires focus or opens a live stream, any previously streaming node is
/// immediately cancelled so unfocused cards stay on static PNG / MP4 clips and 10+ branch nodes
/// never overload the host Mac.
#[derive(Clone)]
pub struct LiveStreamCoordinator {
    inner: Arc<StdMutex<CoordinatorInner>>,
    next_id: Arc<AtomicU64>,
}

impl Default for LiveStreamCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveStreamCoordinator {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(StdMutex::new(CoordinatorInner {
                focused_node_id: None,
                active_stream: None,
                total_streams_started: 0,
                total_preemptions: 0,
            })),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Set the single focused node (or `None` to pause all live streams), preempting any active
    /// stream belonging to a different node.
    pub fn focus_node(&self, node_id: Option<String>) -> StreamFocusChange {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut preempted_node_id = None;
        let should_cancel = match (&guard.active_stream, &node_id) {
            (Some(active), Some(target)) => active.node_id != *target,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if should_cancel && let Some(prev) = guard.active_stream.take() {
            preempted_node_id = Some(prev.node_id);
            guard.total_preemptions = guard.total_preemptions.saturating_add(1);
            if prev.cancel_tx.send(true).is_err() {
                // Stream consumer already disconnected.
            }
        }
        guard.focused_node_id = node_id.clone();
        StreamFocusChange {
            focused_node_id: node_id,
            preempted_node_id,
        }
    }

    /// Acquire the exclusive live stream slot for `node_id`, cancelling any prior stream immediately.
    pub fn acquire_stream(
        &self,
        node_id: &str,
        backend: &str,
        target_rate_hz: u8,
    ) -> (LiveStreamLease, Option<String>) {
        let stream_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mut preempted_node_id = None;

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = guard.active_stream.take() {
                if prev.node_id != node_id {
                    preempted_node_id = Some(prev.node_id);
                    guard.total_preemptions = guard.total_preemptions.saturating_add(1);
                }
                if prev.cancel_tx.send(true).is_err() {
                    // Prior stream consumer already exited.
                }
            }
            guard.focused_node_id = Some(node_id.to_string());
            guard.total_streams_started = guard.total_streams_started.saturating_add(1);
            guard.active_stream = Some(ActiveStreamEntry {
                stream_id,
                node_id: node_id.to_string(),
                backend: backend.to_string(),
                target_rate_hz,
                started_at: Utc::now().to_rfc3339(),
                cancel_tx,
            });
        }

        let lease = LiveStreamLease {
            coordinator: self.clone(),
            stream_id,
            cancel_rx,
        };
        (lease, preempted_node_id)
    }

    pub fn status(&self) -> LiveStreamStatus {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        LiveStreamStatus {
            max_concurrent_streams: 1,
            focused_node_id: guard.focused_node_id.clone(),
            active_stream_node_id: guard.active_stream.as_ref().map(|a| a.node_id.clone()),
            active_backend: guard.active_stream.as_ref().map(|a| a.backend.clone()),
            target_rate_hz: guard.active_stream.as_ref().map(|a| a.target_rate_hz),
            started_at: guard.active_stream.as_ref().map(|a| a.started_at.clone()),
            total_streams_started: guard.total_streams_started,
            total_preemptions: guard.total_preemptions,
        }
    }

    fn release_stream(&self, stream_id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .active_stream
            .as_ref()
            .is_some_and(|a| a.stream_id == stream_id)
        {
            guard.active_stream = None;
        }
    }
}

/// RAII lease for the active focused-node stream. Dropping it clears the coordinator slot.
pub struct LiveStreamLease {
    coordinator: LiveStreamCoordinator,
    stream_id: u64,
    cancel_rx: watch::Receiver<bool>,
}

impl LiveStreamLease {
    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    pub fn cancel_receiver(&self) -> watch::Receiver<bool> {
        self.cancel_rx.clone()
    }
}

impl Drop for LiveStreamLease {
    fn drop(&mut self) {
        self.coordinator.release_stream(self.stream_id);
    }
}

/// Format one frame as a `multipart/x-mixed-replace` part with explicit `Content-Length`.
pub fn format_mjpeg_part(content_type: &str, frame_bytes: &[u8]) -> Vec<u8> {
    let header = format!(
        "--{MJPEG_BOUNDARY}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        frame_bytes.len()
    );
    let mut out = Vec::with_capacity(header.len() + frame_bytes.len() + 2);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(frame_bytes);
    out.extend_from_slice(b"\r\n");
    out
}

/// Format one frame as a length-prefixed binary chunk (`XCLF` v1) for `format=chunked` clients.
pub fn format_chunked_binary_frame(
    media_kind: u8,
    timestamp_ms: u64,
    frame_bytes: &[u8],
) -> Vec<u8> {
    let payload_len = u32::try_from(frame_bytes.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(18 + frame_bytes.len());
    out.extend_from_slice(CHUNKED_FRAME_MAGIC);
    out.push(CHUNKED_FRAME_VERSION);
    out.push(media_kind);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&frame_bytes[..payload_len as usize]);
    out
}

/// Incremental byte scanner that extracts complete JPEG frames (`FF D8 .. FF D9`) from a raw
/// MJPEG byte stream (such as `axe stream-video --format mjpeg`).
#[derive(Debug, Default)]
pub struct MjpegFrameScanner {
    buf: Vec<u8>,
}

impl MjpegFrameScanner {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
        }
    }

    /// Feed raw bytes and return every complete JPEG frame extracted so far.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
        let mut frames = Vec::new();
        loop {
            let Some(soi) = find_two_bytes(&self.buf, JPEG_SOI) else {
                // Keep at most 1 trailing byte in case `0xFF` splits across chunks.
                if self.buf.len() > 1 {
                    let last = *self.buf.last().unwrap();
                    self.buf.clear();
                    if last == JPEG_SOI[0] {
                        self.buf.push(last);
                    }
                }
                break;
            };
            if soi > 0 {
                self.buf.drain(..soi);
            }
            if self.buf.len() > MAX_LIVE_FRAME_BYTES {
                // Guard against unbounded memory growth on corrupt streams.
                self.buf.clear();
                break;
            }
            let Some(rel_eoi) = find_two_bytes(&self.buf[2..], JPEG_EOI) else {
                break;
            };
            let end = 2 + rel_eoi + 2;
            let frame = self.buf[..end].to_vec();
            self.buf.drain(..end);
            frames.push(frame);
        }
        frames
    }
}

fn find_two_bytes(haystack: &[u8], needle: [u8; 2]) -> Option<usize> {
    haystack.windows(2).position(|w| w == needle)
}

/// RAII child process guard that kills the exact spawned child PID and reaps it on Drop.
pub struct KillChildOnDrop {
    child: Option<Child>,
}

impl KillChildOnDrop {
    pub fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    pub fn stdout_mut(&mut self) -> Option<&mut std::process::ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.as_mut())
    }

    pub fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for KillChildOnDrop {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

/// Locate the `axe` simulator HID & stream binary if installed on this Mac.
pub fn locate_axe_binary() -> Option<PathBuf> {
    for candidate in ["/opt/homebrew/bin/axe", "/usr/local/bin/axe"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("axe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Maximum frames per second accepted by `axe stream-video --fps`.
pub const AXE_MAX_STREAM_FPS: u8 = 30;

/// Build canonical `axe stream-video` CLI arguments for offscreen MJPEG streaming.
///
/// Shared by [`spawn_axe_mjpeg_stream`] and the Canvas HTTP streaming handler so both paths
/// stay identical and never drift.
pub fn axe_mjpeg_stream_args(udid: &str, target_rate_hz: u8, quality: u8) -> Vec<String> {
    let clamped_fps = target_rate_hz.clamp(1, AXE_MAX_STREAM_FPS);
    let clamped_quality = quality.clamp(10, 100);
    vec![
        "stream-video".to_string(),
        "--udid".to_string(),
        udid.to_string(),
        "--format".to_string(),
        "mjpeg".to_string(),
        "--fps".to_string(),
        clamped_fps.to_string(),
        "--quality".to_string(),
        clamped_quality.to_string(),
    ]
}

/// Spawn `axe stream-video` offscreen against an already-booted simulator (never activates Simulator.app).
pub fn spawn_axe_mjpeg_stream(
    udid: &str,
    target_rate_hz: u8,
    quality: u8,
) -> Result<KillChildOnDrop> {
    validate_explicit_simulator_udid(udid).map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure_simulator_is_booted(udid).map_err(|e| anyhow::anyhow!("{e}"))?;
    let axe = locate_axe_binary().context("`axe` binary not found in /opt/homebrew/bin or PATH")?;
    let args = axe_mjpeg_stream_args(udid, target_rate_hz, quality);
    let child = Command::new(axe)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning offscreen `axe stream-video` process")?;
    Ok(KillChildOnDrop::new(child))
}

/// Raw encoded image frame produced by any live streaming backend.
#[derive(Debug, Clone)]
pub struct RawStreamFrame {
    pub content_type: &'static str,
    pub media_kind: u8,
    pub bytes: Vec<u8>,
}

/// Single-slot drop-oldest mailbox for unbounded live streaming: slow clients always receive the
/// latest frame without accumulating lag or stalling the frame producer.
struct LatestFrameMailbox {
    state: std::sync::Mutex<LatestFrameState>,
    notify: tokio::sync::Notify,
}

struct LatestFrameState {
    latest: Option<bytes::Bytes>,
    dropped_frames: u64,
    closed: bool,
    receiver_alive: bool,
}

pub struct LatestFrameSender {
    inner: std::sync::Arc<LatestFrameMailbox>,
}

pub struct LatestFrameReceiver {
    inner: std::sync::Arc<LatestFrameMailbox>,
}

/// Create a drop-oldest single-slot frame channel for low-latency live streaming.
pub fn latest_frame_channel() -> (LatestFrameSender, LatestFrameReceiver) {
    let inner = std::sync::Arc::new(LatestFrameMailbox {
        state: std::sync::Mutex::new(LatestFrameState {
            latest: None,
            dropped_frames: 0,
            closed: false,
            receiver_alive: true,
        }),
        notify: tokio::sync::Notify::new(),
    });
    (
        LatestFrameSender {
            inner: std::sync::Arc::clone(&inner),
        },
        LatestFrameReceiver { inner },
    )
}

impl LatestFrameSender {
    /// Push the newest frame, overwriting (dropping) any unread older frame immediately.
    /// Returns `false` if the receiver has already been dropped.
    pub fn push_latest(&self, frame: bytes::Bytes) -> bool {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.receiver_alive || st.closed {
            return false;
        }
        if st.latest.replace(frame).is_some() {
            st.dropped_frames += 1;
        }
        drop(st);
        self.inner.notify.notify_one();
        true
    }

    pub fn is_closed(&self) -> bool {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        !st.receiver_alive || st.closed
    }

    pub fn dropped_frames(&self) -> u64 {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_frames
    }
}

impl Drop for LatestFrameSender {
    fn drop(&mut self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        drop(st);
        self.inner.notify.notify_waiters();
    }
}

impl LatestFrameReceiver {
    /// Await the latest available frame, returning `None` once the sender closes and drains.
    pub async fn recv_latest(&mut self) -> Option<bytes::Bytes> {
        loop {
            let notified = self.inner.notify.notified();
            {
                let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(frame) = st.latest.take() {
                    return Some(frame);
                }
                if st.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Convert this receiver into an Axum-compatible infallible byte stream.
    pub fn into_infallible_stream(
        self,
    ) -> impl futures_util::stream::Stream<
        Item = std::result::Result<bytes::Bytes, std::convert::Infallible>,
    > {
        futures_util::stream::unfold(self, |mut rx| async move {
            rx.recv_latest().await.map(|chunk| (Ok(chunk), rx))
        })
    }
}

impl Drop for LatestFrameReceiver {
    fn drop(&mut self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.receiver_alive = false;
        st.latest = None;
    }
}

/// Capture a single offscreen JPEG or PNG frame from an already-booted simulator via
/// `xcrun simctl io <udid> screenshot` (never activates or steals macOS window focus).
pub fn capture_simctl_frame_offscreen(udid: &str, image_type: &str) -> Result<Vec<u8>> {
    validate_explicit_simulator_udid(udid).map_err(|e| anyhow::anyhow!("{e}"))?;
    xcloom_sim::capture_simctl_image_bytes(udid, None, image_type)
}

/// Supported continuous gesture operations forwarded from Studio to a focused simulator or live host.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GestureKind {
    #[default]
    Tap,
    LongPress,
    Swipe,
    Drag,
    Scroll,
    Pinch,
    TouchDown,
    TouchMove,
    TouchUp,
}

impl GestureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tap => "tap",
            Self::LongPress => "long_press",
            Self::Swipe => "swipe",
            Self::Drag => "drag",
            Self::Scroll => "scroll",
            Self::Pinch => "pinch",
            Self::TouchDown => "touch_down",
            Self::TouchMove => "touch_move",
            Self::TouchUp => "touch_up",
        }
    }
}

/// Incoming continuous gesture request for `POST /api/canvas/nodes/:id/gesture` (and `/api/nodes/:id/gesture`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeGestureRequest {
    #[serde(default = "default_gesture_kind")]
    pub kind: GestureKind,
    /// Normalized start X in `0.0..=1.0` (mapped onto device viewport width in points).
    #[serde(default)]
    pub x: Option<f64>,
    /// Normalized start Y in `0.0..=1.0` (mapped onto device viewport height in points).
    #[serde(default)]
    pub y: Option<f64>,
    /// Normalized end X in `0.0..=1.0` for `swipe` / `drag`.
    #[serde(default)]
    pub end_x: Option<f64>,
    /// Normalized end Y in `0.0..=1.0` for `swipe` / `drag`.
    #[serde(default)]
    pub end_y: Option<f64>,
    /// Explicit device-point start X (overrides normalized `x` when supplied).
    #[serde(default)]
    pub x_pt: Option<f64>,
    /// Explicit device-point start Y (overrides normalized `y` when supplied).
    #[serde(default)]
    pub y_pt: Option<f64>,
    /// Explicit device-point end X.
    #[serde(default)]
    pub end_x_pt: Option<f64>,
    /// Explicit device-point end Y.
    #[serde(default)]
    pub end_y_pt: Option<f64>,
    /// Optional normalized `(0.0..=1.0, 0.0..=1.0)` intermediate waypoints for `drag` (`touch_move`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waypoints: Option<Vec<(f64, f64)>>,
    /// Optional explicit point intermediate waypoints for `drag` (`touch_move`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waypoints_pt: Option<Vec<(f64, f64)>>,
    /// Scroll delta in device points (or normalized fraction when `|delta| <= 1.0` and `delta_is_normalized: true`).
    #[serde(default)]
    pub delta_x: Option<f64>,
    #[serde(default)]
    pub delta_y: Option<f64>,
    #[serde(default)]
    pub delta_is_normalized: bool,
    /// Pinch scale factor (`> 1.0` zooms in / spreads outward, `< 1.0` zooms out / pinches inward).
    #[serde(default)]
    pub scale: Option<f64>,
    /// Pinch half-span radius in points (default `80.0pt`).
    #[serde(default)]
    pub spread_pt: Option<f64>,
    /// Gesture duration in milliseconds (`20..=5000`, default `180ms` for swipe/drag/scroll/pinch).
    #[serde(default)]
    pub duration_ms: Option<u64>,
    /// Optional explicit Simulator UDID (defaults to the node's bound `simulator_udid`).
    #[serde(default)]
    pub udid: Option<String>,
    /// Optional screen-settle mode (`none`, `first_change`, or `stable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle: Option<xcloom_sim::SettleMode>,
}

fn default_gesture_kind() -> GestureKind {
    GestureKind::Tap
}

/// Exact simulator device-point coordinates computed from a [`NodeGestureRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MappedSimulatorGesture {
    pub kind: GestureKind,
    pub start_x_pt: f64,
    pub start_y_pt: f64,
    pub end_x_pt: Option<f64>,
    pub end_y_pt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waypoints_pt: Option<Vec<(f64, f64)>>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinch_arms: Option<[(f64, f64, f64, f64); 2]>,
    pub viewport_width_pt: u32,
    pub viewport_height_pt: u32,
}

fn validate_norm_coord(name: &str, v: f64) -> Result<f64> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        bail!("normalized coordinate '{name}' must be finite in 0.0..=1.0 (got {v})");
    }
    Ok(v)
}

fn validate_pt_coord(name: &str, v: f64, max_pt: f64) -> Result<f64> {
    if !v.is_finite() || v < 0.0 || v > max_pt {
        bail!("point coordinate '{name}' must be finite in 0.0..={max_pt} (got {v})");
    }
    Ok(v)
}

fn resolve_coord(
    norm: Option<f64>,
    pt: Option<f64>,
    axis_name: &str,
    extent_pt: f64,
    default_norm: Option<f64>,
) -> Result<f64> {
    if let Some(p) = pt {
        return validate_pt_coord(axis_name, p, extent_pt);
    }
    if let Some(n) = norm {
        return Ok(validate_norm_coord(axis_name, n)? * extent_pt);
    }
    if let Some(def) = default_norm {
        return Ok(def * extent_pt);
    }
    bail!("missing required coordinate '{axis_name}' (supply normalized or *_pt)");
}

/// Map normalized Studio viewport coordinates (`0.0..=1.0`) or explicit points onto exact simulator
/// viewport points for `tap`, `swipe`, `drag`, `scroll`, `pinch`, `touch_down`, and `touch_up`.
pub fn map_gesture_to_simulator_points(
    req: &NodeGestureRequest,
    viewport_width_pt: u32,
    viewport_height_pt: u32,
) -> Result<MappedSimulatorGesture> {
    let w = f64::from(viewport_width_pt.max(1));
    let h = f64::from(viewport_height_pt.max(1));
    let default_center =
        matches!(req.kind, GestureKind::Scroll | GestureKind::Pinch).then_some(0.5);
    let start_x = resolve_coord(req.x, req.x_pt, "x", w, default_center)?;
    let start_y = resolve_coord(req.y, req.y_pt, "y", h, default_center)?;

    let duration_ms = match req.kind {
        GestureKind::Tap
        | GestureKind::TouchDown
        | GestureKind::TouchMove
        | GestureKind::TouchUp => req.duration_ms.unwrap_or(50).clamp(10, 5000),
        GestureKind::LongPress => req.duration_ms.unwrap_or(550).clamp(150, 10_000),
        GestureKind::Swipe | GestureKind::Drag | GestureKind::Scroll | GestureKind::Pinch => {
            req.duration_ms.unwrap_or(180).clamp(20, 5000)
        }
    };

    match req.kind {
        GestureKind::Tap
        | GestureKind::LongPress
        | GestureKind::TouchDown
        | GestureKind::TouchMove
        | GestureKind::TouchUp => Ok(MappedSimulatorGesture {
            kind: req.kind,
            start_x_pt: start_x,
            start_y_pt: start_y,
            end_x_pt: None,
            end_y_pt: None,
            waypoints_pt: None,
            duration_ms,
            pinch_arms: None,
            viewport_width_pt: viewport_width_pt.max(1),
            viewport_height_pt: viewport_height_pt.max(1),
        }),
        GestureKind::Swipe | GestureKind::Drag => {
            if let Some(ref explicit_wps) = req.waypoints_pt {
                if explicit_wps.len() < 2 {
                    bail!("drag waypoints_pt must contain at least 2 points");
                }
                let mut pts = Vec::with_capacity(explicit_wps.len());
                for &(wx, wy) in explicit_wps {
                    pts.push((
                        validate_pt_coord("waypoints_pt.x", wx, w)?,
                        validate_pt_coord("waypoints_pt.y", wy, h)?,
                    ));
                }
                let &(ex, ey) = pts.last().unwrap();
                return Ok(MappedSimulatorGesture {
                    kind: req.kind,
                    start_x_pt: pts[0].0,
                    start_y_pt: pts[0].1,
                    end_x_pt: Some(ex),
                    end_y_pt: Some(ey),
                    waypoints_pt: Some(pts),
                    duration_ms,
                    pinch_arms: None,
                    viewport_width_pt: viewport_width_pt.max(1),
                    viewport_height_pt: viewport_height_pt.max(1),
                });
            }
            if let Some(ref norm_wps) = req.waypoints {
                if norm_wps.len() < 2 {
                    bail!("drag waypoints must contain at least 2 normalized points");
                }
                let mut pts = Vec::with_capacity(norm_wps.len());
                for &(nx, ny) in norm_wps {
                    pts.push((
                        validate_norm_coord("waypoints.x", nx)? * w,
                        validate_norm_coord("waypoints.y", ny)? * h,
                    ));
                }
                let &(ex, ey) = pts.last().unwrap();
                return Ok(MappedSimulatorGesture {
                    kind: req.kind,
                    start_x_pt: pts[0].0,
                    start_y_pt: pts[0].1,
                    end_x_pt: Some(ex),
                    end_y_pt: Some(ey),
                    waypoints_pt: Some(pts),
                    duration_ms,
                    pinch_arms: None,
                    viewport_width_pt: viewport_width_pt.max(1),
                    viewport_height_pt: viewport_height_pt.max(1),
                });
            }
            let end_x = resolve_coord(req.end_x, req.end_x_pt, "end_x", w, None)?;
            let end_y = resolve_coord(req.end_y, req.end_y_pt, "end_y", h, None)?;
            Ok(MappedSimulatorGesture {
                kind: req.kind,
                start_x_pt: start_x,
                start_y_pt: start_y,
                end_x_pt: Some(end_x),
                end_y_pt: Some(end_y),
                waypoints_pt: (req.kind == GestureKind::Drag)
                    .then(|| vec![(start_x, start_y), (end_x, end_y)]),
                duration_ms,
                pinch_arms: None,
                viewport_width_pt: viewport_width_pt.max(1),
                viewport_height_pt: viewport_height_pt.max(1),
            })
        }
        GestureKind::Scroll => {
            let raw_dx = req.delta_x.unwrap_or(0.0);
            let raw_dy = req.delta_y.unwrap_or(0.0);
            if !raw_dx.is_finite() || !raw_dy.is_finite() {
                bail!("scroll delta_x/delta_y must be finite");
            }
            if raw_dx.abs() < 1e-6 && raw_dy.abs() < 1e-6 {
                bail!("scroll gesture requires non-zero delta_x or delta_y");
            }
            let dx_pt = if req.delta_is_normalized {
                raw_dx * w
            } else {
                raw_dx
            };
            let dy_pt = if req.delta_is_normalized {
                raw_dy * h
            } else {
                raw_dy
            };
            // Positive wheel delta_y scrolls content downward => touch drags upward (-dy_pt).
            let end_x = (start_x - dx_pt).clamp(0.0, w);
            let end_y = (start_y - dy_pt).clamp(0.0, h);
            Ok(MappedSimulatorGesture {
                kind: req.kind,
                start_x_pt: start_x,
                start_y_pt: start_y,
                end_x_pt: Some(end_x),
                end_y_pt: Some(end_y),
                waypoints_pt: None,
                duration_ms,
                pinch_arms: None,
                viewport_width_pt: viewport_width_pt.max(1),
                viewport_height_pt: viewport_height_pt.max(1),
            })
        }
        GestureKind::Pinch => {
            let scale = req.scale.unwrap_or(1.5);
            if !scale.is_finite() || scale <= 0.0 || (scale - 1.0).abs() < 1e-4 {
                bail!("pinch scale must be finite, > 0.0, and != 1.0 (got {scale})");
            }
            let spread = req.spread_pt.unwrap_or(80.0);
            if !spread.is_finite() || spread < 8.0 || spread > w.max(h) {
                bail!("pinch spread_pt must be finite and >= 8.0 (got {spread})");
            }
            let inner = (spread * 0.35).max(6.0);
            let outer = (spread * scale.clamp(0.25, 3.0)).clamp(inner + 8.0, w.min(h) * 0.45);
            let (r_start, r_end) = if scale > 1.0 {
                (inner, outer)
            } else {
                (outer, inner)
            };
            let arm1 = (
                (start_x - r_start).clamp(0.0, w),
                start_y,
                (start_x - r_end).clamp(0.0, w),
                start_y,
            );
            let arm2 = (
                (start_x + r_start).clamp(0.0, w),
                start_y,
                (start_x + r_end).clamp(0.0, w),
                start_y,
            );
            Ok(MappedSimulatorGesture {
                kind: req.kind,
                start_x_pt: start_x,
                start_y_pt: start_y,
                end_x_pt: Some(arm2.2),
                end_y_pt: Some(arm2.3),
                waypoints_pt: None,
                duration_ms,
                pinch_arms: Some([arm1, arm2]),
                viewport_width_pt: viewport_width_pt.max(1),
                viewport_height_pt: viewport_height_pt.max(1),
            })
        }
    }
}

impl MappedSimulatorGesture {
    /// Convert a mapped Canvas gesture into a serialized [`xcloom_sim::SimSessionGesture`].
    pub fn to_sim_session_gesture(&self) -> xcloom_sim::SimSessionGesture {
        match self.kind {
            GestureKind::Tap => xcloom_sim::SimSessionGesture::Tap {
                x_pt: self.start_x_pt,
                y_pt: self.start_y_pt,
            },
            GestureKind::LongPress => xcloom_sim::SimSessionGesture::LongPress {
                x_pt: self.start_x_pt,
                y_pt: self.start_y_pt,
                duration_ms: self.duration_ms,
            },
            GestureKind::Swipe => xcloom_sim::SimSessionGesture::Swipe {
                start_x_pt: self.start_x_pt,
                start_y_pt: self.start_y_pt,
                end_x_pt: self.end_x_pt.unwrap_or(self.start_x_pt),
                end_y_pt: self.end_y_pt.unwrap_or(self.start_y_pt),
                duration_ms: self.duration_ms,
            },
            GestureKind::Drag => {
                let wps = self.waypoints_pt.clone().unwrap_or_else(|| {
                    vec![
                        (self.start_x_pt, self.start_y_pt),
                        (
                            self.end_x_pt.unwrap_or(self.start_x_pt),
                            self.end_y_pt.unwrap_or(self.start_y_pt),
                        ),
                    ]
                });
                xcloom_sim::SimSessionGesture::Drag {
                    waypoints_pt: wps,
                    duration_ms: self.duration_ms,
                    steps: None,
                }
            }
            GestureKind::TouchDown => xcloom_sim::SimSessionGesture::TouchDown {
                x_pt: self.start_x_pt,
                y_pt: self.start_y_pt,
            },
            GestureKind::TouchMove => xcloom_sim::SimSessionGesture::TouchMove {
                x_pt: self.start_x_pt,
                y_pt: self.start_y_pt,
            },
            GestureKind::TouchUp => xcloom_sim::SimSessionGesture::TouchUp {
                x_pt: self.start_x_pt,
                y_pt: self.start_y_pt,
            },
            GestureKind::Scroll => xcloom_sim::SimSessionGesture::Scroll {
                start_x_pt: self.start_x_pt,
                start_y_pt: self.start_y_pt,
                delta_x_pt: self.start_x_pt - self.end_x_pt.unwrap_or(self.start_x_pt),
                delta_y_pt: self.start_y_pt - self.end_y_pt.unwrap_or(self.start_y_pt),
                duration_ms: self.duration_ms,
            },
            GestureKind::Pinch => xcloom_sim::SimSessionGesture::Pinch {
                arms: self.pinch_arms.unwrap_or([
                    (
                        self.start_x_pt,
                        self.start_y_pt,
                        self.start_x_pt,
                        self.start_y_pt,
                    ),
                    (
                        self.start_x_pt,
                        self.start_y_pt,
                        self.start_x_pt,
                        self.start_y_pt,
                    ),
                ]),
                duration_ms: self.duration_ms,
            },
        }
    }
}

/// Outcome of driving a continuous gesture against a real simulator or live preview host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GestureDispatchResult {
    pub driver: String,
    pub target_udid: Option<String>,
    pub mapped: MappedSimulatorGesture,
    pub command_summary: String,
}

/// Drive a real simulator HID gesture offscreen via `axe` without ever focusing Simulator.app.
pub fn dispatch_simulator_gesture(
    udid: &str,
    mapped: &MappedSimulatorGesture,
) -> Result<GestureDispatchResult> {
    validate_explicit_simulator_udid(udid).map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure_simulator_is_booted(udid).map_err(|e| anyhow::anyhow!("{e}"))?;
    let axe = locate_axe_binary()
        .context("`axe` CLI not found; install axe (`/opt/homebrew/bin/axe`) for offscreen simulator gesture forwarding")?;

    let dur_secs = format!("{:.3}", (mapped.duration_ms as f64) / 1000.0);
    let sx = format!("{:.1}", mapped.start_x_pt);
    let sy = format!("{:.1}", mapped.start_y_pt);

    let run_axe = |args: &[String]| -> Result<()> {
        let out = Command::new(&axe)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("spawning axe {:?}", args))?;
        if !out.status.success() {
            bail!(
                "axe {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    };

    let command_summary = match mapped.kind {
        GestureKind::Tap => {
            let args = vec![
                "tap".into(),
                "-x".into(),
                sx.clone(),
                "-y".into(),
                sy.clone(),
                "--udid".into(),
                udid.into(),
            ];
            run_axe(&args)?;
            format!("axe tap -x {sx} -y {sy}")
        }
        GestureKind::LongPress => {
            let args = vec![
                "touch".into(),
                "-x".into(),
                sx.clone(),
                "-y".into(),
                sy.clone(),
                "--down".into(),
                "--up".into(),
                "--delay".into(),
                dur_secs.clone(),
                "--udid".into(),
                udid.into(),
            ];
            run_axe(&args)?;
            format!("axe touch -x {sx} -y {sy} --down --up --delay {dur_secs}")
        }
        GestureKind::TouchDown => {
            let args = vec![
                "touch".into(),
                "-x".into(),
                sx.clone(),
                "-y".into(),
                sy.clone(),
                "--down".into(),
                "--udid".into(),
                udid.into(),
            ];
            run_axe(&args)?;
            format!("axe touch -x {sx} -y {sy} --down")
        }
        GestureKind::TouchMove => {
            let args = vec![
                "drag".into(),
                "--start-x".into(),
                sx.clone(),
                "--start-y".into(),
                sy.clone(),
                "--end-x".into(),
                sx.clone(),
                "--end-y".into(),
                sy.clone(),
                "--duration".into(),
                "0.04".into(),
                "--steps".into(),
                "4".into(),
                "--udid".into(),
                udid.into(),
            ];
            run_axe(&args)?;
            format!("axe touch_move -x {sx} -y {sy}")
        }
        GestureKind::TouchUp => {
            let args = vec![
                "touch".into(),
                "-x".into(),
                sx.clone(),
                "-y".into(),
                sy.clone(),
                "--up".into(),
                "--udid".into(),
                udid.into(),
            ];
            run_axe(&args)?;
            format!("axe touch -x {sx} -y {sy} --up")
        }
        GestureKind::Swipe | GestureKind::Drag | GestureKind::Scroll => {
            let ex = format!("{:.1}", mapped.end_x_pt.unwrap_or(mapped.start_x_pt));
            let ey = format!("{:.1}", mapped.end_y_pt.unwrap_or(mapped.start_y_pt));
            let args = vec![
                "swipe".into(),
                "--start-x".into(),
                sx.clone(),
                "--start-y".into(),
                sy.clone(),
                "--end-x".into(),
                ex.clone(),
                "--end-y".into(),
                ey.clone(),
                "--duration".into(),
                dur_secs.clone(),
                "--udid".into(),
                udid.into(),
            ];
            run_axe(&args)?;
            format!("axe swipe ({sx},{sy}) -> ({ex},{ey}) duration={dur_secs}s")
        }
        GestureKind::Pinch => {
            let arms = mapped
                .pinch_arms
                .context("pinch gesture missing mapped arms")?;
            // Execute opposing pinch sweeps concurrently against CoreSimulator HID without focusing UI.
            let mut children = Vec::with_capacity(2);
            for (x0, y0, x1, y1) in arms {
                let child = Command::new(&axe)
                    .args([
                        "swipe",
                        "--start-x",
                        &format!("{x0:.1}"),
                        "--start-y",
                        &format!("{y0:.1}"),
                        "--end-x",
                        &format!("{x1:.1}"),
                        "--end-y",
                        &format!("{y1:.1}"),
                        "--duration",
                        &dur_secs,
                        "--udid",
                        udid,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .context("spawning pinch arm swipe via axe")?;
                children.push(child);
            }
            for child in children {
                let out = child
                    .wait_with_output()
                    .context("waiting for pinch arm swipe")?;
                if !out.status.success() {
                    bail!(
                        "axe pinch arm failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
            format!(
                "axe pinch arms=[({:.1},{:.1})->({:.1},{:.1}), ({:.1},{:.1})->({:.1},{:.1})]",
                arms[0].0,
                arms[0].1,
                arms[0].2,
                arms[0].3,
                arms[1].0,
                arms[1].1,
                arms[1].2,
                arms[1].3
            )
        }
    };

    Ok(GestureDispatchResult {
        driver: "simulator_axe_hid".to_string(),
        target_udid: Some(udid.to_string()),
        mapped: mapped.clone(),
        command_summary,
    })
}

/// Request payload for `POST /api/canvas/nodes/:id/surfaces/capture`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CaptureSurfacesRequest {
    /// Explicit booted iOS Simulator UDID to capture offscreen (defaults to `node.simulator_udid`).
    #[serde(default)]
    pub udid: Option<String>,
    /// Optional app bundle ID to re-foreground after capturing SpringBoard Home/Widget surface.
    #[serde(default)]
    pub bundle_id: Option<String>,
    /// When capturing from a booted simulator, also navigate to SpringBoard Home screen (`axe button home`)
    /// to capture the real Home Widget companion surface offscreen.
    #[serde(default)]
    pub capture_home_widget: bool,
    /// When capturing from a booted simulator, crop the real Dynamic Island top pill strip from the
    /// captured simulator framebuffer (real captured pixels only; never fabricated).
    #[serde(default)]
    pub capture_dynamic_island_crop: bool,
    /// Optional base64-encoded PNG overrides for individual surfaces (for host/CI pipelines & tests).
    #[serde(default)]
    pub main_app_png_base64: Option<String>,
    #[serde(default)]
    pub dynamic_island_png_base64: Option<String>,
    #[serde(default)]
    pub lock_screen_live_activity_png_base64: Option<String>,
    #[serde(default)]
    pub home_widget_png_base64: Option<String>,
    /// Optional board padding in pixels (default `16`).
    #[serde(default)]
    pub padding: Option<u32>,
}

fn decode_png_bytes_to_sandbox_rgba(bytes: &[u8]) -> Result<SandboxRgbaFrame> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: (xcloom_sandbox::MAX_BOARD_PIXELS as usize).saturating_mul(4),
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().context("decoding surface PNG header")?;
    let info = reader.info();
    let width = info.width;
    let height = info.height;
    let out_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG output buffer size overflow"))?;
    let mut buf = vec![0u8; out_size];
    let frame_info = reader
        .next_frame(&mut buf)
        .context("decoding surface PNG pixel buffer")?;
    let data = &buf[..frame_info.buffer_size()];
    let pixel_count = (width as usize).saturating_mul(height as usize);
    let rgba = match frame_info.color_type {
        png::ColorType::Rgba => data[..pixel_count * 4].to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in data.as_chunks::<3>().0.iter().take(pixel_count) {
                out.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in data.as_chunks::<2>().0.iter().take(pixel_count) {
                out.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for &g in data.iter().take(pixel_count) {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => bail!("unsupported surface PNG color type {other:?}"),
    };
    SandboxRgbaFrame::new(width, height, rgba)
}

fn encode_sandbox_rgba_compressed_png(frame: &SandboxRgbaFrame) -> Result<Vec<u8>> {
    frame.validate()?;
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, frame.width, frame.height);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        // `png 0.18`'s `Compression::Fast` defaults to `Filter::Adaptive`; pin `Filter::Sub`
        // to preserve `png 0.17` frame-encoding latency and byte size on live captures.
        enc.set_compression(png::Compression::Fast);
        enc.set_filter(png::Filter::Sub);
        let mut writer = enc
            .write_header()
            .context("writing compressed surface PNG header")?;
        writer
            .write_image_data(&frame.rgba)
            .context("writing compressed surface PNG pixel data")?;
    }
    Ok(out)
}

fn decode_opt_base64_png(
    label: &str,
    raw: Option<&str>,
) -> Result<Option<(Vec<u8>, SandboxRgbaFrame)>> {
    let Some(encoded) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let bytes = BASE64_STANDARD
        .decode(encoded)
        .with_context(|| format!("invalid base64 PNG for surface '{label}'"))?;
    if bytes.len() as u64 > MAX_SURFACE_PNG_BYTES {
        bail!("surface '{label}' PNG exceeds maximum size ({MAX_SURFACE_PNG_BYTES} bytes)");
    }
    let rgba = decode_png_bytes_to_sandbox_rgba(&bytes)
        .with_context(|| format!("invalid PNG for surface '{label}'"))?;
    Ok(Some((bytes, rgba)))
}

/// Persist real captured multi-surface frames (App + Widget / Live Activity / Dynamic Island) and
/// their verified non-overlapping composite board under `<node_dir>/surfaces/`.
pub fn capture_node_multi_surface(
    node_dir: &Path,
    req: &CaptureSurfacesRequest,
    fallback_udid: Option<&str>,
) -> Result<MultiSurfaceManifest> {
    let effective_udid = req
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_udid.map(str::trim).filter(|s| !s.is_empty()));

    let mut main_pair = decode_opt_base64_png("main_app", req.main_app_png_base64.as_deref())?;
    let mut island_pair =
        decode_opt_base64_png("dynamic_island", req.dynamic_island_png_base64.as_deref())?;
    let lock_pair = decode_opt_base64_png(
        "lock_screen_live_activity",
        req.lock_screen_live_activity_png_base64.as_deref(),
    )?;
    let mut widget_pair =
        decode_opt_base64_png("home_widget", req.home_widget_png_base64.as_deref())?;

    let mut main_source: Option<String> = main_pair.as_ref().map(|_| "supplied_png".to_string());
    let mut island_source: Option<String> =
        island_pair.as_ref().map(|_| "supplied_png".to_string());
    let lock_source: Option<String> = lock_pair.as_ref().map(|_| "supplied_png".to_string());
    let mut widget_source: Option<String> =
        widget_pair.as_ref().map(|_| "supplied_png".to_string());

    if let Some(udid) = effective_udid {
        validate_explicit_simulator_udid(udid).map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure_simulator_is_booted(udid).map_err(|e| anyhow::anyhow!("{e}"))?;

        if main_pair.is_none() {
            let png = capture_simctl_frame_offscreen(udid, "png")?;
            let rgba = decode_png_bytes_to_sandbox_rgba(&png)?;
            main_pair = Some((png, rgba));
            main_source = Some("simulator_offscreen".to_string());
        }

        if island_pair.is_none()
            && req.capture_dynamic_island_crop
            && let Some((_, ref main_rgba)) = main_pair
            && main_rgba.width >= 300
            && main_rgba.height >= 400
        {
            // Crop the top Dynamic Island band from the real captured framebuffer.
            let crop_w = (main_rgba.width * 56 / 100).max(120).min(main_rgba.width);
            let crop_h = (main_rgba.height * 7 / 100).max(48).min(main_rgba.height);
            let crop_x = (main_rgba.width - crop_w) / 2;
            let crop_y = (main_rgba.height / 100).min(main_rgba.height.saturating_sub(crop_h));
            let cropped = crop_rgba_region(
                main_rgba,
                SurfaceRect {
                    x: crop_x,
                    y: crop_y,
                    width: crop_w,
                    height: crop_h,
                },
            )?;
            let crop_png = encode_sandbox_rgba_compressed_png(&cropped)?;
            island_pair = Some((crop_png, cropped));
            island_source = Some("simulator_framebuffer_crop".to_string());
        }

        if widget_pair.is_none()
            && req.capture_home_widget
            && let Some(axe) = locate_axe_binary()
        {
            let home_out = Command::new(&axe)
                .args(["button", "home", "--udid", udid])
                .stdin(Stdio::null())
                .output()
                .context("pressing simulator Home button via axe for home_widget surface")?;
            if home_out.status.success() {
                std::thread::sleep(std::time::Duration::from_millis(450));
                let home_png = capture_simctl_frame_offscreen(udid, "png")?;
                let home_rgba = decode_png_bytes_to_sandbox_rgba(&home_png)?;
                widget_pair = Some((home_png, home_rgba));
                widget_source = Some("simulator_springboard_home".to_string());

                if let Some(bid) = req
                    .bundle_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let relaunch = xcloom_core::simctl_runner::SimctlCommand::launch(udid, bid)
                        .output()
                        .with_context(|| format!("re-foregrounding '{bid}' on simulator {udid}"))?;
                    if !relaunch.status.success() {
                        bail!(
                            "failed re-foregrounding '{bid}' on simulator {udid}: {}",
                            String::from_utf8_lossy(&relaunch.stderr).trim()
                        );
                    }
                }
            }
        }
    }

    let surfaces_dir = node_dir.join("surfaces");
    fs::create_dir_all(&surfaces_dir)
        .with_context(|| format!("creating surfaces dir {}", surfaces_dir.display()))?;

    let mut frame_set = SurfaceFrameSet::all_unavailable("surface not captured in this session");
    if let Some((_, ref rgba)) = main_pair {
        frame_set.main_app = SurfaceCapture::Captured(rgba.clone());
    }
    if let Some((_, ref rgba)) = island_pair {
        frame_set.dynamic_island = SurfaceCapture::Captured(rgba.clone());
    }
    if let Some((_, ref rgba)) = lock_pair {
        frame_set.lock_screen_live_activity = SurfaceCapture::Captured(rgba.clone());
    }
    if let Some((_, ref rgba)) = widget_pair {
        frame_set.home_widget = SurfaceCapture::Captured(rgba.clone());
    }

    let board = compose_multi_surface_board(
        &frame_set,
        BoardComposeOptions {
            padding: req.padding.unwrap_or(16).min(128),
            background_rgba: [18, 18, 20, 255],
            format: BoardImageFormat::Rgba,
        },
    )?;

    let persist_surface = |kind: SurfaceKind,
                           pair: Option<&(Vec<u8>, SandboxRgbaFrame)>|
     -> Result<Option<(String, u32, u32)>> {
        if let Some((png_bytes, rgba)) = pair {
            let fname = format!("{}.png", kind.slug());
            write_file_atomically_nofollow(&surfaces_dir, &fname, png_bytes)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(Some((fname, rgba.width, rgba.height)))
        } else {
            Ok(None)
        }
    };

    let main_saved = persist_surface(SurfaceKind::MainApp, main_pair.as_ref())?;
    let island_saved = persist_surface(SurfaceKind::DynamicIsland, island_pair.as_ref())?;
    let lock_saved = persist_surface(SurfaceKind::LockScreenLiveActivity, lock_pair.as_ref())?;
    let widget_saved = persist_surface(SurfaceKind::HomeWidget, widget_pair.as_ref())?;

    let mut board_file_name = None;
    let mut board_width_px = None;
    let mut board_height_px = None;
    if let SurfaceCapture::Captured(ref comp) = board.composite {
        let board_png = encode_sandbox_rgba_compressed_png(comp)?;
        let fname = "board.png".to_string();
        write_file_atomically_nofollow(&surfaces_dir, &fname, &board_png)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        board_file_name = Some(fname);
        board_width_px = Some(comp.width);
        board_height_px = Some(comp.height);
    }

    let mut records = Vec::with_capacity(4);
    for slot in &board.slots {
        let (saved, source) = match slot.surface {
            SurfaceKind::MainApp => (main_saved.as_ref(), main_source.clone()),
            SurfaceKind::DynamicIsland => (island_saved.as_ref(), island_source.clone()),
            SurfaceKind::LockScreenLiveActivity => (lock_saved.as_ref(), lock_source.clone()),
            SurfaceKind::HomeWidget => (widget_saved.as_ref(), widget_source.clone()),
        };
        records.push(SurfaceCompanionRecord {
            surface: slot.surface,
            label: slot.surface.display_label().to_string(),
            status: slot.status.clone(),
            bounds_on_board: slot.bounds,
            width_px: saved.map(|(_, w, _)| *w),
            height_px: saved.map(|(_, _, h)| *h),
            file_name: saved.map(|(f, _, _)| f.clone()),
            source: if matches!(slot.status, SurfaceSlotStatus::Captured { .. }) {
                source
            } else {
                None
            },
        });
    }

    let manifest = MultiSurfaceManifest {
        captured_at: Utc::now().to_rfc3339(),
        simulator_udid: effective_udid.map(ToOwned::to_owned),
        captured_count: board.captured_count(),
        board_file_name,
        board_width_px,
        board_height_px,
        surfaces: records,
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).context("serializing multi-surface manifest")?;
    write_file_atomically_nofollow(&surfaces_dir, "manifest.json", &manifest_bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok(manifest)
}

/// Load a persisted multi-surface manifest for a node, if present.
pub fn load_node_surfaces_manifest(node_dir: &Path) -> Option<MultiSurfaceManifest> {
    let path = node_dir.join("surfaces").join("manifest.json");
    let bytes = read_regular_file_nofollow_bounded(&path, 2 * 1024 * 1024).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Read a single persisted companion surface PNG (or composite `board`) safely via `O_NOFOLLOW`.
pub fn read_node_surface_png(node_dir: &Path, surface_slug: &str) -> Result<Vec<u8>> {
    let fname = if surface_slug.eq_ignore_ascii_case("board") {
        "board.png".to_string()
    } else if let Some(kind) = SurfaceKind::from_slug(surface_slug) {
        format!("{}.png", kind.slug())
    } else {
        bail!(
            "unknown surface '{surface_slug}' (expected main_app, dynamic_island, lock_screen_live_activity, home_widget, or board)"
        );
    };
    let path = node_dir.join("surfaces").join(fname);
    read_regular_file_nofollow_bounded(&path, MAX_SURFACE_PNG_BYTES)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn coordinator_enforces_single_focused_stream_and_preempts_previous_node() {
        let coord = LiveStreamCoordinator::new();
        let (lease_a, prev_a) = coord.acquire_stream("node-a", "simulator_axe", 30);
        assert!(prev_a.is_none());
        assert!(!lease_a.is_cancelled());
        assert_eq!(coord.status().focused_node_id.as_deref(), Some("node-a"));
        assert_eq!(
            coord.status().active_stream_node_id.as_deref(),
            Some("node-a")
        );

        // Focusing/streaming node-b immediately cancels node-a's stream.
        let (lease_b, prev_b) = coord.acquire_stream("node-b", "simulator_axe", 60);
        assert_eq!(prev_b.as_deref(), Some("node-a"));
        assert!(lease_a.is_cancelled());
        assert!(!lease_b.is_cancelled());
        assert_eq!(
            coord.status().active_stream_node_id.as_deref(),
            Some("node-b")
        );
        assert_eq!(coord.status().total_preemptions, 1);

        // Clearing focus cancels node-b as well.
        let change = coord.focus_node(None);
        assert_eq!(change.preempted_node_id.as_deref(), Some("node-b"));
        assert!(lease_b.is_cancelled());
        assert!(coord.status().active_stream_node_id.is_none());
    }

    #[test]
    fn gesture_mapping_handles_tap_swipe_drag_scroll_pinch_and_rejects_invalid_coords() {
        let tap = map_gesture_to_simulator_points(
            &NodeGestureRequest {
                kind: GestureKind::Tap,
                x: Some(0.5),
                y: Some(0.25),
                end_x: None,
                end_y: None,
                x_pt: None,
                y_pt: None,
                end_x_pt: None,
                end_y_pt: None,
                delta_x: None,
                delta_y: None,
                delta_is_normalized: false,
                scale: None,
                spread_pt: None,
                duration_ms: None,
                udid: None,
                ..Default::default()
            },
            400,
            800,
        )
        .unwrap();
        assert!((tap.start_x_pt - 200.0).abs() < 1e-6);
        assert!((tap.start_y_pt - 200.0).abs() < 1e-6);

        let scroll = map_gesture_to_simulator_points(
            &NodeGestureRequest {
                kind: GestureKind::Scroll,
                x: Some(0.5),
                y: Some(0.5),
                end_x: None,
                end_y: None,
                x_pt: None,
                y_pt: None,
                end_x_pt: None,
                end_y_pt: None,
                delta_x: Some(0.0),
                delta_y: Some(120.0),
                delta_is_normalized: false,
                scale: None,
                spread_pt: None,
                duration_ms: Some(200),
                udid: None,
                ..Default::default()
            },
            400,
            800,
        )
        .unwrap();
        assert!((scroll.start_y_pt - 400.0).abs() < 1e-6);
        assert!((scroll.end_y_pt.unwrap() - 280.0).abs() < 1e-6);

        let pinch = map_gesture_to_simulator_points(
            &NodeGestureRequest {
                kind: GestureKind::Pinch,
                x: Some(0.5),
                y: Some(0.5),
                end_x: None,
                end_y: None,
                x_pt: None,
                y_pt: None,
                end_x_pt: None,
                end_y_pt: None,
                delta_x: None,
                delta_y: None,
                delta_is_normalized: false,
                scale: Some(1.6),
                spread_pt: Some(80.0),
                duration_ms: Some(250),
                udid: None,
                ..Default::default()
            },
            400,
            800,
        )
        .unwrap();
        let arms = pinch.pinch_arms.expect("pinch arms mapped");
        assert!(
            arms[0].2 < arms[0].0,
            "left arm spreads outward for scale > 1"
        );
        assert!(
            arms[1].2 > arms[1].0,
            "right arm spreads outward for scale > 1"
        );

        // Reject out-of-range normalized coordinate.
        assert!(map_gesture_to_simulator_points(
            &NodeGestureRequest {
                kind: GestureKind::Tap,
                x: Some(1.25),
                y: Some(0.5),
                end_x: None,
                end_y: None,
                x_pt: None,
                y_pt: None,
                end_x_pt: None,
                end_y_pt: None,
                delta_x: None,
                delta_y: None,
                delta_is_normalized: false,
                scale: None,
                spread_pt: None,
                duration_ms: None,
                udid: None,
                ..Default::default()
            },
            400,
            800,
        )
        .is_err());
    }

    #[test]
    fn mjpeg_and_chunked_binary_framing_roundtrip() {
        let jpeg = vec![0xff, 0xd8, 0x11, 0x22, 0x33, 0xff, 0xd9];
        let part = format_mjpeg_part("image/jpeg", &jpeg);
        let part_str = String::from_utf8_lossy(&part);
        assert!(part_str
            .starts_with("--xcloomframe\r\nContent-Type: image/jpeg\r\nContent-Length: 7\r\n\r\n"));

        let bin = format_chunked_binary_frame(MEDIA_KIND_JPEG, 42_000, &jpeg);
        assert_eq!(&bin[0..4], b"XCLF");
        assert_eq!(bin[4], 1);
        assert_eq!(bin[5], MEDIA_KIND_JPEG);
        assert_eq!(u64::from_be_bytes(bin[6..14].try_into().unwrap()), 42_000);
        assert_eq!(u32::from_be_bytes(bin[14..18].try_into().unwrap()), 7);
        assert_eq!(&bin[18..], jpeg.as_slice());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        #[test]
        fn prop_mjpeg_scanner_reassembles_frames_across_arbitrary_chunk_boundaries(
            payloads in proptest::collection::vec(proptest::collection::vec(0u8..0xfe, 1..40), 1..6),
            chunk_size in 1usize..17,
        ) {
            let mut stream = Vec::new();
            let mut expected = Vec::new();
            for p in payloads {
                let mut frame = Vec::with_capacity(p.len() + 4);
                frame.extend_from_slice(&JPEG_SOI);
                frame.extend_from_slice(&p);
                frame.extend_from_slice(&JPEG_EOI);
                stream.extend_from_slice(&frame);
                expected.push(frame);
            }
            let mut scanner = MjpegFrameScanner::new();
            let mut got = Vec::new();
            for chunk in stream.chunks(chunk_size) {
                got.extend(scanner.push(chunk));
            }
            prop_assert_eq!(got, expected);
        }

        #[test]
        fn prop_normalized_gesture_always_maps_inside_viewport(
            x in 0.0f64..=1.0,
            y in 0.0f64..=1.0,
            ex in 0.0f64..=1.0,
            ey in 0.0f64..=1.0,
            w in 100u32..=1200,
            h in 100u32..=1400,
        ) {
            let mapped = map_gesture_to_simulator_points(
                &NodeGestureRequest {
                    kind: GestureKind::Drag,
                    x: Some(x),
                    y: Some(y),
                    end_x: Some(ex),
                    end_y: Some(ey),
                    x_pt: None,
                    y_pt: None,
                    end_x_pt: None,
                    end_y_pt: None,
                    delta_x: None,
                    delta_y: None,
                    delta_is_normalized: false,
                    scale: None,
                    spread_pt: None,
                    duration_ms: Some(150),
                    udid: None,
                    ..Default::default()
                },
                w,
                h,
            )
            .unwrap();
            prop_assert!(mapped.start_x_pt >= 0.0 && mapped.start_x_pt <= f64::from(w));
            prop_assert!(mapped.start_y_pt >= 0.0 && mapped.start_y_pt <= f64::from(h));
            prop_assert!(mapped.end_x_pt.unwrap() >= 0.0 && mapped.end_x_pt.unwrap() <= f64::from(w));
            prop_assert!(mapped.end_y_pt.unwrap() >= 0.0 && mapped.end_y_pt.unwrap() <= f64::from(h));
        }
    }
}
