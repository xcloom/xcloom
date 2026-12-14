//! Motion clip MP4 validation, symlink-safe storage, RFC 9110 Range serving, and simulator capture.
//!
//! Splits cleanly into:
//! - [`mp4`]: ISO BMFF box parsing, honest `mdhd`/`mvhd` metadata extraction, and completeness checks.
//! - [`store`]: `O_NOFOLLOW | O_NONBLOCK` bounded reads, atomic writes, temp cleanup, and byte-range slicing.
//! - [`capture`]: `simctl io recordVideo` orchestration, process-group `SIGINT`-first teardown, and watchdogs.

mod capture;
mod mp4;
mod store;

pub use capture::{
    ensure_simulator_is_booted, format_lock_recovery_hint, format_portable_recovery_cmd,
    record_sim_motion_clip, record_sim_motion_clip_with_cancel, validate_explicit_simulator_udid,
    validate_record_duration_secs,
};
pub use mp4::{validate_mp4_bytes, validate_recorded_clip_completeness};
pub use store::{
    evaluate_range_header, open_regular_file_nofollow, parse_single_byte_range,
    read_motion_video_slice, read_regular_file_nofollow_bounded, remove_regular_file_nofollow,
    write_file_atomically_nofollow,
};

use crate::dag::CanvasWorkspace;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Hard size cap for an attached or uploaded Canvas motion MP4 clip (16 MiB).
pub const MAX_MOTION_VIDEO_BYTES: u64 = 16 * 1024 * 1024;

/// HTTP body cap for `POST /api/canvas/nodes/:id/motion-video` (16 MiB + 64 KiB headroom).
pub const MAX_MOTION_VIDEO_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

/// Relative filename of a node's stored motion clip inside `.xcloom/canvas/nodes/<id>/`.
pub const MOTION_VIDEO_FILENAME: &str = "motion.mp4";

/// Per-node warning sidecar written when a recording is killed before `"Recording started"`
/// (for example via `SIGKILL` of `xcloom`) and the simulator recording lock may still be held.
pub const RECORD_LOCK_WARNING_FILENAME: &str = ".xcloom-record-lock-warning.json";

/// Minimum allowed recording duration in seconds for `record-clip`.
pub const MIN_RECORD_DURATION_SECS: u64 = 1;

/// Maximum allowed recording duration in seconds for `record-clip`.
pub const MAX_RECORD_DURATION_SECS: u64 = 15;

/// Warning persisted in `.xcloom/canvas/nodes/<id>/.xcloom-record-lock-warning.json` when a
/// previous recording may have left the simulator host recording lock held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordLockWarning {
    pub udid: String,
    pub recorded_at: String,
    pub warning: String,
    pub recovery_cmd: String,
}

/// Read an active [`RecordLockWarning`] for `node_id` if present (non-symlink regular file).
pub fn read_node_record_lock_warning(
    ws: &CanvasWorkspace,
    node_id: &str,
) -> Option<RecordLockWarning> {
    let dir = ws.node_dir_confined(node_id).ok()?;
    let path = dir.join(RECORD_LOCK_WARNING_FILENAME);
    let raw = read_regular_file_nofollow_bounded(&path, 64 * 1024).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Cooperative cancellation signal backed by an `AtomicBool` + `Condvar` for instant wakeup
/// without polling sleeps.
#[derive(Clone, Default)]
pub struct MotionRecordCancel {
    inner: Arc<(AtomicBool, Mutex<bool>, Condvar)>,
}

impl MotionRecordCancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.inner.0.store(true, Ordering::SeqCst);
        let mut flag = self.inner.1.lock().unwrap_or_else(|e| e.into_inner());
        *flag = true;
        self.inner.2.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.0.load(Ordering::SeqCst)
    }

    /// Wait up to `step` unless cancelled earlier. Returns `true` if cancelled.
    pub fn wait_step(&self, step: Duration) -> bool {
        if self.is_cancelled() {
            return true;
        }
        let guard = self.inner.1.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return true;
        }
        let (guard, _) = self
            .inner
            .2
            .wait_timeout_while(guard, step, |cancelled| !*cancelled)
            .unwrap_or_else(|e| e.into_inner());
        *guard || self.is_cancelled()
    }
}

/// RAII cancellation guard (for MCP request cancellation and CLI signal teardown): dropping it
/// before [`MotionCancelGuard::disarm`] triggers [`MotionRecordCancel::cancel`].
pub struct MotionCancelGuard {
    cancel: MotionRecordCancel,
    armed: bool,
}

/// Backwards-compatible alias for [`MotionCancelGuard`].
pub type CancelOnDrop = MotionCancelGuard;

impl MotionCancelGuard {
    pub fn new(cancel: MotionRecordCancel) -> Self {
        Self {
            cancel,
            armed: true,
        }
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for MotionCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
        }
    }
}

/// Metadata for a real MP4 motion clip attached to a `FrameNode`.
///
/// Stored on `FrameNode::motion_video` (`None` when absent; never fabricated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMotionVideo {
    pub path_rel: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    pub codec: String,
    pub recorded_at: String,
    pub source: String,
    /// Video track sample count parsed from `stsz` / `stts` (`None` if absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_count: Option<u32>,
    /// `true` when the video track contains exactly 1 encoded frame (static screen capture).
    #[serde(default)]
    pub is_static_frame: bool,
}

/// Honest metadata extracted from real ISO BMFF (`ftyp` + `moov`) boxes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMp4Metadata {
    /// Video track media duration from `mdhd` (preferred over edit-list inflated `mvhd`), falling
    /// back to `mvhd` only when no video track `mdhd` duration is present.
    pub duration_ms: Option<u64>,
    /// Movie header (`mvhd`) duration when present.
    pub mvhd_duration_ms: Option<u64>,
    /// Video track media header (`mdhd`) duration when present.
    pub media_duration_ms: Option<u64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub codec: String,
    pub frame_count: Option<u32>,
    pub is_static_frame: bool,
}

/// Typed error for motion video validation, file I/O, and HTTP Range serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MotionVideoError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    PayloadTooLarge(String),
    RangeNotSatisfiable { total_len: u64, message: String },
    Internal(String),
}

impl std::fmt::Display for MotionVideoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(m)
            | Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::PayloadTooLarge(m)
            | Self::Internal(m) => f.write_str(m),
            Self::RangeNotSatisfiable { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for MotionVideoError {}

/// A validated byte slice read from a node's `motion.mp4`, ready for HTTP `200` or `206` responses.
#[derive(Debug, Clone)]
pub struct MotionVideoSlice {
    pub bytes: Vec<u8>,
    pub total_len: u64,
    pub partial_range: Option<(u64, u64)>,
}

/// Construct a `NodeMotionVideo` metadata record from validated MP4 bytes and parsed metadata.
pub(crate) fn build_node_motion_video_meta(
    node_id: &str,
    byte_len: u64,
    parsed: ParsedMp4Metadata,
    source: &str,
) -> NodeMotionVideo {
    NodeMotionVideo {
        path_rel: format!("nodes/{node_id}/{MOTION_VIDEO_FILENAME}"),
        bytes: byte_len,
        duration_ms: parsed.duration_ms,
        width: parsed.width,
        height: parsed.height,
        codec: parsed.codec,
        recorded_at: Utc::now().to_rfc3339(),
        source: source.to_string(),
        frame_count: parsed.frame_count,
        is_static_frame: parsed.is_static_frame,
    }
}

#[cfg(test)]
#[path = "../motion_video_tests.rs"]
pub(crate) mod test_helpers;

#[cfg(test)]
mod tests;
