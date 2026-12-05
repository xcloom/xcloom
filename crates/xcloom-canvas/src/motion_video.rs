use crate::dag::{validate_node_id, CanvasWorkspace};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
#[cfg(unix)]
use xcloom_core::process_guard::{
    is_process_alive, signal_process_group_and_pid, ParentDeathWatchdog, ParentDeathWatchdogSpec,
    WatchdogAction,
};

/// Hard size cap for an attached or uploaded Canvas motion MP4 clip (16 MiB).
pub const MAX_MOTION_VIDEO_BYTES: u64 = 16 * 1024 * 1024;

/// HTTP body cap for `POST /api/canvas/nodes/:id/motion-video` (16 MiB + 64 KiB headroom).
pub const MAX_MOTION_VIDEO_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

/// Relative filename of a node's stored motion clip inside `.xcloom/canvas/nodes/<id>/`.
pub const MOTION_VIDEO_FILENAME: &str = "motion.mp4";

/// Per-node warning sidecar written when a recording is killed before `"Recording started"`
/// (for example via `SIGKILL` of `xcloom`) and the simulator recording lock may still be held.
pub const RECORD_LOCK_WARNING_FILENAME: &str = ".xcloom-record-lock-warning.json";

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

/// Minimum allowed recording duration in seconds for `record-clip`.
pub const MIN_RECORD_DURATION_SECS: u64 = 1;

/// Maximum allowed recording duration in seconds for `record-clip`.
pub const MAX_RECORD_DURATION_SECS: u64 = 15;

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
/// before [`CancelOnDrop::disarm`] triggers [`MotionRecordCancel::cancel`].
pub struct CancelOnDrop {
    cancel: MotionRecordCancel,
    armed: bool,
}

impl CancelOnDrop {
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

impl Drop for CancelOnDrop {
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

/// Validate MP4 bytes strictly via ISO BMFF top-level box inspection.
///
/// Requires:
/// - non-empty payload `<= 16 MiB`
/// - clean, non-truncated ISO BMFF box framing from byte 0 to EOF
/// - both a valid `ftyp` box and a `moov` box
///
/// Extracts honest video track `mdhd` media duration (falling back to `mvhd` only when no video
/// track `mdhd` is present, avoiding edit-list inflation on static 1-frame captures), sample
/// count from `stsz`/`stts`, video dimensions from `stsd`/`tkhd`, and codec FourCC from `stsd`.
pub fn validate_mp4_bytes(
    bytes: &[u8],
) -> std::result::Result<ParsedMp4Metadata, MotionVideoError> {
    if bytes.is_empty() {
        return Err(MotionVideoError::BadRequest(
            "motion video payload is empty".to_string(),
        ));
    }
    if (bytes.len() as u64) > MAX_MOTION_VIDEO_BYTES {
        return Err(MotionVideoError::PayloadTooLarge(format!(
            "motion video ({} bytes) exceeds maximum allowed size of {} bytes (16 MiB)",
            bytes.len(),
            MAX_MOTION_VIDEO_BYTES
        )));
    }

    let mut offset: usize = 0;
    let mut saw_ftyp = false;
    let mut saw_moov = false;
    let mut moov_payload: Option<&[u8]> = None;

    while offset < bytes.len() {
        let (box_type, payload, next_offset) = parse_bmff_box(bytes, offset)?;
        if !is_printable_fourcc(box_type) {
            return Err(MotionVideoError::BadRequest(format!(
                "invalid MP4 box type at byte offset {offset}"
            )));
        }
        if box_type == *b"ftyp" {
            if payload.len() < 8
                || !is_printable_fourcc([payload[0], payload[1], payload[2], payload[3]])
            {
                return Err(MotionVideoError::BadRequest(
                    "invalid MP4 `ftyp` box (missing major brand/minor version)".to_string(),
                ));
            }
            saw_ftyp = true;
        } else if box_type == *b"moov" {
            if payload.is_empty() {
                return Err(MotionVideoError::BadRequest(
                    "invalid MP4 `moov` box (empty)".to_string(),
                ));
            }
            saw_moov = true;
            if moov_payload.is_none() {
                moov_payload = Some(payload);
            }
        }
        offset = next_offset;
    }

    if !saw_ftyp {
        return Err(MotionVideoError::BadRequest(
            "invalid MP4: missing required `ftyp` box".to_string(),
        ));
    }
    if !saw_moov {
        return Err(MotionVideoError::BadRequest(
            "invalid MP4: missing required `moov` box (file may be truncated or unfinalized)"
                .to_string(),
        ));
    }

    let mut mvhd_duration_ms: Option<u64> = None;
    let mut video_track: Option<ParsedVideoTrack> = None;

    if let Some(moov) = moov_payload {
        inspect_moov_boxes(moov, &mut mvhd_duration_ms, &mut video_track);
    }

    let media_duration_ms = video_track.as_ref().and_then(|t| t.media_duration_ms);
    let duration_ms = media_duration_ms.or(mvhd_duration_ms);
    let width = video_track.as_ref().and_then(|t| t.width);
    let height = video_track.as_ref().and_then(|t| t.height);
    let codec = video_track
        .as_ref()
        .and_then(|t| t.codec.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let frame_count = video_track.as_ref().and_then(|t| t.frame_count);
    let is_static_frame = frame_count == Some(1);

    Ok(ParsedMp4Metadata {
        duration_ms,
        mvhd_duration_ms,
        media_duration_ms,
        width,
        height,
        codec,
        frame_count,
        is_static_frame,
    })
}

#[derive(Debug, Default)]
struct ParsedVideoTrack {
    is_video_handler: bool,
    media_duration_ms: Option<u64>,
    width: Option<u32>,
    height: Option<u32>,
    codec: Option<String>,
    frame_count: Option<u32>,
}

fn is_printable_fourcc(tag: [u8; 4]) -> bool {
    tag.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

fn parse_bmff_box(
    buf: &[u8],
    offset: usize,
) -> std::result::Result<([u8; 4], &[u8], usize), MotionVideoError> {
    if offset + 8 > buf.len() {
        return Err(MotionVideoError::BadRequest(format!(
            "truncated MP4 box header at byte offset {offset}"
        )));
    }
    let size32 = u32::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]);
    let box_type = [
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ];

    let (header_len, box_end) = if size32 == 1 {
        if offset + 16 > buf.len() {
            return Err(MotionVideoError::BadRequest(format!(
                "truncated MP4 64-bit box header at byte offset {offset}"
            )));
        }
        let size64 = u64::from_be_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
            buf[offset + 12],
            buf[offset + 13],
            buf[offset + 14],
            buf[offset + 15],
        ]);
        if size64 < 16 {
            return Err(MotionVideoError::BadRequest(format!(
                "invalid MP4 64-bit box size {size64} at byte offset {offset}"
            )));
        }
        let size_usize = usize::try_from(size64).map_err(|_| {
            MotionVideoError::BadRequest(format!(
                "MP4 64-bit box size overflow at byte offset {offset}"
            ))
        })?;
        let end = offset.checked_add(size_usize).ok_or_else(|| {
            MotionVideoError::BadRequest(format!("MP4 box offset overflow at byte offset {offset}"))
        })?;
        (16usize, end)
    } else if size32 == 0 {
        (8usize, buf.len())
    } else if size32 < 8 {
        return Err(MotionVideoError::BadRequest(format!(
            "invalid MP4 box size {size32} at byte offset {offset}"
        )));
    } else {
        let end = offset.checked_add(size32 as usize).ok_or_else(|| {
            MotionVideoError::BadRequest(format!("MP4 box offset overflow at byte offset {offset}"))
        })?;
        (8usize, end)
    };

    if box_end > buf.len() || offset + header_len > box_end {
        return Err(MotionVideoError::BadRequest(format!(
            "truncated MP4 box at byte offset {offset} (declared end {box_end} > {} bytes)",
            buf.len()
        )));
    }

    Ok((box_type, &buf[offset + header_len..box_end], box_end))
}

fn inspect_moov_boxes(
    moov: &[u8],
    mvhd_duration_ms: &mut Option<u64>,
    video_track: &mut Option<ParsedVideoTrack>,
) {
    let mut off = 0usize;
    while off < moov.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(moov, off) else {
            break;
        };
        if tag == *b"mvhd" && mvhd_duration_ms.is_none() {
            *mvhd_duration_ms = parse_mvhd_or_mdhd_duration_ms(payload);
        } else if tag == *b"trak" {
            let candidate = inspect_trak_boxes(payload);
            let is_video = candidate.is_video_handler || candidate.codec.is_some();
            if is_video {
                if video_track.as_ref().is_none_or(|cur| !cur.is_video_handler) {
                    *video_track = Some(candidate);
                }
            } else if video_track.is_none()
                && (candidate.width.is_some()
                    || candidate.media_duration_ms.is_some()
                    || candidate.frame_count.is_some())
            {
                *video_track = Some(candidate);
            }
        }
        off = next;
    }
}

/// Parse `timescale` and `duration` from either `mvhd` or `mdhd` (both share the exact same
/// version 0/1 header offsets for `creation_time`, `modification_time`, `timescale`, `duration`).
fn parse_mvhd_or_mdhd_duration_ms(payload: &[u8]) -> Option<u64> {
    let version = *payload.first()?;
    let (timescale, duration): (u32, u64) = match version {
        0 => {
            if payload.len() < 20 {
                return None;
            }
            let ts = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
            let dur = u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]);
            if dur == u32::MAX {
                return None;
            }
            (ts, u64::from(dur))
        }
        1 => {
            if payload.len() < 32 {
                return None;
            }
            let ts = u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]);
            let dur = u64::from_be_bytes([
                payload[24],
                payload[25],
                payload[26],
                payload[27],
                payload[28],
                payload[29],
                payload[30],
                payload[31],
            ]);
            if dur == u64::MAX {
                return None;
            }
            (ts, dur)
        }
        _ => return None,
    };

    if timescale == 0 || duration == 0 {
        return None;
    }
    let ts128 = u128::from(timescale);
    let ms = (u128::from(duration).saturating_mul(1000) + ts128 / 2) / ts128;
    u64::try_from(ms).ok()
}

fn inspect_trak_boxes(trak: &[u8]) -> ParsedVideoTrack {
    let mut track = ParsedVideoTrack::default();
    let mut tkhd_dims: Option<(u32, u32)> = None;
    let mut stsd_dims: Option<(u32, u32)> = None;
    let mut mdhd_timescale: Option<u32> = None;
    let mut stts_total_delta: Option<u64> = None;
    let mut stts_count: Option<u32> = None;
    let mut stsz_count: Option<u32> = None;

    let mut off = 0usize;
    while off < trak.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(trak, off) else {
            break;
        };
        if tag == *b"tkhd" {
            tkhd_dims = parse_tkhd_dimensions(payload);
        } else if tag == *b"mdia" {
            inspect_mdia_boxes(
                payload,
                &mut track.is_video_handler,
                &mut track.media_duration_ms,
                &mut mdhd_timescale,
                &mut stsd_dims,
                &mut track.codec,
                &mut stsz_count,
                &mut stts_count,
                &mut stts_total_delta,
            );
        }
        off = next;
    }

    if let Some((w, h)) = stsd_dims.or(tkhd_dims) {
        track.width = Some(w);
        track.height = Some(h);
    }
    track.frame_count = stsz_count.or(stts_count);
    if track.media_duration_ms.is_none()
        && let (Some(ts), Some(total_delta)) = (mdhd_timescale, stts_total_delta)
        && ts > 0
        && total_delta > 0
    {
        let ts128 = u128::from(ts);
        let ms = (u128::from(total_delta).saturating_mul(1000) + ts128 / 2) / ts128;
        track.media_duration_ms = u64::try_from(ms).ok();
    }
    track
}

fn parse_tkhd_dimensions(payload: &[u8]) -> Option<(u32, u32)> {
    let version = *payload.first()?;
    let (w_off, h_off) = match version {
        0 => (76usize, 80usize),
        1 => (88usize, 92usize),
        _ => return None,
    };
    if payload.len() < h_off + 4 {
        return None;
    }
    let w_fixed = u32::from_be_bytes([
        payload[w_off],
        payload[w_off + 1],
        payload[w_off + 2],
        payload[w_off + 3],
    ]);
    let h_fixed = u32::from_be_bytes([
        payload[h_off],
        payload[h_off + 1],
        payload[h_off + 2],
        payload[h_off + 3],
    ]);
    let w = w_fixed >> 16;
    let h = h_fixed >> 16;
    if w > 0 && h > 0 {
        Some((w, h))
    } else {
        None
    }
}

fn parse_mdhd_timescale(payload: &[u8]) -> Option<u32> {
    let version = *payload.first()?;
    let off = match version {
        0 => 12usize,
        1 => 20usize,
        _ => return None,
    };
    if payload.len() < off + 4 {
        return None;
    }
    let ts = u32::from_be_bytes([
        payload[off],
        payload[off + 1],
        payload[off + 2],
        payload[off + 3],
    ]);
    (ts > 0).then_some(ts)
}

#[allow(clippy::too_many_arguments)]
fn inspect_mdia_boxes(
    mdia: &[u8],
    is_video_handler: &mut bool,
    media_duration_ms: &mut Option<u64>,
    mdhd_timescale: &mut Option<u32>,
    stsd_dims: &mut Option<(u32, u32)>,
    codec: &mut Option<String>,
    stsz_count: &mut Option<u32>,
    stts_count: &mut Option<u32>,
    stts_total_delta: &mut Option<u64>,
) {
    let mut off = 0usize;
    while off < mdia.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(mdia, off) else {
            break;
        };
        if tag == *b"mdhd" {
            if media_duration_ms.is_none() {
                *media_duration_ms = parse_mvhd_or_mdhd_duration_ms(payload);
            }
            if mdhd_timescale.is_none() {
                *mdhd_timescale = parse_mdhd_timescale(payload);
            }
        } else if tag == *b"hdlr" {
            // FullBox: 4 bytes version/flags + 4 bytes pre_defined + 4 bytes handler_type
            if payload.len() >= 12 && &payload[8..12] == b"vide" {
                *is_video_handler = true;
            }
        } else if tag == *b"minf" {
            inspect_minf_boxes(
                payload,
                stsd_dims,
                codec,
                stsz_count,
                stts_count,
                stts_total_delta,
            );
        }
        off = next;
    }
}

fn inspect_minf_boxes(
    minf: &[u8],
    stsd_dims: &mut Option<(u32, u32)>,
    codec: &mut Option<String>,
    stsz_count: &mut Option<u32>,
    stts_count: &mut Option<u32>,
    stts_total_delta: &mut Option<u64>,
) {
    let mut off = 0usize;
    while off < minf.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(minf, off) else {
            break;
        };
        if tag == *b"stbl" {
            inspect_stbl_boxes(
                payload,
                stsd_dims,
                codec,
                stsz_count,
                stts_count,
                stts_total_delta,
            );
        }
        off = next;
    }
}

fn inspect_stbl_boxes(
    stbl: &[u8],
    stsd_dims: &mut Option<(u32, u32)>,
    codec: &mut Option<String>,
    stsz_count: &mut Option<u32>,
    stts_count: &mut Option<u32>,
    stts_total_delta: &mut Option<u64>,
) {
    let mut off = 0usize;
    while off < stbl.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(stbl, off) else {
            break;
        };
        if tag == *b"stsd" {
            inspect_stsd_box(payload, stsd_dims, codec);
        } else if tag == *b"stsz" {
            // FullBox: 4 bytes version/flags + 4 bytes sample_size + 4 bytes sample_count
            if payload.len() >= 12 {
                let count = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
                *stsz_count = Some(count);
            }
        } else if tag == *b"stts" {
            // FullBox: 4 bytes version/flags + 4 bytes entry_count + N*(u32 count, u32 delta)
            if payload.len() >= 8 {
                let entry_count =
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
                let max_entries = (payload.len() - 8) / 8;
                let n = entry_count.min(max_entries);
                let mut total_samples = 0u64;
                let mut total_delta = 0u64;
                for i in 0..n {
                    let base = 8 + i * 8;
                    let cnt = u32::from_be_bytes([
                        payload[base],
                        payload[base + 1],
                        payload[base + 2],
                        payload[base + 3],
                    ]);
                    let delta = u32::from_be_bytes([
                        payload[base + 4],
                        payload[base + 5],
                        payload[base + 6],
                        payload[base + 7],
                    ]);
                    total_samples = total_samples.saturating_add(u64::from(cnt));
                    total_delta =
                        total_delta.saturating_add(u64::from(cnt).saturating_mul(u64::from(delta)));
                }
                if let Ok(c32) = u32::try_from(total_samples) {
                    *stts_count = Some(c32);
                }
                if total_delta > 0 {
                    *stts_total_delta = Some(total_delta);
                }
            }
        }
        off = next;
    }
}

fn inspect_stsd_box(stsd: &[u8], stsd_dims: &mut Option<(u32, u32)>, codec: &mut Option<String>) {
    if stsd.len() < 8 {
        return;
    }
    let entry_count = u32::from_be_bytes([stsd[4], stsd[5], stsd[6], stsd[7]]);
    let mut off = 8usize;
    let mut seen = 0u32;
    while seen < entry_count && off < stsd.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(stsd, off) else {
            break;
        };
        let detected = match &tag {
            b"avc1" | b"avc3" => Some("h264"),
            b"hvc1" | b"hev1" => Some("hevc"),
            b"mp4v" => Some("mp4v"),
            b"vp09" => Some("vp9"),
            b"av01" => Some("av1"),
            _ => None,
        };
        if let Some(c) = detected {
            if codec.is_none() {
                *codec = Some(c.to_string());
            }
            if stsd_dims.is_none() && payload.len() >= 28 {
                let w = u32::from(u16::from_be_bytes([payload[24], payload[25]]));
                let h = u32::from(u16::from_be_bytes([payload[26], payload[27]]));
                if w > 0 && h > 0 {
                    *stsd_dims = Some((w, h));
                }
            }
        }
        off = next;
        seen += 1;
    }
}

/// Open a regular, non-symlink file safely without blocking on FIFOs (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`)
/// and confirm `fstat` reports a regular file within `max_bytes`.
pub fn open_regular_file_nofollow(
    path: &Path,
    max_bytes: u64,
) -> std::result::Result<(fs::File, u64), MotionVideoError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MotionVideoError::NotFound(format!("file not found: '{}'", path.display()))
        } else {
            MotionVideoError::Internal(format!("stat '{}': {e}", path.display()))
        }
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to read symlink: '{}'",
            path.display()
        )));
    }
    if !lmeta.is_file() {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to read non-regular file: '{}'",
            path.display()
        )));
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => MotionVideoError::Forbidden(format!(
                    "refusing to read symlink via O_NOFOLLOW: '{}'",
                    path.display()
                )),
                Some(libc::ENXIO) => MotionVideoError::Forbidden(format!(
                    "refusing to read non-regular file: '{}'",
                    path.display()
                )),
                _ if e.kind() == std::io::ErrorKind::NotFound => {
                    MotionVideoError::NotFound(format!("file not found: '{}'", path.display()))
                }
                _ => MotionVideoError::Internal(format!("opening '{}': {e}", path.display())),
            })?
    };

    #[cfg(not(unix))]
    let file = fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MotionVideoError::NotFound(format!("file not found: '{}'", path.display()))
        } else {
            MotionVideoError::Internal(format!("opening '{}': {e}", path.display()))
        }
    })?;

    let meta = file
        .metadata()
        .map_err(|e| MotionVideoError::Internal(format!("fstat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to read non-regular file: '{}'",
            path.display()
        )));
    }
    let len = meta.len();
    if len > max_bytes {
        return Err(MotionVideoError::PayloadTooLarge(format!(
            "file '{}' ({len} bytes) exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok((file, len))
}

/// Read a regular, non-symlink file safely up to `max_bytes` bytes (rejecting symlinks and FIFOs).
pub fn read_regular_file_nofollow_bounded(
    path: &Path,
    max_bytes: u64,
) -> std::result::Result<Vec<u8>, MotionVideoError> {
    let (file, len) = open_regular_file_nofollow(path, max_bytes)?;
    let cap = usize::try_from(len.min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| MotionVideoError::Internal(format!("reading '{}': {e}", path.display())))?;
    if (buf.len() as u64) > max_bytes {
        return Err(MotionVideoError::PayloadTooLarge(format!(
            "file '{}' exceeded maximum allowed size of {max_bytes} bytes while reading",
            path.display()
        )));
    }
    Ok(buf)
}

/// Atomically write `bytes` into `dir/target_name` via a unique temp file opened with
/// `create_new(true)` and `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verifying `fstat` regular-file
/// and non-symlink invariants on directory, temp file, and destination.
pub fn write_file_atomically_nofollow(
    dir: &Path,
    target_name: &str,
    bytes: &[u8],
) -> std::result::Result<PathBuf, MotionVideoError> {
    if target_name.is_empty()
        || target_name.contains('/')
        || target_name.contains('\\')
        || target_name.contains('\0')
        || target_name == "."
        || target_name == ".."
    {
        return Err(MotionVideoError::BadRequest(format!(
            "invalid target filename '{target_name}'"
        )));
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MotionVideoError::Forbidden(format!(
                    "refusing to write through symlink directory '{}'",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(MotionVideoError::Forbidden(format!(
                    "expected directory at '{}'",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|err| {
                MotionVideoError::Internal(format!("creating '{}': {err}", dir.display()))
            })?;
        }
        Err(e) => {
            return Err(MotionVideoError::Internal(format!(
                "stat directory '{}': {e}",
                dir.display()
            )));
        }
    }

    let dst_path = dir.join(target_name);
    if let Ok(dmeta) = fs::symlink_metadata(&dst_path) {
        if dmeta.file_type().is_symlink() {
            return Err(MotionVideoError::Forbidden(format!(
                "refusing to overwrite symlink '{}'",
                dst_path.display()
            )));
        }
        if !dmeta.is_file() {
            return Err(MotionVideoError::Forbidden(format!(
                "refusing to overwrite non-regular file '{}'",
                dst_path.display()
            )));
        }
    }

    let tmp_name = format!(
        ".{target_name}.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = dir.join(tmp_name);
    let _cleanup = TempFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&tmp_path)
            .map_err(|e| {
                MotionVideoError::Internal(format!(
                    "creating temp file '{}': {e}",
                    tmp_path.display()
                ))
            })?
    };

    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            MotionVideoError::Internal(format!("creating temp file '{}': {e}", tmp_path.display()))
        })?;

    let fmeta = file
        .metadata()
        .map_err(|e| MotionVideoError::Internal(format!("fstat temp file: {e}")))?;
    if !fmeta.is_file() {
        return Err(MotionVideoError::Forbidden(format!(
            "temp file '{}' is not a regular file",
            tmp_path.display()
        )));
    }

    file.write_all(bytes).map_err(|e| {
        MotionVideoError::Internal(format!("writing '{}': {e}", tmp_path.display()))
    })?;
    xcloom_core::fs_safe::sync_to_disk(&file).map_err(|e| {
        MotionVideoError::Internal(format!("syncing '{}': {e}", tmp_path.display()))
    })?;
    drop(file);

    if let Ok(dmeta) = fs::symlink_metadata(&dst_path)
        && (dmeta.file_type().is_symlink() || !dmeta.is_file())
    {
        return Err(MotionVideoError::Forbidden(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            dst_path.display()
        )));
    }

    fs::rename(&tmp_path, &dst_path).map_err(|e| {
        MotionVideoError::Internal(format!(
            "renaming '{}' -> '{}': {e}",
            tmp_path.display(),
            dst_path.display()
        ))
    })?;

    Ok(dst_path)
}

/// Remove a regular file safely, refusing symlinks and non-regular files.
pub fn remove_regular_file_nofollow(path: &Path) -> std::result::Result<bool, MotionVideoError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MotionVideoError::Forbidden(format!(
                    "refusing to delete symlink '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(MotionVideoError::Forbidden(format!(
                    "refusing to delete non-regular file '{}'",
                    path.display()
                )));
            }
            fs::remove_file(path).map_err(|e| {
                MotionVideoError::Internal(format!("removing '{}': {e}", path.display()))
            })?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MotionVideoError::Internal(format!(
            "stat '{}': {e}",
            path.display()
        ))),
    }
}

/// Evaluate an RFC 9110 `Range` header against a resource of `total_len` bytes:
/// - Unknown range unit (not `bytes=`): returns `Ok(None)` so the server ignores `Range` and
///   serves `200 OK` (RFC 9110 §14.2).
/// - Multi-range `bytes=` header (contains `,`): returns `Ok(None)` so the server ignores `Range`
///   and serves `200 OK` rather than returning `416`.
/// - Satisfiable single `bytes=` range (`start-end`, `start-`, `-suffix`): returns `Ok(Some((start, end)))`.
/// - Unsatisfiable or malformed single `bytes=` range: returns `Err(RangeNotSatisfiable)`.
pub fn evaluate_range_header(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<Option<(u64, u64)>, MotionVideoError> {
    xcloom_core::evaluate_http_byte_range(range_header, total_len).map_err(|err| {
        MotionVideoError::RangeNotSatisfiable {
            total_len: err.total_len,
            message: err.message,
        }
    })
}

/// Backwards-compatible single-range parser helper returning `(start, end)` when `bytes=` yields a
/// single satisfiable range.
pub fn parse_single_byte_range(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<(u64, u64), MotionVideoError> {
    match evaluate_range_header(range_header, total_len)? {
        Some(pair) => Ok(pair),
        None => Err(MotionVideoError::RangeNotSatisfiable {
            total_len,
            message: format!("range header '{range_header}' is not a single bytes range"),
        }),
    }
}

/// Read either the full MP4 or an RFC 9110 `Range` byte slice from `path` safely (`O_NOFOLLOW | O_NONBLOCK`).
pub fn read_motion_video_slice(
    path: &Path,
    range_header: Option<&str>,
) -> std::result::Result<MotionVideoSlice, MotionVideoError> {
    let (mut file, total_len) = open_regular_file_nofollow(path, MAX_MOTION_VIDEO_BYTES)?;
    if total_len == 0 {
        return Err(MotionVideoError::NotFound(format!(
            "motion video '{}' is empty",
            path.display()
        )));
    }

    let maybe_range = match range_header {
        Some(raw) => evaluate_range_header(raw, total_len)?,
        None => None,
    };

    match maybe_range {
        Some((start, end)) => {
            let slice_len = end - start + 1;
            file.seek(SeekFrom::Start(start)).map_err(|e| {
                MotionVideoError::Internal(format!("seeking '{}': {e}", path.display()))
            })?;
            let cap = usize::try_from(slice_len).unwrap_or(0);
            let mut buf = Vec::with_capacity(cap);
            file.take(slice_len).read_to_end(&mut buf).map_err(|e| {
                MotionVideoError::Internal(format!("reading range of '{}': {e}", path.display()))
            })?;
            if (buf.len() as u64) != slice_len {
                return Err(MotionVideoError::Internal(format!(
                    "short read on '{}': expected {slice_len} bytes, got {}",
                    path.display(),
                    buf.len()
                )));
            }
            Ok(MotionVideoSlice {
                bytes: buf,
                total_len,
                partial_range: Some((start, end)),
            })
        }
        None => {
            let cap = usize::try_from(total_len).unwrap_or(0);
            let mut buf = Vec::with_capacity(cap);
            file.take(MAX_MOTION_VIDEO_BYTES.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| {
                    MotionVideoError::Internal(format!("reading '{}': {e}", path.display()))
                })?;
            if (buf.len() as u64) > MAX_MOTION_VIDEO_BYTES {
                return Err(MotionVideoError::PayloadTooLarge(format!(
                    "motion video '{}' exceeded 16 MiB while reading",
                    path.display()
                )));
            }
            let actual_len = buf.len() as u64;
            Ok(MotionVideoSlice {
                bytes: buf,
                total_len: actual_len,
                partial_range: None,
            })
        }
    }
}

/// Strictly validate an explicit iOS Simulator UUID (rejecting empty, `"booted"`, or non-UUID strings).
///
/// Delegates to [`xcloom_sim::validate_strict_sim_udid`] as the workspace's single source of truth.
pub fn validate_explicit_simulator_udid(
    raw: &str,
) -> std::result::Result<String, MotionVideoError> {
    xcloom_sim::validate_strict_sim_udid(raw)
        .map(xcloom_sim::SimUdid::into_inner)
        .map_err(|err| MotionVideoError::BadRequest(err.to_string()))
}

/// Validate recording duration bounds (`1..=15` seconds).
pub fn validate_record_duration_secs(
    duration_secs: u64,
) -> std::result::Result<u64, MotionVideoError> {
    if !(MIN_RECORD_DURATION_SECS..=MAX_RECORD_DURATION_SECS).contains(&duration_secs) {
        return Err(MotionVideoError::BadRequest(format!(
            "duration_secs must be between {MIN_RECORD_DURATION_SECS} and {MAX_RECORD_DURATION_SECS} (got {duration_secs})"
        )));
    }
    Ok(duration_secs)
}

/// Confirm via `xcrun simctl list devices -j` that `udid` exists and is currently `Booted`.
pub fn ensure_simulator_is_booted(udid: &str) -> Result<()> {
    let canonical = validate_explicit_simulator_udid(udid).map_err(anyhow::Error::new)?;
    let out = xcloom_core::simctl_runner::SimctlCommand::list_devices()
        .output()
        .context("running `xcrun simctl list devices -j`")?;
    if !out.status.success() {
        bail!(
            "`xcrun simctl list devices -j` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
        .context("parsing JSON from `xcrun simctl list devices -j`")?;
    let devices_map = parsed
        .get("devices")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            anyhow::anyhow!("unexpected `simctl list devices -j` output: missing `devices`")
        })?;

    for list in devices_map.values() {
        if let Some(arr) = list.as_array() {
            for dev in arr {
                let dev_udid = dev
                    .get("udid")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if dev_udid.eq_ignore_ascii_case(&canonical) {
                    let state = dev
                        .get("state")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("Unknown");
                    if state == "Booted" {
                        return Ok(());
                    }
                    bail!(
                        "unavailable: simulator {canonical} is in state '{state}' (must be Booted; boot it explicitly with `xcloom sim boot {canonical}` or `xcrun simctl boot {canonical}` first)"
                    );
                }
            }
        }
    }
    bail!("unavailable: simulator {canonical} was not found in `xcrun simctl list devices -j`")
}

/// Removes a temp file and any matching sibling sidecars (e.g., `.simctl-record-*.mp4.sb-*`)
/// created by `simctl io recordVideo` on every exit path, never following symlinks.
struct TempFileGuard {
    path: PathBuf,
    cleanup_sidecar_prefix: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cleanup_sidecar_prefix: false,
        }
    }

    fn with_sidecars(path: PathBuf) -> Self {
        Self {
            path,
            cleanup_sidecar_prefix: true,
        }
    }
}

fn cleanup_temp_and_sidecars(path: &Path, include_sidecars: bool) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && !meta.file_type().is_symlink()
        && let Err(err) = fs::remove_file(path)
    {
        eprintln!(
            "xcloom-canvas: warning cleaning temp file '{}': {err}",
            path.display()
        );
    }
    if !include_sidecars {
        return;
    }
    let Some(parent) = path.parent() else {
        return;
    };
    let Some(prefix) = path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    if prefix.is_empty() {
        return;
    }
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str == prefix || name_str.starts_with(&format!("{prefix}.")) {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p)
                    && meta.is_file()
                    && !meta.file_type().is_symlink()
                    && let Err(err) = fs::remove_file(&p)
                {
                    eprintln!(
                        "xcloom-canvas: warning cleaning sidecar '{}': {err}",
                        p.display()
                    );
                }
            }
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        cleanup_temp_and_sidecars(&self.path, self.cleanup_sidecar_prefix);
    }
}

/// RAII guard for a child spawned in its own process group (`setpgid(0, 0)`), guaranteeing clean
/// **`SIGINT`-first** signal teardown (so `simctl io recordVideo` always flushes and releases the
/// simulator host recording lock) before escalating to `SIGTERM` -> `SIGKILL` + `wait()`.
struct ChildProcessGroupGuard {
    child: Option<Child>,
    pid: u32,
    sigint_grace: Duration,
    term_grace: Duration,
}

impl ChildProcessGroupGuard {
    fn new(child: Child, sigint_grace: Duration, term_grace: Duration) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
            sigint_grace,
            term_grace,
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    #[cfg(unix)]
    fn signal_group(&self, sig: libc::c_int) {
        if self.pid > 0 {
            signal_process_group_and_pid(self.pid as libc::pid_t, sig);
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => {
                let status = c.try_wait()?;
                if status.is_some() {
                    self.child = None;
                }
                Ok(status)
            }
            None => Ok(None),
        }
    }

    fn wait_bounded_with_condvar(
        &mut self,
        gate: &(Mutex<bool>, Condvar),
        timeout: Duration,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(Some(status));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let step = (deadline - now).min(Duration::from_millis(10));
            let (lock, cv) = gate;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (_guard, _) = cv
                .wait_timeout(guard, step)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Gracefully stop and reap the child process group by ALWAYS sending `SIGINT` first,
    /// re-sending `SIGINT` once midway through `int_grace` if still alive (in case an early
    /// `SIGINT` was swallowed during `simctl` init), and only escalating to `SIGTERM` -> `SIGKILL`
    /// after `int_grace` expires.
    ///
    /// Returns `(exited_on_sigint, exit_status)`.
    fn graceful_stop_and_reap(
        &mut self,
        int_grace: Duration,
    ) -> (bool, Option<std::process::ExitStatus>) {
        if self.child.is_none() {
            return (true, None);
        }
        let gate = (Mutex::new(false), Condvar::new());
        #[cfg(unix)]
        {
            let first_wait = (int_grace / 2)
                .max(Duration::from_millis(40))
                .min(int_grace);
            let second_wait = int_grace.saturating_sub(first_wait);
            self.signal_group(libc::SIGINT);
            if let Ok(Some(st)) = self.wait_bounded_with_condvar(&gate, first_wait) {
                return (true, Some(st));
            }
            if !second_wait.is_zero() {
                // Re-send SIGINT once before escalating to SIGTERM/SIGKILL.
                self.signal_group(libc::SIGINT);
                if let Ok(Some(st)) = self.wait_bounded_with_condvar(&gate, second_wait) {
                    return (true, Some(st));
                }
            }
            self.signal_group(libc::SIGTERM);
            if let Ok(Some(st)) = self.wait_bounded_with_condvar(&gate, self.term_grace) {
                return (false, Some(st));
            }
            self.signal_group(libc::SIGKILL);
        }
        if let Some(mut c) = self.child.take() {
            #[cfg(not(unix))]
            {
                let kill_res = c.kill();
                drop(kill_res);
            }
            let st = c.wait().ok();
            return (false, st);
        }
        (false, None)
    }
}

impl Drop for ChildProcessGroupGuard {
    fn drop(&mut self) {
        let grace = self.sigint_grace;
        self.graceful_stop_and_reap(grace);
    }
}

#[derive(Debug)]
struct PgidRecordingOutcome {
    #[allow(dead_code)]
    pid: u32,
    stderr_text: String,
    escalated_after_sigint: bool,
    exit_status: Option<std::process::ExitStatus>,
}

/// Format the portable simulator recovery command for `sim_udid`.
pub fn format_portable_recovery_cmd(sim_udid: Option<&str>) -> String {
    match sim_udid {
        Some(u) if !u.trim().is_empty() => {
            format!("xcrun simctl shutdown {u} && xcloom sim boot {u}")
        }
        _ => "xcrun simctl shutdown <udid> && xcloom sim boot <udid>".to_string(),
    }
}

/// Format the explicit simulator recording lock warning and portable recovery command for `sim_udid`.
pub fn format_lock_recovery_hint(sim_udid: Option<&str>) -> String {
    let rec = format_portable_recovery_cmd(sim_udid);
    match sim_udid {
        Some(u) if !u.trim().is_empty() => format!(
            "simulator {u} recording lock may not have been released; retry recording first, or recover with: {rec}"
        ),
        _ => format!(
            "simulator recording lock may not have been released; retry recording first, or recover with: {rec}"
        ),
    }
}

fn write_started_marker_nofollow(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(meta) = fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
        {
            let res = f.write_all(b"started\n");
            drop(res);
        }
    }
    #[cfg(not(unix))]
    {
        let res = fs::write(path, b"started\n");
        drop(res);
    }
}

/// Remove stale `.simctl-record-<dead_pid>-*` and `.xcloom-record-started-<dead_pid>.flag`
/// regular non-symlink files left in `node_dir` by previously killed processes.
fn cleanup_stale_dead_pid_record_files(node_dir: &Path) {
    let Ok(entries) = fs::read_dir(node_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let embedded_pid = name_str
            .strip_prefix(".simctl-record-")
            .and_then(|rest| rest.split('-').next())
            .or_else(|| {
                name_str
                    .strip_prefix(".xcloom-record-started-")
                    .and_then(|rest| rest.strip_suffix(".flag"))
            })
            .and_then(|digits| digits.parse::<i32>().ok());
        let Some(pid) = embedded_pid else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        #[cfg(unix)]
        let alive = is_process_alive(pid);
        #[cfg(not(unix))]
        let alive = false;

        if !alive {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                let res = fs::remove_file(&p);
                drop(res);
            }
        }
    }
}

fn exit_status_signal(status: Option<std::process::ExitStatus>) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.and_then(|s| s.signal())
    }
    #[cfg(not(unix))]
    {
        drop(status);
        None
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn build_motion_recording_watchdog_spec(
    target_pgid: u32,
    start_wait: Duration,
    sigint_grace: Duration,
    term_grace: Duration,
    started_marker_path: Option<PathBuf>,
    cleanup_target: Option<&Path>,
    warning_state_path: Option<PathBuf>,
    sim_udid_for_hint: Option<&str>,
) -> ParentDeathWatchdogSpec {
    let half_int = (sigint_grace / 2).max(Duration::from_millis(50));
    let mut on_death = Vec::new();
    if let Some(ref mk) = started_marker_path {
        on_death.push(WatchdogAction::RemoveFile { path: mk.clone() });
    }
    if let Some(target) = cleanup_target {
        on_death.push(WatchdogAction::RemoveFile {
            path: target.to_path_buf(),
        });
        if let (Some(dir), Some(fname)) =
            (target.parent(), target.file_name().and_then(|s| s.to_str()))
        {
            on_death.push(WatchdogAction::RemoveGlob {
                dir: dir.to_path_buf(),
                prefix: format!("{fname}."),
            });
        }
    }
    let mut on_unclean_stop = Vec::new();
    if let Some(warn_path) = warning_state_path {
        let payload = RecordLockWarning {
            udid: sim_udid_for_hint.unwrap_or("").to_string(),
            recorded_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            warning: format_lock_recovery_hint(sim_udid_for_hint),
            recovery_cmd: format_portable_recovery_cmd(sim_udid_for_hint),
        };
        if let Ok(mut bytes) = serde_json::to_vec(&payload) {
            bytes.push(b'\n');
            on_unclean_stop.push(WatchdogAction::WriteFile {
                path: warn_path,
                content: bytes,
            });
        }
    }
    ParentDeathWatchdogSpec {
        target_pgid,
        signal_steps: vec![
            (libc::SIGINT, half_int),
            (libc::SIGINT, half_int),
            (libc::SIGTERM, term_grace),
            (libc::SIGKILL, Duration::ZERO),
        ],
        wait_for_file_before_signal: started_marker_path.map(|p| (p, start_wait)),
        on_death,
        on_unclean_stop,
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn spawn_motion_recording_watchdog(
    pid: u32,
    start_timeout: Duration,
    cancel_sigint_grace: Duration,
    term_grace: Duration,
    started_marker_path: Option<PathBuf>,
    cleanup_target: Option<&Path>,
    warning_state_path: Option<PathBuf>,
    sim_udid_for_hint: Option<&str>,
) -> Option<ParentDeathWatchdog> {
    let wd_spec = build_motion_recording_watchdog_spec(
        pid,
        start_timeout,
        cancel_sigint_grace,
        term_grace,
        started_marker_path,
        cleanup_target,
        warning_state_path,
        sim_udid_for_hint,
    );
    #[cfg(test)]
    xcloom_core::process_guard::register_test_watchdog_entrypoint(
        "motion_video::tests::xcloom_canvas_watchdog_test_entrypoint",
    );
    match ParentDeathWatchdog::spawn(&wd_spec) {
        Ok(wd) => Some(wd),
        Err(err) => {
            eprintln!(
                "xcloom-canvas: warning: parent-death watchdog unavailable for recorder pid {pid}: {err:#}"
            );
            None
        }
    }
}

/// Format a stderr notice for a persisted [`RecordLockWarning`] without duplicating the recovery
/// command, and report whether a successful recording on `target_udid` may remove that warning.
fn format_prior_lock_warning_notice(
    node_id: &str,
    target_udid: &str,
    prev_warn: &RecordLockWarning,
) -> (String, bool) {
    let other_device =
        !prev_warn.udid.is_empty() && !prev_warn.udid.eq_ignore_ascii_case(target_udid);
    let body = if !prev_warn.recovery_cmd.is_empty()
        && prev_warn.warning.contains(&prev_warn.recovery_cmd)
    {
        prev_warn.warning.clone()
    } else if !prev_warn.recovery_cmd.is_empty() {
        format!(
            "{} (recover with: {})",
            prev_warn.warning, prev_warn.recovery_cmd
        )
    } else {
        prev_warn.warning.clone()
    };
    let msg = if other_device {
        format!(
            "xcloom-canvas: warning: previous recording on node '{node_id}' recorded a possible simulator lock wedge on another device '{}' (not target '{}'; preserving that warning; recorded_at={}): {}",
            prev_warn.udid, target_udid, prev_warn.recorded_at, body
        )
    } else {
        format!(
            "xcloom-canvas: warning: previous recording on node '{node_id}' recorded a possible simulator lock wedge ({}): {}",
            prev_warn.recorded_at, body
        )
    };
    (msg, !other_device)
}

#[allow(clippy::too_many_arguments)]
fn run_pgid_recording_command(
    mut cmd: Command,
    duration: Duration,
    start_timeout: Duration,
    sigint_grace: Duration,
    cancel_sigint_grace: Duration,
    term_grace: Duration,
    cleanup_target: Option<&Path>,
    sim_udid_for_hint: Option<&str>,
    cancel: &MotionRecordCancel,
) -> Result<PgidRecordingOutcome> {
    if cancel.is_cancelled() {
        bail!("motion clip recording cancelled before launch");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setpgid(0, 0) is async-signal-safe and isolates child + grandchildren in one group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let child = cmd.spawn().context("spawning motion clip recorder")?;
    let pid = child.id();
    let mut guard = ChildProcessGroupGuard::new(child, cancel_sigint_grace, term_grace);

    let started_marker_path = cleanup_target
        .and_then(Path::parent)
        .map(|dir| dir.join(format!(".xcloom-record-started-{pid}.flag")));
    let _marker_guard = started_marker_path.clone().map(TempFileGuard::new);
    let warning_state_path = cleanup_target
        .and_then(Path::parent)
        .map(|dir| dir.join(RECORD_LOCK_WARNING_FILENAME));

    #[cfg(unix)]
    let mut watchdog = spawn_motion_recording_watchdog(
        pid,
        start_timeout,
        cancel_sigint_grace,
        term_grace,
        started_marker_path.clone(),
        cleanup_target,
        warning_state_path.clone(),
        sim_udid_for_hint,
    );
    #[cfg(not(unix))]
    {
        drop(cleanup_target);
        drop(warning_state_path);
    }

    let started_gate = Arc::new((Mutex::new(false), Condvar::new()));
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let marker_for_stderr = started_marker_path.clone();
    let marker_for_stdout = started_marker_path.clone();

    let stderr_handle = guard
        .child_mut()
        .and_then(|c| c.stderr.take())
        .map(|stderr| {
            let gate_clone = Arc::clone(&started_gate);
            let buf_clone = Arc::clone(&stderr_buf);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    if line.to_ascii_lowercase().contains("recording started") {
                        if let Some(ref mp) = marker_for_stderr {
                            write_started_marker_nofollow(mp);
                        }
                        let (lock, cv) = &*gate_clone;
                        let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
                        *started = true;
                        cv.notify_all();
                    }
                    let mut b = buf_clone.lock().unwrap_or_else(|e| e.into_inner());
                    if b.len() < 8192 {
                        b.push_str(&line);
                    }
                    line.clear();
                }
            })
        });

    let stdout_handle = guard
        .child_mut()
        .and_then(|c| c.stdout.take())
        .map(|stdout| {
            let gate_clone = Arc::clone(&started_gate);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    if line.to_ascii_lowercase().contains("recording started") {
                        if let Some(ref mp) = marker_for_stdout {
                            write_started_marker_nofollow(mp);
                        }
                        let (lock, cv) = &*gate_clone;
                        let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
                        *started = true;
                        cv.notify_all();
                    }
                    line.clear();
                }
            })
        });

    let join_pipes = |sh: Option<std::thread::JoinHandle<()>>,
                      oh: Option<std::thread::JoinHandle<()>>| {
        if let Some(h) = sh {
            drop(h.join());
        }
        if let Some(h) = oh {
            drop(h.join());
        }
    };

    // Wait boundedly for "Recording started". CRITICAL: if cancellation arrives BEFORE
    // "Recording started", keep waiting up to `start_timeout` so `simctl io recordVideo` installs
    // its SIGINT handler first; sending SIGINT before handler setup kills it with default signal 2
    // and leaves the simulator stuck with "Host recording is already in progress".
    let start_deadline = Instant::now() + start_timeout;
    let mut saw_recording_started = false;
    loop {
        if let Some(early) = guard.try_wait()? {
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let stderr_text = stderr_buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .trim()
                .to_string();
            if let Some(sig) = exit_status_signal(Some(early)) {
                bail!(
                    "recorder killed by signal {sig} before recording started ({stderr_text}); {}",
                    format_lock_recovery_hint(sim_udid_for_hint)
                );
            }
            bail!("recorder exited before recording started ({early}): {stderr_text}");
        }
        {
            let (lock, cv) = &*started_gate;
            let started = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *started {
                saw_recording_started = true;
                break;
            }
            let now = Instant::now();
            if now >= start_deadline {
                break;
            }
            let step = (start_deadline - now).min(Duration::from_millis(25));
            let (_g, _) = cv
                .wait_timeout(started, step)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    // If cancellation arrived during startup, stop now (after "Recording started" if observed, or
    // with an explicit lock-recovery warning if start_timeout expired before "Recording started").
    if cancel.is_cancelled() {
        let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cancel_sigint_grace);
        #[cfg(unix)]
        if let Some(mut wd) = watchdog.take() {
            wd.disarm();
        }
        join_pipes(stderr_handle, stdout_handle);
        let killed_sig = exit_status_signal(exit_status);
        if !saw_recording_started || !clean_sigint || killed_sig.is_some() {
            bail!(
                "motion clip recording cancelled during startup (started={saw_recording_started}, clean_sigint={clean_sigint}, signal={killed_sig:?}); {}",
                format_lock_recovery_hint(sim_udid_for_hint)
            );
        }
        bail!("motion clip recording cancelled");
    }

    // Bounded Condvar wait for `duration`, waking immediately on cancel or premature exit.
    let record_deadline = Instant::now() + duration;
    loop {
        if cancel.is_cancelled() {
            let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cancel_sigint_grace);
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let killed_sig = exit_status_signal(exit_status);
            if !clean_sigint || killed_sig.is_some() {
                bail!(
                    "motion clip recording cancelled (clean_sigint={clean_sigint}, signal={killed_sig:?}); {}",
                    format_lock_recovery_hint(sim_udid_for_hint)
                );
            }
            bail!("motion clip recording cancelled");
        }
        if let Some(early) = guard.try_wait()? {
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let stderr_text = stderr_buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .trim()
                .to_string();
            if let Some(sig) = exit_status_signal(Some(early)) {
                bail!(
                    "recorder killed prematurely by signal {sig} ({stderr_text}); {}",
                    format_lock_recovery_hint(sim_udid_for_hint)
                );
            }
            bail!("recorder exited prematurely ({early}): {stderr_text}");
        }
        let now = Instant::now();
        if now >= record_deadline {
            break;
        }
        let step = (record_deadline - now).min(Duration::from_millis(50));
        if cancel.wait_step(step) {
            let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(cancel_sigint_grace);
            #[cfg(unix)]
            if let Some(mut wd) = watchdog.take() {
                wd.disarm();
            }
            join_pipes(stderr_handle, stdout_handle);
            let killed_sig = exit_status_signal(exit_status);
            if !clean_sigint || killed_sig.is_some() {
                bail!(
                    "motion clip recording cancelled (clean_sigint={clean_sigint}, signal={killed_sig:?}); {}",
                    format_lock_recovery_hint(sim_udid_for_hint)
                );
            }
            bail!("motion clip recording cancelled");
        }
    }

    // Normal finish: ALWAYS send SIGINT first so `simctl io recordVideo` flushes `moov` cleanly.
    let (clean_sigint, exit_status) = guard.graceful_stop_and_reap(sigint_grace);
    let escalated_after_sigint = !clean_sigint;

    #[cfg(unix)]
    if let Some(mut wd) = watchdog.take() {
        wd.disarm();
    }

    join_pipes(stderr_handle, stdout_handle);
    let stderr_text = stderr_buf
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .trim()
        .to_string();

    Ok(PgidRecordingOutcome {
        pid: guard.pid().max(pid),
        stderr_text,
        escalated_after_sigint,
        exit_status,
    })
}

/// Record a real H.264 MP4 clip from a booted iOS Simulator (`xcrun simctl io <udid> recordVideo
/// --codec=h264 --force`), cleanly flush the `moov` atom via `SIGINT`, validate the MP4, and
/// attach it to `node_id` in `ws`.
pub fn record_sim_motion_clip(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    udid: &str,
    duration_secs: u64,
    out_path: Option<&Path>,
) -> Result<NodeMotionVideo> {
    let cancel = MotionRecordCancel::new();
    record_sim_motion_clip_with_cancel(ws, node_id, udid, duration_secs, out_path, &cancel)
}

/// Validate post-recording integrity before replacing any existing node clip:
/// - rejects clips with `0` video frames
/// - uses `mvhd` (movie header total recording span, falling back to `duration_ms` only when
///   `mvhd` is absent) to judge whether recording ended early (`< 50%` of requested duration for
///   `duration_secs >= 2`). Using `mvhd` rather than `mdhd` avoids falsely rejecting healthy
///   "move-then-static" recordings where `simctl` stops writing frames once the display settles,
///   while `duration_ms` continues reporting honest `mdhd` media duration for JSON/UI display.
pub fn validate_recorded_clip_completeness(
    parsed: &ParsedMp4Metadata,
    requested_duration_secs: u64,
) -> Result<()> {
    if parsed.frame_count == Some(0) {
        bail!("recorded motion clip contains 0 video frames; existing clip preserved");
    }
    if requested_duration_secs >= 2 {
        if parsed.is_static_frame {
            let mvhd_ms = parsed.mvhd_duration_ms.unwrap_or(0);
            if mvhd_ms < 500 {
                bail!(
                    "recorded static motion clip ended early ({mvhd_ms}ms movie span for {requested_duration_secs}s requested); existing clip preserved"
                );
            }
        } else {
            let min_expected_ms = requested_duration_secs.saturating_mul(500);
            if let Some(recording_span_ms) = parsed.mvhd_duration_ms.or(parsed.duration_ms)
                && recording_span_ms < min_expected_ms
            {
                bail!(
                        "recorded motion clip ended early ({recording_span_ms}ms span captured for {requested_duration_secs}s requested); existing clip preserved"
                    );
            }
        }
    }
    Ok(())
}

struct RecordClipRuntime<'a> {
    check_booted: &'a mut dyn FnMut(&str) -> Result<()>,
    build_recorder_cmd: &'a mut dyn FnMut(&str, &Path) -> Command,
    duration: Duration,
    start_timeout: Duration,
    sigint_grace: Duration,
    cancel_sigint_grace: Duration,
    term_grace: Duration,
}

fn record_sim_motion_clip_orchestrated(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    udid: &str,
    duration_secs: u64,
    out_path: Option<&Path>,
    cancel: &MotionRecordCancel,
    runtime: &mut RecordClipRuntime<'_>,
) -> Result<NodeMotionVideo> {
    validate_node_id(node_id)?;
    let canonical_udid = validate_explicit_simulator_udid(udid).map_err(anyhow::Error::new)?;
    let duration_secs = validate_record_duration_secs(duration_secs).map_err(anyhow::Error::new)?;

    if ws.get_node(node_id).is_none() {
        bail!("node '{node_id}' not found");
    }

    (runtime.check_booted)(&canonical_udid)?;

    let node_dir = ws.node_dir_confined(node_id)?;
    if let Ok(meta) = fs::symlink_metadata(&node_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "refusing symlink or non-directory node folder '{}'",
                node_dir.display()
            );
        }
    } else {
        fs::create_dir_all(&node_dir)?;
    }

    cleanup_stale_dead_pid_record_files(&node_dir);

    let lock_warning_path = node_dir.join(RECORD_LOCK_WARNING_FILENAME);
    let mut should_clear_lock_warning = true;
    if let Some(prev_warn) = read_node_record_lock_warning(ws, node_id) {
        let (notice, may_clear) =
            format_prior_lock_warning_notice(node_id, &canonical_udid, &prev_warn);
        eprintln!("{notice}");
        should_clear_lock_warning = may_clear;
    }

    // `simctl` writes the clip itself; stage it off `/Volumes/*` (TCC 513), then XCLoom copies it.
    let staging_dir = xcloom_sim::sim_capture_staging_dir()?;
    cleanup_stale_dead_pid_record_files(&staging_dir);
    let tmp_record_path = staging_dir.join(format!(
        ".simctl-record-{}-{}.mp4",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let _tmp_guard = TempFileGuard::with_sidecars(tmp_record_path.clone());

    let cmd = (runtime.build_recorder_cmd)(&canonical_udid, &tmp_record_path);

    let outcome = run_pgid_recording_command(
        cmd,
        runtime.duration,
        runtime.start_timeout,
        runtime.sigint_grace,
        runtime.cancel_sigint_grace,
        runtime.term_grace,
        Some(&tmp_record_path),
        Some(&canonical_udid),
        cancel,
    )
    .with_context(|| format!("recording clip from simulator {canonical_udid}"))?;

    if outcome.escalated_after_sigint {
        bail!(
            "`xcrun simctl io {canonical_udid} recordVideo` did not flush within {}s after SIGINT (terminated; stderr: {}); {}",
            runtime.sigint_grace.as_secs(),
            outcome.stderr_text,
            format_lock_recovery_hint(Some(&canonical_udid))
        );
    }

    if let Some(sig) = exit_status_signal(outcome.exit_status) {
        bail!(
            "`xcrun simctl io {canonical_udid} recordVideo` terminated by signal {sig} instead of flushing cleanly (stderr: {}); {}",
            outcome.stderr_text,
            format_lock_recovery_hint(Some(&canonical_udid))
        );
    }

    // Re-verify the simulator is STILL Booted after recording (catches mid-recording shutdowns
    // before touching or overwriting any existing clip on the node!).
    (runtime.check_booted)(&canonical_udid).with_context(|| {
        format!(
            "simulator {canonical_udid} did not remain Booted throughout recording (exit={:?}); existing clip preserved",
            outcome.exit_status
        )
    })?;

    let mp4_bytes = read_regular_file_nofollow_bounded(&tmp_record_path, MAX_MOTION_VIDEO_BYTES)
        .map_err(|e| {
            anyhow::anyhow!(
                "failed reading recorded simulator clip: {e} (stderr: {})",
                outcome.stderr_text
            )
        })?;

    let parsed = validate_mp4_bytes(&mp4_bytes).map_err(anyhow::Error::new)?;
    validate_recorded_clip_completeness(&parsed, duration_secs)?;

    if let Some(dst) = out_path {
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = dst
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid --out filename '{}'", dst.display()))?;
        write_file_atomically_nofollow(parent, file_name, &mp4_bytes)
            .map_err(anyhow::Error::new)?;
    }

    let attached = ws.attach_motion_video_bytes(node_id, &mp4_bytes, "simctl_record")?;
    if should_clear_lock_warning && let Err(err) = remove_regular_file_nofollow(&lock_warning_path)
    {
        eprintln!(
            "xcloom-canvas: warning clearing lock warning '{}': {err}",
            lock_warning_path.display()
        );
    }
    Ok(attached)
}

/// Like [`record_sim_motion_clip`], with cooperative cancellation (`SIGINT`/`SIGTERM`/`SIGHUP` or MCP `CancelOnDrop`).
pub fn record_sim_motion_clip_with_cancel(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    udid: &str,
    duration_secs: u64,
    out_path: Option<&Path>,
    cancel: &MotionRecordCancel,
) -> Result<NodeMotionVideo> {
    let mut check_booted = |u: &str| ensure_simulator_is_booted(u);
    let mut build_cmd = |u: &str, tmp: &Path| {
        xcloom_core::simctl_runner::SimctlCommand::io_record_video(u, "h264", true, tmp)
            .to_command()
    };
    let mut runtime = RecordClipRuntime {
        check_booted: &mut check_booted,
        build_recorder_cmd: &mut build_cmd,
        duration: Duration::from_secs(duration_secs),
        start_timeout: Duration::from_secs(5),
        sigint_grace: Duration::from_secs(12),
        cancel_sigint_grace: Duration::from_secs(3),
        term_grace: Duration::from_secs(2),
    };
    record_sim_motion_clip_orchestrated(
        ws,
        node_id,
        udid,
        duration_secs,
        out_path,
        cancel,
        &mut runtime,
    )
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
pub(crate) mod test_helpers {
    pub(crate) fn make_box(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        out
    }

    pub(crate) fn make_mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 100];
        payload[0] = 0;
        payload[12..16].copy_from_slice(&timescale.to_be_bytes());
        payload[16..20].copy_from_slice(&duration.to_be_bytes());
        make_box(b"mvhd", &payload)
    }

    pub(crate) fn make_mvhd_v1(timescale: u32, duration: u64) -> Vec<u8> {
        let mut payload = vec![0u8; 112];
        payload[0] = 1;
        payload[20..24].copy_from_slice(&timescale.to_be_bytes());
        payload[24..32].copy_from_slice(&duration.to_be_bytes());
        make_box(b"mvhd", &payload)
    }

    pub(crate) fn make_mdhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 24];
        payload[0] = 0;
        payload[12..16].copy_from_slice(&timescale.to_be_bytes());
        payload[16..20].copy_from_slice(&duration.to_be_bytes());
        make_box(b"mdhd", &payload)
    }

    pub(crate) fn make_hdlr_vide() -> Vec<u8> {
        let mut payload = vec![0u8; 24];
        payload[8..12].copy_from_slice(b"vide");
        make_box(b"hdlr", &payload)
    }

    pub(crate) fn make_stsz(sample_count: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 12];
        payload[8..12].copy_from_slice(&sample_count.to_be_bytes());
        make_box(b"stsz", &payload)
    }

    pub(crate) fn make_avc1_trak_full(
        width: u16,
        height: u16,
        mdhd_timescale: Option<u32>,
        mdhd_duration: Option<u32>,
        frame_count: Option<u32>,
    ) -> Vec<u8> {
        let mut avc1_payload = vec![0u8; 78];
        avc1_payload[24..26].copy_from_slice(&width.to_be_bytes());
        avc1_payload[26..28].copy_from_slice(&height.to_be_bytes());
        let avc1 = make_box(b"avc1", &avc1_payload);

        let mut stsd_payload = Vec::new();
        stsd_payload.extend_from_slice(&0u32.to_be_bytes());
        stsd_payload.extend_from_slice(&1u32.to_be_bytes());
        stsd_payload.extend_from_slice(&avc1);
        let stsd = make_box(b"stsd", &stsd_payload);

        let mut stbl_payload = stsd;
        if let Some(cnt) = frame_count {
            stbl_payload.extend_from_slice(&make_stsz(cnt));
        }
        let stbl = make_box(b"stbl", &stbl_payload);
        let minf = make_box(b"minf", &stbl);

        let mut mdia_payload = make_hdlr_vide();
        if let (Some(ts), Some(dur)) = (mdhd_timescale, mdhd_duration) {
            mdia_payload.extend_from_slice(&make_mdhd_v0(ts, dur));
        }
        mdia_payload.extend_from_slice(&minf);
        let mdia = make_box(b"mdia", &mdia_payload);
        make_box(b"trak", &mdia)
    }

    pub(crate) fn build_minimal_valid_mp4(
        timescale: u32,
        duration: u32,
        w: u16,
        h: u16,
    ) -> Vec<u8> {
        build_valid_mp4_with_track(
            timescale,
            duration,
            Some((timescale, duration)),
            Some(60),
            w,
            h,
            32,
        )
    }

    pub(crate) fn build_valid_mp4_with_track(
        mvhd_timescale: u32,
        mvhd_duration: u32,
        mdhd: Option<(u32, u32)>,
        frame_count: Option<u32>,
        w: u16,
        h: u16,
        mdat_len: usize,
    ) -> Vec<u8> {
        let mut ftyp_payload = Vec::new();
        ftyp_payload.extend_from_slice(b"isom");
        ftyp_payload.extend_from_slice(&0x0000_0200u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"isomavc1");
        let ftyp = make_box(b"ftyp", &ftyp_payload);

        let mut moov_payload = make_mvhd_v0(mvhd_timescale, mvhd_duration);
        moov_payload.extend_from_slice(&make_avc1_trak_full(
            w,
            h,
            mdhd.map(|(t, _)| t),
            mdhd.map(|(_, d)| d),
            frame_count,
        ));
        let moov = make_box(b"moov", &moov_payload);

        let mdat = make_box(b"mdat", &vec![0u8; mdat_len]);

        let mut out = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        out.extend_from_slice(&mdat);
        out
    }
}

#[cfg(test)]
mod tests;
