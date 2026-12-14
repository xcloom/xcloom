//! ISO BMFF (`ftyp`/`moov`/`trak`/`mdia`/`stbl`) MP4 parser and recorded clip completeness validation.

use super::{MotionVideoError, ParsedMp4Metadata, MAX_MOTION_VIDEO_BYTES};
use anyhow::{bail, Result};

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

#[derive(Debug, Default)]
struct ParsedVideoTrack {
    is_video_handler: bool,
    media_duration_ms: Option<u64>,
    width: Option<u32>,
    height: Option<u32>,
    codec: Option<String>,
    frame_count: Option<u32>,
}

/// Mutable accumulator threaded through `mdia -> minf -> stbl -> stsd/stsz/stts` boxes for one track.
#[derive(Debug, Default)]
struct TrackMdiaState {
    is_video_handler: bool,
    media_duration_ms: Option<u64>,
    mdhd_timescale: Option<u32>,
    stsd_dims: Option<(u32, u32)>,
    codec: Option<String>,
    stsz_count: Option<u32>,
    stts_count: Option<u32>,
    stts_total_delta: Option<u64>,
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
    let mut tkhd_dims: Option<(u32, u32)> = None;
    let mut mdia = TrackMdiaState::default();

    let mut off = 0usize;
    while off < trak.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(trak, off) else {
            break;
        };
        if tag == *b"tkhd" {
            tkhd_dims = parse_tkhd_dimensions(payload);
        } else if tag == *b"mdia" {
            inspect_mdia_boxes(payload, &mut mdia);
        }
        off = next;
    }

    let mut track = ParsedVideoTrack {
        is_video_handler: mdia.is_video_handler,
        media_duration_ms: mdia.media_duration_ms,
        width: None,
        height: None,
        codec: mdia.codec,
        frame_count: mdia.stsz_count.or(mdia.stts_count),
    };
    if let Some((w, h)) = mdia.stsd_dims.or(tkhd_dims) {
        track.width = Some(w);
        track.height = Some(h);
    }
    if track.media_duration_ms.is_none()
        && let (Some(ts), Some(total_delta)) = (mdia.mdhd_timescale, mdia.stts_total_delta)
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

fn inspect_mdia_boxes(mdia: &[u8], state: &mut TrackMdiaState) {
    let mut off = 0usize;
    while off < mdia.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(mdia, off) else {
            break;
        };
        if tag == *b"mdhd" {
            if state.media_duration_ms.is_none() {
                state.media_duration_ms = parse_mvhd_or_mdhd_duration_ms(payload);
            }
            if state.mdhd_timescale.is_none() {
                state.mdhd_timescale = parse_mdhd_timescale(payload);
            }
        } else if tag == *b"hdlr" {
            // FullBox: 4 bytes version/flags + 4 bytes pre_defined + 4 bytes handler_type
            if payload.len() >= 12 && &payload[8..12] == b"vide" {
                state.is_video_handler = true;
            }
        } else if tag == *b"minf" {
            inspect_minf_boxes(payload, state);
        }
        off = next;
    }
}

fn inspect_minf_boxes(minf: &[u8], state: &mut TrackMdiaState) {
    let mut off = 0usize;
    while off < minf.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(minf, off) else {
            break;
        };
        if tag == *b"stbl" {
            inspect_stbl_boxes(payload, state);
        }
        off = next;
    }
}

fn inspect_stbl_boxes(stbl: &[u8], state: &mut TrackMdiaState) {
    let mut off = 0usize;
    while off < stbl.len() {
        let Ok((tag, payload, next)) = parse_bmff_box(stbl, off) else {
            break;
        };
        if tag == *b"stsd" {
            inspect_stsd_box(payload, &mut state.stsd_dims, &mut state.codec);
        } else if tag == *b"stsz" {
            // FullBox: 4 bytes version/flags + 4 bytes sample_size + 4 bytes sample_count
            if payload.len() >= 12 {
                let count = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
                state.stsz_count = Some(count);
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
                    state.stts_count = Some(c32);
                }
                if total_delta > 0 {
                    state.stts_total_delta = Some(total_delta);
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
