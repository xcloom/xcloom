use super::http::{
    map_confined_path_error, read_confined_repo_file_nofollow, read_file_nofollow_bounded,
    workspace_roots, EngineError,
};
use super::{
    MAX_FEEL_AUDIT_FRAMES, MAX_FEEL_FRAME_DIMENSION, MAX_FEEL_FRAME_FILE_BYTES,
    MAX_FEEL_FRAME_PIXELS, MAX_FEEL_PROBE_JSONL_BYTES, MAX_FEEL_TOTAL_COMPRESSED_BYTES,
};
use crate::dag::{resolve_confined_worktree_path, validate_node_id};
use crate::server::{ApiResult, CanvasServerState};
use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use xcloom_feel::{
    pixel_luma, BudgetEvaluation, FeelAuditReport, FeelBudget, FlickerPolarity, MetricState,
    VisualFlickerEvent, VisualStabilityReport, FLICKER_MAX_REVERT_BASELINE_DIFF,
    FLICKER_MIN_LUMA_DELTA, FLICKER_MIN_PIXEL_RATIO, FLICKER_MIN_REVERT_STEP,
};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FeelAuditRequest {
    #[serde(default)]
    pub probe_jsonl_rel: Option<String>,
    #[serde(default)]
    pub probe_jsonl: Option<String>,
    #[serde(default)]
    pub frames_dir_rel: Option<String>,
    #[serde(default)]
    pub frame_paths_rel: Option<Vec<String>>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub budget_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeelAuditHttpResponse {
    pub ok: bool,
    pub budget_mode: String,
    pub probe_source: String,
    pub frames_examined: usize,
    pub report: FeelAuditReport,
    pub evaluation: BudgetEvaluation,
}

/// Fast pre-check of the PNG signature + IHDR chunk dimensions before allocating decoder state,
/// returning `413 Payload Too Large` on oversized dimensions.
pub(super) fn precheck_png_ihdr_dimensions(
    bytes: &[u8],
    max_pixels: u64,
) -> Result<(), EngineError> {
    if bytes.len() >= 24 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if width == 0 || height == 0 {
            return Err(EngineError::BadRequest(format!(
                "invalid zero PNG dimensions ({width}x{height})"
            )));
        }
        let pixels = u64::from(width)
            .checked_mul(u64::from(height))
            .ok_or_else(|| EngineError::PayloadTooLarge("PNG pixel count overflow".into()))?;
        if width > MAX_FEEL_FRAME_DIMENSION
            || height > MAX_FEEL_FRAME_DIMENSION
            || pixels > max_pixels
        {
            return Err(EngineError::PayloadTooLarge(format!(
                "PNG dimensions {width}x{height} ({pixels} pixels) exceed limit {MAX_FEEL_FRAME_DIMENSION}x{MAX_FEEL_FRAME_DIMENSION} / {max_pixels} pixels"
            )));
        }
    }
    Ok(())
}

pub(super) fn map_png_decode_error(ctx: &str, err: png::DecodingError) -> EngineError {
    match err {
        png::DecodingError::LimitsExceeded => {
            EngineError::PayloadTooLarge(format!("{ctx}: PNG exceeded memory/dimension limits"))
        }
        other => EngineError::BadRequest(format!("{ctx}: {other}")),
    }
}

/// Decode a PNG from `bytes` while enforcing strict IHDR dimension and pixel limits BEFORE
/// allocating the decoded pixel buffer, returning Rec. 709 luma `[0.0, 1.0]` per pixel.
fn decode_png_to_luma_bounded(
    bytes: &[u8],
    scratch_buf: &mut Vec<u8>,
) -> Result<(u32, u32, Vec<f32>), EngineError> {
    precheck_png_ihdr_dimensions(bytes, MAX_FEEL_FRAME_PIXELS)?;

    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: (MAX_FEEL_FRAME_PIXELS as usize).saturating_mul(4),
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| map_png_decode_error("invalid PNG header", e))?;

    let info = reader.info();
    let width = info.width;
    let height = info.height;
    if width == 0 || height == 0 {
        return Err(EngineError::BadRequest(format!(
            "invalid zero PNG dimensions ({width}x{height})"
        )));
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or_else(|| EngineError::PayloadTooLarge("PNG pixel count overflow".into()))?;
    if width > MAX_FEEL_FRAME_DIMENSION
        || height > MAX_FEEL_FRAME_DIMENSION
        || pixels > MAX_FEEL_FRAME_PIXELS
    {
        return Err(EngineError::PayloadTooLarge(format!(
            "PNG dimensions {width}x{height} ({pixels} pixels) exceed limit {MAX_FEEL_FRAME_DIMENSION}x{MAX_FEEL_FRAME_DIMENSION} / {MAX_FEEL_FRAME_PIXELS} pixels"
        )));
    }

    let out_size = reader.output_buffer_size().ok_or_else(|| {
        EngineError::PayloadTooLarge("PNG decoded frame buffer size overflow".into())
    })?;
    scratch_buf.resize(out_size, 0);
    let frame_info = reader
        .next_frame(scratch_buf)
        .map_err(|e| map_png_decode_error("decoding PNG frame", e))?;
    let data = &scratch_buf[..frame_info.buffer_size()];
    let pixel_count = usize::try_from(pixels)
        .map_err(|_| EngineError::PayloadTooLarge("PNG pixel count exceeds usize".into()))?;
    let mut luma = Vec::with_capacity(pixel_count);

    match frame_info.color_type {
        png::ColorType::Rgba => {
            if data.len() < pixel_count.saturating_mul(4) {
                return Err(EngineError::BadRequest("truncated RGBA PNG frame".into()));
            }
            for px in data[..pixel_count * 4].as_chunks::<4>().0 {
                luma.push(pixel_luma(px[0], px[1], px[2]));
            }
        }
        png::ColorType::Rgb => {
            if data.len() < pixel_count.saturating_mul(3) {
                return Err(EngineError::BadRequest("truncated RGB PNG frame".into()));
            }
            for px in data[..pixel_count * 3].as_chunks::<3>().0 {
                luma.push(pixel_luma(px[0], px[1], px[2]));
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if data.len() < pixel_count.saturating_mul(2) {
                return Err(EngineError::BadRequest(
                    "truncated GrayscaleAlpha PNG frame".into(),
                ));
            }
            for px in data[..pixel_count * 2].as_chunks::<2>().0 {
                luma.push(pixel_luma(px[0], px[0], px[0]));
            }
        }
        png::ColorType::Grayscale => {
            if data.len() < pixel_count {
                return Err(EngineError::BadRequest(
                    "truncated Grayscale PNG frame".into(),
                ));
            }
            for &v in &data[..pixel_count] {
                luma.push(pixel_luma(v, v, v));
            }
        }
        other => {
            return Err(EngineError::BadRequest(format!(
                "unsupported decoded PNG color type: {other:?}"
            )));
        }
    }

    Ok((width, height, luma))
}

/// Bounded sliding-window visual flicker detector holding at most 4 luma frames in RAM
/// (never buffering the full frame sequence or decoded RGBA frames).
struct StreamingFlickerDetector {
    dims: Option<(u32, u32)>,
    mismatch_reason: Option<String>,
    total_frames: usize,
    next_k: usize,
    window: VecDeque<(usize, Vec<f32>)>,
    flickers: Vec<VisualFlickerEvent>,
}

impl StreamingFlickerDetector {
    fn new() -> Self {
        Self {
            dims: None,
            mismatch_reason: None,
            total_frames: 0,
            next_k: 1,
            window: VecDeque::with_capacity(4),
            flickers: Vec::new(),
        }
    }

    fn push_luma(&mut self, width: u32, height: u32, luma: Vec<f32>) {
        let idx = self.total_frames;
        self.total_frames += 1;

        if self.mismatch_reason.is_some() {
            return;
        }
        match self.dims {
            None => self.dims = Some((width, height)),
            Some((w0, h0)) if w0 != width || h0 != height => {
                self.mismatch_reason = Some(format!(
                    "frame {idx} dimensions {width}x{height} do not match frame 0 ({w0}x{h0})"
                ));
                self.window.clear();
                return;
            }
            Some(_) => {}
        }

        self.window.push_back((idx, luma));
        self.drain_ready(false);
    }

    fn frame_in_window(&self, target_idx: usize) -> Option<&[f32]> {
        self.window
            .iter()
            .find(|(idx, _)| *idx == target_idx)
            .map(|(_, data)| data.as_slice())
    }

    fn prune_window(&mut self) {
        let keep_from = self.next_k.saturating_sub(1);
        while let Some((front_idx, _)) = self.window.front() {
            if *front_idx < keep_from {
                self.window.pop_front();
            } else {
                break;
            }
        }
    }

    fn drain_ready(&mut self, flushing: bool) {
        loop {
            self.prune_window();
            let k = self.next_k;
            // To evaluate `k` identically to `analyze_frame_sequence`, we need up to `k + 2`
            // (unless flushing at EOF, where `k + 1 < total_frames` suffices).
            let ready = if flushing {
                k + 1 < self.total_frames
            } else {
                k + 2 < self.total_frames
            };
            if !ready {
                break;
            }

            let (Some(baseline), Some(spike)) =
                (self.frame_in_window(k - 1), self.frame_in_window(k))
            else {
                self.next_k += 1;
                continue;
            };

            let pixel_count = baseline.len();
            if pixel_count == 0 {
                self.next_k += 1;
                continue;
            }
            let total_pixels_f64 = pixel_count as f64;

            let mut spiked_count = 0usize;
            for i in 0..pixel_count {
                if (spike[i] - baseline[i]).abs() >= FLICKER_MIN_LUMA_DELTA {
                    spiked_count += 1;
                }
            }

            let spiked_ratio = spiked_count as f64 / total_pixels_f64;
            let mut matched_revert: Option<usize> = None;

            if spiked_ratio >= FLICKER_MIN_PIXEL_RATIO {
                let max_revert = (k + 2).min(self.total_frames - 1);
                for revert_idx in (k + 1)..=max_revert {
                    let Some(revert) = self.frame_in_window(revert_idx) else {
                        break;
                    };
                    let mut reverted_count = 0usize;
                    let mut bright_count = 0usize;
                    let mut dark_count = 0usize;
                    let mut abs_delta_sum = 0.0f64;

                    for i in 0..pixel_count {
                        let delta_spike = spike[i] - baseline[i];
                        if delta_spike.abs() < FLICKER_MIN_LUMA_DELTA {
                            continue;
                        }
                        let delta_revert = revert[i] - spike[i];
                        let baseline_diff = (revert[i] - baseline[i]).abs();
                        if delta_spike * delta_revert < 0.0
                            && delta_revert.abs() >= FLICKER_MIN_REVERT_STEP
                            && baseline_diff <= FLICKER_MAX_REVERT_BASELINE_DIFF
                        {
                            reverted_count += 1;
                            abs_delta_sum += f64::from(delta_spike.abs());
                            if delta_spike > 0.0 {
                                bright_count += 1;
                            } else {
                                dark_count += 1;
                            }
                        }
                    }

                    let reverted_ratio = reverted_count as f64 / total_pixels_f64;
                    if reverted_ratio >= FLICKER_MIN_PIXEL_RATIO {
                        let polarity = if bright_count * 5 >= reverted_count * 4 {
                            FlickerPolarity::BrightFlash
                        } else if dark_count * 5 >= reverted_count * 4 {
                            FlickerPolarity::DarkFlash
                        } else {
                            FlickerPolarity::Mixed
                        };
                        let mean_luma_delta = abs_delta_sum / reverted_count as f64;
                        self.flickers.push(VisualFlickerEvent {
                            code: "VISUAL_FLICKER".to_string(),
                            baseline_frame: k - 1,
                            spike_start_frame: k,
                            spike_end_frame: revert_idx - 1,
                            revert_frame: revert_idx,
                            affected_pixel_ratio: reverted_ratio,
                            mean_luma_delta,
                            polarity,
                        });
                        matched_revert = Some(revert_idx);
                        break;
                    }
                }
            }

            if let Some(revert_idx) = matched_revert {
                self.next_k = revert_idx + 1;
            } else {
                self.next_k += 1;
            }
        }
        self.prune_window();
    }

    fn finish(mut self) -> MetricState<VisualStabilityReport> {
        if let Some(reason) = self.mismatch_reason {
            return MetricState::unavailable(reason);
        }
        if self.total_frames < 2 {
            return MetricState::unavailable(format!(
                "visual stability analysis requires at least 2 PNG frames; received {}",
                self.total_frames
            ));
        }
        self.drain_ready(true);
        let (width, height) = self.dims.unwrap_or((0, 0));
        MetricState::measured(VisualStabilityReport {
            frame_count: self.total_frames,
            width,
            height,
            flickers: self.flickers,
            sibling_jitters: Vec::new(),
            jitter: MetricState::unavailable(
                "PNG-only frame sequence includes no element bounding boxes",
            ),
        })
    }
}

fn collect_png_paths_in_dir(dir: &Path) -> Result<Vec<PathBuf>, EngineError> {
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EngineError::NotFound(format!("frames directory not found: '{}'", dir.display()))
        } else {
            EngineError::Internal(format!("stat frames dir '{}': {e}", dir.display()))
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(EngineError::Forbidden(format!(
            "symlink escape: frames directory '{}' cannot be a symlink",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(EngineError::BadRequest(format!(
            "frames path '{}' is not a directory",
            dir.display()
        )));
    }

    let mut pngs = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| {
        EngineError::Internal(format!("reading frames dir '{}': {e}", dir.display()))
    })? {
        let entry =
            entry.map_err(|e| EngineError::Internal(format!("iterating frames dir: {e}")))?;
        let path = entry.path();
        if path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        {
            pngs.push(path);
            if pngs.len() > MAX_FEEL_AUDIT_FRAMES {
                return Err(EngineError::PayloadTooLarge(format!(
                    "frame count exceeds maximum {MAX_FEEL_AUDIT_FRAMES} frames"
                )));
            }
        }
    }
    pngs.sort();
    Ok(pngs)
}

pub(super) async fn handle_feel_audit(
    State(state): State<CanvasServerState>,
    Json(req): Json<FeelAuditRequest>,
) -> ApiResult<Json<FeelAuditHttpResponse>> {
    let (repo_root, canvas_dir) = workspace_roots(&state).await;

    // Optional node motion frames dir lookup (if node_id given and no explicit frames_dir_rel/frame_paths_rel).
    let node_motion_dir: Option<PathBuf> = if let Some(ref node_id) = req.node_id {
        validate_node_id(node_id)
            .map_err(|e| EngineError::BadRequest(format!("{e:#}")).into_api_error())?;
        let ws = state.workspace().lock().await;
        if ws.get_node(node_id).is_none() {
            return Err(
                EngineError::NotFound(format!("node '{node_id}' not found")).into_api_error()
            );
        }
        let dir = canvas_dir.join("nodes").join(node_id).join("motion");
        if dir.is_dir() {
            Some(dir)
        } else {
            None
        }
    } else {
        None
    };

    let (budget, budget_mode) = match req.budget_mode.as_deref().map(str::trim) {
        Some("60hz") | Some("sixty_hz") => (FeelBudget::sixty_hz(), "sixty_hz".to_string()),
        None | Some("") | Some("120hz") | Some("strict") | Some("strict_120hz") => {
            (FeelBudget::strict(), "strict_120hz".to_string())
        }
        Some(other) => {
            return Err(EngineError::BadRequest(format!(
                "unsupported budget_mode '{other}' (expected '120hz' or '60hz')"
            ))
            .into_api_error());
        }
    };

    let res = tokio::task::spawn_blocking(move || -> Result<FeelAuditHttpResponse, EngineError> {
        // 1. Load optional probe JSONL (inline or confined file via O_NOFOLLOW).
        let (mut report, probe_source) = if let Some(inline) = req
            .probe_jsonl
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            if inline.len() as u64 > MAX_FEEL_PROBE_JSONL_BYTES {
                return Err(EngineError::PayloadTooLarge(format!(
                    "inline probe_jsonl ({} bytes) exceeds limit {MAX_FEEL_PROBE_JSONL_BYTES}",
                    inline.len()
                )));
            }
            let rep = FeelAuditReport::from_probe_jsonl(inline)
                .map_err(|e| EngineError::BadRequest(format!("invalid probe_jsonl: {e:#}")))?;
            (rep, "inline".to_string())
        } else if let Some(rel) = req
            .probe_jsonl_rel
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let bytes =
                read_confined_repo_file_nofollow(&repo_root, rel, MAX_FEEL_PROBE_JSONL_BYTES)?;
            let text = String::from_utf8(bytes)
                .map_err(|e| EngineError::BadRequest(format!("probe_jsonl_rel is not UTF-8: {e}")))?;
            let rep = FeelAuditReport::from_probe_jsonl(&text)
                .map_err(|e| EngineError::BadRequest(format!("invalid probe_jsonl_rel: {e:#}")))?;
            (rep, "file".to_string())
        } else {
            (
                FeelAuditReport::unavailable(
                    "no live probe JSONL telemetry was supplied to /api/engines/feel/audit",
                ),
                "unavailable".to_string(),
            )
        };

        // 2. Collect bounded PNG frame paths.
        let frame_paths: Vec<PathBuf> = if let Some(rel_list) = req.frame_paths_rel {
            if rel_list.len() > MAX_FEEL_AUDIT_FRAMES {
                return Err(EngineError::PayloadTooLarge(format!(
                    "frame_paths_rel length {} exceeds maximum {MAX_FEEL_AUDIT_FRAMES}",
                    rel_list.len()
                )));
            }
            let mut resolved = Vec::with_capacity(rel_list.len());
            for rel in rel_list {
                let p = resolve_confined_worktree_path(&repo_root, rel.trim(), false)
                    .map_err(map_confined_path_error)?;
                resolved.push(p);
            }
            resolved
        } else if let Some(dir_rel) = req
            .frames_dir_rel
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let dir = resolve_confined_worktree_path(&repo_root, dir_rel, false)
                .map_err(map_confined_path_error)?;
            collect_png_paths_in_dir(&dir)?
        } else if let Some(motion_dir) = node_motion_dir {
            collect_png_paths_in_dir(&motion_dir)?
        } else {
            Vec::new()
        };

        // 3. Stream-decode frames one by one, keeping only a bounded sliding luma window in RAM.
        let frames_examined = frame_paths.len();
        if !frame_paths.is_empty() {
            let mut total_compressed = 0u64;
            let mut scratch_rgba = Vec::new();
            let mut detector = StreamingFlickerDetector::new();

            for path in &frame_paths {
                let png_bytes = read_file_nofollow_bounded(path, MAX_FEEL_FRAME_FILE_BYTES)?;
                total_compressed = total_compressed.saturating_add(png_bytes.len() as u64);
                if total_compressed > MAX_FEEL_TOTAL_COMPRESSED_BYTES {
                    return Err(EngineError::PayloadTooLarge(format!(
                        "total compressed PNG frame bytes exceeded limit {MAX_FEEL_TOTAL_COMPRESSED_BYTES}"
                    )));
                }
                let (w, h, luma) = decode_png_to_luma_bounded(&png_bytes, &mut scratch_rgba)?;
                detector.push_luma(w, h, luma);
            }
            report.visual_stability = detector.finish();
        }

        let evaluation = budget.evaluate(&report);
        Ok(FeelAuditHttpResponse {
            ok: true,
            budget_mode,
            probe_source,
            frames_examined,
            report,
            evaluation,
        })
    })
    .await
    .map_err(|e| EngineError::Internal(format!("feel audit task failed: {e}")).into_api_error())?
    .map_err(EngineError::into_api_error)?;

    Ok(Json(res))
}
