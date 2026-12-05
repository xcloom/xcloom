use crate::report::MetricState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Minimum fraction of frame pixels that must spike and revert to classify a transient flash.
pub const FLICKER_MIN_PIXEL_RATIO: f64 = 0.15;

/// Minimum absolute relative-luminance change (`[0.0, 1.0]`) required on a candidate spike frame.
pub const FLICKER_MIN_LUMA_DELTA: f32 = 0.40;

/// Maximum residual luminance distance from the pre-flash baseline on the revert frame.
pub const FLICKER_MAX_REVERT_BASELINE_DIFF: f32 = 0.20;

/// Minimum reverse luminance step between spike frame and revert frame.
pub const FLICKER_MIN_REVERT_STEP: f32 = 0.25;

/// Minimum bounding-box displacement in points considered for sibling jitter analysis.
pub const JITTER_MIN_DISPLACEMENT_PT: f64 = 1.0;

/// Maximum residual distance from baseline for a 1-frame layout snap-back jitter event.
pub const JITTER_SNAP_TOLERANCE_PT: f64 = 0.5;

/// Axis-aligned element layout box captured alongside a frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElementBoundingBox {
    pub id: String,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Captured RGBA8 frame buffer with optional layout geometry.
#[derive(Debug, Clone, PartialEq)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp_ms: f64,
    pub rgba: Vec<u8>,
    pub element_boxes: Vec<ElementBoundingBox>,
}

impl RgbaFrame {
    pub fn new(width: u32, height: u32, timestamp_ms: f64, rgba: Vec<u8>) -> Self {
        Self {
            width,
            height,
            timestamp_ms,
            rgba,
            element_boxes: Vec::new(),
        }
    }

    pub fn solid_rgb(width: u32, height: u32, timestamp_ms: f64, r: u8, g: u8, b: u8) -> Self {
        let pixels = (width as usize).saturating_mul(height as usize);
        let mut rgba = Vec::with_capacity(pixels.saturating_mul(4));
        for _ in 0..pixels {
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        Self::new(width, height, timestamp_ms, rgba)
    }

    pub fn with_boxes(mut self, boxes: Vec<ElementBoundingBox>) -> Self {
        self.element_boxes = boxes;
        self
    }
}

/// Direction of a detected transient luminance flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlickerPolarity {
    BrightFlash,
    DarkFlash,
    Mixed,
}

/// Transient 1-2 frame luminance spike that reverts to baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualFlickerEvent {
    pub code: String,
    pub baseline_frame: usize,
    pub spike_start_frame: usize,
    pub spike_end_frame: usize,
    pub revert_frame: usize,
    pub affected_pixel_ratio: f64,
    pub mean_luma_delta: f64,
    pub polarity: FlickerPolarity,
}

/// Detected layout bounding-box oscillation across consecutive frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiblingJitterEvent {
    pub code: String,
    pub element_id: String,
    pub start_frame: usize,
    pub end_frame: usize,
    pub oscillation_count: usize,
    pub max_displacement_pt: f64,
}

fn default_jitter_unavailable() -> MetricState<Vec<SiblingJitterEvent>> {
    MetricState::unavailable("sibling jitter telemetry not present in report")
}

/// Measured visual stability result for a validated frame sequence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualStabilityReport {
    pub frame_count: usize,
    pub width: u32,
    pub height: u32,
    pub flickers: Vec<VisualFlickerEvent>,
    pub sibling_jitters: Vec<SiblingJitterEvent>,
    #[serde(default = "default_jitter_unavailable")]
    pub jitter: MetricState<Vec<SiblingJitterEvent>>,
}

impl VisualStabilityReport {
    pub fn is_stable(&self) -> bool {
        self.flickers.is_empty() && self.sibling_jitters.is_empty()
    }

    /// Whether the luminance flicker check found zero transient flashes.
    pub fn is_flicker_stable(&self) -> bool {
        self.flickers.is_empty()
    }

    /// Overall visual stability across both flicker and sibling jitter.
    ///
    /// Returns `Some(false)` when a luminance flicker was observed, `Some(true)` only when both
    /// flicker and sibling jitter were measured with zero defects, and `None` when no flicker
    /// occurred but sibling jitter was `Unavailable`.
    pub fn overall_stable(&self) -> Option<bool> {
        if !self.flickers.is_empty() {
            return Some(false);
        }
        match &self.jitter {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                Some(value.is_empty())
            }
            MetricState::Unavailable { .. } => None,
        }
    }

    /// Scope of the stability verdict (`"flicker_and_jitter"` or `"flicker_only"`).
    pub fn stable_scope(&self) -> &'static str {
        if self.jitter.is_measured() {
            "flicker_and_jitter"
        } else {
            "flicker_only"
        }
    }
}

/// Compute Rec. 709 relative luminance normalized to `[0.0, 1.0]`.
#[inline]
pub fn pixel_luma(r: u8, g: u8, b: u8) -> f32 {
    (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0
}

/// Bounded-memory streaming analyzer for transient luminance flashes (`VISUAL_FLICKER`)
/// and optional bounding-box oscillation (`SIBLING_JITTER`).
///
/// Retains at most a 4-frame luminance sliding window in memory regardless of total
/// frame count, allowing long high-FPS captures to be audited without unbounded RAM.
#[derive(Debug, Default)]
pub struct FrameSequenceAnalyzer {
    frame_count: usize,
    width: Option<u32>,
    height: Option<u32>,
    pixel_count: usize,
    expected_bytes: usize,
    unavailable_reason: Option<String>,
    window: VecDeque<Vec<f32>>,
    window_base_idx: usize,
    flickers: Vec<VisualFlickerEvent>,
    frames_with_boxes: usize,
    box_series: BTreeMap<String, Vec<(usize, ElementBoundingBox)>>,
}

impl FrameSequenceAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of frames pushed into this analyzer so far.
    pub fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// Current number of buffered luminance frames in the sliding window (always bounded `<= 4`).
    pub fn buffered_window_len(&self) -> usize {
        self.window.len()
    }

    /// Push one decoded RGBA8 frame and optional layout bounding boxes into the streaming analyzer.
    pub fn push_rgba(
        &mut self,
        width: u32,
        height: u32,
        rgba: &[u8],
        element_boxes: &[ElementBoundingBox],
    ) {
        let idx = self.frame_count;
        self.frame_count += 1;

        if self.unavailable_reason.is_some() {
            return;
        }

        if let (Some(exp_w), Some(exp_h)) = (self.width, self.height) {
            if width != exp_w || height != exp_h {
                self.unavailable_reason = Some(format!(
                    "frame {idx} dimensions {width}x{height} do not match frame 0 ({exp_w}x{exp_h})"
                ));
                self.window.clear();
                return;
            }
        } else {
            if width == 0 || height == 0 {
                self.unavailable_reason =
                    Some(format!("invalid zero frame dimensions ({width}x{height})"));
                return;
            }
            let Some(pixel_count) = (width as usize).checked_mul(height as usize) else {
                self.unavailable_reason = Some("frame pixel count overflowed usize".to_string());
                return;
            };
            let Some(expected_bytes) = pixel_count.checked_mul(4) else {
                self.unavailable_reason =
                    Some("frame RGBA byte length overflowed usize".to_string());
                return;
            };
            self.width = Some(width);
            self.height = Some(height);
            self.pixel_count = pixel_count;
            self.expected_bytes = expected_bytes;
        }

        if rgba.len() != self.expected_bytes {
            self.unavailable_reason = Some(format!(
                "frame {idx} RGBA buffer length {} does not match expected {} bytes",
                rgba.len(),
                self.expected_bytes
            ));
            self.window.clear();
            return;
        }

        if !element_boxes.is_empty() {
            self.frames_with_boxes += 1;
            for b in element_boxes {
                if b.x.is_finite() && b.y.is_finite() && b.width.is_finite() && b.height.is_finite()
                {
                    self.box_series
                        .entry(b.id.clone())
                        .or_default()
                        .push((idx, b.clone()));
                }
            }
        }

        let mut luma = Vec::with_capacity(self.pixel_count);
        for px in rgba.as_chunks::<4>().0 {
            luma.push(pixel_luma(px[0], px[1], px[2]));
        }
        self.window.push_back(luma);

        if self.window.len() == 4 {
            self.evaluate_window_head();
        }
    }

    /// Push a [`RgbaFrame`] into the streaming analyzer.
    pub fn push_frame(&mut self, frame: &RgbaFrame) {
        self.push_rgba(frame.width, frame.height, &frame.rgba, &frame.element_boxes);
    }

    fn evaluate_window_head(&mut self) {
        if self.window.len() < 3 {
            return;
        }

        let baseline_idx = self.window_base_idx;
        let spike_idx = baseline_idx + 1;
        let total_pixels_f64 = self.pixel_count as f64;

        let baseline = &self.window[0];
        let spike = &self.window[1];

        let mut spiked_count = 0usize;
        for i in 0..self.pixel_count {
            if (spike[i] - baseline[i]).abs() >= FLICKER_MIN_LUMA_DELTA {
                spiked_count += 1;
            }
        }

        let spiked_ratio = spiked_count as f64 / total_pixels_f64;
        let mut matched_offset: Option<usize> = None;

        if spiked_ratio >= FLICKER_MIN_PIXEL_RATIO {
            let max_offset = (self.window.len() - 2).min(2);
            for offset in 0..max_offset {
                let revert = &self.window[2 + offset];
                let revert_idx = spike_idx + 1 + offset;
                let mut reverted_count = 0usize;
                let mut bright_count = 0usize;
                let mut dark_count = 0usize;
                let mut abs_delta_sum = 0.0f64;

                for i in 0..self.pixel_count {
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
                        baseline_frame: baseline_idx,
                        spike_start_frame: spike_idx,
                        spike_end_frame: revert_idx - 1,
                        revert_frame: revert_idx,
                        affected_pixel_ratio: reverted_ratio,
                        mean_luma_delta,
                        polarity,
                    });
                    matched_offset = Some(offset);
                    break;
                }
            }
        }

        let pop_count = match matched_offset {
            Some(offset) => 2 + offset,
            None => 1,
        };
        for _ in 0..pop_count {
            self.window.pop_front();
        }
        self.window_base_idx += pop_count;
    }

    /// Finalize streaming analysis and produce an honest [`VisualStabilityReport`].
    pub fn finish(mut self) -> MetricState<VisualStabilityReport> {
        if let Some(reason) = self.unavailable_reason {
            return MetricState::unavailable(reason);
        }
        if self.frame_count < 2 {
            return MetricState::unavailable(format!(
                "visual stability analysis requires at least 2 RGBA frames; received {}",
                self.frame_count
            ));
        }

        while self.window.len() >= 3 {
            self.evaluate_window_head();
        }

        let (sibling_jitters, jitter) = if self.frames_with_boxes == 0 {
            (
                Vec::new(),
                MetricState::unavailable(
                    "no element bounding boxes were supplied with the frame sequence; sibling jitter cannot be measured from raw pixels",
                ),
            )
        } else if self.frames_with_boxes < 3 {
            (
                Vec::new(),
                MetricState::unavailable(format!(
                    "sibling jitter analysis requires element bounding boxes on at least 3 frames; received {}",
                    self.frames_with_boxes
                )),
            )
        } else {
            let jitters = detect_sibling_jitter_owned(&self.box_series);
            (jitters.clone(), MetricState::measured(jitters))
        };

        MetricState::measured(VisualStabilityReport {
            frame_count: self.frame_count,
            width: self.width.unwrap_or(0),
            height: self.height.unwrap_or(0),
            flickers: self.flickers,
            sibling_jitters,
            jitter,
        })
    }
}

/// Analyze a sequence of RGBA frames for transient visual flashes (`VISUAL_FLICKER`)
/// and bounding-box oscillation (`SIBLING_JITTER`).
///
/// Returns `MetricState::Unavailable` whenever fewer than 2 valid frames are provided
/// or frame dimensions/buffer lengths are inconsistent.
pub fn analyze_frame_sequence(frames: &[RgbaFrame]) -> MetricState<VisualStabilityReport> {
    let mut analyzer = FrameSequenceAnalyzer::new();
    for frame in frames {
        analyzer.push_frame(frame);
    }
    analyzer.finish()
}

fn detect_sibling_jitter_owned(
    series: &BTreeMap<String, Vec<(usize, ElementBoundingBox)>>,
) -> Vec<SiblingJitterEvent> {
    let borrowed: BTreeMap<&str, Vec<(usize, &ElementBoundingBox)>> = series
        .iter()
        .map(|(k, v)| (k.as_str(), v.iter().map(|(idx, b)| (*idx, b)).collect()))
        .collect();
    detect_sibling_jitter_from_series(&borrowed)
}

/// Detect bounding-box oscillations (`SIBLING_JITTER`) across a sequence of frame layout boxes.
pub fn detect_sibling_jitter(frame_boxes: &[&[ElementBoundingBox]]) -> Vec<SiblingJitterEvent> {
    let mut series: BTreeMap<&str, Vec<(usize, &ElementBoundingBox)>> = BTreeMap::new();
    for (frame_idx, boxes) in frame_boxes.iter().enumerate() {
        for b in *boxes {
            if b.x.is_finite() && b.y.is_finite() && b.width.is_finite() && b.height.is_finite() {
                series
                    .entry(b.id.as_str())
                    .or_default()
                    .push((frame_idx, b));
            }
        }
    }
    detect_sibling_jitter_from_series(&series)
}

fn detect_sibling_jitter_from_series(
    series: &BTreeMap<&str, Vec<(usize, &ElementBoundingBox)>>,
) -> Vec<SiblingJitterEvent> {
    let mut events = Vec::new();
    for (&element_id, samples) in series {
        if samples.len() < 4 {
            continue;
        }
        let mut best: Option<(usize, usize, usize, f64)> = None;
        for axis in 0..4 {
            let vals: Vec<(usize, f64)> = samples
                .iter()
                .map(|(idx, b)| {
                    let v = match axis {
                        0 => b.x,
                        1 => b.y,
                        2 => b.width,
                        _ => b.height,
                    };
                    (*idx, v)
                })
                .collect();

            if let Some(hit) = detect_axis_jitter(&vals) {
                let replace = match best {
                    None => true,
                    Some((_, _, prev_osc, prev_disp)) => {
                        hit.2 > prev_osc || (hit.2 == prev_osc && hit.3 > prev_disp)
                    }
                };
                if replace {
                    best = Some(hit);
                }
            }
        }

        if let Some((start_frame, end_frame, oscillation_count, max_displacement_pt)) = best {
            events.push(SiblingJitterEvent {
                code: "SIBLING_JITTER".to_string(),
                element_id: element_id.to_string(),
                start_frame,
                end_frame,
                oscillation_count,
                max_displacement_pt,
            });
        }
    }
    events
}

fn detect_axis_jitter(values: &[(usize, f64)]) -> Option<(usize, usize, usize, f64)> {
    #[derive(Clone, Copy)]
    struct Step {
        from_frame: usize,
        to_frame: usize,
        delta: f64,
    }

    let mut steps = Vec::new();
    for pair in values.windows(2) {
        let (f0, v0) = pair[0];
        let (f1, v1) = pair[1];
        let delta = v1 - v0;
        if delta.abs() >= JITTER_MIN_DISPLACEMENT_PT {
            steps.push(Step {
                from_frame: f0,
                to_frame: f1,
                delta,
            });
        }
    }

    if steps.len() < 3 {
        return None;
    }

    let mut best: Option<(usize, usize, usize, f64)> = None;
    let mut run_reversals = 0usize;
    let mut run_start = 0usize;
    let mut run_max_disp = 0.0f64;

    for pair in steps.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        let opposite_sign = prev.delta * curr.delta < 0.0;
        let contiguous = curr.from_frame.saturating_sub(prev.to_frame) <= 1;
        let prev_abs = prev.delta.abs();
        let curr_abs = curr.delta.abs();
        let comparable_rebound = curr_abs >= 0.5 * prev_abs && prev_abs >= 0.5 * curr_abs;

        if opposite_sign && contiguous && comparable_rebound {
            if run_reversals == 0 {
                run_start = prev.from_frame;
                run_max_disp = prev_abs.max(curr_abs);
            } else {
                run_max_disp = run_max_disp.max(prev_abs).max(curr_abs);
            }
            run_reversals += 1;
            let run_end = curr.to_frame;

            if run_reversals >= 2 {
                let replace = match best {
                    None => true,
                    Some((_, _, b_rev, b_disp)) => {
                        run_reversals > b_rev || (run_reversals == b_rev && run_max_disp > b_disp)
                    }
                };
                if replace {
                    best = Some((run_start, run_end, run_reversals, run_max_disp));
                }
            }
        } else {
            run_reversals = 0;
            run_max_disp = 0.0;
        }
    }

    best
}
