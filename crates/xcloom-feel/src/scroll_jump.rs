use crate::report::ScrollAnchorJump;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default single-frame scroll jump threshold in points (`24.0pt`).
pub const DEFAULT_SCROLL_JUMP_THRESHOLD_PT: f64 = 24.0;
/// Maximum delta (in points) considered stationary between two frames.
pub const DEFAULT_SCROLL_STATIONARY_EPS_PT: f64 = 1.5;
/// Maximum frame gap (in milliseconds) before resetting a scroll view's velocity baseline.
pub const DEFAULT_SCROLL_MAX_FRAME_GAP_MS: f64 = 120.0;

/// Machine-readable classification for a scroll-jump / layout-shift event detected at end-of-frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrollJumpReason {
    /// Content grew/shrank above the viewport without compensating `contentOffset`.
    UncompensatedContentInsert,
    /// `contentOffset` jumped in a single frame while the scroll view was stationary and un-animated.
    StationaryOffsetJump,
    /// `contentOffset` reversed direction by more than threshold in a single frame mid-scroll.
    VelocityReversalJump,
    /// `contentOffset` suffered a single-frame discontinuity inconsistent with ongoing scroll velocity.
    MidScrollDiscontinuityJump,
}

impl ScrollJumpReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UncompensatedContentInsert => "uncompensated_content_insert",
            Self::StationaryOffsetJump => "stationary_offset_jump",
            Self::VelocityReversalJump => "velocity_reversal_jump",
            Self::MidScrollDiscontinuityJump => "mid_scroll_discontinuity_jump",
        }
    }
}

/// Read-only geometry snapshot of a visible subview/cell inside a `UIScrollView` content space.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScrollAnchorSample {
    /// Value-only pointer/tag identity observed during the current frame (never retained).
    pub anchor_id: u64,
    /// Origin Y in the scroll view's content coordinate space (`subview.frame.origin.y`).
    pub content_origin_y: f64,
}

/// Read-only `CADisplayLink` end-of-frame geometry snapshot of one visible `UIScrollView`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScrollViewFrameSnapshot {
    /// Value-only pointer/handle identifying the `UIScrollView` during active visibility.
    pub scroll_view_id: u64,
    /// Diagnostic label (`accessibilityIdentifier` or class name).
    pub label: String,
    /// Monotonic frame timestamp in milliseconds (`CADisplayLink.timestamp * 1000.0`).
    pub frame_timestamp_ms: f64,
    pub content_offset_x: f64,
    pub content_offset_y: f64,
    pub content_size_width: f64,
    pub content_size_height: f64,
    pub adjusted_inset_top: f64,
    pub adjusted_inset_bottom: f64,
    pub is_tracking: bool,
    pub is_dragging: bool,
    pub is_decelerating: bool,
    pub has_active_animation: bool,
    /// Optional read-only snapshot of visible anchor subviews inside the scroll viewport.
    #[serde(default)]
    pub visible_anchors: Vec<ScrollAnchorSample>,
}

/// Configuration for [`ScrollJumpDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScrollJumpDetectorConfig {
    pub jump_threshold_pt: f64,
    pub stationary_eps_pt: f64,
    pub max_frame_gap_ms: f64,
}

impl Default for ScrollJumpDetectorConfig {
    fn default() -> Self {
        Self {
            jump_threshold_pt: DEFAULT_SCROLL_JUMP_THRESHOLD_PT,
            stationary_eps_pt: DEFAULT_SCROLL_STATIONARY_EPS_PT,
            max_frame_gap_ms: DEFAULT_SCROLL_MAX_FRAME_GAP_MS,
        }
    }
}

/// Detected abnormal single-frame scroll jump or uncompensated content layout shift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedScrollJump {
    pub scroll_view_id: u64,
    pub scroll_view: String,
    pub frame_timestamp_ms: f64,
    pub delta_pt: f64,
    pub delta_x_pt: f64,
    pub delta_y_pt: f64,
    pub previous_offset_pt: f64,
    pub current_offset_pt: f64,
    pub content_size_delta_y_pt: f64,
    pub user_tracking: bool,
    pub animated: bool,
    pub reason: ScrollJumpReason,
}

impl DetectedScrollJump {
    pub fn into_report_event(self, ts_ms: Option<f64>) -> ScrollAnchorJump {
        ScrollAnchorJump {
            ts_ms,
            code: "SCROLL_ANCHOR_JUMP".to_string(),
            scroll_view: self.scroll_view,
            delta_pt: self.delta_pt,
            previous_offset_pt: self.previous_offset_pt,
            current_offset_pt: self.current_offset_pt,
            user_tracking: self.user_tracking,
            animated: self.animated,
            delta_y_pt: Some(self.delta_y_pt),
            delta_x_pt: Some(self.delta_x_pt),
            content_size_delta_y_pt: Some(self.content_size_delta_y_pt),
            frame_timestamp_ms: Some(self.frame_timestamp_ms),
            reason: Some(self.reason.as_str().to_string()),
        }
    }
}

#[derive(Debug, Clone)]
struct TrackedScrollView {
    frame_timestamp_ms: f64,
    content_offset_x: f64,
    content_offset_y: f64,
    content_size_height: f64,
    adjusted_inset_top: f64,
    prev_dy: Option<f64>,
    prev_dx: Option<f64>,
    visible_anchors: Vec<ScrollAnchorSample>,
    generation: u64,
}

/// Stateful, value-only, read-only `UIScrollView` geometry-snapshot scroll-jump detector.
///
/// Mirrors the exact detection rules compiled into the non-swizzle iOS Simulator `CADisplayLink`
/// sensor so behavior can be exhaustively verified in-process without simulator overhead.
#[derive(Debug, Clone)]
pub struct ScrollJumpDetector {
    config: ScrollJumpDetectorConfig,
    tracked: BTreeMap<u64, TrackedScrollView>,
    generation: u64,
    samples_processed: u64,
}

impl Default for ScrollJumpDetector {
    fn default() -> Self {
        Self::new(ScrollJumpDetectorConfig::default())
    }
}

impl ScrollJumpDetector {
    pub fn new(config: ScrollJumpDetectorConfig) -> Self {
        Self {
            config,
            tracked: BTreeMap::new(),
            generation: 0,
            samples_processed: 0,
        }
    }

    pub fn config(&self) -> ScrollJumpDetectorConfig {
        self.config
    }

    pub fn samples_processed(&self) -> u64 {
        self.samples_processed
    }

    pub fn tracked_count(&self) -> usize {
        self.tracked.len()
    }

    /// Process a full end-of-frame batch of visible `UIScrollView` snapshots, pruning any scroll
    /// views that vanished from the window hierarchy since the previous frame (preventing stale
    /// state across pointer reuse).
    pub fn process_frame(
        &mut self,
        snapshots: &[ScrollViewFrameSnapshot],
    ) -> Vec<DetectedScrollJump> {
        self.generation = self.generation.saturating_add(1);
        let cur_gen = self.generation;
        let mut detected = Vec::new();

        for snap in snapshots {
            if let Some(jump) = self.observe_one(snap, cur_gen) {
                detected.push(jump);
            }
        }

        // Immediately drop scroll views not observed on this frame.
        self.tracked.retain(|_, state| state.generation == cur_gen);
        detected
    }

    /// Process a single `UIScrollView` snapshot (convenience wrapper for single-scroll-view streams).
    pub fn observe(&mut self, snap: &ScrollViewFrameSnapshot) -> Option<DetectedScrollJump> {
        self.generation = self.generation.saturating_add(1);
        let cur_gen = self.generation;
        self.observe_one(snap, cur_gen)
    }

    fn observe_one(
        &mut self,
        snap: &ScrollViewFrameSnapshot,
        cur_gen: u64,
    ) -> Option<DetectedScrollJump> {
        if !snap.frame_timestamp_ms.is_finite()
            || !snap.content_offset_x.is_finite()
            || !snap.content_offset_y.is_finite()
            || !snap.content_size_width.is_finite()
            || !snap.content_size_height.is_finite()
            || !snap.adjusted_inset_top.is_finite()
            || !snap.adjusted_inset_bottom.is_finite()
        {
            return None;
        }

        self.samples_processed = self.samples_processed.saturating_add(1);
        let threshold = self.config.jump_threshold_pt.max(1.0);
        let stationary_eps = self.config.stationary_eps_pt.max(0.0);

        let Some(prev) = self.tracked.get(&snap.scroll_view_id).cloned() else {
            self.tracked.insert(
                snap.scroll_view_id,
                TrackedScrollView {
                    frame_timestamp_ms: snap.frame_timestamp_ms,
                    content_offset_x: snap.content_offset_x,
                    content_offset_y: snap.content_offset_y,
                    content_size_height: snap.content_size_height,
                    adjusted_inset_top: snap.adjusted_inset_top,
                    prev_dy: None,
                    prev_dx: None,
                    visible_anchors: snap.visible_anchors.clone(),
                    generation: cur_gen,
                },
            );
            return None;
        };

        let dt_ms = snap.frame_timestamp_ms - prev.frame_timestamp_ms;
        if !dt_ms.is_finite() || dt_ms <= 0.0 || dt_ms > self.config.max_frame_gap_ms {
            // Long pause or clock reset: re-baseline without emitting a false jump.
            self.tracked.insert(
                snap.scroll_view_id,
                TrackedScrollView {
                    frame_timestamp_ms: snap.frame_timestamp_ms,
                    content_offset_x: snap.content_offset_x,
                    content_offset_y: snap.content_offset_y,
                    content_size_height: snap.content_size_height,
                    adjusted_inset_top: snap.adjusted_inset_top,
                    prev_dy: None,
                    prev_dx: None,
                    visible_anchors: snap.visible_anchors.clone(),
                    generation: cur_gen,
                },
            );
            return None;
        }

        let dx = snap.content_offset_x - prev.content_offset_x;
        let dy = snap.content_offset_y - prev.content_offset_y;
        let d_content_h = snap.content_size_height - prev.content_size_height;
        let d_inset_top = snap.adjusted_inset_top - prev.adjusted_inset_top;
        let expected_dy = prev.prev_dy.unwrap_or(0.0);

        // 1. Check matched visible anchor subview displacement (exact content-insert shift signal).
        //    If an existing visible cell shifted by `anchor_dy` in content space, a properly
        //    compensated scroll view adds `anchor_dy` to `contentOffset.y` on the same frame so
        //    its screen-space position (`content_origin_y - content_offset_y`) stays smooth.
        let mut matched_anchor_dy: Option<f64> = None;
        let mut matched_uncompensated_y: Option<f64> = None;
        if !prev.visible_anchors.is_empty() && !snap.visible_anchors.is_empty() {
            for cur_a in &snap.visible_anchors {
                if !cur_a.content_origin_y.is_finite() {
                    continue;
                }
                if let Some(prev_a) = prev
                    .visible_anchors
                    .iter()
                    .find(|p| p.anchor_id == cur_a.anchor_id && p.content_origin_y.is_finite())
                {
                    let anchor_dy = cur_a.content_origin_y - prev_a.content_origin_y;
                    let compensation_y = (dy - expected_dy) + d_inset_top;
                    let uncompensated_y = anchor_dy - compensation_y;
                    if matched_anchor_dy.is_none()
                        || uncompensated_y.abs() > matched_uncompensated_y.map_or(0.0, f64::abs)
                    {
                        matched_anchor_dy = Some(anchor_dy);
                        matched_uncompensated_y = Some(uncompensated_y);
                    }
                }
            }
        }

        let mut jump: Option<DetectedScrollJump> = None;
        let compensated_insert = matched_anchor_dy.is_some_and(|a_dy| {
            a_dy.abs() > threshold && matched_uncompensated_y.is_some_and(|u| u.abs() <= threshold)
        });

        if let (Some(anchor_dy), Some(uncomp_y)) = (matched_anchor_dy, matched_uncompensated_y)
            && anchor_dy.abs() > threshold
            && uncomp_y.abs() > threshold
            && !snap.has_active_animation
        {
            jump = Some(DetectedScrollJump {
                scroll_view_id: snap.scroll_view_id,
                scroll_view: snap.label.clone(),
                frame_timestamp_ms: snap.frame_timestamp_ms,
                delta_pt: uncomp_y.abs(),
                delta_x_pt: dx,
                delta_y_pt: uncomp_y,
                previous_offset_pt: prev.content_offset_y,
                current_offset_pt: snap.content_offset_y,
                content_size_delta_y_pt: d_content_h,
                user_tracking: snap.is_tracking,
                animated: snap.has_active_animation,
                reason: ScrollJumpReason::UncompensatedContentInsert,
            });
        }

        // 2. If not already flagged and not a cleanly compensated top-insert, check direct
        //    `contentOffset` jumps (stationary snap, sudden velocity reversal, or mid-scroll
        //    discontinuity).
        if jump.is_none() && !compensated_insert && !snap.has_active_animation {
            let stationary = !snap.is_tracking && !snap.is_dragging && !snap.is_decelerating;
            let abs_dx = dx.abs();
            let abs_dy = dy.abs();
            let mag = dx.hypot(dy);

            if stationary && (abs_dy > threshold || abs_dx > threshold) {
                let reason = if d_content_h.abs() > threshold {
                    ScrollJumpReason::UncompensatedContentInsert
                } else {
                    ScrollJumpReason::StationaryOffsetJump
                };
                jump = Some(DetectedScrollJump {
                    scroll_view_id: snap.scroll_view_id,
                    scroll_view: snap.label.clone(),
                    frame_timestamp_ms: snap.frame_timestamp_ms,
                    delta_pt: mag,
                    delta_x_pt: dx,
                    delta_y_pt: dy,
                    previous_offset_pt: prev.content_offset_y,
                    current_offset_pt: snap.content_offset_y,
                    content_size_delta_y_pt: d_content_h,
                    user_tracking: snap.is_tracking,
                    animated: snap.has_active_animation,
                    reason,
                });
            } else if let Some(prev_dy) = prev.prev_dy {
                let reversed_y =
                    prev_dy.abs() > stationary_eps && dy.abs() > threshold && (prev_dy * dy < 0.0);
                let accel_y = (dy - prev_dy).abs();

                if reversed_y && (!snap.is_tracking || accel_y > threshold * 1.5) {
                    jump = Some(DetectedScrollJump {
                        scroll_view_id: snap.scroll_view_id,
                        scroll_view: snap.label.clone(),
                        frame_timestamp_ms: snap.frame_timestamp_ms,
                        delta_pt: mag,
                        delta_x_pt: dx,
                        delta_y_pt: dy,
                        previous_offset_pt: prev.content_offset_y,
                        current_offset_pt: snap.content_offset_y,
                        content_size_delta_y_pt: d_content_h,
                        user_tracking: snap.is_tracking,
                        animated: snap.has_active_animation,
                        reason: ScrollJumpReason::VelocityReversalJump,
                    });
                } else if !snap.is_tracking
                    && (snap.is_decelerating || prev_dy.abs() <= stationary_eps)
                    && accel_y > threshold
                {
                    let reason = if d_content_h.abs() > threshold {
                        ScrollJumpReason::UncompensatedContentInsert
                    } else {
                        ScrollJumpReason::MidScrollDiscontinuityJump
                    };
                    jump = Some(DetectedScrollJump {
                        scroll_view_id: snap.scroll_view_id,
                        scroll_view: snap.label.clone(),
                        frame_timestamp_ms: snap.frame_timestamp_ms,
                        delta_pt: mag,
                        delta_x_pt: dx,
                        delta_y_pt: dy,
                        previous_offset_pt: prev.content_offset_y,
                        current_offset_pt: snap.content_offset_y,
                        content_size_delta_y_pt: d_content_h,
                        user_tracking: snap.is_tracking,
                        animated: snap.has_active_animation,
                        reason,
                    });
                }
            } else if let Some(prev_dx) = prev.prev_dx {
                let reversed_x =
                    prev_dx.abs() > stationary_eps && dx.abs() > threshold && (prev_dx * dx < 0.0);
                if reversed_x && !snap.is_tracking {
                    jump = Some(DetectedScrollJump {
                        scroll_view_id: snap.scroll_view_id,
                        scroll_view: snap.label.clone(),
                        frame_timestamp_ms: snap.frame_timestamp_ms,
                        delta_pt: mag,
                        delta_x_pt: dx,
                        delta_y_pt: dy,
                        previous_offset_pt: prev.content_offset_y,
                        current_offset_pt: snap.content_offset_y,
                        content_size_delta_y_pt: d_content_h,
                        user_tracking: snap.is_tracking,
                        animated: snap.has_active_animation,
                        reason: ScrollJumpReason::VelocityReversalJump,
                    });
                }
            }
        }

        // Update tracked baseline. When a compensated top insert occurred, preserve the prior
        // smooth velocity instead of polluting `prev_dy` with the compensation jump.
        let next_prev_dy = if compensated_insert {
            prev.prev_dy
        } else {
            Some(dy)
        };
        self.tracked.insert(
            snap.scroll_view_id,
            TrackedScrollView {
                frame_timestamp_ms: snap.frame_timestamp_ms,
                content_offset_x: snap.content_offset_x,
                content_offset_y: snap.content_offset_y,
                content_size_height: snap.content_size_height,
                adjusted_inset_top: snap.adjusted_inset_top,
                prev_dy: next_prev_dy,
                prev_dx: Some(dx),
                visible_anchors: snap.visible_anchors.clone(),
                generation: cur_gen,
            },
        );

        jump
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn mk_snap(
        ts_ms: f64,
        offset_y: f64,
        content_h: f64,
        decelerating: bool,
        anchor_y: Option<f64>,
    ) -> ScrollViewFrameSnapshot {
        ScrollViewFrameSnapshot {
            scroll_view_id: 0x1000,
            label: "FeedScrollView".to_string(),
            frame_timestamp_ms: ts_ms,
            content_offset_x: 0.0,
            content_offset_y: offset_y,
            content_size_width: 393.0,
            content_size_height: content_h,
            adjusted_inset_top: 0.0,
            adjusted_inset_bottom: 0.0,
            is_tracking: false,
            is_dragging: false,
            is_decelerating: decelerating,
            has_active_animation: false,
            visible_anchors: anchor_y
                .map(|y| {
                    vec![ScrollAnchorSample {
                        anchor_id: 42,
                        content_origin_y: y,
                    }]
                })
                .unwrap_or_default(),
        }
    }

    #[test]
    fn smooth_scrolling_and_bottom_append_emit_zero_jumps() {
        let mut det = ScrollJumpDetector::default();
        let mut offset = 0.0;
        let mut content_h = 2000.0;
        for frame in 0..60 {
            let ts = frame as f64 * 16.667;
            if frame == 30 {
                // Bottom pagination appends 600pt below the viewport; visible cell stays put.
                content_h += 600.0;
            }
            let snap = mk_snap(ts, offset, content_h, true, Some(400.0));
            let jumps = det.process_frame(&[snap]);
            assert!(
                jumps.is_empty(),
                "frame {frame} emitted false jump: {jumps:?}"
            );
            offset += 10.0;
        }
        assert_eq!(det.samples_processed(), 60);
    }

    #[test]
    fn compensated_top_insert_emits_zero_jumps() {
        let mut det = ScrollJumpDetector::default();
        assert!(det
            .process_frame(&[mk_snap(0.0, 200.0, 2000.0, true, Some(400.0))])
            .is_empty());
        assert!(det
            .process_frame(&[mk_snap(16.67, 208.0, 2000.0, true, Some(400.0))])
            .is_empty());
        // Insert 96pt row above viewport AND compensate contentOffset.y by +96pt on the same frame.
        let jumps = det.process_frame(&[mk_snap(
            33.33,
            208.0 + 8.0 + 96.0,
            2096.0,
            true,
            Some(496.0),
        )]);
        assert!(
            jumps.is_empty(),
            "compensated top insert must not flag a scroll jump: {jumps:?}"
        );
        // Next smooth frame continues at +8pt/frame without false positive.
        let next = det.process_frame(&[mk_snap(50.0, 312.0 + 8.0, 2096.0, true, Some(496.0))]);
        assert!(
            next.is_empty(),
            "post-compensation smooth frame failed: {next:?}"
        );
    }

    #[test]
    fn uncompensated_top_insert_mid_scroll_detects_exact_delta_y() {
        let mut det = ScrollJumpDetector::default();
        assert!(det
            .process_frame(&[mk_snap(0.0, 200.0, 2000.0, true, Some(400.0))])
            .is_empty());
        assert!(det
            .process_frame(&[mk_snap(16.67, 208.0, 2000.0, true, Some(400.0))])
            .is_empty());
        // Insert 96pt row above viewport WITHOUT compensating contentOffset.y!
        let jumps = det.process_frame(&[mk_snap(33.33, 216.0, 2096.0, true, Some(496.0))]);
        assert_eq!(jumps.len(), 1);
        assert_eq!(
            jumps[0].reason,
            ScrollJumpReason::UncompensatedContentInsert
        );
        assert!((jumps[0].delta_y_pt - 96.0).abs() < 1e-6);
        assert!((jumps[0].content_size_delta_y_pt - 96.0).abs() < 1e-6);
        assert!((jumps[0].frame_timestamp_ms - 33.33).abs() < 1e-6);
    }

    #[test]
    fn stationary_offset_jump_and_velocity_reversal_are_detected() {
        let mut det = ScrollJumpDetector::default();
        assert!(det
            .process_frame(&[mk_snap(0.0, 100.0, 2000.0, false, None)])
            .is_empty());
        let stat_jumps = det.process_frame(&[mk_snap(16.67, 172.0, 2000.0, false, None)]);
        assert_eq!(stat_jumps.len(), 1);
        assert_eq!(stat_jumps[0].reason, ScrollJumpReason::StationaryOffsetJump);
        assert!((stat_jumps[0].delta_y_pt - 72.0).abs() < 1e-6);

        // Smooth deceleration then abrupt -60pt reversal.
        let mut rev_det = ScrollJumpDetector::default();
        assert!(rev_det
            .process_frame(&[mk_snap(0.0, 300.0, 2000.0, true, None)])
            .is_empty());
        assert!(rev_det
            .process_frame(&[mk_snap(16.67, 312.0, 2000.0, true, None)])
            .is_empty());
        let rev = rev_det.process_frame(&[mk_snap(33.33, 252.0, 2000.0, true, None)]);
        assert_eq!(rev.len(), 1);
        assert_eq!(rev[0].reason, ScrollJumpReason::VelocityReversalJump);
        assert!((rev[0].delta_y_pt - (-60.0)).abs() < 1e-6);
    }

    #[test]
    fn vanished_scroll_view_prunes_state_so_pointer_reuse_never_triggers_false_jump() {
        let mut det = ScrollJumpDetector::default();
        assert!(det
            .process_frame(&[mk_snap(0.0, 500.0, 2000.0, false, None)])
            .is_empty());
        assert_eq!(det.tracked_count(), 1);
        // Frame with empty hierarchy prunes the vanished scroll view.
        assert!(det.process_frame(&[]).is_empty());
        assert_eq!(det.tracked_count(), 0);
        // Re-appearing scroll view with same address at offset 0.0 must re-baseline cleanly.
        assert!(det
            .process_frame(&[mk_snap(33.33, 0.0, 1200.0, false, None)])
            .is_empty());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 48,
            max_shrink_iters: 64,
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        #[test]
        fn prop_smooth_monotonic_scroll_within_threshold_never_flags_jump(
            steps in proptest::collection::vec(0.0f64..18.0, 3..30),
            start_offset in 0.0f64..500.0,
        ) {
            let mut det = ScrollJumpDetector::default();
            let mut offset = start_offset;
            for (idx, step) in steps.iter().enumerate() {
                let snap = mk_snap(idx as f64 * 16.667, offset, 5000.0, true, Some(600.0));
                let jumps = det.process_frame(&[snap]);
                prop_assert!(jumps.is_empty());
                offset += step;
            }
        }
    }
}
