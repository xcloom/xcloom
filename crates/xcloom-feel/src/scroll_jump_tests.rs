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
