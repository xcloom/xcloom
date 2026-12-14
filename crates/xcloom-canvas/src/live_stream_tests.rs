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
