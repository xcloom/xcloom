use super::*;
use proptest::prelude::*;
use tempfile::TempDir;

fn solid_frame(w: u32, h: u32, tag: u8) -> RgbaFrame {
    let mut rgba = Vec::with_capacity((w as usize) * (h as usize) * 4);
    for y in 0..h {
        for x in 0..w {
            rgba.push(tag);
            rgba.push((x & 0xff) as u8);
            rgba.push((y & 0xff) as u8);
            rgba.push(255);
        }
    }
    RgbaFrame::new(w, h, rgba).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_composite_board_non_overlap_pixel_fidelity_and_unavailable_honesty(
        mask in 0u8..16u8,
        padding in 0u32..=20u32,
        w0 in 1u32..=32u32, h0 in 1u32..=32u32,
        w1 in 1u32..=32u32, h1 in 1u32..=16u32,
        w2 in 1u32..=32u32, h2 in 1u32..=16u32,
        w3 in 1u32..=32u32, h3 in 1u32..=24u32,
    ) {
        let make = |bit: u8, w: u32, h: u32, tag: u8, reason: &str| {
            if (mask & (1 << bit)) != 0 {
                SurfaceCapture::Captured(solid_frame(w, h, tag))
            } else {
                SurfaceCapture::unavailable(reason)
            }
        };

        let set = SurfaceFrameSet {
            main_app: make(0, w0, h0, 11, "main app frame missing"),
            dynamic_island: make(1, w1, h1, 22, "dynamic island unavailable"),
            lock_screen_live_activity: make(2, w2, h2, 33, "lock screen not captured"),
            home_widget: make(3, w3, h3, 44, "home widget not mounted"),
        };

        let board = compose_multi_surface_board(
            &set,
            BoardComposeOptions {
                padding,
                background_rgba: [1, 2, 3, 255],
                format: BoardImageFormat::Png,
            },
        )
        .unwrap();

        prop_assert_eq!(board.slots.len(), 4);
        prop_assert!(board.verify_no_overlaps());

        if mask == 0 {
            let composite_unavailable =
                matches!(board.composite, SurfaceCapture::Unavailable { .. });
            prop_assert!(composite_unavailable);
            prop_assert!(board.encoded_bytes.is_none());
            prop_assert_eq!(board.captured_count(), 0);
            for slot in &board.slots {
                prop_assert!(slot.bounds.is_none());
                let slot_unavailable =
                    matches!(slot.status, SurfaceSlotStatus::Unavailable { .. });
                prop_assert!(slot_unavailable);
            }
        } else {
            let SurfaceCapture::Captured(ref comp) = board.composite else {
                prop_assert!(false, "expected Captured composite when mask != 0");
                unreachable!();
            };
            let png = board.encoded_bytes.as_ref().unwrap();
            let decoded_png = decode_png_to_rgba(png).unwrap();
            prop_assert_eq!(&decoded_png, comp);

            for kind in SurfaceKind::ALL {
                let slot = board.slot(kind).unwrap();
                match set.get(kind) {
                    SurfaceCapture::Captured(src) => {
                        let rect = slot.bounds.expect("captured surface must have bounds");
                        prop_assert!(rect.fits_within(comp.width, comp.height));
                        prop_assert_eq!(rect.width, src.width);
                        prop_assert_eq!(rect.height, src.height);
                        prop_assert_eq!(
                            &slot.status,
                            &SurfaceSlotStatus::Captured {
                                sha256_hex: src.sha256_hex()
                            }
                        );
                        // Spot-check corners & interior pixels for exact fidelity
                        prop_assert_eq!(comp.pixel(rect.x, rect.y), src.pixel(0, 0));
                        prop_assert_eq!(
                            comp.pixel(rect.x + rect.width - 1, rect.y + rect.height - 1),
                            src.pixel(src.width - 1, src.height - 1)
                        );
                    }
                    SurfaceCapture::Unavailable { reason } => {
                        prop_assert!(slot.bounds.is_none());
                        prop_assert_eq!(
                            &slot.status,
                            &SurfaceSlotStatus::Unavailable {
                                reason: reason.clone()
                            }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn prop_bmp_and_png_round_trip(
        w in 1u32..=48u32,
        h in 1u32..=48u32,
        tag in any::<u8>(),
    ) {
        let frame = solid_frame(w, h, tag);
        let bmp = encode_rgba_to_bmp(&frame).unwrap();
        let from_bmp = decode_bmp_to_rgba(&bmp).unwrap();
        prop_assert_eq!(&from_bmp, &frame);

        let png = encode_rgba_to_png(&frame).unwrap();
        let from_png = decode_png_to_rgba(&png).unwrap();
        prop_assert_eq!(&from_png, &frame);
    }
}

#[tokio::test]
async fn system_scenario_dsl_executes_all_variants_against_live_sandbox() {
    let tmp = TempDir::new().unwrap();
    let vp = VirtualPeripheralController::new(tmp.path()).unwrap();
    let proxy = ChaosProxyServer::start("http://127.0.0.1:9", NetworkProfile::Clean)
        .await
        .unwrap();

    let scenario = SystemScenario::new("commute-tunnel-and-billing-retry")
        .then(ScenarioStep::ForegroundApp)
        .then(ScenarioStep::SetGps(VirtualLocation {
            lat: 37.7749,
            lon: -122.4194,
            accuracy_m: 120.0,
            signal_lost: true,
        }))
        .then(ScenarioStep::SetNetwork(NetworkProfile::BlackholeReset))
        .then(ScenarioStep::BackgroundApp)
        .then(ScenarioStep::InjectPush {
            apns_json: serde_json::json!({
                "aps": { "alert": "Sync paused in tunnel", "content-available": 1 }
            }),
        })
        .then(ScenarioStep::UpdateLiveActivity {
            state_json: serde_json::json!({ "status": "reconnecting", "progress": 0.42 }),
        })
        .then(ScenarioStep::SetStoreKit(StoreKitSimState::BillingRetry))
        .then(ScenarioStep::SetGps(VirtualLocation {
            lat: 37.7760,
            lon: -122.4170,
            accuracy_m: 3.5,
            signal_lost: false,
        }))
        .then(ScenarioStep::SetNetwork(NetworkProfile::Clean))
        .then(ScenarioStep::OpenDeepLink(
            "xcloomdemo://session/sync-resume".to_string(),
        ))
        .then(ScenarioStep::ForegroundApp);

    // Verify serde JSON round-trip of full scenario DSL
    let json = serde_json::to_string(&scenario).unwrap();
    let decoded: SystemScenario = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, scenario);

    let mut exec = ScenarioExecutor::new(&proxy, &vp);
    let records = exec.run_all(&scenario).unwrap();
    assert_eq!(records.len(), 11);
    assert_eq!(exec.state().app_state, AppLifecycleState::Foreground);
    assert_eq!(exec.state().network_profile, NetworkProfile::Clean);
    assert_eq!(proxy.profile(), NetworkProfile::Clean);
    assert_eq!(
        vp.read_location().unwrap(),
        VirtualLocation {
            lat: 37.7760,
            lon: -122.4170,
            accuracy_m: 3.5,
            signal_lost: false,
        }
    );
    assert_eq!(
        vp.read_storekit_state(None).unwrap(),
        StoreKitSimState::BillingRetry
    );
    assert_eq!(exec.state().injected_pushes.len(), 1);
    assert_eq!(
        exec.state().deep_links,
        vec!["xcloomdemo://session/sync-resume".to_string()]
    );

    proxy.shutdown().await;
}

#[test]
fn unavailable_surface_never_fabricates_pixels() {
    let set = SurfaceFrameSet::all_unavailable("live activity extension not installed")
        .with_main_app(SurfaceCapture::Captured(solid_frame(12, 20, 99)));
    let board = compose_multi_surface_board(
        &set,
        BoardComposeOptions {
            padding: 4,
            background_rgba: [0, 0, 0, 0],
            format: BoardImageFormat::Bmp,
        },
    )
    .unwrap();

    assert_eq!(board.captured_count(), 1);
    assert_eq!(board.unavailable_surfaces().len(), 3);
    let SurfaceCapture::Captured(ref comp) = board.composite else {
        panic!("main_app was captured, composite should exist");
    };
    // Exact dimensions: only MainApp (12x20) + 4px padding on all sides = 20x28 (no fake slots!)
    assert_eq!((comp.width, comp.height), (20, 28));
    assert!(board
        .slot(SurfaceKind::DynamicIsland)
        .unwrap()
        .bounds
        .is_none());
    assert!(board
        .slot(SurfaceKind::LockScreenLiveActivity)
        .unwrap()
        .bounds
        .is_none());
    assert!(board
        .slot(SurfaceKind::HomeWidget)
        .unwrap()
        .bounds
        .is_none());

    let bmp = board.encoded_bytes.as_ref().unwrap();
    assert_eq!(decode_bmp_to_rgba(bmp).unwrap(), *comp);

    // Verify MultiSurfaceBoard JSON round-trip preserves Unavailable status verbatim
    let board_json = serde_json::to_string(&board).unwrap();
    let board_roundtrip: MultiSurfaceBoard = serde_json::from_str(&board_json).unwrap();
    assert_eq!(board_roundtrip, board);
}

#[test]
fn multi_block_png_exceeding_64kib_round_trips_exact_pixels() {
    // 200 x 100 RGBA = 80,100 scanline bytes (> 65,535 single DEFLATE stored block limit)
    let frame = solid_frame(200, 100, 77);
    let png = encode_rgba_to_png(&frame).unwrap();
    let decoded = decode_png_to_rgba(&png).unwrap();
    assert_eq!(decoded, frame);
}

#[test]
fn compressed_png_board_shrinks_dramatically_and_round_trips_losslessly() {
    // Synthetic 1200 x 1600 board (7.68 MB uncompressed RGBA) with UI-like bands and gradients.
    let (w, h) = (1200u32, 1600u32);
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    for y in 0..h as usize {
        let r = ((y * 255) / (h as usize)) as u8;
        for x in 0..w as usize {
            let g = if x < 600 { 24 } else { 240 };
            let b = ((x / 8) & 0xff) as u8;
            let off = (y * (w as usize) + x) * 4;
            rgba[off] = r;
            rgba[off + 1] = g;
            rgba[off + 2] = b;
            rgba[off + 3] = 255;
        }
    }
    let frame = RgbaFrame::new(w, h, rgba).unwrap();
    let raw_bytes = frame.rgba.len();
    let png = encode_rgba_to_png(&frame).unwrap();
    assert!(
        png.len() < raw_bytes / 20,
        "compressed PNG ({} bytes) must be >20x smaller than raw RGBA ({} bytes)",
        png.len(),
        raw_bytes
    );
    let decoded = decode_png_to_rgba(&png).unwrap();
    assert_eq!(decoded, frame);
}

#[test]
fn decode_png_rejects_decompression_bomb_dimensions_before_allocating() {
    // Craft a minimal valid-CRC PNG header claiming 50000 x 50000 (2.5B pixels >> MAX_BOARD_PIXELS).
    let mut bomb = Vec::new();
    bomb.extend_from_slice(&PNG_SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&50_000u32.to_be_bytes());
    ihdr[4..8].copy_from_slice(&50_000u32.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    let mut crc_input = Vec::with_capacity(17);
    crc_input.extend_from_slice(b"IHDR");
    crc_input.extend_from_slice(&ihdr);
    let mut crc = 0xffff_ffffu32;
    for &b in &crc_input {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc = !crc;
    bomb.extend_from_slice(&13u32.to_be_bytes());
    bomb.extend_from_slice(&crc_input);
    bomb.extend_from_slice(&crc.to_be_bytes());

    let err = decode_png_to_rgba(&bomb).unwrap_err();
    assert!(
        err.to_string().contains("MAX_BOARD_PIXELS"),
        "expected MAX_BOARD_PIXELS guard error, got: {err:#}"
    );
}

#[test]
fn crop_rgba_region_extracts_exact_subregion_and_rejects_out_of_bounds() {
    let frame = solid_frame(40, 30, 19);
    let crop = crop_rgba_region(
        &frame,
        SurfaceRect {
            x: 10,
            y: 5,
            width: 12,
            height: 8,
        },
    )
    .unwrap();
    assert_eq!((crop.width, crop.height), (12, 8));
    assert_eq!(crop.pixel(0, 0), frame.pixel(10, 5));
    assert_eq!(crop.pixel(11, 7), frame.pixel(21, 12));

    assert!(crop_rgba_region(
        &frame,
        SurfaceRect {
            x: 35,
            y: 0,
            width: 10,
            height: 5,
        }
    )
    .is_err());

    assert_eq!(
        SurfaceKind::from_slug("main_app"),
        Some(SurfaceKind::MainApp)
    );
    assert_eq!(
        SurfaceKind::from_slug("dynamic-island"),
        Some(SurfaceKind::DynamicIsland)
    );
    assert_eq!(
        SurfaceKind::from_slug("live_activity"),
        Some(SurfaceKind::LockScreenLiveActivity)
    );
    assert_eq!(
        SurfaceKind::from_slug("widget"),
        Some(SurfaceKind::HomeWidget)
    );
    assert_eq!(SurfaceKind::from_slug("unknown"), None);
}
