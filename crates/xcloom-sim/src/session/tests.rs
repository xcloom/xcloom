//! Deterministic T0 unit tests for `SimSessionManager` and `LumaHash16x16` (zero `sleep`).

use super::*;
use crate::display::SimDisplayTarget;
use crate::png_diff::{encode_png_rgba, RgbaImage};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::Notify;

fn solid_png(width: u32, height: u32, r: u8, g: u8, b: u8) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((width * height * 4) as usize);
    for _ in 0..(width * height) {
        pixels.extend_from_slice(&[r, g, b, 255]);
    }
    encode_png_rgba(&RgbaImage {
        width,
        height,
        pixels,
    })
    .unwrap()
}

struct ControlledBackend {
    boot_checks: AtomicUsize,
    active_gestures: AtomicUsize,
    max_concurrent_on_udid: AtomicUsize,
    recorded: StdMutex<Vec<(SimUdid, SimSessionGesture)>>,
    pump_tx: StdMutex<Option<watch::Sender<Option<SimSessionFrame>>>>,
    pump_stopped: Arc<AtomicBool>,
    pump_stopped_notify: Arc<Notify>,
    current_rgb: StdMutex<(u8, u8, u8)>,
    use_pump: bool,
}

impl ControlledBackend {
    fn new(use_pump: bool) -> Self {
        Self {
            boot_checks: AtomicUsize::new(0),
            active_gestures: AtomicUsize::new(0),
            max_concurrent_on_udid: AtomicUsize::new(0),
            recorded: StdMutex::new(Vec::new()),
            pump_tx: StdMutex::new(None),
            pump_stopped: Arc::new(AtomicBool::new(false)),
            pump_stopped_notify: Arc::new(Notify::new()),
            current_rgb: StdMutex::new((240, 240, 245)),
            use_pump,
        }
    }

    fn push_stream_rgb(&self, seq: u64, r: u8, g: u8, b: u8, captured_at: Instant) {
        let png = solid_png(64, 64, r, g, b);
        let (luma, w, h) = LumaHash16x16::from_png_bytes(&png).unwrap();
        if let Some(ref tx) = *self.pump_tx.lock().unwrap() {
            let _ = tx.send(Some(SimSessionFrame {
                seq,
                captured_at,
                content_type: "image/png",
                bytes: Bytes::from(png),
                width_px: w,
                height_px: h,
                luma,
            }));
        }
    }
}

impl SimSessionBackend for ControlledBackend {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        self.boot_checks.fetch_add(1, Ordering::SeqCst);
        Ok(BootedSimInfo {
            udid: udid.clone(),
            device_name: "iPhone 17 Pro".to_string(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".to_string(),
            viewport_width_pt: 393,
            viewport_height_pt: 852,
            is_iphone_duo: false,
        })
    }

    fn execute_gesture(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
    ) -> Result<SimGestureReceipt> {
        let in_flight = self.active_gestures.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self
            .max_concurrent_on_udid
            .fetch_max(in_flight, Ordering::SeqCst);
        self.recorded
            .lock()
            .unwrap()
            .push((udid.clone(), gesture.clone()));
        self.active_gestures.fetch_sub(1, Ordering::SeqCst);
        Ok(SimGestureReceipt {
            udid: udid.clone(),
            driver: "controlled_test_driver".to_string(),
            command_summary: format!("{gesture:?}"),
        })
    }

    fn capture_png_frame(
        &self,
        _udid: &SimUdid,
        seq: u64,
        _display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        let (r, g, b) = *self.current_rgb.lock().unwrap();
        let png = solid_png(64, 64, r, g, b);
        let (luma, width_px, height_px) = LumaHash16x16::from_png_bytes(&png)?;
        Ok(SimSessionFrame {
            seq,
            captured_at: Instant::now(),
            content_type: "image/png",
            bytes: Bytes::from(png),
            width_px,
            height_px,
            luma,
        })
    }

    fn poll_interval(&self) -> Duration {
        Duration::from_millis(5)
    }

    fn spawn_frame_pump(
        &self,
        _udid: &SimUdid,
        _seq_counter: Arc<AtomicU64>,
        tx: watch::Sender<Option<SimSessionFrame>>,
        mut stop_rx: watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !self.use_pump {
            return None;
        }
        *self.pump_tx.lock().unwrap() = Some(tx);
        let flag = Arc::clone(&self.pump_stopped);
        let notify = Arc::clone(&self.pump_stopped_notify);
        struct StopMarkOnDrop {
            flag: Arc<AtomicBool>,
            notify: Arc<Notify>,
        }
        impl Drop for StopMarkOnDrop {
            fn drop(&mut self) {
                self.flag.store(true, Ordering::SeqCst);
                self.notify.notify_waiters();
            }
        }
        Some(tokio::spawn(async move {
            let _guard = StopMarkOnDrop { flag, notify };
            let _ = stop_rx.changed().await;
        }))
    }
}

#[tokio::test]
async fn caches_boot_state_and_serializes_gestures_and_waypoints_per_udid() {
    let backend = Arc::new(ControlledBackend::new(false));
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));

    let udid_str = "550e8400-e29b-41d4-a716-446655440000";
    let session = mgr.get_or_connect(udid_str).await.unwrap();
    assert_eq!(backend.boot_checks.load(Ordering::SeqCst), 1);

    // Dispatch 6 gestures concurrently on the same UDID including multi-waypoint Drag & LongPress.
    let mut tasks = Vec::new();
    for idx in 0..6usize {
        let s = Arc::clone(&session);
        tasks.push(tokio::spawn(async move {
            let g = if idx == 2 {
                SimSessionGesture::Drag {
                    waypoints_pt: vec![(20.0, 40.0), (120.0, 180.0), (260.0, 320.0)],
                    duration_ms: 180,
                    steps: None,
                }
            } else if idx == 4 {
                SimSessionGesture::LongPress {
                    x_pt: 196.0,
                    y_pt: 426.0,
                    duration_ms: 500,
                }
            } else {
                SimSessionGesture::Tap {
                    x_pt: 10.0 * idx as f64,
                    y_pt: 20.0 * idx as f64,
                }
            };
            s.dispatch_gesture(g, SettleMode::None).await.unwrap()
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let _f1 = session.capture_fresh_png().await.unwrap();
    let _f2 = session
        .latest_or_capture_frame(Duration::from_secs(10))
        .await
        .unwrap();

    // Boot state was verified ONCE across session startup, 6 gestures, and frame reads!
    assert_eq!(backend.boot_checks.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.max_concurrent_on_udid.load(Ordering::SeqCst),
        1,
        "per-UDID FIFO worker must never overlap HID commands"
    );
    let recorded = backend.recorded.lock().unwrap();
    assert_eq!(recorded.len(), 6);
    assert!(recorded.iter().any(|(_, g)| matches!(
        g,
        SimSessionGesture::Drag { waypoints_pt, .. } if waypoints_pt.len() == 3
    )));
}

#[tokio::test]
async fn settle_detector_handles_first_change_and_stable_over_watch_stream_and_reaps_cleanly() {
    let backend = Arc::new(ControlledBackend::new(true));
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));

    let udid_str = "11111111-2222-4333-8444-555555555555";
    let session = mgr.get_or_connect(udid_str).await.unwrap();

    // Seed baseline light frame.
    let base = session.capture_fresh_png().await.unwrap();

    // 1. FirstChange wakes immediately as soon as watch receives a perceptually distinct frame.
    let wait_sess = Arc::clone(&session);
    let base_luma = base.luma;
    let first_change_fut = tokio::spawn(async move {
        wait_sess
            .wait_for_settle(
                Some(&base_luma),
                SettleMode::FirstChange { max_wait_ms: 2000 },
            )
            .await
            .unwrap()
    });

    // Yield via task queue until the pump watch channel is registered, then push 2 frames.
    while backend.pump_tx.lock().unwrap().is_none() {
        tokio::task::yield_now().await;
    }
    let t0 = Instant::now();
    backend.push_stream_rgb(10, 240, 240, 245, t0);
    backend.push_stream_rgb(11, 20, 30, 180, t0);

    let fc_receipt = first_change_fut.await.unwrap();
    assert!(fc_receipt.settled);
    assert!(fc_receipt.changed_from_baseline);

    // 2. Stable waits until consecutive frames match across quiet_ms.
    let stable_sess = Arc::clone(&session);
    let stable_fut = tokio::spawn(async move {
        stable_sess
            .wait_for_settle(
                Some(&base_luma),
                SettleMode::Stable {
                    quiet_ms: 80,
                    max_wait_ms: 2000,
                },
            )
            .await
            .unwrap()
    });

    tokio::task::yield_now().await;
    let anchor_instant = Instant::now();
    backend.push_stream_rgb(20, 30, 180, 90, anchor_instant);
    tokio::task::yield_now().await;
    backend.push_stream_rgb(21, 30, 180, 90, anchor_instant + Duration::from_millis(120));

    let st_receipt = stable_fut.await.unwrap();
    assert!(st_receipt.settled);
    assert!(st_receipt.changed_from_baseline);

    // 3. Reap idle sessions shuts down session and stops stream pump cleanly.
    let mut stopped_wait = std::pin::pin!(backend.pump_stopped_notify.notified());
    stopped_wait.as_mut().enable();
    drop(session);
    let reaped = mgr.reap_sessions_idle_for(Duration::ZERO).await;
    assert_eq!(reaped.len(), 1);
    assert_eq!(mgr.active_session_count().await, 0);
    if !backend.pump_stopped.load(Ordering::SeqCst) {
        let _ = tokio::time::timeout(Duration::from_secs(2), stopped_wait).await;
    }
    assert!(backend.pump_stopped.load(Ordering::SeqCst));
}

#[test]
fn settle_mode_deserializes_strings_and_objects() {
    let a: SettleMode = serde_json::from_str("\"none\"").unwrap();
    assert_eq!(a, SettleMode::None);
    let b: SettleMode = serde_json::from_str("\"first_change\"").unwrap();
    assert!(matches!(b, SettleMode::FirstChange { .. }));
    let c: SettleMode =
        serde_json::from_str(r#"{"mode":"stable","quiet_ms":90,"max_wait_ms":900}"#).unwrap();
    assert_eq!(
        c,
        SettleMode::Stable {
            quiet_ms: 90,
            max_wait_ms: 900
        }
    );
}

#[tokio::test]
async fn wait_for_non_blank_settle_ignores_blank_frames_and_waits_for_rendered_content() {
    let backend = Arc::new(ControlledBackend::new(true));
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let udid_str = "11111111-2222-4333-8444-555555555556";
    let session = mgr.get_or_connect(udid_str).await.unwrap();

    let wait_sess = Arc::clone(&session);
    let fut =
        tokio::spawn(async move { wait_sess.wait_for_non_blank_settle(60, 2000).await.unwrap() });

    while backend.pump_tx.lock().unwrap().is_none() {
        tokio::task::yield_now().await;
    }
    let t0 = Instant::now();
    // Push two identical solid-white frames separated by 200ms (> quiet_ms=60).
    // `wait_for_non_blank_settle` MUST ignore them and keep waiting!
    backend.push_stream_rgb(10, 255, 255, 255, t0);
    tokio::task::yield_now().await;
    backend.push_stream_rgb(11, 255, 255, 255, t0 + Duration::from_millis(200));
    tokio::task::yield_now().await;
    assert!(
        !fut.is_finished(),
        "blank white frames must not finish wait_for_non_blank_settle early"
    );

    // Push two matching non-blank rendered frames (two distinct horizontal halves so stride
    // sampling in `dominant_color_share` always sees two distinct colors) separated by 80ms.
    let mut pixels = Vec::with_capacity(20 * 20 * 4);
    for y in 0..20u32 {
        let px = if y < 10 {
            [245, 245, 250, 255]
        } else {
            [30, 90, 210, 255]
        };
        for _ in 0..20u32 {
            pixels.extend_from_slice(&px);
        }
    }
    let luma = LumaHash16x16::from_rgba(20, 20, &pixels).unwrap();
    let rendered_png = crate::png_diff::encode_png_rgba(&crate::png_diff::RgbaImage {
        width: 20,
        height: 20,
        pixels,
    })
    .unwrap();
    let push_rendered = |seq: u64, at: Instant| {
        if let Some(tx) = backend.pump_tx.lock().unwrap().as_ref() {
            let _ = tx.send(Some(SimSessionFrame {
                seq,
                captured_at: at,
                content_type: "image/png",
                bytes: Bytes::from(rendered_png.clone()),
                width_px: 20,
                height_px: 20,
                luma,
            }));
        }
    };
    let t1 = t0 + Duration::from_millis(250);
    push_rendered(12, t1);
    tokio::task::yield_now().await;
    push_rendered(13, t1 + Duration::from_millis(80));

    let receipt = tokio::time::timeout(Duration::from_secs(2), fut)
        .await
        .expect("should settle once rendered frames arrive")
        .unwrap();
    assert!(receipt.settled);
    assert!(!crate::capture::is_near_uniform_frame(&receipt.frame.bytes));
}

struct RebootableBackend {
    booted: AtomicBool,
    boot_gen: AtomicU64,
    verify_calls: AtomicUsize,
    invalidations: AtomicUsize,
    dispatched_by_gen: StdMutex<Vec<(u64, SimSessionGesture)>>,
    pump_stopped: Arc<AtomicBool>,
    pump_stopped_notify: Arc<Notify>,
}

impl RebootableBackend {
    fn new(initial_gen: u64) -> Self {
        Self {
            booted: AtomicBool::new(true),
            boot_gen: AtomicU64::new(initial_gen),
            verify_calls: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
            dispatched_by_gen: StdMutex::new(Vec::new()),
            pump_stopped: Arc::new(AtomicBool::new(false)),
            pump_stopped_notify: Arc::new(Notify::new()),
        }
    }

    fn simulate_shutdown(&self) {
        self.booted.store(false, Ordering::SeqCst);
    }

    fn simulate_reboot(&self, new_gen: u64) {
        self.boot_gen.store(new_gen, Ordering::SeqCst);
        self.booted.store(true, Ordering::SeqCst);
    }
}

impl SimSessionBackend for RebootableBackend {
    fn boot_generation(&self, udid: &SimUdid) -> Result<Option<String>> {
        if !self.booted.load(Ordering::SeqCst) {
            anyhow::bail!("simulator {udid} is Shutdown (not Booted)");
        }
        Ok(Some(format!(
            "boot-gen-{}",
            self.boot_gen.load(Ordering::SeqCst)
        )))
    }

    fn on_session_invalidated(&self, _udid: &SimUdid, reason: SessionInvalidationReason) {
        if reason == SessionInvalidationReason::StaleOrRebooted {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        if !self.booted.load(Ordering::SeqCst) {
            anyhow::bail!("simulator {udid} is Shutdown (not Booted)");
        }
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        Ok(BootedSimInfo {
            udid: udid.clone(),
            device_name: "iPhone 18 Pro".to_string(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".to_string(),
            viewport_width_pt: 402,
            viewport_height_pt: 874,
            is_iphone_duo: false,
        })
    }

    fn execute_gesture(
        &self,
        udid: &SimUdid,
        gesture: &SimSessionGesture,
    ) -> Result<SimGestureReceipt> {
        if !self.booted.load(Ordering::SeqCst) {
            anyhow::bail!("simulator {udid} is Shutdown (not Booted)");
        }
        let boot_gen = self.boot_gen.load(Ordering::SeqCst);
        self.dispatched_by_gen
            .lock()
            .unwrap()
            .push((boot_gen, gesture.clone()));
        Ok(SimGestureReceipt {
            udid: udid.clone(),
            driver: format!("rebootable_gen_{boot_gen}"),
            command_summary: format!("gen={boot_gen} {gesture:?}"),
        })
    }

    fn capture_png_frame(
        &self,
        _udid: &SimUdid,
        seq: u64,
        _display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        let png = solid_png(16, 16, 120, 140, 160);
        let (luma, width_px, height_px) = LumaHash16x16::from_png_bytes(&png)?;
        Ok(SimSessionFrame {
            seq,
            captured_at: Instant::now(),
            content_type: "image/png",
            bytes: Bytes::from(png),
            width_px,
            height_px,
            luma,
        })
    }

    fn spawn_frame_pump(
        &self,
        _udid: &SimUdid,
        _seq_counter: Arc<AtomicU64>,
        _tx: watch::Sender<Option<SimSessionFrame>>,
        mut stop_rx: watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let flag = Arc::clone(&self.pump_stopped);
        let notify = Arc::clone(&self.pump_stopped_notify);
        struct MarkStop(Arc<AtomicBool>, Arc<Notify>);
        impl Drop for MarkStop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
                self.1.notify_waiters();
            }
        }
        Some(tokio::spawn(async move {
            let _guard = MarkStop(flag, notify);
            let _ = stop_rx.changed().await;
        }))
    }
}

#[tokio::test]
async fn session_manager_reconnects_on_boot_generation_change_and_evicts_on_shutdown() {
    let backend = Arc::new(RebootableBackend::new(1));
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let udid = "550e8400-e29b-41d4-a716-446655440077";

    // Boot 1: initial connect + reuse on same generation.
    let (sess1, reconnected1) = mgr.get_or_connect_checked(udid).await.unwrap();
    assert!(!reconnected1);
    assert_eq!(sess1.boot_generation(), Some("boot-gen-1"));
    assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 1);

    // Start frame pump on Boot 1 so we prove reboot stops the stale pump too.
    assert!(sess1.ensure_pump_started().await);

    let (sess1_again, reconnected1_again) = mgr.get_or_connect_checked(udid).await.unwrap();
    assert!(!reconnected1_again);
    assert!(Arc::ptr_eq(&sess1, &sess1_again));
    assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mgr.reconnect_count(), 0);

    let (rec1, _) = sess1
        .dispatch_gesture(
            SimSessionGesture::Tap {
                x_pt: 50.0,
                y_pt: 80.0,
            },
            SettleMode::None,
        )
        .await
        .unwrap();
    assert_eq!(rec1.driver, "rebootable_gen_1");

    // Simulate simulator shutdown + reboot to Boot 2 while manager stays alive.
    let mut pump_stopped_wait = std::pin::pin!(backend.pump_stopped_notify.notified());
    pump_stopped_wait.as_mut().enable();
    backend.simulate_reboot(2);

    // Holding onto the stale Boot 1 `Arc<SimSession>` directly must fail closed instead of
    // silently delivering taps on a pre-reboot session.
    let stale_err = sess1
        .dispatch_gesture(
            SimSessionGesture::Tap {
                x_pt: 10.0,
                y_pt: 20.0,
            },
            SettleMode::None,
        )
        .await
        .expect_err("direct dispatch on stale pre-reboot SimSession must fail");
    assert!(format!("{stale_err:#}").contains("boot generation changed"));

    // Manager detects Boot 2, evicts Boot 1 session (stopping its pump & invoking invalidation),
    // and connects a fresh Boot 2 session.
    let (sess2, reconnected2) = mgr.get_or_connect_checked(udid).await.unwrap();
    assert!(reconnected2);
    assert!(!Arc::ptr_eq(&sess1, &sess2));
    assert_eq!(sess2.boot_generation(), Some("boot-gen-2"));
    assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 2);
    assert_eq!(mgr.reconnect_count(), 1);
    assert!(backend.invalidations.load(Ordering::SeqCst) >= 1);

    if !backend.pump_stopped.load(Ordering::SeqCst) {
        let _ = tokio::time::timeout(Duration::from_secs(2), pump_stopped_wait).await;
    }
    assert!(backend.pump_stopped.load(Ordering::SeqCst));

    let (rec2, _) = sess2
        .dispatch_gesture(
            SimSessionGesture::Tap {
                x_pt: 150.0,
                y_pt: 240.0,
            },
            SettleMode::None,
        )
        .await
        .unwrap();
    assert_eq!(rec2.driver, "rebootable_gen_2");

    // Simulate simulator Shutdown (stays shut down): manager evicts cached session and errors.
    backend.simulate_shutdown();
    let shut_err = mgr
        .get_or_connect_checked(udid)
        .await
        .err()
        .expect("shutdown simulator must fail instead of reusing cached session");
    assert!(format!("{shut_err:#}").contains("Shutdown"));
    assert_eq!(mgr.active_session_count().await, 0);

    let dispatched = backend.dispatched_by_gen.lock().unwrap();
    assert_eq!(dispatched.len(), 2);
    assert_eq!(dispatched[0].0, 1);
    assert_eq!(dispatched[1].0, 2);
}

#[tokio::test]
async fn concurrent_session_creation_race_never_replaces_newer_boot_with_older_boot() {
    use std::sync::mpsc as std_mpsc;

    struct StallFirstBootGen {
        live_gen: AtomicU64,
        boot_gen_calls: AtomicUsize,
        first_entered_tx: StdMutex<Option<std_mpsc::Sender<()>>>,
        release_first_rx: StdMutex<Option<std_mpsc::Receiver<()>>>,
    }

    impl SimSessionBackend for StallFirstBootGen {
        fn boot_generation(&self, _udid: &SimUdid) -> Result<Option<String>> {
            let call = self.boot_gen_calls.fetch_add(1, Ordering::SeqCst);
            let tok = Some(format!(
                "lb=179547000000000{}",
                self.live_gen.load(Ordering::SeqCst)
            ));
            if call == 0 {
                if let Some(tx) = self.first_entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_first_rx.lock().unwrap().take() {
                    let _ = rx.recv();
                }
            }
            Ok(tok)
        }

        fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
            Ok(BootedSimInfo {
                udid: udid.clone(),
                device_name: "Race iPhone".into(),
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
                viewport_width_pt: 402,
                viewport_height_pt: 874,
                is_iphone_duo: false,
            })
        }

        fn execute_gesture(
            &self,
            udid: &SimUdid,
            gesture: &SimSessionGesture,
        ) -> Result<SimGestureReceipt> {
            Ok(SimGestureReceipt {
                udid: udid.clone(),
                driver: "race".into(),
                command_summary: format!("{gesture:?}"),
            })
        }

        fn capture_png_frame(
            &self,
            _udid: &SimUdid,
            seq: u64,
            _display: Option<SimDisplayTarget>,
        ) -> Result<SimSessionFrame> {
            let png = solid_png(16, 16, 10, 20, 30);
            let (luma, width_px, height_px) = LumaHash16x16::from_png_bytes(&png)?;
            Ok(SimSessionFrame {
                seq,
                captured_at: Instant::now(),
                content_type: "image/png",
                bytes: Bytes::from(png),
                width_px,
                height_px,
                luma,
            })
        }
    }

    let (entered_tx, entered_rx) = std_mpsc::channel();
    let (release_tx, release_rx) = std_mpsc::channel();
    let backend = Arc::new(StallFirstBootGen {
        live_gen: AtomicU64::new(1),
        boot_gen_calls: AtomicUsize::new(0),
        first_entered_tx: StdMutex::new(Some(entered_tx)),
        release_first_rx: StdMutex::new(Some(release_rx)),
    });
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let udid = "550e8400-e29b-41d4-a716-446655440066";

    // Task A starts connecting during Boot 1, captures Boot 1 token, then stalls before map insert.
    let mgr_a = Arc::clone(&mgr);
    let task_a = tokio::spawn(async move { mgr_a.get_or_connect_checked(udid).await });
    tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
        .await
        .unwrap();

    // Simulator reboots to Boot 2; Task B connects and inserts Boot 2 session into the map first.
    backend.live_gen.store(2, Ordering::SeqCst);
    let (sess_b, _) = mgr.get_or_connect_checked(udid).await.unwrap();
    assert_eq!(sess_b.boot_generation(), Some("lb=1795470000000002"));

    // Release Task A (carrying stale Boot 1 `created`). It MUST keep Boot 2 (`sess_b`), NEVER
    // overwrite Boot 2 with stale Boot 1!
    let _ = release_tx.send(());
    let (sess_a, _) = task_a.await.unwrap().unwrap();
    assert_eq!(sess_a.boot_generation(), Some("lb=1795470000000002"));
    assert!(Arc::ptr_eq(&sess_a, &sess_b));

    // Verify map still holds Boot 2.
    let (sess_after, reconnected) = mgr.get_or_connect_checked(udid).await.unwrap();
    assert!(!reconnected);
    assert!(Arc::ptr_eq(&sess_after, &sess_b));
}
