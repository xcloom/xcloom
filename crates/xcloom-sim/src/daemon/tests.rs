use super::*;
use crate::png_diff::{encode_png_rgba, RgbaImage};

thread_local! {
    /// Stands in for the fingerprint of the binary on disk (`None`: the real one).
    pub(super) static FINGERPRINT_NOW: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}
use crate::session::{
    BootedSimInfo, LumaHash16x16, SettleMode, SimGestureReceipt, SimSessionBackend,
    SimSessionFrame, SimSessionGesture,
};
use crate::udid::SimUdid;
use bytes::Bytes;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct FakeDaemonBackend {
    verify_calls: AtomicUsize,
    taps: std::sync::Mutex<Vec<(f64, f64)>>,
}

impl FakeDaemonBackend {
    fn new() -> Self {
        Self {
            verify_calls: AtomicUsize::new(0),
            taps: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl SimSessionBackend for FakeDaemonBackend {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        Ok(BootedSimInfo {
            udid: udid.clone(),
            device_name: "Fake iPhone".to_string(),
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
        if let SimSessionGesture::Tap { x_pt, y_pt } = gesture {
            self.taps.lock().unwrap().push((*x_pt, *y_pt));
        }
        Ok(SimGestureReceipt {
            udid: udid.clone(),
            driver: "fake_daemon_backend".to_string(),
            command_summary: format!("{gesture:?}"),
        })
    }

    fn capture_png_frame(
        &self,
        _udid: &SimUdid,
        seq: u64,
        _display: Option<crate::display::SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        let mut pixels = Vec::with_capacity(16 * 16 * 4);
        for _ in 0..(16 * 16) {
            pixels.extend_from_slice(&[200, 210, 220, 255]);
        }
        let png = encode_png_rgba(&RgbaImage {
            width: 16,
            height: 16,
            pixels,
        })?;
        let (luma, w, h) = LumaHash16x16::from_png_bytes(&png)?;
        Ok(SimSessionFrame {
            seq,
            captured_at: Instant::now(),
            content_type: "image/png",
            bytes: Bytes::from(png),
            width_px: w,
            height_px: h,
            luma,
        })
    }
}

#[tokio::test]
async fn resident_daemon_reuses_warm_session_handles_taps_and_auto_reaps_on_idle() {
    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("sim-daemon-test.sock");
    let backend = Arc::new(FakeDaemonBackend::new());
    let backend_dyn: Arc<dyn SimSessionBackend> = backend.clone();

    let sock_srv = sock.clone();
    let server_task = tokio::spawn(async move {
        serve_sim_daemon(&sock_srv, Duration::from_millis(50), Some(backend_dyn))
            .await
            .unwrap();
    });

    // Wait for socket bind
    let deadline = Instant::now() + Duration::from_secs(2);
    while !sock.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sock.exists());

    let client = SimDaemonClient::new(sock.clone(), 1);
    let udid = "550e8400-e29b-41d4-a716-446655440000".to_string();

    // Dispatch 3 coordinate taps over the Unix socket; SimSession verifies Booted state ONCE!
    for i in 0..3 {
        let c = client.clone();
        let u = udid.clone();
        let resp = tokio::task::spawn_blocking(move || {
            c.send_direct(&DaemonRequest::Tap {
                udid: u,
                target: format!("{},{}", 100 + i * 10, 200 + i * 10),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
        })
        .await
        .unwrap()
        .unwrap();
        assert!(resp.ok, "tap failed: {:?}", resp.error);
        let act = resp.action.unwrap();
        assert_eq!(act.driver, "fake_daemon_backend");
    }

    assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.taps.lock().unwrap().len(), 3);

    // Status reports active session
    let c_st = client.clone();
    let st = tokio::task::spawn_blocking(move || c_st.status())
        .await
        .unwrap();
    assert!(st.running);
    assert_eq!(st.active_sessions.len(), 1);

    // Wait for idle auto-reap (250ms timeout -> should exit cleanly and remove socket!)
    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("daemon should auto-reap on idle timeout")
        .unwrap();
    assert!(!sock.exists(), "socket must be unlinked on idle exit");
}

#[test]
fn a_daemon_error_keeps_its_code_across_the_socket() {
    let sent = DaemonResponse::from_error(&crate::error::SimError::err(
        "display_off",
        "the inner display is off while folded",
    ));
    let wire = serde_json::to_string(&sent).unwrap();
    let got: DaemonResponse = serde_json::from_str(&wire).unwrap();
    let err = got.into_error("screenshot failed");
    assert_eq!(
        crate::error::SimError::find(&err).map(|e| e.code.as_str()),
        Some("display_off")
    );

    // A screenshot error travels as `<code>: <message>` text and is still recognised.
    let shot = DaemonResponse::from_error(&anyhow::anyhow!(crate::SimScreenshotError {
        code: crate::SCREENSHOT_TIMEOUT,
        udid: "U".into(),
        state: None,
        message: "late".into(),
    }))
    .into_error("screenshot failed");
    assert_eq!(
        crate::SimScreenshotError::from_error(&shot).map(|e| e.code),
        Some(crate::SCREENSHOT_TIMEOUT)
    );
}

#[test]
fn daemon_request_idempotency_classification_protects_mutations() {
    assert!(DaemonRequest::Ping.is_idempotent());
    assert!(DaemonRequest::Status.is_idempotent());
    assert!(DaemonRequest::Snapshot {
        udid: "booted".into(),
        display: None,
        include_private_views: false,
        inspect_bundle_id: None,
        inspect_port: None,
    }
    .is_idempotent());
    assert!(DaemonRequest::Settle {
        udid: "booted".into(),
        mode: SettleMode::None,
    }
    .is_idempotent());
    assert!(DaemonRequest::InvalidateCache {
        udid: "booted".into(),
    }
    .is_idempotent());

    assert!(!DaemonRequest::Tap {
        udid: "booted".into(),
        target: "10,20".into(),
        settle: SettleMode::None,
        after_snapshot: false,
        display: None,
        include_private_views: false,
        inspect_bundle_id: None,
        first: false,
    }
    .is_idempotent());
    assert!(!DaemonRequest::Type {
        udid: "booted".into(),
        target: None,
        text: "hello".into(),
        settle: SettleMode::None,
        after_snapshot: false,
        display: None,
        include_private_views: false,
        first: false,
    }
    .is_idempotent());
    assert!(!DaemonRequest::Drag {
        udid: "booted".into(),
        waypoints: vec![(10.0, 20.0), (100.0, 200.0)],
        duration_ms: 400,
        steps: Some(30),
        settle: SettleMode::None,
        after_snapshot: false,
        display: None,
        include_private_views: false,
    }
    .is_idempotent());
    assert!(!DaemonRequest::Swipe {
        udid: "booted".into(),
        direction: Some("up".into()),
        distance: 200.0,
        start: None,
        end: None,
        duration_ms: 300,
        settle: SettleMode::None,
        after_snapshot: false,
        display: None,
        include_private_views: false,
    }
    .is_idempotent());
    assert!(!DaemonRequest::Button {
        udid: "booted".into(),
        button: "home".into(),
        settle: SettleMode::None,
    }
    .is_idempotent());
    assert!(!DaemonRequest::Key {
        udid: "booted".into(),
        key: "enter".into(),
        settle: SettleMode::None,
    }
    .is_idempotent());
    assert!(!DaemonRequest::Launch {
        udid: "booted".into(),
        bundle_id: "com.example.App".into(),
        args: Vec::new(),
        terminate_existing: true,
        clear_state: false,
        inspect: false,
        inspect_port: None,
        settle_ms: 0,
    }
    .is_idempotent());
    assert!(!DaemonRequest::OpenUrl {
        udid: "booted".into(),
        url: "myapp://open".into(),
    }
    .is_idempotent());
    assert!(!DaemonRequest::Shutdown.is_idempotent());
    assert!(!DaemonRequest::Shutdown.allows_cold_spawn());
}

#[test]
fn clear_state_launch_fails_closed_unless_daemon_confirms_state_cleared() {
    use super::protocol::verify_launch_state_cleared;

    // Receipt from a daemon that predates `clear_state`: the field is absent.
    let stale: DaemonLaunchResult = serde_json::from_str(
        r#"{"udid":"U","bundle_id":"com.example.App","detail":"launched","elapsed_ms":5}"#,
    )
    .unwrap();
    assert!(!stale.state_cleared);
    let err = verify_launch_state_cleared(true, Some(&stale)).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("state_cleared=false") && msg.contains("com.example.App"),
        "{msg}"
    );
    assert!(verify_launch_state_cleared(true, None).is_err());

    // Not requested: no confirmation needed, even from a stale daemon.
    assert!(verify_launch_state_cleared(false, Some(&stale)).is_ok());
    assert!(verify_launch_state_cleared(false, None).is_ok());

    // Current daemon confirms the wipe and the field survives a JSON round trip.
    let confirmed = DaemonLaunchResult {
        state_cleared: true,
        ..stale
    };
    let round: DaemonLaunchResult =
        serde_json::from_str(&serde_json::to_string(&confirmed).unwrap()).unwrap();
    assert!(round.state_cleared);
    assert!(verify_launch_state_cleared(true, Some(&round)).is_ok());
}

#[test]
fn post_write_timeout_on_tap_and_type_is_never_retried() {
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    let reqs = [
        DaemonRequest::Tap {
            udid: "booted".into(),
            target: "100,200".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            inspect_bundle_id: None,
            first: false,
        },
        DaemonRequest::Type {
            udid: "booted".into(),
            target: None,
            text: "secret".into(),
            settle: SettleMode::None,
            after_snapshot: false,
            display: None,
            include_private_views: false,
            first: false,
        },
    ];
    thread::scope(|scope| {
        for req in &reqs {
            scope.spawn(move || {
                let td = tempfile::tempdir().unwrap();
                let sock = td.path().join("timeout-mutation.sock");
                let listener = UnixListener::bind(&sock).unwrap();
                let received = Arc::new(AtomicUsize::new(0));
                let received_srv = Arc::clone(&received);
                let (release_tx, release_rx) = mpsc::channel::<()>();

                // Accept one connection, consume the written request line, then block until released
                // so the client's read timeout triggers after the request was written.
                let srv = thread::spawn(move || {
                    if let Ok((stream, _)) = listener.accept() {
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                            received_srv.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = release_rx.recv();
                    }
                });

                let client = SimDaemonClient::new(sock, 30)
                    .with_timeouts(Duration::from_millis(25), Duration::from_secs(2));
                let starter_calls = AtomicUsize::new(0);
                let err = client
                    .call_with_starter(req, || {
                        starter_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .expect_err("post-write timeout on mutating RPC must return error");

                let _ = release_tx.send(());
                srv.join().unwrap();

                assert_eq!(
                    received.load(Ordering::SeqCst),
                    1,
                    "mutating request must be delivered at most once"
                );
                assert_eq!(
                    starter_calls.load(Ordering::SeqCst),
                    0,
                    "must NOT restart/retry daemon after post-write timeout on mutation"
                );
                let rpc_err = err
                    .downcast_ref::<DaemonRpcError>()
                    .expect("error chain should expose DaemonRpcError");
                assert_eq!(rpc_err.stage, DaemonSendStage::PostWrite);
            });
        }
    });
}

#[test]
fn pre_write_connect_failure_on_tap_is_retried_once_after_spawn() {
    use std::os::unix::net::UnixListener;

    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("cold-spawn.sock");
    let received = Arc::new(AtomicUsize::new(0));
    let received_srv = Arc::clone(&received);
    let starter_calls = AtomicUsize::new(0);
    let sock_for_starter = sock.clone();
    let mut srv_handle = None;

    let client = SimDaemonClient::new(sock, 30)
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
    let req = DaemonRequest::Tap {
        udid: "booted".into(),
        target: "50,60".into(),
        settle: SettleMode::None,
        after_snapshot: false,
        display: None,
        include_private_views: false,
        inspect_bundle_id: None,
        first: false,
    };

    let resp = client
        .call_with_starter(&req, || {
            starter_calls.fetch_add(1, Ordering::SeqCst);
            let listener = UnixListener::bind(&sock_for_starter)?;
            srv_handle = Some(thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                        received_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    let mut encoded = serde_json::to_vec(&DaemonResponse::ok_msg("ok")).unwrap();
                    encoded.push(b'\n');
                    let _ = stream.write_all(&encoded);
                    let _ = stream.flush();
                }
            }));
            Ok(())
        })
        .expect("pre-write connect failure should auto-spawn and succeed on retry");

    if let Some(h) = srv_handle {
        h.join().unwrap();
    }
    assert!(resp.ok);
    assert_eq!(starter_calls.load(Ordering::SeqCst), 1);
    assert_eq!(received.load(Ordering::SeqCst), 1);
}

#[test]
fn handshake_matches_only_this_build() {
    assert!(is_same_build_pong(&DaemonResponse::ok_msg(format!(
        "pong {}",
        daemon_build_id()
    ))));
    assert!(!is_same_build_pong(&DaemonResponse::ok_msg("pong")));
    assert!(!is_same_build_pong(&DaemonResponse::ok_msg(
        "pong p1-000000000000"
    )));
    assert!(daemon_build_id().starts_with(&format!("p{DAEMON_PROTOCOL_VERSION}-")));
}

#[test]
fn a_daemon_of_another_build_is_stopped_before_the_first_request() {
    use std::os::unix::net::UnixListener;

    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("old-build.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let got_shutdown = Arc::new(AtomicUsize::new(0));
    let got_shutdown_srv = Arc::clone(&got_shutdown);
    let sock_srv = sock.clone();
    let srv = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            // An older daemon: its Ping reply carries no build ID.
            let shutdown = line.contains("\"shutdown\"");
            let mut encoded = serde_json::to_vec(&DaemonResponse::ok_msg(if shutdown {
                "stopping"
            } else {
                "pong"
            }))
            .unwrap();
            encoded.push(b'\n');
            let _ = stream.write_all(&encoded);
            if shutdown {
                got_shutdown_srv.fetch_add(1, Ordering::SeqCst);
                let _ = std::fs::remove_file(&sock_srv);
                break;
            }
        }
    });
    let client = SimDaemonClient::new(sock.clone(), 5);
    client.check_build_once().unwrap();
    srv.join().unwrap();
    assert_eq!(got_shutdown.load(Ordering::SeqCst), 1);
    assert!(!sock.exists(), "the old daemon's socket must be gone");
}

/// A daemon on the socket that answers Ping with `pong <id>` and counts Shutdown requests.
fn foreign_daemon(sock: &Path, id: &'static str) -> (Arc<AtomicUsize>, thread::JoinHandle<()>) {
    use std::os::unix::net::UnixListener;
    let listener = UnixListener::bind(sock).unwrap();
    listener.set_nonblocking(false).unwrap();
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&shutdowns);
    let h = thread::spawn(move || {
        for stream in listener.incoming().take(3) {
            let Ok(mut stream) = stream else { break };
            let mut line = String::new();
            if BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .is_err()
            {
                continue;
            }
            if line.contains("\"shutdown\"") {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            let mut encoded =
                serde_json::to_vec(&DaemonResponse::ok_msg(format!("pong {id}"))).unwrap();
            encoded.push(b'\n');
            let _ = stream.write_all(&encoded);
        }
    });
    (shutdowns, h)
}

#[test]
fn a_process_whose_binary_was_replaced_asks_for_a_restart_and_stops_nothing() {
    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("newer-build.sock");
    // The daemon on the socket is the newer build; this process's binary was replaced.
    let (shutdowns, srv) = foreign_daemon(&sock, "p2-newerbuild0");
    FINGERPRINT_NOW.with(|f| *f.borrow_mut() = Some("0123456789ab".into()));
    let client = SimDaemonClient::new(sock.clone(), 5);
    let err = client.check_build_once().unwrap_err();
    assert_eq!(
        crate::error::SimError::find(&err).map(|e| e.code.as_str()),
        Some(BINARY_UPGRADED)
    );
    let err = client.ensure_running().unwrap_err();
    assert!(
        format!("{err:#}").contains("restart this process"),
        "{err:#}"
    );
    FINGERPRINT_NOW.with(|f| *f.borrow_mut() = None);
    drop(client);
    // Wake the listener so its thread ends.
    let _ = std::os::unix::net::UnixStream::connect(&sock);
    srv.join().unwrap();
    assert_eq!(
        shutdowns.load(Ordering::SeqCst),
        0,
        "a stale process must not stop the daemon"
    );
    assert!(sock.exists());
}

#[test]
fn the_socket_path_and_build_id_come_from_the_same_fingerprint() {
    assert!(daemon_build_id().ends_with(process_fingerprint()));
    assert!(upgraded_binary_error("aa", "aa").is_none());
    assert!(upgraded_binary_error("aa", "bb").is_some());
}

#[test]
fn the_client_waits_longer_than_the_daemon_works_on_a_request() {
    for req in [
        DaemonRequest::Ping,
        DaemonRequest::Settle {
            udid: "booted".into(),
            mode: SettleMode::None,
        },
        DaemonRequest::EnsureLease {
            udid: None,
            stock: false,
        },
    ] {
        assert!(
            client_read_timeout(&req) > server::request_deadline(&req),
            "{req:?}"
        );
    }
}

#[test]
fn post_write_eof_on_idempotent_ping_is_retried_once() {
    use std::os::unix::net::UnixListener;

    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("idempotent-retry.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let received_srv = Arc::clone(&received);

    let srv = thread::spawn(move || {
        // First connection: read Ping then drop immediately (EOF -> PostWrite).
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                received_srv.fetch_add(1, Ordering::SeqCst);
            }
        }
        // Second connection: read Ping and answer pong.
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                received_srv.fetch_add(1, Ordering::SeqCst);
            }
            let mut encoded = serde_json::to_vec(&DaemonResponse::ok_msg("pong")).unwrap();
            encoded.push(b'\n');
            let _ = stream.write_all(&encoded);
            let _ = stream.flush();
        }
    });

    let client = SimDaemonClient::new(sock, 30)
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
    let starter_calls = AtomicUsize::new(0);
    let resp = client
        .call_with_starter(&DaemonRequest::Ping, || {
            starter_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .expect("idempotent Ping should recover on retry");

    srv.join().unwrap();
    assert!(resp.ok);
    assert_eq!(resp.message.as_deref(), Some("pong"));
    assert_eq!(starter_calls.load(Ordering::SeqCst), 1);
    assert_eq!(received.load(Ordering::SeqCst), 2);
}

#[test]
fn daemon_act_and_capture_screenshot_idempotency_and_serialization() {
    let act_req = DaemonRequest::Act {
        udid: "550e8400-e29b-41d4-a716-446655440000".into(),
        action: crate::telemetry::SimActionKind::Tap {
            target: "100,200".into(),
        },
        options: crate::telemetry::SimActOptions {
            bundle_id: Some("com.example.App".into()),
            return_tree: true,
            collect_telemetry: true,
            settle_timeout_ms: 1500,
            dsym_path: None,
            wait_change_ms: Some(3000),
            first: false,
        },
        display: Some(crate::display::SimDisplayTarget::Primary),
        include_private_views: false,
    };
    assert!(
        !act_req.is_idempotent(),
        "DaemonRequest::Act mutates UI state"
    );
    let encoded = serde_json::to_string(&act_req).unwrap();
    let decoded: DaemonRequest = serde_json::from_str(&encoded).unwrap();
    assert!(!decoded.is_idempotent());

    let readonly_shot = DaemonRequest::CaptureScreenshot {
        req: crate::capture::SimScreenshotRequest {
            udid: "booted".into(),
            out: PathBuf::from("/tmp/out.png"),
            ..Default::default()
        },
    };
    assert!(readonly_shot.is_idempotent());

    let launch_shot = DaemonRequest::CaptureScreenshot {
        req: crate::capture::SimScreenshotRequest {
            udid: "booted".into(),
            out: PathBuf::from("/tmp/out.png"),
            launch: Some("com.example.App".into()),
            ..Default::default()
        },
    };
    assert!(!launch_shot.is_idempotent());
}

#[tokio::test]
async fn resident_daemon_act_routes_tap_natively_without_axe_and_returns_outcome() {
    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("sim-daemon-act.sock");
    let backend = Arc::new(FakeDaemonBackend::new());
    let backend_dyn: Arc<dyn SimSessionBackend> = backend.clone();

    let sock_srv = sock.clone();
    let server_task = tokio::spawn(async move {
        serve_sim_daemon(&sock_srv, Duration::from_secs(5), Some(backend_dyn))
            .await
            .unwrap();
    });

    // Wait until socket appears.
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !sock.exists() && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let udid = "550e8400-e29b-41d4-a716-446655440000".to_string();
    let sock_cli = sock.clone();
    let udid_cli = udid.clone();
    let resp = tokio::task::spawn_blocking(move || {
        let client = SimDaemonClient::new(sock_cli, 5);
        client.call(&DaemonRequest::Act {
            udid: udid_cli,
            action: crate::telemetry::SimActionKind::Tap {
                target: "120,340".into(),
            },
            options: crate::telemetry::SimActOptions {
                bundle_id: None,
                return_tree: false,
                collect_telemetry: false,
                settle_timeout_ms: 0,
                dsym_path: None,
                wait_change_ms: None,
                first: false,
            },
            display: None,
            include_private_views: false,
        })
    })
    .await
    .unwrap()
    .unwrap();

    let client_stop = SimDaemonClient::new(sock, 5);
    let _ = tokio::task::spawn_blocking(move || client_stop.stop()).await;
    let _ = server_task.await;

    assert!(resp.ok, "expected ok response: {:?}", resp.error);
    let outcome = resp.outcome.expect("expected ActionOutcome payload");
    assert_eq!(outcome.action, "tap");
    assert_eq!(outcome.driver.as_deref(), Some("fake_daemon_backend"));
    assert!(!outcome.driver.as_deref().unwrap_or("").contains("axe"));
    assert_eq!(*backend.taps.lock().unwrap(), vec![(120.0, 340.0)]);
}
