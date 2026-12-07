//! Real macOS/iOS Simulator T1 end-to-end oracle for Canvas Tier 3:
//! 1. Single-focused-node live Simulator streaming (`/api/nodes/:id/stream`, MJPEG + chunked binary)
//!    with automatic preemption when another node focuses and ZERO macOS window focus stealing.
//! 2. Continuous normalized gesture forwarding (`/api/nodes/:id/gesture`: tap, drag, scroll, pinch)
//!    verified by observing real UIKit touch & scroll events inside a live Simulator app.
//! 3. Real multi-surface capture (`MainApp` + `DynamicIsland` crop + `HomeWidget` SpringBoard)
//!    composed via `xcloom_sandbox::compose_multi_surface_board` and served via Canvas Studio routes.

#![cfg(target_os = "macos")]

use axum::http::StatusCode;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use xcloom_canvas::server::{build_canvas_router, CanvasServerState, SESSION_TOKEN_HEADER};
use xcloom_canvas::{BranchAxis, MEDIA_KIND_JPEG};
use xcloom_sim::boot::{boot_device_with, BootOptions, SystemCommandRunner};
use xcloom_sim::pick_shutdown_iphone_simulator;

struct SimShutdownGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for SimShutdownGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output();
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "shutdown", &self.udid])
            .output();
    }
}

#[tokio::test]
async fn ios_simulator_canvas_tier3_stream_gestures_and_multi_surface_end_to_end() {
    assert!(
        xcloom_canvas::locate_axe_binary().is_some(),
        "required `axe` binary missing for Tier 3 simulator stream & gesture oracle"
    );

    let candidate = pick_shutdown_iphone_simulator()
        .expect("expected at least one available native Shutdown iPhone simulator");
    let udid = candidate.udid.clone();
    let bundle_id = "dev.xcloom.canvas.tier3.oracle";

    // Boot slim via the built-in 3-tier boot gate (delegates to `sim-boot` on PATH /
    // `XCLOOM_SIM_BOOT_BIN` when present, else flock + pre-boot slim; never opens Simulator.app).
    let mut boot_opts =
        BootOptions::from_env(true, false).expect("resolve simulator boot options from env");
    boot_opts.reject_already_booted = true;
    let boot_report = boot_device_with(&mut SystemCommandRunner, &candidate, &boot_opts)
        .unwrap_or_else(|e| panic!("boot_device_with({udid}) failed: {e:#}"));
    assert!(
        !boot_report.already_booted,
        "simulator {udid} was already booted; refusing to adopt"
    );
    let _guard = SimShutdownGuard {
        udid: udid.clone(),
        bundle_id: bundle_id.to_string(),
    };

    // Build and install a real UIKit interactive test app that logs taps and scroll deltas.
    let td = TempDir::new().expect("tempdir for Tier 3 oracle");
    let app_dir = td.path().join("Tier3CanvasOracle.app");
    std::fs::create_dir_all(&app_dir).expect("create app dir");

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>Tier3CanvasOracle</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.canvas.tier3.oracle</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Tier3CanvasOracle</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
    <key>UIApplicationSceneManifest</key>
    <dict>
        <key>UIApplicationSupportsMultipleScenes</key>
        <false/>
        <key>UISceneConfigurations</key>
        <dict>
            <key>UIWindowSceneSessionRoleApplication</key>
            <array>
                <dict>
                    <key>UISceneConfigurationName</key>
                    <string>Default Configuration</string>
                    <key>UISceneDelegateClassName</key>
                    <string>Tier3CanvasOracle.SceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#;
    std::fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_src = r#"
import Foundation
import UIKit

final class Tier3OracleViewController: UIViewController, UIScrollViewDelegate {
    private let scrollView = UIScrollView()
    private let statusLabel = UILabel()
    private var tapCount = 0
    private var maxOffsetY: CGFloat = 0
    private var logPath: String {
        ProcessInfo.processInfo.environment["XCLOOM_TIER3_LOG_PATH"] ?? (NSTemporaryDirectory() + "/tier3_events.log")
    }

    private func appendEvent(_ line: String) {
        let entry = line + "\n"
        if let fh = FileHandle(forWritingAtPath: logPath) {
            fh.seekToEndOfFile()
            if let data = entry.data(using: .utf8) { fh.write(data) }
            try? fh.close()
        } else {
            try? entry.write(toFile: logPath, atomically: true, encoding: .utf8)
        }
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemIndigo

        scrollView.frame = view.bounds
        scrollView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        scrollView.delegate = self
        scrollView.contentSize = CGSize(width: view.bounds.width, height: 3200)
        scrollView.backgroundColor = .systemBlue
        view.addSubview(scrollView)

        for i in 0..<24 {
            let card = UIView(frame: CGRect(x: 16, y: CGFloat(i) * 120 + 60, width: max(200, view.bounds.width - 32), height: 100))
            card.backgroundColor = (i % 2 == 0) ? .systemTeal : .systemOrange
            card.layer.cornerRadius = 16
            scrollView.addSubview(card)
        }

        statusLabel.frame = CGRect(x: 20, y: 100, width: 320, height: 48)
        statusLabel.textColor = .white
        statusLabel.font = .boldSystemFont(ofSize: 22)
        statusLabel.text = "READY"
        view.addSubview(statusLabel)

        let tapBtn = UIButton(type: .system)
        tapBtn.frame = CGRect(x: 40, y: 180, width: max(200, view.bounds.width - 80), height: 140)
        tapBtn.backgroundColor = .systemPink
        tapBtn.layer.cornerRadius = 16
        tapBtn.setTitle("TAP TARGET", for: .normal)
        tapBtn.setTitleColor(.white, for: .normal)
        tapBtn.addTarget(self, action: #selector(onButtonTap), for: .touchUpInside)
        view.addSubview(tapBtn)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        appendEvent("READY")
    }

    @objc private func onButtonTap() {
        tapCount += 1
        statusLabel.text = "TAP \(tapCount)"
        view.backgroundColor = (tapCount % 2 == 0) ? .systemGreen : .systemPurple
        appendEvent("TAP count=\(tapCount)")
    }

    func scrollViewDidScroll(_ sv: UIScrollView) {
        if abs(sv.contentOffset.y) > maxOffsetY + 2.0 {
            maxOffsetY = abs(sv.contentOffset.y)
            appendEvent("SCROLL y=\(Int(sv.contentOffset.y))")
        }
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let ws = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: ws)
        win.rootViewController = Tier3OracleViewController()
        win.makeKeyAndVisible()
        self.window = win
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        return UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
    }
}
"#;
    let swift_path = td.path().join("Tier3CanvasOracle.swift");
    std::fs::write(&swift_path, swift_src).expect("write Tier3CanvasOracle.swift");

    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("show iphonesimulator sdk path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    let target = format!("{arch}-apple-ios17.0-simulator");
    let app_bin = app_dir.join("Tier3CanvasOracle");

    let swiftc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-parse-as-library",
            "-target",
            &target,
            "-sdk",
            &sdk_path,
            "-module-name",
            "Tier3CanvasOracle",
            "-framework",
            "UIKit",
            "-o",
        ])
        .arg(&app_bin)
        .arg(&swift_path)
        .output()
        .expect("compile Tier3CanvasOracle.app");
    assert!(
        swiftc.status.success(),
        "swiftc Tier3CanvasOracle failed: {}",
        String::from_utf8_lossy(&swiftc.stderr)
    );

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("codesign Tier3CanvasOracle.app");
    assert!(sign.status.success());

    let install = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &udid])
        .arg(&app_dir)
        .output()
        .expect("simctl install Tier3CanvasOracle.app");
    assert!(
        install.status.success(),
        "simctl install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let container_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "get_app_container", &udid, bundle_id, "data"])
        .output()
        .expect("get_app_container data");
    assert!(container_out.status.success());
    let data_dir = PathBuf::from(String::from_utf8_lossy(&container_out.stdout).trim());
    let event_log_path = data_dir.join("tmp/tier3_events.log");
    let _ = std::fs::remove_file(&event_log_path);

    let launch = Command::new("/usr/bin/xcrun")
        .args(["simctl", "launch", &udid, bundle_id])
        .env(
            "SIMCTL_CHILD_XCLOOM_TIER3_LOG_PATH",
            event_log_path.to_string_lossy().as_ref(),
        )
        .output()
        .expect("simctl launch Tier3CanvasOracle");
    assert!(
        launch.status.success(),
        "simctl launch failed: {}",
        String::from_utf8_lossy(&launch.stderr)
    );

    // Wait for READY event from real running simulator app.
    let ready_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if std::fs::read_to_string(&event_log_path)
            .map(|s| s.contains("READY"))
            .unwrap_or(false)
        {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "timed out waiting for Tier3CanvasOracle READY in {}",
            event_log_path.display()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Stand up a real loopback Canvas Studio server with 2 nodes bound to this simulator.
    let repo_dir = td.path().join("canvas-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(
        repo_dir.join("Main.swift"),
        "import SwiftUI\nstruct MainView: View { var body: some View { Text(\"Tier3\") } }\n",
    )
    .unwrap();
    let state = CanvasServerState::from_repo(&repo_dir, Some("Tier3Oracle")).unwrap();
    let child_id = {
        let mut ws = state.workspace().lock().await;
        if let Some(root) = ws.get_node_mut("root") {
            root.simulator_udid = Some(udid.clone());
        }
        ws.save().unwrap();
        ws.fork_node("root", Some("Branch B"), BranchAxis::Variant, None, None)
            .unwrap()
            .id
    };
    let token = state.session_token().to_string();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_state = state.clone().with_bind_addr(addr);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, build_canvas_router(server_state)).await;
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    // 1A. Real offscreen MJPEG stream via `axe stream-video` (`GET /api/nodes/root/stream`).
    let mjpeg_resp = client
        .get(format!(
            "{base}/api/nodes/root/stream?format=mjpeg&fps=15&quality=70&max_frames=3"
        ))
        .send()
        .await
        .expect("GET /api/nodes/root/stream mjpeg");
    assert_eq!(mjpeg_resp.status(), StatusCode::OK);
    let mjpeg_backend = mjpeg_resp
        .headers()
        .get("x-xcloom-stream-backend")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert_eq!(mjpeg_backend, "simulator_axe_mjpeg");
    let mjpeg_bytes = mjpeg_resp.bytes().await.expect("read mjpeg stream bytes");
    let mut scanner = xcloom_canvas::MjpegFrameScanner::new();
    let frames = scanner.push(&mjpeg_bytes);
    assert_eq!(
        frames.len(),
        3,
        "expected 3 real JPEG frames from simulator MJPEG stream"
    );
    for f in &frames {
        assert!(
            f.len() > 1000,
            "real simulator JPEG frame too small: {}",
            f.len()
        );
        assert_eq!(&f[..2], &[0xff, 0xd8]);
        assert_eq!(&f[f.len() - 2..], &[0xff, 0xd9]);
    }

    // 1B. Real offscreen chunked binary stream at `fps=60` (`source=simctl`, `XCLF` v1 header + real JPEG).
    let chunked_resp = client
        .get(format!(
            "{base}/api/canvas/nodes/root/stream?format=chunked&fps=60&source=simctl&max_frames=2"
        ))
        .send()
        .await
        .expect("GET chunked simctl stream");
    assert_eq!(chunked_resp.status(), StatusCode::OK);
    let chunked_bytes = chunked_resp.bytes().await.expect("read chunked stream");
    assert!(chunked_bytes.starts_with(b"XCLF"));
    assert_eq!(chunked_bytes[4], 1);
    assert_eq!(chunked_bytes[5], MEDIA_KIND_JPEG);
    let first_len = u32::from_be_bytes(chunked_bytes[14..18].try_into().unwrap()) as usize;
    assert!(first_len > 1000);
    assert_eq!(&chunked_bytes[18..20], &[0xff, 0xd8]);

    // 1C. Verify single-focused-node preemption on real simulator stream: start unbounded `root`,
    //     focus `child_id`, and confirm `root`'s stream terminates promptly.
    let mut live_root = client
        .get(format!("{base}/api/nodes/root/stream?format=mjpeg&fps=10"))
        .send()
        .await
        .expect("start unbounded simulator stream on root");
    assert_eq!(live_root.status(), StatusCode::OK);
    let first_chunk = tokio::time::timeout(Duration::from_secs(10), live_root.chunk())
        .await
        .expect("receive first chunk from live simulator stream")
        .unwrap()
        .expect("non-empty chunk");
    assert!(!first_chunk.is_empty());

    let focus_res = client
        .post(format!("{base}/api/nodes/{child_id}/focus"))
        .header(SESSION_TOKEN_HEADER, &token)
        .json(&json!({}))
        .send()
        .await
        .expect("focus child_id");
    assert_eq!(focus_res.status(), StatusCode::OK);
    let focus_json: Value = focus_res.json().await.unwrap();
    assert_eq!(focus_json["preempted_node_id"], json!("root"));
    assert_eq!(focus_json["stream"]["max_concurrent_streams"], json!(1));

    let closed_in_time = tokio::time::timeout(Duration::from_secs(4), async move {
        while let Some(_c) = live_root.chunk().await.unwrap() {}
    })
    .await;
    assert!(
        closed_in_time.is_ok(),
        "preempted real simulator stream did not terminate after focus switched"
    );

    // 2. Continuous gesture forwarding (`tap`, `drag`, `scroll`, `pinch`) -> verify REAL UIKit events in app!
    for payload in [
        json!({ "kind": "tap", "x": 0.5, "y": 0.29 }),
        json!({ "kind": "drag", "x": 0.5, "y": 0.78, "end_x": 0.5, "end_y": 0.42, "duration_ms": 220 }),
        json!({ "kind": "scroll", "x": 0.5, "y": 0.65, "delta_y": 180.0, "duration_ms": 180 }),
        json!({ "kind": "pinch", "x": 0.5, "y": 0.65, "scale": 1.4, "spread_pt": 70.0, "duration_ms": 180 }),
    ] {
        let g_res = client
            .post(format!("{base}/api/nodes/root/gesture"))
            .header(SESSION_TOKEN_HEADER, &token)
            .json(&payload)
            .send()
            .await
            .expect("POST /api/nodes/root/gesture");
        assert_eq!(
            g_res.status(),
            StatusCode::OK,
            "gesture {payload} failed: {:?}",
            g_res.text().await
        );
        let g_json: Value = g_res.json().await.unwrap();
        assert_eq!(g_json["driver"], json!("simulator_session_axe"));
        assert_eq!(g_json["dispatched"], json!(true));
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    let observed_log =
        std::fs::read_to_string(&event_log_path).expect("read simulator gesture log");
    assert!(
        observed_log.contains("TAP count="),
        "real simulator app did not receive forwarded tap gesture; log:\n{observed_log}"
    );
    assert!(
        observed_log.contains("SCROLL y="),
        "real simulator app did not receive forwarded drag/scroll gesture; log:\n{observed_log}"
    );

    // 3. Real multi-surface capture (Main App + Dynamic Island crop + Home Widget SpringBoard)
    //    composed via `xcloom-sandbox` and served via Canvas Studio endpoints!
    let surf_res = client
        .post(format!("{base}/api/canvas/nodes/root/surfaces/capture"))
        .header(SESSION_TOKEN_HEADER, &token)
        .json(&json!({
            "bundle_id": bundle_id,
            "capture_home_widget": true,
            "capture_dynamic_island_crop": true,
            "padding": 16
        }))
        .send()
        .await
        .expect("POST /api/canvas/nodes/root/surfaces/capture");
    assert_eq!(surf_res.status(), StatusCode::OK);
    let surf_json: Value = surf_res.json().await.unwrap();
    assert_eq!(surf_json["ok"], json!(true));
    assert_eq!(
        surf_json["manifest"]["captured_count"],
        json!(3),
        "expected MainApp + DynamicIsland + HomeWidget captured: {surf_json}"
    );
    assert_eq!(surf_json["manifest"]["board_file_name"], json!("board.png"));

    for slug in ["main_app", "dynamic_island", "home_widget", "board"] {
        let img = client
            .get(format!(
                "{base}/api/canvas/nodes/root/surfaces/{slug}/frame.png"
            ))
            .send()
            .await
            .expect("GET surface frame.png");
        assert_eq!(img.status(), StatusCode::OK, "surface {slug} missing");
        let bytes = img.bytes().await.unwrap();
        assert!(
            bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "surface {slug} not PNG"
        );
        assert!(
            bytes.len() > 2000,
            "surface {slug} PNG unexpectedly tiny: {}",
            bytes.len()
        );
    }

    eprintln!(
        "Canvas Tier 3 real slim-booted iOS Simulator oracle verified: mjpeg_frames={}, chunked_first_bytes={}, gesture_events_lines={}, multi_surface_captured={}",
        frames.len(),
        first_len,
        observed_log.lines().count(),
        surf_json["manifest"]["captured_count"]
    );

    server_task.abort();
}
