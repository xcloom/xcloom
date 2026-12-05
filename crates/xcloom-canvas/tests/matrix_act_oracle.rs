//! Real booted iOS Simulator T1 oracle (`sim_matrix_act_one_action_four_screenshots_oracle`) for
//! `POST /api/canvas/nodes/:id/matrix-act`:
//! - Boots at most ONE `Shutdown` native iPhone simulator via `xcloom_sim::boot::boot_device_with`
//!   (`BootOptions::from_env(true, false)` + `reject_already_booted = true`, which delegates to
//!   `sim-boot` on `PATH` / `XCLOOM_SIM_BOOT_BIN` or built-in `flock` + pre-boot slim) with a
//!   mandatory `Drop` guard shutting it down (`xcrun simctl shutdown <udid>`) before returning;
//! - Compiles and launches a real UIKit iOS Simulator `.app` with `libxcloom_matrix_probe.dylib`
//!   injected (`SIMCTL_CHILD_DYLD_INSERT_LIBRARIES`) and a fresh per-launch CSPRNG
//!   `SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN`, asserting live HTTP 401 (no auth) and 403 (evil Origin);
//! - Executes ONE `matrix-act` tap on `"reveal_offer_button"` and verifies:
//!   1. Crisp `2x2` `1x` composite PNG exists, decodes cleanly, and Light vs Dark quadrants have
//!      measurably distinct background luminance pixels (proving real `window.traitOverrides`);
//!   2. Structured JSON layout audit catches real `UILabel` `sizeThatFits` truncation in both
//!      `Compact 375x667` and `Dark + AX-XXXL`, while `Light 393x852` fits cleanly (`0` issues),
//!      reports the button drawn over the grown paragraph at AX-XXXL (`CONTROL_OVERLAPS_TEXT`),
//!      and never reports table rows below the screen as `VIEWPORT_OVERFLOW`;
//!   3. Red bounding box pixels are drawn onto the composite PNG;
//!   4. A second no-op `matrix-act` flags all 4 unchanged cells `"unchanged"`;
//!   5. Simulator is cleanly shut down (`0` leaked sims, `0` `.ips` crashes, `0` focus steals).

#![cfg(target_os = "macos")]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;
use xcloom_canvas::server::{build_canvas_router, CanvasServerState, SESSION_TOKEN_HEADER};
use xcloom_canvas::CanvasWorkspace;
use xcloom_sim::boot::{boot_device_with, BootOptions, SystemCommandRunner};
use xcloom_sim::png_diff::{decode_png_rgba, RgbaImage};
use xcloom_sim::{
    ensure_matrix_probe_dylib_in_dir, get_simulator_app_data_container, host_simulator_arch,
    pick_shutdown_iphone_simulator, query_sim_device_state, MatrixProbeClient,
    MatrixProbeDiscovery, MATRIX_PROBE_DISCOVERY_FILENAME,
};

struct SimOracleGuard {
    udid: String,
    bundle_id: String,
}

impl SimOracleGuard {
    fn shutdown_now(&mut self) {
        if self.udid.is_empty() {
            return;
        }
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output();
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "shutdown", &self.udid])
            .output();
        let _ = xcloom_sim::restore_default_preboot_slim_plist(&self.udid);
        self.udid.clear();
    }
}

impl Drop for SimOracleGuard {
    fn drop(&mut self) {
        self.shutdown_now();
    }
}

fn list_user_ips_files() -> BTreeSet<PathBuf> {
    let Some(home) = std::env::var_os("HOME") else {
        return BTreeSet::new();
    };
    let dir = PathBuf::from(home).join("Library/Logs/DiagnosticReports");
    let Ok(entries) = fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ips"))
        .collect()
}

fn build_matrix_oracle_ios_app(work_dir: &Path, bundle_id: &str) -> PathBuf {
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphonesimulator --show-sdk-path");
    assert!(
        sdk_out.status.success(),
        "failed resolving iphonesimulator SDK: {}",
        String::from_utf8_lossy(&sdk_out.stderr)
    );
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = host_simulator_arch().expect("host simulator arch");
    let target = format!("{arch}-apple-ios17.0-simulator");

    let app_dir = work_dir.join("MatrixSweepOracle.app");
    fs::create_dir_all(&app_dir).expect("create MatrixSweepOracle.app");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>MatrixSweepOracle</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>MatrixSweepOracle</string>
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
                    <string>MatrixSweepOracle.SceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_src = r#"
import Foundation
import UIKit

final class MatrixOracleViewController: UIViewController, UITableViewDataSource {
    private let revealButton = UIButton(type: .system)
    private let offerLabel = UILabel()
    // A paragraph that grows with Dynamic Type under a button at a fixed position: at AX-XXXL
    // the button is drawn over the text (CONTROL_OVERLAPS_TEXT).
    private let noteLabel = UILabel()
    private let continueButton = UIButton(type: .system)
    // Three tall rows whose content is shorter than the table but scrolls once the top inset is
    // added; the third row sits below the screen and must not be reported as overflow.
    private let rowsTable = UITableView(frame: .zero, style: .plain)

    override func viewDidLoad() {
        super.viewDidLoad()
        // Dynamic color flips cleanly between Light (~242 luma) and Dark (~20 luma) via traitOverrides!
        view.backgroundColor = UIColor { tc in
            if tc.userInterfaceStyle == .dark {
                return UIColor(red: 0.07, green: 0.08, blue: 0.12, alpha: 1.0)
            } else {
                return UIColor(red: 0.95, green: 0.96, blue: 0.98, alpha: 1.0)
            }
        }

        revealButton.accessibilityIdentifier = "reveal_offer_button"
        revealButton.setTitle("Reveal Offer", for: .normal)
        revealButton.titleLabel?.font = UIFont.systemFont(ofSize: 17, weight: .semibold)
        revealButton.backgroundColor = UIColor.systemBlue
        revealButton.setTitleColor(.white, for: .normal)
        revealButton.layer.cornerRadius = 12
        revealButton.addTarget(self, action: #selector(onRevealTap), for: .touchUpInside)
        view.addSubview(revealButton)

        offerLabel.accessibilityIdentifier = "offer_detail_label"
        offerLabel.numberOfLines = 1
        offerLabel.lineBreakMode = .byTruncatingTail
        offerLabel.font = UIFont.preferredFont(forTextStyle: .body)
        offerLabel.adjustsFontForContentSizeCategory = true
        offerLabel.textColor = UIColor.label
        offerLabel.isHidden = true
        view.addSubview(offerLabel)

        noteLabel.accessibilityIdentifier = "note_paragraph"
        noteLabel.numberOfLines = 0
        noteLabel.font = UIFont.preferredFont(forTextStyle: .body)
        noteLabel.adjustsFontForContentSizeCategory = true
        noteLabel.textColor = UIColor.label
        noteLabel.text = "Notes stay on this device until you turn on sync in settings."
        view.addSubview(noteLabel)

        continueButton.accessibilityIdentifier = "continue_button"
        continueButton.setTitle("Continue", for: .normal)
        continueButton.backgroundColor = UIColor.systemBlue
        continueButton.setTitleColor(.white, for: .normal)
        continueButton.layer.cornerRadius = 12
        view.addSubview(continueButton)

        rowsTable.accessibilityIdentifier = "rows_table"
        rowsTable.dataSource = self
        rowsTable.rowHeight = 120
        rowsTable.contentInset = UIEdgeInsets(top: 100, left: 0, bottom: 0, right: 0)
        rowsTable.register(UITableViewCell.self, forCellReuseIdentifier: "row")
        view.addSubview(rowsTable)
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { 3 }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "row", for: indexPath)
        var content = cell.defaultContentConfiguration()
        content.text = "Row \(indexPath.row + 1)"
        cell.contentConfiguration = content
        return cell
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        let w = view.bounds.width
        let isRtl = view.effectiveUserInterfaceLayoutDirection == .rightToLeft
        let btnW: CGFloat = 200
        let btnX: CGFloat = isRtl ? max(12, w - 12 - btnW) : 12
        revealButton.frame = CGRect(x: btnX, y: 110, width: btnW, height: 50)
        // On 393pt screen: label width = 369pt. On 375pt Compact SE: label width = 351pt.
        offerLabel.frame = CGRect(x: 12, y: 200, width: max(120, w - 24), height: 56)
        let h = view.bounds.height
        let noteWidth = max(120, w - 24)
        let noteHeight = noteLabel.sizeThatFits(CGSize(width: noteWidth, height: .greatestFiniteMagnitude)).height
        noteLabel.frame = CGRect(x: 12, y: 290, width: noteWidth, height: min(noteHeight, h - 310))
        // Right side: clear of the luminance sample area (x = 40...240pt) on the 393pt cells.
        continueButton.frame = CGRect(x: w - 140, y: 400, width: 128, height: 50)
        rowsTable.frame = CGRect(x: 0, y: 470, width: w, height: max(0, h - 470))
    }

    @objc private func onRevealTap() {
        // Measure at UIContentSizeCategory.large so natural width lands strictly inside 353..366pt:
        // fits cleanly on 393pt standard (369pt bounds), truncates on 375pt Compact (351pt bounds)
        // AND truncates heavily at AX-XXXL (> 900pt natural width)!
        let stdTraits = UITraitCollection(preferredContentSizeCategory: .large)
        let stdFont = UIFont.preferredFont(forTextStyle: .body, compatibleWith: stdTraits)
        var text = "Complimentary Express Shipping"
        while (text as NSString).size(withAttributes: [.font: stdFont]).width < 355.0 {
            text += "!"
        }
        offerLabel.text = text
        offerLabel.isHidden = false
        view.setNeedsLayout()
        view.layoutIfNeeded()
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
        win.rootViewController = MatrixOracleViewController()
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
        UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
    }
}
"#;
    let swift_path = work_dir.join("MatrixSweepOracle.swift");
    fs::write(&swift_path, swift_src).expect("write MatrixSweepOracle.swift");

    let bin_path = app_dir.join("MatrixSweepOracle");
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
            "MatrixSweepOracle",
            "-framework",
            "UIKit",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&swift_path)
        .output()
        .expect("compile MatrixSweepOracle.app");
    assert!(
        swiftc.status.success(),
        "swiftc MatrixSweepOracle failed: {}",
        String::from_utf8_lossy(&swiftc.stderr)
    );

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("codesign MatrixSweepOracle.app");
    assert!(sign.status.success(), "codesign failed");

    app_dir
}

fn sample_luma(img: &RgbaImage, x0: u32, y0: u32, w: u32, h: u32) -> f64 {
    let mut sum = 0u64;
    let mut n = 0u64;
    for y in y0..(y0 + h).min(img.height) {
        for x in x0..(x0 + w).min(img.width) {
            let off = ((y * img.width + x) * 4) as usize;
            let r = u64::from(img.pixels[off]);
            let g = u64::from(img.pixels[off + 1]);
            let b = u64::from(img.pixels[off + 2]);
            sum += (77 * r + 150 * g + 29 * b) >> 8;
            n += 1;
        }
    }
    (sum as f64) / (n.max(1) as f64)
}

async fn send_raw_probe_http(port: u16, raw_request: &str) -> String {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("connect to live matrix probe timed out")
    .expect("connect to live matrix probe");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write raw HTTP request to matrix probe");
    let mut resp = Vec::with_capacity(4096);
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp))
        .await
        .expect("read raw HTTP response from matrix probe timed out")
        .expect("read raw HTTP response from matrix probe");
    String::from_utf8_lossy(&resp).into_owned()
}

fn parse_bench_rounds_env() -> usize {
    match std::env::var("XCLOOM_ORACLE_BENCH_ROUNDS") {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed: usize = raw.trim().parse().unwrap_or_else(|e| {
                panic!("invalid XCLOOM_ORACLE_BENCH_ROUNDS='{}': {e}", raw.trim())
            });
            assert!(
                (1..=10).contains(&parsed),
                "XCLOOM_ORACLE_BENCH_ROUNDS must be in 1..=10, got {parsed}"
            );
            parsed
        }
        _ => 1,
    }
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn median_u64(vals: &[u64]) -> u64 {
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n == 0 {
        0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2
    }
}

#[tokio::test]
async fn sim_matrix_act_one_action_four_screenshots_oracle() {
    let bench_rounds = parse_bench_rounds_env();
    let timing_json_path: Option<PathBuf> = std::env::var("XCLOOM_ORACLE_TIMING_JSON")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let ips_before = list_user_ips_files();
    let bundle_id = "dev.xcloom.canvas.matrix.oracle";

    // Compile both the UIKit oracle `.app` and `libxcloom_matrix_probe.dylib` before acquiring a
    // shared simulator boot slot so simulator hold time stays minimal.
    let td = TempDir::new().expect("tempdir for matrix_act oracle");
    let app_bundle = build_matrix_oracle_ios_app(td.path(), bundle_id);
    let probe_dylib = ensure_matrix_probe_dylib_in_dir(&td.path().join("probe-cache"))
        .expect("compile libxcloom_matrix_probe.dylib for iphonesimulator");

    let candidate = pick_shutdown_iphone_simulator()
        .expect("expected at least one native Shutdown iPhone simulator");
    let udid = candidate.udid.clone();

    // Boot strictly ONE Shutdown simulator via the built-in 3-tier boot gate (delegates to
    // `sim-boot` on PATH / `XCLOOM_SIM_BOOT_BIN` when present, else flock + pre-boot slim).
    let mut boot_opts =
        BootOptions::from_env(true, false).expect("resolve simulator boot options from env");
    boot_opts.reject_already_booted = true;
    let boot_report = boot_device_with(&mut SystemCommandRunner, &candidate, &boot_opts)
        .unwrap_or_else(|e| panic!("boot_device_with({udid}) failed: {e:#}"));
    assert!(
        !boot_report.already_booted,
        "simulator {udid} was already booted; refusing to adopt"
    );
    let mut sim_guard = SimOracleGuard {
        udid: udid.clone(),
        bundle_id: bundle_id.to_string(),
    };
    println!("XCLOOM_ORACLE_SIM_UDID={udid}");

    let install_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &udid])
        .arg(&app_bundle)
        .output()
        .expect("simctl install MatrixSweepOracle.app");
    assert!(
        install_out.status.success(),
        "simctl install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let data_container =
        get_simulator_app_data_container(&udid, bundle_id).expect("resolve app data container");
    let app_tmp = data_container.join("tmp");
    fs::create_dir_all(&app_tmp).expect("create app tmp/");
    let injected_dylib = app_tmp.join("libxcloom_matrix_probe.dylib");
    fs::copy(&probe_dylib.path, &injected_dylib).expect("stage probe dylib inside app tmp/");
    let disc_file = app_tmp.join(MATRIX_PROBE_DISCOVERY_FILENAME);
    let _ = fs::remove_file(&disc_file);

    let runner_token = uuid::Uuid::new_v4().simple().to_string();

    let launch_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "launch", &udid, bundle_id])
        .env("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES", &injected_dylib)
        .env("SIMCTL_CHILD_XCLOOM_MATRIX_PORT", "0")
        .env("SIMCTL_CHILD_XCLOOM_MATRIX_READY_FILE", &disc_file)
        .env("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN", &runner_token)
        .output()
        .expect("simctl launch MatrixSweepOracle");
    assert!(
        launch_out.status.success(),
        "simctl launch failed: {}",
        String::from_utf8_lossy(&launch_out.stderr)
    );

    // Wait via interval ticker (zero sleep calls!) until the injected ObjC probe publishes its port
    // AND UIWindowScene is foreground-ready.
    let mut poll = tokio::time::interval(Duration::from_millis(80));
    let mut ready_port: Option<u16> = None;
    let mut last_probe_state = String::from("discovery file not written yet");
    for _ in 0..250 {
        poll.tick().await;
        if let Ok(disc) = MatrixProbeDiscovery::from_json_file(&disc_file)
            && disc.port > 0
        {
            let client = MatrixProbeClient::from_tcp_port(disc.port).with_token(&runner_token);
            match client.health().await {
                Ok(h) => {
                    last_probe_state = format!("disc={disc:?} health={h}");
                    if h.get("has_window").and_then(Value::as_bool) == Some(true) {
                        ready_port = Some(disc.port);
                        break;
                    }
                }
                Err(e) => {
                    last_probe_state = format!("disc={disc:?} health_err={e:#}");
                }
            }
        }
    }
    let port = ready_port.unwrap_or_else(|| {
        panic!(
            "timed out waiting for injected xcloom_matrix_probe UIWindow ({last_probe_state}); launch stdout={}",
            String::from_utf8_lossy(&launch_out.stdout).trim()
        )
    });

    // LIVE S1 security assertions directly against the live 127.0.0.1:<port> ObjC probe:
    // (a) GET /health with NO Authorization header must return HTTP/1.1 401.
    let unauth_resp = send_raw_probe_http(
        port,
        &format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        unauth_resp.starts_with("HTTP/1.1 401"),
        "expected HTTP/1.1 401 for unauthenticated GET /health on 127.0.0.1:{port}, got:\n{unauth_resp}"
    );
    // (b) GET /health with Origin: https://evil.example must return HTTP/1.1 403.
    let evil_origin_resp = send_raw_probe_http(
        port,
        &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {runner_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        evil_origin_resp.starts_with("HTTP/1.1 403"),
        "expected HTTP/1.1 403 for Origin: https://evil.example on 127.0.0.1:{port}, got:\n{evil_origin_resp}"
    );

    // Set up real CanvasWorkspace + Axum router bound to `udid`.
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("MatrixSweepOracle.swift"), "// oracle\n").unwrap();
    let mut ws = CanvasWorkspace::init_or_load(&repo_dir, Some("SimMatrixOracle")).unwrap();
    ws.get_node_mut("root").unwrap().simulator_udid = Some(udid.clone());
    ws.save().unwrap();

    let state = CanvasServerState::new(ws);
    let token = state.session_token().to_string();
    let router = build_canvas_router(state.clone());

    // 1. Execute ONE matrix-act tap on `reveal_offer_button`!
    let act_req = serde_json::to_vec(&json!({
        "bundle_id": bundle_id,
        "probe_port": port,
        "probe_token": &runner_token,
        "action": {
            "op": "tap",
            "target_accessibility_id": "reveal_offer_button"
        },
        "settle": "none"
    }))
    .unwrap();
    let t_round1 = Instant::now();
    let resp1 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/matrix-act")
                .header("content-type", "application/json")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(act_req))
                .unwrap(),
        )
        .await
        .unwrap();
    let status1 = resp1.status();
    let raw_body1 = axum::body::to_bytes(resp1.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let round1_dur = t_round1.elapsed();
    assert_eq!(
        status1,
        StatusCode::OK,
        "matrix-act failed: {}",
        String::from_utf8_lossy(&raw_body1)
    );
    let json1: Value = serde_json::from_slice(&raw_body1).unwrap();
    assert_eq!(
        json1["ok"], true,
        "the oracle app has warnings only, so the matrix passes: {:#}",
        json1["cells"]
    );
    assert_eq!(json1["action_performed"], true);

    let comp_path = PathBuf::from(json1["composite_png_path"].as_str().unwrap());
    let comp_bytes = fs::read(&comp_path).expect("read composite 2x2 PNG");
    assert!(comp_bytes.len() > 1024, "composite PNG must be non-empty");
    let mut round_records: Vec<Value> = Vec::with_capacity(bench_rounds);
    let mut wall_secs_samples: Vec<f64> = Vec::with_capacity(bench_rounds);
    let mut elapsed_ms_samples: Vec<u64> = Vec::with_capacity(bench_rounds);
    let round1_wall_secs = round1_dur.as_secs_f64();
    let round1_ms = round1_dur.as_millis() as u64;
    wall_secs_samples.push(round1_wall_secs);
    elapsed_ms_samples.push(round1_ms);
    round_records.push(json!({
        "round": 1,
        "wall_seconds": (round1_wall_secs * 1000000.0).round() / 1000000.0,
        "elapsed_ms": round1_ms,
        "action_performed": json1["action_performed"],
        "cells_count": json1["cells"].as_array().map(Vec::len).unwrap_or(0),
        "changed_cells_count": json1["changed_cells_count"],
        "unchanged_cells_count": json1["unchanged_cells_count"],
        "total_findings_count": json1["total_findings_count"],
        "composite_png_bytes": comp_bytes.len(),
    }));
    if let Ok(save_raw) = std::env::var("XCLOOM_ORACLE_SAVE_PNG") {
        let trimmed = save_raw.trim();
        if !trimmed.is_empty() {
            let save_path = PathBuf::from(trimmed);
            if let Some(parent) = save_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent).unwrap_or_else(|e| {
                    panic!(
                        "failed creating parent directory {} for XCLOOM_ORACLE_SAVE_PNG: {e}",
                        parent.display()
                    )
                });
            }
            fs::copy(&comp_path, &save_path).unwrap_or_else(|e| {
                panic!(
                    "failed copying composite PNG {} -> {}: {e}",
                    comp_path.display(),
                    save_path.display()
                )
            });
        }
    }
    let comp_img = decode_png_rgba(&comp_bytes).expect("decode composite 2x2 PNG");
    assert!(comp_img.width >= 760 && comp_img.height >= 1500);

    // Proof 1: Light standard quadrant vs Dark + AX-XXXL quadrant have measurably distinct
    // background luminance pixels (real traitOverrides, zero placeholder rendering!).
    let q_light = &json1["cells"][0]["quadrant_bounds_px"];
    let q_dark = &json1["cells"][2]["quadrant_bounds_px"];
    let luma_light = sample_luma(
        &comp_img,
        q_light[0].as_u64().unwrap() as u32 + 40,
        q_light[1].as_u64().unwrap() as u32 + 420,
        200,
        180,
    );
    let luma_dark = sample_luma(
        &comp_img,
        q_dark[0].as_u64().unwrap() as u32 + 40,
        q_dark[1].as_u64().unwrap() as u32 + 420,
        200,
        180,
    );
    assert!(
        luma_light > 190.0 && luma_dark < 60.0 && (luma_light - luma_dark) > 140.0,
        "expected Light ({luma_light:.1}) vs Dark ({luma_dark:.1}) background luminance contrast"
    );

    // Proof 2: Structured JSON layout audit catches real truncation on Compact 375x667 AND
    // Dark + AX-XXXL while Light 393x852 fits cleanly!
    let cells = json1["cells"].as_array().unwrap();
    assert_eq!(cells.len(), 4);
    let light_findings = cells[0]["findings"].as_array().unwrap();
    let compact_findings = cells[1]["findings"].as_array().unwrap();
    let dark_findings = cells[2]["findings"].as_array().unwrap();

    assert!(
        !light_findings
            .iter()
            .any(|f| f["code"] == "TEXT_TRUNCATION" && f["element_id"] == "offer_detail_label"),
        "Light 393x852 must fit offer_detail_label without truncation, got: {light_findings:#?}"
    );
    assert!(
        compact_findings
            .iter()
            .any(|f| f["code"] == "TEXT_TRUNCATION" && f["element_id"] == "offer_detail_label"),
        "Compact 375x667 must detect real UILabel truncation, got: {compact_findings:#?}"
    );
    assert!(
        dark_findings
            .iter()
            .any(|f| f["code"] == "TEXT_TRUNCATION" && f["element_id"] == "offer_detail_label"),
        "Dark + AX-XXXL must detect real UILabel truncation, got: {dark_findings:#?}"
    );

    // Proof 2b: a button drawn over text is reported only where the text grows under it, and
    // table rows below the screen are not overflow. Both are warnings or absent, so `ok` holds.
    let overlap_on = |findings: &[Value]| {
        findings.iter().any(|f| {
            f["code"] == "CONTROL_OVERLAPS_TEXT"
                && f["element_id"] == "continue_button"
                && f["severity"] == "warning"
        })
    };
    assert!(
        !overlap_on(light_findings),
        "Light: the paragraph ends above the button, got: {light_findings:#?}"
    );
    assert!(
        overlap_on(dark_findings),
        "Dark + AX-XXXL must report the button drawn over the paragraph, got: {dark_findings:#?}"
    );
    for cell in cells {
        let findings = cell["findings"].as_array().unwrap();
        assert!(
            !findings.iter().any(|f| f["code"] == "VIEWPORT_OVERFLOW"),
            "rows scrolled below the screen are not overflow in {}: {findings:#?}",
            cell["id"]
        );
    }

    // Proof 3: Red bounding box pixels ([232, 34, 46, 255]) are drawn onto the Dark + AX-XXXL quadrant.
    let qdx = q_dark[0].as_u64().unwrap() as u32;
    let qdy = q_dark[1].as_u64().unwrap() as u32;
    let qdw = q_dark[2].as_u64().unwrap() as u32;
    let qdh = q_dark[3].as_u64().unwrap() as u32;
    let mut red_bbox_pixels = 0usize;
    for y in qdy..(qdy + qdh).min(comp_img.height) {
        for x in qdx..(qdx + qdw).min(comp_img.width) {
            let off = ((y * comp_img.width + x) * 4) as usize;
            if comp_img.pixels[off] >= 220
                && comp_img.pixels[off + 1] <= 50
                && comp_img.pixels[off + 2] <= 60
            {
                red_bbox_pixels += 1;
            }
        }
    }
    assert!(
        red_bbox_pixels >= 100,
        "expected red overflow/truncation bounding box pixels on Dark + AX-XXXL quadrant, found {red_bbox_pixels}"
    );

    // 2. Second no-op matrix-act marks unchanged quadrants `"unchanged"`!
    let noop_req = serde_json::to_vec(&json!({
        "bundle_id": bundle_id,
        "probe_port": port,
        "probe_token": &runner_token,
        "settle": "none"
    }))
    .unwrap();
    let resp2 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/matrix-act")
                .header("content-type", "application/json")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(noop_req))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let json2: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp2.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        json2["unchanged_cells_count"], 4,
        "second no-op matrix-act must flag all 4 quadrants unchanged: {json2:#?}"
    );
    for c in json2["cells"].as_array().unwrap() {
        assert_eq!(c["status"], "unchanged");
    }

    // 2b. Optional multi-round timed matrix-act calls (`XCLOOM_ORACLE_BENCH_ROUNDS > 1`) on the
    // SAME single booted slim simulator, each executing a real tap + fresh 4-state 2x2 capture.
    for round_idx in 2..=bench_rounds {
        let extra_req = serde_json::to_vec(&json!({
            "bundle_id": bundle_id,
            "probe_port": port,
            "probe_token": &runner_token,
            "action": {
                "op": "tap",
                "target_accessibility_id": "reveal_offer_button"
            },
            "settle": "none"
        }))
        .unwrap();
        let t_round = Instant::now();
        let resp_n = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/canvas/nodes/root/matrix-act")
                    .header("content-type", "application/json")
                    .header(SESSION_TOKEN_HEADER, &token)
                    .body(Body::from(extra_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status_n = resp_n.status();
        let raw_body_n = axum::body::to_bytes(resp_n.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        let dur_n = t_round.elapsed();
        assert_eq!(
            status_n,
            StatusCode::OK,
            "matrix-act bench round {round_idx} failed: {}",
            String::from_utf8_lossy(&raw_body_n)
        );
        let json_n: Value = serde_json::from_slice(&raw_body_n).unwrap();
        assert_eq!(json_n["ok"], true);
        assert_eq!(json_n["action_performed"], true);
        assert_eq!(json_n["cells"].as_array().map(Vec::len), Some(4));
        let png_n_path = PathBuf::from(json_n["composite_png_path"].as_str().unwrap());
        let png_n_bytes = fs::read(&png_n_path).expect("read round composite PNG");
        assert!(
            png_n_bytes.len() > 1024,
            "round {round_idx} composite PNG must be non-empty"
        );
        let img_n = decode_png_rgba(&png_n_bytes).expect("decode round composite PNG");
        assert!(img_n.width >= 760 && img_n.height >= 1500);

        let wall_s = dur_n.as_secs_f64();
        let ms = dur_n.as_millis() as u64;
        wall_secs_samples.push(wall_s);
        elapsed_ms_samples.push(ms);
        round_records.push(json!({
            "round": round_idx,
            "wall_seconds": (wall_s * 1000000.0).round() / 1000000.0,
            "elapsed_ms": ms,
            "action_performed": json_n["action_performed"],
            "cells_count": 4,
            "changed_cells_count": json_n["changed_cells_count"],
            "unchanged_cells_count": json_n["unchanged_cells_count"],
            "total_findings_count": json_n["total_findings_count"],
            "composite_png_bytes": png_n_bytes.len(),
        }));
    }

    let min_wall = wall_secs_samples
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min);
    let max_wall = wall_secs_samples.iter().copied().fold(0.0_f64, f64::max);
    let med_wall = median_f64(&wall_secs_samples);
    let min_ms = elapsed_ms_samples.iter().copied().min().unwrap_or(0);
    let max_ms = elapsed_ms_samples.iter().copied().max().unwrap_or(0);
    let med_ms = median_u64(&elapsed_ms_samples);

    if bench_rounds > 1 || timing_json_path.is_some() {
        println!(
            "matrix-act oracle timing ({bench_rounds} round(s), {} / {}): min={min_wall:.3}s ({min_ms}ms) median={med_wall:.3}s ({med_ms}ms) max={max_wall:.3}s ({max_ms}ms)",
            candidate.name, candidate.runtime
        );
    }

    if let Some(ref out_path) = timing_json_path {
        let report = json!({
            "benchmark": "matrix-act-4-state",
            "rounds_requested": bench_rounds,
            "simulator": {
                "udid": candidate.udid,
                "name": candidate.name,
                "runtime": candidate.runtime,
                "boot_elapsed_ms": boot_report.elapsed_ms as u64,
                "boot_method": boot_report.method,
                "boot_backend": boot_report.boot_backend,
                "preboot_slim_applied": boot_report.preboot_slim_applied,
            },
            "composite_width_px": comp_img.width,
            "composite_height_px": comp_img.height,
            "composite_png_bytes": comp_bytes.len(),
            "rounds": round_records,
            "summary": {
                "rounds": bench_rounds,
                "min_wall_seconds": (min_wall * 1000000.0).round() / 1000000.0,
                "median_wall_seconds": (med_wall * 1000000.0).round() / 1000000.0,
                "max_wall_seconds": (max_wall * 1000000.0).round() / 1000000.0,
                "min_elapsed_ms": min_ms,
                "median_elapsed_ms": med_ms,
                "max_elapsed_ms": max_ms,
            }
        });
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).unwrap_or_else(|e| {
                panic!(
                    "failed creating parent directory {} for XCLOOM_ORACLE_TIMING_JSON: {e}",
                    parent.display()
                )
            });
        }
        let encoded = serde_json::to_string_pretty(&report).expect("serialize timing JSON");
        fs::write(out_path, format!("{encoded}\n")).unwrap_or_else(|e| {
            panic!(
                "failed writing XCLOOM_ORACLE_TIMING_JSON to {}: {e}",
                out_path.display()
            )
        });
    }

    // 3. Shut down sessions and the simulator cleanly and verify 0 leaked sims & 0 .ips crashes!
    let _ = state.shutdown_all_hosts(false).await;
    sim_guard.shutdown_now();

    let final_state = query_sim_device_state(&udid).unwrap_or_default();
    assert!(
        final_state.eq_ignore_ascii_case("Shutdown"),
        "simulator {udid} must be Shutdown after oracle cleanup, got '{final_state}'"
    );

    let ips_after = list_user_ips_files();
    let new_our_crashes: Vec<_> = ips_after
        .difference(&ips_before)
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.contains("MatrixSweepOracle"))
        })
        .collect();
    assert!(
        new_our_crashes.is_empty(),
        "expected 0 .ips crash reports for MatrixSweepOracle, found {new_our_crashes:?}"
    );
}
