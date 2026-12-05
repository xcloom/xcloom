//! Real macOS / booted iOS Simulator T1 oracle for `XCLoomHotAgent` SwiftUI `_UIHostingView`
//! accessibility traversal (`GET /tree`) and activation (`POST /act`).
//!
//! Verifies:
//! 1. `XCLOOM_HOT_AGENT_SWIFT` and `XCLOOM_HOT_AGENT_BOOTSTRAP_C` compile cleanly with zero warnings
//!    across `iphonesimulator`, `iphoneos`, and `macosx`.
//! 2. In a real slim-booted iOS Simulator (booted ONLY via `boot_device_with` -> `sim-boot` and
//!    shut down on `Drop`) running a pure SwiftUI `UIHostingController` with VoiceOver OFF:
//!    - `GET /tree` automatically enables `_UIHostingView` accessibility via
//!      `xcloom_swiftui_enable_accessibility`, exposes SwiftUI `Button` + `Text` with
//!      `.accessibilityIdentifier(...)`, and does not double-count sibling UIKit controls.
//!    - `POST /act` tap actually increments the live SwiftUI `@State` counter (`Count: 0 -> 7`)
//!      across `id:`, `label:`, `label~:`, `@eN`, `(cx, cy)` coordinates, `text:`, and `text~:`.
//!    - `POST /act` tap on a UIKit `UIButton` works via `UIControl.sendActions(for: .touchUpInside)`.
//!    - `POST /act` `type` on a SwiftUI `TextField` updates live SwiftUI `@State`.
//!    - `POST /act` on a non-interactive SwiftUI `Text` returns an honest HTTP 422
//!      (`action_not_performed` / `target_not_text_input`), and missing targets return HTTP 404.

#![cfg(target_os = "macos")]

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use xcloom_canvas::agent_dylib::{
    ensure_hot_agent_dylib_in_dir, hot_agent_injection_env_with_token, XCLOOM_HOT_AGENT_BOOTSTRAP_C,
};
use xcloom_canvas::XCLOOM_HOT_AGENT_SWIFT;
use xcloom_core::config::ApplePlatform;
use xcloom_sim::boot::{boot_device_with, BootOptions, SystemCommandRunner};
use xcloom_sim::{
    get_simulator_app_data_container, host_simulator_arch, pick_shutdown_iphone_simulator,
    query_sim_device_state,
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

fn send_http_json(
    port: u16,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to XCLoomHotAgent");
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");

    let body_bytes = body
        .map(|v| serde_json::to_vec(v).expect("serialize JSON request"))
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n"
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("Connection: close\r\n\r\n");

    stream.write_all(req.as_bytes()).expect("write HTTP head");
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).expect("write HTTP body");
    }
    stream.flush().expect("flush HTTP request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("invalid HTTP reply from agent: {text:?}"));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("missing HTTP status in {head:?}"));
    let parsed: Value = serde_json::from_str(resp_body.trim())
        .unwrap_or_else(|e| panic!("non-JSON body ({e}): {resp_body:?}"));
    (status, parsed)
}

fn find_element_by_identifier<'a>(tree: &'a Value, ident: &str) -> Option<&'a Value> {
    tree["elements"]
        .as_array()?
        .iter()
        .find(|el| el["identifier"].as_str() == Some(ident))
}

fn build_swiftui_counter_oracle_app(
    work_dir: &Path,
    bundle_id: &str,
) -> (PathBuf, PathBuf, String) {
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphonesimulator --show-sdk-path");
    assert!(
        sdk_out.status.success(),
        "failed resolving iphonesimulator SDK: {}",
        String::from_utf8_lossy(&sdk_out.stderr)
    );
    let sdk_path = PathBuf::from(String::from_utf8_lossy(&sdk_out.stdout).trim());
    let arch = host_simulator_arch().expect("host simulator arch");
    let target = format!("{arch}-apple-ios17.0-simulator");

    let app_dir = work_dir.join("SwiftUIHotAgentOracle.app");
    fs::create_dir_all(&app_dir).expect("create SwiftUIHotAgentOracle.app");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>SwiftUIHotAgentOracle</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>SwiftUIHotAgentOracle</string>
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
                    <string>SwiftUIHotAgentOracle.SceneDelegate</string>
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
import SwiftUI
import UIKit

struct CounterOracleView: View {
    @State private var count: Int = 0
    @State private var note: String = ""

    var body: some View {
        VStack(spacing: 18) {
            Text("Static Banner")
                .font(.headline)
                .accessibilityIdentifier("static_banner")

            Text("Count: \(count)")
                .font(.largeTitle.bold())
                .accessibilityIdentifier("counter_value")

            Button(action: {
                count += 1
            }) {
                Text("Increment")
                    .font(.title3.weight(.semibold))
                    .frame(width: 220, height: 52)
                    .background(Color.blue)
                    .foregroundColor(.white)
                    .cornerRadius(12)
            }
            .accessibilityIdentifier("increment_button")

            TextField("Note", text: $note)
                .accessibilityIdentifier("note_input")
                .textFieldStyle(.roundedBorder)
                .frame(width: 240)

            Text("Typed: \(note)")
                .font(.body)
                .accessibilityIdentifier("typed_value")
        }
        .padding(24)
    }
}

final class RootContainerViewController: UIViewController {
    private let hosting = UIHostingController(rootView: CounterOracleView())
    private let uikitLabel = UILabel()
    private let uikitButton = UIButton(type: .system)
    private var uikitCount = 0

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        addChild(hosting)
        hosting.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(hosting.view)
        hosting.didMove(toParent: self)

        uikitLabel.accessibilityIdentifier = "uikit_counter_label"
        uikitLabel.text = "UIKit: 0"
        uikitLabel.textAlignment = .center
        uikitLabel.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(uikitLabel)

        uikitButton.accessibilityIdentifier = "uikit_ping_button"
        uikitButton.setTitle("UIKit Ping", for: .normal)
        uikitButton.backgroundColor = .systemTeal
        uikitButton.setTitleColor(.white, for: .normal)
        uikitButton.layer.cornerRadius = 10
        uikitButton.addTarget(self, action: #selector(onUIKitPing), for: .touchUpInside)
        uikitButton.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(uikitButton)

        NSLayoutConstraint.activate([
            hosting.view.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 16),
            hosting.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            hosting.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            hosting.view.heightAnchor.constraint(equalToConstant: 420),

            uikitLabel.topAnchor.constraint(equalTo: hosting.view.bottomAnchor, constant: 16),
            uikitLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),

            uikitButton.topAnchor.constraint(equalTo: uikitLabel.bottomAnchor, constant: 12),
            uikitButton.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            uikitButton.widthAnchor.constraint(equalToConstant: 200),
            uikitButton.heightAnchor.constraint(equalToConstant: 48),
        ])
    }

    @objc private func onUIKitPing() {
        uikitCount += 1
        uikitLabel.text = "UIKit: \(uikitCount)"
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
        win.rootViewController = RootContainerViewController()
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
    let swift_path = work_dir.join("SwiftUIHotAgentOracle.swift");
    fs::write(&swift_path, swift_src).expect("write SwiftUIHotAgentOracle.swift");

    let bin_path = app_dir.join("SwiftUIHotAgentOracle");
    let swiftc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-parse-as-library",
            "-target",
            &target,
            "-sdk",
        ])
        .arg(&sdk_path)
        .args([
            "-module-name",
            "SwiftUIHotAgentOracle",
            "-framework",
            "SwiftUI",
            "-framework",
            "UIKit",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&swift_path)
        .output()
        .expect("compile SwiftUIHotAgentOracle.app");
    assert!(
        swiftc.status.success(),
        "swiftc SwiftUIHotAgentOracle failed:\n{}",
        String::from_utf8_lossy(&swiftc.stderr)
    );

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("codesign SwiftUIHotAgentOracle.app");
    assert!(
        sign.status.success(),
        "codesign SwiftUIHotAgentOracle.app failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    (app_dir, sdk_path, arch.to_string())
}

#[test]
fn hot_agent_swift_typechecks_cleanly_across_ios_sim_ios_device_and_macos() {
    let td = TempDir::new().expect("tempdir for swiftc typecheck");
    let swift_path = td.path().join("XCLoomHotAgent.swift");
    let c_path = td.path().join("xcloom_hot_agent_bootstrap.c");
    fs::write(&swift_path, XCLOOM_HOT_AGENT_SWIFT).expect("write XCLoomHotAgent.swift");
    fs::write(&c_path, XCLOOM_HOT_AGENT_BOOTSTRAP_C).expect("write bootstrap.c");

    for (sdk, target) in [
        ("iphonesimulator", "arm64-apple-ios17.0-simulator"),
        ("iphoneos", "arm64-apple-ios17.0"),
        ("macosx", "arm64-apple-macosx14.0"),
    ] {
        let swift_out = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk",
                sdk,
                "swiftc",
                "-typecheck",
                "-warnings-as-errors",
                "-parse-as-library",
                "-target",
                target,
            ])
            .arg(&swift_path)
            .output()
            .unwrap_or_else(|e| panic!("run swiftc -typecheck for {sdk}/{target}: {e}"));
        assert!(
            swift_out.status.success(),
            "swiftc -typecheck failed for {sdk} ({target}):\n{}",
            String::from_utf8_lossy(&swift_out.stderr)
        );

        let obj_path = td.path().join(format!("bootstrap_{sdk}.o"));
        let clang_out = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk", sdk, "clang", "-target", target, "-O2", "-fblocks", "-Wall", "-Wextra",
                "-Werror", "-c",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .unwrap_or_else(|e| panic!("run clang for {sdk}/{target}: {e}"));
        assert!(
            clang_out.status.success(),
            "clang failed for {sdk} ({target}):\n{}",
            String::from_utf8_lossy(&clang_out.stderr)
        );
    }
}

#[test]
fn ios_simulator_swiftui_hot_agent_tree_and_act_increments_state_across_all_selectors() {
    let bundle_id = "dev.xcloom.canvas.swiftui.hotagent.oracle";
    let td = TempDir::new().expect("tempdir for SwiftUI hot agent oracle");

    // Build both the SwiftUI `.app` and `libXCLoomHotAgent.dylib` before acquiring a simulator slot.
    let (app_bundle, sdk_path, arch) = build_swiftui_counter_oracle_app(td.path(), bundle_id);
    let agent_dylib = ensure_hot_agent_dylib_in_dir(
        &td.path().join("agent-cache"),
        ApplePlatform::IosSimulator,
        &arch,
        Some(&sdk_path),
    )
    .expect("compile iphonesimulator libXCLoomHotAgent.dylib");

    let candidate = pick_shutdown_iphone_simulator()
        .expect("expected at least one native Shutdown iPhone simulator");
    let udid = candidate.udid.clone();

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

    let install_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &udid])
        .arg(&app_bundle)
        .output()
        .expect("simctl install SwiftUIHotAgentOracle.app");
    assert!(
        install_out.status.success(),
        "simctl install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let data_container =
        get_simulator_app_data_container(&udid, bundle_id).expect("resolve app data container");
    let app_tmp = data_container.join("tmp");
    fs::create_dir_all(&app_tmp).expect("create app tmp/");
    let injected_dylib = app_tmp.join("libXCLoomHotAgent.dylib");
    fs::copy(&agent_dylib, &injected_dylib).expect("stage libXCLoomHotAgent.dylib in app tmp/");
    let disc_file = app_tmp.join("xcloom_hot_agent.json");
    let _ = fs::remove_file(&disc_file);

    let runner_token = uuid::Uuid::new_v4().simple().to_string();
    let launch_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "launch", &udid, bundle_id])
        .envs(hot_agent_injection_env_with_token(
            &injected_dylib,
            0,
            true,
            &runner_token,
        ))
        .env("SIMCTL_CHILD_XCLOOM_HOT_PORT", "0")
        .env("SIMCTL_CHILD_XCLOOM_NODE_PORT", "0")
        .output()
        .expect("simctl launch SwiftUIHotAgentOracle");
    assert!(
        launch_out.status.success(),
        "simctl launch failed: {}",
        String::from_utf8_lossy(&launch_out.stderr)
    );

    // Wait for `xcloom_hot_agent.json` AND for the SwiftUI UIHostingController to mount its key window.
    let deadline = Instant::now() + Duration::from_secs(20);
    let (port, initial_tree) = loop {
        if let Ok(raw) = fs::read(&disc_file)
            && let Ok(disc) = serde_json::from_slice::<Value>(&raw)
            && let Some(p) = disc["port"].as_u64().and_then(|v| u16::try_from(v).ok())
            && p > 0
        {
            let (status, tree) = send_http_json(p, "GET", "/tree", &runner_token, None);
            if status == 200
                && find_element_by_identifier(&tree, "increment_button").is_some()
                && find_element_by_identifier(&tree, "counter_value").is_some()
            {
                break (p, tree);
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SwiftUI _UIHostingView tree from XCLoomHotAgent (disc exists={})",
            disc_file.is_file()
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    // 1. Inspect initial SwiftUI tree + UIKit sibling deduplication.
    let counter_el = find_element_by_identifier(&initial_tree, "counter_value")
        .expect("counter_value in initial /tree");
    assert_eq!(counter_el["label"].as_str(), Some("Count: 0"));

    let inc_btn = find_element_by_identifier(&initial_tree, "increment_button")
        .expect("increment_button in initial /tree");
    assert_eq!(inc_btn["role"].as_str(), Some("Button"));
    assert_eq!(inc_btn["label"].as_str(), Some("Increment"));
    assert_eq!(inc_btn["interactive"].as_bool(), Some(true));
    let btn_elem_id = inc_btn["id"]
        .as_str()
        .expect("increment_button @eN id")
        .to_string();
    assert!(btn_elem_id.starts_with("@e"), "got {btn_elem_id}");
    let bx = inc_btn["frame"]["x"].as_f64().unwrap();
    let by = inc_btn["frame"]["y"].as_f64().unwrap();
    let bw = inc_btn["frame"]["w"].as_f64().unwrap();
    let bh = inc_btn["frame"]["h"].as_f64().unwrap();
    assert!(
        bw > 40.0 && bh > 20.0,
        "increment_button frame too small: ({bx}, {by}, {bw}, {bh})"
    );
    let cx = bx + bw * 0.5;
    let cy = by + bh * 0.5;

    let uikit_btn_matches: Vec<&Value> = initial_tree["elements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|el| el["identifier"].as_str() == Some("uikit_ping_button"))
        .collect();
    assert_eq!(
        uikit_btn_matches.len(),
        1,
        "UIKit UIButton must not be double-counted in /tree: {uikit_btn_matches:?}"
    );

    // 2. Tap the SwiftUI Button across ALL selector modes and verify live `@State` increments 0 -> 7!
    let tap_cases: Vec<(String, Value, &str)> = vec![
        (
            "id:".to_string(),
            json!({ "op": "tap", "target": "id:increment_button" }),
            "Count: 1",
        ),
        (
            "label:".to_string(),
            json!({ "op": "tap", "target": "label:Increment" }),
            "Count: 2",
        ),
        (
            "label~:".to_string(),
            json!({ "op": "tap", "target": "label~:Increm" }),
            "Count: 3",
        ),
        (
            "@eN".to_string(),
            json!({ "op": "tap", "target": btn_elem_id }),
            "Count: 4",
        ),
        (
            "(cx, cy)".to_string(),
            json!({ "op": "tap", "target": format!("({cx:.1}, {cy:.1})") }),
            "Count: 5",
        ),
        (
            "text:".to_string(),
            json!({ "op": "tap", "target": "text:Increment" }),
            "Count: 6",
        ),
        (
            "text~:".to_string(),
            json!({ "op": "tap", "target": "text~:increm" }),
            "Count: 7",
        ),
    ];

    for (mode, payload, expected_count_label) in tap_cases {
        let (act_status, act_resp) =
            send_http_json(port, "POST", "/act", &runner_token, Some(&payload));
        assert_eq!(
            act_status, 200,
            "tap via {mode} ({payload}) failed: {act_resp}"
        );
        assert_eq!(
            act_resp["ok"],
            json!(true),
            "tap via {mode} returned ok!=true: {act_resp}"
        );

        let (tree_status, tree_after) = send_http_json(port, "GET", "/tree", &runner_token, None);
        assert_eq!(tree_status, 200);
        let observed = find_element_by_identifier(&tree_after, "counter_value")
            .and_then(|el| el["label"].as_str())
            .unwrap_or("<missing>");
        assert_eq!(
            observed, expected_count_label,
            "SwiftUI @State counter did not advance after tap via {mode}; tree={tree_after}"
        );
    }

    // 3. Verify UIKit UIButton fallback still works cleanly alongside SwiftUI.
    let (ui_status, ui_resp) = send_http_json(
        port,
        "POST",
        "/act",
        &runner_token,
        Some(&json!({ "op": "tap", "target": "id:uikit_ping_button" })),
    );
    assert_eq!(ui_status, 200, "UIKit tap failed: {ui_resp}");
    assert_eq!(ui_resp["ok"], json!(true));
    let (_, tree_after_uikit) = send_http_json(port, "GET", "/tree", &runner_token, None);
    let uikit_label = find_element_by_identifier(&tree_after_uikit, "uikit_counter_label")
        .and_then(|el| el["label"].as_str());
    assert_eq!(
        uikit_label,
        Some("UIKit: 1"),
        "UIKit UIButton tap did not update UILabel; tree={tree_after_uikit}"
    );

    // 4. Verify `type` on SwiftUI TextField updates real SwiftUI `@State note`.
    let (type_status, type_resp) = send_http_json(
        port,
        "POST",
        "/act",
        &runner_token,
        Some(&json!({ "op": "type", "target": "label:Note", "text": "hello-swiftui" })),
    );
    assert_eq!(
        type_status, 200,
        "SwiftUI TextField type failed: {type_resp}\ntree={tree_after_uikit}"
    );
    assert_eq!(type_resp["ok"], json!(true));
    let (_, tree_after_type) = send_http_json(port, "GET", "/tree", &runner_token, None);
    let typed_label = find_element_by_identifier(&tree_after_type, "typed_value")
        .and_then(|el| el["label"].as_str());
    assert_eq!(
        typed_label,
        Some("Typed: hello-swiftui"),
        "SwiftUI TextField type did not update @State note; tree={tree_after_type}"
    );

    // 5. Honest negative cases (zero fake green light!):
    //    (a) Tapping non-interactive SwiftUI Text must return 422 action_not_performed.
    let (bad_tap_status, bad_tap_resp) = send_http_json(
        port,
        "POST",
        "/act",
        &runner_token,
        Some(&json!({ "op": "tap", "target": "id:static_banner" })),
    );
    assert_eq!(
        bad_tap_status, 422,
        "non-interactive tap must return 422, got {bad_tap_resp}"
    );
    assert_eq!(bad_tap_resp["ok"], json!(false));
    assert_eq!(bad_tap_resp["error"], json!("action_not_performed"));

    //    (b) Typing into a non-text-input SwiftUI Text must return 422 target_not_text_input.
    let (bad_type_status, bad_type_resp) = send_http_json(
        port,
        "POST",
        "/act",
        &runner_token,
        Some(&json!({ "op": "type", "target": "id:static_banner", "text": "nope" })),
    );
    assert_eq!(
        bad_type_status, 422,
        "non-input type must return 422, got {bad_type_resp}"
    );
    assert_eq!(bad_type_resp["ok"], json!(false));
    assert_eq!(bad_type_resp["error"], json!("target_not_text_input"));

    //    (c) Targeting a nonexistent accessibility identifier must return 404.
    let (missing_status, missing_resp) = send_http_json(
        port,
        "POST",
        "/act",
        &runner_token,
        Some(&json!({ "op": "tap", "target": "id:does_not_exist" })),
    );
    assert_eq!(
        missing_status, 404,
        "missing target must return 404, got {missing_resp}"
    );
    assert_eq!(missing_resp["ok"], json!(false));

    // Explicitly shut down our simulator and verify it transitioned back to Shutdown.
    sim_guard.shutdown_now();
    let final_state = query_sim_device_state(&udid).unwrap_or_default();
    assert_eq!(
        final_state, "Shutdown",
        "simulator {udid} was not shut down cleanly (state={final_state})"
    );
}
