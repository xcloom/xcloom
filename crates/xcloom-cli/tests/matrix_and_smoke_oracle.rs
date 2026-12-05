//! Real T1 iOS Simulator oracles for standalone `xcloom matrix` and `xcloom run --smoke`.
//!
//! Gated behind `required-features = ["oracle-tests"]` in `crates/xcloom-cli/Cargo.toml`.
//! Verifies:
//! 1. `xcloom matrix --app ... --json` against a real compiled UIKit test app with intentional
//!    `UILabel` truncation -> exit 0, crisp `2x2` composite PNG with red bounding-box pixels,
//!    JSON `findings_count >= 1`, and `0` leaked simulators.
//! 2. `xcloom run --smoke --app ... --json` against:
//!    - a healthy UIKit app (`ok: true`, `crashed: false`, non-empty PNG, `0` leaked sims);
//!    - an early non-zero exiting app (`ok: false`, `crashed: true`, `exit_status: 2`, `0` leaks);
//!    - when `XCLOOM_ORACLE_ALLOW_REAL_CRASH=1` is set: a deliberately crashing Swift app
//!      (`fatalError("xcloom_smoke_boom")` with matching `.app.dSYM`), asserting `crashed: true`,
//!      `.ips` report discovered, demangled Swift frame returned, and `0` leaked simulators.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use xcloom_sim::boot::{list_simulators, query_sim_device_state};
use xcloom_sim::host_simulator_arch;
use xcloom_sim::png_diff::decode_png_rgba;

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

/// Booted simulators the oracle could have leaked: every booted one, or only the simulator named
/// by `XCLOOM_ORACLE_SIM_UDID`, since on a shared Mac other projects boot their own meanwhile.
/// The tests then share that one simulator, so run them with `--test-threads=1`.
fn booted_simulator_udids() -> BTreeSet<String> {
    let pinned = std::env::var("XCLOOM_ORACLE_SIM_UDID").unwrap_or_default();
    let pinned = pinned.trim();
    list_simulators(false)
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.state.eq_ignore_ascii_case("Booted"))
        .filter(|d| pinned.is_empty() || d.udid.eq_ignore_ascii_case(pinned))
        .map(|d| d.udid)
        .collect()
}

fn resolve_iphonesimulator_sdk() -> (String, String) {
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
    (sdk_path, target)
}

fn compile_uikit_simulator_app(
    work_dir: &Path,
    app_name: &str,
    bundle_id: &str,
    swift_src: &str,
    generate_dsym: bool,
) -> PathBuf {
    let (sdk_path, target) = resolve_iphonesimulator_sdk();
    let app_dir = work_dir.join(format!("{app_name}.app"));
    fs::create_dir_all(&app_dir).expect("create .app directory");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>{app_name}</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>{app_name}</string>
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
                    <string>{app_name}.SceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_path = work_dir.join(format!("{app_name}.swift"));
    fs::write(&swift_path, swift_src).expect("write Swift oracle source");

    let bin_path = app_dir.join(app_name);
    let mut swiftc = Command::new("/usr/bin/xcrun");
    swiftc.args([
        "--sdk",
        "iphonesimulator",
        "swiftc",
        "-parse-as-library",
        "-target",
        &target,
        "-sdk",
        &sdk_path,
        "-module-name",
        app_name,
        "-framework",
        "UIKit",
    ]);
    if generate_dsym {
        swiftc.arg("-g");
    }
    let out = swiftc
        .arg("-o")
        .arg(&bin_path)
        .arg(&swift_path)
        .output()
        .expect("invoke swiftc for simulator oracle app");
    assert!(
        out.status.success(),
        "swiftc {app_name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    if generate_dsym {
        let dsym_path = work_dir.join(format!("{app_name}.app.dSYM"));
        let dsym_out = Command::new("/usr/bin/xcrun")
            .args(["dsymutil", "-o"])
            .arg(&dsym_path)
            .arg(&bin_path)
            .output()
            .expect("invoke dsymutil for simulator oracle app");
        assert!(
            dsym_out.status.success(),
            "dsymutil {app_name} failed: {}",
            String::from_utf8_lossy(&dsym_out.stderr)
        );
    }

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("codesign oracle app");
    assert!(
        sign.status.success(),
        "codesign {app_name} failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    app_dir
}

#[test]
fn standalone_matrix_cli_sweeps_truncating_uikit_app_without_leaking_simulator() {
    let booted_before = booted_simulator_udids();
    let td = TempDir::new().expect("tempdir for matrix CLI oracle");
    let bundle_id = "dev.xcloom.cli.matrix.oracle";

    let swift_src = r#"
import Foundation
import UIKit

final class MatrixCliOracleViewController: UIViewController {
    private let revealButton = UIButton(type: .system)
    private let truncatingLabel = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor { tc in
            tc.userInterfaceStyle == .dark
                ? UIColor(red: 0.08, green: 0.09, blue: 0.13, alpha: 1.0)
                : UIColor(red: 0.96, green: 0.97, blue: 0.99, alpha: 1.0)
        }

        revealButton.accessibilityIdentifier = "reveal_offer_btn"
        revealButton.setTitle("Reveal", for: .normal)
        revealButton.backgroundColor = .systemBlue
        revealButton.setTitleColor(.white, for: .normal)
        revealButton.addTarget(self, action: #selector(onTap), for: .touchUpInside)
        view.addSubview(revealButton)

        truncatingLabel.accessibilityIdentifier = "truncating_offer_label"
        truncatingLabel.numberOfLines = 1
        truncatingLabel.lineBreakMode = .byTruncatingTail
        truncatingLabel.font = UIFont.preferredFont(forTextStyle: .body)
        truncatingLabel.adjustsFontForContentSizeCategory = true
        truncatingLabel.textColor = .label
        truncatingLabel.text = "Express Worldwide Overnight Priority Delivery Guarantee Extra Long Label Text That Intentionally Truncates"
        view.addSubview(truncatingLabel)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        revealButton.frame = CGRect(x: 16, y: 100, width: 160, height: 48)
        truncatingLabel.frame = CGRect(x: 16, y: 180, width: 180, height: 40)
    }

    @objc private func onTap() {
        truncatingLabel.text = "Tapped: Express Worldwide Overnight Priority Delivery Guarantee Extra Long Label Text That Intentionally Truncates"
        view.setNeedsLayout()
        view.layoutIfNeeded()
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: ws)
        win.rootViewController = MatrixCliOracleViewController()
        win.makeKeyAndVisible()
        self.window = win
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
    }
}
"#;

    let app_bundle =
        compile_uikit_simulator_app(td.path(), "MatrixCliOracle", bundle_id, swift_src, false);
    let out_dir = td.path().join("matrix-out");

    let out = Command::new(xcloom_bin())
        .args([
            "matrix",
            "--app",
            app_bundle.to_str().unwrap(),
            "--tap",
            "reveal_offer_btn",
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .args(
            std::env::var("XCLOOM_ORACLE_SIM_UDID")
                .ok()
                .filter(|u| !u.trim().is_empty())
                .map(|u| vec!["--udid".to_string(), u.trim().to_string()])
                .unwrap_or_default(),
        )
        .output()
        .expect("run xcloom matrix");

    let booted_after = booted_simulator_udids();
    assert_eq!(
        booted_after, booted_before,
        "xcloom matrix leaked a booted simulator! before={booted_before:?} after={booted_after:?}"
    );
    assert!(
        out.status.success(),
        "xcloom matrix failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).expect("parse xcloom matrix JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["action_performed"], true);
    assert!(
        report["findings_count"].as_u64().unwrap_or(0) >= 1,
        "expected >= 1 truncation finding, got: {report}"
    );
    let cells = report["cells"].as_array().expect("cells array");
    assert_eq!(cells.len(), 4, "expected 4 matrix quadrants");

    let sim_udid = report["simulator"]["udid"]
        .as_str()
        .expect("simulator.udid");
    assert_eq!(
        query_sim_device_state(sim_udid).as_deref(),
        Some("Shutdown"),
        "leased simulator {sim_udid} must be Shutdown after xcloom matrix"
    );

    let comp_png = PathBuf::from(report["composite_png"].as_str().expect("composite_png"));
    let comp_bytes = fs::read(&comp_png).expect("read composite PNG");
    let img = decode_png_rgba(&comp_bytes).expect("decode 2x2 composite PNG");
    assert!(
        img.width >= 760 && img.height >= 1500,
        "expected crisp 2x2 composite dimensions, got {}x{}",
        img.width,
        img.height
    );
    let red_pixels = img
        .pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|px| px[0] >= 220 && px[1] <= 80 && px[2] <= 80)
        .count();
    assert!(
        red_pixels >= 120,
        "expected red bounding box pixels drawn on composite PNG, got {red_pixels}"
    );
}

/// SwiftUI text has no UIView of its own, so `CONTROL_OVERLAPS_TEXT` reads SwiftUI's
/// accessibility elements. One app, two layouts (`--launch-arg=-covered-layout`):
/// - a footer button laid out after a `ScrollView` whose paragraph runs past the screen: the
///   text is clipped at the footer's top edge, not drawn under it (no finding);
/// - a button overlaid at a fixed offset on a paragraph in a plain `VStack` (finding in every
///   cell).
///
/// Set `XCLOOM_ORACLE_SIM_UDID` to run on a Shutdown simulator you created.
#[test]
fn standalone_matrix_cli_sees_swiftui_text_under_a_fixed_button() {
    let td = TempDir::new().expect("tempdir for SwiftUI matrix oracle");
    let swift_src = r#"
import SwiftUI
import UIKit

let paragraph = String(repeating: "Each week the summary lists what changed, what is due next and what can wait. ", count: 6)

struct ClippedFooterScreen: View {
    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Weekly summary").font(.largeTitle.bold())
                    Text(paragraph).font(.body)
                }
                .padding(20)
            }
            Button("Continue") {}
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .padding(20)
        }
    }
}

struct CoveredTextScreen: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Weekly summary").font(.largeTitle.bold())
            Text(paragraph).font(.body)
            Spacer(minLength: 0)
        }
        .padding(20)
        .overlay(alignment: .top) {
            Button("Continue") {}
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .padding(.top, 220)
        }
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: ws)
        let covered = ProcessInfo.processInfo.arguments.contains("-covered-layout")
        win.rootViewController = covered
            ? UIHostingController(rootView: AnyView(CoveredTextScreen()))
            : UIHostingController(rootView: AnyView(ClippedFooterScreen()))
        win.makeKeyAndVisible()
        self.window = win
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
    }
}
"#;
    let app_bundle = compile_uikit_simulator_app(
        td.path(),
        "SwiftUIOverlapOracle",
        "dev.xcloom.cli.matrix.swiftui.oracle",
        swift_src,
        false,
    );
    let udid = std::env::var("XCLOOM_ORACLE_SIM_UDID").unwrap_or_default();
    let run_matrix = |name: &str, extra: &[&str]| -> Value {
        let out_dir = td.path().join(name);
        let mut cmd = Command::new(xcloom_bin());
        cmd.args(["matrix", "--app", app_bundle.to_str().unwrap()])
            .args(["--out", out_dir.to_str().unwrap(), "--json"])
            .args(extra);
        if !udid.trim().is_empty() {
            cmd.args(["--udid", udid.trim()]);
        }
        let out = cmd.output().expect("run xcloom matrix");
        assert!(
            out.status.success(),
            "xcloom matrix ({name}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse xcloom matrix JSON")
    };
    let overlap_codes = |report: &Value| -> Vec<String> {
        report["cells"]
            .as_array()
            .expect("cells array")
            .iter()
            .flat_map(|c| c["findings"].as_array().cloned().unwrap_or_default())
            .filter(|f| f["code"] == "CONTROL_OVERLAPS_TEXT")
            .map(|f| f["message"].as_str().unwrap_or("").to_string())
            .collect()
    };

    let clipped = run_matrix("clipped", &[]);
    for cell in clipped["cells"].as_array().expect("cells array") {
        assert!(
            cell["text_elements_count"].as_u64().unwrap_or(0) >= 1,
            "the check must see the SwiftUI text in cell {}: {cell}",
            cell["id"]
        );
    }
    let clipped_hits = overlap_codes(&clipped);
    assert!(
        clipped_hits.is_empty(),
        "text clipped by the ScrollView above the footer is not under the button: {clipped_hits:?}"
    );

    let covered = run_matrix("covered", &["--launch-arg=-covered-layout"]);
    let cells = covered["cells"].as_array().expect("cells array");
    for cell in cells {
        let hits: Vec<&Value> = cell["findings"]
            .as_array()
            .map(|f| {
                f.iter()
                    .filter(|f| f["code"] == "CONTROL_OVERLAPS_TEXT")
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            !hits.is_empty(),
            "the fixed button covers the paragraph in cell {}: {cell}",
            cell["id"]
        );
        assert!(hits[0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("'Continue'") && m.contains("Each week")));
    }
}

#[test]
fn run_smoke_cli_verifies_healthy_early_exit_and_symbolicated_crash_without_leaks() {
    let booted_before = booted_simulator_udids();
    let td = TempDir::new().expect("tempdir for smoke CLI oracle");
    let bundle_id = "dev.xcloom.cli.smoke.oracle";

    let swift_src = r#"
import Darwin
import Foundation
import UIKit

@inline(never)
func triggerSmokeBoom() {
    let allowRealCrash = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_ALLOW_REAL_CRASH"] == "1"
    if allowRealCrash {
        fatalError("xcloom_smoke_boom")
    }
    Darwin._exit(2)
}

final class SmokeCliOracleViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        let mode = ProcessInfo.processInfo.environment["XCLOOM_SMOKE_ORACLE_MODE"] ?? "healthy"
        if mode == "blank" {
            // A window that never draws anything: smoke must report no content.
            view.backgroundColor = .white
            return
        }
        view.backgroundColor = .systemTeal
        let title = UILabel()
        title.text = "Smoke oracle ready"
        title.font = .systemFont(ofSize: 40, weight: .bold)
        title.numberOfLines = 0
        title.frame = CGRect(x: 24, y: 160, width: 340, height: 220)
        view.addSubview(title)
        let card = UIView(frame: CGRect(x: 24, y: 420, width: 340, height: 260))
        card.backgroundColor = .systemIndigo
        card.layer.cornerRadius = 24
        view.addSubview(card)
        if mode == "exit_nonzero" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                Darwin._exit(2)
            }
        } else if mode == "fatal_boom" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                triggerSmokeBoom()
            }
        }
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: ws)
        win.rootViewController = SmokeCliOracleViewController()
        win.makeKeyAndVisible()
        self.window = win
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
    }
}
"#;

    let app_bundle =
        compile_uikit_simulator_app(td.path(), "SmokeCliOracle", bundle_id, swift_src, true);
    // `XCLOOM_ORACLE_SIM_UDID` pins the runs to a Shutdown simulator you created.
    let udid = std::env::var("XCLOOM_ORACLE_SIM_UDID").unwrap_or_default();
    let device: Vec<&str> = if udid.trim().is_empty() {
        Vec::new()
    } else {
        vec!["--device", udid.trim()]
    };

    // 1. Healthy run: exit 0, crashed == false, content drawn, non-empty PNG, 0 leaked simulators.
    let healthy_png = td.path().join("healthy-first-frame.png");
    let healthy_out = Command::new(xcloom_bin())
        .args([
            "run",
            "--smoke",
            "--app",
            app_bundle.to_str().unwrap(),
            "--smoke-timeout-secs",
            "3",
            "--screenshot",
            healthy_png.to_str().unwrap(),
            "--json",
        ])
        .args(&device)
        .output()
        .expect("run xcloom run --smoke (healthy)");

    assert_eq!(
        booted_simulator_udids(),
        booted_before,
        "healthy smoke run leaked a booted simulator"
    );
    assert!(
        healthy_out.status.success(),
        "healthy smoke run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&healthy_out.stdout),
        String::from_utf8_lossy(&healthy_out.stderr)
    );
    let healthy_json: Value =
        serde_json::from_slice(&healthy_out.stdout).expect("parse healthy smoke JSON");
    assert_eq!(healthy_json["ok"], true);
    assert_eq!(healthy_json["launched"], true);
    assert_eq!(healthy_json["crashed"], false);
    assert_eq!(healthy_json["content_drawn"], true);
    let png_bytes = fs::read(&healthy_png).expect("read healthy first-frame PNG");
    let decoded = decode_png_rgba(&png_bytes).expect("decode healthy first-frame PNG");
    assert!(decoded.width > 0 && decoded.height > 0);

    // 1b. A blank window: the app runs but draws nothing, so smoke fails with smoke_no_content.
    let blank_png = td.path().join("blank-first-frame.png");
    let blank_out = Command::new(xcloom_bin())
        .env("SIMCTL_CHILD_XCLOOM_SMOKE_ORACLE_MODE", "blank")
        .args([
            "run",
            "--smoke",
            "--app",
            app_bundle.to_str().unwrap(),
            "--smoke-timeout-secs",
            "3",
            "--screenshot",
            blank_png.to_str().unwrap(),
            "--json",
        ])
        .args(&device)
        .output()
        .expect("run xcloom run --smoke (blank)");
    assert!(
        !blank_out.status.success(),
        "a blank window must fail the smoke run:\nstdout: {}",
        String::from_utf8_lossy(&blank_out.stdout)
    );
    let blank_json: Value =
        serde_json::from_slice(&blank_out.stdout).expect("parse blank smoke JSON");
    assert_eq!(blank_json["ok"], false);
    assert_eq!(blank_json["crashed"], false);
    assert_eq!(blank_json["content_drawn"], false);
    assert!(
        String::from_utf8_lossy(&blank_out.stderr).contains("drew no content"),
        "stderr: {}",
        String::from_utf8_lossy(&blank_out.stderr)
    );
    assert!(blank_png.is_file(), "the blank frame is still written");

    // 2. Early non-zero exit (always runs without macOS crash dialogs): exit non-zero, crashed == true, 0 leaks.
    let exit_png = td.path().join("early-exit-frame.png");
    let exit_out = Command::new(xcloom_bin())
        .env("SIMCTL_CHILD_XCLOOM_SMOKE_ORACLE_MODE", "exit_nonzero")
        .args([
            "run",
            "--smoke",
            "--app",
            app_bundle.to_str().unwrap(),
            "--smoke-timeout-secs",
            "4",
            "--screenshot",
            exit_png.to_str().unwrap(),
            "--json",
        ])
        .args(&device)
        .output()
        .expect("run xcloom run --smoke (exit_nonzero)");

    assert_eq!(
        booted_simulator_udids(),
        booted_before,
        "early-exit smoke run leaked a booted simulator"
    );
    assert!(
        !exit_out.status.success(),
        "early-exit app must fail smoke run:\nstdout: {}",
        String::from_utf8_lossy(&exit_out.stdout)
    );
    let exit_json: Value =
        serde_json::from_slice(&exit_out.stdout).expect("parse early-exit smoke JSON");
    assert_eq!(exit_json["ok"], false);
    assert_eq!(exit_json["crashed"], true);

    // 3. Opt-in real Swift fatalError("xcloom_smoke_boom") + .ips + inline xcloom_sym symbolication.
    let allow_real_crash =
        std::env::var("XCLOOM_ORACLE_ALLOW_REAL_CRASH").is_ok_and(|v| v.trim() == "1");
    if allow_real_crash {
        let crash_png = td.path().join("crash-frame.png");
        let crash_out = Command::new(xcloom_bin())
            .env("SIMCTL_CHILD_XCLOOM_SMOKE_ORACLE_MODE", "fatal_boom")
            .env("SIMCTL_CHILD_XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
            .args([
                "run",
                "--smoke",
                "--app",
                app_bundle.to_str().unwrap(),
                "--smoke-timeout-secs",
                "5",
                "--screenshot",
                crash_png.to_str().unwrap(),
                "--json",
            ])
            .args(&device)
            .output()
            .expect("run xcloom run --smoke (fatal_boom)");

        assert_eq!(
            booted_simulator_udids(),
            booted_before,
            "crashing smoke run leaked a booted simulator"
        );
        assert!(
            !crash_out.status.success(),
            "crashing app must exit non-zero:\nstdout: {}",
            String::from_utf8_lossy(&crash_out.stdout)
        );
        let crash_json: Value =
            serde_json::from_slice(&crash_out.stdout).expect("parse crash smoke JSON");
        assert_eq!(crash_json["ok"], false);
        assert_eq!(crash_json["crashed"], true);
        let ips_str = crash_json["crash_report_path"]
            .as_str()
            .expect("expected crash_report_path (.ips) for fatalError");
        assert!(
            Path::new(ips_str).is_file(),
            ".ips path must exist: {ips_str}"
        );
        let frames = crash_json["symbolicated_frames"]
            .as_array()
            .expect("symbolicated_frames array");
        assert!(
            !frames.is_empty(),
            "expected non-empty inline symbolicated frames for fatalError crash: {crash_json}"
        );
    }
}
