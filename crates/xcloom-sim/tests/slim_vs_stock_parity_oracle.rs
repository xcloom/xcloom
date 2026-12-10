#![cfg(all(target_os = "macos", feature = "oracle-tests"))]
//! Real booted iOS Simulator T1 parity oracle comparing slim vs stock boot across 7 core iOS
//! capabilities, plus a non-vacuous negative check proving a daemon-backed probe fails when its
//! required daemon is disabled:
//! 1. Push / UserNotifications (`UNUserNotificationCenter` add + pending readback via
//!    `usernotificationsd`, plus `UIApplication.shared.registerForRemoteNotifications()`)
//! 2. StoreKit 2 (`Product.products(for:)` against live `storekitd` with a pre-staged local
//!    Octane `.storekit` configuration)
//! 3. Keychain (`Security`: `SecItemAdd` / `SecItemCopyMatching` / `SecItemDelete` via `securityd`)
//! 4. CoreLocation (`CLLocationManager` delegate receiving live coordinates injected via
//!    `xcrun simctl location <udid> set` from `locationd`)
//! 5. AVFoundation (`AVAudioSession.setCategory(.ambient)` + `setActive(true)` + live sample rate)
//! 6. WebKit (`WKWebView` spawning WebContent XPC and evaluating JavaScript)
//! 7. WidgetKit (`WidgetCenter.shared.getCurrentConfigurations` over XPC to `chronod`)
//!
//! Uses `SimLeaseGuard` on every pass (foreign-lease checks, `flock`, watchdog cleanup, and host
//! `sim-boot` queue integration when `sim-boot` is on `PATH`), asserts `Shutdown` state before,
//! between, and after every pass, and leaves zero simulators booted.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_sim::boot::{
    analyze_app_slim_requirements, classify_slim_vs_stock_rerun, default_sim_devices_root,
    default_sim_launchd_tmp_root, list_simulators, BootOptions, SlimPolicy, SLIM_SUSPECT_LABEL,
};
use xcloom_sim::lease::sim_lease_lock_dir;
use xcloom_sim::storekit::{
    find_storekit_app_group_dir_in, stage_storekit_configuration_at,
    stage_storekit_configuration_for_simulator,
};
use xcloom_sim::{
    host_simulator_arch, launch_instrumented_sim_app, SimInstrumentedLaunchSpec, SimLeaseGuard,
};

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct CapabilityProbeResult {
    ok: bool,
    detail: String,
}

const CAPABILITY_NAMES: &[&str] = &[
    "notifications",
    "storekit",
    "keychain",
    "corelocation",
    "avfoundation",
    "webkit",
    "widgetkit",
];

const STOREKIT_PRODUCT_ID: &str = "dev.xcloom.parity.pro";

const PARITY_STOREKIT_JSON: &str = r#"{
  "identifier" : "A4E8F1C2-1111-4000-8000-000000000001",
  "nonRenewingSubscriptions" : [],
  "products" : [
    {
      "displayPrice" : "4.99",
      "familyShareable" : false,
      "internalID" : "6400000001",
      "localizations" : [
        {
          "description" : "Unlock parity oracle pro tier",
          "displayName" : "Parity Pro",
          "locale" : "en_US"
        }
      ],
      "productID" : "dev.xcloom.parity.pro",
      "referenceName" : "Parity Pro",
      "type" : "NonConsumable"
    }
  ],
  "settings" : {
    "_failTransactionsEnabled" : false,
    "_locale" : "en_US",
    "_storefront" : "USA",
    "_storeKitErrors" : []
  },
  "subscriptionGroups" : [],
  "version" : {
    "major" : 3,
    "minor" : 0
  }
}
"#;

fn build_seven_capability_ios_sim_app(work_dir: &Path, bundle_id: &str) -> (PathBuf, PathBuf) {
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphonesimulator --show-sdk-path");
    assert!(
        sdk_out.status.success(),
        "failed to resolve iphonesimulator SDK: {}",
        String::from_utf8_lossy(&sdk_out.stderr)
    );
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = host_simulator_arch().expect("host simulator arch");
    let target = format!("{arch}-apple-ios17.0-simulator");

    let app_dir = work_dir.join("SlimParityOracle.app");
    fs::create_dir_all(&app_dir).expect("create .app bundle dir");

    let storekit_path = app_dir.join("Parity.storekit");
    fs::write(&storekit_path, PARITY_STOREKIT_JSON).expect("write Parity.storekit");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>SlimParityOracle</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>SlimParityOracle</string>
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
    <key>NSLocationWhenInUseUsageDescription</key>
    <string>Verify CoreLocation delivery in slim vs stock simulator parity oracle.</string>
    <key>NSSupportsLiveActivities</key>
    <true/>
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
                    <string>SlimParityOracleSceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_src = r#"import AVFoundation
import CoreLocation
import Darwin
import Foundation
import Security
import StoreKit
import UIKit
import UserNotifications
import WebKit
import WidgetKit

setvbuf(stdout, nil, _IONBF, 0)

struct ProbeResult: Encodable {
    let ok: Bool
    let detail: String
}

final class ProbeRunner: NSObject, CLLocationManagerDelegate {
    static let shared = ProbeRunner()
    private var started = false
    private var finished = false
    private let lock = NSLock()
    private var results: [String: ProbeResult] = [:]
    private let group = DispatchGroup()
    private var webView: WKWebView?
    private var locationManager: CLLocationManager?
    private var remotePushCallback: String = "pending"

    func recordRemotePush(_ detail: String) {
        lock.lock()
        remotePushCallback = detail
        lock.unlock()
    }

    func startOnce() {
        guard !started else { return }
        started = true
        DispatchQueue.main.async {
            self.runAllProbes()
        }
    }

    private func recordAsyncOnce(_ key: String, ok: Bool, detail: String) {
        lock.lock()
        let isNew = results[key] == nil
        if isNew {
            results[key] = ProbeResult(ok: ok, detail: detail)
        }
        lock.unlock()
        if isNew {
            group.leave()
        }
    }

    private func recordSync(_ key: String, ok: Bool, detail: String) {
        lock.lock()
        results[key] = ProbeResult(ok: ok, detail: detail)
        lock.unlock()
    }

    private func finish() {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        let snapshot = results
        lock.unlock()
        if let data = try? JSONEncoder().encode(snapshot),
           let json = String(data: data, encoding: .utf8) {
            let outUrl = FileManager.default.temporaryDirectory
                .appendingPathComponent("parity-results.json")
            try? data.write(to: outUrl, options: .atomic)
            print("CAPABILITY_PARITY_JSON=\(json)")
        } else {
            print("CAPABILITY_PARITY_JSON={}")
        }
        fflush(stdout)
        Darwin.exit(0)
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let loc = locations.last else { return }
        let lat = loc.coordinate.latitude
        let lon = loc.coordinate.longitude
        let latOk = abs(lat - 37.3346) < 0.05
        let lonOk = abs(lon - (-122.0090)) < 0.05
        manager.stopUpdatingLocation()
        recordAsyncOnce(
            "corelocation",
            ok: latOk && lonOk,
            detail: String(format: "lat=%.4f,lon=%.4f,auth=%d", lat, lon, manager.authorizationStatus.rawValue)
        )
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        manager.stopUpdatingLocation()
        recordAsyncOnce("corelocation", ok: false, detail: "loc_error=\(error.localizedDescription)")
    }

    private func runAllProbes() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 12.0) {
            for key in [
                "notifications",
                "storekit",
                "keychain",
                "corelocation",
                "avfoundation",
                "webkit",
                "widgetkit",
            ] {
                self.lock.lock()
                let missing = self.results[key] == nil
                self.lock.unlock()
                if missing {
                    self.recordAsyncOnce(key, ok: false, detail: "timeout_12s")
                }
            }
            self.finish()
        }

        // 1. Push / UserNotifications:
        //    - Calls `UIApplication.shared.registerForRemoteNotifications()` to exercise the push
        //      registration hook (note: in iOS Simulator without an Apple-signed `aps-environment`
        //      profile, `apsd` delivers `didFailToRegisterForRemoteNotificationsWithError`, which
        //      is expected Simulator behavior).
        //    - Requests non-interactive `.provisional` authorization from live `usernotificationsd`,
        //      schedules a notification request, reads it back via `getPendingNotificationRequests`,
        //      and removes it.
        UIApplication.shared.registerForRemoteNotifications()
        group.enter()
        let notifCenter = UNUserNotificationCenter.current()
        notifCenter.requestAuthorization(options: [.alert, .provisional]) { granted, authErr in
            if let authErr {
                self.recordAsyncOnce("notifications", ok: false, detail: "auth_error=\(authErr.localizedDescription)")
                return
            }
            guard granted else {
                self.recordAsyncOnce("notifications", ok: false, detail: "provisional_auth_denied")
                return
            }
            notifCenter.getNotificationSettings { settings in
                let reqId = "dev.xcloom.parity.notif"
                let content = UNMutableNotificationContent()
                content.title = "Parity"
                let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 3600, repeats: false)
                let req = UNNotificationRequest(identifier: reqId, content: content, trigger: trigger)
                func tryAdd(attempt: Int) {
                    notifCenter.add(req) { err in
                        if let err {
                            if attempt < 6 && err.localizedDescription.contains("not authorized") {
                                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                                    notifCenter.requestAuthorization(options: [.alert, .provisional]) { _, _ in
                                        tryAdd(attempt: attempt + 1)
                                    }
                                }
                                return
                            }
                            self.recordAsyncOnce("notifications", ok: false, detail: "add_error=\(err.localizedDescription)")
                            return
                        }
                        notifCenter.getPendingNotificationRequests { pending in
                            let persisted = pending.contains { $0.identifier == reqId }
                            notifCenter.removePendingNotificationRequests(withIdentifiers: [reqId])
                            self.lock.lock()
                            let apns = self.remotePushCallback
                            self.lock.unlock()
                            self.recordAsyncOnce(
                                "notifications",
                                ok: persisted,
                                detail: "persisted=\(persisted),auth=\(settings.authorizationStatus.rawValue),apns=\(apns)"
                            )
                        }
                    }
                }
                tryAdd(attempt: 0)
            }
        }

        // 2. StoreKit 2: live `Product.products(for:)` XPC query against `storekitd` backed by the
        //    pre-staged local Octane `Parity.storekit` configuration.
        group.enter()
        Task {
            do {
                let products = try await Product.products(for: ["dev.xcloom.parity.pro"])
                if let pro = products.first(where: { $0.id == "dev.xcloom.parity.pro" }) {
                    self.recordAsyncOnce(
                        "storekit",
                        ok: true,
                        detail: "product=\(pro.id),price=\(pro.displayPrice),canPay=\(AppStore.canMakePayments)"
                    )
                } else {
                    self.recordAsyncOnce(
                        "storekit",
                        ok: false,
                        detail: "missing_product_count=\(products.count),canPay=\(AppStore.canMakePayments)"
                    )
                }
            } catch {
                self.recordAsyncOnce("storekit", ok: false, detail: "sk_error=\(error.localizedDescription)")
            }
        }

        // 3. Keychain (`securityd` roundtrip)
        let service = "dev.xcloom.parity.keychain"
        let account = "probe"
        let payload = Data("parity-secret".utf8)
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(deleteQuery as CFDictionary)
        var addQuery = deleteQuery
        addQuery[kSecValueData as String] = payload
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        var copyQuery = deleteQuery
        copyQuery[kSecReturnData as String] = kCFBooleanTrue!
        copyQuery[kSecMatchLimit as String] = kSecMatchLimitOne
        var outItem: CFTypeRef?
        let copyStatus = SecItemCopyMatching(copyQuery as CFDictionary, &outItem)
        SecItemDelete(deleteQuery as CFDictionary)
        let roundtripOk = addStatus == errSecSuccess
            && copyStatus == errSecSuccess
            && (outItem as? Data) == payload
        recordSync("keychain", ok: roundtripOk, detail: "add=\(addStatus),copy=\(copyStatus)")

        // 4. CoreLocation: real `CLLocationManagerDelegate` delivery of coordinates injected via
        //    `xcrun simctl location <udid> set 37.3346,-122.0090`.
        group.enter()
        let locManager = CLLocationManager()
        locManager.delegate = self
        locManager.desiredAccuracy = kCLLocationAccuracyHundredMeters
        self.locationManager = locManager
        locManager.startUpdatingLocation()

        // 5. AVFoundation: real audio session configuration + activation + live sample rate check.
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.ambient)
            try session.setActive(true)
            let rate = session.sampleRate
            try? session.setActive(false)
            recordSync(
                "avfoundation",
                ok: rate > 0,
                detail: "category=\(session.category.rawValue),rate=\(Int(rate))"
            )
        } catch {
            recordSync("avfoundation", ok: false, detail: "audio_error=\(error.localizedDescription)")
        }

        // 6. WebKit: `WKWebView` spawning WebContent XPC and evaluating JS.
        group.enter()
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()
        let wv = WKWebView(frame: CGRect(x: 0, y: 0, width: 200, height: 100), configuration: cfg)
        self.webView = wv
        wv.evaluateJavaScript("6 * 7") { value, error in
            if let error {
                self.recordAsyncOnce("webkit", ok: false, detail: "js_error=\(error.localizedDescription)")
            } else if let num = value as? NSNumber, num.intValue == 42 {
                self.recordAsyncOnce("webkit", ok: true, detail: "js=42")
            } else {
                self.recordAsyncOnce("webkit", ok: false, detail: "unexpected=\(String(describing: value))")
            }
        }

        // 7. WidgetKit: live XPC query to `com.apple.chronod`.
        group.enter()
        WidgetCenter.shared.getCurrentConfigurations { res in
            switch res {
            case .success(let infos):
                WidgetCenter.shared.reloadAllTimelines()
                self.recordAsyncOnce("widgetkit", ok: true, detail: "configs=\(infos.count)")
            case .failure(let err):
                self.recordAsyncOnce("widgetkit", ok: false, detail: "widget_error=\(err.localizedDescription)")
            }
        }

        group.notify(queue: .main) {
            self.finish()
        }
    }
}

@objc(SlimParityOracleSceneDelegate)
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        if let windowScene = scene as? UIWindowScene {
            let win = UIWindow(windowScene: windowScene)
            win.rootViewController = UIViewController()
            win.makeKeyAndVisible()
            self.window = win
        }
        ProbeRunner.shared.startOnce()
    }
}

final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(
            name: "Default Configuration",
            sessionRole: connectingSceneSession.role
        )
        cfg.delegateClass = SceneDelegate.self
        return cfg
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        ProbeRunner.shared.recordRemotePush("token_bytes=\(deviceToken.count)")
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        ProbeRunner.shared.recordRemotePush("sim_no_entitlement")
    }
}

UIApplicationMain(
    CommandLine.argc,
    CommandLine.unsafeArgv,
    nil,
    NSStringFromClass(AppDelegate.self)
)
"#;
    let swift_path = work_dir.join("main.swift");
    fs::write(&swift_path, swift_src).expect("write main.swift");

    let entitlements_path = work_dir.join("SlimParityOracle.entitlements");
    let entitlements_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>application-identifier</key>
    <string>0000000000.{bundle_id}</string>
    <key>keychain-access-groups</key>
    <array>
        <string>0000000000.{bundle_id}</string>
    </array>
</dict>
</plist>
"#
    );
    fs::write(&entitlements_path, entitlements_plist).expect("write entitlements plist");

    let bin_path = app_dir.join("SlimParityOracle");
    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-target",
            &target,
            "-sdk",
            &sdk_path,
            "-framework",
            "UIKit",
            "-framework",
            "Foundation",
            "-framework",
            "UserNotifications",
            "-framework",
            "StoreKit",
            "-framework",
            "Security",
            "-framework",
            "CoreLocation",
            "-framework",
            "AVFoundation",
            "-framework",
            "WebKit",
            "-framework",
            "WidgetKit",
            "-Xlinker",
            "-sectcreate",
            "-Xlinker",
            "__TEXT",
            "-Xlinker",
            "__entitlements",
            "-Xlinker",
        ])
        .arg(&entitlements_path)
        .args(["-O", "-o"])
        .arg(&bin_path)
        .arg(&swift_path)
        .output()
        .expect("invoke xcrun --sdk iphonesimulator swiftc");
    assert!(
        compile.status.success(),
        "iphonesimulator swiftc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("ad-hoc codesign simulator app");
    assert!(
        sign.status.success(),
        "codesign failed on {}: {}",
        app_dir.display(),
        String::from_utf8_lossy(&sign.stderr)
    );

    (app_dir, storekit_path)
}

struct PassCleanupGuard {
    udid: String,
    bundle_id: String,
    staged_storekit_dir: Option<PathBuf>,
}

impl Drop for PassCleanupGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "location", &self.udid, "clear"])
            .output();
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
        if let Some(ref dir) = self.staged_storekit_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn assert_simulator_shutdown(udid: &str, phase: &str) {
    let devices = list_simulators(false).expect("list simulators");
    let dev = devices
        .into_iter()
        .find(|d| d.udid.eq_ignore_ascii_case(udid))
        .unwrap_or_else(|| panic!("simulator {udid} not found during {phase}"));
    assert!(
        dev.state.eq_ignore_ascii_case("Shutdown"),
        "expected simulator {udid} to be Shutdown at {phase} (got '{}')",
        dev.state
    );
}

fn query_disabled_daemons(udid: &str) -> String {
    let out = Command::new("/usr/bin/xcrun")
        .args([
            "simctl",
            "spawn",
            udid,
            "launchctl",
            "print-disabled",
            "system",
        ])
        .output()
        .expect("launchctl print-disabled system");
    assert!(
        out.status.success(),
        "launchctl print-disabled failed on {udid}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn daemon_is_disabled_in_output(print_disabled: &str, label: &str) -> bool {
    print_disabled.lines().any(|line| {
        let low = line.to_ascii_lowercase();
        low.contains(&format!("\"{}\"", label.to_ascii_lowercase()))
            && (low.contains("=> disabled") || low.contains("=> true"))
    })
}

enum PassMode {
    AppAwareSlim(xcloom_sim::AppSlimPlan),
    Stock,
    /// Negative/buggy slim mode that deliberately disables `store` and `widgets` daemons
    /// (`storekitd`, `usernotificationsd`, `chronod`) to prove our probes are non-vacuous.
    NegativeDisabledStoreAndWidgets,
}

fn build_pass_boot_options(work_dir: &Path, mode: &PassMode) -> BootOptions {
    let base = BootOptions::from_env(true, false).expect("BootOptions::from_env");
    let host_sim_boot = base.legacy_queue_bin.clone();

    match mode {
        PassMode::Stock => {
            let mut opts = BootOptions::from_env(false, false).expect("BootOptions::from_env");
            opts.reject_already_booted = true;
            opts.devices_root = Some(default_sim_devices_root());
            opts.launchd_tmp_root = Some(default_sim_launchd_tmp_root());
            opts
        }
        PassMode::AppAwareSlim(plan) => {
            let mut opts = BootOptions::from_env(true, false).expect("BootOptions::from_env");
            opts.reject_already_booted = true;
            opts.devices_root = Some(default_sim_devices_root());
            opts.launchd_tmp_root = Some(default_sim_launchd_tmp_root());
            if let Some(sim_boot) = host_sim_boot {
                // Stay in the shared Mac `sim-boot` queue while keeping every category the
                // 7-capability fixture needs (`store`, `widgets`, `web`, `apps`, `siri`,
                // `connectivity`, `telemetry`, `other`) and disabling unrelated background
                // categories (`search`, `icloud`, `pim`, `family`, `health`, `photos`,
                // `messaging`, `mdm`).
                let profile_path = work_dir.join("parity-app-aware-slim.json");
                fs::write(
                    &profile_path,
                    r#"{ "name": "xcloom-parity-slim", "except": ["store", "widgets", "web", "apps", "siri", "connectivity", "telemetry", "other"], "keep": [] }"#,
                )
                .expect("write parity slim profile");
                opts.boot_cmd = Some(vec![
                    sim_boot.to_string_lossy().into_owned(),
                    "--profile".to_string(),
                    profile_path.to_string_lossy().into_owned(),
                    "{udid}".to_string(),
                ]);
                opts.slim_plan = Some(plan.clone());
            } else {
                opts.slim_plan = Some(plan.clone());
            }
            opts
        }
        PassMode::NegativeDisabledStoreAndWidgets => {
            let mut opts = BootOptions::from_env(true, false).expect("BootOptions::from_env");
            opts.reject_already_booted = true;
            opts.devices_root = Some(default_sim_devices_root());
            opts.launchd_tmp_root = Some(default_sim_launchd_tmp_root());
            if let Some(sim_boot) = host_sim_boot {
                // Stay in the shared Mac `sim-boot` queue with an intentionally broken slim
                // profile that disables both `store` and `widgets` (`except: []`).
                let profile_path = work_dir.join("parity-negative-slim.json");
                fs::write(
                    &profile_path,
                    r#"{ "name": "xcloom-parity-negative", "except": [], "keep": [] }"#,
                )
                .expect("write negative slim profile");
                opts.boot_cmd = Some(vec![
                    sim_boot.to_string_lossy().into_owned(),
                    "--profile".to_string(),
                    profile_path.to_string_lossy().into_owned(),
                    "{udid}".to_string(),
                ]);
                opts.slim_plan = None;
            } else {
                let neg_policy = SlimPolicy {
                    disable_categories: vec!["store".to_string(), "widgets".to_string()],
                    ..SlimPolicy::default()
                };
                let mut neg_plan =
                    xcloom_sim::resolve_default_slim_plan(&neg_policy).expect("negative slim plan");
                neg_plan.requested = true;
                opts.slim_plan = Some(neg_plan);
            }
            opts
        }
    }
}

fn run_parity_pass(
    work_dir: &Path,
    udid: &str,
    app_bundle: &Path,
    storekit_path: &Path,
    bundle_id: &str,
    mode: PassMode,
    label: &str,
) -> (BTreeMap<String, CapabilityProbeResult>, String) {
    assert_simulator_shutdown(udid, &format!("before {label}"));

    let opts = build_pass_boot_options(work_dir, &mode);
    let lease_guard = SimLeaseGuard::acquire_with_options(Some(udid), &opts, &sim_lease_lock_dir())
        .unwrap_or_else(|e| panic!("SimLeaseGuard failed for {label} on {udid}: {e:#}"));
    let booted_udid = lease_guard.udid().to_string();

    let disabled_output = query_disabled_daemons(&booted_udid);

    let install_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &booted_udid])
        .arg(app_bundle)
        .output()
        .expect("xcrun simctl install");
    assert!(
        install_out.status.success(),
        "simctl install failed on {booted_udid} ({label}): {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // Stage StoreKit 2 local Octane configuration AFTER installing the app on EVERY pass (including
    // the negative pass, so any StoreKit failure there comes strictly from `storekitd` being
    // disabled rather than an unstaged `.storekit` file). On slim/stock passes, restart `storekitd`
    // so it sees both the installed bundle and `Configuration.storekit` cleanly; skip only the
    // `launchctl kickstart` in the negative pass where `storekitd` is intentionally disabled.
    let staged_dir = if !matches!(mode, PassMode::NegativeDisabledStoreAndWidgets) {
        let staged =
            stage_storekit_configuration_for_simulator(&booted_udid, bundle_id, storekit_path)
                .expect("stage StoreKit configuration");
        assert!(
            staged.is_some(),
            "expected StoreKit Octane configuration to stage on {booted_udid} for {label}"
        );
        let kickstart = Command::new("/usr/bin/xcrun")
            .args([
                "simctl",
                "spawn",
                &booted_udid,
                "launchctl",
                "kickstart",
                "-k",
                "system/com.apple.storekitd",
            ])
            .output()
            .expect("kickstart storekitd after staging Octane config");
        assert!(
            kickstart.status.success(),
            "failed to kickstart storekitd on {booted_udid} ({label}): {}",
            String::from_utf8_lossy(&kickstart.stderr)
        );
        find_storekit_app_group_dir_in(&default_sim_devices_root(), &booted_udid)
            .map(|g| g.join("Documents/Persistence/Octane").join(bundle_id))
    } else {
        let staged = stage_storekit_configuration_at(
            &default_sim_devices_root(),
            &booted_udid,
            bundle_id,
            storekit_path,
        )
        .expect("stage StoreKit configuration in negative pass");
        assert!(
            staged.is_some(),
            "expected StoreKit Octane configuration to stage on {booted_udid} for {label}"
        );
        find_storekit_app_group_dir_in(&default_sim_devices_root(), &booted_udid)
            .map(|g| g.join("Documents/Persistence/Octane").join(bundle_id))
    };

    let _cleanup = PassCleanupGuard {
        udid: booted_udid.clone(),
        bundle_id: bundle_id.to_string(),
        staged_storekit_dir: staged_dir,
    };

    // Grant CoreLocation TCC permission and inject real simulated coordinates so
    // `CLLocationManagerDelegate.didUpdateLocations` receives live `locationd` delivery.
    let priv_out = Command::new("/usr/bin/xcrun")
        .args([
            "simctl",
            "privacy",
            &booted_udid,
            "grant",
            "location",
            bundle_id,
        ])
        .output()
        .expect("xcrun simctl privacy grant location");
    assert!(
        priv_out.status.success(),
        "simctl privacy grant location failed on {booted_udid} ({label}): {}",
        String::from_utf8_lossy(&priv_out.stderr)
    );
    let loc_out = Command::new("/usr/bin/xcrun")
        .args([
            "simctl",
            "location",
            &booted_udid,
            "set",
            "37.3346,-122.0090",
        ])
        .output()
        .expect("xcrun simctl location set");
    assert!(
        loc_out.status.success(),
        "simctl location set failed on {booted_udid} ({label}): {}",
        String::from_utf8_lossy(&loc_out.stderr)
    );

    let launch = launch_instrumented_sim_app(
        &booted_udid,
        bundle_id,
        &SimInstrumentedLaunchSpec::default(),
        &[],
        Duration::from_secs(45),
    )
    .expect("launch 7-capability parity app");
    assert!(
        !launch.timed_out,
        "parity app timed out ({label}); stdout={:?} stderr={:?}",
        launch.stdout, launch.stderr
    );
    assert_eq!(
        launch.exit_code,
        Some(0),
        "parity app exited non-zero ({label}); stdout={:?} stderr={:?}",
        launch.stdout,
        launch.stderr
    );

    let json_payload = launch
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("CAPABILITY_PARITY_JSON="))
        .map(str::to_string)
        .or_else(|| {
            let container = Command::new("/usr/bin/xcrun")
                .args([
                    "simctl",
                    "get_app_container",
                    &booted_udid,
                    bundle_id,
                    "data",
                ])
                .output()
                .ok()?;
            if !container.status.success() {
                return None;
            }
            let data_dir = PathBuf::from(String::from_utf8_lossy(&container.stdout).trim());
            fs::read_to_string(data_dir.join("tmp/parity-results.json")).ok()
        })
        .unwrap_or_else(|| {
            panic!(
                "missing CAPABILITY_PARITY_JSON output ({label}); stdout={:?} stderr={:?}",
                launch.stdout, launch.stderr
            )
        });
    let parsed = serde_json::from_str::<BTreeMap<String, CapabilityProbeResult>>(&json_payload)
        .unwrap_or_else(|e| panic!("invalid parity JSON '{json_payload}': {e}"));

    drop(_cleanup);
    lease_guard
        .release()
        .unwrap_or_else(|e| panic!("SimLeaseGuard::release failed after {label}: {e:#}"));
    assert_simulator_shutdown(udid, &format!("after {label}"));

    (parsed, disabled_output)
}

#[test]
fn slim_vs_stock_seven_capability_parity_oracle() {
    let udid = std::env::var("XCLOOM_SIM_UDID").unwrap_or_default();
    assert!(
        !udid.trim().is_empty(),
        "slim_vs_stock_parity_oracle boots a simulator: set XCLOOM_SIM_UDID to a Shutdown iPhone simulator created for it"
    );
    let udid = udid.trim();

    let work = tempfile::tempdir().expect("tempdir for parity oracle");
    let bundle_id = "dev.xcloom.sim.parity.oracle";
    let (app_bundle, storekit_path) = build_seven_capability_ios_sim_app(work.path(), bundle_id);

    // 1. Verify app-aware static analyzer keeps the capabilities the 7-capability fixture links
    //    while still slimming unrelated background categories.
    let mut plan =
        analyze_app_slim_requirements(&app_bundle, &SlimPolicy::default()).expect("analyze app");
    plan.requested = true;
    for required_cat in ["store", "widgets", "maps_bg", "web"] {
        assert!(
            plan.kept_categories.iter().any(|k| k.id == required_cat),
            "expected app analyzer to keep '{required_cat}', got {:?}",
            plan.kept_categories
        );
    }
    assert!(
        !plan.disabled_daemons.is_empty(),
        "slim plan should still disable unrelated background daemons"
    );

    // 2. Pass 1: App-aware slim boot via SimLeaseGuard (unrelated daemons disabled, required on).
    let (slim_results, slim_disabled) = run_parity_pass(
        work.path(),
        udid,
        &app_bundle,
        &storekit_path,
        bundle_id,
        PassMode::AppAwareSlim(plan),
        "pass1-slim",
    );
    assert!(
        daemon_is_disabled_in_output(&slim_disabled, "com.apple.searchd")
            || daemon_is_disabled_in_output(&slim_disabled, "com.apple.cloudd"),
        "pass1-slim must actually disable unrelated Apple daemons: {slim_disabled}"
    );
    assert!(
        !daemon_is_disabled_in_output(&slim_disabled, "com.apple.storekitd")
            && !daemon_is_disabled_in_output(&slim_disabled, "com.apple.chronod"),
        "pass1-slim must keep storekitd and chronod enabled"
    );

    // 3. Pass 2: Verified --stock boot via SimLeaseGuard (zero disabled Apple daemons).
    let (stock_results, stock_disabled) = run_parity_pass(
        work.path(),
        udid,
        &app_bundle,
        &storekit_path,
        bundle_id,
        PassMode::Stock,
        "pass2-stock",
    );
    assert!(
        !daemon_is_disabled_in_output(&stock_disabled, "com.apple.searchd")
            && !daemon_is_disabled_in_output(&stock_disabled, "com.apple.storekitd")
            && !daemon_is_disabled_in_output(&stock_disabled, "com.apple.chronod"),
        "pass2-stock must have required and unrelated daemons enabled"
    );

    // 4. Assert 7/7 parity between app-aware slim and stock, with real StoreKit product and live
    //    CoreLocation coordinate delivery.
    let mut slim_failures = Vec::new();
    let mut stock_passes = Vec::new();
    let mut stock_failures = Vec::new();
    for &cap in CAPABILITY_NAMES {
        let slim_res = slim_results
            .get(cap)
            .unwrap_or_else(|| panic!("missing '{cap}' in slim results: {slim_results:?}"));
        let stock_res = stock_results
            .get(cap)
            .unwrap_or_else(|| panic!("missing '{cap}' in stock results: {stock_results:?}"));
        if !slim_res.ok {
            slim_failures.push(format!("ParitySuite/{cap}"));
        }
        if stock_res.ok {
            stock_passes.push(format!("ParitySuite/{cap}"));
        } else {
            stock_failures.push(format!("ParitySuite/{cap}"));
        }
    }
    if !slim_failures.is_empty() {
        let triage = classify_slim_vs_stock_rerun(
            &slim_failures,
            &stock_passes,
            &stock_failures,
            stock_failures.is_empty(),
        );
        panic!(
            "slim vs stock 7-capability parity mismatch ({SLIM_SUSPECT_LABEL}={:?}): slim={slim_results:?} stock={stock_results:?}",
            triage.slim_suspect_tests
        );
    }
    assert!(
        stock_failures.is_empty(),
        "stock pass had failures: {stock_results:?}"
    );
    assert!(
        slim_results["storekit"].detail.contains(STOREKIT_PRODUCT_ID)
            && stock_results["storekit"]
                .detail
                .contains(STOREKIT_PRODUCT_ID),
        "StoreKit probe must return real Octane product {STOREKIT_PRODUCT_ID}: slim={:?} stock={:?}",
        slim_results["storekit"],
        stock_results["storekit"]
    );
    assert!(
        slim_results["corelocation"].detail.contains("lat=37.33")
            && stock_results["corelocation"].detail.contains("lat=37.33"),
        "CoreLocation probe must receive live injected coordinates: slim={:?} stock={:?}",
        slim_results["corelocation"],
        stock_results["corelocation"]
    );

    // 5. Pass 3 (non-vacuous negative check): disable `store` and `widgets` daemons and prove
    //    at least one daemon-backed probe actually fails (`ok == false`) and is classified as
    //    `slim_suspect` against the passing stock baseline.
    let (neg_results, neg_disabled) = run_parity_pass(
        work.path(),
        udid,
        &app_bundle,
        &storekit_path,
        bundle_id,
        PassMode::NegativeDisabledStoreAndWidgets,
        "pass3-negative-disabled-daemons",
    );
    assert!(
        daemon_is_disabled_in_output(&neg_disabled, "com.apple.storekitd")
            || daemon_is_disabled_in_output(&neg_disabled, "com.apple.chronod")
            || daemon_is_disabled_in_output(&neg_disabled, "com.apple.usernotificationsd"),
        "negative pass must actually disable store/widgets daemons: {neg_disabled}"
    );
    let neg_failures: Vec<String> = ["notifications", "storekit", "widgetkit"]
        .iter()
        .filter(|&&cap| neg_results.get(cap).is_some_and(|r| !r.ok))
        .map(|cap| format!("ParitySuite/{cap}"))
        .collect();
    assert!(
        !neg_failures.is_empty(),
        "non-vacuous check failed: disabling store+widgets daemons caused zero failures in daemon-backed probes: {neg_results:?}"
    );
    let neg_triage = classify_slim_vs_stock_rerun(
        &neg_failures,
        &stock_passes,
        &stock_failures,
        stock_failures.is_empty(),
    );
    assert!(
        !neg_triage.slim_suspect_tests.is_empty(),
        "expected {SLIM_SUSPECT_LABEL} triage on negative disabled-daemon failures: neg_failures={neg_failures:?} triage={neg_triage:?}"
    );
}
