#![cfg(target_os = "macos")]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use xcloom_pack::preflight::enforce_appstore_252_hard_gate;
use xcloom_sim::{
    host_simulator_arch, list_sim_devices, parse_otool_build_version,
    pick_shutdown_iphone_simulator, verify_otool_ios_simulator_platform, MachOBuildPlatform,
    SimBootGuard, SimPlatformFamily,
};

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

fn make_minimal_clean_app(root: &Path, name: &str) -> PathBuf {
    let app_dir = root.join(format!("{name}.app"));
    fs::create_dir_all(app_dir.join("Frameworks")).expect("create .app/Frameworks");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>{name}</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.repro.gate.{name}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>{name}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    // Compile a tiny clean Mach-O executable for the bundle so preflight sees a real binary.
    let c_src = root.join(format!("{name}_main.c"));
    fs::write(&c_src, "int main(void) { return 0; }\n").expect("write clean main.c");
    let exe = app_dir.join(name);
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphonesimulator --show-sdk-path");
    assert!(sdk_out.status.success());
    let sdk = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = host_simulator_arch().expect("host arch");
    let target = format!("{arch}-apple-ios17.0-simulator");
    let cc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-target",
            &target,
            "-isysroot",
            &sdk,
            "-o",
        ])
        .arg(&exe)
        .arg(&c_src)
        .output()
        .expect("compile clean app binary");
    assert!(
        cc.status.success(),
        "failed to compile test app binary: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    app_dir
}

fn create_test_capsule_and_key(td: &Path) -> (PathBuf, PathBuf) {
    let key_path = td.join("repro.key");
    let keygen = Command::new(xcloom_bin())
        .args(["repro", "keygen", "--out"])
        .arg(&key_path)
        .arg("--json")
        .output()
        .expect("run xcloom repro keygen");
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    let capture_dir = td.join("capture");
    fs::create_dir_all(&capture_dir).expect("create capture dir");
    fs::write(
        capture_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1700000000000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .expect("write virtual_clock.json");
    fs::write(
        capture_dir.join("user_defaults.json"),
        r#"{"reproCheck":"ok"}"#,
    )
    .expect("write user_defaults.json");

    let capsule_path = td.join("state.xclr");
    let pack = Command::new(xcloom_bin())
        .args(["repro", "pack", "--input-dir"])
        .arg(&capture_dir)
        .arg("--out")
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .arg("--json")
        .output()
        .expect("run xcloom repro pack");
    assert!(
        pack.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );

    (capsule_path, key_path)
}

#[test]
fn build_shim_ios_simulator_verifies_platform_7_and_triggers_252_even_when_renamed() {
    let td = TempDir::new().expect("tempdir");
    let sim_dylib = td.path().join("libXCLoomReproShim.dylib");

    // 1. Build iphonesimulator shim via CLI and verify JSON + otool -l platform 7.
    let build = Command::new(xcloom_bin())
        .args([
            "repro",
            "build-shim",
            "--platform",
            "ios-simulator",
            "--out",
        ])
        .arg(&sim_dylib)
        .arg("--json")
        .output()
        .expect("run xcloom repro build-shim --platform ios-simulator");
    assert!(
        build.status.success(),
        "build-shim ios-simulator failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let report: Value = serde_json::from_slice(&build.stdout).expect("valid build-shim JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["platform"], "ios-simulator");
    assert_eq!(report["macho_platform"], "ios_simulator");
    assert_eq!(report["macho_platform_id"], 7);
    assert_eq!(report["adhoc_signed"], true);

    let otool = Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(&sim_dylib)
        .output()
        .expect("otool -l");
    assert!(otool.status.success());
    let ver = verify_otool_ios_simulator_platform(&String::from_utf8_lossy(&otool.stdout))
        .expect("otool must report LC_BUILD_VERSION platform 7 / IOSSIMULATOR");
    assert_eq!(ver.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(ver.platform.platform_id(), Some(7));

    // 2. Clean test .app passes App Store 2.5.2 hard gate.
    let clean_app = make_minimal_clean_app(td.path(), "CleanBaseline");
    enforce_appstore_252_hard_gate(&clean_app)
        .expect("clean app bundle without repro shim must pass 2.5.2 hard gate");

    // 3. Placing original libXCLoomReproShim.dylib into .app/Frameworks/ fails BOTH
    //    `enforce_appstore_252_hard_gate` AND `xcloom preflight --method app-store` with XCLOOM-252-*.
    let orig_app = make_minimal_clean_app(td.path(), "OriginalName");
    fs::copy(
        &sim_dylib,
        orig_app.join("Frameworks/libXCLoomReproShim.dylib"),
    )
    .expect("copy original repro shim into Frameworks/");

    let gate_orig_err = enforce_appstore_252_hard_gate(&orig_app)
        .expect_err("app containing libXCLoomReproShim.dylib must fail 2.5.2 hard gate")
        .to_string();
    assert!(
        gate_orig_err.contains("XCLOOM-252-"),
        "expected XCLOOM-252-* in hard gate error, got: {gate_orig_err}"
    );

    let preflight_orig = Command::new(xcloom_bin())
        .args(["preflight"])
        .arg(&orig_app)
        .args(["--method", "app-store", "--json"])
        .output()
        .expect("run xcloom preflight on OriginalName.app");
    assert!(
        !preflight_orig.status.success(),
        "xcloom preflight --method app-store must exit non-zero for libXCLoomReproShim.dylib"
    );
    let preflight_orig_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&preflight_orig.stdout),
        String::from_utf8_lossy(&preflight_orig.stderr)
    );
    assert!(
        preflight_orig_combined.contains("XCLOOM-252-"),
        "expected XCLOOM-252-* in preflight output, got:\n{preflight_orig_combined}"
    );

    // 4. Renaming the exact same dylib to `libInnocentHelper.dylib` inside .app/Frameworks/
    //    MUST STILL fail BOTH `enforce_appstore_252_hard_gate` AND `xcloom preflight --method app-store`!
    let renamed_app = make_minimal_clean_app(td.path(), "RenamedShim");
    fs::copy(
        &sim_dylib,
        renamed_app.join("Frameworks/libInnocentHelper.dylib"),
    )
    .expect("copy renamed repro shim into Frameworks/");

    let gate_renamed_err = enforce_appstore_252_hard_gate(&renamed_app)
        .expect_err("app containing renamed libInnocentHelper.dylib must fail 2.5.2 hard gate")
        .to_string();
    assert!(
        gate_renamed_err.contains("XCLOOM-252-"),
        "expected XCLOOM-252-* for renamed shim in hard gate error, got: {gate_renamed_err}"
    );

    let preflight_renamed = Command::new(xcloom_bin())
        .args(["preflight"])
        .arg(&renamed_app)
        .args(["--method", "app-store", "--json"])
        .output()
        .expect("run xcloom preflight on RenamedShim.app");
    assert!(
        !preflight_renamed.status.success(),
        "xcloom preflight --method app-store must exit non-zero for renamed libInnocentHelper.dylib"
    );
    let preflight_renamed_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&preflight_renamed.stdout),
        String::from_utf8_lossy(&preflight_renamed.stderr)
    );
    assert!(
        preflight_renamed_combined.contains("XCLOOM-252-"),
        "expected XCLOOM-252-* for renamed shim in preflight output, got:\n{preflight_renamed_combined}"
    );

    // 5. `--platform macos` builds platform 1, while `ios-device` & unknown fail closed.
    let macos_dylib = td.path().join("libXCLoomReproShimMac.dylib");
    let build_mac = Command::new(xcloom_bin())
        .args(["repro", "build-shim", "--platform", "macos", "--out"])
        .arg(&macos_dylib)
        .arg("--json")
        .output()
        .expect("run xcloom repro build-shim --platform macos");
    assert!(
        build_mac.status.success(),
        "build-shim macos failed: {}",
        String::from_utf8_lossy(&build_mac.stderr)
    );
    let otool_mac = Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(&macos_dylib)
        .output()
        .expect("otool -l macos shim");
    let mac_ver =
        parse_otool_build_version(&String::from_utf8_lossy(&otool_mac.stdout)).expect("parse mac");
    assert_eq!(mac_ver.platform, MachOBuildPlatform::MacOs);
    assert_eq!(mac_ver.platform.platform_id(), Some(1));

    let bad_device = Command::new(xcloom_bin())
        .args(["repro", "build-shim", "--platform", "ios-device", "--out"])
        .arg(td.path().join("bad.dylib"))
        .output()
        .expect("run build-shim ios-device");
    assert!(
        !bad_device.status.success(),
        "build-shim --platform ios-device must fail closed"
    );

    let bad_unknown = Command::new(xcloom_bin())
        .args([
            "repro",
            "build-shim",
            "--platform",
            "visionos-unknown",
            "--out",
        ])
        .arg(td.path().join("bad2.dylib"))
        .output()
        .expect("run build-shim unknown");
    assert!(
        !bad_unknown.status.success(),
        "build-shim --platform unknown must fail closed"
    );
}

#[test]
fn replay_sim_fails_closed_on_non_booted_sim_bad_key_macos_shim_wrong_arch_and_unsigned() {
    let td = TempDir::new().expect("tempdir");
    let (capsule_path, key_path) = create_test_capsule_and_key(td.path());

    // Pick an existing Shutdown simulator without ever booting it.
    let shutdown_sim =
        pick_shutdown_iphone_simulator().expect("need at least one Shutdown iPhone simulator");

    // 1. Reject `--udid booted` (shared-machine safety).
    let booted_alias = Command::new(xcloom_bin())
        .args(["repro", "replay-sim", "--capsule"])
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .args(["--udid", "booted", "--bundle-id", "dev.xcloom.nonexistent"])
        .output()
        .expect("replay-sim --udid booted");
    assert!(
        !booted_alias.status.success(),
        "replay-sim must reject --udid booted"
    );
    assert!(
        String::from_utf8_lossy(&booted_alias.stderr).contains("booted"),
        "expected explicit booted-rejection error, got: {}",
        String::from_utf8_lossy(&booted_alias.stderr)
    );

    // 2. Reject non-booted (Shutdown) simulator UDID.
    let not_booted = Command::new(xcloom_bin())
        .args(["repro", "replay-sim", "--capsule"])
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .args([
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
        ])
        .output()
        .expect("replay-sim on shutdown sim");
    assert!(
        !not_booted.status.success(),
        "replay-sim must fail closed on Shutdown simulator"
    );
    let nb_err = String::from_utf8_lossy(&not_booted.stderr);
    assert!(
        nb_err.contains("Booted") || nb_err.contains("Shutdown"),
        "expected Booted/Shutdown error, got: {nb_err}"
    );

    // 3. Reject wrong encryption key (AES-256-GCM authentication failure).
    let wrong_key = td.path().join("wrong.key");
    let kg = Command::new(xcloom_bin())
        .args(["repro", "keygen", "--out"])
        .arg(&wrong_key)
        .output()
        .expect("keygen wrong key");
    assert!(kg.status.success());

    let bad_key_res = Command::new(xcloom_bin())
        .args(["repro", "replay-sim", "--capsule"])
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&wrong_key)
        .args([
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
        ])
        .output()
        .expect("replay-sim with wrong key");
    assert!(
        !bad_key_res.status.success(),
        "replay-sim must fail closed on wrong decryption key"
    );

    // 4. Reject macOS platform 1 shim dylib.
    let macos_shim = td.path().join("libMacShim.dylib");
    let build_mac = Command::new(xcloom_bin())
        .args(["repro", "build-shim", "--platform", "macos", "--out"])
        .arg(&macos_shim)
        .output()
        .expect("build macos shim");
    assert!(build_mac.status.success());

    let bad_platform_res = Command::new(xcloom_bin())
        .args(["repro", "replay-sim", "--capsule"])
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .args([
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--shim-dylib",
        ])
        .arg(&macos_shim)
        .output()
        .expect("replay-sim with macos shim");
    assert!(
        !bad_platform_res.status.success(),
        "replay-sim must reject macOS platform 1 shim"
    );
    let plat_err = String::from_utf8_lossy(&bad_platform_res.stderr);
    assert!(
        plat_err.contains("IOSSIMULATOR") || plat_err.contains("platform 7"),
        "expected IOSSIMULATOR platform 7 rejection error, got: {plat_err}"
    );

    // 5. Reject unsigned / signature-removed iphonesimulator shim dylib.
    let sim_shim = td.path().join("libUnsignedSimShim.dylib");
    let build_sim = Command::new(xcloom_bin())
        .args([
            "repro",
            "build-shim",
            "--platform",
            "ios-simulator",
            "--out",
        ])
        .arg(&sim_shim)
        .output()
        .expect("build ios-simulator shim");
    assert!(build_sim.status.success());

    let strip_sig = Command::new("/usr/bin/codesign")
        .arg("--remove-signature")
        .arg(&sim_shim)
        .output()
        .expect("codesign --remove-signature");
    assert!(
        strip_sig.status.success(),
        "codesign --remove-signature failed: {}",
        String::from_utf8_lossy(&strip_sig.stderr)
    );

    let unsigned_res = Command::new(xcloom_bin())
        .args(["repro", "replay-sim", "--capsule"])
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .args([
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--shim-dylib",
        ])
        .arg(&sim_shim)
        .output()
        .expect("replay-sim with unsigned shim");
    assert!(
        !unsigned_res.status.success(),
        "replay-sim must reject unsigned shim dylib"
    );
    assert!(
        String::from_utf8_lossy(&unsigned_res.stderr).contains("codesign"),
        "expected codesign rejection error, got: {}",
        String::from_utf8_lossy(&unsigned_res.stderr)
    );

    // 6. Reject wrong-arch iphonesimulator shim (e.g. x86_64 on Apple Silicon arm64).
    let wrong_arch = if host_simulator_arch().unwrap() == "arm64" {
        "x86_64"
    } else {
        "arm64"
    };
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("resolve sdk");
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let wrong_arch_c = td.path().join("wrong_arch.c");
    fs::write(&wrong_arch_c, "int xcloom_dummy_sym(void) { return 1; }\n").unwrap();
    let wrong_arch_dylib = td.path().join("libWrongArchShim.dylib");
    let cc_wrong = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-target",
            &format!("{wrong_arch}-apple-ios17.0-simulator"),
            "-isysroot",
            &sdk_path,
            "-o",
        ])
        .arg(&wrong_arch_dylib)
        .arg(&wrong_arch_c)
        .output()
        .expect("compile wrong-arch dylib");
    assert!(
        cc_wrong.status.success(),
        "failed to compile wrong-arch fixture: {}",
        String::from_utf8_lossy(&cc_wrong.stderr)
    );
    let sign_wrong = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&wrong_arch_dylib)
        .output()
        .expect("sign wrong-arch fixture");
    assert!(sign_wrong.status.success());

    let wrong_arch_res = Command::new(xcloom_bin())
        .args(["repro", "replay-sim", "--capsule"])
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .args([
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--shim-dylib",
        ])
        .arg(&wrong_arch_dylib)
        .output()
        .expect("replay-sim with wrong-arch shim");
    assert!(
        !wrong_arch_res.status.success(),
        "replay-sim must reject wrong-arch shim dylib"
    );
    let arch_err = String::from_utf8_lossy(&wrong_arch_res.stderr);
    assert!(
        arch_err.contains("arch"),
        "expected arch mismatch error, got: {arch_err}"
    );
}

struct AppUninstallGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for AppUninstallGuard {
    fn drop(&mut self) {
        let _term = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output();
        let _uninst = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
    }
}

fn build_positive_control_sim_app(work_dir: &Path, bundle_id: &str) -> PathBuf {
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

    let app_dir = work_dir.join("ReproPositiveControl.app");
    fs::create_dir_all(&app_dir).expect("create positive-control .app dir");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>ReproPositiveControl</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>ReproPositiveControl</string>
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
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsLocalNetworking</key>
        <true/>
    </dict>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write positive-control Info.plist");

    let swift_src = r#"import Darwin
import Foundation
import SQLite3

func httpGetSync(_ urlString: String) -> (Int, String, String) {
    guard let url = URL(string: urlString) else {
        return (-1, "", "invalid_url")
    }
    let config = URLSessionConfiguration.ephemeral
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.timeoutIntervalForRequest = 10
    config.timeoutIntervalForResource = 10
    let session = URLSession(configuration: config)
    defer { session.invalidateAndCancel() }

    let sem = DispatchSemaphore(value: 0)
    var outStatus = -1
    var outBody = ""
    var outErr = ""

    let task = session.dataTask(with: url) { data, response, error in
        defer { sem.signal() }
        if let err = error {
            outErr = err.localizedDescription
            return
        }
        if let http = response as? HTTPURLResponse {
            outStatus = http.statusCode
        }
        if let data = data {
            outBody = String(data: data, encoding: .utf8) ?? ""
        }
    }
    task.resume()
    _ = sem.wait(timeout: .now() + 12)
    return (outStatus, outBody, outErr)
}

// Optional mode: `--seed-baseline` writes baseline UserDefaults through cfprefsd to prime
// the simulator's in-memory preference cache BEFORE `replay-sim` runs (including a
// fractional-second Date 1234567890.5 to guard against XML plist truncation).
let docsUrl = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
if CommandLine.arguments.contains("--seed-baseline") {
    UserDefaults.standard.set("CONTAINER-BASELINE-q1", forKey: "selectedTruck")
    UserDefaults.standard.set(99, forKey: "reproOrderBatch")
    UserDefaults.standard.set(false, forKey: "stayAliveForSignal")
    UserDefaults.standard.set(Date(timeIntervalSince1970: 1234567890.5), forKey: "baselineDate")
    UserDefaults.standard.synchronize()
}

// 1. UserDefaults readback from hydrated Library/Preferences/<bundle_id>.plist
let selectedTruck = UserDefaults.standard.string(forKey: "selectedTruck") ?? ""
let reproOrderBatch = UserDefaults.standard.integer(forKey: "reproOrderBatch")
let stayAliveForSignal = UserDefaults.standard.bool(forKey: "stayAliveForSignal")
let baselineDateEpoch = (UserDefaults.standard.object(forKey: "baselineDate") as? Date)?.timeIntervalSince1970 ?? -1.0

if stayAliveForSignal {
    let readyUrl = docsUrl.appendingPathComponent("posctl_signal_ready.txt")
    try? "READY\n".data(using: .utf8)?.write(to: readyUrl, options: [.atomic])
    // Park on RunLoop so the caller can deliver SIGTERM to xcloom while the app is live.
    CFRunLoopRun()
    Darwin.exit(0)
}

// 2. SQLite readback from hydrated Documents/orders.sqlite
let dbPath = docsUrl.appendingPathComponent("orders.sqlite").path
var sqliteTruckName = ""
var sqliteItemCount: Int64 = -1
var sqliteAuthToken = ""
var sqliteErr = ""
var db: OpaquePointer?
if sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let handle = db {
    defer { sqlite3_close(handle) }
    var stmt: OpaquePointer?
    if sqlite3_prepare_v2(handle, "SELECT truck_name, item_count, auth_token FROM truck_orders WHERE id = 1", -1, &stmt, nil) == SQLITE_OK {
        if sqlite3_step(stmt) == SQLITE_ROW {
            if let c0 = sqlite3_column_text(stmt, 0) {
                sqliteTruckName = String(cString: c0)
            }
            sqliteItemCount = sqlite3_column_int64(stmt, 1)
            if let c2 = sqlite3_column_text(stmt, 2) {
                sqliteAuthToken = String(cString: c2)
            }
        }
        sqlite3_finalize(stmt)
    } else {
        sqliteErr = "prepare_failed"
    }
} else {
    sqliteErr = "open_failed"
}

// 3. Virtual clock observed from INSIDE Swift app code (Date() + gettimeofday).
let dateEpochMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
var tv = timeval()
_ = gettimeofday(&tv, nil)
let gtodEpochMs = Int64(tv.tv_sec) * 1000 + Int64(tv.tv_usec / 1000)

// 4. Real URLSession HTTP requests to live ReplayServer using live (unredacted) query secret!
let baseUrl = ProcessInfo.processInfo.environment["XCLOOM_REPRO_MOCK_URL"] ?? ""
let hitRes = httpGetSync("\(baseUrl)/api/greeting?api_key=live_secret_token&page=1")
let missRes = httpGetSync("\(baseUrl)/api/greeting?api_key=live_secret_token&page=99")

let result: [String: Any] = [
    "pid": Int(getpid()),
    "selectedTruck": selectedTruck,
    "reproOrderBatch": reproOrderBatch,
    "baselineDateEpoch": baselineDateEpoch,
    "sqlite_truck_name": sqliteTruckName,
    "sqlite_item_count": sqliteItemCount,
    "sqlite_auth_token": sqliteAuthToken,
    "sqlite_err": sqliteErr,
    "date_epoch_ms": dateEpochMs,
    "gettimeofday_epoch_ms": gtodEpochMs,
    "http_base_url": baseUrl,
    "http_status": hitRes.0,
    "http_body": hitRes.1,
    "http_err": hitRes.2,
    "miss_status": missRes.0,
    "miss_body": missRes.1,
    "miss_err": missRes.2,
]

let outUrl = docsUrl.appendingPathComponent("posctl_observed.json")
if let data = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]) {
    try? data.write(to: outUrl, options: [.atomic])
}
Darwin.exit(0)
"#;

    let swift_path = work_dir.join("posctl_main.swift");
    fs::write(&swift_path, swift_src).expect("write posctl_main.swift");

    let bin_path = app_dir.join("ReproPositiveControl");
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
            "Foundation",
            "-framework",
            "CoreFoundation",
            "-lsqlite3",
            "-O",
            "-o",
        ])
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
        .expect("ad-hoc codesign positive-control app");
    assert!(
        sign.status.success(),
        "codesign failed on {}: {}",
        app_dir.display(),
        String::from_utf8_lossy(&sign.stderr)
    );

    app_dir
}

fn boot_any_shutdown_iphone_simulator() -> SimBootGuard {
    let devices = list_sim_devices(false).expect("list simulators");
    let pinned_env = std::env::var("XCLOOM_SIM_UDID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("XCLOOM_ORACLE_SIM_UDID")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    if let Some(pinned) = pinned_env {
        let pinned = pinned.trim();
        let dev = devices
            .iter()
            .find(|d| d.udid.eq_ignore_ascii_case(pinned))
            .unwrap_or_else(|| {
                panic!("XCLOOM_SIM_UDID / XCLOOM_ORACLE_SIM_UDID='{pinned}' not found among available simulators")
            });
        assert!(
            dev.state.eq_ignore_ascii_case("Shutdown"),
            "pinned simulator '{}' ({}) is '{}' (expected Shutdown); refusing to adopt or shut down an already-booted simulator",
            dev.name,
            dev.udid,
            dev.state
        );
        return SimBootGuard::boot_shutdown(&dev.udid).unwrap_or_else(|err| {
            panic!(
                "SimBootGuard failed for pinned simulator {} ({}): {err:#}",
                dev.udid, dev.name
            )
        });
    }

    let mut candidates: Vec<_> = devices
        .into_iter()
        .filter(|d| {
            d.is_available
                && d.platform_family == SimPlatformFamily::Ios
                && d.state.eq_ignore_ascii_case("Shutdown")
                && !d.is_iphone_duo()
                && xcloom_sim::runtime_launch::is_native_stock_iphone_name(&d.name)
                && !d.udid.to_ascii_uppercase().starts_with("0F6676FA")
        })
        .collect();
    candidates.sort_by_key(|d| d.name.clone());

    let mut last_err = String::new();
    for dev in candidates {
        match SimBootGuard::boot_shutdown(&dev.udid) {
            Ok(guard) => return guard,
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.to_ascii_lowercase().contains("already booted")
                    || msg.contains("expected Shutdown")
                {
                    last_err = msg;
                    continue;
                }
                panic!("SimBootGuard failed for {} ({}): {msg}", dev.name, dev.udid);
            }
        }
    }
    panic!("no available Shutdown native Xcode iPhone simulator could be booted cleanly (last_err={last_err})");
}

fn wait_until_path_exists(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let gate = Mutex::new(false);
    let cvar = Condvar::new();
    loop {
        if path.is_file() {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        let guard = gate.lock().expect("wait gate");
        let _w = cvar.wait_timeout(guard, step).expect("wait cvar");
    }
}

fn collect_sha256_recursive(root: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .collect();
    paths.sort();
    for p in paths {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if meta.file_type().is_dir() {
            collect_sha256_recursive(root, &p, out);
        } else if meta.file_type().is_file() {
            let bytes = fs::read(&p).unwrap_or_default();
            let digest = hex::encode(Sha256::digest(&bytes));
            out.insert(rel, digest);
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&p)
                .map(|t| t.display().to_string())
                .unwrap_or_default();
            out.insert(rel, format!("symlink:{target}"));
        }
    }
}

fn snapshot_container_sha256_manifest(container_root: &Path) -> BTreeMap<String, String> {
    let mut manifest = BTreeMap::new();
    for sub in ["Documents", "Library", "tmp"] {
        let dir = container_root.join(sub);
        if dir.is_dir() {
            collect_sha256_recursive(container_root, &dir, &mut manifest);
        }
    }
    manifest
}

fn launch_posctl_direct_and_read_observed(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    extra_args: &[&str],
) -> Value {
    let _term = Command::new("/usr/bin/xcrun")
        .args(["simctl", "terminate", udid, bundle_id])
        .output();
    let observed_path = container_path.join("Documents/posctl_observed.json");
    if observed_path.exists() {
        let _rm = fs::remove_file(&observed_path);
    }
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args(["simctl", "launch", udid, bundle_id])
        .args(extra_args);
    let out = cmd.output().expect("simctl launch posctl direct");
    assert!(
        out.status.success(),
        "direct simctl launch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        wait_until_path_exists(&observed_path, Duration::from_secs(15)),
        "posctl_observed.json did not appear at {}",
        observed_path.display()
    );
    let raw = fs::read_to_string(&observed_path).expect("read posctl_observed.json");
    serde_json::from_str(&raw).expect("parse posctl_observed.json")
}

#[test]
fn positive_control_app_observes_all_four_repro_channels_and_rolls_back_and_refuses_symlinks() {
    let td = TempDir::new().expect("tempdir for positive-control oracle");
    let bundle_id = "dev.xcloom.repro.posctl";

    // 1. Compile minimal real Swift positive-control .app for iphonesimulator.
    let app_bundle = build_positive_control_sim_app(td.path(), bundle_id);

    // 2. Create real key, sliced SQLite DB, UserDefaults, and scrubbed HTTP exchange capsule.
    let key_path = td.path().join("posctl.key");
    let kg = Command::new(xcloom_bin())
        .args(["repro", "keygen", "--out"])
        .arg(&key_path)
        .arg("--json")
        .output()
        .expect("keygen");
    assert!(kg.status.success());

    let raw_db = td.path().join("raw_orders.sqlite");
    let conn = rusqlite::Connection::open(&raw_db).expect("open raw sqlite");
    conn.execute_batch(
        "CREATE TABLE truck_orders (
            id INTEGER PRIMARY KEY,
            truck_name TEXT NOT NULL,
            item_count INTEGER NOT NULL,
            auth_token TEXT NOT NULL
         );
         INSERT INTO truck_orders VALUES
            (1, 'waffle-wagon', 7, 'SECRET_POSCTL_SQLITE_1111'),
            (2, 'ignored-truck', 2, 'SECRET_POSCTL_SQLITE_2222');",
    )
    .expect("seed raw sqlite");
    drop(conn);

    let capture_dir = td.path().join("capture");
    fs::create_dir_all(capture_dir.join("sqlite")).expect("create capture/sqlite");

    let slice_out = Command::new(xcloom_bin())
        .args(["repro", "slice-sqlite", "--source"])
        .arg(&raw_db)
        .arg("--out")
        .arg(capture_dir.join("sqlite/orders.sqlite"))
        .args([
            "--query",
            "SELECT id FROM truck_orders WHERE id = 1",
            "--json",
        ])
        .output()
        .expect("slice-sqlite");
    assert!(
        slice_out.status.success(),
        "slice-sqlite failed: {}",
        String::from_utf8_lossy(&slice_out.stderr)
    );

    fs::write(
        capture_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1700000000000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .expect("write virtual_clock.json");
    fs::write(
        capture_dir.join("user_defaults.json"),
        r#"{"selectedTruck":"waffle-wagon","reproOrderBatch":7,"stayAliveForSignal":false,"apiToken":"posctl_test_tok_aaaa"}"#,
    )
    .expect("write user_defaults.json");

    let body_json = r#"{"greeting":"hello-from-xclr-capsule","truck":"waffle-wagon","secret_key":"SECRET_POSCTL_HTTP_4444"}"#;
    let b64_py = Command::new("python3")
        .args([
            "-c",
            "import base64, sys; print(base64.b64encode(sys.argv[1].encode()).decode())",
            body_json,
        ])
        .output()
        .expect("base64 encode body");
    assert!(b64_py.status.success());
    let body_b64 = String::from_utf8_lossy(&b64_py.stdout).trim().to_string();
    let exchanges_json = serde_json::json!([
        {
            "method": "GET",
            "path_and_query": "/api/greeting?api_key=SECRET_POSCTL_QUERY_5555&page=1",
            "request_headers": {
                "authorization": "Bearer SECRET_POSCTL_BEARER_6666"
            },
            "status": 200,
            "response_headers": {
                "content-type": "application/json"
            },
            "body": {
                "kind": "bytes",
                "data": body_b64
            }
        }
    ]);
    fs::write(
        capture_dir.join("network_exchanges.json"),
        serde_json::to_string_pretty(&exchanges_json).unwrap(),
    )
    .expect("write network_exchanges.json");

    let capsule_path = td.path().join("posctl.xclr");
    let pack = Command::new(xcloom_bin())
        .args(["repro", "pack", "--input-dir"])
        .arg(&capture_dir)
        .arg("--out")
        .arg(&capsule_path)
        .arg("--key-file")
        .arg(&key_path)
        .arg("--json")
        .output()
        .expect("repro pack");
    assert!(
        pack.status.success(),
        "repro pack failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );

    // Also pack a second capsule with `stayAliveForSignal: true` for the SIGTERM rollback test.
    let signal_capture = td.path().join("capture_signal");
    fs::create_dir_all(signal_capture.join("sqlite")).expect("create capture_signal/sqlite");
    fs::copy(
        capture_dir.join("sqlite/orders.sqlite"),
        signal_capture.join("sqlite/orders.sqlite"),
    )
    .expect("copy sliced sqlite");
    fs::copy(
        capture_dir.join("virtual_clock.json"),
        signal_capture.join("virtual_clock.json"),
    )
    .expect("copy virtual_clock");
    fs::write(
        signal_capture.join("user_defaults.json"),
        r#"{"selectedTruck":"SIGNAL-CAPSULE-TRUCK","reproOrderBatch":777,"stayAliveForSignal":true}"#,
    )
    .expect("write signal user_defaults.json");
    let signal_capsule = td.path().join("posctl_signal.xclr");
    let pack_sig = Command::new(xcloom_bin())
        .args(["repro", "pack", "--input-dir"])
        .arg(&signal_capture)
        .arg("--out")
        .arg(&signal_capsule)
        .arg("--key-file")
        .arg(&key_path)
        .arg("--json")
        .output()
        .expect("repro pack signal capsule");
    assert!(pack_sig.status.success());

    // 3. Pick ONE Shutdown iPhone simulator with collision-safe fallback via SimBootGuard.
    let boot_guard = boot_any_shutdown_iphone_simulator();
    let udid = boot_guard.udid().to_string();

    {
        let install = Command::new("/usr/bin/xcrun")
            .args(["simctl", "install", boot_guard.udid()])
            .arg(&app_bundle)
            .output()
            .expect("simctl install posctl");
        assert!(
            install.status.success(),
            "simctl install failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );
        let _uninstall_guard = AppUninstallGuard {
            udid: boot_guard.udid().to_string(),
            bundle_id: bundle_id.to_string(),
        };

        let container_out = Command::new("/usr/bin/xcrun")
            .args([
                "simctl",
                "get_app_container",
                boot_guard.udid(),
                bundle_id,
                "data",
            ])
            .output()
            .expect("simctl get_app_container");
        assert!(container_out.status.success());
        let container_path = PathBuf::from(String::from_utf8_lossy(&container_out.stdout).trim());

        // 4. Sub-check A: Symlink at <container>/tmp/libXCLoomReproShim.dylib pointing to host canary
        //    MUST be rejected immediately leaving host canary untouched!
        let host_canary = td.path().join("host_canary.txt");
        fs::write(&host_canary, b"HOST_CANARY_INTACT").expect("write host canary");
        let tmp_dir = container_path.join("tmp");
        fs::create_dir_all(&tmp_dir).expect("ensure tmp/");
        let evil_shim_link = tmp_dir.join("libXCLoomReproShim.dylib");
        std::os::unix::fs::symlink(&host_canary, &evil_shim_link).expect("plant shim symlink");

        let sym_run = Command::new(xcloom_bin())
            .args(["repro", "replay-sim", "--capsule"])
            .arg(&capsule_path)
            .arg("--key-file")
            .arg(&key_path)
            .args([
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--timeout-secs",
                "15",
            ])
            .output()
            .expect("run replay-sim with planted symlink");
        assert!(
            !sym_run.status.success(),
            "replay-sim must reject symlinked container/tmp/libXCLoomReproShim.dylib"
        );
        assert_eq!(
            fs::read(&host_canary).expect("read host canary"),
            b"HOST_CANARY_INTACT",
            "host canary must remain untouched when symlink attack is rejected"
        );
        fs::remove_file(&evil_shim_link).expect("remove planted symlink");

        // 5. Sub-check B: Prime simulator cfprefsd by launching the app ONCE BEFORE `replay-sim`
        //    with `--seed-baseline` (`CONTAINER-BASELINE-q1`, batch=99), THEN run `replay-sim`
        //    and assert the app observes the NEW capsule values (NOT stale cfprefsd cache!)
        //    along with SQLite, frozen Date()/gettimeofday, and live URLSession HTTP 200!
        let baseline_obs = launch_posctl_direct_and_read_observed(
            boot_guard.udid(),
            bundle_id,
            &container_path,
            &["--seed-baseline"],
        );
        assert_eq!(
            baseline_obs["selectedTruck"], "CONTAINER-BASELINE-q1",
            "pre-replay launch must prime cfprefsd with baseline: {baseline_obs}"
        );
        assert_eq!(baseline_obs["reproOrderBatch"], 99);

        let observed_path = container_path.join("Documents/posctl_observed.json");
        let _rm_prior = fs::remove_file(&observed_path);

        let host_evidence = td.path().join("posctl_evidence.jsonl");
        let replay = Command::new(xcloom_bin())
            .args(["repro", "replay-sim", "--capsule"])
            .arg(&capsule_path)
            .arg("--key-file")
            .arg(&key_path)
            .args([
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--timeout-secs",
                "30",
                "--hydrate-container",
                "true",
                "--serve-http-mocks",
                "true",
                "--terminate-existing",
                "--evidence-log",
            ])
            .arg(&host_evidence)
            .arg("--json")
            .output()
            .expect("run xcloom repro replay-sim on primed positive-control app");
        assert!(
            replay.status.success(),
            "replay-sim failed on positive-control app:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&replay.stdout),
            String::from_utf8_lossy(&replay.stderr)
        );
        let report: Value =
            serde_json::from_slice(&replay.stdout).expect("valid replay-sim JSON report");
        assert_eq!(report["ok"], true, "report={report}");
        assert_eq!(
            report["app_exited"], true,
            "posctl app should exit cleanly: {report}"
        );
        assert_eq!(report["tmp_artifacts_cleaned"], true);
        assert_eq!(report["container_state"], "hydrated_replaced");
        assert_eq!(report["container_restored"], false);
        assert_eq!(report["hydration"]["cfprefsd_synced"], true);
        assert!(
            !container_path.join("tmp/libXCLoomReproShim.dylib").exists(),
            "injected shim dylib in container tmp/ must be cleaned up on exit"
        );
        assert!(
            host_evidence.is_file(),
            "preserved host evidence log must exist"
        );

        // Real app HTTP hits (NOT shim probes!) must be 1 hit + 1 miss from posctl app.
        assert_eq!(
            report["http_mock_server"]["app_hits"].as_u64(),
            Some(1),
            "expected exactly 1 real app HTTP hit: {}",
            report["http_mock_server"]
        );
        assert_eq!(
            report["http_mock_server"]["hit_count"].as_u64(),
            Some(1),
            "hit_count must equal app_hits (excluding shim probes): {}",
            report["http_mock_server"]
        );
        assert_eq!(
            report["http_mock_server"]["app_misses"].as_u64(),
            Some(1),
            "expected exactly 1 real app HTTP miss: {}",
            report["http_mock_server"]
        );
        assert_eq!(
            report["http_mock_server"]["shim_probe_hits"].as_u64(),
            Some(1),
            "shim self-probe must be tracked separately: {}",
            report["http_mock_server"]
        );

        let observed_raw = fs::read_to_string(&observed_path).unwrap_or_else(|e| {
            panic!(
                "missing positive-control observed JSON at {}: {e}\nreport={report}",
                observed_path.display()
            )
        });
        let obs: Value = serde_json::from_str(&observed_raw).expect("valid posctl_observed.json");

        // Proof 1: App-observed UserDefaults beat the primed cfprefsd baseline!
        assert_eq!(
            obs["selectedTruck"], "waffle-wagon",
            "app must observe capsule UserDefaults (not stale cfprefsd CONTAINER-BASELINE-q1): {obs}"
        );
        assert_eq!(obs["reproOrderBatch"], 7, "obs={obs}");

        // Proof 2: App-observed SQLite slice (with scrubbed secret column)
        assert_eq!(obs["sqlite_err"], "", "obs={obs}");
        assert_eq!(obs["sqlite_truck_name"], "waffle-wagon", "obs={obs}");
        assert_eq!(obs["sqlite_item_count"], 7, "obs={obs}");
        assert!(
            !obs["sqlite_auth_token"]
                .as_str()
                .unwrap_or("")
                .contains("SECRET_POSCTL_"),
            "plaintext SQLite secret leaked to app: {obs}"
        );

        // Proof 3: App-observed frozen virtual clock (Date() & gettimeofday inside Swift!)
        assert_eq!(obs["date_epoch_ms"], 1_700_000_000_000i64, "obs={obs}");
        assert_eq!(
            obs["gettimeofday_epoch_ms"], 1_700_000_000_000i64,
            "obs={obs}"
        );

        // Proof 4: App-observed real URLSession HTTP 200 response matching scrubbed query wildcard!
        assert_eq!(obs["http_status"], 200, "obs={obs}");
        let http_body: Value = serde_json::from_str(obs["http_body"].as_str().unwrap_or(""))
            .unwrap_or_else(|e| panic!("invalid JSON body from ReplayServer: {e}; obs={obs}"));
        assert_eq!(
            http_body["greeting"], "hello-from-xclr-capsule",
            "body={http_body}"
        );
        assert_eq!(http_body["truck"], "waffle-wagon", "body={http_body}");
        assert!(
            !obs["http_body"]
                .as_str()
                .unwrap_or("")
                .contains("SECRET_POSCTL_"),
            "plaintext HTTP secret leaked: {obs}"
        );
        assert_eq!(obs["miss_status"], 504, "obs={obs}");
        let miss_body: Value =
            serde_json::from_str(obs["miss_body"].as_str().unwrap_or("")).expect("valid miss JSON");
        assert_eq!(miss_body["error"], "xcloom_repro_miss");
        assert!(
            miss_body["closest_recorded"]["path_and_query"]
                .as_str()
                .is_some_and(|p| p.starts_with("/api/greeting?")),
            "expected closest_recorded in miss body, got: {miss_body}"
        );

        // 6. Sub-check C: `--restore` restores container files AND flushes cfprefsd back to baseline!
        let _reprime = launch_posctl_direct_and_read_observed(
            boot_guard.udid(),
            bundle_id,
            &container_path,
            &["--seed-baseline"],
        );
        let _rm_obs = fs::remove_file(&observed_path);
        let pre_marker = container_path.join("Documents/pre_restore_user_file.txt");
        fs::write(&pre_marker, b"PRE_RESTORE_USER_DATA").expect("write pre-restore marker");

        let replay_restore = Command::new(xcloom_bin())
            .args(["repro", "replay-sim", "--capsule"])
            .arg(&capsule_path)
            .arg("--key-file")
            .arg(&key_path)
            .args([
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--timeout-secs",
                "30",
                "--terminate-existing",
                "--restore",
                "--json",
            ])
            .output()
            .expect("run replay-sim with --restore");
        assert!(
            replay_restore.status.success(),
            "replay-sim --restore failed: {}",
            String::from_utf8_lossy(&replay_restore.stderr)
        );
        let restore_rep: Value =
            serde_json::from_slice(&replay_restore.stdout).expect("valid restore report JSON");
        assert_eq!(restore_rep["container_restored"], true);
        assert_eq!(restore_rep["container_state"], "restored_from_snapshot");
        assert_eq!(
            restore_rep["http_mock_server"]["app_hits"].as_u64(),
            Some(1)
        );
        assert_eq!(
            fs::read(&pre_marker).expect("pre-restore user file must remain intact"),
            b"PRE_RESTORE_USER_DATA"
        );
        assert!(
            !observed_path.exists(),
            "files created during replay must be rolled back when --restore is set"
        );

        // Launch the app normally after `--restore` and prove cfprefsd serves baseline again!
        let post_restore_obs = launch_posctl_direct_and_read_observed(
            boot_guard.udid(),
            bundle_id,
            &container_path,
            &[],
        );
        assert_eq!(
            post_restore_obs["selectedTruck"], "CONTAINER-BASELINE-q1",
            "post-restore app must observe restored baseline UserDefaults via cfprefsd: {post_restore_obs}"
        );
        assert_eq!(post_restore_obs["reproOrderBatch"], 99);
        let post_restore_date = post_restore_obs["baselineDateEpoch"]
            .as_f64()
            .expect("baselineDateEpoch float after --restore");
        assert!(
            (post_restore_date - 1_234_567_890.5).abs() < 1e-6,
            "Date fractional seconds (.5) MUST survive --restore without XML truncation; got {post_restore_date}"
        );

        // 7. Sub-check D (REQUIRED #3): Real SIGTERM failure-path rollback guarded by full
        //    container SHA-256 manifest + cfprefsd baseline readback (including fractional .5 Date)!
        let _rm_obs2 = fs::remove_file(&observed_path);
        let baseline_doc = container_path.join("Documents/baseline_doc.txt");
        fs::write(&baseline_doc, b"BASELINE_SHA256_PROTECTED").expect("write baseline_doc");
        let before_manifest = snapshot_container_sha256_manifest(&container_path);

        let sig_child = Command::new(xcloom_bin())
            .args(["repro", "replay-sim", "--capsule"])
            .arg(&signal_capsule)
            .arg("--key-file")
            .arg(&key_path)
            .args([
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--timeout-secs",
                "30",
                "--terminate-existing",
                "--json",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn replay-sim for SIGTERM rollback test");

        let ready_marker = container_path.join("Documents/posctl_signal_ready.txt");
        assert!(
            wait_until_path_exists(&ready_marker, Duration::from_secs(20)),
            "posctl_signal_ready.txt never appeared; signal capsule did not hydrate & launch"
        );

        // Send SIGTERM to the running xcloom process AFTER hydration + launch succeeded.
        let rc_sig = unsafe { libc::kill(sig_child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(rc_sig, 0, "failed to send SIGTERM to replay-sim");

        let sig_out = sig_child
            .wait_with_output()
            .expect("wait for replay-sim after SIGTERM");
        assert!(
            !sig_out.status.success(),
            "replay-sim must exit non-zero on SIGTERM; stdout={} stderr={}",
            String::from_utf8_lossy(&sig_out.stdout),
            String::from_utf8_lossy(&sig_out.stderr)
        );

        // Full container SHA-256 manifest MUST match pre-replay state byte-for-byte!
        let after_manifest = snapshot_container_sha256_manifest(&container_path);
        assert_eq!(
            after_manifest, before_manifest,
            "SIGTERM failure must roll back entire container byte-for-byte!\nbefore={before_manifest:#?}\nafter={after_manifest:#?}"
        );

        // And cfprefsd MUST still serve the baseline UserDefaults including fractional-second Date!
        let post_sigterm_obs = launch_posctl_direct_and_read_observed(
            boot_guard.udid(),
            bundle_id,
            &container_path,
            &[],
        );
        assert_eq!(
            post_sigterm_obs["selectedTruck"], "CONTAINER-BASELINE-q1",
            "post-SIGTERM rollback must restore cfprefsd baseline: {post_sigterm_obs}"
        );
        assert_eq!(post_sigterm_obs["reproOrderBatch"], 99);
        let post_sigterm_date = post_sigterm_obs["baselineDateEpoch"]
            .as_f64()
            .expect("baselineDateEpoch float after SIGTERM rollback");
        assert!(
            (post_sigterm_date - 1_234_567_890.5).abs() < 1e-6,
            "Date fractional seconds (.5) MUST survive SIGTERM rollback without XML truncation; got {post_sigterm_date}"
        );

        // 8. Sub-check E (REQUIRED #2): Trigger a REAL restore failure after hydration, extract
        //    the EXACT printed manual recovery command from stderr, execute it verbatim via
        //    `/bin/sh -c`, and verify 100% SHA-256 manifest equality + zero leftover files +
        //    fractional-second Date (.5) survival!
        let _rm_obs3 = fs::remove_file(&observed_path);
        // Clear any leftover xcloom-repro dir from non-restored Sub-check B so the pre-Sub-check-E
        // baseline has ZERO xcloom-repro files and we prove the recovery command deletes all newly
        // hydrated capsule files (keychain_shadow.json, user_defaults.json, etc.).
        let repro_support_dir = container_path.join("Library/Application Support/xcloom-repro");
        if repro_support_dir.exists() {
            fs::remove_dir_all(&repro_support_dir)
                .expect("clear xcloom-repro dir before Sub-check E");
        }
        let before_recovery_manifest = snapshot_container_sha256_manifest(&container_path);

        let fail_child = Command::new(xcloom_bin())
            .args(["repro", "replay-sim", "--capsule"])
            .arg(&signal_capsule)
            .arg("--key-file")
            .arg(&key_path)
            .args([
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--timeout-secs",
                "30",
                "--terminate-existing",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn replay-sim for live recovery-command verification");

        assert!(
            wait_until_path_exists(&ready_marker, Duration::from_secs(20)),
            "posctl_signal_ready.txt never appeared in Sub-check E"
        );

        // Make Documents/ non-writable (0500) so `ContainerSnapshotBackup::restore` fails on
        // `remove_dir_all(Documents)` after hydration wrote capsule files into Library/ & Documents/.
        let docs_dir = container_path.join("Documents");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&docs_dir, fs::Permissions::from_mode(0o500))
            .expect("chmod 0500 Documents to force restore failure");

        let rc_sig2 = unsafe { libc::kill(fail_child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(rc_sig2, 0, "failed to send SIGTERM in Sub-check E");
        let fail_out = fail_child
            .wait_with_output()
            .expect("wait for replay-sim in Sub-check E");

        // Immediately restore Documents/ permissions so normal shell recovery can proceed.
        fs::set_permissions(&docs_dir, fs::Permissions::from_mode(0o755))
            .expect("restore 0755 on Documents");

        assert!(
            !fail_out.status.success(),
            "replay-sim must fail when restore hits PermissionDenied"
        );
        let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
        let preserved_prefix = "original container backup was PRESERVED at '";
        let preserved_start = fail_stderr
            .find(preserved_prefix)
            .unwrap_or_else(|| panic!("missing PRESERVED backup path in stderr:\n{fail_stderr}"))
            + preserved_prefix.len();
        let preserved_end = fail_stderr[preserved_start..]
            .find('\'')
            .expect("closing quote for preserved path");
        let preserved_path =
            PathBuf::from(&fail_stderr[preserved_start..preserved_start + preserved_end]);
        struct CleanupPreservedDir(PathBuf);
        impl Drop for CleanupPreservedDir {
            fn drop(&mut self) {
                let _rm = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup_preserved = CleanupPreservedDir(preserved_path.clone());

        let cmd_marker = " — recover manually with: ";
        let cmd_start = fail_stderr
            .find(cmd_marker)
            .unwrap_or_else(|| panic!("missing manual recovery command in stderr:\n{fail_stderr}"))
            + cmd_marker.len();
        let recovery_cmd = fail_stderr[cmd_start..]
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        assert!(
            !recovery_cmd.is_empty(),
            "extracted manual recovery command was empty; stderr:\n{fail_stderr}"
        );
        assert!(
            preserved_path.is_dir(),
            "preserved backup dir must exist on disk at {}",
            preserved_path.display()
        );
        assert!(
            !preserved_path
                .join("container-backup/cfprefsd_original.plist")
                .exists(),
            "cfprefsd baseline must live outside container-backup/"
        );

        // Execute the EXACT printed recovery command verbatim!
        let rec_out = Command::new("/bin/sh")
            .args(["-c", &recovery_cmd])
            .output()
            .expect("execute printed manual recovery command via /bin/sh");
        assert!(
            rec_out.status.success(),
            "printed manual recovery command failed (cmd={recovery_cmd}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&rec_out.stdout),
            String::from_utf8_lossy(&rec_out.stderr)
        );

        let after_recovery_manifest = snapshot_container_sha256_manifest(&container_path);
        assert_eq!(
            after_recovery_manifest, before_recovery_manifest,
            "printed manual recovery command MUST restore 100% identical container SHA-256 manifest with zero leftover injected files or cfprefsd_original.plist!\ncmd={recovery_cmd}\nbefore={before_recovery_manifest:#?}\nafter={after_recovery_manifest:#?}"
        );
        assert!(
            !container_path.join("cfprefsd_original.plist").exists(),
            "container root must NEVER receive cfprefsd_original.plist"
        );
        assert!(
            !container_path
                .join("Library/Application Support/xcloom-repro/keychain_shadow.json")
                .exists(),
            "injected keychain_shadow.json must NOT survive manual recovery command"
        );
        assert!(
            !container_path
                .join("Library/Application Support/xcloom-repro/user_defaults.json")
                .exists(),
            "injected user_defaults.json must NOT survive manual recovery command"
        );

        let post_recovery_obs = launch_posctl_direct_and_read_observed(
            boot_guard.udid(),
            bundle_id,
            &container_path,
            &[],
        );
        assert_eq!(post_recovery_obs["selectedTruck"], "CONTAINER-BASELINE-q1");
        assert_eq!(post_recovery_obs["reproOrderBatch"], 99);
        let post_recovery_date = post_recovery_obs["baselineDateEpoch"]
            .as_f64()
            .expect("baselineDateEpoch float after manual recovery command");
        assert!(
            (post_recovery_date - 1_234_567_890.5).abs() < 1e-6,
            "Date fractional seconds (.5) MUST survive manual recovery command; got {post_recovery_date}"
        );
    }

    drop(boot_guard);

    // Confirm simulator we booted is now cleanly Shutdown.
    let list_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devices", "booted"])
        .output()
        .expect("list booted devices");
    let booted_text = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        !booted_text.contains(&udid),
        "simulator {udid} must be Shutdown after SimBootGuard drop, got:\n{booted_text}"
    );
}
