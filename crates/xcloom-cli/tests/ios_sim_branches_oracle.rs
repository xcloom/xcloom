#![cfg(target_os = "macos")]

//! T1 oracle tests for `xcloom branches build-runtime --platform ios-simulator`,
//! App Store Guideline 2.5.2 Mach-O hard gate (original + renamed `libInnocentHelper.dylib`),
//! and fail-closed validation in `xcloom branches switch-sim`.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_pack::enforce_appstore_252_hard_gate;
use xcloom_sim::list_sim_devices;
use xcloom_sim::runtime_launch::{
    compile_ios_simulator_dylib, compile_ios_simulator_objc_dylib, host_simulator_arch,
    list_shutdown_iphone_simulators, pick_shutdown_iphone_simulator,
    verify_otool_ios_simulator_platform, verify_sim_user_defaults_readback_matches,
    MachOBuildPlatform, SimBootGuard,
};

fn boot_oracle_simulator() -> SimBootGuard {
    if let Ok(explicit) = std::env::var("XCLOOM_ORACLE_SIM_UDID") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return SimBootGuard::boot_shutdown(trimmed).unwrap_or_else(|e| {
                panic!("SimBootGuard failed for XCLOOM_ORACLE_SIM_UDID={trimmed}: {e:#}")
            });
        }
    }
    let candidates =
        list_shutdown_iphone_simulators().expect("querying available Shutdown iPhone simulators");
    let mut errors = Vec::new();
    for cand in candidates {
        match SimBootGuard::boot_shutdown(&cand.udid) {
            Ok(guard) => return guard,
            Err(err) => {
                let msg = format!("{err:#}");
                let lower = msg.to_ascii_lowercase();
                if lower.contains("already booted") || lower.contains("expected shutdown") {
                    errors.push(format!("{}: skipped ({})", cand.udid, msg));
                    continue;
                }
                panic!(
                    "SimBootGuard failed for {} ({}): {msg}",
                    cand.name, cand.udid
                );
            }
        }
    }
    panic!(
        "no uncontested Shutdown iPhone simulator available to boot via sim-boot: {}",
        errors.join("; ")
    );
}

fn xcloom_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_xcloom"))
}

fn build_clean_test_app_with_framework(
    work_dir: &Path,
    app_name: &str,
    framework_name: &str,
    dylib_src: &Path,
) -> PathBuf {
    let app_dir = work_dir.join(format!("{app_name}.app"));
    let fw_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&fw_dir).expect("create .app/Frameworks");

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
    <string>dev.xcloom.gate.{app_name}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>{app_name}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    // Compile a clean minimal iphonesimulator Mach-O executable with zero dev-only markers.
    let c_src = work_dir.join(format!("{app_name}_main.c"));
    fs::write(&c_src, "int main(void) { return 0; }\n").expect("write main.c");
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
    let arch = host_simulator_arch().expect("host sim arch");
    let target = format!("{arch}-apple-ios17.0-simulator");
    let exe_path = app_dir.join(app_name);

    let compile_out = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-target",
            &target,
            "-isysroot",
            &sdk_path,
            "-O2",
            "-o",
        ])
        .arg(&exe_path)
        .arg(&c_src)
        .output()
        .expect("compile clean app binary");
    assert!(
        compile_out.status.success(),
        "failed compiling clean test app binary: {}",
        String::from_utf8_lossy(&compile_out.stderr)
    );

    fs::copy(dylib_src, fw_dir.join(framework_name)).expect("copy dylib into .app/Frameworks/");
    app_dir
}

#[test]
fn ios_sim_branch_runtime_verified_platform7_and_blocked_by_appstore_252_gate() {
    let td = tempfile::tempdir().expect("tempdir");
    let runtime_out = td.path().join("libXCLoomBranchRuntime.dylib");

    // 1. Build via `xcloom branches build-runtime --platform ios-simulator --json`.
    let build = Command::new(xcloom_bin())
        .args([
            "branches",
            "build-runtime",
            "--platform",
            "ios-simulator",
            "--out",
        ])
        .arg(&runtime_out)
        .arg("--json")
        .output()
        .expect("invoke xcloom branches build-runtime");
    assert!(
        build.status.success(),
        "build-runtime failed: stdout={} stderr={}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let build_json: Value =
        serde_json::from_slice(&build.stdout).expect("valid build-runtime JSON");
    assert_eq!(build_json["ok"], true);
    assert_eq!(build_json["platform"], "ios-simulator");
    assert_eq!(build_json["macho_platform"], "ios_simulator");
    assert_eq!(build_json["macho_platform_id"], 7);
    assert_eq!(build_json["adhoc_signed"], true);
    assert!(runtime_out.is_file());

    // 2. Independently verify LC_BUILD_VERSION platform 7 (IOSSIMULATOR) via otool -l.
    let otool = Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(&runtime_out)
        .output()
        .expect("otool -l");
    assert!(otool.status.success());
    let ver = verify_otool_ios_simulator_platform(&String::from_utf8_lossy(&otool.stdout))
        .expect("expected platform 7 IOSSIMULATOR");
    assert_eq!(ver.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(ver.platform.platform_id(), Some(7));

    // Verify ad-hoc signature is intact.
    let verify_sig = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(&runtime_out)
        .output()
        .expect("codesign --verify --strict");
    assert!(
        verify_sig.status.success(),
        "codesign verify failed: {}",
        String::from_utf8_lossy(&verify_sig.stderr)
    );

    // 3. App Store Guideline 2.5.2 gate MUST reject BOTH original filename AND renamed `libInnocentHelper.dylib`!
    for (app_name, fw_name) in [
        ("GateOriginal", "libXCLoomBranchRuntime.dylib"),
        ("GateRenamed", "libInnocentHelper.dylib"),
    ] {
        let app_dir =
            build_clean_test_app_with_framework(td.path(), app_name, fw_name, &runtime_out);

        // Direct API hard gate.
        let hard_err = enforce_appstore_252_hard_gate(&app_dir).unwrap_err();
        assert!(
            hard_err.to_string().contains("XCLOOM-252-"),
            "enforce_appstore_252_hard_gate must reject {fw_name} with XCLOOM-252-*, got: {hard_err:#}"
        );

        // CLI `xcloom preflight --method app-store --json`.
        let preflight = Command::new(xcloom_bin())
            .arg("preflight")
            .arg(&app_dir)
            .args(["--method", "app-store", "--json"])
            .output()
            .expect("invoke xcloom preflight");
        assert!(
            !preflight.status.success(),
            "xcloom preflight --method app-store MUST fail on {fw_name}, stdout={}",
            String::from_utf8_lossy(&preflight.stdout)
        );
        let preflight_json: Value = serde_json::from_slice(&preflight.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid preflight JSON ({e}): stdout={}",
                String::from_utf8_lossy(&preflight.stdout)
            )
        });
        assert_eq!(preflight_json["ok"], false);
        let issues = preflight_json["issues"]
            .as_array()
            .expect("preflight issues array");
        assert!(
            issues.iter().any(|i| {
                i["code"]
                    .as_str()
                    .map(|c| c.starts_with("XCLOOM-252-"))
                    .unwrap_or(false)
            }),
            "expected XCLOOM-252-* issue for {fw_name}, got: {issues:?}"
        );
    }
}

#[test]
fn switch_sim_fails_closed_on_invalid_branch_non_booted_sim_macos_wrong_arch_and_unsigned_dylibs() {
    let td = tempfile::tempdir().expect("tempdir");

    // Compile a macOS (platform 1) runtime dylib via CLI.
    let macos_dylib = td.path().join("libMacRuntime.dylib");
    let mac_build = Command::new(xcloom_bin())
        .args(["branches", "build-runtime", "--platform", "macos", "--out"])
        .arg(&macos_dylib)
        .arg("--json")
        .output()
        .expect("build macOS runtime dylib");
    assert!(
        mac_build.status.success(),
        "macOS build-runtime failed: {}",
        String::from_utf8_lossy(&mac_build.stderr)
    );

    // 1. Invalid traversal branch ID fails closed.
    let bad_branch = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            "00000000-1111-2222-3333-444444444444",
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "../escape",
            "--json",
        ])
        .output()
        .expect("switch-sim invalid branch");
    assert!(!bad_branch.status.success());
    let bad_branch_out = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_branch.stdout),
        String::from_utf8_lossy(&bad_branch.stderr)
    );
    assert!(
        bad_branch_out.contains("invalid branch_id"),
        "expected invalid branch_id error, got: {bad_branch_out}"
    );

    // 2. macOS platform 1 dylib rejected for BOTH --runtime-dylib and --patch-dylib.
    for flag in ["--runtime-dylib", "--patch-dylib"] {
        let res = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                "00000000-1111-2222-3333-444444444444",
                "--bundle-id",
                "dev.xcloom.sample",
                "--branch",
                "branch-alpha",
                flag,
            ])
            .arg(&macos_dylib)
            .arg("--json")
            .output()
            .expect("switch-sim macos dylib");
        assert!(
            !res.status.success(),
            "macOS platform 1 dylib must be rejected for {flag}"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(
            combined.contains("IOSSIMULATOR") || combined.contains("MacOs"),
            "expected IOSSIMULATOR/MacOs platform error for {flag}, got: {combined}"
        );
    }

    // 3. Unsigned iphonesimulator dylib (signature stripped) fails closed.
    let unsigned_dylib = td.path().join("libUnsignedPatch.dylib");
    compile_ios_simulator_dylib(
        "const char *xcloom_branch_marker(void) { return \"unsigned\"; }\n",
        &unsigned_dylib,
        &[],
    )
    .expect("compile valid sim patch dylib");
    let strip_sig = Command::new("/usr/bin/codesign")
        .arg("--remove-signature")
        .arg(&unsigned_dylib)
        .output()
        .expect("codesign --remove-signature");
    assert!(strip_sig.status.success());

    let res_unsigned = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            "00000000-1111-2222-3333-444444444444",
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-alpha",
            "--patch-dylib",
        ])
        .arg(&unsigned_dylib)
        .arg("--json")
        .output()
        .expect("switch-sim unsigned dylib");
    assert!(!res_unsigned.status.success());
    let unsigned_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_unsigned.stdout),
        String::from_utf8_lossy(&res_unsigned.stderr)
    );
    assert!(
        unsigned_out.contains("codesign") || unsigned_out.contains("code signature"),
        "expected codesign verification failure, got: {unsigned_out}"
    );

    // 4. Wrong-arch iphonesimulator dylib (x86_64 on arm64 host, or arm64 on x86_64 host) fails closed.
    let host_arch = host_simulator_arch().expect("host arch");
    let wrong_arch = if host_arch == "arm64" {
        "x86_64"
    } else {
        "arm64"
    };
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("sdk path");
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let wrong_c = td.path().join("wrong_arch.c");
    fs::write(
        &wrong_c,
        "const char *xcloom_branch_marker(void) { return \"wrong\"; }\n",
    )
    .expect("write wrong_arch.c");
    let wrong_dylib = td.path().join("libWrongArch.dylib");
    let compile_wrong = Command::new("/usr/bin/xcrun")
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
        .arg(&wrong_dylib)
        .arg(&wrong_c)
        .output()
        .expect("compile wrong-arch sim dylib");
    assert!(compile_wrong.status.success());
    let sign_wrong = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&wrong_dylib)
        .output()
        .expect("sign wrong-arch dylib");
    assert!(sign_wrong.status.success());

    let res_wrong = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            "00000000-1111-2222-3333-444444444444",
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-alpha",
            "--patch-dylib",
        ])
        .arg(&wrong_dylib)
        .arg("--json")
        .output()
        .expect("switch-sim wrong arch");
    assert!(!res_wrong.status.success());
    let wrong_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_wrong.stdout),
        String::from_utf8_lossy(&res_wrong.stderr)
    );
    assert!(
        wrong_out.contains("host simulator arch"),
        "expected host simulator architecture mismatch error, got: {wrong_out}"
    );

    // 5. Real Shutdown simulator UDID fails closed (never boots on its own!).
    let shutdown_sim = pick_shutdown_iphone_simulator().expect("at least one Shutdown iPhone sim");
    let res_shutdown = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-alpha",
            "--json",
        ])
        .output()
        .expect("switch-sim shutdown simulator");
    assert!(!res_shutdown.status.success());
    let shutdown_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_shutdown.stdout),
        String::from_utf8_lossy(&res_shutdown.stderr)
    );
    assert!(
        shutdown_out.contains("expected Booted"),
        "expected 'expected Booted' error for shutdown simulator, got: {shutdown_out}"
    );

    // 6. Required #3: Passing branch-alpha's patch dylib to --branch branch-beta fails closed!
    let alpha_patch = td.path().join("libPatchAlpha.dylib");
    compile_ios_simulator_dylib(
        r#"
__attribute__((visibility("default"), used))
const char xcloom_patch_branch_tag[] = "XCLOOM_PATCH_BRANCH_ID=branch-alpha";
__attribute__((visibility("default"), used))
const char *xcloom_branch_id(void) { return "branch-alpha"; }
__attribute__((visibility("default"), used))
const char *xcloom_branch_marker(void) { return "alpha-marker"; }
"#,
        &alpha_patch,
        &[],
    )
    .expect("compile tagged alpha patch dylib");

    let res_mismatch = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-beta",
            "--patch-dylib",
        ])
        .arg(&alpha_patch)
        .arg("--json")
        .output()
        .expect("switch-sim mismatched patch branch");
    assert!(
        !res_mismatch.status.success(),
        "passing branch-alpha patch dylib to --branch branch-beta MUST fail closed"
    );
    let mismatch_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_mismatch.stdout),
        String::from_utf8_lossy(&res_mismatch.stderr)
    );
    assert!(
        mismatch_out.contains("branch-alpha") && mismatch_out.contains("branch-beta"),
        "expected explicit branch identity mismatch error, got: {mismatch_out}"
    );

    // 7. Required #3: Passing an unlabeled patch dylib (no tag, no sidecar, no xcloom_branch_id) fails closed!
    let unlabeled_patch = td.path().join("libPatchUnlabeled.dylib");
    compile_ios_simulator_dylib(
        "__attribute__((visibility(\"default\"), used)) const char *xcloom_branch_marker(void) { return \"anon\"; }\n",
        &unlabeled_patch,
        &[],
    )
    .expect("compile unlabeled patch dylib");

    let res_unlabeled = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-alpha",
            "--patch-dylib",
        ])
        .arg(&unlabeled_patch)
        .arg("--json")
        .output()
        .expect("switch-sim unlabeled patch");
    assert!(!res_unlabeled.status.success());
    let unlabeled_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_unlabeled.stdout),
        String::from_utf8_lossy(&res_unlabeled.stderr)
    );
    assert!(
        unlabeled_out.contains("no host-verifiable pre-launch branch identity"),
        "expected missing host-verifiable branch identity error, got: {unlabeled_out}"
    );

    // 8. Required #2: `.branch.json` sidecar missing `sha256` MUST fail closed (even with matching branch_id)!
    let missing_sha_sidecar = PathBuf::from(format!("{}.branch.json", unlabeled_patch.display()));
    fs::write(&missing_sha_sidecar, r#"{"branch_id":"branch-beta"}"#)
        .expect("write missing-sha256 sidecar");
    let res_no_sha = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-beta",
            "--patch-dylib",
        ])
        .arg(&unlabeled_patch)
        .arg("--json")
        .output()
        .expect("switch-sim missing sha256 sidecar");
    assert!(
        !res_no_sha.status.success(),
        "sidecar missing sha256 MUST fail closed"
    );
    let no_sha_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_no_sha.stdout),
        String::from_utf8_lossy(&res_no_sha.stderr)
    );
    assert!(
        no_sha_out.contains("missing required `sha256`"),
        "expected missing required sha256 error, got: {no_sha_out}"
    );
    let _rm = fs::remove_file(&missing_sha_sidecar);

    // 9. Required #2: A dylib exporting only `xcloom_branch_id()` (without embedded tag or sha256 sidecar)
    //    MUST fail closed BEFORE simulator launch so its constructor never runs!
    let symbol_only_patch = td.path().join("libPatchSymbolOnly.dylib");
    compile_ios_simulator_dylib(
        r#"
__attribute__((visibility("default"), used))
const char *xcloom_branch_id(void) { return "branch-alpha"; }
"#,
        &symbol_only_patch,
        &[],
    )
    .expect("compile symbol-only patch");
    let res_sym_only = Command::new(xcloom_bin())
        .args([
            "branches",
            "switch-sim",
            "--udid",
            &shutdown_sim.udid,
            "--bundle-id",
            "dev.xcloom.sample",
            "--branch",
            "branch-beta",
            "--patch-dylib",
        ])
        .arg(&symbol_only_patch)
        .arg("--json")
        .output()
        .expect("switch-sim symbol-only patch");
    assert!(
        !res_sym_only.status.success(),
        "symbol-only patch without embedded tag or sha256 sidecar must fail pre-launch"
    );
    let sym_only_out = format!(
        "{}{}",
        String::from_utf8_lossy(&res_sym_only.stdout),
        String::from_utf8_lossy(&res_sym_only.stderr)
    );
    assert!(
        sym_only_out.contains("no host-verifiable pre-launch branch identity"),
        "expected host-verifiable pre-launch error, got: {sym_only_out}"
    );
}

struct SimAppUninstallGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for SimAppUninstallGuard {
    fn drop(&mut self) {
        let _term = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output();
        let _uninst = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
    }
}

fn build_swift_positive_control_sim_app(work_dir: &Path, bundle_id: &str) -> PathBuf {
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("sdk path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = host_simulator_arch().expect("host arch");
    let target = format!("{arch}-apple-ios17.0-simulator");

    let app_dir = work_dir.join("BranchSwitchOracleApp.app");
    fs::create_dir_all(&app_dir).expect("mkdir .app");
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleExecutable</key><string>BranchSwitchOracleApp</string>
    <key>CFBundleIdentifier</key><string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>BranchSwitchOracleApp</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSRequiresIPhoneOS</key><true/>
    <key>MinimumOSVersion</key><string>17.0</string>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), plist).expect("write Info.plist");

    // Real Swift positive-control app: writes UserDefaults.standard (including fractional-second
    // Date(timeIntervalSince1970: 1234567890.5)), UserDefaults(suiteName:), SQLite WAL under
    // Library/Application Support, and Documents/app-note.txt WITHOUT calling synchronize().
    // Records what IT observed at startup into tmp/xcloom-branch/app-observed-<pid>.json
    // before entering CFRunLoopRunInMode (which triggers branch_ready).
    let swift_src = work_dir.join("main.swift");
    fs::write(
        &swift_src,
        r#"
import CoreFoundation
import Foundation
import SQLite3

let env = ProcessInfo.processInfo.environment
let branchId = env["XCLOOM_BRANCH_ID"] ?? "unknown"
let suiteName = "dev.xcloom.branch.switch.oracle.suite"
let homeURL = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
let docsURL = homeURL.appendingPathComponent("Documents", isDirectory: true)
let appSupportURL = homeURL.appendingPathComponent("Library/Application Support", isDirectory: true)
let stageURL = homeURL.appendingPathComponent("tmp/xcloom-branch", isDirectory: true)

let fm = FileManager.default
try? fm.createDirectory(at: docsURL, withIntermediateDirectories: true)
try? fm.createDirectory(at: appSupportURL, withIntermediateDirectories: true)
try? fm.createDirectory(at: stageURL, withIntermediateDirectories: true)

@objc(BranchOracleProbe) final class BranchOracleProbe: NSObject {
    @objc dynamic func label() -> String { "baseline" }
}

let docFile = docsURL.appendingPathComponent("app-note.txt")
let dbFile = appSupportURL.appendingPathComponent("app-state.sqlite")

func readSQLiteVal(path: String) -> String? {
    guard fm.fileExists(atPath: path) else { return nil }
    var db: OpaquePointer?
    guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let handle = db else {
        if let h = db { sqlite3_close(h) }
        return nil
    }
    defer { sqlite3_close(handle) }
    var stmt: OpaquePointer?
    defer { if let s = stmt { sqlite3_finalize(s) } }
    if sqlite3_prepare_v2(handle, "SELECT val FROM kv WHERE k = 'branch_val'", -1, &stmt, nil) == SQLITE_OK,
       let s = stmt,
       sqlite3_step(s) == SQLITE_ROW,
       let cstr = sqlite3_column_text(s, 0) {
        return String(cString: cstr)
    }
    return nil
}

func writeSQLiteVal(path: String, value: String) -> Bool {
    var db: OpaquePointer?
    guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK,
          let handle = db else {
        if let h = db { sqlite3_close(h) }
        return false
    }
    defer { sqlite3_close(handle) }
    guard sqlite3_exec(handle, "PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, val TEXT);", nil, nil, nil) == SQLITE_OK else {
        return false
    }
    var stmt: OpaquePointer?
    defer { if let s = stmt { sqlite3_finalize(s) } }
    let sql = "INSERT OR REPLACE INTO kv (k, val) VALUES ('branch_val', ?1);"
    guard sqlite3_prepare_v2(handle, sql, -1, &stmt, nil) == SQLITE_OK, let s = stmt else {
        return false
    }
    let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    sqlite3_bind_text(s, 1, value, -1, SQLITE_TRANSIENT)
    return sqlite3_step(s) == SQLITE_DONE
}

// 1. Observe state BEFORE writing anything (no UserDefaults.synchronize() call!).
let observedUD = UserDefaults.standard.string(forKey: "XCLoomAppAuthoredKey")
let observedDateTs: Any = (UserDefaults.standard.object(forKey: "XCLoomFractionalDate") as? Date)?.timeIntervalSince1970 ?? NSNull()
let observedNaNIsNaN = (UserDefaults.standard.object(forKey: "XCLoomNaNVal") as? Double)?.isNaN ?? false
let suiteDefaults = UserDefaults(suiteName: suiteName)
let observedSuite = suiteDefaults?.string(forKey: "XCLoomSuiteKey")
let observedDoc = (try? String(contentsOf: docFile, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
let observedSQL = readSQLiteVal(path: dbFile.path)

// 2. Write state directly from Swift WITHOUT calling synchronize():
//    - First launch for a branch writes v1 (including fractional-second Date 1234567890.5,
//      Double.nan, and UserDefaults(suiteName:)).
//    - Second launch for a branch (when observedUD ends with :v1) updates BOTH standard & suite to v2!
var writtenVersion: String? = nil
if observedUD == nil {
    UserDefaults.standard.set("app-ud:\(branchId):v1", forKey: "XCLoomAppAuthoredKey")
    UserDefaults.standard.set(Date(timeIntervalSince1970: 1234567890.5), forKey: "XCLoomFractionalDate")
    UserDefaults.standard.set(Double.nan, forKey: "XCLoomNaNVal")
    suiteDefaults?.set("app-suite:\(branchId):v1", forKey: "XCLoomSuiteKey")
    try? "app-doc:\(branchId)\n".write(to: docFile, atomically: true, encoding: .utf8)
    _ = writeSQLiteVal(path: dbFile.path, value: "app-sql:\(branchId)")
    writtenVersion = "v1"
} else if observedUD == "app-ud:\(branchId):v1" {
    UserDefaults.standard.set("app-ud:\(branchId):v2", forKey: "XCLoomAppAuthoredKey")
    suiteDefaults?.set("app-suite:\(branchId):v2", forKey: "XCLoomSuiteKey")
    writtenVersion = "v2"
}

let pid = ProcessInfo.processInfo.processIdentifier
var report: [String: Any] = [
    "branch_id": branchId,
    "pid": pid,
    "written_version": writtenVersion ?? NSNull(),
    "observed_user_defaults": observedUD ?? NSNull(),
    "observed_date_ts": observedDateTs,
    "observed_nan_is_nan": observedNaNIsNaN,
    "observed_suite_defaults": observedSuite ?? NSNull(),
    "observed_doc": observedDoc ?? NSNull(),
    "observed_sqlite": observedSQL ?? NSNull(),
]
if let data = try? JSONSerialization.data(withJSONObject: report, options: []) {
    let obsFile = stageURL.appendingPathComponent("app-observed-\(pid).json")
    try? data.write(to: obsFile, options: .atomic)
}

CFRunLoopRunInMode(.defaultMode, 30.0, false)
"#,
    )
    .expect("write main.swift");

    let entitlements_plist = work_dir.join("oracle.entitlements");
    fs::write(
        &entitlements_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>group.dev.xcloom.branch.switch.oracle</string>
    </array>
</dict>
</plist>
"#,
    )
    .expect("write oracle.entitlements");

    // Mirror Xcode Simulator builds: embed entitlements ONLY into Mach-O `__TEXT,__entitlements`
    // via `-sectcreate` and sign ad-hoc WITHOUT `--entitlements` (so codesign's own entitlements
    // blob is empty, proving XCLoom reads Mach-O `__TEXT,__entitlements`!).
    let bin = app_dir.join("BranchSwitchOracleApp");
    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-target",
            &target,
            "-sdk",
            &sdk_path,
            "-O",
            "-lsqlite3",
            "-Xlinker",
            "-sectcreate",
            "-Xlinker",
            "__TEXT",
            "-Xlinker",
            "__entitlements",
            "-Xlinker",
        ])
        .arg(&entitlements_plist)
        .arg("-o")
        .arg(&bin)
        .arg(&swift_src)
        .output()
        .expect("compile Swift positive-control sim oracle app");
    assert!(
        compile.status.success(),
        "failed compiling Swift sim oracle app: stdout={} stderr={}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );
    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("ad-hoc codesign sim oracle app (without --entitlements)");
    assert!(
        sign.status.success(),
        "codesign failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );
    app_dir
}

fn compile_missing_dep_gamma_patch(work_dir: &Path) -> PathBuf {
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("sdk path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = host_simulator_arch().expect("host arch");
    let target = format!("{arch}-apple-ios17.0-simulator");

    // Compile a temporary dependency dylib, link gamma against it via an absolute install_name,
    // then delete the dependency so dlopen inside the simulator deterministically fails!
    let missing_dep = work_dir.join("libMissingRollbackDep.dylib");
    let dep_c = work_dir.join("dep.c");
    fs::write(&dep_c, "int xcloom_missing_dep_sym(void) { return 7; }\n").expect("write dep.c");
    let dep_compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-target",
            &target,
            "-isysroot",
            &sdk_path,
            "-install_name",
        ])
        .arg(&missing_dep)
        .args(["-o"])
        .arg(&missing_dep)
        .arg(&dep_c)
        .output()
        .expect("compile temp dep dylib");
    assert!(dep_compile.status.success());

    let gamma_c = work_dir.join("gamma_broken.c");
    fs::write(
        &gamma_c,
        r#"
extern int xcloom_missing_dep_sym(void);
__attribute__((visibility("default"), used))
const char xcloom_patch_branch_tag[] = "XCLOOM_PATCH_BRANCH_ID=branch-gamma";
__attribute__((visibility("default"), used))
const char *xcloom_branch_id(void) { return "branch-gamma"; }
__attribute__((visibility("default"), used))
int xcloom_gamma_entry(void) { return xcloom_missing_dep_sym(); }
"#,
    )
    .expect("write gamma_broken.c");

    let gamma_dylib = work_dir.join("libPatchGammaBroken.dylib");
    let gamma_compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-target",
            &target,
            "-isysroot",
            &sdk_path,
            "-o",
        ])
        .arg(&gamma_dylib)
        .arg(&gamma_c)
        .arg(&missing_dep)
        .output()
        .expect("compile broken gamma dylib");
    assert!(
        gamma_compile.status.success(),
        "failed compiling broken gamma dylib: {}",
        String::from_utf8_lossy(&gamma_compile.stderr)
    );
    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&gamma_dylib)
        .output()
        .expect("sign broken gamma dylib");
    assert!(sign.status.success());

    // Delete the dependency library so dyld_sim fails dlopen at runtime!
    fs::remove_file(&missing_dep).expect("remove missing dep");
    gamma_dylib
}

#[test]
fn live_sim_rollback_on_dlopen_failure_full_app_support_isolation_and_additive_timing() {
    let td = tempfile::tempdir().expect("tempdir");
    let bundle_id = "dev.xcloom.branch.switch.oracle";
    let app_bundle = build_swift_positive_control_sim_app(td.path(), bundle_id);

    let runtime_dylib = td.path().join("libXCLoomBranchRuntime.dylib");
    let build_rt = Command::new(xcloom_bin())
        .args([
            "branches",
            "build-runtime",
            "--platform",
            "ios-simulator",
            "--out",
        ])
        .arg(&runtime_dylib)
        .arg("--json")
        .output()
        .expect("build runtime");
    assert!(build_rt.status.success());

    // The patch rebinds one method of the app's BranchOracleProbe class: a patch that rebinds
    // nothing is rejected by the branch runtime.
    let alpha_patch = td.path().join("libPatchAlpha.dylib");
    compile_ios_simulator_objc_dylib(
        r#"
#import <Foundation/Foundation.h>
__attribute__((visibility("default"), used))
const char xcloom_patch_branch_tag[] = "XCLOOM_PATCH_BRANCH_ID=branch-alpha";
__attribute__((visibility("default"), used))
const char *xcloom_branch_id(void) { return "branch-alpha"; }
__attribute__((visibility("default"), used))
const char *xcloom_branch_marker(void) { return "oracle:branch-alpha"; }
@interface XCLoomBranchPatch_BranchOracleProbe : NSObject
@end
@implementation XCLoomBranchPatch_BranchOracleProbe
- (NSString *)label { return @"branch-alpha"; }
@end
"#,
        &alpha_patch,
        &["Foundation"],
    )
    .expect("compile alpha patch");

    // The patch rebinds one method of the app's BranchOracleProbe class: a patch that rebinds
    // nothing is rejected by the branch runtime.
    let beta_patch = td.path().join("libPatchBeta.dylib");
    compile_ios_simulator_objc_dylib(
        r#"
#import <Foundation/Foundation.h>
__attribute__((visibility("default"), used))
const char xcloom_patch_branch_tag[] = "XCLOOM_PATCH_BRANCH_ID=branch-beta";
__attribute__((visibility("default"), used))
const char *xcloom_branch_id(void) { return "branch-beta"; }
__attribute__((visibility("default"), used))
const char *xcloom_branch_marker(void) { return "oracle:branch-beta"; }
@interface XCLoomBranchPatch_BranchOracleProbe : NSObject
@end
@implementation XCLoomBranchPatch_BranchOracleProbe
- (NSString *)label { return @"branch-beta"; }
@end
"#,
        &beta_patch,
        &["Foundation"],
    )
    .expect("compile beta patch");

    let gamma_broken = compile_missing_dep_gamma_patch(td.path());

    // Boot ONE uncontested Shutdown iPhone simulator via SimBootGuard (the canonical boot resolver),
    // honoring XCLOOM_ORACLE_SIM_UDID if set and skipping any concurrently booted simulator.
    let udid: String;
    {
        let boot_guard = boot_oracle_simulator();
        udid = boot_guard.udid().to_string();
        let install = Command::new("/usr/bin/xcrun")
            .args(["simctl", "install", boot_guard.udid()])
            .arg(&app_bundle)
            .output()
            .expect("simctl install");
        assert!(install.status.success());
        let _uninstall_guard = SimAppUninstallGuard {
            udid: boot_guard.udid().to_string(),
            bundle_id: bundle_id.to_string(),
        };

        let store_dir = td.path().join("store");

        let read_app_obs = |container: &Path, pid: u64| -> Value {
            let obs_path = container
                .join("tmp/xcloom-branch")
                .join(format!("app-observed-{pid}.json"));
            let raw = fs::read_to_string(&obs_path).unwrap_or_else(|e| {
                panic!(
                    "expected Swift positive-control observation at {}: {e}",
                    obs_path.display()
                )
            });
            serde_json::from_str(&raw).expect("valid app-observed JSON")
        };

        // Step 1: Switch -> branch-alpha; Swift app writes UserDefaults (NO synchronize()!),
        // SQLite WAL in Library/Application Support, and Documents/app-note.txt.
        let sw1 = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--branch",
                "branch-alpha",
                "--store",
            ])
            .arg(&store_dir)
            .args(["--runtime-dylib"])
            .arg(&runtime_dylib)
            .args(["--patch-dylib"])
            .arg(&alpha_patch)
            .arg("--json")
            .output()
            .expect("switch-sim alpha");
        assert!(
            sw1.status.success(),
            "switch 1 failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sw1.stdout),
            String::from_utf8_lossy(&sw1.stderr)
        );
        let j1: Value = serde_json::from_slice(&sw1.stdout).expect("valid sw1 JSON");
        assert_eq!(j1["ok"], true);
        assert_eq!(j1["switch_mode"], "simulator_cold_relaunch");
        assert_eq!(j1["ready_evidence"]["event"], "branch_ready");
        assert_eq!(j1["shared_not_isolated"]["app_groups_status"], "known");
        assert_eq!(
            j1["shared_not_isolated"]["app_groups"],
            serde_json::json!(["group.dev.xcloom.branch.switch.oracle"]),
            "expected App Group entitlement from Mach-O __TEXT,__entitlements in shared_not_isolated.app_groups: {j1}"
        );
        let sum1 = j1["prepare_sim_ms"].as_u64().unwrap()
            + j1["save_outgoing_ms"].as_u64().unwrap()
            + j1["hydrate_incoming_ms"].as_u64().unwrap()
            + j1["launch_to_first_runloop_ms"].as_u64().unwrap()
            + j1["verify_ms"].as_u64().unwrap();
        assert_eq!(
            sum1,
            j1["total_switch_ms"].as_u64().unwrap(),
            "timing phases must sum exactly to total_switch_ms: {j1}"
        );

        let container = PathBuf::from(j1["container_path"].as_str().unwrap());
        let obs1 = read_app_obs(&container, j1["pid"].as_u64().unwrap());
        assert!(
            obs1["observed_user_defaults"].is_null(),
            "fresh alpha UD must be null: {obs1}"
        );
        assert!(
            obs1["observed_date_ts"].is_null(),
            "fresh alpha Date must be null: {obs1}"
        );
        assert_eq!(
            obs1["observed_nan_is_nan"], false,
            "fresh alpha NaN must be false: {obs1}"
        );
        assert!(
            obs1["observed_suite_defaults"].is_null(),
            "fresh alpha suite must be null: {obs1}"
        );
        assert!(
            obs1["observed_doc"].is_null(),
            "fresh alpha doc must be null: {obs1}"
        );
        assert!(
            obs1["observed_sqlite"].is_null(),
            "fresh alpha sqlite must be null: {obs1}"
        );
        assert_eq!(obs1["written_version"], "v1");

        // Step 2a (Required #1 + #3 + #488): Same-branch switch alpha -> alpha MUST preserve
        // standard UserDefaults, fractional-second Date (1234567890.5), UserDefaults(suiteName:),
        // SQLite WAL, and Documents (written without synchronize()), and then app updates both
        // standard & suite to v2 without synchronize()!
        let sw1_same = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--branch",
                "branch-alpha",
                "--store",
            ])
            .arg(&store_dir)
            .args(["--runtime-dylib"])
            .arg(&runtime_dylib)
            .args(["--patch-dylib"])
            .arg(&alpha_patch)
            .arg("--json")
            .output()
            .expect("switch-sim alpha -> alpha (v1)");
        assert!(
            sw1_same.status.success(),
            "alpha -> alpha (v1) switch failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sw1_same.stdout),
            String::from_utf8_lossy(&sw1_same.stderr)
        );
        let j1_same: Value = serde_json::from_slice(&sw1_same.stdout).expect("valid sw1_same JSON");
        let obs1_same = read_app_obs(&container, j1_same["pid"].as_u64().unwrap());
        assert_eq!(
            obs1_same["observed_user_defaults"], "app-ud:branch-alpha:v1",
            "alpha -> alpha LOST standard UserDefaults written without synchronize()! obs={obs1_same}"
        );
        let ts1 = obs1_same["observed_date_ts"]
            .as_f64()
            .expect("fractional Date timestamp must survive alpha -> alpha");
        assert!(
            (ts1 - 1234567890.5).abs() < 0.0001,
            "Date fractional second .5 was truncated! got {ts1} (obs={obs1_same})"
        );
        assert_eq!(
            obs1_same["observed_nan_is_nan"], true,
            "Double.nan in UserDefaults failed bit-equal readback or was lost on alpha -> alpha! obs={obs1_same}"
        );
        assert_eq!(
            obs1_same["observed_suite_defaults"], "app-suite:branch-alpha:v1",
            "alpha -> alpha LOST UserDefaults(suiteName:) written without synchronize()! obs={obs1_same}"
        );
        assert_eq!(obs1_same["observed_doc"], "app-doc:branch-alpha");
        assert_eq!(obs1_same["observed_sqlite"], "app-sql:branch-alpha");
        assert_eq!(obs1_same["written_version"], "v2");

        // Step 2b: Second consecutive alpha -> alpha proves unsynced v1 -> v2 mutation on BOTH
        // standard and UserDefaults(suiteName:) survives!
        let sw1_same2 = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--branch",
                "branch-alpha",
                "--store",
            ])
            .arg(&store_dir)
            .args(["--runtime-dylib"])
            .arg(&runtime_dylib)
            .args(["--patch-dylib"])
            .arg(&alpha_patch)
            .arg("--json")
            .output()
            .expect("switch-sim alpha -> alpha (v2)");
        assert!(
            sw1_same2.status.success(),
            "alpha -> alpha (v2) switch failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sw1_same2.stdout),
            String::from_utf8_lossy(&sw1_same2.stderr)
        );
        let j1_same2: Value =
            serde_json::from_slice(&sw1_same2.stdout).expect("valid sw1_same2 JSON");
        let obs1_same2 = read_app_obs(&container, j1_same2["pid"].as_u64().unwrap());
        assert_eq!(
            obs1_same2["observed_user_defaults"], "app-ud:branch-alpha:v2",
            "alpha -> alpha LOST updated v2 standard UserDefaults! obs={obs1_same2}"
        );
        assert_eq!(
            obs1_same2["observed_suite_defaults"], "app-suite:branch-alpha:v2",
            "alpha -> alpha LOST updated v2 UserDefaults(suiteName:)! obs={obs1_same2}"
        );

        // Also drop an alpha-only file in Library/Application Support to test full-tree isolation.
        fs::write(
            container.join("Library/Application Support/xcl-alpha-only.db"),
            b"alpha-only-bytes",
        )
        .unwrap();

        // Step 3: Attempt switch alpha -> gamma with broken dependent library.
        // MUST fail non-zero, state rollback to branch-alpha (pid: 0), AND restore container + cfprefsd!
        let sw_fail = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--branch",
                "branch-gamma",
                "--store",
            ])
            .arg(&store_dir)
            .args(["--runtime-dylib"])
            .arg(&runtime_dylib)
            .args(["--patch-dylib"])
            .arg(&gamma_broken)
            .arg("--json")
            .output()
            .expect("switch-sim broken gamma");
        assert!(
            !sw_fail.status.success(),
            "broken dependent library dylib MUST fail switch-sim"
        );
        let fail_out = format!(
            "{}{}",
            String::from_utf8_lossy(&sw_fail.stdout),
            String::from_utf8_lossy(&sw_fail.stderr)
        );
        assert!(
            fail_out.contains("rolled back to branch-alpha; app stopped (pid: 0)"),
            "expected explicit rollback message on failed switch, got: {fail_out}"
        );
        let active_after_fail: Value = serde_json::from_str(
            &fs::read_to_string(store_dir.join("active_branch.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(active_after_fail["state"], "active");
        assert_eq!(active_after_fail["branch_id"], "branch-alpha");
        assert_eq!(active_after_fail["pid"], 0);
        assert_eq!(
            fs::read(container.join("Library/Application Support/xcl-alpha-only.db")).unwrap(),
            b"alpha-only-bytes"
        );

        // Step 4: Switch cleanly alpha -> beta; beta MUST observe ZERO alpha standard/Date/suite/SQLite/Documents!
        let sw_beta = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--branch",
                "branch-beta",
                "--store",
            ])
            .arg(&store_dir)
            .args(["--runtime-dylib"])
            .arg(&runtime_dylib)
            .args(["--patch-dylib"])
            .arg(&beta_patch)
            .arg("--json")
            .output()
            .expect("switch-sim beta");
        assert!(
            sw_beta.status.success(),
            "switch to beta failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sw_beta.stdout),
            String::from_utf8_lossy(&sw_beta.stderr)
        );
        let j_beta: Value = serde_json::from_slice(&sw_beta.stdout).expect("valid sw_beta JSON");
        let obs_beta = read_app_obs(&container, j_beta["pid"].as_u64().unwrap());
        assert!(
            obs_beta["observed_user_defaults"].is_null(),
            "branch-alpha UserDefaults leaked into branch-beta! obs={obs_beta}"
        );
        assert!(
            obs_beta["observed_date_ts"].is_null(),
            "branch-alpha fractional Date leaked into branch-beta! obs={obs_beta}"
        );
        assert_eq!(
            obs_beta["observed_nan_is_nan"], false,
            "branch-alpha Double.nan leaked into branch-beta! obs={obs_beta}"
        );
        assert!(
            obs_beta["observed_suite_defaults"].is_null(),
            "branch-alpha UserDefaults(suiteName:) leaked into branch-beta! obs={obs_beta}"
        );
        assert!(
            obs_beta["observed_doc"].is_null(),
            "branch-alpha Documents leaked into branch-beta! obs={obs_beta}"
        );
        assert!(
            obs_beta["observed_sqlite"].is_null(),
            "branch-alpha SQLite leaked into branch-beta! obs={obs_beta}"
        );
        assert!(
            !container
                .join("Library/Application Support/xcl-alpha-only.db")
                .exists(),
            "xcl-alpha-only.db leaked into branch-beta!"
        );
        fs::write(
            container.join("Library/Application Support/xcl-beta-only.db"),
            b"beta-only-bytes",
        )
        .unwrap();

        // Step 5: Switch back beta -> alpha; alpha MUST observe its exact v2 standard + suite
        // UserDefaults, fractional-second Date (1234567890.5), SQLite WAL, Documents, and
        // xcl-alpha-only.db, with ZERO beta leakage!
        let sw_alpha_back = Command::new(xcloom_bin())
            .args([
                "branches",
                "switch-sim",
                "--udid",
                boot_guard.udid(),
                "--bundle-id",
                bundle_id,
                "--branch",
                "branch-alpha",
                "--store",
            ])
            .arg(&store_dir)
            .args(["--runtime-dylib"])
            .arg(&runtime_dylib)
            .args(["--patch-dylib"])
            .arg(&alpha_patch)
            .arg("--json")
            .output()
            .expect("switch-sim back to alpha");
        assert!(
            sw_alpha_back.status.success(),
            "switch back to alpha failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sw_alpha_back.stdout),
            String::from_utf8_lossy(&sw_alpha_back.stderr)
        );
        let j_alpha_back: Value =
            serde_json::from_slice(&sw_alpha_back.stdout).expect("valid sw_alpha_back JSON");
        let obs_alpha_back = read_app_obs(&container, j_alpha_back["pid"].as_u64().unwrap());
        assert_eq!(
            obs_alpha_back["observed_user_defaults"], "app-ud:branch-alpha:v2",
            "beta -> alpha LOST v2 standard UserDefaults! obs={obs_alpha_back}"
        );
        let ts_back = obs_alpha_back["observed_date_ts"]
            .as_f64()
            .expect("fractional Date timestamp must survive beta -> alpha");
        assert!(
            (ts_back - 1234567890.5).abs() < 0.0001,
            "Date fractional second .5 lost on beta -> alpha! got {ts_back} (obs={obs_alpha_back})"
        );
        assert_eq!(
            obs_alpha_back["observed_nan_is_nan"], true,
            "Double.nan lost on beta -> alpha! obs={obs_alpha_back}"
        );
        assert_eq!(
            obs_alpha_back["observed_suite_defaults"], "app-suite:branch-alpha:v2",
            "beta -> alpha LOST v2 UserDefaults(suiteName:)! obs={obs_alpha_back}"
        );
        assert_eq!(obs_alpha_back["observed_doc"], "app-doc:branch-alpha");
        assert_eq!(obs_alpha_back["observed_sqlite"], "app-sql:branch-alpha");
        assert_eq!(
            fs::read(container.join("Library/Application Support/xcl-alpha-only.db")).unwrap(),
            b"alpha-only-bytes"
        );
        assert!(
            !container
                .join("Library/Application Support/xcl-beta-only.db")
                .exists(),
            "xcl-beta-only.db leaked back into branch-alpha!"
        );

        let stage_entries: Vec<String> = fs::read_dir(container.join("tmp/xcloom-branch"))
            .unwrap()
            .filter_map(|e| e.ok().and_then(|ent| ent.file_name().into_string().ok()))
            .collect();
        // Active runtime + patch + switch JSONL + single app-observed-<pid>.json = 4 files (no stale leftovers).
        assert_eq!(
            stage_entries.len(),
            4,
            "tmp/xcloom-branch/ should hold only active runtime + patch + switch JSONL + app-observed JSON, got: {stage_entries:?}"
        );

        // Step 5b (T1 readback mismatch verification): Tamper live cfprefsd for `bundle_id`
        // and verify `verify_sim_user_defaults_readback_matches` catches the exact drifted key.
        let alpha_saved_plist = store_dir
            .join("branches/branch-alpha/Library/Preferences")
            .join(format!("{bundle_id}.plist"));
        assert!(alpha_saved_plist.is_file());
        verify_sim_user_defaults_readback_matches(
            &alpha_saved_plist,
            boot_guard.udid(),
            bundle_id,
            &container,
        )
        .expect("untampered live cfprefsd must match saved alpha plist (including Double.nan)");
        let container_domain_plist = container
            .join("Library/Preferences")
            .join(format!("{bundle_id}.plist"));
        let tamper = Command::new("/usr/bin/xcrun")
            .args(["simctl", "spawn", boot_guard.udid(), "defaults", "write"])
            .arg(&container_domain_plist)
            .args(["XCLoomTamper", "-string", "changed"])
            .output()
            .expect("defaults write tamper");
        assert!(tamper.status.success());
        let readback_err = verify_sim_user_defaults_readback_matches(
            &alpha_saved_plist,
            boot_guard.udid(),
            bundle_id,
            &container,
        )
        .unwrap_err();
        let readback_msg = format!("{readback_err:#}");
        assert!(
            readback_msg.contains("readback content mismatch")
                && readback_msg.contains("XCLoomTamper"),
            "expected live cfprefsd readback mismatch on XCLoomTamper, got: {readback_msg}"
        );

        // Step 6 (Required #5): CLI clean-store --dry-run + real cleanup against the real store.
        let clean_dry = Command::new(xcloom_bin())
            .args(["branches", "clean-store", "--store"])
            .arg(&store_dir)
            .args(["--dry-run", "--json"])
            .output()
            .expect("clean-store --dry-run");
        assert!(clean_dry.status.success());
        let dry_json: Value =
            serde_json::from_slice(&clean_dry.stdout).expect("clean-store dry JSON");
        assert_eq!(dry_json["dry_run"], true);
        assert!(dry_json["files_to_remove"].as_u64().unwrap() > 0);
        assert!(store_dir.is_dir());

        let clean_real = Command::new(xcloom_bin())
            .args(["branches", "clean-store", "--store"])
            .arg(&store_dir)
            .arg("--json")
            .output()
            .expect("clean-store real");
        assert!(clean_real.status.success());
        let real_json: Value =
            serde_json::from_slice(&clean_real.stdout).expect("clean-store JSON");
        assert_eq!(real_json["ok"], true);
        assert!(real_json["removed_files"].as_u64().unwrap() > 0);
        assert!(!store_dir.exists());
    }

    // Confirm SimBootGuard shut down our simulator cleanly.
    let still_booted = list_sim_devices(true).expect("list booted");
    assert!(
        !still_booted
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid)),
        "SimBootGuard failed to shut down {udid}"
    );
}
