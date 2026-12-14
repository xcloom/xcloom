//! T1 hosted-test (`simctl launch --console --terminate-running-process` + `DYLD_INSERT_LIBRARIES`)
//! parity oracle comparing Direct `xcloom test` against native `xcodebuild test` on an iOS
//! Simulator for:
//!
//! 1. Data container path (`NSHomeDirectory()` and `Documents` inside `/Containers/Data/Application/`),
//! 2. Foreground scene & key window (`UIApplication.shared.connectedScenes`, `keyWindow`),
//! 3. Core Data SQLite persistent store write/save/fetch inside the app container,
//! 4. Keychain (`SecItemAdd` / `SecItemCopyMatching` / `SecItemDelete`).
//!
//! Also verifies structured outcome classification (zero-match, assertion failure, and early host
//! process exit must never be misclassified as pass even though `simctl launch --console` exits 0).
//!
//! Simulator isolation: `SimLeaseGuard::acquire_from_env()` honors `XCLOOM_SIM_UDID` when set
//! (otherwise acquires an available `Shutdown` iPhone simulator), routes boots through
//! `sim-boot` / `XCLOOM_SIM_BOOT_CMD`, refuses already-booted simulators, uninstalls
//! `HostedParityApp` before shutting down, and shuts down the simulator on `Drop`.
//!
//! Clean-target repro command:
//! ```text
//! cargo build -p xcloom-sim --bin xcloom-sim-lease-helper \
//!   && cargo build -p xcloom-core --bin xcloom-process-watchdog \
//!   && XCLOOM_SIM_UDID=<SHUTDOWN_UDID> cargo test -p xcloom-direct \
//!      --features oracle-tests --test direct_hosted_test_parity_oracle -- --nocapture
//! ```

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use xcloom_core::config::ApplePlatform;
use xcloom_core::process_guard::output_within;
use xcloom_direct::{
    run_direct_test_suite, DirectTestRunOptions, LinuxProjectKind, MacosDirectTestBuildOptions,
};
use xcloom_sim::storekit::stage_storekit_configuration_required;
use xcloom_sim::SimLeaseGuard;

const HOSTED_PARITY_BUNDLE_ID: &str = "dev.xcloom.fixture.HostedParityApp";
const XCODEBUILD_TEST_TIMEOUT: Duration = Duration::from_secs(300);

struct SimAppUninstallGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for SimAppUninstallGuard {
    fn drop(&mut self) {
        let _ = Command::new("xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn utf8_tail(s: &str, max_chars: usize) -> &str {
    match s.char_indices().rev().nth(max_chars.saturating_sub(1)) {
        Some((idx, _)) => &s[idx..],
        None => s,
    }
}

#[derive(Debug, Deserialize)]
struct HostedParityProbe {
    main_bundle_id: String,
    home_in_app_data_container: bool,
    docs_in_app_data_container: bool,
    docs_writable: bool,
    app_state: i64,
    did_finish_launching_count: usize,
    connected_scenes_count: usize,
    foreground_active_scene_count: usize,
    has_key_window: bool,
    core_data_sqlite_ok: bool,
    core_data_error: String,
    keychain_add_status: i32,
    keychain_fetch_status: i32,
    keychain_roundtrip_ok: bool,
}

fn fixture_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/hosted-test-parity")
}

fn copy_fixture_and_generate_xcodeproj(dst: &Path) {
    let src = fixture_src_dir();
    assert!(src.is_dir(), "missing fixture dir {}", src.display());
    let cp = Command::new("/bin/cp")
        .args(["-a"])
        .arg(&src)
        .arg(dst)
        .output()
        .expect("cp -a hosted-test-parity fixture");
    assert!(
        cp.status.success(),
        "cp -a failed: {}",
        String::from_utf8_lossy(&cp.stderr)
    );
    let generated = Command::new("xcodegen")
        .args(["generate", "--quiet"])
        .current_dir(dst)
        .output()
        .expect("xcodegen must be installed for hosted-test parity oracle");
    assert!(
        generated.status.success(),
        "xcodegen generate failed:\n{}",
        String::from_utf8_lossy(&generated.stderr)
    );
}

fn extract_parity_probe(output: &str, label: &str) -> HostedParityProbe {
    for line in output.lines() {
        if let Some(pos) = line.find("HOSTED_PARITY_JSON=") {
            let json_str = line[pos + "HOSTED_PARITY_JSON=".len()..].trim();
            return serde_json::from_str(json_str).unwrap_or_else(|e| {
                panic!("{label}: failed to parse HOSTED_PARITY_JSON ({json_str:?}): {e}")
            });
        }
    }
    panic!("{label}: HOSTED_PARITY_JSON marker missing from test output:\n{output}");
}

#[test]
fn hosted_ios_test_direct_simctl_launch_vs_xcodebuild_parity_oracle() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo = td.path().join("HostedParityApp");
    copy_fixture_and_generate_xcodeproj(&repo);

    // Honors `XCLOOM_SIM_UDID` when set, routes through `sim-boot` when on PATH, refuses
    // already-booted simulators, and shuts down the simulator we booted on Drop.
    let boot_guard = SimLeaseGuard::acquire_from_env()
        .unwrap_or_else(|e| panic!("SimLeaseGuard failed to acquire Shutdown simulator: {e:#}"));
    let udid = boot_guard.udid().to_string();
    // Declared after `boot_guard` so Rust drops it first (uninstalls while simulator is still up).
    let _uninstall_guard = SimAppUninstallGuard {
        udid: udid.clone(),
        bundle_id: HOSTED_PARITY_BUNDLE_ID.to_string(),
    };

    // 1. Run Direct Engine hosted `xcloom test` (`simctl launch --console --terminate-running-process`
    //    + `DYLD_INSERT_LIBRARIES` + structured status file capture).
    let mut opts = MacosDirectTestBuildOptions::new(
        &repo,
        td.path().join("direct-work"),
        td.path().join("direct-cache"),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("HostedParityApp".to_string());
    opts.allow_run_scripts = true;

    let direct_cold_t0 = Instant::now();
    let run_opts = DirectTestRunOptions::default()
        .with_sim_udid(Some(&udid))
        .with_storekit_stager(stage_storekit_configuration_required);
    let direct_run = run_direct_test_suite(&opts, &run_opts)
        .expect("Direct Engine hosted iOS xctest run must execute");
    let direct_cold_ms = direct_cold_t0.elapsed().as_millis();
    assert_eq!(
        direct_run.host_launch.as_deref(),
        Some("launch"),
        "hosted iOS Simulator run must report host_launch=\"launch\":\n{}",
        direct_run.output
    );
    assert!(
        direct_run.ok && direct_run.passed >= 1 && direct_run.failed == 0,
        "Direct Engine hosted test failed:\n{}",
        direct_run.output
    );
    let direct_probe = extract_parity_probe(&direct_run.output, "direct");

    // 1b. Second (warm-build) Direct hosted run measures steady-state `simctl launch` execution.
    let direct_warm_t0 = Instant::now();
    let direct_warm = run_direct_test_suite(&opts, &run_opts)
        .expect("Direct Engine warm hosted iOS xctest run must execute");
    let direct_warm_ms = direct_warm_t0.elapsed().as_millis();
    assert_eq!(direct_warm.host_launch.as_deref(), Some("launch"));
    assert!(
        direct_warm.ok && direct_warm.passed >= 1 && direct_warm.failed == 0,
        "Direct Engine warm hosted test failed:\n{}",
        direct_warm.output
    );

    // 2. Run native `xcodebuild test` against the same booted simulator.
    let xb_dd = td.path().join("xcodebuild-dd");
    fs::create_dir_all(&xb_dd).unwrap();
    let mut xb_cmd = Command::new("xcodebuild");
    xb_cmd
        .args([
            "test",
            "-project",
            "HostedParityApp.xcodeproj",
            "-scheme",
            "HostedParityApp",
            "-configuration",
            "Debug",
            "-destination",
            &format!("platform=iOS Simulator,id={udid}"),
            "-derivedDataPath",
        ])
        .arg(&xb_dd)
        .args([
            "CODE_SIGNING_ALLOWED=YES",
            "CODE_SIGN_IDENTITY=-",
            "ARCHS=arm64",
            "ONLY_ACTIVE_ARCH=YES",
        ])
        .current_dir(&repo);
    let xb_t0 = Instant::now();
    let xb_out = output_within(xb_cmd, XCODEBUILD_TEST_TIMEOUT, true, "xcodebuild test")
        .unwrap_or_else(|e| panic!("xcodebuild test execution/timeout failed: {e:#}"));
    let xb_ms = xb_t0.elapsed().as_millis();
    let xb_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&xb_out.stdout),
        String::from_utf8_lossy(&xb_out.stderr)
    );
    assert!(
        xb_out.status.success(),
        "xcodebuild test failed (rc={:?}):\n{}",
        xb_out.status.code(),
        utf8_tail(&xb_combined, 4000)
    );
    let xcode_probe = extract_parity_probe(&xb_combined, "xcodebuild");

    eprintln!(
        "=== Hosted-Test Parity Comparison (udid={udid}, host_launch={:?}, direct_cold_ms={direct_cold_ms}, direct_warm_ms={direct_warm_ms}, xcodebuild_ms={xb_ms}) ===\n\
         direct:     {direct_probe:#?}\n\
         xcodebuild: {xcode_probe:#?}",
        direct_run.host_launch
    );

    // Core invariants both paths MUST satisfy:
    assert_eq!(direct_probe.main_bundle_id, HOSTED_PARITY_BUNDLE_ID);
    assert_eq!(direct_probe.main_bundle_id, xcode_probe.main_bundle_id);
    assert!(
        direct_probe.docs_writable,
        "direct Documents must be writable"
    );
    assert!(
        xcode_probe.docs_writable,
        "xcodebuild Documents must be writable"
    );
    assert!(
        direct_probe.core_data_sqlite_ok,
        "direct Core Data SQLite failed: {}",
        direct_probe.core_data_error
    );
    assert!(
        xcode_probe.core_data_sqlite_ok,
        "xcodebuild Core Data SQLite failed: {}",
        xcode_probe.core_data_error
    );
    assert!(
        direct_probe.did_finish_launching_count >= 1,
        "direct hosted test must invoke AppDelegate didFinishLaunching: {direct_probe:?}"
    );
    assert!(
        xcode_probe.did_finish_launching_count >= 1,
        "xcodebuild reference must invoke AppDelegate didFinishLaunching: {xcode_probe:?}"
    );

    // Reference `xcodebuild test` launches via SpringBoard/FrontBoard:
    // sandboxed app data container, foreground-active scene, key window, and Keychain roundtrip.
    assert!(
        xcode_probe.home_in_app_data_container && xcode_probe.docs_in_app_data_container,
        "xcodebuild reference must run inside /Containers/Data/Application/: {xcode_probe:?}"
    );
    assert_eq!(
        xcode_probe.app_state, 0,
        "xcodebuild reference should launch foreground active (0): {xcode_probe:?}"
    );
    assert!(
        xcode_probe.connected_scenes_count >= 1 && xcode_probe.foreground_active_scene_count >= 1,
        "xcodebuild reference must connect a foreground active UIWindowScene: {xcode_probe:?}"
    );
    assert!(
        xcode_probe.has_key_window,
        "xcodebuild reference must establish a keyWindow: {xcode_probe:?}"
    );
    assert!(
        xcode_probe.keychain_roundtrip_ok
            && xcode_probe.keychain_add_status == 0
            && xcode_probe.keychain_fetch_status == 0,
        "xcodebuild reference Keychain roundtrip failed (add={}, fetch={}): {xcode_probe:?}",
        xcode_probe.keychain_add_status,
        xcode_probe.keychain_fetch_status
    );

    eprintln!(
        "HOSTED_PARITY_SUMMARY host_launch={} direct_cold_ms={} direct_warm_ms={} xcodebuild_ms={} \
         direct_container=({},{}) direct_app_state={} direct_scenes=({},{}) \
         direct_key_window={} direct_keychain=({},{},{})",
        direct_run.host_launch.as_deref().unwrap_or("none"),
        direct_cold_ms,
        direct_warm_ms,
        xb_ms,
        direct_probe.home_in_app_data_container,
        direct_probe.docs_in_app_data_container,
        direct_probe.app_state,
        direct_probe.connected_scenes_count,
        direct_probe.foreground_active_scene_count,
        direct_probe.has_key_window,
        direct_probe.keychain_add_status,
        direct_probe.keychain_fetch_status,
        direct_probe.keychain_roundtrip_ok,
    );

    // All 4 hosted-test parity invariants now match `xcodebuild test` under `simctl launch`:
    // 1. Sandboxed app data container (`/Containers/Data/Application/<UUID>/`)
    assert!(
        direct_probe.home_in_app_data_container && direct_probe.docs_in_app_data_container,
        "Direct simctl launch must run inside /Containers/Data/Application/: {direct_probe:?}"
    );
    // 2. Foreground-active UIApplication + connected active UIWindowScene + keyWindow
    assert_eq!(
        direct_probe.app_state, 0,
        "Direct simctl launch must launch foreground active (0): {direct_probe:?}"
    );
    assert!(
        direct_probe.connected_scenes_count >= 1 && direct_probe.foreground_active_scene_count >= 1,
        "Direct simctl launch must connect a foreground active UIWindowScene: {direct_probe:?}"
    );
    assert!(
        direct_probe.has_key_window,
        "Direct simctl launch must establish a keyWindow: {direct_probe:?}"
    );
    // 3. Core Data SQLite store (checked above) + 4. Keychain roundtrip
    assert!(
        direct_probe.keychain_roundtrip_ok
            && direct_probe.keychain_add_status == 0
            && direct_probe.keychain_fetch_status == 0,
        "direct hosted test Keychain roundtrip failed (add={}, fetch={}): {direct_probe:?}",
        direct_probe.keychain_add_status,
        direct_probe.keychain_fetch_status
    );

    // 3. Structured outcome classification under `simctl launch --console` (which always exits 0):
    //    (a) zero-match filter must NOT pass;
    let zero_run = run_direct_test_suite(
        &opts,
        &run_opts
            .clone()
            .with_filter_csv("HostedParityTests/testDoesNotExistAtAll"),
    )
    .expect("zero-match hosted test run must execute");
    assert_eq!(zero_run.host_launch.as_deref(), Some("launch"));
    assert!(
        !zero_run.ok && zero_run.passed == 0,
        "hosted zero-match filter must fail rather than pass on simctl launch exit 0:\n{}",
        zero_run.output
    );

    //    (b) deliberate assertion failure and deliberate early host process exit (`Darwin._exit(3)`)
    //        must both report `ok == false` even though `simctl launch --console` returns exit code 0.
    //        Using `_exit(3)` exercises the exact missing-status-file -> `crashed_or_fatal` path
    //        without triggering macOS CrashReporter `.ips` popups.
    let tests_swift = repo.join("Tests/HostedParityTests.swift");
    let orig_swift = fs::read_to_string(&tests_swift).expect("read temp HostedParityTests.swift");
    let extra_cases = orig_swift
        .trim_end()
        .strip_suffix('}')
        .expect("closing brace");
    let patched_swift = format!(
        "import Darwin\n{extra_cases}\n\
         \n    func testDeliberateHostedFailure() {{\n        XCTFail(\"deliberate hosted assertion failure\")\n    }}\n\
         \n    func testDeliberateHostedEarlyExit() {{\n        Darwin._exit(3)\n    }}\n}}\n"
    );
    fs::write(&tests_swift, patched_swift).expect("write patched HostedParityTests.swift");

    let fail_run = run_direct_test_suite(
        &opts,
        &run_opts
            .clone()
            .with_filter_csv("HostedParityTests/testDeliberateHostedFailure"),
    )
    .expect("failing hosted test run must execute");
    assert_eq!(fail_run.host_launch.as_deref(), Some("launch"));
    assert!(
        !fail_run.ok && fail_run.failed >= 1,
        "hosted XCTFail must report ok=false and failed>=1:\n{}",
        fail_run.output
    );

    let early_exit_run = run_direct_test_suite(
        &opts,
        &run_opts
            .clone()
            .with_filter_csv("HostedParityTests/testDeliberateHostedEarlyExit"),
    )
    .expect("early-exit hosted test run must execute");
    assert_eq!(early_exit_run.host_launch.as_deref(), Some("launch"));
    assert!(
        !early_exit_run.ok,
        "hosted early exit must report ok=false (never trust simctl launch exit 0):\n{}",
        early_exit_run.output
    );
    assert!(
        early_exit_run
            .output
            .contains("exited early before reporting completion status"),
        "hosted early exit must append diagnostic for missing completion status:\n{}",
        early_exit_run.output
    );

    // Explicitly drop guards in order: uninstall app first, then shut down simulator.
    drop(_uninstall_guard);
    drop(boot_guard);
}
