//! Real macOS/Xcode T1 oracle tests for `xcloom feel build-probe --platform ios-simulator`,
//! App Store Guideline 2.5.2 Mach-O residue enforcement, and `xcloom sim launch-instrumented`
//! fail-closed Mach-O platform validation.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::macho::scan_macho_file_appstore_252_markers;
use xcloom_feel::{FeelAuditReport, SCROLL_JUMPS_UNAVAILABLE_REASON};
use xcloom_pack::preflight::enforce_appstore_252_hard_gate;
use xcloom_repro::{REPRO_SHIM_APPLE_FRAMEWORKS, REPRO_SHIM_APPLE_LIBRARIES, XCLOOM_REPRO_SHIM_C};
use xcloom_sim::{
    compile_ios_simulator_dylib, compile_ios_simulator_dylib_with_libraries, host_simulator_arch,
    list_sim_devices, runtime_launch::resolve_sim_app_data_container,
    telemetry::scan_and_parse_ips_crashes_in_dir, verify_ios_simulator_dylib_file,
    MachOBuildPlatform, SimLeaseGuard,
};

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

fn create_minimal_app_bundle(
    root: &Path,
    name: &str,
    embedded_dylib: &Path,
    dylib_name: &str,
) -> PathBuf {
    let app_dir = root.join(format!("{name}.app"));
    let frameworks_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&frameworks_dir).expect("create TestApp.app/Frameworks");

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>TestApp</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.preflight.testapp</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>TestApp</string>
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
</dict>
</plist>
"#;
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    // Compile a clean minimal main binary so preflight parses a real Mach-O executable.
    let main_c = root.join(format!("{name}_main.c"));
    fs::write(&main_c, "int main(void) { return 0; }\n").expect("write minimal main.c");
    let main_bin = app_dir.join("TestApp");
    let compile = Command::new("/usr/bin/clang")
        .args(["-O2", "-o"])
        .arg(&main_bin)
        .arg(&main_c)
        .output()
        .expect("compile minimal TestApp main binary");
    assert!(
        compile.status.success(),
        "failed to compile minimal main binary: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    fs::copy(embedded_dylib, frameworks_dir.join(dylib_name))
        .expect("copy compiled probe dylib into .app/Frameworks/");
    app_dir
}

#[test]
fn feel_build_probe_ios_simulator_produces_platform_7_dylib_and_fails_appstore_252_gate() {
    let td = tempfile::tempdir().expect("tempdir");
    let out_dylib = td.path().join("libXCLoomFeelProbe.dylib");

    // 1. Build real iphonesimulator libXCLoomFeelProbe.dylib via CLI.
    let out = Command::new(xcloom_bin())
        .args([
            "feel",
            "build-probe",
            "--out",
            out_dylib.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("run xcloom feel build-probe --platform ios-simulator");
    assert!(
        out.status.success(),
        "xcloom feel build-probe --platform ios-simulator failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let payload: Value =
        serde_json::from_slice(&out.stdout).expect("parse build-probe JSON stdout");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["platform"], "ios-simulator");
    assert_eq!(payload["macho_platform"], "ios_simulator");
    assert_eq!(payload["macho_platform_id"], 7);
    assert_eq!(payload["adhoc_signed"], true);
    assert!(payload["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(out_dylib.is_file());

    // 2. Verify with otool -l directly that the compiled dylib is LC_BUILD_VERSION platform 7.
    let build_ver = verify_ios_simulator_dylib_file(&out_dylib)
        .expect("compiled feel probe must verify as platform 7 IOSSIMULATOR");
    assert_eq!(build_ver.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(build_ver.platform.platform_id(), Some(7));

    // 2b. Verify with `nm -gU`, strict `nm -u` import allowlist, and `otool -l` section/dylib check
    //     on the compiled ios-simulator dylib that:
    //     - Required core hitch/body/flush symbols ARE exported (and ONLY `xcloom_feel_*` symbols).
    //     - Test-only lock-hold hook is NOT exported.
    //     - Every imported symbol (`nm -u`) belongs to the strict C/Mach/CF/dladdr allowlist
    //       (ZERO `objc_*`, `method_*`, `class_*`, `sel_*`, `dlsym`, `dlopen`, UIKit, etc.).
    //     - `otool -l` has ZERO `__objc_*` sections, ZERO `__interpose` sections, and ZERO
    //       UIKit/QuartzCore/libobjc linked libraries.
    let nm_ext = Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&out_dylib)
        .output()
        .expect("nm -gU on ios-simulator feel probe dylib");
    assert!(
        nm_ext.status.success(),
        "nm -gU failed: {}",
        String::from_utf8_lossy(&nm_ext.stderr)
    );
    let nm_ext_txt = String::from_utf8_lossy(&nm_ext.stdout);
    for required_sym in [
        "xcloom_feel_record_body_eval",
        "xcloom_feel_flush_report",
        "xcloom_feel_probe_dev_marker",
        "xcloom_feel_begin_interaction",
        "xcloom_feel_begin_idle_check",
    ] {
        assert!(
            nm_ext_txt.contains(required_sym),
            "compiled ios-simulator feel probe must export '{required_sym}'; nm -gU:\n{nm_ext_txt}"
        );
    }
    assert!(
        !nm_ext_txt.contains("xcloom_feel_test_hold_events_lock_ms"),
        "production ios-simulator feel probe must NOT export test-only hook"
    );
    assert!(
        !nm_ext_txt.contains("xcloom_feel_record_scroll_offset"),
        "production ios-simulator feel probe must NOT export scroll offset hook"
    );

    let nm_u = Command::new("/usr/bin/nm")
        .args(["-u"])
        .arg(&out_dylib)
        .output()
        .expect("nm -u on ios-simulator feel probe dylib");
    assert!(
        nm_u.status.success(),
        "nm -u failed: {}",
        String::from_utf8_lossy(&nm_u.stderr)
    );
    const ALLOWED_IMPORTS: &[&str] = &[
        // CoreFoundation RunLoop observer
        "_CFRelease",
        "_CFRunLoopAddObserver",
        "_CFRunLoopGetMain",
        "_CFRunLoopObserverCreate",
        "_CFRunLoopRemoveObserver",
        "_kCFAllocatorDefault",
        "_kCFRunLoopCommonModes",
        // Read-only dyld inspection + symbolication (NO dlsym, NO dlopen)
        "__dyld_get_image_header",
        "__dyld_get_image_name",
        "__dyld_image_count",
        "_dladdr",
        // Mach main-thread sampling
        "_mach_port_deallocate",
        "_mach_task_self_",
        "_mach_thread_self",
        "_thread_get_state",
        "_thread_resume",
        "_thread_suspend",
        // POSIX threads, clocks, signals, process lifecycle
        "_atexit",
        "___cxa_atexit",
        "_clock_gettime",
        "_clock_gettime_nsec_np",
        "_getenv",
        "_getpid",
        "_nanosleep",
        "_pthread_create",
        "_pthread_equal",
        "_pthread_get_stackaddr_np",
        "_pthread_get_stacksize_np",
        "_pthread_join",
        "_pthread_main_np",
        "_pthread_mutex_lock",
        "_pthread_mutex_unlock",
        "_pthread_self",
        "_signal",
        // C stdio / filesystem / string / compiler runtime helpers
        "___bzero",
        "___chkstk_darwin",
        "___memcpy_chk",
        "___memset_chk",
        "___snprintf_chk",
        "___stack_chk_fail",
        "___stack_chk_guard",
        "___stderrp",
        "_bzero",
        "_fclose",
        "_fflush",
        "_fopen",
        "_fprintf",
        "_fputc",
        "_fputs",
        "_memcpy",
        "_memset",
        "_rename",
        "_snprintf",
        "_strcmp",
        "_strlen",
        "_strncmp",
        "_strrchr",
        "_strstr",
        "_strtod",
        "dyld_stub_binder",
    ];
    let nm_u_txt = String::from_utf8_lossy(&nm_u.stdout);
    let imports: Vec<&str> = nm_u_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert!(
        !imports.is_empty(),
        "expected non-empty nm -u import table for compiled ios-simulator feel probe"
    );
    let disallowed_imports: Vec<&str> = imports
        .into_iter()
        .filter(|sym| !ALLOWED_IMPORTS.contains(sym))
        .collect();
    assert!(
        disallowed_imports.is_empty(),
        "compiled ios-simulator feel probe imports unallowlisted symbol(s) (must have ZERO objc_*, method_*, class_*, sel_*, dlsym, UIKit): {disallowed_imports:?}\nfull nm -u:\n{nm_u_txt}"
    );

    let otool_l = Command::new("/usr/bin/otool")
        .args(["-l"])
        .arg(&out_dylib)
        .output()
        .expect("otool -l on ios-simulator feel probe dylib");
    assert!(
        otool_l.status.success(),
        "otool -l failed: {}",
        String::from_utf8_lossy(&otool_l.stderr)
    );
    let otool_l_txt = String::from_utf8_lossy(&otool_l.stdout);
    for line in otool_l_txt.lines() {
        let trimmed = line.trim();
        if let Some(sect) = trimmed.strip_prefix("sectname ") {
            let s = sect.trim();
            assert!(
                !s.starts_with("__objc") && !s.contains("__interpose"),
                "compiled ios-simulator feel probe must NOT contain __objc_* or __interpose section, found: {s}"
            );
        }
        if let Some(rest) = trimmed.strip_prefix("name ") {
            let lib = rest.split_whitespace().next().unwrap_or("");
            assert!(
                !lib.contains("UIKit") && !lib.contains("QuartzCore") && !lib.contains("libobjc"),
                "compiled ios-simulator feel probe must NOT link UIKit/QuartzCore/libobjc, found: {lib}"
            );
        }
    }

    // 3. Verify Mach-O 2.5.2 scanner catches embedded markers even if renamed!
    let renamed_feel = td.path().join("libCustomHelper.dylib");
    fs::copy(&out_dylib, &renamed_feel).expect("copy renamed feel probe");
    let feel_findings = scan_macho_file_appstore_252_markers(&renamed_feel)
        .expect("scan renamed iphonesimulator feel probe");
    assert!(
        !feel_findings.is_empty(),
        "renamed iphonesimulator libXCLoomFeelProbe.dylib must still trigger 2.5.2 Mach-O markers"
    );
    assert!(
        feel_findings
            .iter()
            .any(|f| f.detail.contains("XCLoomFeelProbe") || f.detail.contains("xcloom_feel_")),
        "expected XCLoomFeelProbe / xcloom_feel_ marker in findings: {feel_findings:?}"
    );

    // 4. Verify iphonesimulator libXCLoomReproShim.dylib also triggers Mach-O 2.5.2 scanner even when renamed!
    let repro_dylib = td.path().join("libXCLoomReproShim.dylib");
    let compiled_repro = compile_ios_simulator_dylib_with_libraries(
        XCLOOM_REPRO_SHIM_C,
        &repro_dylib,
        REPRO_SHIM_APPLE_FRAMEWORKS,
        REPRO_SHIM_APPLE_LIBRARIES,
    )
    .expect("compile iphonesimulator libXCLoomReproShim.dylib");
    assert_eq!(compiled_repro.platform, MachOBuildPlatform::IosSimulator);
    let renamed_repro = td.path().join("libCustomClock.dylib");
    fs::copy(&repro_dylib, &renamed_repro).expect("copy renamed repro shim");
    let repro_findings = scan_macho_file_appstore_252_markers(&renamed_repro)
        .expect("scan renamed iphonesimulator repro shim");
    assert!(
        !repro_findings.is_empty(),
        "renamed iphonesimulator libXCLoomReproShim.dylib must trigger 2.5.2 Mach-O markers"
    );
    assert!(
        repro_findings
            .iter()
            .any(|f| f.detail.contains("xcloom_repro_")
                || f.detail.contains("XCLOOM_VIRTUAL_EPOCH_MS")),
        "expected xcloom_repro_ / XCLOOM_VIRTUAL_EPOCH_MS marker in findings: {repro_findings:?}"
    );

    // 5. Place the REAL compiled iphonesimulator libXCLoomFeelProbe.dylib inside TestApp.app/Frameworks/
    //    and verify BOTH `enforce_appstore_252_hard_gate` AND `xcloom preflight --method app-store` fail closed!
    for (bundle_name, fw_name) in [
        ("NamedProbeApp", "libXCLoomFeelProbe.dylib"),
        ("RenamedProbeApp", "libInnocentHelper.dylib"),
    ] {
        let app_bundle = create_minimal_app_bundle(td.path(), bundle_name, &out_dylib, fw_name);
        let gate_err = enforce_appstore_252_hard_gate(&app_bundle).expect_err(
            "2.5.2 hard gate must reject .app containing compiled iphonesimulator feel probe",
        );
        assert!(
            gate_err.to_string().contains("XCLOOM-252-"),
            "expected XCLOOM-252-* error for {bundle_name}, got: {gate_err}"
        );

        let preflight_out = Command::new(xcloom_bin())
            .args([
                "preflight",
                app_bundle.to_str().unwrap(),
                "--method",
                "app-store",
                "--json",
            ])
            .output()
            .expect("run xcloom preflight --method app-store");
        assert!(
            !preflight_out.status.success(),
            "xcloom preflight --method app-store must exit non-zero for {bundle_name}"
        );
        let preflight_json: Value =
            serde_json::from_slice(&preflight_out.stdout).unwrap_or_else(|e| {
                panic!(
                    "expected JSON output from xcloom preflight --json ({e}): stdout={} stderr={}",
                    String::from_utf8_lossy(&preflight_out.stdout),
                    String::from_utf8_lossy(&preflight_out.stderr)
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
                    .is_some_and(|c| c.starts_with("XCLOOM-252-"))
            }),
            "expected XCLOOM-252-* issue in preflight output for {bundle_name}, got: {preflight_json}"
        );
    }

    // 6. Verify --platform ios-device and unknown platforms still fail closed without writing a file.
    for bad_platform in ["ios-device", "ios", "watchos"] {
        let bad_out = td.path().join(format!("bad_{bad_platform}.dylib"));
        let res = Command::new(xcloom_bin())
            .args([
                "feel",
                "build-probe",
                "--out",
                bad_out.to_str().unwrap(),
                "--platform",
                bad_platform,
                "--json",
            ])
            .output()
            .expect("run xcloom feel build-probe with unsupported platform");
        assert!(
            !res.status.success(),
            "unsupported platform {bad_platform} must exit non-zero"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(
            combined.contains("XCLOOM-FEEL-PLATFORM-UNSUPPORTED"),
            "expected XCLOOM-FEEL-PLATFORM-UNSUPPORTED for {bad_platform}, got: {combined}"
        );
        assert!(
            !bad_out.exists(),
            "unsupported platform {bad_platform} must not create output file"
        );
    }
}

#[test]
fn sim_launch_instrumented_rejects_macos_wrong_arch_unsigned_and_booted_udid_fail_closed() {
    let td = tempfile::tempdir().expect("tempdir");
    let macos_dylib = td.path().join("libXCLoomFeelProbeMacos.dylib");
    let valid_udid = "DEAD0000-0000-4000-8000-000000000001";

    let build_out = Command::new(xcloom_bin())
        .args([
            "feel",
            "build-probe",
            "--out",
            macos_dylib.to_str().unwrap(),
            "--platform",
            "macos",
            "--json",
        ])
        .output()
        .expect("compile macOS feel probe");
    assert!(
        build_out.status.success(),
        "macOS feel build-probe failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    // 1. Implicit "booted" UDID and missing --udid MUST fail closed (shared-machine safety).
    let no_udid_out = Command::new(xcloom_bin())
        .args([
            "sim",
            "launch-instrumented",
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--dylib",
            macos_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run xcloom sim launch-instrumented without --udid");
    assert!(
        !no_udid_out.status.success(),
        "missing --udid must fail closed"
    );

    let booted_udid_out = Command::new(xcloom_bin())
        .args([
            "sim",
            "launch-instrumented",
            "--udid",
            "booted",
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--dylib",
            macos_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run xcloom sim launch-instrumented with --udid booted");
    assert!(
        !booted_udid_out.status.success(),
        "--udid booted must fail closed"
    );
    let booted_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&booted_udid_out.stdout),
        String::from_utf8_lossy(&booted_udid_out.stderr)
    );
    assert!(
        booted_combined.contains("booted"),
        "expected explicit UUID error for --udid booted, got: {booted_combined}"
    );

    // 2. macOS platform 1 dylib MUST fail closed.
    let launch_out = Command::new(xcloom_bin())
        .args([
            "sim",
            "launch-instrumented",
            "--udid",
            valid_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--dylib",
            macos_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run xcloom sim launch-instrumented with macOS dylib");
    assert!(
        !launch_out.status.success(),
        "sim launch-instrumented must reject macOS platform 1 dylib"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&launch_out.stdout),
        String::from_utf8_lossy(&launch_out.stderr)
    );
    assert!(
        combined.contains("IOSSIMULATOR") || combined.contains("MacOs"),
        "expected IOSSIMULATOR platform verification error, got: {combined}"
    );

    // 3. Wrong-arch iphonesimulator dylib (e.g. x86_64 on arm64 host) MUST fail closed.
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("resolve iphonesimulator SDK path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let wrong_arch = if std::env::consts::ARCH == "aarch64" {
        "x86_64"
    } else {
        "arm64"
    };
    let wrong_target = format!("{wrong_arch}-apple-ios17.0-simulator");
    let stub_c = td.path().join("wrong_arch.c");
    fs::write(&stub_c, "int xcloom_wrong_arch_stub(void) { return 1; }\n").unwrap();
    let wrong_dylib = td.path().join("libXCLoomWrongArch.dylib");
    let cc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-target",
            &wrong_target,
            "-isysroot",
            &sdk_path,
            "-o",
        ])
        .arg(&wrong_dylib)
        .arg(&stub_c)
        .output()
        .expect("compile wrong-arch iphonesimulator dylib");
    assert!(
        cc.status.success(),
        "wrong-arch compile failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let sign_wrong = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&wrong_dylib)
        .output()
        .expect("ad-hoc sign wrong-arch dylib");
    assert!(sign_wrong.status.success());

    let wrong_arch_out = Command::new(xcloom_bin())
        .args([
            "sim",
            "launch-instrumented",
            "--udid",
            valid_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--dylib",
            wrong_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run xcloom sim launch-instrumented with wrong-arch dylib");
    assert!(
        !wrong_arch_out.status.success(),
        "wrong-arch ({wrong_arch}) simulator dylib must fail closed"
    );
    let wrong_arch_msg = format!(
        "{}{}",
        String::from_utf8_lossy(&wrong_arch_out.stdout),
        String::from_utf8_lossy(&wrong_arch_out.stderr)
    );
    assert!(
        wrong_arch_msg.contains("architecture"),
        "expected architecture mismatch error, got: {wrong_arch_msg}"
    );

    // 4. Stripped/unsigned host-arch iphonesimulator dylib MUST fail closed.
    let sim_dylib = td.path().join("libXCLoomFeelProbeUnsigned.dylib");
    let sim_build = Command::new(xcloom_bin())
        .args([
            "feel",
            "build-probe",
            "--out",
            sim_dylib.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("compile iphonesimulator feel probe");
    assert!(sim_build.status.success());
    let strip_sig = Command::new("/usr/bin/codesign")
        .args(["--remove-signature"])
        .arg(&sim_dylib)
        .output()
        .expect("strip signature from iphonesimulator feel probe");
    assert!(
        strip_sig.status.success(),
        "codesign --remove-signature failed: {}",
        String::from_utf8_lossy(&strip_sig.stderr)
    );

    let unsigned_out = Command::new(xcloom_bin())
        .args([
            "sim",
            "launch-instrumented",
            "--udid",
            valid_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--dylib",
            sim_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run xcloom sim launch-instrumented with unsigned dylib");
    assert!(
        !unsigned_out.status.success(),
        "unsigned/stripped simulator dylib must fail closed"
    );
    let unsigned_msg = format!(
        "{}{}",
        String::from_utf8_lossy(&unsigned_out.stdout),
        String::from_utf8_lossy(&unsigned_out.stderr)
    );
    assert!(
        unsigned_msg.contains("codesign"),
        "expected codesign verification error, got: {unsigned_msg}"
    );
}

struct OracleAppUninstallGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for OracleAppUninstallGuard {
    fn drop(&mut self) {
        let _term = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output();
        let _uninstall = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
    }
}

fn build_hardening_ios_sim_app(work_dir: &Path, bundle_id: &str) -> PathBuf {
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

    let app_dir = work_dir.join("FeelHardeningOracle.app");
    fs::create_dir_all(&app_dir).expect("create .app bundle dir");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>FeelHardeningOracle</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>FeelHardeningOracle</string>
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
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_src = r#"import CoreFoundation
import Darwin
import Foundation

let mode = ProcessInfo.processInfo.environment["XCLOOM_TEST_CRASH_MODE"] ?? "stay_alive"
let allowRealCrash = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_ALLOW_REAL_CRASH"] == "1"
print("ORACLE_MODE=\(mode)")
fflush(stdout)

if mode == "sigabrt" && allowRealCrash {
    _ = CFRunLoopRunInMode(.defaultMode, 0.35, false)
    print("ORACLE_TRIGGERING_SIGABRT=1")
    fflush(stdout)
    Darwin.abort()
} else if mode == "exit_early_nonzero" {
    _ = CFRunLoopRunInMode(.defaultMode, 0.35, false)
    print("ORACLE_EXITING_EARLY_NONZERO=1")
    fflush(stdout)
    Darwin._exit(2)
} else if mode == "exit_early_no_ips" {
    _ = CFRunLoopRunInMode(.defaultMode, 1.0, false)
    print("ORACLE_EXITING_EARLY_NO_IPS=1")
    fflush(stdout)
    Darwin._exit(0)
} else {
    let deadline = Date().addingTimeInterval(15.0)
    while Date() < deadline {
        _ = CFRunLoopRunInMode(.defaultMode, 0.2, false)
    }
    Darwin.exit(0)
}
"#;
    let swift_path = work_dir.join("main.swift");
    fs::write(&swift_path, swift_src).expect("write main.swift");

    let bin_path = app_dir.join("FeelHardeningOracle");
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
        .expect("ad-hoc codesign simulator app");
    assert!(
        sign.status.success(),
        "codesign failed on {}: {}",
        app_dir.display(),
        String::from_utf8_lossy(&sign.stderr)
    );

    app_dir
}

#[test]
fn sim_launch_instrumented_live_probe_confirmation_disable_and_crash_oracle() {
    let work = tempfile::tempdir().expect("tempdir for live hardening oracle");
    let bundle_id = "dev.xcloom.sim.feel.hardening.oracle";

    // 1. Build test iOS Simulator .app and 3 signed platform-7 dylibs:
    //    - Real libXCLoomFeelProbe.dylib
    //    - Signed platform-7 dylib that loads cleanly yet writes NO probe_init record
    //    - Signed platform-7 dylib that writes probe_init with a WRONG PID (99999999)
    let app_bundle = build_hardening_ios_sim_app(work.path(), bundle_id);

    let feel_stage = work.path().join("libXCLoomFeelProbe.dylib");
    let build_feel = Command::new(xcloom_bin())
        .args([
            "feel",
            "build-probe",
            "--out",
            feel_stage.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("build ios-simulator feel probe");
    assert!(
        build_feel.status.success(),
        "feel build-probe failed: {}",
        String::from_utf8_lossy(&build_feel.stderr)
    );

    let no_init_src = r#"
#include <stdio.h>
__attribute__((constructor))
static void xcloom_no_init_ctor(void) {
    fprintf(stderr, "XCLOOM_NO_INIT_DYLIB_LOADED=1\n");
}
"#;
    let no_init_stage = work.path().join("libNoProbeInit.dylib");
    let compiled_no_init = compile_ios_simulator_dylib(no_init_src, &no_init_stage, &[])
        .expect("compile signed platform-7 no-init dylib");
    assert_eq!(compiled_no_init.platform, MachOBuildPlatform::IosSimulator);

    let wrong_pid_src = r#"
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor))
static void xcloom_wrong_pid_ctor(void) {
    const char *p = getenv("XCLOOM_FEEL_REPORT_PATH");
    if (!p || !p[0]) p = getenv("XCLOOM_FEEL_LOG");
    if (p && p[0]) {
        FILE *f = fopen(p, "w");
        if (f) {
            fprintf(f, "{\"event\":\"probe_init\",\"pid\":99999999}\n");
            fclose(f);
        }
    }
}
"#;
    let wrong_pid_stage = work.path().join("libWrongPidProbe.dylib");
    let compiled_wrong_pid = compile_ios_simulator_dylib(wrong_pid_src, &wrong_pid_stage, &[])
        .expect("compile signed platform-7 wrong-pid dylib");
    assert_eq!(
        compiled_wrong_pid.platform,
        MachOBuildPlatform::IosSimulator
    );

    // 2. Acquire ONE Shutdown native iPhone simulator via canonical SimLeaseGuard::acquire_from_env()
    //    (honoring XCLOOM_SIM_UDID / XCLOOM_ORACLE_SIM_UDID, skipping already-booted sims),
    //    install the app, and run all live checks on that single boot.
    let udid;
    {
        let lease = SimLeaseGuard::acquire_from_env()
            .expect("SimLeaseGuard::acquire_from_env must boot one fresh Shutdown native iPhone");
        udid = lease.udid().to_string();

        let install = Command::new("/usr/bin/xcrun")
            .args(["simctl", "install", &udid])
            .arg(&app_bundle)
            .output()
            .expect("simctl install");
        assert!(
            install.status.success(),
            "simctl install failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );
        let _uninstall_guard = OracleAppUninstallGuard {
            udid: udid.clone(),
            bundle_id: bundle_id.to_string(),
        };

        let data_container = resolve_sim_app_data_container(&udid, bundle_id)
            .expect("resolve installed app data container");
        let app_tmp = data_container.join("tmp");
        fs::create_dir_all(&app_tmp).expect("create app tmp/");

        let feel_dylib = app_tmp.join("libXCLoomFeelProbe.dylib");
        let no_init_dylib = app_tmp.join("libNoProbeInit.dylib");
        let wrong_pid_dylib = app_tmp.join("libWrongPidProbe.dylib");
        fs::copy(&feel_stage, &feel_dylib).expect("copy feel dylib");
        fs::copy(&no_init_stage, &no_init_dylib).expect("copy no-init dylib");
        fs::copy(&wrong_pid_stage, &wrong_pid_dylib).expect("copy wrong-pid dylib");

        // Check A (P1 #4): Launching real FeelProbe WITHOUT --env XCLOOM_FEEL_LOG auto-injects a
        // confined temp probe log, verifies probe_init_verified == true, and cleans up the temp log.
        let auto_out = Command::new(xcloom_bin())
            .args([
                "sim",
                "launch-instrumented",
                "--udid",
                &udid,
                "--bundle-id",
                bundle_id,
                "--dylib",
                feel_dylib.to_str().unwrap(),
                "--timeout-secs",
                "2",
                "--terminate-existing",
                "--json",
            ])
            .output()
            .expect("run launch-instrumented without XCLOOM_FEEL_LOG");
        assert!(
            auto_out.status.success(),
            "launch-instrumented without XCLOOM_FEEL_LOG failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&auto_out.stdout),
            String::from_utf8_lossy(&auto_out.stderr)
        );
        let auto_json: Value =
            serde_json::from_slice(&auto_out.stdout).expect("parse auto launch JSON");
        assert_eq!(auto_json["ok"], true);
        assert_eq!(auto_json["probe_init_verified"], true);
        assert_eq!(auto_json["app_alive_at_end"], true);
        assert!(auto_json["launched_pid"].as_u64().unwrap_or(0) > 0);

        let leftover_auto_logs: Vec<_> = fs::read_dir(&app_tmp)
            .expect("read app tmp")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".xcloom-probe-init-"))
            })
            .collect();
        assert!(
            leftover_auto_logs.is_empty(),
            "auto-injected temp probe log was not cleaned up: {leftover_auto_logs:?}"
        );

        // Check B (P1 #4): XCLOOM_FEEL_DISABLE=1 reports explicit disable reason (never "dylib failed to load").
        let disabled_out = Command::new(xcloom_bin())
            .args([
                "sim",
                "launch-instrumented",
                "--udid",
                &udid,
                "--bundle-id",
                bundle_id,
                "--dylib",
                feel_dylib.to_str().unwrap(),
                "--env",
                "XCLOOM_FEEL_DISABLE=1",
                "--timeout-secs",
                "2",
                "--terminate-existing",
                "--json",
            ])
            .output()
            .expect("run launch-instrumented with XCLOOM_FEEL_DISABLE=1");
        assert!(
            !disabled_out.status.success(),
            "XCLOOM_FEEL_DISABLE=1 must fail closed"
        );
        let disabled_msg = format!(
            "{}{}",
            String::from_utf8_lossy(&disabled_out.stdout),
            String::from_utf8_lossy(&disabled_out.stderr)
        );
        assert!(
            disabled_msg.contains("probe disabled by XCLOOM_FEEL_DISABLE=1"),
            "expected explicit XCLOOM_FEEL_DISABLE=1 error, got: {disabled_msg}"
        );
        assert!(
            !disabled_msg.contains("dylib failed to load"),
            "must not report misleading 'dylib failed to load' when disabled: {disabled_msg}"
        );

        // Check C (P1 #1): Signed platform-7 dylib that loads cleanly yet writes NO probe_init MUST FAIL.
        let no_init_out = Command::new(xcloom_bin())
            .args([
                "sim",
                "launch-instrumented",
                "--udid",
                &udid,
                "--bundle-id",
                bundle_id,
                "--dylib",
                no_init_dylib.to_str().unwrap(),
                "--timeout-secs",
                "2",
                "--terminate-existing",
                "--json",
            ])
            .output()
            .expect("run launch-instrumented with no-init dylib");
        assert!(
            !no_init_out.status.success(),
            "signed platform-7 dylib writing no probe_init MUST fail closed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&no_init_out.stdout),
            String::from_utf8_lossy(&no_init_out.stderr)
        );

        // Check D (P1 #1): Signed platform-7 dylib writing probe_init with WRONG PID MUST FAIL.
        let wrong_pid_out = Command::new(xcloom_bin())
            .args([
                "sim",
                "launch-instrumented",
                "--udid",
                &udid,
                "--bundle-id",
                bundle_id,
                "--dylib",
                wrong_pid_dylib.to_str().unwrap(),
                "--timeout-secs",
                "2",
                "--terminate-existing",
                "--json",
            ])
            .output()
            .expect("run launch-instrumented with wrong-pid dylib");
        assert!(
            !wrong_pid_out.status.success(),
            "signed platform-7 dylib writing wrong PID probe_init MUST fail closed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&wrong_pid_out.stdout),
            String::from_utf8_lossy(&wrong_pid_out.stderr)
        );
        let wrong_pid_msg = format!(
            "{}{}",
            String::from_utf8_lossy(&wrong_pid_out.stdout),
            String::from_utf8_lossy(&wrong_pid_out.stderr)
        );
        assert!(
            wrong_pid_msg.contains("99999999") || wrong_pid_msg.contains("pid"),
            "expected PID mismatch diagnostic, got: {wrong_pid_msg}"
        );

        // Check E1 (P1 #5): Real SIGABRT crash inside a simulator app generates a macOS `.ips`
        // crash report and "quit unexpectedly" dialog on the user's screen, so it is gated behind
        // explicit opt-in `XCLOOM_ORACLE_ALLOW_REAL_CRASH=1` (OFF by default). Default runs cover
        // early non-zero exit (`_exit(2)`) + early zero exit (`_exit(0)`) here and `.ips` crash
        // parsing via synthetic `.ips` fixtures in
        // `synthetic_ips_crash_report_parsing_covers_sigabrt_and_sigsegv_without_real_crash`.
        let allow_real_crash =
            std::env::var("XCLOOM_ORACLE_ALLOW_REAL_CRASH").is_ok_and(|v| v.trim() == "1");
        if allow_real_crash {
            let crash_out = Command::new(xcloom_bin())
                .args([
                    "sim",
                    "launch-instrumented",
                    "--udid",
                    &udid,
                    "--bundle-id",
                    bundle_id,
                    "--dylib",
                    feel_dylib.to_str().unwrap(),
                    "--env",
                    "XCLOOM_TEST_CRASH_MODE=sigabrt",
                    "--env",
                    "XCLOOM_ORACLE_ALLOW_REAL_CRASH=1",
                    "--timeout-secs",
                    "4",
                    "--terminate-existing",
                    "--json",
                ])
                .output()
                .expect("run launch-instrumented with crashing app");
            assert!(
                !crash_out.status.success(),
                "crashed app (SIGABRT) MUST fail launch-instrumented (never ok: true):\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&crash_out.stdout),
                String::from_utf8_lossy(&crash_out.stderr)
            );
            let crash_json: Value = serde_json::from_slice(&crash_out.stdout).unwrap_or_else(|e| {
                panic!(
                    "expected structured JSON failure report on SIGABRT stdout ({e}):\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&crash_out.stdout),
                    String::from_utf8_lossy(&crash_out.stderr)
                )
            });
            assert_eq!(crash_json["ok"], false);
            assert_eq!(
                crash_json["app_exit_signal"], 6,
                "expected populated app_exit_signal=6 (SIGABRT) in JSON: {crash_json}"
            );
            assert_eq!(
                crash_json["app_exit_signal_name"], "SIGABRT",
                "expected populated app_exit_signal_name=SIGABRT in JSON: {crash_json}"
            );
            assert_eq!(
                crash_json["app_exit_reason"], "crashed(signal=SIGABRT)",
                "expected app_exit_reason=crashed(signal=SIGABRT) in JSON: {crash_json}"
            );
            assert_eq!(crash_json["app_alive_at_end"], false);
            assert_eq!(crash_json["app_died_before_timeout"], true);
            assert!(
                crash_json["crash_report"]
                    .as_str()
                    .is_some_and(|s| s.contains("SIGABRT")),
                "expected matched .ips crash_report containing SIGABRT in JSON: {crash_json}"
            );
            let crash_msg = format!(
                "{}{}",
                String::from_utf8_lossy(&crash_out.stdout),
                String::from_utf8_lossy(&crash_out.stderr)
            );
            assert!(
                crash_msg.contains("app_exit: crashed(signal=SIGABRT)"),
                "expected specific app_exit SIGABRT crash diagnostic, got: {crash_msg}"
            );
            assert!(
                !crash_msg.contains("exit_code=Some(0), exit_signal=None"),
                "must not report misleading simctl exit_code=Some(0), exit_signal=None as app exit: {crash_msg}"
            );
        } else {
            // Check E1b (default, zero `.ips` reports): App that writes valid probe_init and exits
            // early via `_exit(2)` MUST fail launch-instrumented cleanly with zero crash reports.
            let early_nonzero_out = Command::new(xcloom_bin())
                .args([
                    "sim",
                    "launch-instrumented",
                    "--udid",
                    &udid,
                    "--bundle-id",
                    bundle_id,
                    "--dylib",
                    feel_dylib.to_str().unwrap(),
                    "--env",
                    "XCLOOM_TEST_CRASH_MODE=exit_early_nonzero",
                    "--timeout-secs",
                    "4",
                    "--terminate-existing",
                    "--json",
                ])
                .output()
                .expect("run launch-instrumented with early nonzero-exit app");
            assert!(
                !early_nonzero_out.status.success(),
                "app exiting early via _exit(2) MUST fail launch-instrumented:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&early_nonzero_out.stdout),
                String::from_utf8_lossy(&early_nonzero_out.stderr)
            );
            let nonzero_json: Value =
                serde_json::from_slice(&early_nonzero_out.stdout).unwrap_or_else(|e| {
                    panic!(
                        "expected structured JSON failure report on early _exit(2) stdout ({e}):\nstdout: {}\nstderr: {}",
                        String::from_utf8_lossy(&early_nonzero_out.stdout),
                        String::from_utf8_lossy(&early_nonzero_out.stderr)
                    )
                });
            assert_eq!(nonzero_json["ok"], false);
            assert_eq!(nonzero_json["app_alive_at_end"], false);
            assert_eq!(nonzero_json["app_died_before_timeout"], true);
            assert!(
                nonzero_json["app_exit_signal"].is_null(),
                "clean _exit(2) must have null app_exit_signal in JSON: {nonzero_json}"
            );
            assert!(
                nonzero_json["crash_report"].is_null(),
                "clean _exit(2) must not produce or match any .ips crash_report: {nonzero_json}"
            );
        }

        // Check E2 (P1 #5 / independent kill(pid, 0) guard): App that writes valid probe_init and
        // exits cleanly via `_exit(0)` at ~1.0s (within 4s timeout) produces NO .ips crash report
        // and NO crash stderr — ONLY `kill(pid, 0)` liveness detection catches it!
        let early_exit_out = Command::new(xcloom_bin())
            .args([
                "sim",
                "launch-instrumented",
                "--udid",
                &udid,
                "--bundle-id",
                bundle_id,
                "--dylib",
                feel_dylib.to_str().unwrap(),
                "--env",
                "XCLOOM_TEST_CRASH_MODE=exit_early_no_ips",
                "--timeout-secs",
                "4",
                "--terminate-existing",
                "--json",
            ])
            .output()
            .expect("run launch-instrumented with early clean-exit app");
        assert!(
            !early_exit_out.status.success(),
            "app exiting early via _exit(0) without .ips MUST fail launch-instrumented via kill(pid, 0):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&early_exit_out.stdout),
            String::from_utf8_lossy(&early_exit_out.stderr)
        );
        let early_json: Value =
            serde_json::from_slice(&early_exit_out.stdout).unwrap_or_else(|e| {
                panic!(
                    "expected structured JSON failure report on early exit stdout ({e}):\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&early_exit_out.stdout),
                    String::from_utf8_lossy(&early_exit_out.stderr)
                )
            });
        assert_eq!(early_json["ok"], false);
        assert_eq!(early_json["app_alive_at_end"], false);
        assert_eq!(early_json["app_died_before_timeout"], true);
        assert!(
            early_json["app_exit_signal"].is_null(),
            "clean _exit(0) must have null app_exit_signal in JSON: {early_json}"
        );
        assert_eq!(
            early_json["app_exit_reason"],
            "exited_early_before_timeout (exit_code_unavailable)",
            "expected explicit exited_early_before_timeout (exit_code_unavailable) in JSON: {early_json}"
        );
        assert!(
            early_json["crash_report"].is_null(),
            "clean _exit(0) should not match any .ips crash_report in JSON: {early_json}"
        );
        let early_msg = format!(
            "{}{}",
            String::from_utf8_lossy(&early_exit_out.stdout),
            String::from_utf8_lossy(&early_exit_out.stderr)
        );
        assert!(
            early_msg.contains("app_exit: exited_early_before_timeout"),
            "expected explicit app_exit: exited_early_before_timeout diagnostic (no .ips), got: {early_msg}"
        );
        assert!(
            !early_msg.contains("crash_report:"),
            "clean _exit(0) should not match any .ips crash report, got: {early_msg}"
        );
    }

    // Confirm the simulator we booted was shut down cleanly by SimLeaseGuard::drop.
    let booted_after = list_sim_devices(true).expect("list booted simulators after oracle");
    assert!(
        !booted_after
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid)),
        "simulator {udid} must be shut down after oracle completes"
    );
}

#[test]
fn synthetic_ips_crash_report_parsing_covers_sigabrt_and_sigsegv_without_real_crash() {
    let td = tempfile::tempdir().expect("tempdir for synthetic .ips reports");
    let abrt_ips = td.path().join("FeelHardeningOracle-2026-11-20-000001.ips");
    let segv_ips = td.path().join("FeelHardeningOracle-2026-11-20-000002.ips");

    let abrt_payload = r#"{"app_name":"FeelHardeningOracle","timestamp":"2026-11-20 00:00:01.00 +0000","bug_type":"309"}
{
  "procName": "FeelHardeningOracle",
  "pid": 42001,
  "faultingThread": 0,
  "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
  "usedImages": [],
  "threads": [{"triggered": true, "frames": [{"imageIndex": 0, "imageOffset": 3412, "symbol": "main", "symbolLocation": 64}]}]
}
"#;
    let segv_payload = r#"{"app_name":"FeelHardeningOracle","timestamp":"2026-11-20 00:00:02.00 +0000","bug_type":"309"}
{
  "procName": "FeelHardeningOracle",
  "pid": 42002,
  "faultingThread": 0,
  "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
  "usedImages": [],
  "threads": [{"triggered": true, "frames": [{"imageIndex": 0, "imageOffset": 1200, "symbol": "main", "symbolLocation": 16}]}]
}
"#;
    fs::write(&abrt_ips, abrt_payload).expect("write synthetic SIGABRT .ips");
    fs::write(&segv_ips, segv_payload).expect("write synthetic SIGSEGV .ips");

    let parsed = scan_and_parse_ips_crashes_in_dir(
        td.path(),
        Some("FeelHardeningOracle"),
        None,
        std::time::UNIX_EPOCH,
        None,
    )
    .expect("scan and parse synthetic .ips directory");

    assert_eq!(
        parsed.len(),
        2,
        "expected 2 synthetic .ips summaries: {parsed:?}"
    );
    assert!(
        parsed
            .iter()
            .any(|r| r.exception_summary.contains("SIGABRT")),
        "expected SIGABRT summary in parsed synthetic .ips reports: {parsed:?}"
    );
    assert!(
        parsed
            .iter()
            .any(|r| r.exception_summary.contains("SIGSEGV")),
        "expected SIGSEGV summary in parsed synthetic .ips reports: {parsed:?}"
    );
}

fn diagnostic_reports_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join("Library/Logs/DiagnosticReports")
}

fn snapshot_ips_files() -> BTreeSet<String> {
    let dir = diagnostic_reports_dir();
    let mut set = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str()
                && name.ends_with(".ips")
            {
                set.insert(name.to_string());
            }
        }
    }
    set
}

fn parse_kv_note(note: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    note.split(',')
        .find_map(|part| part.strip_prefix(&prefix).map(|v| v.to_string()))
}

fn build_feel_hitch_core_sim_app(work_dir: &Path, bundle_id: &str) -> PathBuf {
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

    let app_dir = work_dir.join("FeelHitchCoreApp.app");
    fs::create_dir_all(&app_dir).expect("create FeelHitchCoreApp.app");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>FeelHitchCoreApp</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>FeelHitchCoreApp</string>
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
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_src = r#"import Darwin
import Foundation
import SwiftUI
import UIKit

let appMode = ProcessInfo.processInfo.environment["FEEL_CORE_MODE"] ?? "parity"
let gtPath = NSTemporaryDirectory() + "feel_core_gt.jsonl"

func nowUptimeMs() -> Double {
    Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1_000_000.0
}

func recordGT(_ event: String, note: String = "", valA: Double = 0, valB: Double = 0) {
    let escaped = note
        .replacingOccurrences(of: "\\", with: "\\\\")
        .replacingOccurrences(of: "\"", with: "\\\"")
    let line = "{\"event\":\"\(event)\",\"ts_ms\":\(String(format: "%.3f", nowUptimeMs())),\"val_a\":\(String(format: "%.3f", valA)),\"val_b\":\(String(format: "%.3f", valB)),\"note\":\"\(escaped)\"}\n"
    if let data = line.data(using: .utf8) {
        if let fh = FileHandle(forWritingAtPath: gtPath) {
            fh.seekToEndOfFile()
            fh.write(data)
            try? fh.close()
        } else {
            FileManager.default.createFile(atPath: gtPath, contents: data, attributes: nil)
        }
    }
}

typealias RecordBodyEvalFn = @convention(c) (UnsafePointer<CChar>?) -> Void
typealias FlushReportFn = @convention(c) (UnsafePointer<CChar>?) -> Void

let gRecordBodyEval: RecordBodyEvalFn? = {
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_record_body_eval") else {
        return nil
    }
    return unsafeBitCast(sym, to: RecordBodyEvalFn.self)
}()

let gFlushReport: FlushReportFn? = {
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_flush_report") else {
        return nil
    }
    return unsafeBitCast(sym, to: FlushReportFn.self)
}()

func notifyBodyEval(_ name: String) {
    guard let fn = gRecordBodyEval else { return }
    name.withCString { fn($0) }
}

var gSpinSink: UInt64 = 0

@inline(never)
public func feelCoreSimulatedStallWork(durationMs: UInt64) {
    let start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
    let target = durationMs &* 1_000_000
    var acc: UInt64 = 0x9e37_79b9_7f4a_7c15
    while clock_gettime_nsec_np(CLOCK_UPTIME_RAW) &- start < target {
        for _ in 0..<256 {
            acc = (acc &* 6364136223846793005) &+ 1442695040888963407
        }
    }
    gSpinSink ^= acc
}

// Tracked cell subclasses to prove bit-exact init & dequeue counts (Probe OFF vs ON).
var gCellInitCount = 0
var gDeinitCount = 0

final class CountedTableCell: UITableViewCell {
    override init(style: UITableViewCell.CellStyle, reuseIdentifier: String?) {
        super.init(style: style, reuseIdentifier: reuseIdentifier)
        gCellInitCount += 1
    }
    required init?(coder: NSCoder) { return nil }
}

final class CountedCollectionCell: UICollectionViewCell {
    override init(frame: CGRect) {
        super.init(frame: frame)
        gCellInitCount += 1
    }
    required init?(coder: NSCoder) { return nil }
}

// Exact Round 5 UIScrollView/UITableView deinit patterns that crashed 5/5 under scroll swizzling!
final class DeinitScroll: UIScrollView {
    deinit {
        self.setContentOffset(.zero, animated: false)
        gDeinitCount += 1
    }
}

final class DeinitTable: UITableView {
    deinit {
        self.contentOffset = .zero
        gDeinitCount += 1
    }
}

final class DeinitReloadTable: UITableView {
    deinit {
        self.reloadData()
        gDeinitCount += 1
    }
}

final class PushedTablePageVC: UIViewController, UITableViewDataSource {
    var tv: DeinitTable!
    var rows: [String]
    var onRowsCall: (() -> Void)?
    var onCellCall: (() -> Void)?

    init(tag: Int) {
        self.rows = (0..<40).map { "P\(tag)-Row-\($0)" }
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { return nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .white
        tv = DeinitTable(frame: view.bounds, style: .plain)
        tv.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        tv.dataSource = self
        tv.register(CountedTableCell.self, forCellReuseIdentifier: "pc")
        view.addSubview(tv)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        tv.setContentOffset(CGPoint(x: 0, y: 120), animated: false)
        rows.insert("Top-\(rows.count)", at: 0)
        tv.reloadData()
    }

    func tableView(_ t: UITableView, numberOfRowsInSection s: Int) -> Int {
        onRowsCall?()
        return rows.count
    }
    func tableView(_ t: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        onCellCall?()
        let c = t.dequeueReusableCell(withIdentifier: "pc", for: ip)
        c.textLabel?.text = rows[ip.row]
        return c
    }
}

final class PushedCollectionPageVC: UIViewController, UICollectionViewDataSource {
    var cv: UICollectionView!
    var count = 50
    var onItemsCall: (() -> Void)?
    var onCellCall: (() -> Void)?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .white
        let layout = UICollectionViewFlowLayout()
        layout.itemSize = CGSize(width: 120, height: 50)
        cv = UICollectionView(frame: view.bounds, collectionViewLayout: layout)
        cv.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cv.backgroundColor = .white
        cv.dataSource = self
        cv.register(CountedCollectionCell.self, forCellWithReuseIdentifier: "cc")
        view.addSubview(cv)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        cv.setContentOffset(CGPoint(x: 0, y: 160), animated: false)
        cv.performBatchUpdates({
            self.count += 4
            self.cv.insertItems(at: (0..<4).map { IndexPath(item: $0, section: 0) })
        }, completion: nil)
    }

    func collectionView(_ cv: UICollectionView, numberOfItemsInSection s: Int) -> Int {
        onItemsCall?()
        return count
    }
    func collectionView(_ cv: UICollectionView, cellForItemAt ip: IndexPath) -> UICollectionViewCell {
        onCellCall?()
        let c = cv.dequeueReusableCell(withReuseIdentifier: "cc", for: ip)
        c.backgroundColor = (ip.item % 2 == 0) ? .systemBlue.withAlphaComponent(0.15) : .systemGray5
        return c
    }
}

var gSwiftUIBodyRenders = 0

final class SwiftUICardModel: ObservableObject {
    @Published var tick: Int = 0
    @Published var path: [Int] = []
}

struct FeelCoreCardView: View {
    @ObservedObject var model: SwiftUICardModel

    var body: some View {
        let _ = {
            gSwiftUIBodyRenders += 1
            notifyBodyEval("FeelCoreCardView")
        }()
        NavigationStack(path: $model.path) {
            VStack(spacing: 8) {
                Text("FeelCore tick \(model.tick)")
                List(0..<30, id: \.self) { row in
                    Text("SwiftUI row \(row) t=\(model.tick)")
                }
            }
            .navigationTitle("SwiftUIRoot")
            .navigationDestination(for: Int.self) { page in
                List(0..<40, id: \.self) { row in
                    Text("Detail \(page) row \(row)")
                }
            }
        }
    }
}

struct SplitMix64 {
    var state: UInt64
    init(seed: UInt64) { self.state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9e3779b97f4a7c15
        var z = state
        z = (z ^ (z >> 30)) &* 0xbf58476d1ce4e5b9
        z = (z ^ (z >> 27)) &* 0x94d049bb133111eb
        return z ^ (z >> 31)
    }
    mutating func nextInt(_ bound: Int) -> Int {
        Int(next() % UInt64(max(1, bound)))
    }
}

final class MainListVC: UIViewController, UITableViewDataSource, UICollectionViewDataSource {
    var tv: UITableView!
    var cv: UICollectionView!
    var rows: [String] = (0..<60).map { "Row-\($0)" }
    var cvCount = 60
    var rowsCalls = 0
    var cellRowCalls = 0
    var itemsCalls = 0
    var cellItemCalls = 0

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .white
        let halfH = floor(view.bounds.height / 2)
        tv = UITableView(frame: CGRect(x: 0, y: 0, width: view.bounds.width, height: halfH), style: .plain)
        tv.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        tv.dataSource = self
        tv.register(CountedTableCell.self, forCellReuseIdentifier: "r")
        view.addSubview(tv)

        let layout = UICollectionViewFlowLayout()
        layout.itemSize = CGSize(width: max(80, view.bounds.width / 2 - 8), height: 48)
        cv = UICollectionView(frame: CGRect(x: 0, y: halfH, width: view.bounds.width, height: view.bounds.height - halfH), collectionViewLayout: layout)
        cv.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cv.backgroundColor = .white
        cv.dataSource = self
        cv.register(CountedCollectionCell.self, forCellWithReuseIdentifier: "c")
        view.addSubview(cv)
    }

    func tableView(_ t: UITableView, numberOfRowsInSection s: Int) -> Int {
        rowsCalls += 1
        return rows.count
    }
    func tableView(_ t: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        cellRowCalls += 1
        let c = t.dequeueReusableCell(withIdentifier: "r", for: ip)
        c.textLabel?.text = rows[ip.row]
        return c
    }
    func collectionView(_ cv: UICollectionView, numberOfItemsInSection s: Int) -> Int {
        itemsCalls += 1
        return cvCount
    }
    func collectionView(_ cv: UICollectionView, cellForItemAt ip: IndexPath) -> UICollectionViewCell {
        cellItemCalls += 1
        let c = cv.dequeueReusableCell(withReuseIdentifier: "c", for: ip)
        c.backgroundColor = (ip.item % 2 == 0) ? .systemTeal.withAlphaComponent(0.15) : .systemGray5
        return c
    }
}

final class ModalScrollVC: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        let s = DeinitScroll(frame: view.bounds)
        s.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        s.contentSize = CGSize(width: view.bounds.width, height: 2400)
        for i in 0..<20 {
            let l = UILabel(frame: CGRect(x: 16, y: CGFloat(i) * 70, width: 260, height: 50))
            l.text = "Modal-\(i)"
            s.addSubview(l)
        }
        view.addSubview(s)
        s.contentOffset = CGPoint(x: 0, y: 180)
    }
}

final class FeelCoreRootTabController: UITabBarController {
    let scenarioMode: String
    let seed: UInt64
    let targetSteps: Int
    let targetSecs: Double
    var rng: SplitMix64
    var startMs: Double = 0
    var stepCount = 0
    var navOps = 0
    var modalOps = 0
    var tabOps = 0
    var swiftuiOps = 0
    var resizeOps = 0
    var deallocOps = 0
    var mutOps = 0
    var lifeOps = 0
    var pushedRows = 0
    var pushedCellRows = 0
    var pushedItems = 0
    var pushedCellItems = 0
    var navVC: UINavigationController!
    var mainListVC: MainListVC!
    var swiftuiModel = SwiftUICardModel()
    var rotated = false
    var modalPresented = false
    var finished = false
    var stallIndex = 0

    init(scenarioMode: String) {
        self.scenarioMode = scenarioMode
        let env = ProcessInfo.processInfo.environment
        let s = UInt64(env["CHAOS_SEED"] ?? "") ?? 0x7A3C_2026_1120
        self.seed = s
        self.rng = SplitMix64(seed: s)
        self.targetSteps = Int(env["CHAOS_STEPS"] ?? "") ?? 48
        self.targetSecs = Double(env["CHAOS_SECS"] ?? "") ?? 300.0
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { return nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        mainListVC = MainListVC()
        navVC = UINavigationController(rootViewController: mainListVC)
        navVC.tabBarItem = UITabBarItem(title: "UIKit", image: nil, tag: 0)

        let swiftuiHost = UIHostingController(rootView: FeelCoreCardView(model: swiftuiModel))
        swiftuiHost.tabBarItem = UITabBarItem(title: "SwiftUI", image: nil, tag: 1)

        let modalTab = UIViewController()
        modalTab.view.backgroundColor = .systemGray6
        modalTab.tabBarItem = UITabBarItem(title: "Modal", image: nil, tag: 2)

        viewControllers = [navVC, swiftuiHost, modalTab]
        recordGT("start", note: "mode=\(scenarioMode),seed=\(seed)")
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard startMs == 0 else { return }
        startMs = nowUptimeMs()
        if scenarioMode == "hitch_body" {
            runHitchAndBodyScenario()
        } else {
            scheduleNextStep()
        }
    }

    func exerciseDeinitSubclasses() {
        autoreleasepool {
            let s = DeinitScroll(frame: CGRect(x: 0, y: 0, width: 220, height: 220))
            s.contentSize = CGSize(width: 220, height: 1400)
            view.addSubview(s)
            s.contentOffset = CGPoint(x: 0, y: 120)
            s.removeFromSuperview()

            let t = DeinitTable(frame: CGRect(x: 0, y: 0, width: 220, height: 220), style: .plain)
            view.addSubview(t)
            t.contentOffset = CGPoint(x: 0, y: 80)
            t.removeFromSuperview()

            let r = DeinitReloadTable(frame: CGRect(x: 0, y: 0, width: 220, height: 220), style: .plain)
            view.addSubview(r)
            r.reloadData()
            r.removeFromSuperview()
        }
        deallocOps += 3
    }

    func runHitchAndBodyScenario() {
        // Switch to SwiftUI tab so FeelCoreCardView renders, trigger state updates + 2 distinct 40ms stalls.
        selectedIndex = 1
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
            self.swiftuiModel.tick += 1
            feelCoreSimulatedStallWork(durationMs: 42)
            recordGT("stall_1_done")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                self.swiftuiModel.tick += 1
                feelCoreSimulatedStallWork(durationMs: 46)
                recordGT("stall_2_done")
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.30) {
                    self.exerciseDeinitSubclasses()
                    gFlushReport?(nil)
                    recordGT("hitch_body_done", note: "swiftui_renders=\(gSwiftUIBodyRenders),deinits=\(gDeinitCount)")
                }
            }
        }
    }

    func scheduleNextStep() {
        guard !finished else { return }
        let elapsedSec = (nowUptimeMs() - startMs) / 1000.0
        let isParity = (scenarioMode == "parity")
        if isParity ? (stepCount >= targetSteps) : (elapsedSec >= targetSecs) {
            finished = true
            if modalPresented {
                dismiss(animated: false, completion: nil)
                modalPresented = false
            }
            let totalRows = mainListVC.rowsCalls + pushedRows
            let totalCellRows = mainListVC.cellRowCalls + pushedCellRows
            let totalItems = mainListVC.itemsCalls + pushedItems
            let totalCellItems = mainListVC.cellItemCalls + pushedCellItems
            gFlushReport?(nil)
            let summary = "seed=\(seed),elapsed=\(String(format: "%.1f", elapsedSec)),steps=\(stepCount),nav=\(navOps),modal=\(modalOps),tab=\(tabOps),swiftui=\(swiftuiOps),resize=\(resizeOps),dealloc=\(deallocOps),mut=\(mutOps),life=\(lifeOps),rows=\(totalRows),cell_rows=\(totalCellRows),items=\(totalItems),cell_items=\(totalCellItems),cell_inits=\(gCellInitCount),deinits=\(gDeinitCount),swiftui_renders=\(gSwiftUIBodyRenders)"
            recordGT(isParity ? "parity_done" : "chaos_done", note: summary, valA: Double(stepCount), valB: elapsedSec)
            return
        }

        stepCount += 1
        let bucket = isParity ? (stepCount % 8) : rng.nextInt(8)
        let anim = !isParity && (rng.nextInt(2) == 0)

        switch bucket {
        case 0:
            selectedIndex = 0
            if modalPresented {
                dismiss(animated: false, completion: nil)
                modalPresented = false
            }
            if navVC.viewControllers.count > 1 {
                _ = navVC.popViewController(animated: anim)
            } else if (isParity ? (navOps % 2 == 0) : (rng.nextInt(2) == 0)) {
                let p = PushedTablePageVC(tag: stepCount)
                p.onRowsCall = { [weak self] in self?.pushedRows += 1 }
                p.onCellCall = { [weak self] in self?.pushedCellRows += 1 }
                navVC.pushViewController(p, animated: anim)
            } else {
                let p = PushedCollectionPageVC()
                p.onItemsCall = { [weak self] in self?.pushedItems += 1 }
                p.onCellCall = { [weak self] in self?.pushedCellItems += 1 }
                navVC.pushViewController(p, animated: anim)
            }
            navOps += 1
        case 1:
            if modalPresented {
                dismiss(animated: anim, completion: nil)
                modalPresented = false
                modalOps += 1
            } else if presentedViewController == nil {
                let m = ModalScrollVC()
                m.modalPresentationStyle = .pageSheet
                present(m, animated: anim, completion: nil)
                modalPresented = true
                modalOps += 1
            }
        case 2:
            let nextTab = isParity ? (tabOps % 3) : rng.nextInt(3)
            selectedIndex = nextTab
            tabOps += 1
        case 3:
            selectedIndex = 1
            swiftuiModel.tick += 1
            if swiftuiModel.path.isEmpty {
                swiftuiModel.path.append(stepCount)
            } else {
                swiftuiModel.path.removeAll()
            }
            swiftuiOps += 1
        case 4:
            rotated.toggle()
            if let win = view.window {
                let base = win.bounds
                let targetFrame = rotated
                    ? CGRect(x: 0, y: 0, width: base.width, height: max(320, base.height - 100))
                    : base
                mainListVC.view.frame = targetFrame
                mainListVC.view.layoutIfNeeded()
            }
            resizeOps += 1
        case 5:
            exerciseDeinitSubclasses()
        case 6:
            selectedIndex = 0
            let subOp = isParity ? (mutOps % 4) : rng.nextInt(4)
            if subOp == 0 {
                mainListVC.rows.insert("Ins-\(stepCount)", at: 0)
                mainListVC.tv.insertRows(at: [IndexPath(row: 0, section: 0)], with: .none)
                mainListVC.tv.setContentOffset(CGPoint(x: 0, y: CGFloat((stepCount * 37) % 600)), animated: false)
            } else if subOp == 1 && mainListVC.rows.count > 20 {
                mainListVC.rows.removeFirst(2)
                mainListVC.tv.deleteRows(at: [IndexPath(row: 0, section: 0), IndexPath(row: 1, section: 0)], with: .none)
            } else if subOp == 2 {
                mainListVC.rows = (0..<max(30, min(100, mainListVC.rows.count))).map { "Rel-\(stepCount)-\($0)" }
                mainListVC.tv.reloadData()
            } else {
                mainListVC.cv.setContentOffset(CGPoint(x: 0, y: CGFloat((stepCount * 41) % 500)), animated: false)
                mainListVC.cv.performBatchUpdates({
                    self.mainListVC.cvCount += 3
                    self.mainListVC.cv.insertItems(at: (0..<3).map { IndexPath(item: $0, section: 0) })
                }, completion: nil)
                mainListVC.cv.reloadData()
            }
            mutOps += 1
        default:
            let nKind = isParity ? (lifeOps % 3) : rng.nextInt(3)
            if nKind == 0 {
                NotificationCenter.default.post(name: UIApplication.didReceiveMemoryWarningNotification, object: UIApplication.shared)
            } else if nKind == 1 {
                NotificationCenter.default.post(name: UIApplication.didEnterBackgroundNotification, object: UIApplication.shared)
            } else {
                NotificationCenter.default.post(name: UIApplication.willEnterForegroundNotification, object: UIApplication.shared)
            }
            lifeOps += 1
        }

        if !isParity && stepCount % 150 == 0 {
            recordGT("chaos_heartbeat", note: "steps=\(stepCount),elapsed=\(String(format: "%.1f", elapsedSec))", valA: Double(stepCount), valB: elapsedSec)
        }

        let delay: Double = isParity ? 0.045 : 0.075
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
            self.scheduleNextStep()
        }
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let w = UIWindow(windowScene: ws)
        w.rootViewController = FeelCoreRootTabController(scenarioMode: appMode)
        w.makeKeyAndVisible()
        window = w
    }
}

final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting s: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let c = UISceneConfiguration(name: nil, sessionRole: s.role)
        c.delegateClass = SceneDelegate.self
        return c
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AppDelegate.self))
"#;

    let swift_path = work_dir.join("main.swift");
    fs::write(&swift_path, swift_src).expect("write FeelHitchCoreApp main.swift");

    let bin_path = app_dir.join("FeelHitchCoreApp");
    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-target",
            &target,
            "-sdk",
            &sdk_path,
            "-module-name",
            "FeelHitchCoreApp",
            "-Onone",
            "-g",
            "-Xcc",
            "-fno-omit-frame-pointer",
            "-framework",
            "Foundation",
            "-framework",
            "UIKit",
            "-framework",
            "SwiftUI",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&swift_path)
        .output()
        .expect("compile FeelHitchCoreApp.app");
    assert!(
        compile.status.success(),
        "iphonesimulator swiftc failed compiling FeelHitchCoreApp:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("ad-hoc codesign FeelHitchCoreApp.app");
    assert!(
        sign.status.success(),
        "codesign failed on {}: {}",
        app_dir.display(),
        String::from_utf8_lossy(&sign.stderr)
    );

    app_dir
}

fn read_gt_events(gt_path: &Path) -> Vec<Value> {
    fs::read_to_string(gt_path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

struct FeelCoreSimCtx<'a> {
    udid: &'a str,
    bundle_id: &'a str,
    dylib: &'a Path,
    feel_log: &'a Path,
    gt_path: &'a Path,
}

fn run_feel_core_probe_off(
    ctx: &FeelCoreSimCtx<'_>,
    mode: &str,
    done_event: &str,
    wait_secs: u64,
    extra_envs: &[(&str, &str)],
) -> Value {
    let _ = fs::remove_file(ctx.gt_path);
    let _ = Command::new("/usr/bin/xcrun")
        .args(["simctl", "terminate", ctx.udid, ctx.bundle_id])
        .output();

    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args(["simctl", "launch", ctx.udid, ctx.bundle_id])
        .env("SIMCTL_CHILD_FEEL_CORE_MODE", mode);
    for (k, v) in extra_envs {
        cmd.env(format!("SIMCTL_CHILD_{k}"), v);
    }
    let out = cmd.output().expect("simctl launch probe-OFF");
    assert!(
        out.status.success(),
        "simctl launch probe-OFF failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut found = None;
    while Instant::now() < deadline {
        for ev in read_gt_events(ctx.gt_path) {
            if ev["event"].as_str() == Some(done_event) {
                found = Some(ev);
                break;
            }
        }
        if found.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    let _ = Command::new("/usr/bin/xcrun")
        .args(["simctl", "terminate", ctx.udid, ctx.bundle_id])
        .output();
    found.unwrap_or_else(|| {
        panic!(
            "probe-OFF mode={mode} did not emit {done_event} within {wait_secs}s; gt={:#?}",
            read_gt_events(ctx.gt_path)
        )
    })
}

fn run_feel_core_probe_on(
    ctx: &FeelCoreSimCtx<'_>,
    mode: &str,
    timeout_secs: u64,
    extra_envs: &[(&str, &str)],
) -> (FeelAuditReport, Vec<Value>, String) {
    let _ = fs::remove_file(ctx.gt_path);
    let _ = fs::remove_file(ctx.feel_log);

    let mut cmd = Command::new(xcloom_bin());
    cmd.args([
        "sim",
        "launch-instrumented",
        "--udid",
        ctx.udid,
        "--bundle-id",
        ctx.bundle_id,
        "--dylib",
        ctx.dylib.to_str().unwrap(),
        "--env",
        &format!("XCLOOM_FEEL_REPORT_PATH={}", ctx.feel_log.display()),
        "--env",
        "XCLOOM_HITCH_BUDGET_MS=16.67",
        "--env",
        &format!("FEEL_CORE_MODE={mode}"),
        "--timeout-secs",
        &timeout_secs.to_string(),
        "--terminate-existing",
        "--json",
    ]);
    for (k, v) in extra_envs {
        cmd.args(["--env", &format!("{k}={v}")]);
    }
    let out = cmd.output().expect("run xcloom sim launch-instrumented");
    assert!(
        out.status.success(),
        "launch-instrumented failed for mode={mode}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let launch_json: Value = serde_json::from_slice(&out.stdout).expect("parse launch JSON");
    assert_eq!(launch_json["ok"], true, "launch not ok: {launch_json}");
    assert_eq!(launch_json["probe_init_verified"], true);
    assert_eq!(launch_json["app_alive_at_end"], true);

    let raw_jsonl = fs::read_to_string(ctx.feel_log)
        .unwrap_or_else(|e| panic!("missing feel probe log for mode={mode}: {e}"));
    let report = FeelAuditReport::from_probe_jsonl(&raw_jsonl).unwrap_or_else(|e| {
        panic!("parse feel probe log failed for mode={mode}: {e}\n{raw_jsonl}")
    });
    let gt = read_gt_events(ctx.gt_path);
    (report, gt, raw_jsonl)
}

#[test]
fn ios_sim_feel_hitch_core_parity_hitch_body_and_chaos_oracle() {
    let stability_secs: u64 = std::env::var("XCLOOM_FEEL_STABILITY_SECS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(300);
    let seed: u64 = std::env::var("XCLOOM_FEEL_CHAOS_SEED")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(2026_1120_7701);
    let seed_str = seed.to_string();
    let secs_str = stability_secs.to_string();

    let ips_before = snapshot_ips_files();
    let work = tempfile::tempdir().expect("tempdir");
    let bundle_id = "dev.xcloom.sim.feel.hitch.core.oracle";

    // Build ios-simulator feel probe dylib + real UIKit/SwiftUI simulator app before booting sim.
    let feel_stage = work.path().join("libXCLoomFeelProbe.dylib");
    let build_feel = Command::new(xcloom_bin())
        .args([
            "feel",
            "build-probe",
            "--out",
            feel_stage.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("build ios-simulator feel probe");
    assert!(
        build_feel.status.success(),
        "feel build-probe failed: {}",
        String::from_utf8_lossy(&build_feel.stderr)
    );
    let app_bundle = build_feel_hitch_core_sim_app(work.path(), bundle_id);

    let udid;
    let device_name;
    {
        let boot_guard = SimLeaseGuard::acquire_from_env()
            .expect("SimLeaseGuard::acquire_from_env must boot one fresh Shutdown native iPhone");
        udid = boot_guard.udid().to_string();
        device_name = list_sim_devices(true)
            .ok()
            .and_then(|devs| {
                devs.into_iter()
                    .find(|d| d.udid.eq_ignore_ascii_case(&udid))
                    .map(|d| d.name)
            })
            .unwrap_or_else(|| "iPhone".to_string());

        let install = Command::new("/usr/bin/xcrun")
            .args(["simctl", "install", &udid])
            .arg(&app_bundle)
            .output()
            .expect("simctl install FeelHitchCoreApp.app");
        assert!(
            install.status.success(),
            "simctl install failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );
        let _uninstall_guard = OracleAppUninstallGuard {
            udid: udid.clone(),
            bundle_id: bundle_id.to_string(),
        };

        let container = resolve_sim_app_data_container(&udid, bundle_id)
            .expect("resolve FeelHitchCoreApp data container");
        let app_tmp = container.join("tmp");
        fs::create_dir_all(&app_tmp).expect("create app tmp/");
        let dylib_in_tmp = app_tmp.join("libXCLoomFeelProbe.dylib");
        fs::copy(&feel_stage, &dylib_in_tmp).expect("copy feel probe into app tmp/");
        let gt_path = app_tmp.join("feel_core_gt.jsonl");
        let feel_log = app_tmp.join("feel_core_probe.jsonl");
        let sim_ctx = FeelCoreSimCtx {
            udid: &udid,
            bundle_id,
            dylib: &dylib_in_tmp,
            feel_log: &feel_log,
            gt_path: &gt_path,
        };

        let uptime_start = Command::new("/usr/bin/uptime")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        eprintln!(
            "FEEL-HITCH-CORE REAL-SIM ORACLE START: seed={seed} chaos_secs={stability_secs} device={device_name} [{udid}] ({uptime_start})"
        );

        // === Phase A: Bit-exact behavior parity (Probe OFF vs ON) including deinit subclasses ===
        let parity_envs = [("CHAOS_SEED", seed_str.as_str()), ("CHAOS_STEPS", "48")];
        let off_done = run_feel_core_probe_off(&sim_ctx, "parity", "parity_done", 15, &parity_envs);
        let (rep_parity_on, gt_parity_on, raw_parity_on) =
            run_feel_core_probe_on(&sim_ctx, "parity", 6, &parity_envs);
        let on_done = gt_parity_on
            .iter()
            .find(|v| v["event"].as_str() == Some("parity_done"))
            .unwrap_or_else(|| {
                panic!("Phase A parity (Probe ON) did not emit parity_done: {gt_parity_on:#?}\n{raw_parity_on}")
            });
        let off_note = off_done["note"].as_str().unwrap_or("");
        let on_note = on_done["note"].as_str().unwrap_or("");
        for key in [
            "steps",
            "nav",
            "modal",
            "tab",
            "swiftui",
            "resize",
            "dealloc",
            "mut",
            "life",
            "rows",
            "cell_rows",
            "items",
            "cell_items",
            "cell_inits",
            "deinits",
            "swiftui_renders",
        ] {
            let v_off = parse_kv_note(off_note, key);
            let v_on = parse_kv_note(on_note, key);
            assert_eq!(
                v_on, v_off,
                "Phase A Probe OFF vs ON parity mismatch on '{key}': ON=({on_note}) OFF=({off_note})"
            );
        }
        let deinits: u64 = parse_kv_note(on_note, "deinits")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        assert!(
            deinits >= 18,
            "Phase A must execute >= 18 DeinitScroll/DeinitTable/DeinitReload deallocations cleanly, got {deinits} ({on_note})"
        );
        assert!(
            rep_parity_on.scroll_jumps.is_unavailable(),
            "Phase A scroll_jumps must report unavailable: {:#?}",
            rep_parity_on.scroll_jumps
        );
        assert_eq!(
            rep_parity_on.scroll_jumps.unavailable_reason(),
            Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
        );
        eprintln!("PHASE A PARITY PASSED (bit-exact OFF == ON, 0 crashes): {on_note}");

        // === Phase B: Real main-thread hitch stack sampling + monotonic ts_ms + SwiftUI body count ===
        let (rep_hb, gt_hb, raw_hb) = run_feel_core_probe_on(&sim_ctx, "hitch_body", 4, &[]);
        assert!(
            gt_hb
                .iter()
                .any(|v| v["event"].as_str() == Some("hitch_body_done")),
            "Phase B hitch_body did not finish cleanly: {gt_hb:#?}\n{raw_hb}"
        );

        let meta_hb = rep_hb
            .probe_metadata
            .as_measured()
            .unwrap_or_else(|| panic!("Phase B probe_metadata must be measured:\n{raw_hb}"));
        assert_eq!(meta_hb.ts_ms, Some(0.0));
        assert!(
            meta_hb.summary_ts_ms.is_some_and(|t| t > 0.0),
            "Phase B probe_summary must carry positive monotonic ts_ms: {meta_hb:#?}"
        );
        assert!(
            meta_hb.discovered_body_symbols >= 1,
            "Phase B must statically discover SwiftUI FeelCoreCardView.body.getter: {meta_hb:#?}"
        );

        let hitches_hb = rep_hb
            .hitches
            .as_measured()
            .unwrap_or_else(|| panic!("Phase B hitches must be measured:\n{raw_hb}"));
        let stall_hitches: Vec<_> = hitches_hb
            .hitches
            .iter()
            .filter(|h| h.duration_ms >= 25.0 && !h.frames.is_empty())
            .collect();
        assert!(
            stall_hitches.len() >= 2,
            "Phase B expected >= 2 real sampled hitches (>= 25ms with non-empty frames), got {}: {:#?}\nraw:\n{raw_hb}",
            stall_hitches.len(),
            hitches_hb.hitches
        );
        assert!(
            stall_hitches.iter().any(|h| {
                h.frames.iter().any(|f| {
                    f.demangled_symbol
                        .as_deref()
                        .is_some_and(|s| s.contains("feelCoreSimulatedStallWork"))
                })
            }),
            "Phase B expected demangled 'feelCoreSimulatedStallWork' in sampled main-thread stack frames: {stall_hitches:#?}"
        );

        // Verify strictly monotonic ts_ms across hitches and summary.
        let mut prev_ts = 0.0_f64;
        for h in &hitches_hb.hitches {
            let ts = h
                .ts_ms
                .unwrap_or_else(|| panic!("hitch missing monotonic ts_ms: {h:#?}"));
            assert!(
                ts >= prev_ts,
                "hitch ts_ms moved backwards: {ts} < {prev_ts} in {:#?}",
                hitches_hb.hitches
            );
            prev_ts = ts;
        }
        assert!(
            stall_hitches[1].ts_ms.unwrap() > stall_hitches[0].ts_ms.unwrap(),
            "second stall must have strictly greater monotonic ts_ms than first stall: {stall_hitches:#?}"
        );
        assert!(
            meta_hb.summary_ts_ms.unwrap() >= prev_ts,
            "summary_ts_ms ({:?}) must be >= last hitch ts_ms ({prev_ts})",
            meta_hb.summary_ts_ms
        );

        let body_hb = rep_hb
            .body_evaluations
            .as_measured()
            .unwrap_or_else(|| panic!("Phase B body_evaluations must be measured:\n{raw_hb}"));
        assert!(
            body_hb
                .per_view
                .get("FeelCoreCardView")
                .copied()
                .unwrap_or(0)
                >= 2,
            "Phase B expected >= 2 SwiftUI FeelCoreCardView body evaluations, got {body_hb:#?}"
        );
        assert!(rep_hb.scroll_jumps.is_unavailable());
        assert_eq!(
            rep_hb.scroll_jumps.unavailable_reason(),
            Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
        );

        // Inspect Phase B JSONL via real CLI `xcloom feel inspect-report --sixty-hz --json`!
        let inspect_out = Command::new(xcloom_bin())
            .args([
                "feel",
                "inspect-report",
                feel_log.to_str().unwrap(),
                "--sixty-hz",
                "--json",
            ])
            .output()
            .expect("run xcloom feel inspect-report on Phase B JSONL");
        assert!(
            !inspect_out.status.success(),
            "inspect-report must exit non-zero when real main-thread hitches exceed 60Hz budget"
        );
        let inspect_json: Value =
            serde_json::from_slice(&inspect_out.stdout).expect("parse inspect-report JSON");
        assert_eq!(
            inspect_json["report"]["scroll_jumps"]["state"],
            "unavailable"
        );
        assert_eq!(
            inspect_json["report"]["scroll_jumps"]["reason"],
            SCROLL_JUMPS_UNAVAILABLE_REASON
        );
        assert!(inspect_json["report"]["scroll_jumps"]
            .get("value")
            .is_none());
        assert_eq!(
            inspect_json["report"]["body_evaluations"]["state"],
            "measured"
        );
        assert_eq!(inspect_json["report"]["hitches"]["state"], "measured");
        eprintln!(
            "PHASE B HITCH+TS_MS+BODY PASSED: hitches={} (sampled_stalls={}) body_evals={} discovered_body_symbols={} scroll_jumps=unavailable",
            hitches_hb.hitches.len(),
            stall_hitches.len(),
            body_hb.total_evals,
            meta_hb.discovered_body_symbols
        );

        // === Phase C: 300s (5-minute) Chaos Stability Oracle (fresh seed, ZERO intentional crashes) ===
        let chaos_envs = [
            ("CHAOS_SEED", seed_str.as_str()),
            ("CHAOS_SECS", secs_str.as_str()),
        ];
        let chaos_timeout = stability_secs.saturating_add(8);
        let (rep_chaos, gt_chaos, raw_chaos) =
            run_feel_core_probe_on(&sim_ctx, "chaos", chaos_timeout, &chaos_envs);
        let chaos_done = gt_chaos
            .iter()
            .find(|v| v["event"].as_str() == Some("chaos_done"))
            .unwrap_or_else(|| {
                panic!(
                    "Phase C chaos did NOT finish cleanly! seed={seed} gt_tail={:#?}\n{raw_chaos}",
                    gt_chaos.iter().rev().take(5).collect::<Vec<_>>()
                )
            });
        let chaos_steps = chaos_done["val_a"].as_f64().unwrap_or(0.0);
        let chaos_elapsed = chaos_done["val_b"].as_f64().unwrap_or(0.0);
        let chaos_note = chaos_done["note"].as_str().unwrap_or("");
        assert!(
            chaos_elapsed + 2.0 >= stability_secs as f64,
            "Phase C chaos ended early: elapsed={chaos_elapsed:.1}s < {stability_secs}s ({chaos_note})"
        );
        for req_cat in [
            "nav", "modal", "tab", "swiftui", "resize", "dealloc", "mut", "life", "deinits",
        ] {
            let cnt: u64 = parse_kv_note(chaos_note, req_cat)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            assert!(
                cnt >= 1,
                "Phase C chaos must exercise '{req_cat}' >= 1 time (seed={seed} note={chaos_note})"
            );
        }
        let meta_chaos = rep_chaos
            .probe_metadata
            .as_measured()
            .unwrap_or_else(|| panic!("Phase C probe_metadata must be measured:\n{raw_chaos}"));
        assert!(
            meta_chaos.observer_active
                && meta_chaos.watcher_active
                && meta_chaos.runloop_iterations > 0
        );
        assert!(rep_chaos.scroll_jumps.is_unavailable());
        assert_eq!(
            rep_chaos.scroll_jumps.unavailable_reason(),
            Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
        );
        let body_chaos = rep_chaos
            .body_evaluations
            .as_measured()
            .expect("Phase C body_evaluations must be measured");
        assert!(body_chaos.total_evals >= 1);

        let uptime_end = Command::new("/usr/bin/uptime")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        eprintln!(
            "PHASE C CHAOS STABILITY PASSED: seed={seed} elapsed={chaos_elapsed:.1}s steps={chaos_steps:.0} \
             0 crashes 0 assertions | device={device_name} [{udid}] | uptime_start=({uptime_start}) | \
             uptime_end=({uptime_end}) | chaos=({chaos_note}) | runloop_iters={} body_evals={} \
             scroll_jumps=unavailable",
            meta_chaos.runloop_iterations,
            body_chaos.total_evals
        );
    }

    // Confirm ZERO simulators left booted by us AND ZERO new .ips crash reports!
    let booted_after = list_sim_devices(true).expect("list booted simulators after oracle");
    assert!(
        !booted_after
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid)),
        "simulator {udid} must be shut down after feel-hitch-core oracle completes"
    );
    let ips_after = snapshot_ips_files();
    let new_app_ips: Vec<_> = ips_after
        .difference(&ips_before)
        .filter(|name| {
            let low = name.to_ascii_lowercase();
            low.contains("feelhitchcoreapp")
                || low.contains("xcloom")
                || low.contains("feelhardeningoracle")
        })
        .cloned()
        .collect();
    assert!(
        new_app_ips.is_empty(),
        "ZERO new FeelHitchCoreApp/xcloom .ips crash reports allowed during feel-hitch-core oracle, found: {new_app_ips:?}"
    );
}

#[test]
fn sim_lease_refuses_booted_explicit_udid_and_skips_booted_auto_selection() {
    let pinned_udid = std::env::var("XCLOOM_SIM_UDID")
        .or_else(|_| std::env::var("XCLOOM_ORACLE_SIM_UDID"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // 1. Boot one fresh native Shutdown iPhone owned by this test (`lease_a`), respecting
    //    XCLOOM_SIM_UDID / XCLOOM_ORACLE_SIM_UDID when set.
    let lease_a = SimLeaseGuard::acquire(pinned_udid.as_deref())
        .expect("acquire first native Shutdown iPhone lease");
    let udid_a = lease_a.udid().to_string();
    assert!(lease_a.we_booted());
    assert!(
        matches!(
            lease_a.boot_backend(),
            "custom_sim_boot" | "sim-boot" | "xcrun_simctl_boot"
        ),
        "unexpected boot_backend: {}",
        lease_a.boot_backend()
    );
    assert!(
        lease_a.boot_token().is_some_and(|t| !t.is_empty()),
        "leased simulator must capture live launchd_sim boot token"
    );

    // 2a. Explicit UDID currently leased by `lease_a` -> SimLeaseGuard::acquire(Some(&udid_a))
    //     MUST return Err immediately via per-UDID flock AND leave `udid_a` Booted.
    let err_flock = SimLeaseGuard::acquire(Some(&udid_a))
        .expect_err("explicit UDID currently leased by another holder must be rejected");
    let err_flock_msg = format!("{err_flock:#}");
    assert!(
        err_flock_msg.to_ascii_lowercase().contains("flock")
            || err_flock_msg.to_ascii_lowercase().contains("booted"),
        "expected flock-busy or already-booted refusal error, got: {err_flock_msg}"
    );
    let booted_mid = list_sim_devices(true).expect("list booted sims after explicit refusal");
    assert!(
        booted_mid
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid_a)),
        "failed SimLeaseGuard::acquire(Some(booted)) MUST NOT shut down {udid_a}"
    );

    // 2b. Simulate another non-xcloom process that booted `udid_a` without our flock (using a
    //     fresh isolated lock dir): pre-boot `simctl list` check MUST still refuse `udid_a` with
    //     "Booted" and leave `udid_a` Booted.
    let alt_lock_td = tempfile::tempdir().expect("tempdir for alt flock dir");
    let opts = xcloom_sim::boot::BootOptions::from_env(true, false).expect("boot options");
    let err_booted = SimLeaseGuard::acquire_with_options(Some(&udid_a), &opts, alt_lock_td.path())
        .expect_err("explicit UDID already Booted without flock must still be rejected");
    let err_booted_msg = format!("{err_booted:#}");
    assert!(
        err_booted_msg.to_ascii_lowercase().contains("booted"),
        "expected pre-boot already-booted refusal error, got: {err_booted_msg}"
    );
    let booted_mid2 = list_sim_devices(true).expect("list booted sims after pre-boot refusal");
    assert!(
        booted_mid2
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid_a)),
        "pre-boot refusal MUST NOT shut down {udid_a}"
    );

    // 3. When no single UDID is pinned via XCLOOM_SIM_UDID, unspecified SimLeaseGuard::acquire(None)
    //    MUST skip `udid_a` and boot a DIFFERENT native Shutdown iPhone (`lease_b`), and dropping
    //    `lease_b` MUST shut down ONLY `udid_b` while leaving `udid_a` Booted.
    if pinned_udid.is_none() {
        let udid_b;
        {
            let lease_b = SimLeaseGuard::acquire(None)
                .expect("acquire second native Shutdown iPhone while first is booted");
            udid_b = lease_b.udid().to_string();
            assert!(lease_b.we_booted());
            assert!(
                !udid_b.eq_ignore_ascii_case(&udid_a),
                "unspecified SimLeaseGuard::acquire(None) must skip already-booted {udid_a}, got {udid_b}"
            );
        }

        let booted_after_b =
            list_sim_devices(true).expect("list booted sims after dropping lease_b");
        assert!(
            !booted_after_b
                .iter()
                .any(|d| d.udid.eq_ignore_ascii_case(&udid_b)),
            "dropping lease_b must shut down {udid_b}"
        );
        assert!(
            booted_after_b
                .iter()
                .any(|d| d.udid.eq_ignore_ascii_case(&udid_a)),
            "dropping lease_b MUST NOT shut down {udid_a}"
        );
    }

    // 4. Dropping `lease_a` shuts down `udid_a` cleanly (0 simulators left booted by us).
    drop(lease_a);
    let booted_final = list_sim_devices(true).expect("list booted sims after dropping lease_a");
    assert!(
        !booted_final
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid_a)),
        "dropping lease_a must shut down {udid_a}"
    );
}
