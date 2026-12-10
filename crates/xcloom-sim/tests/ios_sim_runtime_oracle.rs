//! Real booted iOS Simulator T1 oracle for `xcloom_sim::runtime_launch`.
//!
//! Compiles a real `iphonesimulator` Swift `.app`, compiles both `XCLOOM_REPRO_SHIM_C`
//! (Mach-O `__DATA,__interpose` virtual clock) and `XCLOOM_FEEL_PROBE_C` (`CFRunLoop`
//! hitch sampler) for `iphonesimulator` (`LC_BUILD_VERSION` `platform 7`), acquires ONE
//! `Shutdown` iPhone simulator named by `XCLOOM_SIM_UDID` (required) via `SimLeaseGuard`,
//! hydrates its app container via APFS `clonefile(2)`, launches via `simctl launch --console`
//! with `SIMCTL_CHILD_DYLD_INSERT_LIBRARIES`, and verifies live virtual epoch interposition,
//! live `MAIN_THREAD_HITCH` JSONL emission, and clean simulator shutdown on `Drop`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_sim::{
    compile_ios_simulator_dylib, compile_ios_simulator_dylib_with_libraries, host_simulator_arch,
    hydrate_simulator_app_container, launch_instrumented_sim_app, list_sim_devices,
    MachOBuildPlatform, SimInstrumentedLaunchSpec, SimLeaseGuard,
};

/// Read the C source behind `pub const|static <const_name>: &str`, whether it is an inline raw
/// string (`r#"..."#`) or `include_str!("<relative path>")`.
fn extract_raw_rust_const(rs_path: &Path, const_name: &str) -> String {
    let src = fs::read_to_string(rs_path)
        .unwrap_or_else(|e| panic!("reading {} for {const_name}: {e}", rs_path.display()));
    for kw in ["const", "static"] {
        let include_marker = format!("pub {kw} {const_name}: &str = include_str!(\"");
        if let Some(pos) = src.find(&include_marker) {
            let tail = &src[pos + include_marker.len()..];
            let end = tail
                .find("\")")
                .unwrap_or_else(|| panic!("unterminated include_str! for {const_name}"));
            let included = rs_path
                .parent()
                .expect("source file has a parent dir")
                .join(&tail[..end]);
            return fs::read_to_string(&included).unwrap_or_else(|e| {
                panic!(
                    "reading include_str! target {} for {const_name}: {e}",
                    included.display()
                )
            });
        }
    }
    for kw in ["const", "static"] {
        let marker = format!("pub {kw} {const_name}: &str = r#\"");
        if let Some(pos) = src.find(&marker) {
            let tail = &src[pos + marker.len()..];
            let end = tail
                .find("\"#;")
                .unwrap_or_else(|| panic!("unterminated raw string for {const_name}"));
            return tail[..end].to_string();
        }
    }
    panic!(
        "missing pub const/static {const_name}: &str in {}",
        rs_path.display()
    );
}

/// Frameworks and `-l` libraries `XCLOOM_REPRO_SHIM_C` links against (mirrors
/// `xcloom_repro::REPRO_SHIM_APPLE_FRAMEWORKS` / `REPRO_SHIM_APPLE_LIBRARIES`).
const REPRO_SHIM_FRAMEWORKS: &[&str] = &["CoreFoundation", "Foundation", "Security"];
const REPRO_SHIM_LIBRARIES: &[&str] = &["objc"];

fn build_minimal_ios_sim_app(work_dir: &Path, bundle_id: &str) -> PathBuf {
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

    let app_dir = work_dir.join("SimRuntimeOracle.app");
    fs::create_dir_all(&app_dir).expect("create .app bundle dir");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>SimRuntimeOracle</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>SimRuntimeOracle</string>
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

let epochMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
print("EPOCH_MS=\(epochMs)")

let docsUrl = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
let seedUrl = docsUrl.appendingPathComponent("seed.txt")
let seedText = (try? String(contentsOf: seedUrl, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "MISSING"
print("HYDRATED_SEED=\(seedText)")
fflush(stdout)

let mainRL = CFRunLoopGetMain()
CFRunLoopPerformBlock(mainRL, CFRunLoopMode.defaultMode.rawValue) {
    var req = timespec(tv_sec: 0, tv_nsec: 40_000_000)
    var rem = timespec(tv_sec: 0, tv_nsec: 0)
    Darwin.nanosleep(&req, &rem)
    print("HITCH_BLOCK_DONE=1")
    fflush(stdout)
}
CFRunLoopWakeUp(mainRL)
_ = CFRunLoopRunInMode(.defaultMode, 0.12, false)
print("RUNLOOP_DONE=1")
fflush(stdout)
Darwin.exit(0)
"#;
    let swift_path = work_dir.join("main.swift");
    fs::write(&swift_path, swift_src).expect("write main.swift");

    let bin_path = app_dir.join("SimRuntimeOracle");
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

struct AppUninstallGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for AppUninstallGuard {
    fn drop(&mut self) {
        let _uninstall = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
    }
}

#[test]
fn real_booted_ios_simulator_interposes_virtual_clock_and_captures_runloop_hitch() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let feel_rs = manifest_dir.join("../xcloom-feel/src/probe_source.rs");
    let repro_rs = manifest_dir.join("../xcloom-repro/src/replay_host.rs");

    let feel_probe_c = extract_raw_rust_const(&feel_rs, "XCLOOM_FEEL_PROBE_C");
    let repro_shim_c = extract_raw_rust_const(&repro_rs, "XCLOOM_REPRO_SHIM_C");

    let work = tempfile::tempdir().expect("tempdir for simulator oracle");
    let bundle_id = "dev.xcloom.sim.runtime.oracle";

    // 1. Compile minimal iOS Simulator .app and both iphonesimulator dylibs (platform 7 verified).
    let app_bundle = build_minimal_ios_sim_app(work.path(), bundle_id);

    let repro_dylib_stage = work.path().join("libXCLoomReproShim.dylib");
    let compiled_repro = compile_ios_simulator_dylib_with_libraries(
        &repro_shim_c,
        &repro_dylib_stage,
        REPRO_SHIM_FRAMEWORKS,
        REPRO_SHIM_LIBRARIES,
    )
    .expect("compile XCLOOM_REPRO_SHIM_C for iphonesimulator");
    assert_eq!(compiled_repro.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(compiled_repro.platform.platform_id(), Some(7));
    assert!(compiled_repro.adhoc_signed);

    let feel_dylib_stage = work.path().join("libXCLoomFeelProbe.dylib");
    let compiled_feel = compile_ios_simulator_dylib(
        &feel_probe_c,
        &feel_dylib_stage,
        &["CoreFoundation", "Foundation"],
    )
    .expect("compile XCLOOM_FEEL_PROBE_C for iphonesimulator");
    assert_eq!(compiled_feel.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(compiled_feel.platform.platform_id(), Some(7));
    assert!(compiled_feel.adhoc_signed);

    // 2. Acquire ONE Shutdown iPhone simulator via unified SimLeaseGuard (honoring XCLOOM_SIM_UDID).
    // This Mac's simulators are shared between projects, so the oracle boots only a simulator
    // named for it; without one the oracle run fails instead of borrowing someone else's.
    let named = std::env::var("XCLOOM_SIM_UDID").unwrap_or_default();
    assert!(
        !named.trim().is_empty(),
        "ios_sim_runtime_oracle boots a simulator: set XCLOOM_SIM_UDID to a Shutdown iPhone simulator created for it"
    );
    let udid;

    {
        let boot_guard = SimLeaseGuard::acquire_from_env()
            .unwrap_or_else(|e| panic!("SimLeaseGuard failed to acquire Shutdown iPhone: {e:#}"));
        udid = boot_guard.udid().to_string();

        // 3. Install the compiled .app onto the booted simulator.
        let install_out = Command::new("/usr/bin/xcrun")
            .args(["simctl", "install", boot_guard.udid()])
            .arg(&app_bundle)
            .output()
            .expect("xcrun simctl install");
        assert!(
            install_out.status.success(),
            "simctl install failed on {udid}: {}",
            String::from_utf8_lossy(&install_out.stderr)
        );
        // Declared after `boot_guard` so Rust drops it first (uninstalls while booted, then shuts down).
        let _uninstall_guard = AppUninstallGuard {
            udid: boot_guard.udid().to_string(),
            bundle_id: bundle_id.to_string(),
        };

        // 4. Hydrate Documents/seed.txt via APFS clonefile(2) inside the verified app data container.
        let seed_dir = work.path().join("seed");
        fs::create_dir_all(seed_dir.join("Documents")).expect("create seed/Documents");
        fs::write(
            seed_dir.join("Documents/seed.txt"),
            "xcloom-sim-apfs-seed-ok\n",
        )
        .expect("write seed.txt");

        let hydration = hydrate_simulator_app_container(boot_guard.udid(), bundle_id, &seed_dir)
            .expect("hydrate_simulator_app_container");
        assert!(hydration.files_hydrated >= 1);
        assert!(hydration.hydrated_roots.iter().any(|r| r == "Documents"));

        // Place compiled dylibs & JSONL report path inside the app's sandbox tmp/ directory so
        // dyld_sim and the sandboxed iOS Simulator process have guaranteed access.
        let app_tmp_dir = hydration.container_path.join("tmp");
        fs::create_dir_all(&app_tmp_dir).expect("ensure app sandbox tmp/");
        let repro_dylib = app_tmp_dir.join("libXCLoomReproShim.dylib");
        let feel_dylib = app_tmp_dir.join("libXCLoomFeelProbe.dylib");
        fs::copy(&compiled_repro.path, &repro_dylib).expect("copy repro dylib into app tmp/");
        fs::copy(&compiled_feel.path, &feel_dylib).expect("copy feel dylib into app tmp/");
        let report_path = app_tmp_dir.join("feel-report.jsonl");

        // 5. Launch instrumented iOS Simulator app with SIMCTL_CHILD_DYLD_INSERT_LIBRARIES.
        let spec = SimInstrumentedLaunchSpec {
            dylib_paths: vec![repro_dylib, feel_dylib],
            feel_report_path: Some(report_path.clone()),
            feel_hitch_ms: Some(8.33),
            virtual_epoch_ms: Some(1_700_000_000_000),
            virtual_clock_frozen: true,
            ..Default::default()
        };

        let launch = launch_instrumented_sim_app(
            boot_guard.udid(),
            bundle_id,
            &spec,
            &[],
            Duration::from_secs(30),
        )
        .expect("launch_instrumented_sim_app");

        assert!(
            !launch.timed_out,
            "simctl launch --console timed out; stdout={:?} stderr={:?}",
            launch.stdout, launch.stderr
        );
        assert_eq!(
            launch.exit_code,
            Some(0),
            "unexpected exit code; stdout={:?} stderr={:?}",
            launch.stdout,
            launch.stderr
        );

        // Proof 1: Virtual clock interposition worked live inside the iOS Simulator!
        assert!(
            launch.stdout.contains("EPOCH_MS=1700000000000"),
            "expected shifted virtual epoch EPOCH_MS=1700000000000 in simulator stdout, got:\nstdout:\n{}\nstderr:\n{}",
            launch.stdout,
            launch.stderr
        );
        assert!(
            launch
                .stdout
                .contains("HYDRATED_SEED=xcloom-sim-apfs-seed-ok"),
            "expected hydrated Documents/seed.txt output, got:\n{}",
            launch.stdout
        );

        // Proof 2: Real iOS Simulator CFRunLoop hitch JSONL record with duration_ms >= 25.0!
        let report_raw = fs::read_to_string(&report_path).unwrap_or_else(|e| {
            panic!(
                "missing feel probe JSONL report at {}: {e}\nstdout:\n{}\nstderr:\n{}",
                report_path.display(),
                launch.stdout,
                launch.stderr
            )
        });
        let events: Vec<serde_json::Value> = report_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSONL event from feel probe"))
            .collect();

        let has_init = events
            .iter()
            .any(|v| v.get("event").and_then(|e| e.as_str()) == Some("probe_init"));
        assert!(has_init, "missing probe_init event in:\n{report_raw}");

        let max_hitch_ms = events
            .iter()
            .filter(|v| v.get("event").and_then(|e| e.as_str()) == Some("hitch"))
            .filter_map(|v| v.get("duration_ms").and_then(|d| d.as_f64()))
            .fold(0.0_f64, f64::max);
        assert!(
            max_hitch_ms >= 25.0,
            "expected genuine iOS Simulator CFRunLoop hitch >= 25.0ms, got max_hitch_ms={max_hitch_ms:.3}ms in:\n{report_raw}"
        );

        let summary_hitches = events
            .iter()
            .find(|v| v.get("event").and_then(|e| e.as_str()) == Some("probe_summary"))
            .and_then(|v| v.get("total_hitches"))
            .and_then(|n| n.as_u64())
            .unwrap_or(0);
        assert!(
            summary_hitches >= 1,
            "expected probe_summary.total_hitches >= 1 in:\n{report_raw}"
        );

        let hitch_frames = events
            .iter()
            .filter(|v| v.get("event").and_then(|e| e.as_str()) == Some("hitch"))
            .filter_map(|v| v.get("frames").and_then(|f| f.as_array()))
            .map(Vec::len)
            .max()
            .unwrap_or(0);

        eprintln!(
            "[ios_sim_runtime_oracle] PASS udid={udid} backend={} \
             repro_platform={:?}(id={:?}) feel_platform={:?}(id={:?}) \
             hydrated_files={} clonefile_count={} launch_ms={} \
             max_hitch_ms={max_hitch_ms:.3} total_hitches={summary_hitches} max_frames={hitch_frames}",
            boot_guard.boot_backend(),
            compiled_repro.platform,
            compiled_repro.platform.platform_id(),
            compiled_feel.platform,
            compiled_feel.platform.platform_id(),
            hydration.files_hydrated,
            hydration.clonefile_count,
            launch.elapsed_ms
        );

        // End of scope drops `_uninstall_guard` first (while booted), then `boot_guard`
        // (`SimLeaseGuard::drop` verifies live boot_token and shuts down cleanly).
    }

    // Proof 3: SimBootGuard::drop shut the simulator back down cleanly!
    let still_booted = list_sim_devices(true).expect("list booted simulators after drop");
    assert!(
        !still_booted
            .iter()
            .any(|d| d.udid.eq_ignore_ascii_case(&udid)),
        "SimBootGuard::drop failed to shut down {udid}; still booted: {still_booted:?}"
    );
}
