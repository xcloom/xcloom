#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;
use xcloom_core::edge_tunnel::crash_report::{
    CrashReport, CrashSource, Lifecycle, RingSource, Termination, MAX_CRASH_REPORT_BYTES,
};
use xcloom_sim::device_agent_sources::{XCLOOM_CRASH_RECORDER_C, XCLOOM_HOT_KERNEL_SWIFT};

fn compile_crash_driver(td: &Path) -> PathBuf {
    let crash_c = td.join("xcloom_crash_recorder.c");
    let crash_o = td.join("xcloom_crash_recorder.o");
    let helper_c = td.join("xcloom_test_helpers.c");
    let helper_o = td.join("xcloom_test_helpers.o");
    let main_swift = td.join("main.swift");
    let bin = td.join("crash_driver");

    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C).unwrap();
    fs::write(
        &helper_c,
        r#"
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

extern void xcloom_crash_set_lifecycle(uint32_t lifecycle);
extern void xcloom_crash_heartbeat_tick(void);
extern void xcloom_crash_alive_tick(void);
extern uint64_t xcloom_crash_ring_write_idx(void);

#include <fcntl.h>
#include <sched.h>
#include <signal.h>

void xcloom_test_wait_ring_advance(uint64_t target_idx) {
    for (int i = 0; i < 200000; i++) {
        if (xcloom_crash_ring_write_idx() >= target_idx) {
            return;
        }
        sched_yield();
    }
}

static char g_chain_marker_path[512];

static void xcloom_test_prior_abrt_handler(int sig) {
    (void)sig;
    if (g_chain_marker_path[0] != '\0') {
        int fd = open(g_chain_marker_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            const char msg[] = "CHAINED_OK\n";
            (void)write(fd, msg, sizeof(msg) - 1);
            close(fd);
        }
    }
    _exit(72);
}

void xcloom_test_install_prior_abrt_handler(const char *marker_path) {
    if (!marker_path) return;
    size_t i = 0;
    while (i + 1 < sizeof(g_chain_marker_path) && marker_path[i] != '\0') {
        g_chain_marker_path[i] = marker_path[i];
        i++;
    }
    g_chain_marker_path[i] = '\0';
    struct sigaction sa;
    sa.sa_handler = xcloom_test_prior_abrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGABRT, &sa, NULL);
}

__attribute__((noinline))
void xcloom_test_trigger_sigsegv(void) {
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)0x10;
    *p = 0xDEADBEEFULL;
}

__attribute__((noinline))
void xcloom_test_trigger_abort(void) {
    const char *allow_real_crash = getenv("XCLOOM_ORACLE_ALLOW_REAL_CRASH");
    if (!allow_real_crash || allow_real_crash[0] != '1') {
        _exit(73);
    }
    abort();
}

void xcloom_test_mark_active_and_tick(void) {
    xcloom_crash_set_lifecycle(1u);
    xcloom_crash_heartbeat_tick();
    xcloom_crash_alive_tick();
}

void xcloom_test_raw_exit(int code) {
    _exit(code);
}
"#,
    )
    .unwrap();

    for (src, obj) in [(&crash_c, &crash_o), (&helper_c, &helper_o)] {
        let cc = Command::new("/usr/bin/xcrun")
            .args(["clang", "-c", "-O2", "-g", "-Wall", "-Wextra", "-Werror"])
            .arg(src)
            .arg("-o")
            .arg(obj)
            .output()
            .expect("compile C object for crash oracle");
        assert!(
            cc.status.success(),
            "clang failed for {}:\n{}",
            src.display(),
            String::from_utf8_lossy(&cc.stderr)
        );
    }

    let driver_swift = format!(
        r#"{kernel}
#if DEBUG
@_silgen_name("xcloom_test_trigger_sigsegv")
func xcloom_test_trigger_sigsegv()
@_silgen_name("xcloom_test_trigger_abort")
func xcloom_test_trigger_abort()
@_silgen_name("xcloom_test_mark_active_and_tick")
func xcloom_test_mark_active_and_tick()
@_silgen_name("xcloom_test_raw_exit")
func xcloom_test_raw_exit(_ code: Int32)
@_silgen_name("xcloom_test_install_prior_abrt_handler")
func xcloom_test_install_prior_abrt_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_crash_ring_write_idx")
func xcloom_crash_ring_write_idx() -> UInt64
@_silgen_name("xcloom_test_wait_ring_advance")
func xcloom_test_wait_ring_advance(_ targetIdx: UInt64)

@inline(never)
func crashInSwiftFatalError() -> Never {{
    let allowRealCrash = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_ALLOW_REAL_CRASH"] == "1"
    if !allowRealCrash {{
        _exit(73)
    }}
    fatalError("xcloom_fatal_boom_42")
}}

@main
struct XCLoomCrashOracleDriver {{
    static func main() {{
        let args = CommandLine.arguments
        let mode = args.count > 1 ? args[1] : "harvest"
        let env = ProcessInfo.processInfo.environment
        let epoch = env["XCLOOM_TEST_EPOCH"] ?? UUID().uuidString.uppercased()
        let installId = env["XCLOOM_TEST_INSTALL_ID"] ?? "INST-ORACLE-001"
        let baseline = env["XCLOOM_TEST_BASELINE"] ?? "11111111-2222-3333-4444-555555555555"
        let buildId = env["XCLOOM_TEST_BUILD_ID"] ?? "buildnonce01"

        if mode == "chained_sigabrt", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_prior_abrt_handler($0) }}
        }}

        XCLoomCrashRecorder.shared.installAndHarvestPreviousSession(
            processEpoch: epoch,
            installId: installId,
            baselineUuid: baseline,
            bundleBuildId: buildId
        )

        switch mode {{
        case "fatal_error":
            xcloom_test_mark_active_and_tick()
            for i in 0..<10 {{
                XCLoomCrashRecorder.shared.appendKernelLog("step_\(i)_ok")
            }}
            // Multi-byte 3-byte UTF-8 payload > 96 bytes (using Unicode scalar escapes) to verify
            // safe UTF-8 splitting across 96-byte ring slots without raw CJK in source.
            XCLoomCrashRecorder.shared.appendBreadcrumb(
                "tap " + String(repeating: "\u{{4E00}}\u{{4E01}}\u{{4E02}}\u{{4E03}}\u{{4E04}}\u{{4E05}}\u{{4E06}}\u{{4E07}}\u{{4E08}}\u{{4E09}}", count: 8)
            )
            XCLoomCrashRecorder.shared.appendKernelLog("before_fatal_error")
            crashInSwiftFatalError()

        case "sigsegv":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigsegv")
            xcloom_test_trigger_sigsegv()

        case "nsexception":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_nsexception")
            NSException(
                name: NSExceptionName("XCLoomBoomException"),
                reason: "bad index 99",
                userInfo: nil
            ).raise()

        case "sigkill_active":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigkill_marker")
            print("READY")
            fflush(stdout)
            while true {{
                pause()
            }}

        case "clean_exit":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("clean_exit_run")
            exit(0)

        case "double_crash_install_only":
            print("INSTALLED")
            fflush(stdout)
            xcloom_test_raw_exit(71)

        case "overflow_ring_crash":
            xcloom_test_mark_active_and_tick()
            for i in 0..<600 {{
                XCLoomCrashRecorder.shared.appendKernelLog(
                    "overflow_entry_\(i)_" + String(repeating: "x", count: 64)
                )
            }}
            xcloom_test_trigger_abort()

        case "ansi_escape_overflow_crash":
            xcloom_test_mark_active_and_tick()
            // Every slot filled with 96 ESC (0x1B) control bytes -> 6x JSON expansion (\u001b)
            // overflows a 220 KiB C buffer (`> 300 KiB` raw JSON) to verify P0-1 escalation & trim.
            let escLine = String(repeating: "\u{{001B}}", count: 96)
            for _ in 0..<520 {{
                XCLoomCrashRecorder.shared.appendKernelLog(escLine)
            }}
            xcloom_test_trigger_abort()

        case "chained_sigabrt":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_chained_abort")
            xcloom_test_trigger_abort()

        case "stdio_tee_crash":
            xcloom_test_mark_active_and_tick()
            let beforeIdx = xcloom_crash_ring_write_idx()
            print("xcloom_tee_stdout_line_77")
            fflush(stdout)
            fputs("xcloom_tee_stderr_line_88\n", stderr)
            fflush(stderr)
            xcloom_test_wait_ring_advance(beforeIdx + 2)
            xcloom_test_trigger_abort()

        case "harvest":
            let queued = XCLoomCrashRecorder.shared.finalizeAndQueuePendingCrashIfNeeded(
                consecutiveLaunchCrashes: 1,
                rolledBack: false
            )
            print("OUTBOX=\(queued ?? "NONE")")
            if let prev = XCLoomCrashRecorder.shared.previousSessionFacts,
               let d = xcSafeJSONData(prev, options: [.sortedKeys]),
               let s = String(data: d, encoding: .utf8) {{
                print("PREV_SESSION=\(s)")
            }} else {{
                print("PREV_SESSION=NONE")
            }}

        default:
            fputs("unknown mode: \(mode)\n", stderr)
            exit(2)
        }}
    }}
}}
#endif
"#,
        kernel = XCLOOM_HOT_KERNEL_SWIFT
    );
    fs::write(&main_swift, driver_swift).unwrap();

    let build = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-g",
            "-parse-as-library",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "Network",
            "-framework",
            "CryptoKit",
            "-framework",
            "QuartzCore",
            "-lcompression",
            "-lobjc",
        ])
        .arg(&main_swift)
        .arg(&crash_o)
        .arg(&helper_o)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("swiftc crash oracle driver");
    assert!(
        build.status.success(),
        "swiftc crash oracle failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    bin
}

struct HarvestResult {
    outbox_path: Option<PathBuf>,
    prev_session_json: Option<String>,
}

fn run_driver_harvest(bin: &Path, home: &Path, state_dir: &Path, epoch: &str) -> HarvestResult {
    let out = Command::new(bin)
        .arg("harvest")
        .env("HOME", home)
        .env("XCLOOM_CRASH_STATE_DIR", state_dir)
        .env("XCLOOM_CRASH_TEST_EXIT", "1")
        .env("XCLOOM_TEST_EPOCH", epoch)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
        .output()
        .expect("run harvest");
    assert!(
        out.status.success(),
        "harvest failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut outbox_path = None;
    let mut prev_session_json = None;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("OUTBOX=")
            && rest != "NONE"
        {
            outbox_path = Some(PathBuf::from(rest));
        }
        if let Some(rest) = line.strip_prefix("PREV_SESSION=")
            && rest != "NONE"
        {
            prev_session_json = Some(rest.to_string());
        }
    }
    HarvestResult {
        outbox_path,
        prev_session_json,
    }
}

fn run_crashing_child(bin: &Path, mode: &str, home: &Path, state_dir: &Path, epoch: &str) -> i32 {
    let out = Command::new(bin)
        .arg(mode)
        .env("HOME", home)
        .env("XCLOOM_CRASH_STATE_DIR", state_dir)
        .env("XCLOOM_CRASH_TEST_EXIT", "1")
        .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
        .env("XCLOOM_TEST_EPOCH", epoch)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
        .output()
        .expect("run crashing child");
    out.status.code().unwrap_or(-1)
}

#[test]
fn real_darwin_crash_recorder_captures_swift_fatal_sigsegv_nsexception_sigkill_and_ring_bounds() {
    let td = TempDir::new().unwrap();
    let bin = compile_crash_driver(td.path());

    // Scenario 1: Real Swift fatalError("xcloom_fatal_boom_42") -> __DATA,__crash_info + SIGTRAP + UTF-8 ring!
    {
        let home = td.path().join("s1_home");
        let state = td.path().join("s1_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "fatal_error", &home, &state, "EPOCH-FATAL-1");
        assert_eq!(
            code, 70,
            "fatalError child must exit cleanly via handler _exit(70) without ReportCrash dialog"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-HARVEST-1");
        let outbox = h.outbox_path.expect("expected crash_report in outbox");
        let raw = fs::read(&outbox).unwrap();
        assert!(raw.len() <= MAX_CRASH_REPORT_BYTES);
        let report = CrashReport::from_slice(&raw)
            .expect("Swift crash_report JSON must pass strict Rust CrashReport::from_slice");
        assert_eq!(report.source, CrashSource::Recorder);
        assert_eq!(report.crash_id.as_str(), "EPOCH-FATAL-1-1");
        assert_eq!(report.previous_session.process_epoch, "EPOCH-FATAL-1");
        assert_eq!(report.current_session.process_epoch, "EPOCH-HARVEST-1");
        assert_eq!(report.consecutive_launch_crashes, 1);
        assert!(!report.rolled_back);
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, .. }) if signal == libc::SIGTRAP
            ),
            "expected SIGTRAP for Swift fatalError, got {:?}",
            report.termination
        );
        assert!(
            report
                .crash_info_messages
                .iter()
                .any(|m| m.contains("xcloom_fatal_boom_42")),
            "expected Swift fatalError message in __DATA,__crash_info, got: {:?}",
            report.crash_info_messages
        );
        assert!(
            report.frames.len() >= 2,
            "expected >= 2 unwound stack frames, got {}",
            report.frames.len()
        );
        let pc = report.registers.expect("expected registers").pc;
        assert_ne!(pc, 0);
        assert!(
            !report.images.is_empty(),
            "expected non-empty loaded image table"
        );
        let ring = report.ring.expect("expected flight ring");
        assert!(
            ring.records
                .iter()
                .any(|r| r.src == RingSource::Kernel && r.text == "before_fatal_error"),
            "expected kernel log in ring: {:?}",
            ring.records
        );
        assert!(
            ring.records.iter().any(|r| r.src == RingSource::Breadcrumb),
            "expected UTF-8 breadcrumb record in ring"
        );
        assert!(
            h.prev_session_json.is_some(),
            "expected previous_session facts for hello"
        );
        // .prev files must be cleared after outbox persistence!
        assert!(!state.join("pending_crash.bin.prev").exists());
    }

    // Scenario 2: Real SIGSEGV (bad address 0x10).
    {
        let home = td.path().join("s2_home");
        let state = td.path().join("s2_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "sigsegv", &home, &state, "EPOCH-SEGV-1");
        assert_eq!(code, 70);
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-SEGV-H");
        let raw = fs::read(h.outbox_path.expect("expected SIGSEGV report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, addr, .. })
                    if (signal == libc::SIGSEGV || signal == libc::SIGBUS) && addr == 0x10
            ),
            "expected SIGSEGV/SIGBUS at 0x10, got {:?}",
            report.termination
        );
        assert!(!report.frames.is_empty());
        assert!(
            report.images.iter().any(|im| im.contains(report.frames[0])),
            "top SIGSEGV frame {:#x} must map to a recorded image: {:?}",
            report.frames[0],
            report.images
        );
    }

    // Scenario 3: Two-phase Objective-C NSException -> unified single crash_id + Exception termination.
    {
        let home = td.path().join("s3_home");
        let state = td.path().join("s3_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "nsexception", &home, &state, "EPOCH-EXC-1");
        assert_eq!(code, 70);
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-EXC-H");
        let raw = fs::read(h.outbox_path.expect("expected NSException report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-EXC-1-1");
        assert!(
            matches!(
                &report.termination,
                Some(Termination::Exception { name, reason, signal })
                    if name == "XCLoomBoomException"
                        && reason == "bad index 99"
                        && *signal == Some(libc::SIGABRT)
            ),
            "expected unified NSException + SIGABRT, got {:?}",
            report.termination
        );
        assert!(!report.frames.is_empty());
        assert!(
            report.registers.is_none(),
            "NSException frames are callStackReturnAddresses, not fault registers"
        );
    }

    // Scenario 4: Real SIGKILL while ACTIVE -> XNU MAP_SHARED ring & sentinel survive without any handler!
    {
        let home = td.path().join("s4_home");
        let state = td.path().join("s4_state");
        fs::create_dir_all(&home).unwrap();
        let mut child = Command::new(&bin)
            .arg("sigkill_active")
            .env("HOME", &home)
            .env("XCLOOM_CRASH_STATE_DIR", &state)
            .env("XCLOOM_CRASH_TEST_EXIT", "1")
            .env("XCLOOM_TEST_EPOCH", "EPOCH-KILL-1")
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn sigkill_active child");
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");

        child.kill().expect("send SIGKILL");
        let _ = child.wait();

        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-KILL-H");
        let raw = fs::read(
            h.outbox_path
                .expect("expected foreground_termination report"),
        )
        .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.termination, None);
        assert_eq!(report.previous_session.lifecycle, Lifecycle::Active);
        assert!(!report.previous_session.clean_exit);
        assert!(!report.previous_session.debugger_attached);
        assert!(report.previous_session.last_main_heartbeat_ms.is_some());
        assert!(report.previous_session.last_alive_ms.is_some());
        let ring = report
            .ring
            .expect("ring must survive SIGKILL via MAP_SHARED");
        assert!(
            ring.records
                .iter()
                .any(|r| r.text == "before_sigkill_marker"),
            "expected pre-SIGKILL log entry to survive in MAP_SHARED ring: {:?}",
            ring.records
        );
    }

    // Scenario 5: Clean exit (atexit) -> ZERO crash_report queued, previous_session still captured for hello!
    {
        let home = td.path().join("s5_home");
        let state = td.path().join("s5_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "clean_exit", &home, &state, "EPOCH-CLEAN-1");
        assert_eq!(code, 0);
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-CLEAN-H");
        assert!(
            h.outbox_path.is_none(),
            "clean exit must NOT queue a crash_report: {:?}",
            h.outbox_path
        );
        let prev = h
            .prev_session_json
            .expect("clean exit must still populate previous_session for hello");
        let val: serde_json::Value = serde_json::from_str(&prev).unwrap();
        assert_eq!(val["clean_exit"], serde_json::json!(true));
        assert_eq!(val["lifecycle"], serde_json::json!("terminating"));
    }

    // Scenario 6: Double startup crash preserves Launch 1's `.prev` crash report without clobbering!
    {
        let home = td.path().join("s6_home");
        let state = td.path().join("s6_state");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(
            run_crashing_child(&bin, "sigsegv", &home, &state, "EPOCH-DBL-1"),
            70
        );
        // Launch 2 installs (rotates Launch 1 -> .prev) and dies before queuing outbox.
        assert_eq!(
            run_crashing_child(
                &bin,
                "double_crash_install_only",
                &home,
                &state,
                "EPOCH-DBL-2"
            ),
            71
        );
        // Launch 3 MUST still harvest Launch 1's crash intact!
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-DBL-3");
        let raw = fs::read(
            h.outbox_path
                .expect("Launch 1 crash must survive Launch 2 abort"),
        )
        .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-DBL-1-1");
    }

    // Scenario 7: 600-entry ring overflow stays strictly bounded (<= 192 KiB, dropped >= 92) and valid!
    {
        let home = td.path().join("s7_home");
        let state = td.path().join("s7_state");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(
            run_crashing_child(&bin, "overflow_ring_crash", &home, &state, "EPOCH-OVF-1"),
            70
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-OVF-H");
        let raw = fs::read(h.outbox_path.expect("expected overflow report")).unwrap();
        assert!(
            raw.len() <= MAX_CRASH_REPORT_BYTES,
            "encoded report {} > {}",
            raw.len(),
            MAX_CRASH_REPORT_BYTES
        );
        let report = CrashReport::from_slice(&raw).unwrap();
        let ring = report.ring.expect("expected ring");
        assert!(ring.records.len() <= 508);
        assert!(
            ring.dropped >= 92,
            "expected >= 92 overwritten slots, got {}",
            ring.dropped
        );
    }

    // Scenario 8: Chained previous SIGABRT handler still runs after our recorder persists READY!
    {
        let home = td.path().join("s8_home");
        let state = td.path().join("s8_state");
        let marker = td.path().join("s8_chain_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = Command::new(&bin)
            .arg("chained_sigabrt")
            .env("HOME", &home)
            .env("XCLOOM_CRASH_STATE_DIR", &state)
            .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
            .env("XCLOOM_TEST_EPOCH", "EPOCH-CHAIN-1")
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
            .env("XCLOOM_TEST_CHAIN_MARKER", &marker)
            .output()
            .expect("run chained_sigabrt");
        assert_eq!(
            out.status.code(),
            Some(72),
            "prior SIGABRT handler must run after xcloom recorder and exit 72"
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "CHAINED_OK\n");
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-CHAIN-H");
        let raw = fs::read(h.outbox_path.expect("expected chained crash report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-CHAIN-1-1");
        assert!(matches!(
            report.termination,
            Some(Termination::Signal { signal, .. }) if signal == libc::SIGABRT
        ));
    }

    // Scenario 9: Opt-in `XCLOOM_STDIO_TEE=1` captures stdout/stderr lines into RingSource::Stdio.
    {
        let home = td.path().join("s9_home");
        let state = td.path().join("s9_state");
        fs::create_dir_all(&home).unwrap();
        let out = Command::new(&bin)
            .arg("stdio_tee_crash")
            .env("HOME", &home)
            .env("XCLOOM_CRASH_STATE_DIR", &state)
            .env("XCLOOM_CRASH_TEST_EXIT", "1")
            .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
            .env("XCLOOM_STDIO_TEE", "1")
            .env("XCLOOM_STDIO_TEE_FORCE", "1")
            .env("XCLOOM_TEST_EPOCH", "EPOCH-TEE-1")
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
            .output()
            .expect("run stdio_tee_crash");
        assert_eq!(out.status.code(), Some(70));
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-TEE-H");
        let raw = fs::read(h.outbox_path.expect("expected stdio tee crash report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        let ring = report.ring.expect("expected ring");
        assert!(
            ring.records
                .iter()
                .any(|r| r.src == RingSource::Stdio && r.text.contains("xcloom_tee_stdout_line_77")),
            "expected stdout line in Stdio ring: {:?}",
            ring.records
        );
        assert!(
            ring.records
                .iter()
                .any(|r| r.src == RingSource::Stdio && r.text.contains("xcloom_tee_stderr_line_88")),
            "expected stderr line in Stdio ring: {:?}",
            ring.records
        );
    }

    // Scenario 10 (P0-1 regression): 508 slots of 96 ESC control bytes expand 6x in JSON (> 300 KiB),
    // overflowing a 220 KiB buffer; Swift escalates buffer capacity, trims to <= 192 KiB, and clears `.prev`.
    {
        let home = td.path().join("s10_home");
        let state = td.path().join("s10_state");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(
            run_crashing_child(
                &bin,
                "ansi_escape_overflow_crash",
                &home,
                &state,
                "EPOCH-ANSI-1"
            ),
            70
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-ANSI-H");
        let raw = fs::read(
            h.outbox_path
                .expect("ANSI escape heavy ring must escalate buffer and persist bounded report"),
        )
        .unwrap();
        assert!(
            raw.len() <= MAX_CRASH_REPORT_BYTES,
            "encoded report {} > {}",
            raw.len(),
            MAX_CRASH_REPORT_BYTES
        );
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-ANSI-1-1");
        assert!(report.truncated, "trimmed report must set truncated=true");
        assert!(
            !state.join("pending_crash.bin.prev").exists(),
            ".prev must be cleared after successful escalated harvest (no permanent wedge)"
        );
    }
}
