#![cfg(target_os = "macos")]

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_feel::{
    compile_feel_probe_dylib, probe_injection_env, FeelAuditReport, FeelBudget, TraitSweepMatrix,
    DEFAULT_HITCH_BUDGET_120HZ_MS, SCROLL_JUMPS_UNAVAILABLE_REASON,
};

struct OracleFixtures {
    _temp_dir: TempDir,
    dylib_path: PathBuf,
    swift_bin_path: PathBuf,
}

static ORACLE_FIXTURES: OnceLock<OracleFixtures> = OnceLock::new();

const SWIFT_ORACLE_HOST_SRC: &str = r#"
import CoreFoundation
import Darwin
import Foundation

typealias RecordBodyEvalFn = @convention(c) (UnsafePointer<CChar>?) -> Void
typealias BeginInteractionFn = @convention(c) (UnsafePointer<CChar>?) -> UInt64
typealias EndInteractionFn = @convention(c) (UInt64) -> Void
typealias BeginIdleCheckFn = @convention(c) (Double) -> Void
typealias EndIdleCheckFn = @convention(c) () -> Void
typealias RecordTraitStepFn = @convention(c) (
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt32,
    UInt32
) -> Void
typealias FlushReportFn = @convention(c) (UnsafePointer<CChar>?) -> Void

func loadProbeSymbol<T>(_ name: String, as type: T.Type) -> T {
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), name) else {
        fputs("missing injected probe symbol: \(name)\n", stderr)
        exit(91)
    }
    return unsafeBitCast(sym, to: T.self)
}

var gSpinSink: UInt64 = 0

public protocol HeadlessView {}
public struct HeadlessText: HeadlessView {}
public struct ProbeDemoView {
    public init() {}
    public var body: some HeadlessView { HeadlessText() }
}

@inline(never)
public func touchProbeDemoView() -> Int {
    let v = ProbeDemoView()
    return String(describing: type(of: v.body)).count
}

@inline(never)
public func simulateExpensiveSqliteStep() {
    let startNs = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
    let targetNs: UInt64 = 35_000_000 // 35ms CPU stall on main CFRunLoop
    var acc: UInt64 = 0x9e37_79b9_7f4a_7c15
    while clock_gettime_nsec_np(CLOCK_UPTIME_RAW) &- startNs < targetNs {
        for _ in 0..<256 {
            acc = (acc &* 6364136223846793005) &+ 1442695040888963407
        }
    }
    gSpinSink ^= acc
}

@inline(never)
public func runFastMainSourceStep() {
    gSpinSink = gSpinSink &+ 1
}

func runOnMainRunLoopSource(_ perform: @convention(c) (UnsafeMutableRawPointer?) -> Void, durationSec: Double) {
    var ctx = CFRunLoopSourceContext(
        version: 0,
        info: nil,
        retain: nil,
        release: nil,
        copyDescription: nil,
        equal: nil,
        hash: nil,
        schedule: nil,
        cancel: nil,
        perform: perform
    )
    guard let source = CFRunLoopSourceCreate(kCFAllocatorDefault, 0, &ctx) else {
        fputs("failed to create CFRunLoopSource\n", stderr)
        exit(92)
    }
    let rl = CFRunLoopGetMain()
    CFRunLoopAddSource(rl, source, CFRunLoopMode.defaultMode)
    CFRunLoopSourceSignal(source)
    CFRunLoopRunInMode(CFRunLoopMode.defaultMode, durationSec, false)
    CFRunLoopRemoveSource(rl, source, CFRunLoopMode.defaultMode)
}

let args = CommandLine.arguments
let cleanMode = args.contains("--clean")
gSpinSink = gSpinSink &+ UInt64(touchProbeDemoView())

let recordBodyEval = loadProbeSymbol("xcloom_feel_record_body_eval", as: RecordBodyEvalFn.self)
if dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_record_scroll_offset") != nil {
    fputs("scroll-jump hook symbol must NOT be compiled into libXCLoomFeelProbe.dylib\n", stderr)
    exit(94)
}
let beginInteraction = loadProbeSymbol("xcloom_feel_begin_interaction", as: BeginInteractionFn.self)
let endInteraction = loadProbeSymbol("xcloom_feel_end_interaction", as: EndInteractionFn.self)
let beginIdleCheck = loadProbeSymbol("xcloom_feel_begin_idle_check", as: BeginIdleCheckFn.self)
let endIdleCheck = loadProbeSymbol("xcloom_feel_end_idle_check", as: EndIdleCheckFn.self)
let recordTraitStep = loadProbeSymbol("xcloom_feel_record_trait_sweep_step", as: RecordTraitStepFn.self)
let _ = loadProbeSymbol("xcloom_feel_flush_report", as: FlushReportFn.self)

if cleanMode {
    // 1. Fast source step (under budget)
    runOnMainRunLoopSource({ _ in
        runFastMainSourceStep()
    }, durationSec: 0.02)

    // 2. Responsive tap triggering body evaluation
    let token = "SendButton".withCString { beginInteraction($0) }
    "ComposerView".withCString { recordBodyEval($0) }
    endInteraction(token)

    // 3. Single-process 8-combination trait matrix execution
    let styles = ["light", "dark"]
    let types = ["large", "accessibility_xxxl"]
    let dirs = ["ltr", "rtl"]
    for st in styles {
        for ty in types {
            for dr in dirs {
                let id = "\(st)-\(ty)-\(dr)-393x852"
                id.withCString { cid in
                    st.withCString { cst in
                        ty.withCString { cty in
                            dr.withCString { cdr in
                                recordTraitStep(cid, cst, cty, cdr, 393, 852)
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Quiescent idle check (no repeating timers)
    beginIdleCheck(40.0)
    CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.16, false)
    endIdleCheck()
} else {
    // 1. Real 35ms main-RunLoop stall inside simulateExpensiveSqliteStep()
    runOnMainRunLoopSource({ _ in
        simulateExpensiveSqliteStep()
    }, durationSec: 0.08)

    // 2. Dead tap: 0 body evals, 0 route events, 0 side effects across >300ms window
    let _ = "OrphanSubmitButton".withCString { beginInteraction($0) }
    CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.33, false)

    // 3. Leaking 10ms repeating CFRunLoopTimer during idle check
    var timerFires = 0
    let leakingTimer = CFRunLoopTimerCreateWithHandler(
        kCFAllocatorDefault,
        CFAbsoluteTimeGetCurrent() + 0.005,
        0.010,
        0,
        0
    ) { _ in
        timerFires += 1
    }
    CFRunLoopAddTimer(CFRunLoopGetMain(), leakingTimer, CFRunLoopMode.commonModes)
    beginIdleCheck(40.0)
    CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.22, false)
    endIdleCheck()
    if let t = leakingTimer {
        CFRunLoopTimerInvalidate(t)
    }
    if timerFires < 5 {
        fputs("leaking timer fired fewer times than expected: \(timerFires)\n", stderr)
        exit(93)
    }
}
"#;

fn require_tool(program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .unwrap_or_else(|err| {
            panic!("required macOS oracle tool '{program}' is missing or failed to spawn: {err}")
        });
    assert!(
        status.success(),
        "required macOS oracle tool '{program}' exited with {status}"
    );
}

fn ensure_oracle_fixtures() -> &'static OracleFixtures {
    ORACLE_FIXTURES.get_or_init(|| {
        require_tool("clang", &["--version"]);
        require_tool("xcrun", &["swiftc", "--version"]);

        let temp_dir = TempDir::new().expect("creating temp dir for Darwin feel oracle");
        let cache_dir = temp_dir.path().join("probe-cache");

        // Compile probe dylib and verify SHA-256 cache hit on second call.
        let dylib_path = compile_feel_probe_dylib(&cache_dir)
            .expect("compiling libXCLoomFeelProbe.dylib must succeed on macOS");
        let cached_again = compile_feel_probe_dylib(&cache_dir)
            .expect("cached libXCLoomFeelProbe.dylib lookup must succeed");
        assert_eq!(dylib_path, cached_again);

        let swift_src = temp_dir.path().join("main.swift");
        let swift_bin = temp_dir.path().join("feel_oracle_host");
        std::fs::write(&swift_src, SWIFT_ORACLE_HOST_SRC).expect("writing Swift oracle host");

        let out = Command::new("xcrun")
            .args([
                "swiftc",
                "-Onone",
                "-g",
                "-Xcc",
                "-fno-omit-frame-pointer",
                "-module-name",
                "FeelOracleHost",
                "-framework",
                "CoreFoundation",
                "-framework",
                "Foundation",
                "-o",
            ])
            .arg(&swift_bin)
            .arg(&swift_src)
            .output()
            .expect("running xcrun swiftc for feel oracle host");

        assert!(
            out.status.success(),
            "xcrun swiftc failed ({}):\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        OracleFixtures {
            _temp_dir: temp_dir,
            dylib_path,
            swift_bin_path: swift_bin,
        }
    })
}

#[test]
fn darwin_feel_probe_captures_real_hitch_stack_scroll_jump_dead_tap_and_idle_spin() {
    let fx = ensure_oracle_fixtures();
    let run_dir = TempDir::new().expect("creating run dir");
    let report_path = run_dir.path().join("defect-report.jsonl");

    let mut cmd = Command::new(&fx.swift_bin_path);
    for (k, v) in probe_injection_env(&fx.dylib_path, &report_path, DEFAULT_HITCH_BUDGET_120HZ_MS) {
        cmd.env(k, v);
    }

    let output = cmd.output().expect("executing injected Swift oracle host");
    assert!(
        output.status.success(),
        "Swift oracle host failed ({}):\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        report_path.is_file(),
        "probe did not write report to {}",
        report_path.display()
    );
    let raw_jsonl = std::fs::read_to_string(&report_path).expect("reading probe JSONL");
    let report = FeelAuditReport::from_probe_jsonl(&raw_jsonl)
        .unwrap_or_else(|e| panic!("failed parsing real probe JSONL: {e}\n{raw_jsonl}"));

    // 1. Metadata & O(1) MH_DYLIB_IN_CACHE shared-cache skip verification
    let meta = report
        .probe_metadata
        .as_measured()
        .expect("probe_metadata must be measured");
    assert!(
        meta.skipped_shared_cache_images > 0,
        "expected MH_DYLIB_IN_CACHE images skipped on macOS, got {meta:?}"
    );
    assert!(meta.scanned_user_images >= 1);
    assert!(
        meta.observer_active,
        "CFRunLoop observer must be active: {meta:?}"
    );
    assert!(
        meta.watcher_active,
        "watcher thread must be active: {meta:?}"
    );
    assert!(
        meta.runloop_iterations > 0,
        "main RunLoop must record > 0 iterations: {meta:?}"
    );
    assert_eq!(
        meta.scroll_hook_calls, 0,
        "scroll hooks must be absent in this build: {meta:?}"
    );
    assert!(
        meta.interaction_hook_calls >= 1,
        "expected >= 1 interaction hook call: {meta:?}"
    );
    assert!(
        meta.discovered_body_symbols >= 1,
        "expected LC_SYMTAB discovery of ProbeDemoView.body.getter (_$s...4bodyQrvg), got {meta:?}"
    );
    assert!(
        report
            .discovered_body_symbols
            .iter()
            .any(|s| s.contains("ProbeDemoView") && s.contains("body")),
        "expected demangled ProbeDemoView.body symbol, got {:?}",
        report.discovered_body_symbols
    );
    assert_eq!(meta.body_counter_state, "unsupported_abi");
    assert!(
        report.body_evaluations.is_unavailable(),
        "CLI host without writable interposition or explicit body hooks must honestly report body_evaluations Unavailable"
    );

    // 2. Mach ARM_THREAD_STATE64 / x86_THREAD_STATE64 hitch capture + demangled stack + monotonic ts_ms
    assert_eq!(meta.ts_ms, Some(0.0));
    assert!(
        meta.summary_ts_ms.is_some_and(|t| t > 0.0),
        "probe_summary must carry positive monotonic ts_ms: {meta:?}"
    );
    let hitch_report = report
        .hitches
        .as_measured()
        .expect("hitches must be measured");
    let matching_hitch = hitch_report.hitches.iter().find(|h| {
        h.duration_ms >= 20.0
            && h.frames.iter().any(|f| {
                f.demangled_symbol
                    .as_deref()
                    .is_some_and(|s| s.contains("simulateExpensiveSqliteStep"))
            })
    });
    let hitch = matching_hitch.unwrap_or_else(|| {
        panic!(
            "expected hitch >= 20ms with demangled 'simulateExpensiveSqliteStep' in stack; got hitches: {:#?}\nraw JSONL:\n{}",
            hitch_report.hitches,
            raw_jsonl
        )
    });
    assert!(
        hitch.ts_ms.is_some_and(|t| t >= 0.0),
        "captured hitch must include monotonic ts_ms: {hitch:#?}"
    );
    assert!(
        hitch.sample_overhead_us > 0.0 && hitch.sample_overhead_us < 1000.0,
        "unexpected Mach suspend/resume sample overhead: {:.2}us",
        hitch.sample_overhead_us
    );
    eprintln!(
        "Darwin T1 oracle captured hitch: duration_ms={:.2}, sample_overhead_us={:.2}, frames={}, skipped_shared_cache_images={}, discovered_body_symbols={}",
        hitch.duration_ms,
        hitch.sample_overhead_us,
        hitch.frames.len(),
        meta.skipped_shared_cache_images,
        meta.discovered_body_symbols
    );

    // 3. Scroll jumps MUST explicitly report unavailable (scroll-jump instrumentation omitted)
    assert!(
        report.scroll_jumps.is_unavailable(),
        "scroll_jumps must be Unavailable when scroll-jump instrumentation is compiled out: {:#?}",
        report.scroll_jumps
    );
    assert_eq!(
        report.scroll_jumps.unavailable_reason(),
        Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
    );

    // 4. Dead interaction target (0 side effects over >= 300ms window) + monotonic ts_ms
    let dead_taps = report
        .dead_interactions
        .as_measured()
        .expect("dead_interactions must be measured");
    assert!(
        dead_taps.iter().any(|d| {
            d.code == "DEAD_INTERACTION_TARGET"
                && d.target == "OrphanSubmitButton"
                && d.body_evals == 0
                && d.scroll_or_route_events == 0
                && d.side_effect_signals == 0
                && d.ts_ms.is_some_and(|t| t > 0.0)
        }),
        "expected DEAD_INTERACTION_TARGET with ts_ms for OrphanSubmitButton, got: {dead_taps:#?}"
    );

    // 5. Idle CPU spin from leaking 10ms repeating CFRunLoopTimer + monotonic ts_ms
    let idle = report
        .idle_quiescence
        .as_measured()
        .expect("idle_quiescence must be measured");
    assert!(
        !idle.quiescent,
        "leaking 10ms timer must break idle quiescence"
    );
    assert!(
        idle.spins.iter().any(|s| {
            s.code == "IDLE_CPU_SPIN"
                && s.callbacks_in_window > 2
                && s.ts_ms.is_some_and(|t| t > 0.0)
        }),
        "expected IDLE_CPU_SPIN with ts_ms and > 2 callbacks per 100ms, got: {idle:#?}"
    );

    // 6. Strict 120Hz budget fails with all three active defect codes; scroll_jumps is listed unavailable
    let eval = FeelBudget::strict().evaluate(&report);
    assert!(!eval.passed);
    assert!(eval.has_violation_code("MAIN_THREAD_HITCH"));
    assert!(!eval.has_violation_code("SCROLL_ANCHOR_JUMP"));
    assert!(eval.has_violation_code("DEAD_INTERACTION_TARGET"));
    assert!(eval.has_violation_code("IDLE_CPU_SPIN"));
    assert!(eval
        .unavailable_metrics
        .iter()
        .any(|m| m.contains("scroll_jumps") && m.contains(SCROLL_JUMPS_UNAVAILABLE_REASON)));
}

#[test]
fn darwin_feel_probe_passes_strict_budget_on_clean_quiescent_host() {
    let fx = ensure_oracle_fixtures();
    let run_dir = TempDir::new().expect("creating clean run dir");
    let report_path = run_dir.path().join("clean-report.jsonl");

    let mut cmd = Command::new(&fx.swift_bin_path);
    cmd.arg("--clean");
    for (k, v) in probe_injection_env(&fx.dylib_path, &report_path, DEFAULT_HITCH_BUDGET_120HZ_MS) {
        cmd.env(k, v);
    }

    let output = cmd.output().expect("executing clean Swift oracle host");
    assert!(
        output.status.success(),
        "clean Swift oracle host failed ({}):\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let report = FeelAuditReport::from_probe_report_path(&report_path);

    let meta = report
        .probe_metadata
        .as_measured()
        .expect("metadata measured");
    assert_eq!(meta.ts_ms, Some(0.0));
    assert!(meta.summary_ts_ms.is_some_and(|t| t > 0.0));

    let hitches = report.hitches.as_measured().expect("hitches measured");
    assert!(
        hitches.hitches.is_empty(),
        "clean RunLoop host should record 0 hitches, got: {:#?}",
        hitches.hitches
    );

    let body = report
        .body_evaluations
        .as_measured()
        .expect("explicit body eval hook must mark body_evaluations measured");
    assert_eq!(body.total_evals, 1);
    assert_eq!(body.per_view.get("ComposerView"), Some(&1));

    assert!(
        report.scroll_jumps.is_unavailable(),
        "clean host must report scroll_jumps Unavailable (not 0): {:#?}",
        report.scroll_jumps
    );
    assert_eq!(
        report.scroll_jumps.unavailable_reason(),
        Some(SCROLL_JUMPS_UNAVAILABLE_REASON)
    );

    let dead = report
        .dead_interactions
        .as_measured()
        .expect("dead_interactions measured");
    assert!(dead.is_empty());

    let idle = report
        .idle_quiescence
        .as_measured()
        .expect("idle_quiescence measured");
    assert!(
        idle.quiescent,
        "clean host must be idle-quiescent: {idle:#?}"
    );

    let expected_matrix = TraitSweepMatrix::standard((393, 852));
    assert_eq!(report.trait_sweeps.len(), expected_matrix.overrides.len());
    assert!(report.trait_sweeps.iter().all(|s| s.ts_ms.is_some()));

    let eval = FeelBudget::strict().evaluate(&report);
    assert!(
        eval.passed,
        "clean host must pass FeelBudget::strict(); violations: {:#?}",
        eval.violations
    );
}

#[test]
fn darwin_feel_probe_lockfree_main_thread_body_enqueue_under_1ms_during_concurrent_report_writes() {
    let fx = ensure_oracle_fixtures();

    // Verify production dylib NEVER exports test-only lock-hold hook symbol or any scroll symbols.
    let nm = Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&fx.dylib_path)
        .output()
        .expect("nm -gU production dylib");
    assert!(
        nm.status.success(),
        "nm -gU failed: {}",
        String::from_utf8_lossy(&nm.stderr)
    );
    let nm_out = String::from_utf8_lossy(&nm.stdout);
    assert!(
        !nm_out.contains("xcloom_feel_test_hold_events_lock_ms"),
        "production libXCLoomFeelProbe.dylib must NOT export xcloom_feel_test_hold_events_lock_ms"
    );

    // Strict import allowlist (`nm -u`) + `otool -l` section check: ZERO ObjC/UIKit/dlsym/interpose!
    let nm_u = Command::new("/usr/bin/nm")
        .args(["-u"])
        .arg(&fx.dylib_path)
        .output()
        .expect("nm -u production dylib");
    assert!(
        nm_u.status.success(),
        "nm -u failed: {}",
        String::from_utf8_lossy(&nm_u.stderr)
    );
    const ALLOWED_IMPORTS: &[&str] = &[
        "_CFRelease",
        "_CFRunLoopAddObserver",
        "_CFRunLoopGetMain",
        "_CFRunLoopObserverCreate",
        "_CFRunLoopRemoveObserver",
        "_kCFAllocatorDefault",
        "_kCFRunLoopCommonModes",
        "__dyld_get_image_header",
        "__dyld_get_image_name",
        "__dyld_image_count",
        "_dladdr",
        "_mach_port_deallocate",
        "_mach_task_self_",
        "_mach_thread_self",
        "_thread_get_state",
        "_thread_resume",
        "_thread_suspend",
        "_atexit",
        "___cxa_atexit",
        "_clock_gettime",
        "_clock_gettime_nsec_np",
        "_getenv",
        "_getpid",
        "_nanosleep",
        "_pthread_attr_destroy",
        "_pthread_attr_init",
        "_pthread_attr_set_qos_class_np",
        "_pthread_create",
        "_pthread_equal",
        "_pthread_get_stackaddr_np",
        "_pthread_get_stacksize_np",
        "_pthread_join",
        "_pthread_main_np",
        "_pthread_mutex_lock",
        "_pthread_mutex_unlock",
        "_pthread_self",
        "_sigaction",
        "_signal",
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
    let disallowed_imports: Vec<&str> = nm_u_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|sym| !ALLOWED_IMPORTS.contains(sym))
        .collect();
    assert!(
        disallowed_imports.is_empty(),
        "compiled macOS feel probe dylib imports unallowlisted symbol(s): {disallowed_imports:?}"
    );

    let otool_l = Command::new("/usr/bin/otool")
        .args(["-l"])
        .arg(&fx.dylib_path)
        .output()
        .expect("otool -l production dylib");
    assert!(otool_l.status.success());
    let otool_l_txt = String::from_utf8_lossy(&otool_l.stdout);
    for line in otool_l_txt.lines() {
        let trimmed = line.trim();
        if let Some(sect) = trimmed.strip_prefix("sectname ") {
            let s = sect.trim();
            assert!(
                !s.starts_with("__objc") && !s.contains("__interpose"),
                "compiled macOS feel probe dylib must NOT contain ObjC or interpose section: {s}"
            );
        }
    }

    let run_dir = TempDir::new().expect("creating contention test dir");
    let report_path = run_dir.path().join("heavy-contention.jsonl");
    let c_src = run_dir.path().join("contention_host.c");
    let c_bin = run_dir.path().join("contention_host");

    // Compile a test-only probe dylib with -DXCLOOM_FEEL_TEST_HOOKS=1 for lock-contention proof.
    let test_probe_c = run_dir.path().join("feel_probe_test_hooks.c");
    let test_probe_dylib = run_dir.path().join("libXCLoomFeelProbeTestHooks.dylib");
    std::fs::write(&test_probe_c, xcloom_feel::XCLOOM_FEEL_PROBE_C)
        .expect("write test probe source");
    let probe_cc = Command::new("/usr/bin/clang")
        .args([
            "-dynamiclib",
            "-O2",
            "-DXCLOOM_FEEL_TEST_HOOKS=1",
            "-framework",
            "CoreFoundation",
            "-install_name",
            "@rpath/libXCLoomFeelProbeTestHooks.dylib",
            "-o",
        ])
        .arg(&test_probe_dylib)
        .arg(&test_probe_c)
        .output()
        .expect("compile test-hooks feel probe dylib");
    assert!(
        probe_cc.status.success(),
        "clang test-hooks probe failed: {}",
        String::from_utf8_lossy(&probe_cc.stderr)
    );

    let host_c = r#"
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef void (*RecordBodyFn)(const char *);
typedef void (*FlushFn)(const char *);
typedef void (*HoldLockFn)(uint32_t);

static _Atomic int g_stop_writer = 0;
static _Atomic int g_writes_completed = 0;
static _Atomic int g_lock_holds_completed = 0;
static FlushFn g_flush_fn = NULL;
static HoldLockFn g_hold_lock_fn = NULL;

static void *writer_thread(void *arg) {
    (void)arg;
    while (!atomic_load_explicit(&g_stop_writer, memory_order_acquire)) {
        g_flush_fn(NULL);
        atomic_fetch_add_explicit(&g_writes_completed, 1, memory_order_release);
    }
    return NULL;
}

static void *lock_holder_thread(void *arg) {
    (void)arg;
    while (!atomic_load_explicit(&g_stop_writer, memory_order_acquire)) {
        g_hold_lock_fn(60);
        atomic_fetch_add_explicit(&g_lock_holds_completed, 1, memory_order_release);
        struct timespec gap = {0, 5000000L};
        nanosleep(&gap, NULL);
    }
    return NULL;
}

int main(void) {
    RecordBodyFn rec_body = (RecordBodyFn)dlsym(RTLD_DEFAULT, "xcloom_feel_record_body_eval");
    g_flush_fn = (FlushFn)dlsym(RTLD_DEFAULT, "xcloom_feel_flush_report");
    g_hold_lock_fn = (HoldLockFn)dlsym(RTLD_DEFAULT, "xcloom_feel_test_hold_events_lock_ms");
    if (!rec_body || !g_flush_fn || !g_hold_lock_fn) {
        fprintf(stderr, "missing feel probe symbols\n");
        return 2;
    }

    for (int i = 0; i < 128; i++) {
        rec_body("HeavyRow");
    }
    g_flush_fn(NULL);

    pthread_t wt, lt;
    if (pthread_create(&wt, NULL, writer_thread, NULL) != 0) return 3;
    if (pthread_create(&lt, NULL, lock_holder_thread, NULL) != 0) return 3;

    while (atomic_load_explicit(&g_writes_completed, memory_order_acquire) < 2 ||
           atomic_load_explicit(&g_lock_holds_completed, memory_order_acquire) < 1) {
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }

    enum { MAX_SAMPLES = 16384 };
    static uint64_t wall_samples[MAX_SAMPLES];
    int sample_count = 0;
    uint64_t max_wall_ns = 0;
    uint64_t max_cpu_ns = 0;
    int total_calls = 0;
    while (atomic_load_explicit(&g_writes_completed, memory_order_acquire) < 8 ||
           atomic_load_explicit(&g_lock_holds_completed, memory_order_acquire) < 4 ||
           total_calls < 2000) {
        for (int i = 0; i < 8; i++) {
            uint64_t c0 = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID);
            uint64_t t0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
            rec_body("LiveRow");
            uint64_t t1 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
            uint64_t c1 = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID);
            uint64_t dt = (t1 > t0) ? (t1 - t0) : 0;
            uint64_t cdt = (c1 > c0) ? (c1 - c0) : 0;
            if (dt > max_wall_ns) max_wall_ns = dt;
            if (cdt > max_cpu_ns) max_cpu_ns = cdt;
            if (sample_count < MAX_SAMPLES) {
                wall_samples[sample_count++] = dt;
            }
            total_calls++;
        }
        struct timespec ts = {0, 200000L};
        nanosleep(&ts, NULL);
    }

    atomic_store_explicit(&g_stop_writer, 1, memory_order_release);
    pthread_join(wt, NULL);
    pthread_join(lt, NULL);

    for (int i = 1; i < sample_count; i++) {
        uint64_t key = wall_samples[i];
        int j = i - 1;
        while (j >= 0 && wall_samples[j] > key) {
            wall_samples[j + 1] = wall_samples[j];
            j--;
        }
        wall_samples[j + 1] = key;
    }
    uint64_t p999_ns = sample_count > 0 ? wall_samples[(sample_count * 999) / 1000] : max_wall_ns;
    int writes = atomic_load_explicit(&g_writes_completed, memory_order_acquire);
    int holds = atomic_load_explicit(&g_lock_holds_completed, memory_order_acquire);
    printf(
        "p999_wall_ms=%.4f max_wall_ms=%.4f max_cpu_ms=%.4f writes=%d lock_holds=%d calls=%d\n",
        (double)p999_ns / 1e6,
        (double)max_wall_ns / 1e6,
        (double)max_cpu_ns / 1e6,
        writes,
        holds,
        total_calls
    );
    return (p999_ns < 1000000ULL && max_cpu_ns < 1000000ULL && writes >= 8 && holds >= 4) ? 0 : 4;
}
"#;
    std::fs::write(&c_src, host_c).expect("write contention_host.c");
    let cc = Command::new("/usr/bin/clang")
        .args(["-O2", "-framework", "CoreFoundation", "-o"])
        .arg(&c_bin)
        .arg(&c_src)
        .output()
        .expect("compile contention_host");
    assert!(
        cc.status.success(),
        "clang contention_host failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let mut cmd = Command::new(&c_bin);
    for (k, v) in probe_injection_env(
        &test_probe_dylib,
        &report_path,
        DEFAULT_HITCH_BUDGET_120HZ_MS,
    ) {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run contention_host");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "lock-free enqueue latency exceeded 1ms or failed ({}): stdout={} stderr={}",
        out.status,
        stdout.trim(),
        stderr.trim()
    );
    eprintln!("Lock-free enqueue contention oracle: {}", stdout.trim());
    assert!(report_path.is_file());
    let rep = FeelAuditReport::from_probe_report_path(&report_path);
    let body = rep
        .body_evaluations
        .value()
        .expect("body_evaluations measured or partial");
    assert!(body.total_evals >= 2000);
    assert!(rep.scroll_jumps.is_unavailable());
}

#[test]
fn darwin_feel_probe_reports_ring_dropped_on_body_eval_flood() {
    let fx = ensure_oracle_fixtures();
    let run_dir = TempDir::new().expect("creating flood test dir");
    let report_path = run_dir.path().join("flood.jsonl");
    let c_src = run_dir.path().join("flood_host.c");
    let c_bin = run_dir.path().join("flood_host");

    let host_c = r#"
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stdio.h>

typedef void (*RecordBodyFn)(const char *);
typedef void (*FlushFn)(const char *);

int main(void) {
    RecordBodyFn rec_body = (RecordBodyFn)dlsym(RTLD_DEFAULT, "xcloom_feel_record_body_eval");
    FlushFn flush_fn = (FlushFn)dlsym(RTLD_DEFAULT, "xcloom_feel_flush_report");
    if (!rec_body || !flush_fn) {
        fprintf(stderr, "missing feel probe symbols\n");
        return 2;
    }

    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.02, false);

    /* Tight 20,000-call burst to overflow the 1024-slot lock-free ring buffer. */
    for (int i = 0; i < 20000; i++) {
        rec_body("FloodRow");
    }
    flush_fn(NULL);
    return 0;
}
"#;
    std::fs::write(&c_src, host_c).expect("write flood_host.c");
    let cc = Command::new("/usr/bin/clang")
        .args(["-O2", "-framework", "CoreFoundation", "-o"])
        .arg(&c_bin)
        .arg(&c_src)
        .output()
        .expect("compile flood_host");
    assert!(
        cc.status.success(),
        "clang flood_host failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let mut cmd = Command::new(&c_bin);
    for (k, v) in probe_injection_env(&fx.dylib_path, &report_path, DEFAULT_HITCH_BUDGET_120HZ_MS) {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run flood_host");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "flood_host failed ({}): stderr={}",
        out.status,
        stderr.trim()
    );
    assert!(
        stderr.contains("ring_dropped="),
        "expected one-time stderr warning for ring overflow, got stderr: {stderr}"
    );

    let rep = FeelAuditReport::from_probe_report_path(&report_path);
    let meta = rep.probe_metadata.as_measured().expect("metadata measured");
    assert!(
        meta.ring_dropped > 0,
        "expected ring_dropped > 0 after 20,000-call tight burst, got {meta:#?}"
    );
    assert!(
        rep.body_evaluations.is_partial() && !rep.body_evaluations.is_measured(),
        "ring_dropped > 0 MUST mark body_evaluations Partial (never Measured): {:#?}",
        rep.body_evaluations
    );
    let (body, dropped, reason) = rep
        .body_evaluations
        .as_partial()
        .expect("body_evaluations partial on ring overflow");
    assert_eq!(dropped, meta.ring_dropped);
    assert_eq!(body.dropped, meta.ring_dropped);
    assert_eq!(body.total_evals, 20000);
    assert!(reason.contains(&meta.ring_dropped.to_string()));
    assert!(rep.scroll_jumps.is_unavailable());
    let hitches = rep.hitches.as_measured().expect("hitches measured");
    assert_eq!(hitches.ring_dropped, meta.ring_dropped);
}

#[test]
fn ios_simulator_scroll_probe_has_zero_objc_mutation_symbols_and_detects_real_scroll_jump() {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::time::{Duration, Instant};

    require_tool(
        "/usr/bin/xcrun",
        &["--sdk", "iphonesimulator", "--show-sdk-path"],
    );
    require_tool("/usr/bin/nm", &["-V"]);

    let td = TempDir::new().expect("tempdir for iOS Simulator scroll probe oracle");
    let cache_dir = td.path().join("probe-cache");

    // 1. Compile the real iphonesimulator probe dylib with non-swizzle CADisplayLink scroll sensor.
    let probe_dylib = xcloom_feel::compile_feel_scroll_probe_dylib_ios_simulator(&cache_dir)
        .expect("compile iphonesimulator feel scroll probe dylib");
    assert!(probe_dylib.is_file());

    // 2. Verify via `nm -u` that ZERO ObjC runtime mutation / swizzling symbols are imported.
    let undef_syms = xcloom_feel::inspect_probe_undefined_symbols_nm(&probe_dylib)
        .expect("nm -u on compiled iOS Simulator scroll probe");
    assert!(!undef_syms.is_empty());
    xcloom_feel::assert_zero_objc_mutation_symbols(&undef_syms).expect(
        "compiled iOS Simulator scroll probe must import ZERO ObjC runtime mutation symbols",
    );
    for forbidden in xcloom_feel::FORBIDDEN_OBJC_MUTATION_SYMBOLS {
        assert!(
            !undef_syms.iter().any(|s| s.contains(forbidden)),
            "forbidden ObjC mutation symbol '{forbidden}' found in nm -u: {undef_syms:?}"
        );
    }

    // 3. Pick a clean Shutdown iPhone simulator and boot it ONLY through the machine's boot queue
    //    (`XCLOOM_SIM_BOOT_CMD` or a `sim-boot` on `PATH`), never with a raw `simctl boot`.
    let sim_boot_template = sim_boot_queue_template();

    let list_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devices", "available", "-j"])
        .output()
        .expect("xcrun simctl list devices available -j");
    assert!(list_out.status.success());
    let devices_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("parse simctl devices JSON");
    let udid = devices_json["devices"]
        .as_object()
        .expect("devices object")
        .iter()
        .filter(|(rt, _)| rt.contains("iOS"))
        .flat_map(|(_, arr)| arr.as_array().into_iter().flatten())
        .find(|dev| {
            dev["isAvailable"].as_bool() == Some(true)
                && dev["state"].as_str() == Some("Shutdown")
                && dev["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("iPhone"))
        })
        .and_then(|dev| dev["udid"].as_str())
        .map(ToOwned::to_owned)
        .expect("expected at least one Shutdown available iPhone simulator");

    struct SimShutdownGuard {
        udid: String,
    }
    impl Drop for SimShutdownGuard {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/xcrun")
                .args(["simctl", "shutdown", &self.udid])
                .output();
        }
    }

    let boot_argv: Vec<String> = sim_boot_template
        .iter()
        .map(|a| a.replace("{udid}", &udid))
        .collect();
    let boot_out = Command::new(&boot_argv[0])
        .args(&boot_argv[1..])
        .output()
        .expect("invoke the simulator boot queue");
    assert!(
        boot_out.status.success(),
        "{boot_argv:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&boot_out.stdout),
        String::from_utf8_lossy(&boot_out.stderr)
    );
    let _shutdown_guard = SimShutdownGuard { udid: udid.clone() };

    // 4. Snapshot existing .ips crash reports before running the app.
    let diag_dir =
        PathBuf::from(std::env::var("HOME").unwrap()).join("Library/Logs/DiagnosticReports");
    let snapshot_ips = |dir: &Path| -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && name.ends_with(".ips")
                {
                    set.insert(name.to_string());
                }
            }
        }
        set
    };
    let ips_before = snapshot_ips(&diag_dir);

    // 5. Compile a real UIKit UIScrollView iOS Simulator app bundle.
    let bundle_id = "dev.xcloom.feel.scrollprobe.oracle";
    let app_dir = td.path().join("ScrollProbeOracle.app");
    let frameworks_dir = app_dir.join("Frameworks");
    std::fs::create_dir_all(&frameworks_dir).expect("create app Frameworks dir");
    let embedded_probe = frameworks_dir.join("libXCLoomFeelProbe.dylib");
    std::fs::copy(&probe_dylib, &embedded_probe).expect("copy probe into app bundle");

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>ScrollProbeOracle</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.feel.scrollprobe.oracle</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>ScrollProbeOracle</string>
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
                    <string>ScrollProbeOracle.SceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#;
    std::fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let swift_src = r#"
import Darwin
import QuartzCore
import UIKit

typealias FlushReportFn = @convention(c) (UnsafePointer<CChar>?) -> Void
typealias BeginIdleCheckFn = @convention(c) (Double) -> Void
typealias EndIdleCheckFn = @convention(c) () -> Void
typealias BeginInteractionAtPointFn = @convention(c) (Double, Double, UnsafePointer<CChar>?) -> UInt64
typealias EndInteractionFn = @convention(c) (UInt64) -> Void

final class TransparentScrimOverlayView: UIView {}

final class ScrollOracleViewController: UIViewController {
    private let scrollView = UIScrollView()
    private let coveredButton = UIButton(type: .system)
    private let scrimOverlay = TransparentScrimOverlayView()
    private var rowViews: [UIView] = []
    private var displayLink: CADisplayLink?
    private var tickCount: Int = 0
    private let injectJump: Bool = (ProcessInfo.processInfo.environment["XCLOOM_ORACLE_SCROLL_MODE"] == "jump")
    private var didFinish: Bool = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        scrollView.frame = CGRect(x: 0, y: 0, width: 393, height: 852)
        scrollView.accessibilityIdentifier = "OracleFeedScrollView"
        scrollView.contentInsetAdjustmentBehavior = .never
        scrollView.contentSize = CGSize(width: 393, height: 2400)
        view.addSubview(scrollView)

        for idx in 0..<30 {
            let row = UIView(frame: CGRect(x: 0, y: CGFloat(idx) * 80.0, width: 393, height: 76))
            row.backgroundColor = (idx % 2 == 0) ? .systemBlue : .systemTeal
            scrollView.addSubview(row)
            rowViews.append(row)
        }

        // Disabled button + overlapping transparent scrim inside top viewport (y=120..168 fits all iPhone screens).
        coveredButton.frame = CGRect(x: 20, y: 120, width: 160, height: 48)
        coveredButton.accessibilityLabel = "BlockedCheckoutButton"
        coveredButton.isEnabled = false
        view.addSubview(coveredButton)

        scrimOverlay.frame = CGRect(x: 20, y: 120, width: 160, height: 48)
        scrimOverlay.backgroundColor = .clear
        scrimOverlay.alpha = 0.02
        scrimOverlay.isUserInteractionEnabled = true
        scrimOverlay.accessibilityLabel = "TransparentScrim"
        view.addSubview(scrimOverlay)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard displayLink == nil else { return }
        let link = CADisplayLink(target: self, selector: #selector(onFrame))
        link.add(to: .main, forMode: .common)
        displayLink = link
    }

    private func flushAndExit() {
        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_flush_report") {
            let flushFn = unsafeBitCast(sym, to: FlushReportFn.self)
            flushFn(nil)
        }
        if let donePath = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_DONE_PATH"] {
            try? "ok\n".write(toFile: donePath, atomically: true, encoding: .utf8)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            exit(0)
        }
    }

    @objc private func onFrame() {
        guard !didFinish else { return }
        tickCount += 1

        if injectJump && tickCount == 4 {
            if let beginSym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_begin_interaction_at_point"),
               let endSym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_end_interaction") {
                let beginAtPt = unsafeBitCast(beginSym, to: BeginInteractionAtPointFn.self)
                let endFn = unsafeBitCast(endSym, to: EndInteractionFn.self)
                let tok = "BlockedCheckoutButton".withCString { beginAtPt(80.0, 140.0, $0) }
                endFn(tok)
            }
        }

        // Let the probe attach and observe baseline frames before scrolling.
        if tickCount >= 6 && tickCount <= 35 {
            if injectJump && tickCount == 20 {
                // Deliberate mid-scroll uncompensated top row insertion (+96pt).
                let banner = UIView(frame: CGRect(x: 0, y: 0, width: 393, height: 92))
                banner.backgroundColor = .systemRed
                for row in rowViews {
                    row.frame.origin.y += 96.0
                }
                scrollView.addSubview(banner)
                rowViews.insert(banner, at: 0)
                scrollView.contentSize.height += 96.0
            }
            scrollView.contentOffset.y += 8.0
        }

        if !injectJump && tickCount >= 40 {
            // Bug 3 verification: stop app's own CADisplayLink while keeping the probe's
            // scroll sensor enabled, then run an idle_spin check to prove CADisplayLink
            // pauses and produces ZERO false-positive IDLE_CPU_SPIN events.
            didFinish = true
            displayLink?.invalidate()
            displayLink = nil
            if let bSym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_begin_idle_check"),
               let eSym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_end_idle_check") {
                let beginIdle = unsafeBitCast(bSym, to: BeginIdleCheckFn.self)
                let endIdle = unsafeBitCast(eSym, to: EndIdleCheckFn.self)
                // Pass 0.0 to exercise the 2.0s (2000ms) default idle settle window on UIKit.
                beginIdle(0.0)
                DispatchQueue.main.asyncAfter(deadline: .now() + 2.25) {
                    endIdle()
                    self.flushAndExit()
                }
            } else {
                flushAndExit()
            }
        } else if injectJump && tickCount >= 48 {
            didFinish = true
            displayLink?.invalidate()
            displayLink = nil
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.34) {
                self.flushAndExit()
            }
        }
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: windowScene)
        win.rootViewController = ScrollOracleViewController()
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
        return UISceneConfiguration(
            name: "Default Configuration",
            sessionRole: connectingSceneSession.role
        )
    }
}
"#;

    let swift_path = td.path().join("ScrollProbeOracle.swift");
    std::fs::write(&swift_path, swift_src).expect("write ScrollProbeOracle.swift");

    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("show iphonesimulator sdk path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    let target = format!("{arch}-apple-ios17.0-simulator");
    let app_bin = app_dir.join("ScrollProbeOracle");

    let swiftc_out = Command::new("/usr/bin/xcrun")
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
            "ScrollProbeOracle",
            "-framework",
            "UIKit",
            "-framework",
            "QuartzCore",
            "-o",
        ])
        .arg(&app_bin)
        .arg(&swift_path)
        .output()
        .expect("compile ScrollProbeOracle.app");
    assert!(
        swiftc_out.status.success(),
        "swiftc ScrollProbeOracle failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&swiftc_out.stdout),
        String::from_utf8_lossy(&swiftc_out.stderr)
    );

    let sign_app = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("codesign ScrollProbeOracle.app");
    assert!(
        sign_app.status.success(),
        "codesign app failed: {}",
        String::from_utf8_lossy(&sign_app.stderr)
    );

    let install_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &udid])
        .arg(&app_dir)
        .output()
        .expect("simctl install ScrollProbeOracle.app");
    assert!(
        install_out.status.success(),
        "simctl install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let container_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "get_app_container", &udid, bundle_id, "data"])
        .output()
        .expect("simctl get_app_container data");
    assert!(container_out.status.success());
    let data_container = PathBuf::from(String::from_utf8_lossy(&container_out.stdout).trim());
    let sim_tmp = data_container.join("tmp");
    std::fs::create_dir_all(&sim_tmp).expect("ensure app container tmp dir");

    let run_mode = |mode: &str| -> FeelAuditReport {
        let report_path = sim_tmp.join(format!("feel-scroll-{mode}.jsonl"));
        let done_path = sim_tmp.join(format!("feel-scroll-{mode}.done"));
        let _ = std::fs::remove_file(&report_path);
        let _ = std::fs::remove_file(&done_path);

        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &udid, bundle_id])
            .output();

        let launch_out = Command::new("/usr/bin/xcrun")
            .args(["simctl", "launch", &udid, bundle_id])
            .env(
                "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES",
                embedded_probe.to_string_lossy().as_ref(),
            )
            .env(
                "SIMCTL_CHILD_XCLOOM_FEEL_REPORT_PATH",
                report_path.to_string_lossy().as_ref(),
            )
            .env("SIMCTL_CHILD_XCLOOM_HITCH_BUDGET_MS", "16.67")
            .env("SIMCTL_CHILD_XCLOOM_FEEL_SCROLL_JUMP_PT", "24.0")
            .env("SIMCTL_CHILD_XCLOOM_ORACLE_SCROLL_MODE", mode)
            .env(
                "SIMCTL_CHILD_XCLOOM_ORACLE_DONE_PATH",
                done_path.to_string_lossy().as_ref(),
            )
            .output()
            .expect("simctl launch ScrollProbeOracle");
        assert!(
            launch_out.status.success(),
            "simctl launch ({mode}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&launch_out.stdout),
            String::from_utf8_lossy(&launch_out.stderr)
        );

        let deadline = Instant::now() + Duration::from_secs(20);
        while !done_path.is_file() || !report_path.is_file() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for ScrollProbeOracle ({mode}) report at {}",
                report_path.display()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(200));

        let raw = std::fs::read_to_string(&report_path)
            .unwrap_or_else(|e| panic!("failed reading {mode} report: {e}"));
        FeelAuditReport::from_probe_jsonl(&raw)
            .unwrap_or_else(|e| panic!("failed parsing {mode} report JSONL: {e}\n{raw}"))
    };

    // 6. Phase A: Smooth scrolling -> Measured with 0 scroll jumps.
    let smooth_report = run_mode("smooth");
    let smooth_meta = smooth_report
        .probe_metadata
        .as_measured()
        .expect("smooth probe_metadata measured");
    assert!(
        smooth_meta.scroll_hook_calls > 0,
        "expected CADisplayLink scroll sensor samples > 0 in smooth mode, got {smooth_meta:?}"
    );
    let smooth_jumps = smooth_report
        .scroll_jumps
        .as_measured()
        .expect("smooth scroll_jumps must be Measured");
    assert!(
        smooth_jumps.is_empty(),
        "smooth scrolling must produce 0 scroll jumps, got: {smooth_jumps:#?}"
    );
    let smooth_idle = smooth_report
        .idle_quiescence
        .as_measured()
        .expect("smooth idle_quiescence must be Measured");
    assert!(
        smooth_idle.quiescent && smooth_idle.spins.is_empty(),
        "scroll sensor CADisplayLink must pause during idle check and NEVER false-positive IDLE_CPU_SPIN: {smooth_idle:#?}"
    );

    // 7. Phase B: Deliberate mid-scroll +96pt uncompensated top row insertion -> >= 1 jump with exact delta_y_pt,
    //    plus hit-tested UIView class + accessibilityLabel + occluding_view attribution on dead tap.
    let jump_report = run_mode("jump");
    let jump_meta = jump_report
        .probe_metadata
        .as_measured()
        .expect("jump probe_metadata measured");
    assert!(
        jump_meta.scroll_hook_calls > 0,
        "expected CADisplayLink scroll sensor samples > 0 in jump mode, got {jump_meta:?}"
    );
    let detected_jumps = jump_report
        .scroll_jumps
        .as_measured()
        .expect("jump scroll_jumps must be Measured");
    assert!(
        !detected_jumps.is_empty(),
        "deliberate +96pt uncompensated top row insertion must trigger >= 1 SCROLL_ANCHOR_JUMP"
    );
    let matched = detected_jumps
        .iter()
        .find(|j| {
            j.code == "SCROLL_ANCHOR_JUMP"
                && j.scroll_view == "OracleFeedScrollView"
                && j.delta_y_pt.is_some_and(|dy| (dy - 96.0).abs() <= 2.0)
                && j.frame_timestamp_ms.is_some_and(|t| t > 0.0)
                && j.ts_ms.is_some_and(|t| t > 0.0)
        })
        .unwrap_or_else(|| {
            panic!(
                "expected SCROLL_ANCHOR_JUMP on OracleFeedScrollView with delta_y_pt ~= 96.0 and frame_timestamp_ms > 0; got: {detected_jumps:#?}"
            )
        });
    assert_eq!(
        matched.reason.as_deref(),
        Some("uncompensated_content_insert")
    );
    let jump_eval = FeelBudget::sixty_hz().evaluate(&jump_report);
    assert!(!jump_eval.passed);
    assert!(jump_eval.has_violation_code("SCROLL_ANCHOR_JUMP"));
    assert!(jump_eval.has_violation_code("DEAD_INTERACTION_TARGET"));

    let jump_dead = jump_report
        .dead_interactions
        .as_measured()
        .expect("jump dead_interactions must be Measured");
    let attributed_dead = jump_dead
        .iter()
        .find(|d| d.target == "BlockedCheckoutButton")
        .unwrap_or_else(|| panic!("expected BlockedCheckoutButton dead tap, got: {jump_dead:#?}"));
    assert!(
        attributed_dead
            .hit_view_class
            .as_deref()
            .is_some_and(|c| c.contains("TransparentScrimOverlayView")),
        "expected hit_view_class TransparentScrimOverlayView, got: {attributed_dead:#?}"
    );
    assert_eq!(
        attributed_dead.accessibility_label.as_deref(),
        Some("TransparentScrim")
    );
    assert!(
        attributed_dead
            .occluding_view
            .as_deref()
            .is_some_and(|o| o.contains("TransparentScrimOverlayView") || o.contains("UIButton")),
        "expected occluding_view attribution, got: {attributed_dead:#?}"
    );

    eprintln!(
        "iOS Simulator non-swizzle CADisplayLink scroll-jump oracle verified: smooth_samples={}, jump_samples={}, detected_delta_y_pt={:?}, frame_ts_ms={:?}, reason={:?}",
        smooth_meta.scroll_hook_calls,
        jump_meta.scroll_hook_calls,
        matched.delta_y_pt,
        matched.frame_timestamp_ms,
        matched.reason
    );

    // 8. Uninstall test app and assert ZERO new .ips crash reports were generated.
    let _ = Command::new("/usr/bin/xcrun")
        .args(["simctl", "uninstall", &udid, bundle_id])
        .output();
    let ips_after = snapshot_ips(&diag_dir);
    let new_ips: Vec<String> = ips_after
        .difference(&ips_before)
        .filter(|name| name.contains("ScrollProbeOracle") || name.contains("XCLoomFeelProbe"))
        .cloned()
        .collect();
    assert!(
        new_ips.is_empty(),
        "expected ZERO new .ips crash reports from scroll probe oracle, found: {new_ips:?}"
    );
}

#[test]
fn feel_probe_bugfixes_ca_commit_async_fp_3ms_sampling_dead_tap_and_sigaction_oracle() {
    let fx = ensure_oracle_fixtures();
    let td = TempDir::new().expect("tempdir for probe bugfixes oracle");

    // Part A: Verify `sigaction(SIGUSR2)` chaining preserves a pre-existing app SIGUSR2 handler.
    let sig_c_src = td.path().join("sig_chain_host.c");
    let sig_bin = td.path().join("sig_chain_host");
    let sig_report = td.path().join("sig-report.jsonl");
    let sig_host_code = r#"
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static volatile sig_atomic_t g_app_sigusr2_hits = 0;

static void app_sigusr2_sigaction(int sig, siginfo_t *info, void *uap) {
    (void)sig;
    (void)info;
    (void)uap;
    g_app_sigusr2_hits += 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    struct sigaction sa;
    sa.sa_sigaction = app_sigusr2_sigaction;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    if (sigaction(SIGUSR2, &sa, NULL) != 0) return 3;

    void *h = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 4;
    }

    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.03, false);
    kill(getpid(), SIGUSR2);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);

    if (g_app_sigusr2_hits != 1) {
        fprintf(stderr, "expected app SIGUSR2 handler to run once, got %d\n", (int)g_app_sigusr2_hits);
        return 5;
    }
    return 0;
}
"#;
    std::fs::write(&sig_c_src, sig_host_code).expect("write sig_chain_host.c");
    let sig_cc = Command::new("/usr/bin/clang")
        .args(["-O2", "-framework", "CoreFoundation", "-o"])
        .arg(&sig_bin)
        .arg(&sig_c_src)
        .output()
        .expect("compile sig_chain_host");
    assert!(
        sig_cc.status.success(),
        "sig_chain_host compile failed: {}",
        String::from_utf8_lossy(&sig_cc.stderr)
    );
    let sig_out = Command::new(&sig_bin)
        .arg(&fx.dylib_path)
        .env("XCLOOM_FEEL_REPORT_PATH", &sig_report)
        .output()
        .expect("run sig_chain_host");
    assert!(
        sig_out.status.success(),
        "sig_chain_host failed ({}): {}",
        sig_out.status,
        String::from_utf8_lossy(&sig_out.stderr)
    );
    assert!(
        sig_report.is_file(),
        "SIGUSR2 flush must write report while preserving app handler"
    );

    // Part B: Verify Bug 1 (BeforeWaiting order=2000000 CA commit hitch), Bug 2 (Swift async
    // bit-60 frame-pointer unwinding + 3ms multi-sample stack aggregation), and Bug 4 (300ms
    // post-touch-up dead_tap window allowing a 50ms async update to pass).
    let swift_src_path = td.path().join("ProbeBugsHost.swift");
    let swift_obj_path = td.path().join("ProbeBugsHost.o");
    let swift_bin_path = td.path().join("ProbeBugsHost");
    let swift_dsym_path = td.path().join("ProbeBugsHost.dSYM");
    let report_path = td.path().join("probe-bugs.jsonl");

    let swift_code = r#"
import CoreFoundation
import Darwin
import Foundation

public var gSink: UInt64 = 0

typealias BeginInteractionFn = @convention(c) (UnsafePointer<CChar>?) -> UInt64
typealias EndInteractionFn = @convention(c) (UInt64) -> Void
typealias RecordSideEffectFn = @convention(c) (UnsafePointer<CChar>?) -> Void
typealias FlushReportFn = @convention(c) (UnsafePointer<CChar>?) -> Void

func loadProbe<T>(_ name: String, as type: T.Type) -> T {
    guard let s = dlsym(UnsafeMutableRawPointer(bitPattern: -2), name) else {
        fputs("missing symbol \(name)\n", stderr)
        exit(91)
    }
    return unsafeBitCast(s, to: T.self)
}

@inline(never)
public func busySpinMs(_ targetMs: UInt64) {
    let startNs = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
    let targetNs = targetMs * 1_000_000
    var acc: UInt64 = 0x1234_5678_9abc_def0
    while clock_gettime_nsec_np(CLOCK_UPTIME_RAW) &- startNs < targetNs {
        for _ in 0..<2048 {
            acc = (acc &* 6364136223846793005) &+ 1
        }
    }
    gSink ^= acc
}

@inline(never)
public func simulatedCoreAnimationCommitPass() {
    busySpinMs(28)
}

@inline(never)
public func leafSyncInsideAsyncChain() {
    busySpinMs(32)
}

@MainActor
@inline(never)
public func innerAsyncFrameStep(_ depth: Int) async -> Int {
    await Task.yield()
    leafSyncInsideAsyncChain()
    return depth + 1
}

@MainActor
@inline(never)
public func outerAsyncCoordinator() async -> Int {
    let v = await innerAsyncFrameStep(41)
    return v + 1
}

@main
struct ProbeBugsMain {
    static func main() {
        let beginInt = loadProbe("xcloom_feel_begin_interaction", as: BeginInteractionFn.self)
        let endInt = loadProbe("xcloom_feel_end_interaction", as: EndInteractionFn.self)
        let recSide = loadProbe("xcloom_feel_record_side_effect", as: RecordSideEffectFn.self)
        let flushFn = loadProbe("xcloom_feel_flush_report", as: FlushReportFn.self)

        // 1. Register a kCFRunLoopBeforeWaiting observer at Core Animation's exact order (2_000_000)
        //    to verify the probe's end observer at order 2_147_483_647 times CA commit hitches.
        var didRunCaCommit = false
        let caCommitObserver = CFRunLoopObserverCreateWithHandler(
            kCFAllocatorDefault,
            CFRunLoopActivity.beforeWaiting.rawValue,
            true,
            2_000_000
        ) { _, _ in
            if !didRunCaCommit {
                didRunCaCommit = true
                simulatedCoreAnimationCommitPass()
            }
        }
        CFRunLoopAddObserver(CFRunLoopGetMain(), caCommitObserver, CFRunLoopMode.commonModes)

        var srcCtx = CFRunLoopSourceContext()
        srcCtx.perform = { _ in gSink &+= 1 }
        let src = CFRunLoopSourceCreate(kCFAllocatorDefault, 0, &srcCtx)!
        CFRunLoopAddSource(CFRunLoopGetMain(), src, CFRunLoopMode.defaultMode)
        CFRunLoopSourceSignal(src)
        CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.08, false)
        if let obs = caCommitObserver {
            CFRunLoopRemoveObserver(CFRunLoopGetMain(), obs, CFRunLoopMode.commonModes)
        }

        // 2. Execute Swift async call stack on @MainActor to verify bit-60 FP masking + 3ms sampling.
        var asyncDone = false
        Task { @MainActor in
            let r = await outerAsyncCoordinator()
            gSink &+= UInt64(r)
            asyncDone = true
        }
        while !asyncDone {
            CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.02, false)
        }

        // 3. Bug 4: Press + touch-up with 0 side effects at touch-up, followed 50ms later by an
        //    async state update. Must NOT be falsely flagged as DEAD_INTERACTION_TARGET.
        let tok = "AsyncSaveButton".withCString { beginInt($0) }
        CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.02, false)
        endInt(tok) // Touch-up occurs BEFORE side effect!
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            "async_state_commit".withCString { recSide($0) }
        }
        CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.36, false)

        flushFn(nil)
    }
}
"#;
    std::fs::write(&swift_src_path, swift_code).expect("write ProbeBugsHost.swift");

    let compile_obj = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-c",
            "-parse-as-library",
            "-Onone",
            "-g",
            "-Xcc",
            "-fno-omit-frame-pointer",
            "-module-name",
            "ProbeBugsHost",
            "-o",
        ])
        .arg(&swift_obj_path)
        .arg(&swift_src_path)
        .output()
        .expect("compile ProbeBugsHost.o");
    assert!(
        compile_obj.status.success(),
        "swiftc -c ProbeBugsHost failed: {}",
        String::from_utf8_lossy(&compile_obj.stderr)
    );

    let link_bin = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-Onone",
            "-g",
            "-framework",
            "CoreFoundation",
            "-framework",
            "Foundation",
            "-o",
        ])
        .arg(&swift_bin_path)
        .arg(&swift_obj_path)
        .output()
        .expect("link ProbeBugsHost");
    assert!(
        link_bin.status.success(),
        "swiftc link ProbeBugsHost failed: {}",
        String::from_utf8_lossy(&link_bin.stderr)
    );

    let dsym_out = Command::new("/usr/bin/xcrun")
        .args(["dsymutil"])
        .arg(&swift_bin_path)
        .arg("-o")
        .arg(&swift_dsym_path)
        .output()
        .expect("dsymutil ProbeBugsHost");
    assert!(dsym_out.status.success());

    let mut run_cmd = Command::new(&swift_bin_path);
    for (k, v) in probe_injection_env(&fx.dylib_path, &report_path, DEFAULT_HITCH_BUDGET_120HZ_MS) {
        run_cmd.env(k, v);
    }
    let run_out = run_cmd.output().expect("run ProbeBugsHost");
    assert!(
        run_out.status.success(),
        "ProbeBugsHost failed ({}): {}",
        run_out.status,
        String::from_utf8_lossy(&run_out.stderr)
    );

    let dsym = xcloom_sym::DsymIndex::load(&swift_dsym_path).expect("load ProbeBugsHost.dSYM");
    let report = FeelAuditReport::from_probe_report_path_with_dsym(&report_path, &dsym);

    // Verify Bug 1: Core Animation commit-order (`2_000_000`) BeforeWaiting hitch captured!
    let hitches = report.hitches.as_measured().expect("hitches measured");
    let ca_hitch = hitches
        .hitches
        .iter()
        .find(|h| {
            h.frames.iter().any(|f| {
                f.demangled_symbol
                    .as_deref()
                    .is_some_and(|s| s.contains("simulatedCoreAnimationCommitPass"))
            })
        })
        .unwrap_or_else(|| {
            panic!(
                "expected BeforeWaiting order=2000000 CA commit hitch to be timed & sampled; got: {:#?}",
                hitches.hitches
            )
        });
    assert!(
        ca_hitch.duration_ms >= 22.0,
        "expected >=22ms CA commit hitch, got {:.2}ms",
        ca_hitch.duration_ms
    );
    assert!(
        ca_hitch.sample_count.unwrap_or(0) >= 3,
        "expected continuous 3ms sampling (sample_count >= 3), got {:?}",
        ca_hitch.sample_count
    );

    // Verify Bug 2: Swift async bit-60 frame-pointer unwinding preserves caller frames beyond the
    // sync leaf AND aggregates multiple 3ms samples.
    let async_hitch = hitches
        .hitches
        .iter()
        .find(|h| {
            h.frames.iter().any(|f| {
                f.demangled_symbol
                    .as_deref()
                    .is_some_and(|s| s.contains("leafSyncInsideAsyncChain"))
            })
        })
        .unwrap_or_else(|| {
            panic!(
                "expected Swift async hitch containing leafSyncInsideAsyncChain; got: {:#?}",
                hitches.hitches
            )
        });
    assert!(
        async_hitch.sample_count.unwrap_or(0) >= 4,
        "expected >=4 3ms samples on 32ms stall, got {:?}",
        async_hitch.sample_count
    );
    assert!(!async_hitch.sampled_stacks.is_empty());
    // Frame-pointer walk must unwind past the Swift async frame (which sets bit 60 on saved FP)
    // all the way into Swift concurrency / CFRunLoop frames rather than truncating at depth 2!
    assert!(
        async_hitch.frames.len() >= 4,
        "expected ARM64 FP walker to unwind past bit-60 Swift async frame (>= 4 frames), got {} frames: {:#?}",
        async_hitch.frames.len(),
        async_hitch.frames
    );

    // Verify Bug 4: 50ms post-touch-up async side effect is NOT falsely flagged as dead_tap!
    let dead = report
        .dead_interactions
        .as_measured()
        .expect("dead_interactions measured");
    assert!(
        dead.is_empty(),
        "50ms post-touch-up async update within 300ms window must NOT trigger DEAD_INTERACTION_TARGET: {dead:#?}"
    );
}

#[test]
fn feel_compiler_sancov_body_heatmap_and_dwarf_hitch_line_oracle() {
    require_tool("clang", &["--version"]);
    require_tool("xcrun", &["swiftc", "--version"]);
    require_tool("xcrun", &["dsymutil", "--version"]);

    let td = TempDir::new().expect("tempdir for Swift 6.4 sancov heatmap & DWARF oracle");
    let cache_dir = td.path().join("cache");
    let probe_dylib =
        compile_feel_probe_dylib(&cache_dir).expect("compile libXCLoomFeelProbe.dylib");
    let sancov_rt_obj = xcloom_feel::compile_feel_sancov_runtime_object(&cache_dir, "macos")
        .expect("compile sancov_body_rt.o");
    let sancov_rt_cached = xcloom_feel::compile_feel_sancov_runtime_object(&cache_dir, "macos")
        .expect("cached sancov_body_rt.o");
    assert_eq!(sancov_rt_obj, sancov_rt_cached);

    let slow_layout_src = r#"import Darwin
import SwiftUI

public var gSlowLayoutAcc: UInt64 = 0

public struct SlowLayoutView: View {
    public init() {}

    @inline(never)
    public static func injectDeterministicBusyWait() {
        let startNs = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        var acc: UInt64 = 0x9e37_79b9_7f4a_7c15
        while clock_gettime_nsec_np(CLOCK_UPTIME_RAW) &- startNs < 36_000_000 { for _ in 0..<4096 { acc = (acc &* 2862933555777941757) &+ 3037000493 } } // EXPECTED_HITCH_BUSY_WAIT_LINE
        gSlowLayoutAcc ^= acc
    }

    public var body: some View {
        Text("SlowLayout")
    }
}
"#;

    let expected_hitch_line = slow_layout_src
        .lines()
        .position(|l| l.contains("EXPECTED_HITCH_BUSY_WAIT_LINE"))
        .map(|idx| (idx + 1) as u32)
        .expect("locate EXPECTED_HITCH_BUSY_WAIT_LINE");

    let heatmap_app_src = r#"import AppKit
import CoreFoundation
import Darwin
import SwiftUI

public var gSceneTouchSink: Int = 0
public var gDidStall: Bool = false

public struct HotRowView: View {
    public let index: Int
    public var body: some View {
        let label = (index >= 100) ? "Overflow \(index)" : "Row \(index)"
        return Text(label)
    }
}

public struct ExplicitTextBadge: View {
    public let tag: Int
    public var body: Text {
        Text("Badge \(tag)")
    }
}

public struct UnusedSceneForFalsePositiveCheck: Scene {
    public init() {}
    public var body: some Scene {
        Settings {
            EmptyView()
        }
    }
}

@inline(never)
func invokeSceneWitnessForExclusionCheck<S: Scene>(_ scene: S) -> Int {
    return String(describing: type(of: scene.body)).count
}

public struct ParentView: View {
    public init() {}
    public var body: some View {
        VStack(spacing: 4) {
            ForEach(0..<7, id: \.self) { idx in
                HotRowView(index: idx)
            }
            ForEach(0..<3, id: \.self) { tag in
                ExplicitTextBadge(tag: tag)
            }
            SlowLayoutView()
        }
    }
}

typealias FlushReportFn = @convention(c) (UnsafePointer<CChar>?) -> Void

@main
struct SancovHeatmapMiniMain {
    @MainActor
    static func main() {
        // Deliberately execute a SwiftUI.Scene.body protocol witness thunk so its sancov counter
        // is non-zero; host-side witness classification MUST exclude Scene.body (0 false positives).
        gSceneTouchSink = invokeSceneWitnessForExclusionCheck(UnusedSceneForFalsePositiveCheck())

        // Offscreen SwiftUI layout pass (zero windows created, zero focus stolen):
        // ParentView renders HotRowView 7x (`some View`) + ExplicitTextBadge 3x (`Text`).
        let hosting = NSHostingView(rootView: ParentView())
        hosting.frame = NSRect(x: 0, y: 0, width: 320, height: 640)
        hosting.layoutSubtreeIfNeeded()

        // Deterministic main-RunLoop hitch inside SlowLayoutView.swift:<expected_hitch_line>.
        var ctx = CFRunLoopSourceContext()
        ctx.perform = { _ in
            if !gDidStall {
                gDidStall = true
                SlowLayoutView.injectDeterministicBusyWait()
            }
        }
        let source = CFRunLoopSourceCreate(kCFAllocatorDefault, 0, &ctx)!
        CFRunLoopAddSource(CFRunLoopGetMain(), source, CFRunLoopMode.defaultMode)
        CFRunLoopSourceSignal(source)
        CFRunLoopRunInMode(CFRunLoopMode.defaultMode, 0.09, false)
        CFRunLoopRemoveSource(CFRunLoopGetMain(), source, CFRunLoopMode.defaultMode)

        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_feel_flush_report") {
            let flushFn = unsafeBitCast(sym, to: FlushReportFn.self)
            flushFn(nil)
        }
    }
}
"#;

    let slow_swift_path = td.path().join("SlowLayoutView.swift");
    let app_swift_path = td.path().join("HeatmapApp.swift");
    let slow_obj_path = td.path().join("SlowLayoutView.o");
    let app_obj_path = td.path().join("HeatmapApp.o");
    std::fs::write(&slow_swift_path, slow_layout_src).expect("write SlowLayoutView.swift");
    std::fs::write(&app_swift_path, heatmap_app_src).expect("write HeatmapApp.swift");

    let cov_flags = xcloom_feel::feel_body_coverage_swift_flags();

    // Compile Swift 6.4 objects with `feel_body_coverage_swift_flags()` (preserving .o for dsymutil).
    let mut swiftc_compile = Command::new("/usr/bin/xcrun");
    swiftc_compile.args([
        "swiftc",
        "-c",
        "-parse-as-library",
        "-Onone",
        "-g",
        "-Xcc",
        "-fno-omit-frame-pointer",
        "-module-name",
        "SancovHeatmapMini",
    ]);
    for flag in &cov_flags {
        swiftc_compile.arg(flag);
    }
    let compile_out = swiftc_compile
        .arg(&slow_swift_path)
        .arg(&app_swift_path)
        .current_dir(td.path())
        .output()
        .expect("xcrun swiftc -c with feel_body_coverage_swift_flags()");
    assert!(
        compile_out.status.success(),
        "swiftc -c failed ({}):\nstdout: {}\nstderr: {}",
        compile_out.status,
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr)
    );
    assert!(slow_obj_path.is_file() && app_obj_path.is_file());

    // Verify `nm -u` on compiled Swift 6.4 objects has ZERO `trace_cmp` / `trace_switch` imports!
    for obj in [&slow_obj_path, &app_obj_path] {
        let undef = xcloom_feel::inspect_probe_undefined_symbols_nm(obj)
            .expect("nm -u on sancov-instrumented Swift object");
        assert!(
            undef.iter().any(|s| s == "___sanitizer_cov_trace_pc_guard"),
            "expected ___sanitizer_cov_trace_pc_guard in {}: {undef:?}",
            obj.display()
        );
        assert!(
            !undef.iter().any(|s| {
                s.contains("trace_cmp")
                    || s.contains("trace_const_cmp")
                    || s.contains("trace_switch")
                    || s.contains("trace_div")
            }),
            "feel_body_coverage_swift_flags() must NEVER enable trace-cmp instrumentation: {undef:?}"
        );
    }

    // Link binary inside a macOS .app bundle + generate .dSYM for DWARF attribution.
    let app_bundle = td.path().join("SancovHeatmapMini.app");
    let macos_dir = app_bundle.join("Contents/MacOS");
    std::fs::create_dir_all(&macos_dir).expect("create Contents/MacOS");
    let app_info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>SancovHeatmapMini</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.feel.sancov.oracle</string>
    <key>CFBundleName</key>
    <string>SancovHeatmapMini</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
</dict>
</plist>
"#;
    std::fs::write(app_bundle.join("Contents/Info.plist"), app_info_plist)
        .expect("write Contents/Info.plist");

    let bin_path = macos_dir.join("SancovHeatmapMini");
    let dsym_path = td.path().join("SancovHeatmapMini.dSYM");

    let link_out = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-Onone",
            "-g",
            "-framework",
            "AppKit",
            "-framework",
            "SwiftUI",
            "-framework",
            "CoreFoundation",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&slow_obj_path)
        .arg(&app_obj_path)
        .arg(&sancov_rt_obj)
        .output()
        .expect("link SancovHeatmapMini");
    assert!(
        link_out.status.success(),
        "linking SancovHeatmapMini failed:\n{}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    let dsym_out = Command::new("/usr/bin/xcrun")
        .args(["dsymutil"])
        .arg(&bin_path)
        .arg("-o")
        .arg(&dsym_path)
        .output()
        .expect("dsymutil SancovHeatmapMini");
    assert!(
        dsym_out.status.success(),
        "dsymutil failed: {}",
        String::from_utf8_lossy(&dsym_out.stderr)
    );

    // Execute real Swift 6.4 render + hitch pass with `libXCLoomFeelProbe.dylib`.
    let report_path = td.path().join("sancov-heatmap-report.jsonl");
    let mut run_cmd = Command::new(&bin_path);
    for (k, v) in probe_injection_env(&probe_dylib, &report_path, DEFAULT_HITCH_BUDGET_120HZ_MS) {
        run_cmd.env(k, v);
    }
    let run_out = run_cmd.output().expect("execute SancovHeatmapMini");
    assert!(
        run_out.status.success(),
        "SancovHeatmapMini execution failed ({}):\nstdout: {}\nstderr: {}",
        run_out.status,
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let dsym = xcloom_sym::DsymIndex::load(&dsym_path).expect("load SancovHeatmapMini.dSYM");
    let report = xcloom_feel::FeelReport::from_probe_report_path_with_dsym(&report_path, &dsym);

    // Assertion 1: `body_counter_state == MetricState::Measured` with exact HotRowView == 7,
    // ExplicitTextBadge == 3, ParentView == 1, SlowLayoutView == 1, and 0 Scene.body false positives!
    let meta = report
        .probe_metadata
        .as_measured()
        .expect("probe_metadata must be measured");
    assert_eq!(meta.body_counter_state, "measured");
    assert!(
        report.body_evaluations.is_measured(),
        "expected MetricState::Measured body_evaluations, got: {:#?}",
        report.body_evaluations
    );
    let body = report.body_evaluations.as_measured().unwrap();
    assert_eq!(
        body.per_view.get("HotRowView"),
        Some(&7),
        "expected HotRowView (`var body: some View`) == 7, got per_view: {:?}",
        body.per_view
    );
    assert_eq!(
        body.per_view.get("ExplicitTextBadge"),
        Some(&3),
        "expected ExplicitTextBadge (`var body: Text`) == 3, got per_view: {:?}",
        body.per_view
    );
    assert_eq!(body.per_view.get("ParentView"), Some(&1));
    assert_eq!(body.per_view.get("SlowLayoutView"), Some(&1));
    assert!(
        !body
            .per_view
            .keys()
            .any(|k| k.contains("Scene") || k.contains("UnusedScene")),
        "Scene.body witness MUST be excluded (0 false positives), got per_view: {:?}",
        body.per_view
    );

    // Verify DWARF `File.swift:line` attribution on both opaque (`some View`) and concrete (`Text`) views!
    let hot_loc = body
        .per_view_locations
        .get("HotRowView")
        .expect("HotRowView DWARF location");
    assert!(
        hot_loc
            .file
            .as_deref()
            .is_some_and(|f| f.ends_with("HeatmapApp.swift")),
        "expected HotRowView file ending with HeatmapApp.swift, got {hot_loc:?}"
    );
    assert!(hot_loc.line.unwrap_or(0) > 0, "got {hot_loc:?}");

    let badge_loc = body
        .per_view_locations
        .get("ExplicitTextBadge")
        .expect("ExplicitTextBadge DWARF location");
    assert!(
        badge_loc
            .file
            .as_deref()
            .is_some_and(|f| f.ends_with("HeatmapApp.swift")),
        "expected ExplicitTextBadge file ending with HeatmapApp.swift, got {badge_loc:?}"
    );
    assert!(badge_loc.line.unwrap_or(0) > 0, "got {badge_loc:?}");

    // Assertion 2: Hitch stack contains `image_uuid` + `pc_offset` and resolves via `xcloom-sym`
    // DWARF to exact `SlowLayoutView.swift:<expected_hitch_line>`.
    let hitches = report.hitches.as_measured().expect("hitches measured");
    let matched_frame = hitches
        .hitches
        .iter()
        .flat_map(|h| h.frames.iter())
        .find(|f| {
            f.demangled_symbol
                .as_deref()
                .is_some_and(|s| s.contains("injectDeterministicBusyWait"))
        })
        .unwrap_or_else(|| {
            panic!(
                "expected hitch frame in SlowLayoutView.injectDeterministicBusyWait; got hitches: {:#?}",
                hitches.hitches
            )
        });
    assert!(
        matched_frame
            .image_uuid
            .as_deref()
            .is_some_and(|u| u.len() == 32),
        "expected 32-hex LC_UUID on hitch frame, got: {matched_frame:#?}"
    );
    assert!(
        matched_frame.pc_offset.unwrap_or(0) > 0,
        "expected non-zero ASLR-safe pc_offset on hitch frame, got: {matched_frame:#?}"
    );
    assert!(
        matched_frame
            .file
            .as_deref()
            .is_some_and(|f| f.ends_with("SlowLayoutView.swift")),
        "expected DWARF file SlowLayoutView.swift, got: {matched_frame:#?}"
    );
    assert_eq!(
        matched_frame.line,
        Some(expected_hitch_line),
        "expected exact DWARF line SlowLayoutView.swift:{expected_hitch_line}, got: {matched_frame:#?}"
    );

    // Assertion 3: `xcloom-pack` App Store preflight blocks the coverage-instrumented binary with `XCLOOM-252-COV`!
    let cov_symbols = xcloom_pack::scan_macho_coverage_instrumentation_symbols(&bin_path)
        .expect("scan_macho_coverage_instrumentation_symbols");
    assert!(
        !cov_symbols.is_empty(),
        "expected SanitizerCoverage instrumentation detected in SancovHeatmapMini Mach-O"
    );
    let preflight_rep = xcloom_pack::preflight_artifact(&app_bundle, "app-store")
        .expect("preflight_artifact app-store on SancovHeatmapMini.app");
    assert!(!preflight_rep.ok);
    assert!(
        preflight_rep
            .issues
            .iter()
            .any(|i| i.code == "XCLOOM-252-COV" && i.severity == "error"),
        "expected XCLOOM-252-COV error blocking App Store submission of coverage build; got issues: {:#?}",
        preflight_rep.issues
    );
}

#[test]
fn c9_background_pthread_never_masks_dead_tap_oracle() {
    let td = TempDir::new().unwrap();
    let cache_dir = td.path().join("feel_c9_cache");
    let rt_obj = xcloom_feel::compile_feel_sancov_runtime_object(&cache_dir, "macos")
        .expect("compile sancov_body_rt.o");
    let probe_dylib = xcloom_feel::compile_feel_probe_dylib_for_platform(&cache_dir, "macos")
        .expect("compile libXCLoomFeelProbe.dylib");

    let work_c = td.path().join("instrumented_work.c");
    let driver_c = td.path().join("main_driver.c");
    let work_o = td.path().join("instrumented_work.o");
    let driver_o = td.path().join("main_driver.o");
    let bin = td.path().join("c9_bg_vs_main_bin");
    let report_path = td.path().join("c9_feel_report.jsonl");

    std::fs::write(
        &work_c,
        r#"#include <stdint.h>
__attribute__((noinline)) int bg_worker_step(int x) { return (x * 3) + 1; }
__attribute__((noinline)) int main_ui_step(int x) { return (x * 5) + 2; }
"#,
    )
    .unwrap();

    std::fs::write(
        &driver_c,
        r#"#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

extern int bg_worker_step(int x);
extern int main_ui_step(int x);

typedef uint64_t (*BeginInteractionFn)(const char *);
typedef void (*EndInteractionFn)(uint64_t);
typedef void (*FlushReportFn)(const char *);

static _Atomic int g_stop_bg_hammer = 0;

static void *bg_hammer_worker(void *arg) {
    (void)arg;
    volatile int acc = 0;
    while (!atomic_load_explicit(&g_stop_bg_hammer, memory_order_acquire)) {
        acc += bg_worker_step(1);
        usleep(1000);
    }
    (void)acc;
    return NULL;
}

int main(void) {
    BeginInteractionFn begin_fn = (BeginInteractionFn)dlsym(RTLD_DEFAULT, "xcloom_feel_begin_interaction");
    EndInteractionFn end_fn = (EndInteractionFn)dlsym(RTLD_DEFAULT, "xcloom_feel_end_interaction");
    FlushReportFn flush_fn = (FlushReportFn)dlsym(RTLD_DEFAULT, "xcloom_feel_flush_report");
    if (!begin_fn || !end_fn || !flush_fn) {
        fprintf(stderr, "missing feel_probe symbols\n");
        return 3;
    }

    pthread_t hammer_th;
    atomic_store_explicit(&g_stop_bg_hammer, 0, memory_order_release);
    if (pthread_create(&hammer_th, NULL, bg_hammer_worker, NULL) != 0) return 4;

    uint64_t dead_tok = begin_fn("DeadBgButton");
    end_fn(dead_tok);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.10, false);

    atomic_store_explicit(&g_stop_bg_hammer, 1, memory_order_release);
    pthread_join(hammer_th, NULL);

    uint64_t alive_tok = begin_fn("AliveMainButton");
    volatile int ui_acc = main_ui_step(9);
    (void)ui_acc;
    end_fn(alive_tok);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.10, false);

    flush_fn(NULL);
    return 0;
}
"#,
    )
    .unwrap();

    let cov_flags = xcloom_feel::feel_body_coverage_clang_flags();
    let mut work_cmd = Command::new("clang");
    work_cmd.args(["-c", "-O0", "-Wall", "-Wextra", "-Werror"]);
    for fl in &cov_flags {
        work_cmd.arg(fl);
    }
    let work_out = work_cmd
        .arg("-o")
        .arg(&work_o)
        .arg(&work_c)
        .output()
        .unwrap();
    assert!(
        work_out.status.success(),
        "{}",
        String::from_utf8_lossy(&work_out.stderr)
    );

    let drv_out = Command::new("clang")
        .args(["-c", "-O0", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&driver_o)
        .arg(&driver_c)
        .output()
        .unwrap();
    assert!(
        drv_out.status.success(),
        "{}",
        String::from_utf8_lossy(&drv_out.stderr)
    );

    let link = Command::new("clang")
        .args(["-framework", "CoreFoundation", "-o"])
        .arg(&bin)
        .arg(&work_o)
        .arg(&driver_o)
        .arg(&rt_obj)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );

    let run = Command::new(&bin)
        .env("DYLD_INSERT_LIBRARIES", &probe_dylib)
        .env("XCLOOM_FEEL_REPORT_PATH", &report_path)
        .env("XCLOOM_DEAD_TAP_WINDOW_MS", "30")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let report = xcloom_feel::FeelAuditReport::from_probe_report_path(&report_path);
    let dead = report
        .dead_interactions
        .as_measured()
        .expect("dead_interactions must be measured after interaction hook calls");
    assert!(
        dead.iter().any(|d| d.target == "DeadBgButton"),
        "background pthread SanCov hits must NEVER mask a dead UI tap: {dead:#?}"
    );
    assert!(
        !dead.iter().any(|d| d.target == "AliveMainButton"),
        "main-thread SanCov hits must mark AliveMainButton alive: {dead:#?}"
    );
}

/// Argv template (with a `{udid}` placeholder) for the machine's simulator boot queue:
/// `XCLOOM_SIM_BOOT_CMD` in the JSON-array or whitespace-argv form that
/// `xcloom_sim::boot::parse_boot_cmd_template` accepts, else a `sim-boot` executable on `PATH`.
/// xcloom-feel does not depend on xcloom-sim, so this T1 oracle resolves the queue itself and
/// fails when neither is present instead of booting with a raw `simctl boot`.
fn sim_boot_queue_template() -> Vec<String> {
    if let Ok(raw) = std::env::var("XCLOOM_SIM_BOOT_CMD")
        && !raw.trim().is_empty()
    {
        let raw = raw.trim();
        let argv: Vec<String> = if raw.starts_with('[') {
            serde_json::from_str(raw).expect("XCLOOM_SIM_BOOT_CMD must be a JSON array of strings")
        } else {
            raw.split_whitespace().map(str::to_string).collect()
        };
        assert!(
            argv.iter().any(|a| a.contains("{udid}")),
            "XCLOOM_SIM_BOOT_CMD must contain a {{udid}} placeholder: {argv:?}"
        );
        return argv;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let sim_boot = std::env::split_paths(&path)
        .map(|dir| dir.join("sim-boot"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| {
            panic!(
                "no simulator boot queue: set XCLOOM_SIM_BOOT_CMD (argv with {{udid}}) or put \
                 `sim-boot` on PATH"
            )
        });
    vec![
        sim_boot.to_string_lossy().into_owned(),
        "{udid}".to_string(),
    ]
}
