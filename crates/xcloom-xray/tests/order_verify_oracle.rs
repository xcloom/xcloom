#![cfg(target_os = "macos")]

use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_xray::{
    render_order_verify_json, render_order_verify_markdown, verify_order_file_ab,
    OrderVerifyOptions, OrderVerifyStatus, PackageOwnerKind,
};

fn run_tool(prog: &str, args: &[&str]) {
    let out = Command::new(prog)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {prog}: {e}"));
    assert!(
        out.status.success(),
        "{prog} {:?} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn compile_unit(src_path: &Path, obj_path: &Path) {
    if let Some(parent) = obj_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    run_tool(
        "/usr/bin/clang",
        &[
            "-c",
            "-O1",
            "-fno-inline-functions",
            src_path.to_str().unwrap(),
            "-o",
            obj_path.to_str().unwrap(),
        ],
    );
}

fn make_padded_c_unit(hot_fn: &str, cold_fn: &str, seed: u64) -> String {
    format!(
        r#"#include <stdint.h>

__attribute__((noinline, used))
uint64_t {cold_fn}(uint64_t x) {{
    /* > 16 KiB of genuine executable NOP instructions so adjacent hot functions
       land on distinct 16 KiB ARM64 (and 4 KiB x86_64) pages before ordering. */
#ifdef __aarch64__
    __asm__ volatile(".rept 4300\n\tnop\n\t.endr\n\t" ::: "memory");
#else
    __asm__ volatile(".rept 17000\n\tnop\n\t.endr\n\t" ::: "memory");
#endif
    return x ^ {seed}ULL;
}}

__attribute__((noinline, used))
uint64_t {hot_fn}(uint64_t x) {{
    uint64_t acc = x + {seed}ULL;
    acc ^= (acc << 7);
    return acc + 3ULL;
}}
"#
    )
}

#[test]
fn real_clang_ld_order_file_packs_scattered_pages_and_verifies_ab_metrics_and_linkmap() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // 1. Create 4 separate compilation units mirroring real Xcode/CocoaPods/SwiftPM/static-lib layouts,
    //    each carrying >16 KiB of cold code padding + a distinct hot startup function.
    let alpha_c = root.join("alpha.c");
    let alpha_o = root.join("pkg_alpha.o");
    let alpha_a = root.join("libPkgAlpha.a");
    fs::write(
        &alpha_c,
        make_padded_c_unit("hot_alpha_init", "cold_alpha_pad", 101),
    )
    .unwrap();
    compile_unit(&alpha_c, &alpha_o);
    run_tool(
        "/usr/bin/ar",
        &["rcs", alpha_a.to_str().unwrap(), alpha_o.to_str().unwrap()],
    );

    let beta_c = root.join("beta.c");
    let beta_o = root.join("Pods/PodBeta/Source/pod_beta.o");
    fs::write(
        &beta_c,
        make_padded_c_unit("hot_beta_boot", "cold_beta_pad", 202),
    )
    .unwrap();
    compile_unit(&beta_c, &beta_o);

    let gamma_c = root.join("gamma.c");
    let gamma_o = root.join("SourcePackages/checkouts/SwiftGamma/Sources/gamma.o");
    fs::write(
        &gamma_c,
        make_padded_c_unit("hot_gamma_setup", "cold_gamma_pad", 303),
    )
    .unwrap();
    compile_unit(&gamma_c, &gamma_o);

    let delta_c = root.join("delta.c");
    let delta_o = root.join(
        "DerivedData/OrderOracle/Build/Intermediates.noindex/OrderOracle.build/Release/DemoCore.build/Objects-normal/arm64/delta.o",
    );
    fs::write(
        &delta_c,
        make_padded_c_unit("hot_delta_render", "cold_delta_pad", 404),
    )
    .unwrap();
    compile_unit(&delta_c, &delta_o);

    let main_c = root.join("main.c");
    let main_o = root.join("main.o");
    let main_src = r#"#include <stdint.h>
#include <stdio.h>

extern uint64_t hot_alpha_init(uint64_t);
extern uint64_t hot_beta_boot(uint64_t);
extern uint64_t hot_gamma_setup(uint64_t);
extern uint64_t hot_delta_render(uint64_t);

extern uint64_t cold_alpha_pad(uint64_t);
extern uint64_t cold_beta_pad(uint64_t);
extern uint64_t cold_gamma_pad(uint64_t);
extern uint64_t cold_delta_pad(uint64_t);

__attribute__((noinline, used))
uint64_t cold_main_pad(uint64_t x) {
#ifdef __aarch64__
    __asm__ volatile(".rept 4300\n\tnop\n\t.endr\n\t" ::: "memory");
#else
    __asm__ volatile(".rept 17000\n\tnop\n\t.endr\n\t" ::: "memory");
#endif
    return x + 99ULL;
}

int main(int argc, char **argv) {
    (void)argv;
    uint64_t acc = (uint64_t)argc;
    acc = hot_alpha_init(acc);
    acc = hot_beta_boot(acc);
    acc = hot_gamma_setup(acc);
    acc = hot_delta_render(acc);
    if (argc > 999) {
        acc ^= cold_main_pad(acc);
        acc ^= cold_alpha_pad(acc);
        acc ^= cold_beta_pad(acc);
        acc ^= cold_gamma_pad(acc);
        acc ^= cold_delta_pad(acc);
        printf("%llu\n", (unsigned long long)acc);
    }
    return acc == 0 ? 1 : 0;
}
"#;
    fs::write(&main_c, main_src).unwrap();
    compile_unit(&main_c, &main_o);

    let baseline_bin = root.join("OrderOracleBaseline");
    let ordered_bin = root.join("OrderOracleOrdered");
    let baseline_linkmap = root.join("baseline.linkmap");
    let ordered_linkmap = root.join("ordered.linkmap");
    let order_path = root.join("startup.order");

    // 2. Link baseline binary without -order_file and emit a real ld LinkMap.
    let base_map_flag = format!("-Wl,-map,{}", baseline_linkmap.display());
    run_tool(
        "/usr/bin/clang",
        &[
            main_o.to_str().unwrap(),
            alpha_a.to_str().unwrap(),
            beta_o.to_str().unwrap(),
            gamma_o.to_str().unwrap(),
            delta_o.to_str().unwrap(),
            &base_map_flag,
            "-o",
            baseline_bin.to_str().unwrap(),
        ],
    );

    // 3. Emit real startup .order file placing the 5 hot startup functions first.
    let order_text = "\
# Real oracle startup order file
_main
_hot_alpha_init
_hot_beta_boot
_hot_gamma_setup
_hot_delta_render
";
    fs::write(&order_path, order_text).unwrap();

    // 4. Relink with `-Wl,-order_file,<order>` and emit ordered LinkMap.
    let order_flag = format!("-Wl,-order_file,{}", order_path.display());
    let ord_map_flag = format!("-Wl,-map,{}", ordered_linkmap.display());
    run_tool(
        "/usr/bin/clang",
        &[
            main_o.to_str().unwrap(),
            alpha_a.to_str().unwrap(),
            beta_o.to_str().unwrap(),
            gamma_o.to_str().unwrap(),
            delta_o.to_str().unwrap(),
            &order_flag,
            &ord_map_flag,
            "-o",
            ordered_bin.to_str().unwrap(),
        ],
    );

    // 5. Run real A/B verification across 4 alternating ABBA rounds with the baseline LinkMap.
    let mut opts = OrderVerifyOptions::macos_executable(
        baseline_bin.clone(),
        ordered_bin.clone(),
        order_path.clone(),
    );
    opts.linkmap_path = Some(baseline_linkmap.clone());
    opts.rounds = 4;

    let report = verify_order_file_ab(&opts).expect("verify_order_file_ab should succeed");

    // Verify Mach-O LC_SYMTAB packing from >= 4 pages down to 1-2 pages!
    assert_eq!(
        report.status,
        OrderVerifyStatus::Verified,
        "expected Verified status, got {:?}: {}",
        report.status,
        report.status_reason
    );
    assert!(
        report.hot_pages_before >= 4,
        "expected scattered baseline hot symbols across >= 4 pages, got {}",
        report.hot_pages_before
    );
    assert!(
        (1..=2).contains(&report.hot_pages_after),
        "expected ordered hot symbols packed into 1-2 pages, got {}",
        report.hot_pages_after
    );
    assert!(report.page_reduction >= 2);
    assert_eq!(report.matched_order_symbols, 5);
    assert_eq!(report.unmatched_order_symbols, 0);
    assert!(
        report.layout_check.contiguous_leading_verified,
        "expected contiguous leading Mach-O placement: {:?}",
        report.layout_check
    );
    assert!(
        (report.layout_check.order_concordance_pct - 100.0).abs() < 0.01,
        "expected 100% order concordance, got {}",
        report.layout_check.order_concordance_pct
    );

    // Verify 4 real alternating ABBA rounds and real non-fabricated OS metrics.
    assert_eq!(report.rounds.len(), 4);
    assert_eq!(report.rounds[0].order, "baseline-then-ordered");
    assert_eq!(report.rounds[1].order, "ordered-then-baseline");
    assert_eq!(report.rounds[2].order, "baseline-then-ordered");
    assert_eq!(report.rounds[3].order, "ordered-then-baseline");

    for r in &report.rounds {
        assert!(
            r.baseline.launch_ms > 0.0,
            "expected real monotonic launch_ms"
        );
        assert!(
            r.ordered.launch_ms > 0.0,
            "expected real monotonic launch_ms"
        );
        assert!(
            r.baseline.ru_minflt.unwrap_or(0) > 0,
            "expected real wait4 ru_minflt"
        );
        assert!(
            r.ordered.ru_minflt.unwrap_or(0) > 0,
            "expected real wait4 ru_minflt"
        );
        assert!(
            r.baseline.ru_majflt.is_some(),
            "expected real wait4 ru_majflt"
        );
        assert!(
            r.ordered.ru_majflt.is_some(),
            "expected real wait4 ru_majflt"
        );
        assert!(
            r.baseline.ri_pageins.is_some(),
            "expected real proc_pid_rusage ri_pageins"
        );
        assert!(
            r.ordered.ri_pageins.is_some(),
            "expected real proc_pid_rusage ri_pageins"
        );
        assert!(
            r.baseline.effective_phys_footprint().unwrap_or(0) > 0,
            "expected real proc_pid_rusage physical footprint"
        );
        assert!(
            r.ordered.effective_phys_footprint().unwrap_or(0) > 0,
            "expected real proc_pid_rusage physical footprint"
        );
    }

    assert!(report.median_launch_ms_before.unwrap() > 0.0);
    assert!(report.median_launch_ms_after.unwrap() > 0.0);
    assert!(report.median_pageins_before.is_some());
    assert!(report.median_pageins_after.is_some());
    assert!(report.median_minflt_before.unwrap() > 0.0);
    assert!(report.median_minflt_after.unwrap() > 0.0);

    // Verify real Apple ld LinkMap package leaderboard attribution!
    let lm = report
        .linkmap_analysis
        .as_ref()
        .expect("expected LinkMap analysis");
    assert!(lm.hot_pages_before >= 4);
    assert!(lm.hot_pages_after <= 2);
    assert_eq!(lm.matched_order_symbols, 5);

    let find_pkg = |name: &str| {
        report
            .package_leaderboard
            .iter()
            .find(|p| p.package == name)
            .unwrap_or_else(|| {
                panic!(
                    "expected package `{name}` in leaderboard: {:?}",
                    report.package_leaderboard
                )
            })
    };

    assert_eq!(find_pkg("PkgAlpha").kind, PackageOwnerKind::StaticLibrary);
    assert!(find_pkg("PkgAlpha").hot_startup_bytes > 0);
    assert!(find_pkg("PkgAlpha").cold_bytes >= 16_384);

    assert_eq!(find_pkg("PodBeta").kind, PackageOwnerKind::CocoaPod);
    assert!(find_pkg("PodBeta").hot_startup_bytes > 0);
    assert!(find_pkg("PodBeta").cold_bytes >= 16_384);

    assert_eq!(find_pkg("SwiftGamma").kind, PackageOwnerKind::SwiftPackage);
    assert!(find_pkg("SwiftGamma").hot_startup_bytes > 0);
    assert!(find_pkg("SwiftGamma").cold_bytes >= 16_384);

    assert_eq!(find_pkg("DemoCore").kind, PackageOwnerKind::Module);
    assert!(find_pkg("DemoCore").hot_startup_bytes > 0);
    assert!(find_pkg("DemoCore").cold_bytes >= 16_384);

    // Verify Markdown & JSON rendering cleanly surface metrics and leaderboard.
    let md = render_order_verify_markdown(&report);
    assert!(md.contains("Status: `verified`"));
    assert!(md.contains("PkgAlpha"));
    assert!(md.contains("PodBeta"));
    assert!(md.contains("SwiftGamma"));
    assert!(md.contains("DemoCore"));

    let json = render_order_verify_json(&report).unwrap();
    let parsed: xcloom_xray::OrderVerifyReport = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.status, OrderVerifyStatus::Verified);
    assert_eq!(parsed.rounds.len(), 4);

    // 6. Honest Unavailable check: comparing baseline against itself (same path or identical copy)
    //    must return Unavailable (never Verified).
    let mut identical_opts = OrderVerifyOptions::macos_executable(
        baseline_bin.clone(),
        baseline_bin.clone(),
        order_path.clone(),
    );
    identical_opts.rounds = 2;
    let identical_rep = verify_order_file_ab(&identical_opts).unwrap();
    assert_eq!(
        identical_rep.hot_pages_before,
        identical_rep.hot_pages_after
    );
    assert_eq!(identical_rep.page_reduction, 0);
    assert_eq!(identical_rep.status, OrderVerifyStatus::Unavailable);
    assert!(identical_rep.rounds.is_empty());

    let baseline_copy = root.join("OrderOracleBaselineCopy");
    fs::copy(&baseline_bin, &baseline_copy).unwrap();
    let mut copy_opts =
        OrderVerifyOptions::macos_executable(baseline_bin, baseline_copy, order_path);
    copy_opts.rounds = 2;
    let copy_rep = verify_order_file_ab(&copy_opts).unwrap();
    assert_eq!(copy_rep.status, OrderVerifyStatus::Unavailable);
    assert!(copy_rep.rounds.is_empty());
}

#[test]
fn simulator_ab_verifier_fails_honestly_for_unknown_udid_without_booting() {
    let tmp = tempfile::tempdir().unwrap();
    let base_app_dir = tmp.path().join("DummySimBase.app");
    let ord_app_dir = tmp.path().join("DummySimOrd.app");
    fs::create_dir_all(&base_app_dir).unwrap();
    fs::create_dir_all(&ord_app_dir).unwrap();

    // Build two distinct minimal Mach-O executables inside the .app bundles so Mach-O parsing
    // and the identical-binary guard pass and we exercise the simulator boot-state guard.
    let src_base = tmp.path().join("sim_app_base.c");
    let exe_base = base_app_dir.join("DummySim");
    fs::write(&src_base, "int main(void) { return 0; }\n").unwrap();
    run_tool(
        "/usr/bin/clang",
        &[src_base.to_str().unwrap(), "-o", exe_base.to_str().unwrap()],
    );
    let src_ord = tmp.path().join("sim_app_ord.c");
    let exe_ord = ord_app_dir.join("DummySim");
    fs::write(
        &src_ord,
        "static volatile int v = 1; int main(void) { return v - 1; }\n",
    )
    .unwrap();
    run_tool(
        "/usr/bin/clang",
        &[src_ord.to_str().unwrap(), "-o", exe_ord.to_str().unwrap()],
    );
    let plist_body = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>DummySim</string>
  <key>CFBundleIdentifier</key><string>dev.xcloom.OrderVerifyOracle</string>
</dict></plist>"#;
    fs::write(base_app_dir.join("Info.plist"), plist_body).unwrap();
    fs::write(ord_app_dir.join("Info.plist"), plist_body).unwrap();
    let order = tmp.path().join("startup.order");
    fs::write(&order, "_main\n").unwrap();

    let mut opts = OrderVerifyOptions::ios_simulator_app(
        "00000000-0000-0000-0000-000000000000",
        base_app_dir,
        ord_app_dir,
        order,
    );
    opts.rounds = 2;
    let err = verify_order_file_ab(&opts).unwrap_err();
    assert!(
        err.to_string().contains("not found") || err.to_string().contains("Booted"),
        "expected honest error for nonexistent simulator UDID, got: {err}"
    );
}

#[test]
fn executable_ab_verifier_surfaces_non_zero_exit_as_explicit_error() {
    let tmp = tempfile::tempdir().unwrap();
    let src_base = tmp.path().join("fail_app_base.c");
    let bin_base = tmp.path().join("FailAppBase");
    let src_ord = tmp.path().join("fail_app_ord.c");
    let bin_ord = tmp.path().join("FailAppOrd");
    let order = tmp.path().join("startup.order");
    fs::write(&src_base, "int main(void) { return 7; }\n").unwrap();
    run_tool(
        "/usr/bin/clang",
        &[src_base.to_str().unwrap(), "-o", bin_base.to_str().unwrap()],
    );
    fs::write(
        &src_ord,
        "static volatile int k = 1; int main(void) { return 6 + k; }\n",
    )
    .unwrap();
    run_tool(
        "/usr/bin/clang",
        &[src_ord.to_str().unwrap(), "-o", bin_ord.to_str().unwrap()],
    );
    fs::write(&order, "_main\n").unwrap();

    let mut opts = OrderVerifyOptions::macos_executable(bin_base, bin_ord, order);
    opts.rounds = 2;
    let err = verify_order_file_ab(&opts).unwrap_err();
    assert!(
        err.to_string().contains("non-zero status 7"),
        "expected explicit non-zero exit error, got: {err}"
    );
}

#[test]
fn darwin_rusage_ffi_layout_matches_macos_sdk_headers_byte_for_byte() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("abi_probe.c");
    let bin = tmp.path().join("abi_probe");
    fs::write(
        &src,
        r#"#include <errno.h>
#include <libproc.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/signal.h>
#include <sys/wait.h>
int main(void) {
    printf("%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%d,%d,%d,%d,%d,%d\n",
        sizeof(struct rusage),
        offsetof(struct rusage, ru_maxrss),
        offsetof(struct rusage, ru_minflt),
        offsetof(struct rusage, ru_majflt),
        sizeof(struct rusage_info_v4),
        offsetof(struct rusage_info_v4, ri_pageins),
        offsetof(struct rusage_info_v4, ri_wired_size),
        offsetof(struct rusage_info_v4, ri_phys_footprint),
        offsetof(struct rusage_info_v4, ri_lifetime_max_phys_footprint),
        sizeof(siginfo_t),
        P_PID, WEXITED, WNOWAIT, EINTR, SIGKILL, RUSAGE_INFO_V4);
    return 0;
}
"#,
    )
    .unwrap();
    run_tool(
        "/usr/bin/clang",
        &[src.to_str().unwrap(), "-o", bin.to_str().unwrap()],
    );
    let out = Command::new(&bin).output().expect("running abi_probe");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "144,32,64,72,296,48,56,72,240,104,1,4,32,4,9,4"
    );
}
