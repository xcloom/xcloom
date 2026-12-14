//! Live macOS/iOS Simulator cold-launch page-fault A/B measurement and verdict classification.

use super::layout::verify_macho_order_layout_with_digests;
#[cfg(any(target_os = "macos", test))]
use super::linkmap::signed_delta_i64;
use super::linkmap::{analyze_linkmap_file_order_contribution, parse_order_file_symbols};
#[cfg(target_os = "macos")]
use super::model::{
    build_alternating_schedule, AbArm, AbRoundMeasurement, AbScheduleStep, LaunchRusageSample,
};
use super::model::{
    AbVerifyTarget, LinkMapOrderAnalysis, MachoOrderLayoutCheck, OrderVerifyOptions,
    OrderVerifyReport, OrderVerifyStatus, PackageLaunchContribution,
};
#[cfg(any(target_os = "macos", test))]
use super::render::fmt_opt_metric;
#[cfg(any(target_os = "macos", test))]
use crate::report::fmt_bytes;
use anyhow::{bail, Context, Result};
#[cfg(any(target_os = "macos", test))]
use plist::Value;
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
use std::fs;
#[cfg(any(target_os = "macos", test))]
use std::io::Cursor;
use std::path::Path;

#[cfg(any(target_os = "macos", test))]
pub(super) fn median_f64(values: &[f64]) -> Option<f64> {
    let mut clean: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return None;
    }
    clean.sort_by(f64::total_cmp);
    let n = clean.len();
    if n % 2 == 1 {
        Some(clean[n / 2])
    } else {
        Some((clean[n / 2 - 1] + clean[n / 2]) / 2.0)
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn median_opt_u64(values: impl Iterator<Item = Option<u64>>) -> Option<f64> {
    let vals: Vec<f64> = values.flatten().map(|v| v as f64).collect();
    median_f64(&vals)
}

#[cfg(target_os = "macos")]
mod darwin_ffi {
    use std::ffi::{c_int, c_long, c_uint, c_void};

    pub(crate) const P_PID: c_uint = 1;
    pub(crate) const WEXITED: c_int = 0x0000_0004;
    pub(crate) const WNOWAIT: c_int = 0x0000_0020;
    pub(crate) const EINTR: c_int = 4;
    pub(crate) const SIGKILL: c_int = 9;
    pub(crate) const RUSAGE_INFO_V4: c_int = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Timeval {
        pub tv_sec: c_long,
        pub tv_usec: c_int,
        pub _pad: c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Rusage {
        pub ru_utime: Timeval,
        pub ru_stime: Timeval,
        pub ru_maxrss: c_long,
        pub ru_ixrss: c_long,
        pub ru_idrss: c_long,
        pub ru_isrss: c_long,
        pub ru_minflt: c_long,
        pub ru_majflt: c_long,
        pub ru_nswap: c_long,
        pub ru_inblock: c_long,
        pub ru_oublock: c_long,
        pub ru_msgsnd: c_long,
        pub ru_msgrcv: c_long,
        pub ru_nsignals: c_long,
        pub ru_nvcsw: c_long,
        pub ru_nivcsw: c_long,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct RusageInfoV4 {
        pub ri_uuid: [u8; 16],
        pub ri_user_time: u64,
        pub ri_system_time: u64,
        pub ri_pkg_idle_wkups: u64,
        pub ri_interrupt_wkups: u64,
        pub ri_pageins: u64,
        pub ri_wired_size: u64,
        pub ri_resident_size: u64,
        pub ri_phys_footprint: u64,
        pub ri_proc_start_abstime: u64,
        pub ri_proc_exit_abstime: u64,
        pub ri_child_user_time: u64,
        pub ri_child_system_time: u64,
        pub ri_child_pkg_idle_wkups: u64,
        pub ri_child_interrupt_wkups: u64,
        pub ri_child_pageins: u64,
        pub ri_child_elapsed_abstime: u64,
        pub ri_diskio_bytesread: u64,
        pub ri_diskio_byteswritten: u64,
        pub ri_cpu_time_qos_default: u64,
        pub ri_cpu_time_qos_maintenance: u64,
        pub ri_cpu_time_qos_background: u64,
        pub ri_cpu_time_qos_utility: u64,
        pub ri_cpu_time_qos_legacy: u64,
        pub ri_cpu_time_qos_user_initiated: u64,
        pub ri_cpu_time_qos_user_interactive: u64,
        pub ri_billed_system_time: u64,
        pub ri_serviced_system_time: u64,
        pub ri_logical_writes: u64,
        pub ri_lifetime_max_phys_footprint: u64,
        pub ri_instructions: u64,
        pub ri_cycles: u64,
        pub ri_billed_energy: u64,
        pub ri_serviced_energy: u64,
        pub ri_interval_max_phys_footprint: u64,
        pub ri_runnable_time: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Siginfo {
        pub _opaque: [u64; 13],
    }

    const _: () = {
        assert!(std::mem::size_of::<Rusage>() == 144);
        assert!(std::mem::offset_of!(Rusage, ru_maxrss) == 32);
        assert!(std::mem::offset_of!(Rusage, ru_minflt) == 64);
        assert!(std::mem::offset_of!(Rusage, ru_majflt) == 72);
        assert!(std::mem::size_of::<RusageInfoV4>() == 296);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_pageins) == 48);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_wired_size) == 56);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_phys_footprint) == 72);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_lifetime_max_phys_footprint) == 240);
        assert!(std::mem::size_of::<Siginfo>() == 104);
    };

    pub(crate) fn wifexited(status: c_int) -> bool {
        (status & 0x7f) == 0
    }

    pub(crate) fn wexitstatus(status: c_int) -> c_int {
        (status >> 8) & 0xff
    }

    pub(crate) fn wifsignaled(status: c_int) -> bool {
        let sig = status & 0x7f;
        sig != 0 && sig != 0x7f
    }

    pub(crate) fn wtermsig(status: c_int) -> c_int {
        status & 0x7f
    }

    unsafe extern "C" {
        pub(crate) fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        pub(crate) fn waitid(
            idtype: c_uint,
            id: c_uint,
            infop: *mut Siginfo,
            options: c_int,
        ) -> c_int;
        pub(crate) fn wait4(
            pid: c_int,
            status: *mut c_int,
            options: c_int,
            rusage: *mut Rusage,
        ) -> c_int;
        pub(crate) fn kill(pid: c_int, sig: c_int) -> c_int;
    }
}

#[cfg(target_os = "macos")]
fn query_proc_pid_rusage(pid: u32) -> Option<darwin_ffi::RusageInfoV4> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut info: darwin_ffi::RusageInfoV4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        darwin_ffi::proc_pid_rusage(
            pid as std::ffi::c_int,
            darwin_ffi::RUSAGE_INFO_V4,
            (&mut info as *mut darwin_ffi::RusageInfoV4).cast::<std::ffi::c_void>(),
        )
    };
    (rc == 0).then_some(info)
}

#[cfg(target_os = "macos")]
fn measure_macos_executable_launch(
    bin_path: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    timeout_ms: u64,
) -> Result<LaunchRusageSample> {
    use std::ffi::c_int;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let child = Command::new(bin_path)
        .args(args)
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("spawning executable {}", bin_path.display()))?;
    let pid = child.id();

    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let timed_out = Arc::new(AtomicBool::new(false));
    let watchdog = {
        let done = Arc::clone(&done);
        let timed_out = Arc::clone(&timed_out);
        let timeout = Duration::from_millis(timeout_ms);
        std::thread::spawn(move || {
            let deadline = Instant::now() + timeout;
            let (lock, cvar) = &*done;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*guard {
                let now = Instant::now();
                if now >= deadline {
                    timed_out.store(true, Ordering::SeqCst);
                    unsafe {
                        darwin_ffi::kill(pid as c_int, darwin_ffi::SIGKILL);
                    }
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let (next_guard, wait_res) = cvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
                if !*guard
                    && (wait_res.timed_out() || Instant::now() >= deadline)
                    && Instant::now() >= deadline
                {
                    timed_out.store(true, Ordering::SeqCst);
                    unsafe {
                        darwin_ffi::kill(pid as c_int, darwin_ffi::SIGKILL);
                    }
                    break;
                }
            }
        })
    };

    // Wait until child exits WITHOUT reaping so we can query `proc_pid_rusage` before `wait4`.
    let mut siginfo: darwin_ffi::Siginfo = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            darwin_ffi::waitid(
                darwin_ffi::P_PID,
                pid,
                &mut siginfo,
                darwin_ffi::WEXITED | darwin_ffi::WNOWAIT,
            )
        };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(darwin_ffi::EINTR) {
            continue;
        }
        // Stop watchdog cleanly before attempting final reap.
        {
            let (lock, cvar) = &*done;
            let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
            *finished = true;
            cvar.notify_one();
        }
        let join_res = watchdog.join();
        drop(join_res);
        let mut status: c_int = 0;
        let mut ru: darwin_ffi::Rusage = unsafe { std::mem::zeroed() };
        let _reap_rc = unsafe { darwin_ffi::wait4(pid as c_int, &mut status, 0, &mut ru) };
        drop(child);
        bail!(
            "waitid(WNOWAIT) failed for {} (pid {pid}): {err}",
            bin_path.display()
        );
    }

    let launch_ms = start.elapsed().as_secs_f64() * 1000.0;

    // Join watchdog BEFORE reaping so PID cannot be recycled while watchdog exists.
    {
        let (lock, cvar) = &*done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_one();
    }
    let join_res = watchdog.join();
    drop(join_res);

    let rusage_info = query_proc_pid_rusage(pid);

    let mut status: c_int = 0;
    let mut ru: darwin_ffi::Rusage = unsafe { std::mem::zeroed() };
    loop {
        let reap_pid = unsafe { darwin_ffi::wait4(pid as c_int, &mut status, 0, &mut ru) };
        if reap_pid == pid as c_int {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(darwin_ffi::EINTR) {
            continue;
        }
        drop(child);
        bail!("wait4 failed for {} (pid {pid}): {err}", bin_path.display());
    }
    drop(child);

    if timed_out.load(Ordering::SeqCst) {
        bail!(
            "executable {} exceeded timeout of {} ms",
            bin_path.display(),
            timeout_ms
        );
    }

    if !darwin_ffi::wifexited(status) {
        let sig = if darwin_ffi::wifsignaled(status) {
            darwin_ffi::wtermsig(status)
        } else {
            -1
        };
        bail!(
            "executable {} terminated abnormally (signal {sig}, raw status {status})",
            bin_path.display()
        );
    }
    let exit_code = darwin_ffi::wexitstatus(status);
    if exit_code != 0 {
        bail!(
            "executable {} exited with non-zero status {exit_code}",
            bin_path.display()
        );
    }

    Ok(LaunchRusageSample {
        launch_ms,
        exit_code,
        ru_majflt: u64::try_from(ru.ru_majflt).ok(),
        ru_minflt: u64::try_from(ru.ru_minflt).ok(),
        ru_maxrss_bytes: u64::try_from(ru.ru_maxrss).ok(),
        ri_pageins: rusage_info.map(|r| r.ri_pageins),
        ri_wired_size: rusage_info.map(|r| r.ri_wired_size),
        ri_phys_footprint: rusage_info.map(|r| r.ri_phys_footprint),
        ri_lifetime_max_phys_footprint: rusage_info.map(|r| r.ri_lifetime_max_phys_footprint),
    })
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn read_bundle_id_from_app_dir(app_dir: &Path) -> Result<String> {
    for rel in ["Info.plist", "Contents/Info.plist"] {
        let ip = app_dir.join(rel);
        if ip.is_file() {
            let bytes = fs::read(&ip).with_context(|| format!("reading {}", ip.display()))?;
            if let Ok(Value::Dictionary(dict)) = Value::from_reader(Cursor::new(&bytes))
                && let Some(bid) = dict
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                return Ok(bid.to_string());
            }
        }
    }
    bail!(
        "CFBundleIdentifier not found in Info.plist inside {}",
        app_dir.display()
    )
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_simctl_launch_pid(stdout: &str, bundle_id: &str) -> Option<u32> {
    let prefix = format!("{bundle_id}:");
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix)
            && let Ok(pid) = rest.trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn assert_simulator_is_booted(udid: &str) -> Result<()> {
    let out = xcloom_core::simctl_runner::SimctlCommand::list_devices()
        .output()
        .context("invoking xcrun simctl list devices -j")?;
    if !out.status.success() {
        bail!(
            "xcrun simctl list devices -j failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let json: serde_json::Value = serde_json::from_slice(&out.stdout)
        .context("parsing xcrun simctl list devices -j output")?;
    let Some(devices_obj) = json.get("devices").and_then(|v| v.as_object()) else {
        bail!("xcrun simctl list devices -j returned unexpected JSON shape");
    };

    for list in devices_obj.values() {
        let Some(arr) = list.as_array() else {
            continue;
        };
        for dev in arr {
            if dev.get("udid").and_then(|v| v.as_str()) == Some(udid) {
                let state = dev
                    .get("state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown");
                if state == "Booted" {
                    return Ok(());
                }
                bail!(
                    "simulator {udid} is in state `{state}` (expected `Booted`); boot a leased simulator before running verify_order_file_ab"
                );
            }
        }
    }

    bail!("simulator UDID `{udid}` not found in `xcrun simctl list devices`")
}

#[cfg(target_os = "macos")]
fn measure_ios_simulator_app_launch(
    udid: &str,
    app_path: &Path,
    bundle_id: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    settle_ms: u64,
    timeout_ms: u64,
) -> Result<LaunchRusageSample> {
    use std::time::{Duration, Instant};
    use xcloom_core::simctl_runner::SimctlCommand;

    // Best-effort termination of any previously running instance before reinstalling.
    let pre_term = SimctlCommand::terminate(udid, bundle_id)
        .output()
        .context("invoking xcrun simctl terminate before install")?;
    drop(pre_term);

    let install_out = SimctlCommand::install(udid, app_path)
        .output()
        .with_context(|| format!("installing {} on simulator {udid}", app_path.display()))?;
    if !install_out.status.success() {
        bail!(
            "xcrun simctl install {} on {udid} failed: {}",
            app_path.display(),
            String::from_utf8_lossy(&install_out.stderr).trim()
        );
    }

    let start = Instant::now();
    let mut cmd = SimctlCommand::launch(udid, bundle_id);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(format!("SIMCTL_CHILD_{k}"), v);
    }
    let launch_out = cmd
        .output()
        .with_context(|| format!("launching {bundle_id} on simulator {udid}"))?;
    let launch_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !launch_out.status.success() {
        bail!(
            "xcrun simctl launch {bundle_id} on {udid} failed: {}",
            String::from_utf8_lossy(&launch_out.stderr).trim()
        );
    }

    let stdout_str = String::from_utf8_lossy(&launch_out.stdout);
    let pid = parse_simctl_launch_pid(&stdout_str, bundle_id).ok_or_else(|| {
        anyhow::anyhow!(
            "xcrun simctl launch did not report a PID for {bundle_id}: `{}`",
            stdout_str.trim()
        )
    })?;

    let clamped_settle = settle_ms.min(timeout_ms);
    if clamped_settle > 0 {
        std::thread::sleep(Duration::from_millis(clamped_settle));
    }

    let rusage_info = query_proc_pid_rusage(pid);

    let post_term = SimctlCommand::terminate(udid, bundle_id)
        .output()
        .context("invoking xcrun simctl terminate after sampling")?;
    drop(post_term);

    if rusage_info.is_none() {
        bail!(
            "proc_pid_rusage failed for launched simulator app {bundle_id} (pid {pid}) on {udid}"
        );
    }

    Ok(LaunchRusageSample {
        launch_ms,
        exit_code: 0,
        ru_majflt: None,
        ru_minflt: None,
        ru_maxrss_bytes: None,
        ri_pageins: rusage_info.map(|r| r.ri_pageins),
        ri_wired_size: rusage_info.map(|r| r.ri_wired_size),
        ri_phys_footprint: rusage_info.map(|r| r.ri_phys_footprint),
        ri_lifetime_max_phys_footprint: rusage_info.map(|r| r.ri_lifetime_max_phys_footprint),
    })
}

#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
pub(super) fn classify_order_verify_verdict(
    layout_check: &MachoOrderLayoutCheck,
    rounds_len: usize,
    median_pageins_before: Option<f64>,
    median_pageins_after: Option<f64>,
    median_minflt_before: Option<f64>,
    median_minflt_after: Option<f64>,
    median_launch_ms_before: Option<f64>,
    median_launch_ms_after: Option<f64>,
) -> (OrderVerifyStatus, String) {
    let balanced_abba = rounds_len >= 2 && rounds_len.is_multiple_of(2);
    let layout_improved = layout_check.matched_ordered_symbols > 0
        && layout_check.hot_pages_after < layout_check.hot_pages_before;
    let layout_packing_improved = layout_check.matched_ordered_symbols > 0
        && layout_check.hot_pages_after <= layout_check.hot_pages_before
        && layout_check.hot_span_bytes_after < layout_check.hot_span_bytes_before;
    let measurable_pageins_drop = match (median_pageins_before, median_pageins_after) {
        (Some(before), Some(after)) if before > 0.0 && after < before => {
            let drop = before - after;
            drop >= 2.0 && (drop / before) >= 0.05
        }
        _ => false,
    };

    if balanced_abba && (layout_improved || (layout_packing_improved && measurable_pageins_drop)) {
        let mut parts = vec![format!(
            "Mach-O hot pages packed {} -> {} ({:+} pages, {:.1}% order concordance)",
            layout_check.hot_pages_before,
            layout_check.hot_pages_after,
            signed_delta_i64(
                layout_check.hot_pages_after as u64,
                layout_check.hot_pages_before as u64,
            ),
            layout_check.order_concordance_pct
        )];
        if let (Some(b), Some(a)) = (median_pageins_before, median_pageins_after) {
            parts.push(format!("median pageins {b:.1} -> {a:.1}"));
        }
        if let (Some(b), Some(a)) = (median_minflt_before, median_minflt_after) {
            parts.push(format!("median minflt {b:.1} -> {a:.1}"));
        }
        if let (Some(b), Some(a)) = (median_launch_ms_before, median_launch_ms_after) {
            parts.push(format!("median launch {b:.2} ms -> {a:.2} ms"));
        }
        (
            OrderVerifyStatus::Verified,
            format!(
                "{} across {} balanced alternating rounds",
                parts.join("; "),
                rounds_len
            ),
        )
    } else if !balanced_abba {
        (
            OrderVerifyStatus::NoImprovement,
            format!(
                "unbalanced ABBA schedule ({rounds_len} round(s)); use an even round count >= 2 to verify order-file impact (Mach-O hot pages {} -> {}, median pageins {} -> {})",
                layout_check.hot_pages_before,
                layout_check.hot_pages_after,
                fmt_opt_metric(median_pageins_before, 1),
                fmt_opt_metric(median_pageins_after, 1),
            ),
        )
    } else if layout_check.matched_ordered_symbols == 0 {
        (
            OrderVerifyStatus::NoImprovement,
            format!(
                "0 of {} order symbols matched ordered Mach-O __TEXT,__text; median pageins {} -> {} across {} alternating rounds",
                layout_check.total_order_symbols,
                fmt_opt_metric(median_pageins_before, 1),
                fmt_opt_metric(median_pageins_after, 1),
                rounds_len
            ),
        )
    } else {
        (
            OrderVerifyStatus::NoImprovement,
            format!(
                "no verified hot Mach-O page reduction ({} -> {}, span {} -> {}) or measurable pageins drop ({} -> {}) across {} alternating rounds",
                layout_check.hot_pages_before,
                layout_check.hot_pages_after,
                fmt_bytes(layout_check.hot_span_bytes_before),
                fmt_bytes(layout_check.hot_span_bytes_after),
                fmt_opt_metric(median_pageins_before, 1),
                fmt_opt_metric(median_pageins_after, 1),
                rounds_len
            ),
        )
    }
}

struct VerifiedTarget<'a> {
    kind: String,
    baseline: &'a Path,
    ordered: &'a Path,
}

fn validate_verify_target(target: &AbVerifyTarget) -> Result<VerifiedTarget<'_>> {
    match target {
        AbVerifyTarget::MacosExecutable {
            baseline_binary,
            ordered_binary,
            ..
        } => {
            if !baseline_binary.is_file() {
                bail!(
                    "baseline binary does not exist: {}",
                    baseline_binary.display()
                );
            }
            if !ordered_binary.is_file() {
                bail!(
                    "ordered binary does not exist: {}",
                    ordered_binary.display()
                );
            }
            Ok(VerifiedTarget {
                kind: "macos-executable".to_string(),
                baseline: baseline_binary.as_path(),
                ordered: ordered_binary.as_path(),
            })
        }
        AbVerifyTarget::IosSimulatorApp {
            simulator_udid,
            baseline_app,
            ordered_app,
            ..
        } => {
            if simulator_udid.trim().is_empty() {
                bail!("simulator_udid must be non-empty for iOS Simulator A/B verification");
            }
            if !baseline_app.is_dir() {
                bail!(
                    "baseline .app bundle does not exist: {}",
                    baseline_app.display()
                );
            }
            if !ordered_app.is_dir() {
                bail!(
                    "ordered .app bundle does not exist: {}",
                    ordered_app.display()
                );
            }
            Ok(VerifiedTarget {
                kind: "ios-simulator-app".to_string(),
                baseline: baseline_app.as_path(),
                ordered: ordered_app.as_path(),
            })
        }
    }
}

fn build_unavailable_order_report(
    reason: String,
    target: VerifiedTarget<'_>,
    opts: &OrderVerifyOptions,
    layout_check: MachoOrderLayoutCheck,
    linkmap_analysis: Option<LinkMapOrderAnalysis>,
    package_leaderboard: Vec<PackageLaunchContribution>,
) -> OrderVerifyReport {
    OrderVerifyReport {
        status: OrderVerifyStatus::Unavailable,
        status_reason: reason,
        target_kind: target.kind,
        baseline_path: target.baseline.display().to_string(),
        ordered_path: target.ordered.display().to_string(),
        order_file_path: opts.order_file.display().to_string(),
        linkmap_path: opts.linkmap_path.as_ref().map(|p| p.display().to_string()),
        page_size_bytes: layout_check.page_size_bytes,
        hot_pages_before: layout_check.hot_pages_before,
        hot_pages_after: layout_check.hot_pages_after,
        page_reduction: layout_check.page_reduction,
        hot_symbol_bytes: layout_check.hot_symbol_bytes_after,
        matched_order_symbols: layout_check.matched_ordered_symbols,
        unmatched_order_symbols: layout_check.unmatched_order_symbols,
        layout_check,
        rounds: Vec::new(),
        median_pageins_before: None,
        median_pageins_after: None,
        median_majflt_before: None,
        median_majflt_after: None,
        median_minflt_before: None,
        median_minflt_after: None,
        median_phys_footprint_before: None,
        median_phys_footprint_after: None,
        median_launch_ms_before: None,
        median_launch_ms_after: None,
        linkmap_analysis,
        package_leaderboard,
    }
}

#[cfg(target_os = "macos")]
fn execute_alternating_schedule(
    schedule: &[AbScheduleStep],
    mut run_arm: impl FnMut(AbArm) -> Result<LaunchRusageSample>,
) -> Result<Vec<AbRoundMeasurement>> {
    let mut rounds = Vec::with_capacity(schedule.len());
    for step in schedule {
        let first_sample = run_arm(step.first)?;
        let second_sample = run_arm(step.second)?;
        let (baseline, ordered) = match step.first {
            AbArm::Baseline => (first_sample, second_sample),
            AbArm::Ordered => (second_sample, first_sample),
        };
        rounds.push(AbRoundMeasurement {
            round: step.round,
            order: step.label().to_string(),
            baseline,
            ordered,
        });
    }
    Ok(rounds)
}

#[cfg(target_os = "macos")]
fn measure_ab_rounds(opts: &OrderVerifyOptions) -> Result<Vec<AbRoundMeasurement>> {
    let schedule = build_alternating_schedule(opts.rounds);
    match &opts.target {
        AbVerifyTarget::MacosExecutable {
            baseline_binary,
            ordered_binary,
            args,
            env,
        } => execute_alternating_schedule(&schedule, |arm| {
            let bin = match arm {
                AbArm::Baseline => baseline_binary,
                AbArm::Ordered => ordered_binary,
            };
            measure_macos_executable_launch(bin, args, env, opts.timeout_ms)
        }),
        AbVerifyTarget::IosSimulatorApp {
            simulator_udid,
            baseline_app,
            ordered_app,
            bundle_id,
            args,
            env,
            settle_ms,
        } => {
            assert_simulator_is_booted(simulator_udid)?;
            let resolved_bundle_id = match bundle_id {
                Some(bid) if !bid.trim().is_empty() => bid.trim().to_string(),
                _ => read_bundle_id_from_app_dir(baseline_app)?,
            };
            if let Ok(ord_bid) = read_bundle_id_from_app_dir(ordered_app)
                && ord_bid != resolved_bundle_id
            {
                bail!(
                    "bundle ID mismatch between baseline ({resolved_bundle_id}) and ordered ({ord_bid})"
                );
            }
            execute_alternating_schedule(&schedule, |arm| {
                let app = match arm {
                    AbArm::Baseline => baseline_app,
                    AbArm::Ordered => ordered_app,
                };
                measure_ios_simulator_app_launch(
                    simulator_udid,
                    app,
                    &resolved_bundle_id,
                    args,
                    env,
                    *settle_ms,
                    opts.timeout_ms,
                )
            })
        }
    }
}

/// Run real cold-launch page-fault, launch-time, Mach-O `LC_SYMTAB` layout, and optional LinkMap
/// A/B verification across `N` alternating ABBA rounds.
pub fn verify_order_file_ab(opts: &OrderVerifyOptions) -> Result<OrderVerifyReport> {
    if opts.rounds == 0 {
        bail!("rounds must be at least 1");
    }
    if opts.timeout_ms < 100 {
        bail!("timeout_ms must be at least 100 ms");
    }
    if !opts.order_file.is_file() {
        bail!("order file does not exist: {}", opts.order_file.display());
    }
    let order_text = fs::read_to_string(&opts.order_file)
        .with_context(|| format!("reading order file {}", opts.order_file.display()))?;
    let order_entries = parse_order_file_symbols(&order_text);
    if order_entries.is_empty() {
        bail!(
            "order file {} contains no orderable symbols",
            opts.order_file.display()
        );
    }

    let target = validate_verify_target(&opts.target)?;
    let (layout_check, base_sha256, ord_sha256) = verify_macho_order_layout_with_digests(
        target.baseline,
        target.ordered,
        &order_entries,
        opts.page_size_override,
    )?;

    let linkmap_analysis = match &opts.linkmap_path {
        Some(lm_path) => Some(analyze_linkmap_file_order_contribution(
            lm_path,
            Some(&opts.order_file),
            Some(target.baseline),
        )?),
        None => None,
    };
    let package_leaderboard = linkmap_analysis
        .as_ref()
        .map(|a| a.package_leaderboard.clone())
        .unwrap_or_default();

    let same_canonical_path = fs::canonicalize(target.baseline)
        .ok()
        .zip(fs::canonicalize(target.ordered).ok())
        .is_some_and(|(a, b)| a == b);
    if same_canonical_path || base_sha256 == ord_sha256 {
        let reason = if same_canonical_path {
            "baseline and ordered paths resolve to the same binary; pass a distinct relinked -order_file binary for A/B verification".to_string()
        } else {
            "baseline and ordered Mach-O binaries have identical SHA-256 digests; pass a distinct relinked -order_file binary for A/B verification".to_string()
        };
        return Ok(build_unavailable_order_report(
            reason,
            target,
            opts,
            layout_check,
            linkmap_analysis,
            package_leaderboard,
        ));
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(build_unavailable_order_report(
            "live macOS/iOS Simulator cold-launch page-fault measurement requires a macOS host; static Mach-O layout and LinkMap analysis completed".to_string(),
            target,
            opts,
            layout_check,
            linkmap_analysis,
            package_leaderboard,
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let rounds = measure_ab_rounds(opts)?;
        let median_pageins_before = median_opt_u64(rounds.iter().map(|r| r.baseline.ri_pageins));
        let median_pageins_after = median_opt_u64(rounds.iter().map(|r| r.ordered.ri_pageins));
        let median_majflt_before = median_opt_u64(rounds.iter().map(|r| r.baseline.ru_majflt));
        let median_majflt_after = median_opt_u64(rounds.iter().map(|r| r.ordered.ru_majflt));
        let median_minflt_before = median_opt_u64(rounds.iter().map(|r| r.baseline.ru_minflt));
        let median_minflt_after = median_opt_u64(rounds.iter().map(|r| r.ordered.ru_minflt));
        let median_phys_footprint_before =
            median_opt_u64(rounds.iter().map(|r| r.baseline.effective_phys_footprint()));
        let median_phys_footprint_after =
            median_opt_u64(rounds.iter().map(|r| r.ordered.effective_phys_footprint()));
        let median_launch_ms_before = median_f64(
            &rounds
                .iter()
                .map(|r| r.baseline.launch_ms)
                .collect::<Vec<_>>(),
        );
        let median_launch_ms_after = median_f64(
            &rounds
                .iter()
                .map(|r| r.ordered.launch_ms)
                .collect::<Vec<_>>(),
        );

        let (status, status_reason) = classify_order_verify_verdict(
            &layout_check,
            rounds.len(),
            median_pageins_before,
            median_pageins_after,
            median_minflt_before,
            median_minflt_after,
            median_launch_ms_before,
            median_launch_ms_after,
        );

        Ok(OrderVerifyReport {
            status,
            status_reason,
            target_kind: target.kind,
            baseline_path: target.baseline.display().to_string(),
            ordered_path: target.ordered.display().to_string(),
            order_file_path: opts.order_file.display().to_string(),
            linkmap_path: opts.linkmap_path.as_ref().map(|p| p.display().to_string()),
            page_size_bytes: layout_check.page_size_bytes,
            hot_pages_before: layout_check.hot_pages_before,
            hot_pages_after: layout_check.hot_pages_after,
            page_reduction: layout_check.page_reduction,
            hot_symbol_bytes: layout_check.hot_symbol_bytes_after,
            matched_order_symbols: layout_check.matched_ordered_symbols,
            unmatched_order_symbols: layout_check.unmatched_order_symbols,
            layout_check,
            rounds,
            median_pageins_before,
            median_pageins_after,
            median_majflt_before,
            median_majflt_after,
            median_minflt_before,
            median_minflt_after,
            median_phys_footprint_before,
            median_phys_footprint_after,
            median_launch_ms_before,
            median_launch_ms_after,
            linkmap_analysis,
            package_leaderboard,
        })
    }
}
