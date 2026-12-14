//! Instrumented simulator launch orchestration, FeelProbe init verification, `.ips` crash
//! correlation, and app-exit resolution.

use crate::args::SimLaunchInstrumentedArgs;
use crate::output::{render_error_message, Output, EXIT_FAILURE};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sim::{
    build_simctl_launch_env, cleanup_stale_probe_temp_files, detect_dyld_load_error,
    hydrate_simulator_app_container, parse_simctl_launched_pid, validate_explicit_sim_udid,
    verify_ios_simulator_dylib_file, verify_sim_app_installed, SimInstrumentedLaunchSpec,
};

pub(super) fn run_sim_launch_instrumented(
    a: SimLaunchInstrumentedArgs,
    cli_out: Output,
) -> Result<()> {
    let mut env_pairs = Vec::with_capacity(a.env.len());
    for item in &a.env {
        env_pairs.push(parse_sim_env_kv(item)?);
    }
    let report = match execute_sim_launch_instrumented_detailed(
        &a.udid,
        &a.bundle_id,
        &a.dylib,
        &env_pairs,
        a.hydrate_dir.as_deref(),
        a.timeout_secs,
        a.terminate_existing,
        &a.args,
        None,
    ) {
        Ok(report) => report,
        Err(failure) => {
            if cli_out.is_json()
                && let Some(failure_report) = failure.report
            {
                let message = render_error_message(&failure.err);
                crate::output::emit_json_report(
                    &failure_report,
                    Some((crate::output::error_code(&failure.err), &message)),
                )?;
            }
            return Err(failure.err);
        }
    };
    if cli_out.is_json() {
        crate::emit_json_line(serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "xcloom sim launch-instrumented: {} on {} (pid={}, timed_out={}, exit_code={}, elapsed={}ms)",
            report["bundle_id"].as_str().unwrap_or(""),
            report["udid"].as_str().unwrap_or(""),
            report["launched_pid"]
                .as_u64()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "none".to_string()),
            report["timed_out"].as_bool().unwrap_or(false),
            report["exit_code"]
                .as_i64()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".to_string()),
            report["elapsed_ms"].as_u64().unwrap_or(0),
        );
    }
    Ok(())
}

pub(crate) fn parse_sim_env_kv(raw: &str) -> Result<(String, String)> {
    let Some((k, v)) = raw.split_once('=') else {
        bail!("invalid --env entry '{raw}'; expected KEY=VAL");
    };
    let key = k.trim();
    if key.is_empty() {
        bail!("invalid --env entry '{raw}'; environment variable name must not be empty");
    }
    Ok((key.to_string(), v.to_string()))
}

pub(crate) fn configured_feel_log_path(env_pairs: &[(String, String)]) -> Option<PathBuf> {
    let mut fallback_log: Option<&str> = None;
    let mut fallback_log_path: Option<&str> = None;
    for (k, v) in env_pairs {
        let base = k.strip_prefix("SIMCTL_CHILD_").unwrap_or(k);
        if v.trim().is_empty() {
            continue;
        }
        match base {
            "XCLOOM_FEEL_REPORT_PATH" => return Some(PathBuf::from(v)),
            "XCLOOM_FEEL_LOG" => fallback_log = Some(v),
            "XCLOOM_FEEL_LOG_PATH" => fallback_log_path = Some(v),
            _ => {}
        }
    }
    fallback_log.or(fallback_log_path).map(PathBuf::from)
}

/// Detect whether `XCLOOM_FEEL_DISABLE` (with or without `SIMCTL_CHILD_` prefix) disables the
/// FeelProbe constructor, matching `probe_source.rs` (`1`, `t*`, `T*`).
pub(crate) fn feel_probe_disabled_value(env_pairs: &[(String, String)]) -> Option<String> {
    let mut active: Option<String> = None;
    for (k, v) in env_pairs {
        let base = k.strip_prefix("SIMCTL_CHILD_").unwrap_or(k);
        if base == "XCLOOM_FEEL_DISABLE" {
            let trimmed = v.trim();
            if trimmed.starts_with('1') || trimmed.starts_with('t') || trimmed.starts_with('T') {
                active = Some(trimmed.to_string());
            } else {
                active = None;
            }
        }
    }
    active
}

/// Verify that `log_path` contains a valid JSONL `probe_init` record matching `expected_pid`
/// (when known). Returns `Ok(true)` only when confirmed from the parsed record, never hardcoded.
pub(crate) fn verify_probe_init_record(log_path: &Path, expected_pid: Option<u32>) -> Result<bool> {
    if !log_path.is_file() {
        bail!(
            "injected FeelProbe did not write log file at {}; dylib failed to load or initialize inside simulator app",
            log_path.display()
        );
    }
    let raw = fs::read_to_string(log_path)
        .with_context(|| format!("reading FeelProbe log {}", log_path.display()))?;
    if raw.trim().is_empty() {
        bail!(
            "injected FeelProbe wrote an empty log at {}; dylib initialization unconfirmed",
            log_path.display()
        );
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let is_init =
                val["event"].as_str() == Some("probe_init") || val["kind"].as_str() == Some("init");
            if is_init {
                let verified = if let Some(pid) = expected_pid {
                    let logged_pid = val["pid"].as_u64();
                    if logged_pid != Some(u64::from(pid)) {
                        bail!(
                            "FeelProbe init record at {} reported pid {:?}, expected launched app pid {pid}",
                            log_path.display(),
                            logged_pid
                        );
                    }
                    logged_pid == Some(u64::from(pid))
                } else {
                    true
                };
                if verified {
                    return Ok(verified);
                }
            }
        }
    }
    bail!(
        "FeelProbe log at {} did not contain a valid probe_init record; injected dylib initialization unconfirmed",
        log_path.display()
    );
}

static AUTO_PROBE_LOG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(crate) struct AutoTempProbeLogGuard(Option<PathBuf>);

impl AutoTempProbeLogGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn cleanup_now(path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_file()
        {
            let _rm = fs::remove_file(path);
        }
        cleanup_stale_probe_temp_files(path);
    }
}

impl Drop for AutoTempProbeLogGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            Self::cleanup_now(&path);
        }
    }
}

pub(crate) fn snapshot_diagnostic_ips_files(
    dir: &Path,
) -> std::collections::HashMap<PathBuf, std::time::SystemTime> {
    let mut map = std::collections::HashMap::new();
    for scan_dir in [dir.to_path_buf(), dir.join("Retired")] {
        let Ok(rd) = fs::read_dir(&scan_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("ips") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                map.insert(p, mtime);
            }
        }
    }
    map
}

pub(crate) fn extract_sim_udid_from_text(text: &str) -> Option<String> {
    let needle = "CoreSimulator/Devices/";
    let idx = text.find(needle)?;
    let tail = &text[idx + needle.len()..];
    let seg = tail
        .split(['/', '"', '\\', '\n', '\r', ' ', '\t'])
        .next()
        .unwrap_or("")
        .trim();
    if seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        Some(seg.to_string())
    } else {
        None
    }
}

pub(crate) fn extract_v1_process_pid(text: &str) -> Option<u64> {
    for line in text.lines().take(20) {
        if let Some(rest) = line.strip_prefix("Process:")
            && let (Some(l), Some(r)) = (rest.rfind('['), rest.rfind(']'))
            && r > l + 1
            && let Ok(pid) = rest[l + 1..r].trim().parse::<u64>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

/// Filter `.ips` crash reports strictly to the target simulator `expected_udid` and/or
/// `expected_pid` (plus `expected_bundle_id` when present) so a crash of a same-named app on
/// another simulator or earlier launch never pollutes this launch.
pub(crate) fn ips_report_matches_launch(
    ips_path: &Path,
    expected_udid: &str,
    expected_pid: Option<u32>,
    expected_bundle_id: Option<&str>,
) -> bool {
    let Ok(raw) = fs::read_to_string(ips_path) else {
        return false;
    };

    let mut report_pid: Option<u64> = None;
    let mut report_udid: Option<String> = None;
    let mut report_bundle_id: Option<String> = None;

    if let Some(nl) = raw.find('\n') {
        if let Ok(hdr) = serde_json::from_str::<Value>(&raw[..nl]) {
            report_bundle_id = hdr["bundleID"].as_str().map(String::from);
        }
        if let Ok(body) = serde_json::from_str::<Value>(&raw[nl + 1..]) {
            report_pid = body["pid"].as_u64();
            if let Some(proc_path) = body["procPath"].as_str() {
                report_udid = extract_sim_udid_from_text(proc_path);
            }
            if report_bundle_id.is_none() {
                report_bundle_id = body["bundleInfo"]["CFBundleIdentifier"]
                    .as_str()
                    .map(String::from);
            }
        }
    }

    if report_udid.is_none() {
        report_udid = extract_sim_udid_from_text(&raw);
    }
    if report_pid.is_none() {
        report_pid = extract_v1_process_pid(&raw);
    }

    if let Some(ref found_udid) = report_udid
        && !found_udid.eq_ignore_ascii_case(expected_udid)
    {
        return false;
    }
    if let (Some(exp_pid), Some(found_pid)) = (expected_pid, report_pid)
        && found_pid != u64::from(exp_pid)
    {
        return false;
    }
    if let (Some(exp_bid), Some(found_bid)) = (expected_bundle_id, report_bundle_id.as_deref())
        && !found_bid.eq_ignore_ascii_case(exp_bid)
    {
        return false;
    }

    let udid_matched = report_udid
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case(expected_udid));
    let pid_matched = expected_pid.is_some() && report_pid == expected_pid.map(u64::from);

    udid_matched || pid_matched
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatchedLaunchCrash {
    pub(crate) summary: String,
    pub(crate) exception_signal: Option<String>,
}

/// Parse strictly the `.ips` v2 JSON payload's `body["exception"]["signal"]` field (never
/// scanning `asi` / `Application Specific Information` or formatted summary text).
pub(crate) fn parse_ips_v2_exception_signal(ips_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(ips_path).ok()?;
    let nl = raw.find('\n')?;
    let body: Value = serde_json::from_str(&raw[nl + 1..]).ok()?;
    let sig = body["exception"]["signal"].as_str()?.trim();
    if sig.is_empty() {
        return None;
    }
    xcloom_sim::runtime_launch::unix_signal_from_name(sig)?;
    Some(sig.to_string())
}

pub(crate) fn format_launch_crash_summary(
    diag_dir: &Path,
    app_filter: Option<&str>,
    expected_udid: &str,
    expected_pid: Option<u32>,
    expected_bundle_id: Option<&str>,
    since: std::time::SystemTime,
    pre_existing: &std::collections::HashMap<PathBuf, std::time::SystemTime>,
) -> Option<MatchedLaunchCrash> {
    let crashes = xcloom_sim::telemetry::scan_and_parse_ips_crashes_in_dir(
        diag_dir,
        app_filter,
        None,
        since,
        Some(pre_existing),
    )
    .ok()?;
    let top = crashes.iter().find(|c| {
        ips_report_matches_launch(&c.ips_path, expected_udid, expected_pid, expected_bundle_id)
    })?;
    let mut parts = vec![format!("app={}", top.app_name)];
    if !top.exception_summary.is_empty() {
        parts.push(format!("exception={}", top.exception_summary));
    }
    if let Some(frame) = top.top_frames.first() {
        parts.push(format!("top_frame={frame}"));
    }
    parts.push(format!("report={}", top.ips_path.display()));
    Some(MatchedLaunchCrash {
        summary: parts.join(", "),
        exception_signal: parse_ips_v2_exception_signal(&top.ips_path),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn wait_for_launch_crash_summary(
    diag_dir: &Path,
    app_filter: Option<&str>,
    expected_udid: &str,
    expected_pid: Option<u32>,
    expected_bundle_id: Option<&str>,
    since: std::time::SystemTime,
    pre_existing: &std::collections::HashMap<PathBuf, std::time::SystemTime>,
    max_wait: std::time::Duration,
) -> Option<MatchedLaunchCrash> {
    let poll_once = || {
        format_launch_crash_summary(
            diag_dir,
            app_filter,
            expected_udid,
            expected_pid,
            expected_bundle_id,
            since,
            pre_existing,
        )
    };
    if let Some(matched) = poll_once() {
        return Some(matched);
    }
    if max_wait.is_zero() {
        return None;
    }
    let deadline = std::time::Instant::now() + max_wait;
    let mu = std::sync::Mutex::new(());
    let cv = std::sync::Condvar::new();
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(std::time::Duration::from_millis(100));
        if let Ok(g) = mu.lock() {
            let _ = cv.wait_timeout(g, step);
        }
        if let Some(matched) = poll_once() {
            return Some(matched);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedAppExit {
    /// Always `None`: `xcrun simctl launch --console` does not expose a UIKit app's numeric exit
    /// code, and CoreSimulator reaps exited `UIKitApplication:*` jobs from `launchctl list`
    /// immediately.
    pub(crate) app_exit_code: Option<i32>,
    /// Populated strictly from a UDID+PID-matched `.ips` v2 JSON `exception.signal` field (never
    /// from stdout/stderr, `asi`, summary substring matching, or `simctl`'s own exit signal).
    pub(crate) app_exit_signal: Option<i32>,
    pub(crate) app_exit_signal_name: Option<String>,
    pub(crate) app_exit_reason: Option<String>,
}

pub(crate) fn resolve_app_exit(
    launch: &xcloom_sim::SimLaunchResult,
    matched_crash: Option<&MatchedLaunchCrash>,
    diag_line: Option<&str>,
) -> ResolvedAppExit {
    if !launch.app_died_before_timeout
        && launch.app_alive_at_end == Some(true)
        && matched_crash.is_none()
    {
        return ResolvedAppExit {
            app_exit_code: None,
            app_exit_signal: None,
            app_exit_signal_name: None,
            app_exit_reason: None,
        };
    }

    let ips_sig_name = matched_crash.and_then(|c| c.exception_signal.as_deref());
    let app_exit_signal = ips_sig_name.and_then(xcloom_sim::runtime_launch::unix_signal_from_name);
    let app_exit_signal_name =
        app_exit_signal.map(|sig| xcloom_sim::runtime_launch::unix_signal_name(sig).to_string());

    let app_exit_reason = if let Some(ref sig_name) = app_exit_signal_name {
        Some(format!("crashed(signal={sig_name})"))
    } else if matched_crash.is_some() {
        Some("crashed(signal=unknown)".to_string())
    } else if launch.app_died_before_timeout || launch.app_alive_at_end == Some(false) {
        if diag_line.is_some() {
            Some("crashed(signal=unknown, ips=pending)".to_string())
        } else {
            Some("exited_early_before_timeout (exit_code_unavailable)".to_string())
        }
    } else if !launch.timed_out && diag_line.is_some() {
        Some("crashed(signal=unknown, ips=pending)".to_string())
    } else {
        None
    };

    ResolvedAppExit {
        app_exit_code: None,
        app_exit_signal,
        app_exit_signal_name,
        app_exit_reason,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_instrumented_launch_report(
    ok: bool,
    error_message: Option<&str>,
    launch: &xcloom_sim::SimLaunchResult,
    launched_pid: Option<u32>,
    probe_init_verified: Option<bool>,
    canonical_dylibs: &[PathBuf],
    hydration: Option<&xcloom_sim::HydrationReport>,
    crash_summary: Option<&str>,
    resolved_exit: &ResolvedAppExit,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".to_string(), json!(ok));
    if let Some(msg) = error_message {
        obj.insert(
            "error".to_string(),
            json!({
                "code": "error",
                "message": msg,
                "exit_code": EXIT_FAILURE,
            }),
        );
    }
    obj.insert("udid".to_string(), json!(launch.udid));
    obj.insert("bundle_id".to_string(), json!(launch.bundle_id));
    obj.insert("launched_pid".to_string(), json!(launched_pid));
    obj.insert(
        "probe_init_verified".to_string(),
        json!(probe_init_verified),
    );
    obj.insert("dylibs".to_string(), json!(canonical_dylibs));
    obj.insert(
        "injected_env_keys".to_string(),
        json!(launch.injected_env_keys),
    );
    obj.insert("hydration".to_string(), json!(hydration));
    obj.insert("exit_code".to_string(), json!(launch.exit_code));
    obj.insert("exit_signal".to_string(), json!(launch.exit_signal));
    obj.insert(
        "app_exit_code".to_string(),
        json!(resolved_exit.app_exit_code),
    );
    obj.insert(
        "app_exit_signal".to_string(),
        json!(resolved_exit.app_exit_signal),
    );
    obj.insert(
        "app_exit_signal_name".to_string(),
        json!(resolved_exit.app_exit_signal_name),
    );
    obj.insert(
        "app_exit_reason".to_string(),
        json!(resolved_exit.app_exit_reason),
    );
    obj.insert(
        "app_alive_at_end".to_string(),
        json!(launch.app_alive_at_end),
    );
    obj.insert(
        "app_died_before_timeout".to_string(),
        json!(launch.app_died_before_timeout),
    );
    obj.insert("crash_report".to_string(), json!(crash_summary));
    obj.insert("timed_out".to_string(), json!(launch.timed_out));
    obj.insert("elapsed_ms".to_string(), json!(launch.elapsed_ms));
    obj.insert("stdout".to_string(), json!(launch.stdout));
    obj.insert("stderr".to_string(), json!(launch.stderr));
    Value::Object(obj)
}

pub(crate) fn validate_instrumented_launch_outcome(
    launch: &xcloom_sim::SimLaunchResult,
    bundle_id: &str,
    resolved_udid: &str,
    timeout_secs: u64,
    launched_pid: Option<u32>,
    matched_crash: Option<&MatchedLaunchCrash>,
) -> Result<()> {
    if let Some(dyld_err) = detect_dyld_load_error(&launch.stdout, &launch.stderr) {
        bail!(
            "injected iphonesimulator dylib failed to load in '{bundle_id}' on {resolved_udid}: {dyld_err}"
        );
    }

    let crash_summary = matched_crash.map(|c| c.summary.as_str());
    let crash_tail = crash_summary
        .map(|s| format!(" | crash_report: {s}"))
        .unwrap_or_default();
    let diag_line =
        xcloom_sim::runtime_launch::detect_app_crash_in_output(&launch.stdout, &launch.stderr);
    let resolved_exit = resolve_app_exit(launch, matched_crash, diag_line.as_deref());
    let err_tail = launch.stderr.trim();
    let out_tail = launch.stdout.trim();
    let output_summary = if !err_tail.is_empty() && !out_tail.is_empty() {
        format!("{err_tail} | stdout: {out_tail}")
    } else if !err_tail.is_empty() {
        err_tail.to_string()
    } else {
        out_tail.to_string()
    };
    let simctl_code = launch
        .exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "none".to_string());

    if launch.app_died_before_timeout || launch.app_alive_at_end == Some(false) {
        let app_exit_label = resolved_exit
            .app_exit_reason
            .as_deref()
            .unwrap_or("exited_early_before_timeout (exit_code_unavailable)");
        let reason_detail = diag_line
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(output_summary.as_str());
        bail!(
            "launched simulator app '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} failed during launch wait window (app_exit: {app_exit_label}, simctl_exit_code: {simctl_code}){crash_tail}{}",
            if reason_detail.is_empty() {
                String::new()
            } else {
                format!(": {reason_detail}")
            }
        );
    }

    if !launch.timed_out {
        if let Some(sig) = launch.exit_signal {
            let sig_name = xcloom_sim::runtime_launch::unix_signal_name(sig);
            bail!(
                "instrumented simulator launch wrapper failed for '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} (simctl_exit_signal: {sig} ({sig_name})){crash_tail}{}",
                if output_summary.is_empty() {
                    String::new()
                } else {
                    format!(": {output_summary}")
                }
            );
        }
        if launch.exit_code != Some(0) {
            bail!(
                "instrumented simulator launch failed for '{bundle_id}' on {resolved_udid} (simctl_exit_code: {simctl_code}, simctl_exit_signal: {:?}){crash_tail}: {output_summary}",
                launch.exit_signal,
            );
        }
        if let Some(crash_diag) = diag_line {
            let app_exit_label = resolved_exit
                .app_exit_reason
                .as_deref()
                .unwrap_or("crashed(signal=unknown, ips=pending)");
            bail!(
                "launched simulator app '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} failed during launch wait window (app_exit: {app_exit_label}, simctl_exit_code: {simctl_code}){crash_tail}: {crash_diag}"
            );
        }
        if let Some(summary) = crash_summary {
            let app_exit_label = resolved_exit
                .app_exit_reason
                .as_deref()
                .unwrap_or("crashed(signal=unknown)");
            bail!(
                "launched simulator app '{bundle_id}' (pid={launched_pid:?}) on {resolved_udid} failed during launch wait window (app_exit: {app_exit_label}, simctl_exit_code: {simctl_code}) | crash_report: {summary}"
            );
        }
    } else if launched_pid.is_none() {
        bail!(
            "instrumented simulator launch timed out after {timeout_secs}s before '{bundle_id}' started on {resolved_udid}: {err_tail}"
        );
    }

    Ok(())
}

pub(crate) struct InstrumentedLaunchFailure {
    pub(crate) err: anyhow::Error,
    pub(crate) report: Option<Value>,
}

impl From<anyhow::Error> for InstrumentedLaunchFailure {
    fn from(err: anyhow::Error) -> Self {
        Self { err, report: None }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_sim_launch_instrumented(
    udid_or_name: &str,
    bundle_id: &str,
    dylibs: &[PathBuf],
    env_pairs: &[(String, String)],
    hydrate_dir: Option<&Path>,
    timeout_secs: u64,
    terminate_existing: bool,
    args: &[String],
) -> Result<Value> {
    execute_sim_launch_instrumented_cancellable(
        udid_or_name,
        bundle_id,
        dylibs,
        env_pairs,
        hydrate_dir,
        timeout_secs,
        terminate_existing,
        args,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_sim_launch_instrumented_cancellable(
    udid_or_name: &str,
    bundle_id: &str,
    dylibs: &[PathBuf],
    env_pairs: &[(String, String)],
    hydrate_dir: Option<&Path>,
    timeout_secs: u64,
    terminate_existing: bool,
    args: &[String],
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<Value> {
    execute_sim_launch_instrumented_detailed(
        udid_or_name,
        bundle_id,
        dylibs,
        env_pairs,
        hydrate_dir,
        timeout_secs,
        terminate_existing,
        args,
        cancel,
    )
    .map_err(|failure| failure.err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_sim_launch_instrumented_detailed(
    udid_or_name: &str,
    bundle_id: &str,
    dylibs: &[PathBuf],
    env_pairs: &[(String, String)],
    hydrate_dir: Option<&Path>,
    timeout_secs: u64,
    terminate_existing: bool,
    args: &[String],
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> std::result::Result<Value, InstrumentedLaunchFailure> {
    let explicit_udid = validate_explicit_sim_udid(udid_or_name)?;
    let bundle_id = bundle_id.trim();
    if bundle_id.is_empty() {
        return Err(anyhow::anyhow!("launch-instrumented requires a non-empty --bundle-id").into());
    }
    if timeout_secs == 0 {
        return Err(anyhow::anyhow!("--timeout-secs must be greater than zero").into());
    }
    if dylibs.is_empty() {
        return Err(
            anyhow::anyhow!("launch-instrumented requires at least one --dylib path").into(),
        );
    }

    let mut canonical_dylibs = Vec::with_capacity(dylibs.len());
    for raw_path in dylibs {
        if !raw_path.is_file() {
            return Err(anyhow::anyhow!(
                "instrumented launch dylib does not exist: {}",
                raw_path.display()
            )
            .into());
        }
        let canonical = fs::canonicalize(raw_path)
            .with_context(|| format!("canonicalizing dylib path {}", raw_path.display()))?;
        let is_dylib_ext = canonical
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".dylib"));
        if !is_dylib_ext {
            return Err(anyhow::anyhow!(
                "instrumented launch dylib '{}' must end with .dylib",
                canonical.display()
            )
            .into());
        }
        let _ver = verify_ios_simulator_dylib_file(&canonical)?;
        canonical_dylibs.push(canonical);
    }

    let extra_env = env_pairs.iter().cloned().collect();
    let mut spec = SimInstrumentedLaunchSpec {
        dylib_paths: canonical_dylibs.clone(),
        extra_env,
        ..Default::default()
    };
    let _validated_env = build_simctl_launch_env(&spec)?;

    if let Some(disabled_val) = feel_probe_disabled_value(env_pairs) {
        return Err(anyhow::anyhow!(
            "probe disabled by XCLOOM_FEEL_DISABLE={disabled_val}; cannot verify runtime probe initialization"
        )
        .into());
    }

    let resolved_udid = xcloom_sim::boot::resolve_target_udid(explicit_udid, true)?;
    let app_container = verify_sim_app_installed(&resolved_udid, bundle_id)?;
    let app_name_hint = app_container
        .file_stem()
        .and_then(|s| s.to_str())
        .map(String::from)
        .or_else(|| bundle_id.rsplit('.').next().map(String::from));

    let (_auto_log_guard, effective_feel_log_path, is_auto_temp_log) = if let Some(user_lp) =
        configured_feel_log_path(env_pairs)
    {
        AutoTempProbeLogGuard::cleanup_now(&user_lp);
        (None, user_lp, false)
    } else {
        let data_container =
            xcloom_sim::runtime_launch::resolve_sim_app_data_container(&resolved_udid, bundle_id)?;
        let tmp_dir = data_container.join("tmp");
        fs::create_dir_all(&tmp_dir).with_context(|| {
            format!("creating simulator app tmp directory {}", tmp_dir.display())
        })?;
        let seq = AUTO_PROBE_LOG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let auto_lp = tmp_dir.join(format!(
            ".xcloom-probe-init-{}-{seq}.jsonl",
            std::process::id()
        ));
        AutoTempProbeLogGuard::cleanup_now(&auto_lp);
        let auto_str = auto_lp.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "auto probe log path '{}' is not valid UTF-8",
                auto_lp.display()
            )
        })?;
        spec.extra_env
            .insert("XCLOOM_FEEL_REPORT_PATH".to_string(), auto_str.to_string());
        spec.extra_env
            .insert("XCLOOM_FEEL_LOG".to_string(), auto_str.to_string());
        let _revalidated = build_simctl_launch_env(&spec)?;
        (
            Some(AutoTempProbeLogGuard::new(auto_lp.clone())),
            auto_lp,
            true,
        )
    };

    let hydration = if let Some(seed_dir) = hydrate_dir {
        Some(hydrate_simulator_app_container(
            &resolved_udid,
            bundle_id,
            seed_dir,
        )?)
    } else {
        None
    };

    let diag_dir = xcloom_sim::telemetry::diagnostic_reports_dir();
    let pre_crash_ips = snapshot_diagnostic_ips_files(&diag_dir);
    let launch_started_at = std::time::SystemTime::now();

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cancel_cleanup_path = effective_feel_log_path.clone();
    let launch_res = xcloom_sim::runtime_launch::launch_instrumented_sim_app_with_cancel_cleanup(
        &resolved_udid,
        bundle_id,
        &spec,
        &arg_refs,
        std::time::Duration::from_secs(timeout_secs),
        terminate_existing,
        cancel,
        || {
            if is_auto_temp_log {
                AutoTempProbeLogGuard::cleanup_now(&cancel_cleanup_path);
            } else {
                cleanup_stale_probe_temp_files(&cancel_cleanup_path);
            }
        },
    );

    cleanup_stale_probe_temp_files(&effective_feel_log_path);
    let launch = launch_res?;

    let launched_pid = launch
        .launched_pid
        .or_else(|| parse_simctl_launched_pid(&launch.stdout, bundle_id));

    let should_wait_for_ips = launch.app_died_before_timeout
        || launch.app_alive_at_end == Some(false)
        || (!launch.timed_out && launch.exit_code != Some(0));
    let ips_wait = if should_wait_for_ips {
        std::time::Duration::from_secs(3)
    } else {
        std::time::Duration::ZERO
    };
    let matched_crash = wait_for_launch_crash_summary(
        &diag_dir,
        app_name_hint.as_deref(),
        &resolved_udid,
        launched_pid,
        Some(bundle_id),
        launch_started_at,
        &pre_crash_ips,
        ips_wait,
    );
    let crash_summary = matched_crash.as_ref().map(|c| c.summary.as_str());

    let diag_line =
        xcloom_sim::runtime_launch::detect_app_crash_in_output(&launch.stdout, &launch.stderr);
    let resolved_exit = resolve_app_exit(&launch, matched_crash.as_ref(), diag_line.as_deref());

    let fail_with = |err: anyhow::Error, probe_verified: Option<bool>| {
        let msg = render_error_message(&err);
        let report = build_instrumented_launch_report(
            false,
            Some(&msg),
            &launch,
            launched_pid,
            probe_verified,
            &canonical_dylibs,
            hydration.as_ref(),
            crash_summary,
            &resolved_exit,
        );
        InstrumentedLaunchFailure {
            err,
            report: Some(report),
        }
    };

    if let Err(err) = validate_instrumented_launch_outcome(
        &launch,
        bundle_id,
        &resolved_udid,
        timeout_secs,
        launched_pid,
        matched_crash.as_ref(),
    ) {
        return Err(fail_with(err, None));
    }

    let probe_init_verified = match verify_probe_init_record(&effective_feel_log_path, launched_pid)
    {
        Ok(true) => true,
        Ok(false) => {
            return Err(fail_with(
                anyhow::anyhow!(
                    "FeelProbe runtime load confirmation at {} returned unverified",
                    effective_feel_log_path.display()
                ),
                Some(false),
            ));
        }
        Err(err) => return Err(fail_with(err, Some(false))),
    };

    Ok(build_instrumented_launch_report(
        true,
        None,
        &launch,
        launched_pid,
        Some(probe_init_verified),
        &canonical_dylibs,
        hydration.as_ref(),
        crash_summary,
        &resolved_exit,
    ))
}
