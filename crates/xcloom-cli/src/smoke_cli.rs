//! One-command automated smoke test for `xcloom run --smoke`.
//!
//! Builds the iOS Simulator `.app` (or uses `--app`), locates any matching `.dSYM` or Mach-O
//! binary, acquires a slim `Shutdown` iPhone simulator via `xcloom_sim::SimLeaseGuard`
//! (`BootOptions::from_env` with `reject_already_booted = true`), snapshots existing `.ips`
//! reports, installs and launches the app, polls process liveness while capturing the first-frame
//! PNG and OSLog lines, symbolicates any crash inline via `xcloom_sym::DsymIndex`, guarantees
//! clean simulator shutdown (`0` leaks), and returns `Err(...)` (never `std::process::exit`) when
//! `crashed == true`.

use crate::devux::RunArgs;
use crate::output::CliError;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sim::lease::is_pid_alive;
use xcloom_sim::telemetry::diagnostic_reports_dir;
use xcloom_sim::{
    parse_simctl_launched_pid, sim_install_app, sim_recent_logs, SimLeaseGuard, SimLeaseTarget,
    SlimPlanSummary, LAUNCH_SCREENSHOT_SETTLE_MS,
};
use xcloom_sym::DsymIndex;
use xcloom_worker::{resolve_local_build_engine, run_local_pipeline, LocalBuildOptions};

/// Metadata about the leased simulator used for the smoke run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeSimulatorInfo {
    pub udid: String,
    pub boot_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_plan: Option<SlimPlanSummary>,
    /// Where the slim plan the simulator was leased with came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slim_source: Option<xcloom_sim::SlimPlanSource>,
}

/// One demangled/symbolicated crash frame from `xcloom_sym`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeCrashFrame {
    pub index: usize,
    pub image: String,
    pub symbol: String,
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub resolved: bool,
    pub formatted: String,
}

/// Result of inline `xcloom_sym` symbolication on a captured `.ips` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeCrashSymbolication {
    pub app_name: String,
    pub exception_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub faulting_thread: Option<usize>,
    pub matched_dsyms: Vec<String>,
    pub frames: Vec<SmokeCrashFrame>,
}

/// Structured output emitted by `xcloom run --smoke --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeRunReport {
    pub ok: bool,
    pub launched: bool,
    pub crashed: bool,
    /// `false` when every frame after launch was blank, the launch screen, or the Home Screen
    /// (the same check `sim screenshot --install` reports).
    #[serde(default)]
    pub content_drawn: bool,
    #[serde(default)]
    pub exit_status: Option<i32>,
    #[serde(default)]
    pub first_frame_png: Option<PathBuf>,
    pub logs: Vec<String>,
    #[serde(default)]
    pub crash_report_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_type: Option<String>,
    pub symbolicated_frames: Vec<SmokeCrashFrame>,
    pub elapsed_ms: u64,
    pub simulator: SmokeSimulatorInfo,
    pub bundle_id: String,
    pub app_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsym_path: Option<PathBuf>,
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_fallback_reason: Option<String>,
}

/// Parsed process state for a bundle ID from `xcrun simctl spawn <udid> launchctl list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchctlAppStatus {
    Running { pid: u32 },
    Exited { status: i32 },
    NotListed,
}

/// Parse `simctl spawn <udid> launchctl list` output to determine whether `bundle_id` is running
/// or has exited with a status/signal code.
pub fn parse_launchctl_app_status(stdout: &str, bundle_id: &str) -> LaunchctlAppStatus {
    let target_low = bundle_id.trim().to_ascii_lowercase();
    if target_low.is_empty() {
        return LaunchctlAppStatus::NotListed;
    }

    let mut exited_match: Option<i32> = None;
    for line in stdout.lines() {
        let mut cols = line.split_whitespace();
        let Some(pid_col) = cols.next() else {
            continue;
        };
        let Some(status_col) = cols.next() else {
            continue;
        };
        let Some(label) = cols.next() else {
            continue;
        };

        let extracted = if let Some(rest) = label.strip_prefix("UIKitApplication:") {
            rest.split('[').next().unwrap_or(rest).trim()
        } else if let Some(rest) = label.strip_prefix("application.") {
            rest
        } else {
            continue;
        };
        let ext_low = extracted.to_ascii_lowercase();
        let matches_bundle = ext_low == target_low
            || ext_low
                .strip_prefix(&target_low)
                .is_some_and(|tail| tail.starts_with('.'));
        if !matches_bundle {
            continue;
        }

        if let Ok(pid) = pid_col.parse::<u32>()
            && pid > 0
        {
            return LaunchctlAppStatus::Running { pid };
        }
        if pid_col == "-"
            && let Ok(code) = status_col.parse::<i32>()
        {
            exited_match = Some(code);
        }
    }

    match exited_match {
        Some(status) => LaunchctlAppStatus::Exited { status },
        None => LaunchctlAppStatus::NotListed,
    }
}

/// Read `(CFBundleIdentifier, CFBundleExecutable)` from `<app>/Info.plist` (or `Contents/Info.plist`).
pub fn read_app_bundle_identity(app_path: &Path) -> Result<(String, String)> {
    let info_plist = if app_path.join("Info.plist").is_file() {
        app_path.join("Info.plist")
    } else {
        app_path.join("Contents").join("Info.plist")
    };
    let (dict, _) = read_plist_preserving_format(&info_plist)
        .with_context(|| format!("reading app Info.plist at {}", info_plist.display()))?;
    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{} is missing CFBundleIdentifier", info_plist.display()))?
        .to_string();
    let exec_name = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            app_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string()
        });
    Ok((bundle_id, exec_name))
}

/// Locate a sibling `.dSYM` bundle matching `app_path` / `exec_name`, if present on disk.
pub fn discover_matching_dsym(app_path: &Path, exec_name: &str) -> Option<PathBuf> {
    let parent = app_path.parent()?;
    let app_file = app_path.file_name()?.to_string_lossy();
    let direct_candidates = [
        parent.join(format!("{app_file}.dSYM")),
        parent.join(format!("{exec_name}.app.dSYM")),
        parent.join(format!("{exec_name}.dSYM")),
    ];
    for cand in direct_candidates {
        if cand.is_dir() {
            return Some(cand);
        }
    }
    let entries = fs::read_dir(parent).ok()?;
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("dsym"))
        {
            return Some(p);
        }
    }
    None
}

/// Snapshot existing `.ips` files in `dir` (and `dir/Retired`) with their modification times.
pub fn snapshot_ips_files(dir: &Path) -> HashMap<PathBuf, SystemTime> {
    let mut map = HashMap::new();
    for subdir in [dir.to_path_buf(), dir.join("Retired")] {
        let Ok(rd) = fs::read_dir(&subdir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("ips") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                map.insert(p, mtime);
            }
        }
    }
    map
}

fn ips_json_object_matches(val: &serde_json::Value, exec_low: &str, bid_low: &str) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if !bid_low.is_empty() {
        for key in ["bundleID", "bundle_id", "CFBundleIdentifier"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str())
                && s.trim().eq_ignore_ascii_case(bid_low)
            {
                return true;
            }
        }
    }
    if !exec_low.is_empty() {
        for key in ["procName", "app_name"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str())
                && s.trim().eq_ignore_ascii_case(exec_low)
            {
                return true;
            }
        }
    }
    false
}

fn ips_raw_matches_target(raw: &str, exec_low: &str, bid_low: &str) -> bool {
    if let Some((first_line, rest)) = raw.split_once('\n') {
        if let Ok(hdr) = serde_json::from_str::<serde_json::Value>(first_line.trim())
            && ips_json_object_matches(&hdr, exec_low, bid_low)
        {
            return true;
        }
        if let Ok(body) = serde_json::from_str::<serde_json::Value>(rest.trim())
            && ips_json_object_matches(&body, exec_low, bid_low)
        {
            return true;
        }
    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim())
        && ips_json_object_matches(&val, exec_low, bid_low)
    {
        return true;
    }
    false
}

/// Find the newest `.ips` file created or modified since `before` that matches `exec_name` or `bundle_id`.
pub fn find_new_matching_ips(
    dir: &Path,
    before: &HashMap<PathBuf, SystemTime>,
    exec_name: &str,
    bundle_id: &str,
) -> Option<PathBuf> {
    let current = snapshot_ips_files(dir);
    let mut fresh: Vec<(PathBuf, SystemTime)> = current
        .into_iter()
        .filter(|(path, mtime)| match before.get(path) {
            None => true,
            Some(prev) => mtime > prev,
        })
        .collect();
    fresh.sort_by_key(|a| std::cmp::Reverse(a.1));

    let exec_low = exec_name.trim().to_ascii_lowercase();
    let bid_low = bundle_id.trim().to_ascii_lowercase();
    let exec_prefix = (!exec_low.is_empty()).then(|| format!("{exec_low}-"));

    for (path, _) in fresh {
        if fs::metadata(&path).map(|m| m.len()).unwrap_or(u64::MAX) > 32 * 1024 * 1024 {
            continue;
        }
        let fname_low = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(ref prefix) = exec_prefix
            && fname_low.starts_with(prefix)
        {
            return Some(path);
        }
        if let Ok(raw) = fs::read_to_string(&path)
            && ips_raw_matches_target(&raw, &exec_low, &bid_low)
        {
            return Some(path);
        }
    }
    None
}

/// Symbolicate an `.ips` crash report inline via `xcloom_sym::DsymIndex` against a `.dSYM`
/// bundle and/or the Mach-O app binary, returning demangled Swift/ObjC frames (`file:line` + symbol).
pub fn symbolicate_smoke_crash(
    ips_path: &Path,
    dsym_path: Option<&Path>,
    macho_binary: Option<&Path>,
) -> Result<SmokeCrashSymbolication> {
    let raw = fs::read_to_string(ips_path)
        .with_context(|| format!("reading .ips crash report {}", ips_path.display()))?;

    let mut idx = None;
    for candidate in [dsym_path, macho_binary].into_iter().flatten() {
        if candidate.exists()
            && let Ok(loaded) = DsymIndex::load(candidate)
        {
            idx = Some(loaded);
            break;
        }
    }
    let dsym_index = idx.unwrap_or_else(DsymIndex::empty);
    let rep = dsym_index
        .symbolicate_ips_crash(&raw)
        .with_context(|| format!("symboliculating crash report {}", ips_path.display()))?;

    let target_thread = rep
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| {
            rep.faulting_thread
                .and_then(|fi| rep.threads.iter().find(|t| t.index == fi))
        })
        .or_else(|| rep.threads.first());

    let mut frames = Vec::new();
    if let Some(th) = target_thread {
        for (idx_i, rich) in th.rich_frames.iter().take(24).enumerate() {
            let file = rich
                .file
                .clone()
                .or_else(|| rich.frames.first().and_then(|f| f.file.clone()));
            let line = rich
                .line
                .or_else(|| rich.frames.first().and_then(|f| f.line));
            let formatted = th.frames.get(idx_i).cloned().unwrap_or_else(|| {
                let loc = match (&file, line) {
                    (Some(f), Some(l)) => format!(" ({f}:{l})"),
                    _ => String::new(),
                };
                format!(
                    "#{:<2} {:<24} {} + {}{}",
                    idx_i, rich.image_name, rich.symbol, rich.symbol_offset, loc
                )
            });
            frames.push(SmokeCrashFrame {
                index: idx_i,
                image: rich.image_name.clone(),
                symbol: rich.symbol.clone(),
                offset: rich.symbol_offset,
                file,
                line,
                resolved: rich.resolved,
                formatted,
            });
        }
    }

    Ok(SmokeCrashSymbolication {
        app_name: rep.app_name,
        exception_type: rep.exception_summary,
        faulting_thread: rep.faulting_thread,
        matched_dsyms: rep.matched_dsyms,
        frames,
    })
}

fn query_launchctl_app_status(udid: &str, bundle_id: &str) -> LaunchctlAppStatus {
    let Ok(out) = xcloom_core::simctl_runner::SimctlCommand::spawn(udid, "launchctl")
        .arg("list")
        .timeout(xcloom_core::simctl_runner::DEFAULT_CONTROL_TIMEOUT)
        .output()
    else {
        return LaunchctlAppStatus::NotListed;
    };
    if !out.status.success() {
        return LaunchctlAppStatus::NotListed;
    }
    parse_launchctl_app_status(&String::from_utf8_lossy(&out.stdout), bundle_id)
}

fn collect_smoke_app_logs(udid: &str, exec_name: &str, last_secs: u64) -> Vec<String> {
    if let Ok(lines) = sim_recent_logs(udid, Some(exec_name), last_secs)
        && !lines.is_empty()
    {
        return lines;
    }
    let safe_proc: String = exec_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '-' | '.'))
        .collect();
    if safe_proc.is_empty() {
        return Vec::new();
    }
    let predicate = format!("process == \"{safe_proc}\"");
    let window = format!("{}s", last_secs.clamp(2, 120));
    let Ok(out) = xcloom_core::simctl_runner::SimctlCommand::spawn(udid, "log")
        .args([
            "show",
            "--style",
            "compact",
            "--last",
            &window,
            "--predicate",
            &predicate,
        ])
        .timeout(xcloom_core::simctl_runner::DEFAULT_CONTROL_TIMEOUT)
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("Timestamp")
                && !l.starts_with("Filtering the log data")
                && !l.starts_with("Skipping info")
        })
        .take(50)
        .map(String::from)
        .collect()
}

fn default_smoke_screenshot_path(repo_real: &Path, bundle_id: &str) -> PathBuf {
    let safe_bid: String = bundle_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    repo_real
        .join(".xcloom")
        .join("smoke")
        .join(format!("{safe_bid}-first-frame.png"))
}

/// Format a concise human summary of a [`SmokeRunReport`].
pub fn format_smoke_human_summary(rep: &SmokeRunReport) -> String {
    let mut lines = Vec::new();
    let verdict = if rep.crashed {
        "CRASHED"
    } else if !rep.content_drawn {
        "NO CONTENT"
    } else {
        "OK"
    };
    lines.push(format!(
        "xcloom run --smoke [{verdict}]: {} ({}) on {} in {} ms",
        rep.bundle_id, rep.engine, rep.simulator.udid, rep.elapsed_ms
    ));
    if let Some(ref sp) = rep.simulator.slim_plan {
        lines.push(format!("  slim_plan: {}", sp.format_inline()));
    }
    if let Some(code) = rep.exit_status {
        lines.push(format!("  exit_status: {code}"));
    }
    if let Some(ref shot) = rep.first_frame_png {
        lines.push(format!("  first_frame_png: {}", shot.display()));
    }
    if let Some(ref exc) = rep.exception_type {
        lines.push(format!("  exception: {exc}"));
    }
    if let Some(ref ips) = rep.crash_report_path {
        lines.push(format!("  crash_report: {}", ips.display()));
    }
    for frame in rep.symbolicated_frames.iter().take(10) {
        lines.push(format!("    {}", frame.formatted));
    }
    if !rep.logs.is_empty() {
        lines.push(format!("  recent logs ({}):", rep.logs.len()));
        for line in rep.logs.iter().take(8) {
            lines.push(format!("    {line}"));
        }
    }
    lines.join("\n")
}

/// Resolve the [`SimLeaseTarget`] for `xcloom run --smoke`, honoring `--device`, `--device-type`,
/// `--runtime`, `--min-os`, `--stock`, and `.xcloom.json` `sim` defaults.
pub(crate) fn resolve_smoke_sim_lease_target(
    args: &RunArgs,
    vcfg: Option<&xcloom_core::config::XCLoomRepoConfig>,
) -> Result<SimLeaseTarget> {
    let dev_trimmed = args.device.trim();
    let dev_low = dev_trimmed.to_ascii_lowercase();
    let explicit_udid = if dev_low.is_empty() || dev_low == "sim" || dev_low == "simulator" {
        None
    } else if dev_low == "macos" || dev_low == "mac" || dev_low == "physical" || dev_low == "device"
    {
        bail!(
            "xcloom run --smoke targets iOS Simulator (`--device sim` or a Shutdown simulator UDID); got `--device {}`",
            args.device
        );
    } else {
        Some(dev_trimmed.to_string())
    };
    let sim_defaults = crate::devux::run_helpers::merge_sim_repo_defaults(
        explicit_udid.as_deref(),
        args.device_type.as_deref(),
        args.runtime.as_deref(),
        args.min_os.as_deref(),
        args.stock,
        vcfg,
    );
    Ok(SimLeaseTarget {
        udid: explicit_udid,
        device_type: sim_defaults.device_type,
        runtime: sim_defaults.runtime,
        min_os: sim_defaults.min_os,
        stock: sim_defaults.stock,
    })
}

/// Execute `xcloom run --smoke`.
pub async fn run_smoke_cmd(args: &RunArgs) -> Result<()> {
    let t0 = Instant::now();
    if !cfg!(target_os = "macos") {
        bail!("xcloom run --smoke requires macOS with CoreSimulator");
    }

    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        fs::canonicalize(&args.repo).unwrap_or_else(|_| args.repo.clone()),
    );
    let vcfg = xcloom_core::config::XCLoomRepoConfig::load_optional(&repo_real)
        .ok()
        .flatten();
    let (app_path, engine, engine_fallback_reason) = if let Some(ref explicit_app) = args.app {
        if !explicit_app.is_dir() {
            bail!(
                "xcloom run --smoke: --app path does not exist or is not a .app directory: {}",
                explicit_app.display()
            );
        }
        let canon = fs::canonicalize(explicit_app).unwrap_or_else(|_| explicit_app.clone());
        (canon, "prebuilt".to_string(), None)
    } else {
        let chosen_engine = resolve_local_build_engine(args.engine.as_deref())?;
        let container_path =
            crate::devux::run_helpers::discover_repo_container_path(&repo_real, vcfg.as_ref());
        let scheme_hint = (!args.scheme.trim().is_empty())
            .then_some(args.scheme.trim())
            .or_else(|| {
                vcfg.as_ref()
                    .map(|c| c.scheme.trim())
                    .filter(|s| !s.is_empty())
            });
        let confine_root = crate::devux::run_helpers::resolve_cli_confine_root(
            &repo_real,
            container_path.as_deref(),
            vcfg.as_ref(),
            false,
        );
        let effective_configuration = crate::devux::run_helpers::resolve_cli_configuration(
            &args.configuration,
            vcfg.as_ref(),
            container_path.as_deref(),
            scheme_hint,
            "build",
            Some(&confine_root),
        );
        let build_res = run_local_pipeline(LocalBuildOptions {
            repo_dir: repo_real.clone(),
            mode: "build".to_string(),
            scheme: args.scheme.clone(),
            configuration: effective_configuration,
            platform: "ios-simulator".to_string(),
            engine: chosen_engine,
            remote_cas_disabled: crate::build_flow::note_auto_remote_cas_without_login(
                xcloom_worker::resolve_direct_remote_cas(
                    args.remote_cas.as_deref(),
                    args.remote_cas_token.as_deref(),
                    args.remote_cas_read_only,
                    false,
                    &repo_real,
                    None,
                ),
                args.json,
            ),
            remote_cas_url: args.remote_cas.clone(),
            remote_cas_token: args.remote_cas_token.clone(),
            remote_cas_read_only: args.remote_cas_read_only,
            quiet: args.json,
            ..Default::default()
        })
        .await?;
        if build_res["status"].as_str() != Some("succeeded") {
            bail!(
                "xcloom run --smoke: build failed: {}",
                build_res["error"]
                    .as_str()
                    .unwrap_or("unknown build failure")
            );
        }
        let built_app = PathBuf::from(build_res["app_path"].as_str().ok_or_else(|| {
            anyhow::anyhow!("xcloom run --smoke: build succeeded without producing `.app` bundle")
        })?);
        let eng = build_res["engine"].as_str().unwrap_or("auto").to_string();
        let fallback = build_res["engine_fallback_reason"]
            .as_str()
            .map(str::to_string);
        (built_app, eng, fallback)
    };

    let (bundle_id, exec_name) = read_app_bundle_identity(&app_path)?;
    let macho_binary = app_path.join(&exec_name);
    let dsym_path = discover_matching_dsym(&app_path, &exec_name);

    let sim_target = resolve_smoke_sim_lease_target(args, vcfg.as_ref())?;
    // The one slim-plan resolver; an app it cannot analyze leases with the default profile.
    let resolved_slim = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(
        &app_path,
        sim_target.stock,
    ));
    for w in &resolved_slim.warnings {
        eprintln!("xcloom: {w}");
    }
    let slim_source = resolved_slim.source;

    let sim_guard = SimLeaseGuard::acquire_for_target(&sim_target, resolved_slim.plan)
        .context("acquiring Shutdown iOS Simulator for xcloom run --smoke")?;
    let udid = sim_guard.udid().to_string();
    let boot_backend = sim_guard.boot_backend().to_string();
    let slim_plan_summary = sim_guard.slim_plan().cloned();

    let diag_dir = diagnostic_reports_dir();
    let pre_ips = snapshot_ips_files(&diag_dir);

    let screenshot_dest = args
        .screenshot
        .clone()
        .unwrap_or_else(|| default_smoke_screenshot_path(&repo_real, &bundle_id));
    let screenshot_dest = std::path::absolute(&screenshot_dest).unwrap_or(screenshot_dest);

    let observe_secs = args.smoke_timeout_secs.clamp(1, 120);
    let observe_budget = Duration::from_secs(observe_secs);

    let (launched, mut crashed, exit_status, frame, logs, mut crash_report_path) = {
        let mut app_guard = xcloom_sim::SimAppRunGuard::new(udid.clone(), bundle_id.clone());

        sim_install_app(&udid, &app_path)
            .with_context(|| format!("installing {} onto simulator {udid}", app_path.display()))?;

        if let Some(seed_name) = args
            .seed
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let store = xcloom_sim::snapshot::SimSnapshotStore::open_default()?;
            xcloom_sim::snapshot::apply_seed_snapshot(&store, &udid, &bundle_id, seed_name)
                .with_context(|| {
                    format!("applying seed snapshot '{seed_name}' onto simulator {udid}")
                })?;
        }

        let baseline = xcloom_sim::capture_launch_baseline(&udid, None, true, true)?;
        let launch_out = xcloom_core::simctl_runner::SimctlCommand::launch(&udid, &bundle_id)
            .output()
            .with_context(|| format!("launching {bundle_id} on simulator {udid}"))?;
        if !launch_out.status.success() {
            bail!(
                "simctl launch {bundle_id} failed on {udid}: {}",
                String::from_utf8_lossy(&launch_out.stderr).trim()
            );
        }
        let launch_stdout = String::from_utf8_lossy(&launch_out.stdout);
        let launched_pid = parse_simctl_launched_pid(&launch_stdout, &bundle_id);

        let watch_start = Instant::now();
        // The first frame comes from the same post-launch wait as `sim screenshot --install`,
        // running while this loop watches the process.
        let frame_task = {
            let udid = udid.clone();
            tokio::task::spawn_blocking(move || {
                xcloom_sim::wait_for_launched_app(&xcloom_sim::LaunchWait {
                    udid: &udid,
                    display: None,
                    settle_ms: LAUNCH_SCREENSHOT_SETTLE_MS,
                    launch_t0: watch_start,
                    baseline,
                    wait_for: None,
                    min_wait_ms: None,
                })
            })
        };
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        let mut detected_ips: Option<PathBuf> = None;
        let mut observed_exit_status: Option<i32> = None;
        let mut app_crashed = false;

        while watch_start.elapsed() < observe_budget {
            ticker.tick().await;

            if let Some(ips) = find_new_matching_ips(&diag_dir, &pre_ips, &exec_name, &bundle_id) {
                detected_ips = Some(ips);
                app_crashed = true;
                break;
            }

            let pid_dead = launched_pid.is_some_and(|p| !is_pid_alive(p));
            let launchctl_st = query_launchctl_app_status(&udid, &bundle_id);
            match launchctl_st {
                LaunchctlAppStatus::Exited { status } => {
                    observed_exit_status = Some(status);
                    if status != 0 {
                        app_crashed = true;
                    }
                    break;
                }
                LaunchctlAppStatus::NotListed if pid_dead => {
                    app_crashed = true;
                    break;
                }
                _ if pid_dead => {
                    app_crashed = true;
                    break;
                }
                _ => {}
            }
        }

        // If the app died early and ReportCrash hasn't flushed the .ips yet, give it a brief
        // bounded window (up to 3s) to finish writing the crash report.
        if app_crashed && detected_ips.is_none() {
            let ips_wait = Instant::now();
            let mut ips_tick = tokio::time::interval(Duration::from_millis(200));
            while ips_wait.elapsed() < Duration::from_secs(3) {
                ips_tick.tick().await;
                if let Some(ips) =
                    find_new_matching_ips(&diag_dir, &pre_ips, &exec_name, &bundle_id)
                {
                    detected_ips = Some(ips);
                    break;
                }
                if observed_exit_status.is_none()
                    && let LaunchctlAppStatus::Exited { status } =
                        query_launchctl_app_status(&udid, &bundle_id)
                {
                    observed_exit_status = Some(status);
                }
            }
        }

        let frame = frame_task.await.ok().and_then(Result::ok).map(|l| l.shot);

        let recent_logs = collect_smoke_app_logs(&udid, &exec_name, observe_secs.max(10));
        app_guard.finish();
        (
            true,
            app_crashed,
            observed_exit_status,
            frame,
            recent_logs,
            detected_ips,
        )
    };

    // Always shut down the leased simulator cleanly (0 leaks) before returning or failing.
    sim_guard
        .release()
        .context("shutting down leased simulator after xcloom run --smoke")?;

    // One final check for a delayed .ips file that landed during shutdown.
    if crash_report_path.is_none()
        && let Some(ips) = find_new_matching_ips(&diag_dir, &pre_ips, &exec_name, &bundle_id)
    {
        crash_report_path = Some(ips);
        crashed = true;
    }

    let mut exception_type = None;
    let mut symbolicated_frames = Vec::new();
    if let Some(ref ips_p) = crash_report_path {
        let bin_opt = macho_binary.is_file().then_some(macho_binary.as_path());
        if let Ok(sym) = symbolicate_smoke_crash(ips_p, dsym_path.as_deref(), bin_opt) {
            if !sym.exception_type.is_empty() {
                exception_type = Some(sym.exception_type);
            }
            symbolicated_frames = sym.frames;
        }
    }

    // If a non-zero exit_status was detected even without an .ips, ensure crashed is true.
    if exit_status.is_some_and(|c| c != 0) {
        crashed = true;
    }

    let content_drawn = frame.as_ref().is_some_and(|f| f.content_drawn);
    let first_frame_png = frame
        .filter(|f| !f.png.is_empty())
        .and_then(|f| xcloom_sim::write_capture_file(&screenshot_dest, &f.png).ok())
        .map(|_| screenshot_dest.clone());

    let report = SmokeRunReport {
        ok: !crashed && content_drawn,
        launched,
        crashed,
        content_drawn,
        exit_status,
        first_frame_png,
        logs,
        crash_report_path,
        exception_type,
        symbolicated_frames,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        simulator: SmokeSimulatorInfo {
            udid,
            boot_backend,
            slim_plan: slim_plan_summary,
            slim_source: Some(slim_source),
        },
        bundle_id: bundle_id.clone(),
        app_path,
        dsym_path,
        engine,
        engine_fallback_reason,
    };

    let crash = report.crashed.then(|| {
        let detail = report
            .exception_type
            .as_deref()
            .map(str::to_string)
            .or_else(|| report.exit_status.map(|s| format!("exit status {s}")))
            .unwrap_or_else(|| "process terminated unexpectedly".to_string());
        format!("app '{bundle_id}' crashed during smoke test ({detail})")
    });
    if args.json {
        crate::output::emit_json_report(&report, crash.as_deref().map(|m| ("smoke_crash", m)))?;
    } else {
        println!("{}", format_smoke_human_summary(&report));
    }
    if let Some(msg) = crash {
        return Err(CliError::err("smoke_crash", msg));
    }
    if !report.content_drawn {
        return Err(CliError::err(
            "smoke_no_content",
            format!(
                "app '{bundle_id}' drew no content within {LAUNCH_SCREENSHOT_SETTLE_MS} ms of launch; {} shows the launch screen, a blank window or the Home Screen",
                screenshot_dest.display()
            ),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_launchctl_app_status_detects_running_exited_and_missing() {
        let sample = "\
PID\tStatus\tLabel\n\
-\t0\tcom.apple.mobile.installd\n\
42119\t0\tUIKitApplication:dev.xcloom.healthy[abc1][rb-legacy]\n\
-\t-5\tUIKitApplication:dev.xcloom.crashy[def2][rb-legacy]\n\
-\t2\tapplication.dev.xcloom.exited.9912.9913\n";

        assert_eq!(
            parse_launchctl_app_status(sample, "dev.xcloom.healthy"),
            LaunchctlAppStatus::Running { pid: 42119 }
        );
        assert_eq!(
            parse_launchctl_app_status(sample, "dev.xcloom.crashy"),
            LaunchctlAppStatus::Exited { status: -5 }
        );
        assert_eq!(
            parse_launchctl_app_status(sample, "dev.xcloom.exited"),
            LaunchctlAppStatus::Exited { status: 2 }
        );
        assert_eq!(
            parse_launchctl_app_status(sample, "dev.xcloom.other"),
            LaunchctlAppStatus::NotListed
        );
    }

    #[test]
    fn discover_matching_dsym_and_snapshot_ips_diff() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("SmokeApp.app");
        let dsym = td.path().join("SmokeApp.app.dSYM");
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&dsym).unwrap();
        assert_eq!(discover_matching_dsym(&app, "SmokeApp"), Some(dsym));

        let diag = td.path().join("diag");
        fs::create_dir_all(&diag).unwrap();
        let old_ips = diag.join("SmokeApp-2026-01-01.ips");
        fs::write(&old_ips, "{}\n{}").unwrap();
        let before = snapshot_ips_files(&diag);

        assert!(find_new_matching_ips(&diag, &before, "SmokeApp", "dev.xcloom.smoke").is_none());

        let new_ips = diag.join("SmokeApp-2026-11-21.ips");
        fs::write(&new_ips, "{\"app_name\":\"SmokeApp\"}\n{}").unwrap();
        assert_eq!(
            find_new_matching_ips(&diag, &before, "SmokeApp", "dev.xcloom.smoke"),
            Some(new_ips)
        );

        // Unrelated crash whose filename contains a generic bundle-ID suffix ("app") must NOT match!
        let diag2 = td.path().join("diag2");
        fs::create_dir_all(&diag2).unwrap();
        let before2 = snapshot_ips_files(&diag2);
        let unrelated = diag2.join("OtherHelperApp-2026-11-21.ips");
        fs::write(
            &unrelated,
            "{\"app_name\":\"OtherHelperApp\"}\n{\"procName\":\"OtherHelperApp\",\"bundleID\":\"com.other.helper\"}\n",
        )
        .unwrap();
        assert!(
            find_new_matching_ips(&diag2, &before2, "RealTarget", "com.acme.app").is_none(),
            "generic bid_short substring 'app' must never match unrelated crash reports"
        );

        // Matching by parsed JSON bundleID or procName works even with a different filename prefix.
        let by_bid = diag2.join("Crash-0001.ips");
        fs::write(
            &by_bid,
            "{\"bug_type\":\"309\"}\n{\"procName\":\"Helper\",\"bundleID\":\"com.acme.app\"}\n",
        )
        .unwrap();
        assert_eq!(
            find_new_matching_ips(&diag2, &before2, "RealTarget", "com.acme.app"),
            Some(by_bid.clone())
        );
        fs::remove_file(&by_bid).unwrap();

        let by_proc = diag2.join("Crash-0002.ips");
        fs::write(
            &by_proc,
            "{\"bug_type\":\"309\"}\n{\"procName\":\"RealTarget\",\"bundleID\":\"com.other.id\"}\n",
        )
        .unwrap();
        assert_eq!(
            find_new_matching_ips(&diag2, &before2, "RealTarget", "com.acme.app"),
            Some(by_proc)
        );
    }

    #[test]
    fn symbolicate_smoke_crash_demangles_swift_frames_and_extracts_exception() {
        let td = tempfile::tempdir().unwrap();
        let ips_path = td.path().join("CrashApp-2026-11-21.ips");
        let ips_v2 = concat!(
            r#"{"app_name":"CrashApp","timestamp":"2026-11-21 10:00:00 +0000"}"#,
            "\n",
            r#"{
              "procName": "CrashApp",
              "faultingThread": 0,
              "exception": {
                "type": "EXC_BREAKPOINT",
                "signal": "SIGTRAP",
                "subtype": "Swift runtime failure: xcloom_smoke_boom"
              },
              "usedImages": [
                {
                  "base": 4294967296,
                  "size": 65536,
                  "uuid": "11111111-2222-3333-4444-555555555555",
                  "name": "CrashApp"
                }
              ],
              "threads": [
                {
                  "triggered": true,
                  "queue": "com.apple.main-thread",
                  "frames": [
                    {
                      "imageIndex": 0,
                      "imageOffset": 4096,
                      "symbol": "$s8CrashApp14triggerBoomNowyyF",
                      "symbolLocation": 12,
                      "sourceFile": "AppDelegate.swift",
                      "sourceLine": 42
                    }
                  ]
                }
              ]
            }"#
        );
        fs::write(&ips_path, ips_v2).unwrap();

        let sym = symbolicate_smoke_crash(&ips_path, None, None).unwrap();
        assert_eq!(sym.app_name, "CrashApp");
        assert!(sym.exception_type.contains("EXC_BREAKPOINT"));
        assert!(sym.exception_type.contains("SIGTRAP"));
        assert_eq!(sym.faulting_thread, Some(0));
        assert_eq!(sym.frames.len(), 1);
        assert!(
            sym.frames[0].symbol.contains("triggerBoomNow"),
            "expected demangled Swift symbol, got: {:?}",
            sym.frames[0]
        );
        assert_eq!(sym.frames[0].file.as_deref(), Some("AppDelegate.swift"));
        assert_eq!(sym.frames[0].line, Some(42));
    }

    #[test]
    fn format_smoke_human_summary_includes_verdict_and_frames() {
        let rep = SmokeRunReport {
            ok: false,
            launched: true,
            crashed: true,
            content_drawn: true,
            exit_status: Some(-5),
            first_frame_png: Some(PathBuf::from("/tmp/frame.png")),
            logs: vec!["Fatal error: xcloom_smoke_boom".into()],
            crash_report_path: Some(PathBuf::from("/tmp/App.ips")),
            exception_type: Some("EXC_BREAKPOINT — SIGTRAP".into()),
            symbolicated_frames: vec![SmokeCrashFrame {
                index: 0,
                image: "App".into(),
                symbol: "App.triggerBoomNow() -> ()".into(),
                offset: 12,
                file: Some("App.swift".into()),
                line: Some(19),
                resolved: true,
                formatted: "#0  App App.triggerBoomNow() -> () + 12 (App.swift:19)".into(),
            }],
            elapsed_ms: 1420,
            simulator: SmokeSimulatorInfo {
                udid: "550E8400-E29B-41D4-A716-446655440000".into(),
                boot_backend: "xcrun_simctl_boot".into(),
                slim_plan: None,
                slim_source: None,
            },
            bundle_id: "dev.xcloom.app".into(),
            app_path: PathBuf::from("/tmp/App.app"),
            dsym_path: None,
            engine: "direct".into(),
            engine_fallback_reason: None,
        };
        let text = format_smoke_human_summary(&rep);
        assert!(text.contains("CRASHED"));
        let blank = SmokeRunReport {
            crashed: false,
            content_drawn: false,
            ..rep.clone()
        };
        assert!(format_smoke_human_summary(&blank).contains("[NO CONTENT]"));
        assert!(text.contains("EXC_BREAKPOINT"));
        assert!(text.contains("App.swift:19"));

        // External `sim-boot` leaves `slim_plan` as `None` (never emitting unapplied XCLoom counts).
        let sim_boot_info = SmokeSimulatorInfo {
            udid: "550E8400-E29B-41D4-A716-446655440000".into(),
            boot_backend: "sim-boot".into(),
            slim_plan: None,
            slim_source: None,
        };
        let json = serde_json::to_string(&sim_boot_info).unwrap();
        assert!(!json.contains("slim_plan"));
        assert!(!json.contains("slim_source"));
    }

    /// The smoke simulator reports where its slim plan came from; an app the analyzer cannot
    /// read leases with the default profile (reported as `default`) instead of failing the run.
    #[test]
    fn smoke_reports_the_slim_source_and_survives_an_unreadable_app() {
        let td = tempfile::tempdir().unwrap();
        let gone = td.path().join("Gone.app");
        let resolved =
            xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(&gone, false));
        assert_eq!(resolved.source, xcloom_sim::SlimPlanSource::Default);
        assert!(resolved.plan.is_none() && resolved.warnings.len() == 1);
        let info = SmokeSimulatorInfo {
            udid: "550E8400-E29B-41D4-A716-446655440000".into(),
            boot_backend: "sim-boot".into(),
            slim_plan: None,
            slim_source: Some(resolved.source),
        };
        let doc = serde_json::to_value(&info).unwrap();
        assert_eq!(doc["slim_source"]["source"], "default");
        let stock = xcloom_sim::resolve_slim_plan(xcloom_sim::SlimPlanInputs::for_app(&gone, true));
        assert_eq!(stock.source, xcloom_sim::SlimPlanSource::Flags);
        assert!(stock.warnings.is_empty(), "--stock reads nothing");
    }

    #[test]
    fn resolve_smoke_sim_lease_target_honors_cli_and_repo_sim_defaults() {
        use clap::Parser;
        use xcloom_core::config::{SimRepoConfig, XCLoomRepoConfig};

        let cli = crate::Cli::try_parse_from([
            "xcloom",
            "run",
            "--smoke",
            "--device-type",
            "iphone-duo",
            "--runtime",
            "27.3",
            "--min-os",
            "27.0",
            "--stock",
        ])
        .unwrap();
        let crate::Commands::Run(args) = cli.cmd else {
            panic!("expected Run command");
        };
        let target = resolve_smoke_sim_lease_target(&args, None).unwrap();
        assert_eq!(target.udid, None);
        assert_eq!(target.device_type.as_deref(), Some("iphone-duo"));
        assert_eq!(target.runtime.as_deref(), Some("27.3"));
        assert_eq!(target.min_os.as_deref(), Some("27.0"));
        assert!(target.stock);

        // Unset CLI flags inherit `.xcloom.json` `sim` defaults.
        let cli_def = crate::Cli::try_parse_from(["xcloom", "run", "--smoke"]).unwrap();
        let crate::Commands::Run(def_args) = cli_def.cmd else {
            panic!("expected Run command");
        };
        let cfg = XCLoomRepoConfig {
            sim: SimRepoConfig {
                device_type: Some("ipad".into()),
                runtime: Some("27.1".into()),
                min_os: Some("26.0".into()),
                stock: true,
            },
            ..Default::default()
        };
        let merged = resolve_smoke_sim_lease_target(&def_args, Some(&cfg)).unwrap();
        assert_eq!(merged.device_type.as_deref(), Some("ipad"));
        assert_eq!(merged.runtime.as_deref(), Some("27.1"));
        assert_eq!(merged.min_os.as_deref(), Some("26.0"));
        assert!(merged.stock);

        // Non-smoke `--app` is rejected by clap `requires = "smoke"`.
        assert!(crate::Cli::try_parse_from(["xcloom", "run", "--app", "/tmp/Demo.app"]).is_err());
        assert!(
            crate::Cli::try_parse_from(["xcloom", "run", "--screenshot", "/tmp/out.png"]).is_err()
        );
        assert!(
            crate::Cli::try_parse_from(["xcloom", "run", "--smoke-timeout-secs", "15"]).is_err()
        );
    }
}
