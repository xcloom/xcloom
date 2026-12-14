use crate::boot::resolve_target_udid;
use crate::display::SimDisplayTarget;
use crate::lease::is_pid_alive;
use crate::tree::{format_compact_tree, UiElementNode, UiTreeSnapshot};
use crate::{
    settle_after_action, sim_launch_app_no_settle, sim_open_url, sim_press_button_no_settle,
    sim_press_key_no_settle, wait_for_screen_change,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use xcloom_core::config::home_dir;
use xcloom_sym::{DsymIndex, SymbolicatedCrashReport};

/// Threshold above which post-action UI animation/main-thread convergence is flagged as a UI hitch.
pub const UI_HITCH_THRESHOLD_MS: u128 = 250;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SimActionKind {
    Tap {
        target: String,
    },
    Type {
        #[serde(default)]
        target: Option<String>,
        text: String,
    },
    Swipe {
        direction: String,
        #[serde(default = "default_swipe_dist")]
        distance: f64,
    },
    PressButton {
        button: String,
    },
    PressKey {
        key: String,
    },
    OpenUrl {
        url: String,
    },
    Launch {
        bundle_id: String,
        #[serde(default)]
        args: Vec<String>,
    },
}

fn default_swipe_dist() -> f64 {
    280.0
}

impl SimActionKind {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Tap { .. } => "tap",
            Self::Type { .. } => "type",
            Self::Swipe { .. } => "swipe",
            Self::PressButton { .. } => "button",
            Self::PressKey { .. } => "key",
            Self::OpenUrl { .. } => "open_url",
            Self::Launch { .. } => "launch",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimActOptions {
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default = "default_true")]
    pub return_tree: bool,
    #[serde(default = "default_true")]
    pub collect_telemetry: bool,
    #[serde(default = "default_settle_timeout")]
    pub settle_timeout_ms: u64,
    #[serde(default)]
    pub dsym_path: Option<PathBuf>,
    /// Fail when the screen shows no visible change within this many ms after the action
    /// (`None` = do not check).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_change_ms: Option<u64>,
    /// Tap / type: take the first usable match of a selector that matches several elements
    /// (see [`crate::selector::SelectOptions`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first: bool,
}

fn default_true() -> bool {
    true
}
fn default_settle_timeout() -> u64 {
    1500
}

/// Default window for `--wait-change`: how long a tap may take to show any visible change.
pub const DEFAULT_WAIT_CHANGE_MS: u64 = 3000;

impl Default for SimActOptions {
    fn default() -> Self {
        Self {
            bundle_id: None,
            return_tree: true,
            collect_telemetry: true,
            settle_timeout_ms: 1500,
            dsym_path: None,
            wait_change_ms: None,
            first: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TreeDiffSummary {
    pub pre_element_count: usize,
    pub post_element_count: usize,
    pub added_elements: Vec<String>,
    pub removed_elements: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus_changed_to: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolicatedCrashSummary {
    pub ips_path: PathBuf,
    pub app_name: String,
    pub exception_summary: String,
    pub faulting_thread: Option<usize>,
    pub symbolicated_with_dsym: bool,
    pub top_frames: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_report: Option<SymbolicatedCrashReport>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionTelemetry {
    /// Time until the screen and accessibility tree stopped changing; `None` when the settle
    /// measurement itself failed (see `settle_error`).
    pub settled_ms: Option<u128>,
    /// `Some(true)` above [`UI_HITCH_THRESHOLD_MS`], `Some(false)` below it, `None` when the
    /// settle time could not be measured (unknown, not "no hitch").
    pub ui_hitch_warning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hitch_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_delta_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oslog_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oslog_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_diff: Option<TreeDiffSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbolicated_crash: Option<SymbolicatedCrashSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub udid: String,
    pub action: String,
    pub ok: bool,
    pub detail: String,
    pub elapsed_ms: u128,
    /// Native execution driver that delivered the action (for example
    /// `"simulator_daemon_native_hid"` or `"native_hid_in_process"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    /// With `--wait-change`: ms until the screen first differed from the pre-action frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_changed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<ActionTelemetry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<UiTreeSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compact_tree: Option<String>,
}

fn semantic_key(el: &UiElementNode) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        el.role, el.identifier, el.label, el.value, el.enabled
    )
}

/// Compute a concise semantic diff between pre-action and post-action `@eN` accessibility snapshots.
pub fn diff_ui_trees(
    before: Option<&UiTreeSnapshot>,
    after: Option<&UiTreeSnapshot>,
) -> TreeDiffSummary {
    let pre_els = before.map(|s| s.elements.as_slice()).unwrap_or(&[]);
    let post_els = after.map(|s| s.elements.as_slice()).unwrap_or(&[]);

    let pre_keys: BTreeSet<String> = pre_els.iter().map(semantic_key).collect();
    let post_keys: BTreeSet<String> = post_els.iter().map(semantic_key).collect();

    let added_elements: Vec<String> = post_els
        .iter()
        .filter(|e| !pre_keys.contains(&semantic_key(e)))
        .take(12)
        .map(UiElementNode::concise_tag)
        .collect();

    let removed_elements: Vec<String> = pre_els
        .iter()
        .filter(|e| !post_keys.contains(&semantic_key(e)))
        .take(12)
        .map(UiElementNode::concise_tag)
        .collect();

    let pre_focus = pre_els.iter().find(|e| e.focused).map(semantic_key);
    let post_focus_node = post_els.iter().find(|e| e.focused);
    let focus_changed_to = match (pre_focus, post_focus_node) {
        (Some(pf), Some(cur)) if pf == semantic_key(cur) => None,
        (_, Some(cur)) => Some(cur.concise_tag()),
        _ => None,
    };

    let mut summary = format!(
        "{} -> {} elements (+{} added, -{} removed)",
        pre_els.len(),
        post_els.len(),
        added_elements.len(),
        removed_elements.len()
    );
    if let Some(ref f) = focus_changed_to {
        summary.push_str(&format!("; focus -> {f}"));
    }

    TreeDiffSummary {
        pre_element_count: pre_els.len(),
        post_element_count: post_els.len(),
        added_elements,
        removed_elements,
        focus_changed_to,
        summary,
    }
}

/// Parse `xcrun simctl spawn <udid> launchctl list` output to extract `(pid, bundle_id)` of the
/// running foreground user app (`UIKitApplication:<bundle_id>[...]` or `application.<bundle_id>...`).
pub fn parse_sim_launchctl_foreground_app(
    launchctl_stdout: &str,
    bundle_hint: Option<&str>,
) -> Option<(u32, String)> {
    const SYSTEM_SHELLS: &[&str] = &[
        "com.apple.springboard",
        "com.apple.PineBoard",
        "com.apple.Carousel",
        "com.apple.RealityHUD",
    ];

    let mut candidates: Vec<(u32, String)> = Vec::new();
    for line in launchctl_stdout.lines() {
        let mut cols = line.split_whitespace();
        let Some(pid_s) = cols.next() else { continue };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let _status = cols.next();
        let Some(label) = cols.next() else { continue };

        if let Some(rest) = label.strip_prefix("UIKitApplication:") {
            let bid = rest.split('[').next().unwrap_or(rest).trim().to_string();
            if !bid.is_empty() {
                candidates.push((pid, bid));
            }
        } else if let Some(rest) = label.strip_prefix("application.") {
            // Strip trailing numeric launchd instance tokens `.1234.5678`
            let parts: Vec<&str> = rest.split('.').collect();
            let end = parts
                .iter()
                .rposition(|seg| !seg.chars().all(|c| c.is_ascii_digit()))
                .map(|i| i + 1)
                .unwrap_or(parts.len());
            if end >= 2 {
                candidates.push((pid, parts[..end].join(".")));
            }
        }
    }

    if let Some(hint) = bundle_hint.map(str::trim).filter(|s| !s.is_empty())
        && let Some(hit) = candidates
            .iter()
            .find(|(_, b)| b.eq_ignore_ascii_case(hint) || b.contains(hint))
    {
        return Some(hit.clone());
    }

    candidates
        .iter()
        .find(|(_, b)| !SYSTEM_SHELLS.iter().any(|sys| b.eq_ignore_ascii_case(sys)))
        .cloned()
        .or_else(|| candidates.into_iter().next())
}

pub fn detect_foreground_sim_app(udid: &str, bundle_hint: Option<&str>) -> Option<(u32, String)> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let mut cmd = xcloom_core::simctl_runner::SimctlCommand::spawn(udid, "launchctl");
    cmd.arg("list")
        .timeout(xcloom_core::simctl_runner::DEFAULT_CONTROL_TIMEOUT);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_sim_launchctl_foreground_app(&String::from_utf8_lossy(&out.stdout), bundle_hint)
}

/// Sample resident set size (RSS) in bytes of a host/simulator process via `ps -o rss= -p <pid>`.
pub fn sample_process_rss_bytes(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let out = Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    if kib == 0 {
        None
    } else {
        Some(kib * 1024)
    }
}

/// Log filter for `app`: a bundle id when it contains a dot, else a process name.
fn error_log_filter(app: Option<&str>) -> crate::logs::LogFilterOptions {
    let mut opts = crate::logs::LogFilterOptions::default();
    match app.map(str::trim).filter(|s| !s.is_empty()) {
        Some(bid) if bid.contains('.') => opts.bundle_id = Some(bid.to_string()),
        Some(name) => opts.process_name = Some(name.to_string()),
        None => {}
    }
    opts
}

/// `log show` predicate for the error/fault lines `opts` selects.
fn recent_error_log_predicate(opts: &crate::logs::LogFilterOptions) -> Result<String> {
    const ERRORS: &str =
        "(messageType == error OR messageType == fault OR eventMessage CONTAINS \"Fatal error\")";
    Ok(match crate::logs::build_sim_log_predicate(opts)? {
        Some(target) => format!("{ERRORS} AND {target}"),
        None => ERRORS.to_string(),
    })
}

/// Default timeout enforced on `xcrun simctl spawn <udid> log show` in [`sim_recent_logs`].
pub const DEFAULT_SIM_RECENT_LOGS_TIMEOUT: Duration = Duration::from_secs(15);
const RECENT_LOGS_STDERR_CAP_BYTES: usize = 64 * 1024;

fn read_bounded_stderr<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(cap as u64).read_to_end(&mut buf);
    let mut discard = [0u8; 4096];
    while let Ok(n) = reader.read(&mut discard) {
        if n == 0 {
            break;
        }
    }
    buf
}

fn run_log_show_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    target_desc: &str,
) -> Result<String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning simctl spawn log show on {target_desc}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .context("capturing stdout from simctl spawn log show")?;
    let stderr_pipe = child
        .stderr
        .take()
        .context("capturing stderr from simctl spawn log show")?;

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();

    let out_handle = thread::spawn(move || {
        let res =
            crate::logs::read_newest_lines_bounded(stdout_pipe, crate::logs::MAX_LOG_STDOUT_BYTES);
        let _ = out_tx.send(res);
    });
    let err_handle = thread::spawn(move || {
        let res = read_bounded_stderr(stderr_pipe, RECENT_LOGS_STDERR_CAP_BYTES);
        let _ = err_tx.send(res);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child
            .try_wait()
            .context("polling simctl spawn log show child")?
        {
            break st;
        }
        if Instant::now() >= deadline {
            #[cfg(unix)]
            {
                let pgid = child.id() as libc::pid_t;
                if pgid > 0 {
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            drop(child);
            // Under `simctl spawn`, `log` runs inside `launchd_sim` (outside our child pgid), so
            // its inherited stdout/stderr pipe fd may remain open briefly after `simctl` dies.
            // Detach the reader threads instead of `.join()` so timeout return is strictly bounded.
            drop(out_handle);
            drop(err_handle);
            bail!(
                "simctl spawn log show timed out after {} ms on {target_desc}",
                timeout.as_millis()
            );
        }
        crate::lease::wait_briefly(Duration::from_millis(20));
    };

    let drain_budget = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(250));
    let (stdout_bytes, _) = out_rx.recv_timeout(drain_budget).unwrap_or_default();
    let stderr_bytes = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    drop(out_handle);
    drop(err_handle);

    if !status.success() {
        let stderr_txt = String::from_utf8_lossy(&stderr_bytes);
        let stderr_trimmed = stderr_txt.trim();
        let detail = if stderr_trimmed.is_empty() {
            "no stderr output".to_string()
        } else {
            stderr_trimmed.to_string()
        };
        bail!(
            "simctl spawn log show failed on {target_desc} (exit {:?}): {detail}",
            status.code()
        );
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn parse_recent_log_lines(stdout: &str) -> Vec<String> {
    let mut lines: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("Timestamp")
                && !l.starts_with("Filtering the log data")
                && !l.starts_with("Skipping info")
        })
        .map(|s| {
            if s.chars().count() > 280 {
                let truncated: String = s.chars().take(280).collect();
                format!("{truncated}...")
            } else {
                s.to_string()
            }
        })
        .collect();

    if lines.len() > 50 {
        lines.drain(0..(lines.len() - 50));
    }
    lines
}

/// Query recent OSLog `error` / `fault` / `Fatal error` entries inside a booted simulator.
pub fn sim_recent_logs(
    udid_or_name: &str,
    process: Option<&str>,
    last_secs: u64,
) -> Result<Vec<String>> {
    if !cfg!(target_os = "macos") {
        bail!("querying Simulator OSLog (`xcrun simctl spawn log show`) requires macOS");
    }
    let udid = resolve_target_udid(udid_or_name, true)?;
    let window = format!("{}s", last_secs.clamp(1, 3600));

    // A bundle id is matched by the installed app's `CFBundleExecutable`, the same way
    // `xcloom logs --bundle-id` does: its last segment is often not the process name.
    let mut filter = error_log_filter(process);
    filter.resolve_bundle_executable(&udid);
    let predicate = recent_error_log_predicate(&filter)?;

    let mut simctl = xcloom_core::simctl_runner::SimctlCommand::spawn(&udid, "log");
    simctl.args([
        "show",
        "--style",
        "compact",
        "--last",
        &window,
        "--predicate",
        &predicate,
    ]);
    let mut cmd = simctl.to_command();
    cmd.stdin(Stdio::null());

    let stdout =
        run_log_show_command_with_timeout(&mut cmd, DEFAULT_SIM_RECENT_LOGS_TIMEOUT, &udid)?;
    Ok(parse_recent_log_lines(&stdout))
}

/// Parse an Apple `.ips` crash report WITHOUT requiring a `.dSYM` (demangling any Swift `$s` / C++ `_Z`
/// symbols present in the `.ips` payload in-process via `xcloom_sym::clean_symbol_name`), or symbolicate
/// full DWARF file:line + inlined frames when `dsym_index` is provided!
pub fn parse_or_symbolicate_ips_file(
    ips_path: &Path,
    ips_raw: &str,
    dsym_index: Option<&DsymIndex>,
) -> Result<SymbolicatedCrashSummary> {
    if let Some(idx) = dsym_index
        && let Ok(rep) = idx.symbolicate_ips_crash(ips_raw)
    {
        let triggered = rep
            .threads
            .iter()
            .find(|t| t.triggered)
            .or_else(|| rep.threads.first());
        let top_frames = triggered
            .map(|t| t.frames.iter().take(12).cloned().collect())
            .unwrap_or_default();
        return Ok(SymbolicatedCrashSummary {
            ips_path: ips_path.to_path_buf(),
            app_name: rep.app_name.clone(),
            exception_summary: rep.exception_summary.clone(),
            faulting_thread: rep.faulting_thread,
            symbolicated_with_dsym: !rep.matched_dsyms.is_empty(),
            top_frames,
            full_report: Some(rep),
        });
    }

    let empty_idx = DsymIndex::empty();
    let rep = empty_idx
        .symbolicate_ips_crash(ips_raw)
        .with_context(|| format!("parsing .ips crash report in {}", ips_path.display()))?;
    let triggered = rep
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| rep.threads.first());
    let top_frames = triggered
        .map(|t| t.frames.iter().take(12).cloned().collect())
        .unwrap_or_default();
    Ok(SymbolicatedCrashSummary {
        ips_path: ips_path.to_path_buf(),
        app_name: rep.app_name.clone(),
        exception_summary: rep.exception_summary.clone(),
        faulting_thread: rep.faulting_thread,
        symbolicated_with_dsym: false,
        top_frames,
        full_report: Some(rep),
    })
}

fn collect_ips_files(dir: &Path, out: &mut Vec<(PathBuf, SystemTime)>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("ips") {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((p, mtime));
        }
    }
}

/// Returns `true` when an Apple `.ips` crash payload references the given simulator UDID
/// (e.g. in `procPath` or `usedImages` under `CoreSimulator/Devices/<UDID>/`, handling JSON `\/`
/// escaping).
pub fn ips_matches_udid(ips_raw: &str, udid: &str) -> bool {
    let udid_low = udid.trim().to_ascii_lowercase();
    if udid_low.is_empty() {
        return true;
    }
    let normalized = ips_raw.replace("\\/", "/").to_ascii_lowercase();
    normalized.contains(&format!("coresimulator/devices/{udid_low}"))
        || normalized.contains(&udid_low)
}

/// Scan a directory of Apple `.ips` crash reports (cross-platform: works on macOS `~/Library/Logs/DiagnosticReports`
/// and on Linux crash artifacts), filtering by `since` mtime and optional `app_filter`, and symbolicating
/// in-process via `xcloom_sym::DsymIndex` when `dsym_path` is supplied!
pub fn scan_and_parse_ips_crashes_in_dir(
    dir: &Path,
    app_filter: Option<&str>,
    dsym_path: Option<&Path>,
    since: SystemTime,
    pre_existing: Option<&HashMap<PathBuf, SystemTime>>,
) -> Result<Vec<SymbolicatedCrashSummary>> {
    scan_and_parse_ips_crashes_in_dir_for_udid(
        dir,
        app_filter,
        dsym_path,
        since,
        pre_existing,
        None,
    )
}

/// Like [`scan_and_parse_ips_crashes_in_dir`], additionally filtering `.ips` crash payloads to a
/// specific simulator `udid_filter` when provided.
pub fn scan_and_parse_ips_crashes_in_dir_for_udid(
    dir: &Path,
    app_filter: Option<&str>,
    dsym_path: Option<&Path>,
    since: SystemTime,
    pre_existing: Option<&HashMap<PathBuf, SystemTime>>,
    udid_filter: Option<&str>,
) -> Result<Vec<SymbolicatedCrashSummary>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut candidates = Vec::new();
    collect_ips_files(dir, &mut candidates);
    let retired = dir.join("Retired");
    if retired.is_dir() {
        collect_ips_files(&retired, &mut candidates);
    }

    candidates.retain(|(p, mtime)| {
        if let Some(prev_map) = pre_existing {
            match prev_map.get(p) {
                None => true,
                Some(prev_t) => mtime > prev_t,
            }
        } else {
            // Allow 500ms filesystem timestamp granularity slack
            mtime
                .checked_add(Duration::from_millis(500))
                .unwrap_or(*mtime)
                >= since
        }
    });

    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.1));

    let dsym_idx = match dsym_path {
        Some(dp) => DsymIndex::load(dp).ok(),
        None => None,
    };

    let filter_low = app_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut reports = Vec::new();
    for (path, _) in candidates {
        if fs::metadata(&path).map(|m| m.len()).unwrap_or(u64::MAX) > 32 * 1024 * 1024 {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(uf) = udid_filter.map(str::trim).filter(|s| !s.is_empty())
            && !ips_matches_udid(&raw, uf)
        {
            continue;
        }
        let Ok(summary) = parse_or_symbolicate_ips_file(&path, &raw, dsym_idx.as_ref()) else {
            continue;
        };
        if let Some(ref flt) = filter_low {
            let short_flt = flt.rsplit('.').next().unwrap_or(flt);
            let fname_low = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let app_low = summary.app_name.to_ascii_lowercase();
            if !app_low.contains(flt)
                && !app_low.contains(short_flt)
                && !fname_low.contains(short_flt)
            {
                continue;
            }
        }
        reports.push(summary);
    }
    Ok(reports)
}

/// Crash report directory scanned for simulator `.ips` files: the first of
/// [`xcloom_sym::default_diagnostic_reports_dirs`] (`XCLOOM_DIAGNOSTIC_REPORTS_DIR` or
/// `~/Library/Logs/DiagnosticReports`).
pub fn diagnostic_reports_dir() -> PathBuf {
    xcloom_sym::default_diagnostic_reports_dirs()
        .into_iter()
        .next()
        .unwrap_or_else(|| {
            home_dir()
                .join("Library")
                .join("Logs")
                .join("DiagnosticReports")
        })
}

/// Standalone crash inspector: scans `~/Library/Logs/DiagnosticReports` for `.ips` crashes in the last
/// `since_secs` seconds and symbolicates them in-process via `xcloom_sym::DsymIndex` if `dsym_path` is provided.
pub fn sim_recent_crashes(
    app_filter: Option<&str>,
    dsym_path: Option<&Path>,
    since_secs: u64,
) -> Result<Vec<SymbolicatedCrashSummary>> {
    sim_recent_crashes_for_udid(app_filter, dsym_path, since_secs, None)
}

/// Like [`sim_recent_crashes`], optionally restricting matches to a specific simulator UDID.
pub fn sim_recent_crashes_for_udid(
    app_filter: Option<&str>,
    dsym_path: Option<&Path>,
    since_secs: u64,
    udid_filter: Option<&str>,
) -> Result<Vec<SymbolicatedCrashSummary>> {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(since_secs))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    scan_and_parse_ips_crashes_in_dir_for_udid(
        &diagnostic_reports_dir(),
        app_filter,
        dsym_path,
        cutoff,
        None,
        udid_filter,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SettleVerdict {
    settled_ms: Option<u128>,
    ui_hitch_warning: Option<bool>,
    hitch_reason: Option<String>,
    settle_error: Option<String>,
}

/// Turns the settle measurement into hitch telemetry. A failed measurement stays unknown: it
/// is never reported as a 0 ms settle (which would read as "no hitch").
fn classify_settle(settle: &Result<u128>) -> SettleVerdict {
    match settle {
        Ok(ms) => {
            let warn = *ms > UI_HITCH_THRESHOLD_MS;
            SettleVerdict {
                settled_ms: Some(*ms),
                ui_hitch_warning: Some(warn),
                hitch_reason: warn.then(|| {
                    format!(
                        "UI animation/main-thread settle took {ms} ms (> {UI_HITCH_THRESHOLD_MS} ms hitch budget)"
                    )
                }),
                settle_error: None,
            }
        }
        Err(e) => SettleVerdict {
            settled_ms: None,
            ui_hitch_warning: None,
            hitch_reason: None,
            settle_error: Some(format!("settle time unavailable: {e:#}")),
        },
    }
}

/// Convert `sim_recent_logs` outcome into `(oslog_errors, oslog_error)` for [`ActionTelemetry`]
/// so log-query failures are surfaced explicitly instead of masquerading as zero errors.
fn classify_oslog_query(res: Result<Vec<String>>) -> (Vec<String>, Option<String>) {
    match res {
        Ok(mut lines) => {
            if lines.len() > 10 {
                let start = lines.len() - 10;
                lines = lines.split_off(start);
            }
            (lines, None)
        }
        Err(e) => (Vec::new(), Some(format!("oslog query unavailable: {e:#}"))),
    }
}

/// Returns `true` when `XCLOOM_SIM_NO_DAEMON` explicitly disables resident daemon routing.
pub fn sim_daemon_disabled_by_env() -> bool {
    std::env::var("XCLOOM_SIM_NO_DAEMON")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"))
}

/// Pre-action telemetry snapshot shared between the resident daemon (`DaemonRequest::Act`) and
/// in-process native fallback so both produce identical `ActionTelemetry` fields.
pub(crate) struct TelemetryPreState {
    pub(crate) diag_dir: PathBuf,
    pub(crate) pre_ips_map: HashMap<PathBuf, SystemTime>,
    pub(crate) bundle_hint: Option<String>,
    pub(crate) pre_app: Option<(u32, String)>,
    pub(crate) rss_before: Option<u64>,
    pub(crate) t_action_start: SystemTime,
}

pub(crate) fn capture_telemetry_pre_state(
    udid: &str,
    action: &SimActionKind,
    opts: &SimActOptions,
) -> TelemetryPreState {
    let diag_dir = diagnostic_reports_dir();
    let mut pre_ips_map = HashMap::new();
    if opts.collect_telemetry && diag_dir.exists() {
        let mut list = Vec::new();
        collect_ips_files(&diag_dir, &mut list);
        for (p, mt) in list {
            pre_ips_map.insert(p, mt);
        }
    }

    let mut bundle_hint = opts.bundle_id.clone();
    if let SimActionKind::Launch { bundle_id, .. } = action {
        bundle_hint = Some(bundle_id.clone());
    }

    let pre_app = if opts.collect_telemetry {
        detect_foreground_sim_app(udid, bundle_hint.as_deref())
    } else {
        None
    };
    let rss_before = pre_app
        .as_ref()
        .and_then(|(pid, _)| sample_process_rss_bytes(*pid));

    TelemetryPreState {
        diag_dir,
        pre_ips_map,
        bundle_hint,
        pre_app,
        rss_before,
        t_action_start: SystemTime::now(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_action_outcome(
    udid: String,
    op_name: String,
    driver: Option<String>,
    detail: String,
    total_t0: Instant,
    screen_changed_ms: Option<u64>,
    settle: Result<u128>,
    pre_state: &TelemetryPreState,
    pre_tree: Option<UiTreeSnapshot>,
    post_tree: Option<UiTreeSnapshot>,
    opts: &SimActOptions,
) -> ActionOutcome {
    let telemetry = if opts.collect_telemetry {
        let post_app = detect_foreground_sim_app(&udid, pre_state.bundle_hint.as_deref());
        let active_bundle = post_app
            .as_ref()
            .map(|(_, b)| b.clone())
            .or_else(|| pre_state.pre_app.as_ref().map(|(_, b)| b.clone()))
            .or_else(|| pre_state.bundle_hint.clone());
        let active_pid = post_app.as_ref().map(|(p, _)| *p);
        let rss_after = active_pid.and_then(sample_process_rss_bytes);
        let rss_delta_bytes = match (pre_state.rss_before, rss_after) {
            (Some(b0), Some(b1)) => Some(b1 as i64 - b0 as i64),
            _ => None,
        };

        let app_died = pre_state
            .pre_app
            .as_ref()
            .is_some_and(|(old_pid, _)| !is_pid_alive(*old_pid));

        let mut symbolicated_crash = None;
        let max_crash_polls = if app_died { 6 } else { 1 };
        for poll_i in 0..max_crash_polls {
            if let Ok(mut crashes) = scan_and_parse_ips_crashes_in_dir(
                &pre_state.diag_dir,
                active_bundle.as_deref(),
                opts.dsym_path.as_deref(),
                pre_state.t_action_start,
                Some(&pre_state.pre_ips_map),
            ) && !crashes.is_empty()
            {
                symbolicated_crash = Some(crashes.swap_remove(0));
                break;
            }
            if poll_i + 1 < max_crash_polls {
                thread::sleep(Duration::from_millis(80));
            }
        }

        let (oslog_errors, oslog_error) =
            classify_oslog_query(sim_recent_logs(&udid, active_bundle.as_deref(), 2));

        let SettleVerdict {
            settled_ms,
            ui_hitch_warning,
            hitch_reason,
            settle_error,
        } = classify_settle(&settle);

        let tree_diff = if pre_tree.is_some() || post_tree.is_some() {
            Some(diff_ui_trees(pre_tree.as_ref(), post_tree.as_ref()))
        } else {
            None
        };

        Some(ActionTelemetry {
            settled_ms,
            ui_hitch_warning,
            hitch_reason,
            settle_error,
            app_pid: active_pid,
            app_bundle_id: active_bundle,
            process_rss_bytes: rss_after,
            rss_delta_bytes,
            oslog_errors,
            oslog_error,
            tree_diff,
            symbolicated_crash,
        })
    } else {
        None
    };

    let crashed = telemetry
        .as_ref()
        .is_some_and(|t| t.symbolicated_crash.is_some());

    let (returned_tree, compact_tree) = if opts.return_tree {
        let ct = post_tree.as_ref().map(format_compact_tree);
        (post_tree, ct)
    } else {
        (None, None)
    };

    ActionOutcome {
        udid,
        action: op_name,
        ok: !crashed,
        detail,
        elapsed_ms: total_t0.elapsed().as_millis(),
        driver,
        screen_changed_ms,
        telemetry,
        tree: returned_tree,
        compact_tree,
    }
}

/// Execute a Simulator UI action and collect rich per-action telemetry:
/// - `settled_ms` + `ui_hitch_warning` (`> 250ms`)
/// - Foreground app `process_rss_bytes` & `rss_delta_bytes`
/// - OSLog `error` / `fault` / `Fatal error` lines during the action (capped at 10)
/// - Semantic `@eN` `tree_diff` (added/removed controls & tvOS focus transitions)
/// - Automatic `.ips` crash detection & in-process `xcloom_sym::DsymIndex` symbolication
///
/// Routes natively through the resident [`crate::daemon::SimDaemonClient`] so `--return-tree`,
/// `--telemetry`, and `--wait-change` use warm CoreSimulator HID + accessibility handles with zero
/// `axe` subprocess execution, falling back to in-process native CoreSimulator HID only when the
/// daemon is explicitly disabled (`XCLOOM_SIM_NO_DAEMON=1`) or unavailable before write.
pub fn sim_act_with_telemetry(
    udid_or_name: &str,
    action: SimActionKind,
    opts: &SimActOptions,
) -> Result<ActionOutcome> {
    sim_act_with_telemetry_on_display(udid_or_name, action, opts, None)
}

/// Like [`sim_act_with_telemetry`], targeting an explicit display (such as iPhone Duo `cover` or
/// `inner`).
pub fn sim_act_with_telemetry_on_display(
    udid_or_name: &str,
    action: SimActionKind,
    opts: &SimActOptions,
    display: Option<SimDisplayTarget>,
) -> Result<ActionOutcome> {
    if !sim_daemon_disabled_by_env() {
        // The read timeout follows the daemon's deadline for this request.
        let client = crate::daemon::SimDaemonClient::default();
        let req = crate::daemon::DaemonRequest::Act {
            udid: udid_or_name.to_string(),
            action: action.clone(),
            options: opts.clone(),
            display,
            include_private_views: false,
        };
        match client.call(&req) {
            Ok(resp) => {
                if !resp.ok {
                    return Err(resp.into_error("simulator daemon action failed"));
                }
                return resp.outcome.ok_or_else(|| {
                    anyhow::anyhow!("simulator daemon act response missing outcome payload")
                });
            }
            Err(err) => {
                let pre_write = err
                    .downcast_ref::<crate::daemon::DaemonRpcError>()
                    .is_some_and(|e| e.stage == crate::daemon::DaemonSendStage::PreWrite);
                let daemon_unavailable = pre_write
                    || format!("{err:#}").contains("spawning resident simulator daemon")
                    || format!("{err:#}").contains("did not become ready");
                if !daemon_unavailable {
                    return Err(err);
                }
            }
        }
    }

    sim_act_with_telemetry_in_process(udid_or_name, action, opts, display)
}

pub(crate) fn sim_act_with_telemetry_in_process(
    udid_or_name: &str,
    action: SimActionKind,
    opts: &SimActOptions,
    display: Option<SimDisplayTarget>,
) -> Result<ActionOutcome> {
    let total_t0 = Instant::now();
    let udid = resolve_target_udid(udid_or_name, true)?;
    let op_name = action.op_name().to_string();

    let pre_tree = if opts.collect_telemetry {
        crate::tree::load_tree_cache_for_display(&udid, display)
            .or_else(|_| crate::capture_ui_tree_for_display(&udid, display))
            .ok()
    } else {
        None
    };

    let pre_state = capture_telemetry_pre_state(&udid, &action, opts);

    let change_baseline = match opts.wait_change_ms {
        Some(_) => Some(
            crate::capture_screenshot_png_bytes_for_display(&udid, display)
                .context("capturing the screen before the action for --wait-change")?,
        ),
        None => None,
    };

    let detail = match &action {
        SimActionKind::Tap { target } => {
            let select = crate::selector::SelectOptions { first: opts.first };
            crate::sim_tap_resolved(&udid, target, display, select)?.0
        }
        SimActionKind::Type { target, text } => {
            let select = crate::selector::SelectOptions { first: opts.first };
            crate::sim_type_text_with(&udid, target.as_deref(), text, display, select)?
        }
        SimActionKind::Swipe {
            direction,
            distance,
        } => crate::sim_swipe_no_settle_on_display(&udid, direction, *distance, display)?,
        SimActionKind::PressButton { button } => sim_press_button_no_settle(&udid, button)?,
        SimActionKind::PressKey { key } => sim_press_key_no_settle(&udid, key)?,
        SimActionKind::OpenUrl { url } => sim_open_url(&udid, url)?,
        SimActionKind::Launch { bundle_id, args } => {
            sim_launch_app_no_settle(&udid, bundle_id, args)?
        }
    };

    let screen_changed_ms = match (&change_baseline, opts.wait_change_ms) {
        (Some(before), Some(window_ms)) => {
            match wait_for_screen_change(&udid, display, before, window_ms)? {
                Some(ms) => Some(ms),
                None => bail!(
                    "{op_name} on {udid} produced no visible change within {window_ms} ms ({detail})"
                ),
            }
        }
        _ => None,
    };

    let is_swipe = matches!(action, SimActionKind::Swipe { .. });
    let settle = settle_after_action(&udid, display, is_swipe, opts.settle_timeout_ms)
        .map(|s| u128::from(s.waited_ms));

    let post_tree = if opts.return_tree || opts.collect_telemetry {
        crate::capture_ui_tree_for_display(&udid, display).ok()
    } else {
        None
    };
    if let Some(ref pt) = post_tree {
        let _ = crate::tree::save_tree_cache_for_display(pt, display);
    }

    Ok(finalize_action_outcome(
        udid,
        op_name,
        Some("native_hid_in_process".to_string()),
        detail,
        total_t0,
        screen_changed_ms,
        settle,
        &pre_state,
        pre_tree,
        post_tree,
        opts,
    ))
}

#[cfg(test)]
#[path = "telemetry_tests.rs"]
mod tests;
