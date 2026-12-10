//! Local diagnostics CLI and MCP handlers:
//! - `xcloom crash` / `xcloom_crash` (auto DiagnosticReports discovery + UUID dSYM symbolication + root-cause card)
//! - `xcloom logs` / `xcloom_logs` (filtered unified simulator logs + automatic latest crash one-liner attachment)
//! - `xcloom trace` / `xcloom_trace` (Direct build trace + gzipped SLF0 `.xcactivitylog` waterfall + Chrome Trace JSON)

use crate::mcp_args::{parse_opt_bool, parse_opt_str, parse_opt_string_vec, parse_opt_usize};
use crate::output::{CliError, Output};
use anyhow::{bail, Context, Result};
use clap::Args;
use rand::TryRng;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(target_os = "macos")]
use xcloom_core::config::home_dir;
use xcloom_core::config::repo_id_for_dir;
use xcloom_core::explain::{explain_error_text, render_explain_footer};
use xcloom_core::trace::{
    diff_build_traces, parse_xcactivitylog_file, render_build_trace_diff_human,
    render_build_trace_human_with_limit, render_chrome_trace_json, BuildTraceReport,
};
use xcloom_sim::boot::list_simulators;
use xcloom_sim::udid::validate_explicit_sim_udid;
use xcloom_sim::{
    fetch_sim_logs_snapshot, render_logs_human, validate_since_spec, LogFilterOptions, LogLevel,
    DEFAULT_LOG_MAX_LINES, DEFAULT_LOG_SINCE_SPEC,
};
use xcloom_sym::{
    analyze_crash_file, default_diagnostic_reports_dirs, discover_crash_reports,
    render_crash_report_human, render_crash_summary_one_liner, CrashAnalysisReport,
    CrashDiscoveryOptions, CrashReportHeader, DsymDiscoveryOptions,
};
use xcloom_worker::{load_latest_build_trace, BuildTraceSource};

// ============================================================================
// 1. `xcloom crash` & MCP `xcloom_crash`
// ============================================================================

/// CLI arguments for `xcloom crash`.
#[derive(Args, Debug, Clone)]
pub struct CrashArgs {
    /// Target: `latest` (default), `list`, or path to an `.ips`/`.crash` report file
    #[arg(value_name = "LATEST|LIST|PATH")]
    pub target: Option<String>,
    /// Filter discovered crash reports by app name (case-insensitive)
    #[arg(long, value_name = "NAME")]
    pub app: Option<String>,
    /// Filter discovered crash reports by bundle identifier (case-insensitive)
    #[arg(long = "bundle-id", value_name = "ID")]
    pub bundle_id: Option<String>,
    /// Explicit `.dSYM`, `.xcarchive`, `dSYMs/` directory, or DWARF binary (repeatable, searched first)
    #[arg(long = "dsym", value_name = "PATH")]
    pub dsym: Vec<PathBuf>,
    /// Additional root directory to scan for UUID-matched dSYMs (repeatable)
    #[arg(long = "search-root", value_name = "DIR")]
    pub search_root: Vec<PathBuf>,
    /// Expand all Apple system framework frames instead of collapsing contiguous runs
    #[arg(long)]
    pub full: bool,
    /// Maximum number of crash reports shown in `list` mode
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub limit: usize,
    /// Let `latest` without `--app`/`--bundle-id` pick crashes of Apple system processes and
    /// command-line tools too (by default it picks the newest app crash)
    #[arg(long = "include-system")]
    pub include_system: bool,
    /// Print the crash report or list as JSON
    #[arg(long)]
    pub json: bool,
}

/// Discovery options for `latest`: without an app or bundle-ID filter, only app crashes count
/// unless `include_system` is set, so a daemon that crashed a second later never hides the
/// app crash the user is looking for.
fn latest_crash_discovery(
    search_dirs: Vec<PathBuf>,
    app: Option<String>,
    bundle_id: Option<String>,
    include_system: bool,
) -> CrashDiscoveryOptions {
    let apps_only = !include_system && app.is_none() && bundle_id.is_none();
    CrashDiscoveryOptions {
        search_dirs,
        app_filter: app,
        bundle_id_filter: bundle_id,
        limit: Some(1),
        apps_only,
        ..Default::default()
    }
}

fn no_latest_crash_message(searched: &[PathBuf], opts: &CrashDiscoveryOptions) -> String {
    let dirs = if searched.is_empty() {
        "none configured".to_string()
    } else {
        searched
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let hint = if opts.apps_only {
        "no app crash found (system processes are skipped; pass `--include-system` or see `xcloom crash list`)"
    } else {
        "no matching crash reports found"
    };
    format!(
        "{hint} in [{dirs}]; pass an explicit .ips/.crash path (`xcloom crash /path/to/App.ips`) or adjust `--app`/`--bundle-id`"
    )
}

fn build_crash_explain_hint(report: &CrashAnalysisReport) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    if let Some(ref msg) = report.root_cause.diagnostic_message {
        parts.push(msg.as_str());
    }
    if let Some(ref term) = report.termination_reason {
        parts.push(term.as_str());
    }
    if let Some(ref et) = report.exception_type {
        parts.push(et.as_str());
    }
    if let Some(ref sub) = report.exception_subtype {
        parts.push(sub.as_str());
    }
    parts.push(report.root_cause.summary.as_str());
    let corpus = parts.join("\n");
    let explained = explain_error_text(&corpus, None);
    render_explain_footer(&explained)
}

fn render_crash_list_human(headers: &[CrashReportHeader], dirs: &[PathBuf]) -> String {
    if headers.is_empty() {
        let searched = if dirs.is_empty() {
            "(no default crash report directories on this platform)".to_string()
        } else {
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        return format!("No crash reports found in {searched}.\n");
    }

    let app_w = headers
        .iter()
        .map(|h| h.app_name.len())
        .max()
        .unwrap_or(6)
        .clamp(6, 26);
    let exc_labels: Vec<String> = headers
        .iter()
        .map(|h| match (&h.exception_type, &h.exception_signal) {
            (Some(et), Some(sig)) => {
                if et.contains(sig.as_str()) {
                    et.clone()
                } else {
                    format!("{et}/{sig}")
                }
            }
            (Some(et), None) => et.clone(),
            (None, Some(sig)) => sig.clone(),
            (None, None) => "-".to_string(),
        })
        .collect();
    let exc_w = exc_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(9)
        .clamp(9, 32);

    let mut out = String::new();
    out.push_str(&format!(
        "Crash reports ({} shown, newest first by the time in each report, in local time):\n",
        headers.len()
    ));
    out.push_str(&format!(
        "  {:>2} | {:<27} | {:<app_w$} | {:<exc_w$} | file\n",
        "#", "crash time", "app", "exception"
    ));
    out.push_str(&format!(
        "  {:-<2}-+-{:-<27}-+-{:-<app_w$}-+-{:-<exc_w$}-+-{:-<28}\n",
        "", "", "", "", ""
    ));
    let mut any_mtime = false;
    for (idx, (hdr, exc)) in headers.iter().zip(exc_labels.iter()).enumerate() {
        let from_mtime = hdr.sort_time().1 == xcloom_sym::CRASH_TIME_FILE_MTIME;
        any_mtime |= from_mtime;
        let ts_short = format!(
            "{}{}",
            hdr.sort_time_local(),
            if from_mtime { " *" } else { "" }
        );
        let file_label = hdr
            .file_path
            .file_name()
            .and_then(|s| s.to_str())
            .map(String::from)
            .unwrap_or_else(|| hdr.file_path.display().to_string());
        out.push_str(&format!(
            "  {:>2} | {:<27} | {:<app_w$} | {:<exc_w$} | {}\n",
            idx + 1,
            ts_short,
            hdr.app_name,
            exc,
            file_label
        ));
    }
    if any_mtime {
        out.push_str(
            "  * the report has no timestamp; the file's modification time is used instead\n",
        );
    }
    out.push_str("\nInspect a specific report with: xcloom crash <path>\n");
    out
}

/// `crash list` JSON for the CLI and MCP: each report carries the time it was ordered by
/// (`sort_unix`, `sort_time`) and its source (`sort_time_source`: `report_timestamp` or `file_mtime`).
pub(crate) fn crash_list_doc(headers: &[CrashReportHeader], search_dirs: &[PathBuf]) -> Value {
    let reports: Vec<Value> = headers
        .iter()
        .map(|h| {
            let mut v = serde_json::to_value(h).unwrap_or(Value::Null);
            let (unix, source) = h.sort_time();
            if let Some(obj) = v.as_object_mut() {
                obj.insert("sort_unix".into(), json!(unix));
                obj.insert("sort_time".into(), json!(h.sort_time_local()));
                obj.insert("sort_time_source".into(), json!(source));
            }
            v
        })
        .collect();
    json!({
        "ok": true,
        "mode": "list",
        "count": headers.len(),
        "order": "newest first by sort_unix",
        "searched_dirs": search_dirs,
        "reports": reports,
    })
}

fn build_dsym_options(dsym: Vec<PathBuf>, search_root: Vec<PathBuf>) -> DsymDiscoveryOptions {
    let use_default_roots = search_root.is_empty();
    DsymDiscoveryOptions {
        extra_dsym_paths: dsym,
        search_roots: search_root,
        use_default_roots,
        ..DsymDiscoveryOptions::default()
    }
}

fn render_crash_analysis_card(
    report: &CrashAnalysisReport,
    full_stack: bool,
    explain_hint: Option<&str>,
) -> String {
    let mut out = render_crash_report_human(report, full_stack);
    if !report.missing_app_dsyms.is_empty() {
        out.push_str(
            "Tip: pass --dsym <App.dSYM|App.xcarchive> or --search-root <dir> to symbolicate missing app frames.\n",
        );
    }
    if let Some(hint) = explain_hint {
        out.push_str(hint);
        out.push('\n');
    }
    out
}

/// CLI entrypoint for `xcloom crash`.
pub(crate) fn run_crash_cmd(args: CrashArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let target = args.target.as_deref().map(str::trim).unwrap_or("latest");
    let limit = args.limit.max(1);

    if target.eq_ignore_ascii_case("list") {
        let search_dirs = default_diagnostic_reports_dirs();
        let headers = discover_crash_reports(&CrashDiscoveryOptions {
            search_dirs: search_dirs.clone(),
            app_filter: args.app.clone(),
            bundle_id_filter: args.bundle_id.clone(),
            limit: Some(limit),
            ..Default::default()
        })?;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&crash_list_doc(
                &headers,
                &search_dirs,
            ))?);
        } else {
            print!("{}", render_crash_list_human(&headers, &search_dirs));
        }
        return Ok(());
    }

    let crash_path = if target.is_empty() || target.eq_ignore_ascii_case("latest") {
        let search_dirs = default_diagnostic_reports_dirs();
        let opts = latest_crash_discovery(
            search_dirs.clone(),
            args.app.clone(),
            args.bundle_id.clone(),
            args.include_system,
        );
        let headers = discover_crash_reports(&opts)?;
        let Some(latest) = headers.into_iter().next() else {
            return Err(CliError::err(
                "crash_not_found",
                no_latest_crash_message(&search_dirs, &opts),
            ));
        };
        latest.file_path
    } else {
        let p = PathBuf::from(target);
        if !p.exists() {
            return Err(CliError::err(
                "crash_not_found",
                format!(
                    "crash report file does not exist: {} (pass `latest`, `list`, or a valid .ips/.crash path)",
                    p.display()
                ),
            ));
        }
        p
    };

    let dsym_opts = build_dsym_options(args.dsym, args.search_root);
    let report = analyze_crash_file(&crash_path, Some(&dsym_opts))?;
    let explain_hint = build_crash_explain_hint(&report);
    let one_liner = render_crash_summary_one_liner(&report);

    if as_json {
        let mut doc = serde_json::to_value(&report)?;
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("ok".to_string(), json!(true));
            obj.insert("one_liner".to_string(), json!(one_liner));
            if let Some(ref hint) = explain_hint {
                obj.insert("explain_hint".to_string(), json!(hint));
            }
        }
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
    } else {
        print!(
            "{}",
            render_crash_analysis_card(&report, args.full, explain_hint.as_deref())
        );
    }
    Ok(())
}

/// MCP entrypoint for `xcloom_crash`.
pub(crate) fn run_mcp_crash(args_obj: &Value) -> Result<String> {
    let target_opt = parse_opt_str(args_obj, "xcloom_crash", "target")?;
    let mut path_opt = parse_opt_str(args_obj, "xcloom_crash", "path")?;
    let action = if let Some(ref t) = target_opt {
        if t.eq_ignore_ascii_case("list") {
            "list".to_string()
        } else if t.eq_ignore_ascii_case("latest") {
            "latest".to_string()
        } else {
            if path_opt.is_none() {
                path_opt = Some(t.clone());
            }
            "analyze".to_string()
        }
    } else {
        parse_opt_str(args_obj, "xcloom_crash", "action")?
            .or(parse_opt_str(args_obj, "xcloom_crash", "mode")?)
            .unwrap_or_else(|| {
                if path_opt.is_some() {
                    "analyze".to_string()
                } else {
                    "latest".to_string()
                }
            })
    };
    let app = parse_opt_str(args_obj, "xcloom_crash", "app")?;
    let bundle_id = parse_opt_str(args_obj, "xcloom_crash", "bundle_id")?;
    let reports_dir = parse_opt_str(args_obj, "xcloom_crash", "reports_dir")?;
    let mut dsym_raw = parse_opt_string_vec(args_obj, "xcloom_crash", "dsyms")?;
    dsym_raw.extend(parse_opt_string_vec(args_obj, "xcloom_crash", "dsym")?);
    let dsym_paths: Vec<PathBuf> = dsym_raw.into_iter().map(PathBuf::from).collect();
    let search_roots: Vec<PathBuf> =
        parse_opt_string_vec(args_obj, "xcloom_crash", "search_roots")?
            .into_iter()
            .map(PathBuf::from)
            .collect();
    let full = parse_opt_bool(args_obj, "xcloom_crash", "full")?.unwrap_or(false);
    let include_system =
        parse_opt_bool(args_obj, "xcloom_crash", "include_system")?.unwrap_or(false);
    let limit = parse_opt_usize(args_obj, "xcloom_crash", "limit")?
        .unwrap_or(10)
        .max(1);

    let search_dirs = match reports_dir {
        Some(dir) => vec![PathBuf::from(dir)],
        None => default_diagnostic_reports_dirs(),
    };

    match action.as_str() {
        "list" => {
            let headers = discover_crash_reports(&CrashDiscoveryOptions {
                search_dirs: search_dirs.clone(),
                app_filter: app,
                bundle_id_filter: bundle_id,
                limit: Some(limit),
                ..Default::default()
            })?;
            Ok(serde_json::to_string_pretty(&crash_list_doc(
                &headers,
                &search_dirs,
            ))?)
        }
        "latest" | "analyze" => {
            let target_path = if let Some(p) = path_opt {
                PathBuf::from(p)
            } else if action == "analyze" {
                bail!("xcloom_crash(analyze) requires `path` (or use `action: \"latest\"`)");
            } else {
                let opts =
                    latest_crash_discovery(search_dirs.clone(), app, bundle_id, include_system);
                discover_crash_reports(&opts)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!(no_latest_crash_message(&search_dirs, &opts)))?
                    .file_path
            };

            let dsym_opts = build_dsym_options(dsym_paths, search_roots);
            let report = analyze_crash_file(&target_path, Some(&dsym_opts))?;
            let explain_hint = build_crash_explain_hint(&report);
            let one_liner = render_crash_summary_one_liner(&report);
            let rendered = render_crash_analysis_card(&report, full, explain_hint.as_deref());

            let mut doc = serde_json::to_value(&report)?;
            if let Some(obj) = doc.as_object_mut() {
                obj.insert("ok".to_string(), json!(true));
                obj.insert("one_liner".to_string(), json!(one_liner));
                obj.insert("rendered".to_string(), json!(rendered));
                if let Some(ref hint) = explain_hint {
                    obj.insert("explain_hint".to_string(), json!(hint));
                }
            }
            Ok(serde_json::to_string_pretty(&doc)?)
        }
        other => {
            bail!("unknown xcloom_crash action '{other}' (expected 'latest', 'list', or 'analyze')")
        }
    }
}

// ============================================================================
// 2. `xcloom logs` & MCP `xcloom_logs`
// ============================================================================

/// CLI arguments for `xcloom logs`.
#[derive(Args, Debug, Clone)]
pub struct LogsArgs {
    /// Explicit booted iOS Simulator UUID (`8-4-4-4-12` hex); auto-selects only when exactly one simulator is already booted (never boots one)
    #[arg(long, value_name = "UDID")]
    pub udid: Option<String>,
    /// Filter logs to this app bundle identifier (matches subsystem prefix or the installed app's executable name)
    #[arg(long = "bundle-id", value_name = "ID")]
    pub bundle_id: Option<String>,
    /// Filter logs to this process name
    #[arg(long, value_name = "NAME")]
    pub process: Option<String>,
    /// Lookback duration window passed to `log show --last` (e.g. `30s`, `5m`, `1h`; alias: `--last`)
    #[arg(long, alias = "last", default_value = DEFAULT_LOG_SINCE_SPEC, value_name = "DUR")]
    pub since: String,
    /// Minimum Apple unified log severity level (`debug`, `info`, `default`, `error`, `fault`)
    #[arg(long, default_value = "default", value_name = "LEVEL")]
    pub level: String,
    /// Explicit unified-logging subsystem prefix to include (repeatable)
    #[arg(long = "subsystem", value_name = "NAME")]
    pub subsystem: Vec<String>,
    /// Disable Apple framework noise folding and duplicate repeat collapsing
    #[arg(long)]
    pub raw: bool,
    /// Maximum number of trailing log entries to keep
    #[arg(long = "max-lines", default_value_t = DEFAULT_LOG_MAX_LINES, value_name = "N")]
    pub max_lines: usize,
    /// Skip automatically attaching the latest matching crash summary one-liner
    #[arg(long = "no-crash-attach")]
    pub no_crash_attach: bool,
    /// Print structured log entries and filter counters as JSON
    #[arg(long)]
    pub json: bool,
}

fn parse_since_duration_secs(spec: &str) -> u64 {
    let clean = spec.trim();
    if clean.len() < 2 {
        return 300;
    }
    let unit = clean.as_bytes()[clean.len() - 1].to_ascii_lowercase();
    let num: u64 = clean[..clean.len() - 1].parse().unwrap_or(5);
    let mult = match unit {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86_400,
        _ => 60,
    };
    num.saturating_mul(mult)
}

/// Resolve an already-booted simulator UUID for `xcloom logs` without ever booting a simulator.
///
/// When multiple simulators are booted and `--udid` is omitted, prefers a single live simulator
/// actively leased by the caller (using `resolve_default_lease_owner()` / ancestor PID matching)
/// before returning `ambiguous_booted_error`.
pub(crate) fn select_booted_sim_udid_with<FReadLease, FOwner>(
    booted: &[xcloom_sim::boot::SimulatorDevice],
    now_secs: u64,
    resolved_owner_pid: Option<u32>,
    mut read_lease: FReadLease,
    mut is_owner_self_or_ancestor: FOwner,
) -> Result<String>
where
    FReadLease: FnMut(&str) -> Result<Option<xcloom_sim::SimLease>>,
    FOwner: FnMut(u32) -> bool,
{
    match booted {
        [] => Err(CliError::err(
            "no_booted_simulator",
            "no booted iOS Simulator found (xcloom logs never boots simulators automatically); boot one first with `xcloom sim lease --device-type \"iPhone\"` or `sim-boot <UDID>` and pass `--udid <UUID>`",
        )),
        [single] => Ok(single.udid.to_ascii_uppercase()),
        many => {
            let mut caller_owned: Vec<&xcloom_sim::boot::SimulatorDevice> = Vec::new();
            for dev in many {
                if let Ok(Some(lease)) = read_lease(&dev.udid)
                    && lease.state_at(now_secs) == xcloom_sim::lease::LeaseState::Active
                        && lease.owner_pid != 0
                        && (resolved_owner_pid == Some(lease.owner_pid)
                            || is_owner_self_or_ancestor(lease.owner_pid))
                    {
                        caller_owned.push(dev);
                    }
            }
            if caller_owned.len() == 1 {
                return Ok(caller_owned[0].udid.to_ascii_uppercase());
            }
            let candidates = if caller_owned.len() > 1 {
                caller_owned.as_slice()
            } else {
                &many.iter().collect::<Vec<_>>()[..]
            };
            Err(xcloom_sim::boot::ambiguous_booted_error(
                candidates.iter().map(|d| (d.name.as_str(), d.udid.as_str())),
            ))
        }
    }
}

/// Resolve an already-booted simulator UUID for `xcloom logs` without ever booting a simulator.
pub(crate) fn resolve_booted_sim_udid_no_boot(explicit_udid: Option<&str>) -> Result<String> {
    if let Some(raw) = explicit_udid.map(str::trim).filter(|s| !s.is_empty()) {
        let valid = validate_explicit_sim_udid(raw)?;
        return Ok(valid.to_ascii_uppercase());
    }

    if !cfg!(target_os = "macos") {
        return Err(CliError::err(
            "unsupported_platform",
            "xcloom logs requires macOS with CoreSimulator (pass --udid <UUID> on a macOS host with a booted simulator)",
        ));
    }

    let booted = list_simulators(true)
        .context("listing booted iOS Simulators (`xcrun simctl list devices`)")?;
    let owner = xcloom_sim::lease::resolve_default_lease_owner();
    select_booted_sim_udid_with(
        &booted,
        xcloom_sim::lease::now_epoch_secs(),
        owner.owner_pid,
        xcloom_sim::lease::read_lease_for_udid,
        xcloom_sim::lease::is_pid_self_or_ancestor,
    )
}

/// Newest crash that happened inside the log window, on simulator `udid`, and (when the logs are
/// filtered) in the requested process or bundle.
fn find_attached_crash_summary(opts: &LogFilterOptions, udid: &str) -> Option<(String, PathBuf)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let lookback = parse_since_duration_secs(&opts.since_spec);
    let since_unix = Some(now_unix.saturating_sub(lookback));

    let app_filter = opts
        .process_name
        .clone()
        .or_else(|| opts.bundle_process_name().map(str::to_string));

    let headers = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: default_diagnostic_reports_dirs(),
        app_filter,
        bundle_id_filter: opts.bundle_id.clone(),
        since_unix,
        simulator_udid_filter: Some(udid.to_string()),
        limit: Some(1),
        ..Default::default()
    })
    .ok()?;
    let latest = headers.into_iter().next()?;
    let report = analyze_crash_file(&latest.file_path, None).ok()?;
    Some((render_crash_summary_one_liner(&report), latest.file_path))
}

const MIN_LOG_MAX_LINES: usize = 1;
const MAX_LOG_MAX_LINES: usize = 10_000;
const MIN_TRACE_TOP: usize = 1;
const MAX_TRACE_TOP: usize = 100;

fn validate_log_max_lines(max_lines: usize) -> Result<usize> {
    if !(MIN_LOG_MAX_LINES..=MAX_LOG_MAX_LINES).contains(&max_lines) {
        bail!(
            "max_lines must be between {MIN_LOG_MAX_LINES} and {MAX_LOG_MAX_LINES} (got {max_lines})"
        );
    }
    Ok(max_lines)
}

fn validate_trace_top(top: usize) -> Result<usize> {
    if !(MIN_TRACE_TOP..=MAX_TRACE_TOP).contains(&top) {
        bail!("top must be between {MIN_TRACE_TOP} and {MAX_TRACE_TOP} (got {top})");
    }
    Ok(top)
}

fn build_log_filter_options(
    bundle_id: Option<String>,
    process_name: Option<String>,
    since_spec: String,
    level_str: &str,
    subsystems: Vec<String>,
    raw: bool,
    max_lines: usize,
) -> Result<LogFilterOptions> {
    let since_clean = validate_since_spec(&since_spec)?;
    let min_level = LogLevel::parse(level_str)?;
    let validated_max_lines = validate_log_max_lines(max_lines)?;
    Ok(LogFilterOptions {
        bundle_id: bundle_id.filter(|s| !s.trim().is_empty()),
        bundle_executable: None,
        process_name: process_name.filter(|s| !s.trim().is_empty()),
        since_spec: since_clean,
        min_level,
        subsystems,
        hide_apple_noise: !raw,
        raw,
        max_lines: validated_max_lines,
        dedupe_repeats: !raw,
    })
}

/// CLI entrypoint for `xcloom logs`.
pub(crate) fn run_logs_cmd(args: LogsArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let mut filter_opts = build_log_filter_options(
        args.bundle_id.clone(),
        args.process.clone(),
        args.since.clone(),
        &args.level,
        args.subsystem.clone(),
        args.raw,
        args.max_lines,
    )?;
    let udid = resolve_booted_sim_udid_no_boot(args.udid.as_deref())?;
    filter_opts.resolve_bundle_executable(&udid);
    let filtered = fetch_sim_logs_snapshot(&udid, &filter_opts, None)?;
    let attached = if args.no_crash_attach {
        None
    } else {
        find_attached_crash_summary(&filter_opts, &udid)
    };
    let crash_line = attached.as_ref().map(|(s, _)| s.as_str());
    let crash_path = attached.as_ref().map(|(_, p)| p);

    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "ok": true,
            "udid": udid,
            "since": filter_opts.since_spec,
            "level": filter_opts.min_level.as_str(),
            "raw": filter_opts.raw,
            "logs": filtered,
            "crash_summary": crash_line,
            "crash_report_path": crash_path,
        }))?);
    } else {
        print!("{}", render_logs_human(&filtered, crash_line));
    }
    Ok(())
}

/// MCP entrypoint for `xcloom_logs`.
pub(crate) fn run_mcp_logs(args_obj: &Value) -> Result<String> {
    let udid_opt = parse_opt_str(args_obj, "xcloom_logs", "udid")?;
    let bundle_id = parse_opt_str(args_obj, "xcloom_logs", "bundle_id")?;
    let process = parse_opt_str(args_obj, "xcloom_logs", "process")?;
    let since = parse_opt_str(args_obj, "xcloom_logs", "since")?
        .unwrap_or_else(|| DEFAULT_LOG_SINCE_SPEC.to_string());
    let level =
        parse_opt_str(args_obj, "xcloom_logs", "level")?.unwrap_or_else(|| "default".to_string());
    let subsystems = parse_opt_string_vec(args_obj, "xcloom_logs", "subsystems")?;
    let raw = parse_opt_bool(args_obj, "xcloom_logs", "raw")?.unwrap_or(false);
    let max_lines =
        parse_opt_usize(args_obj, "xcloom_logs", "max_lines")?.unwrap_or(DEFAULT_LOG_MAX_LINES);
    let no_crash_attach =
        parse_opt_bool(args_obj, "xcloom_logs", "no_crash_attach")?.unwrap_or(false);

    let mut filter_opts = build_log_filter_options(
        bundle_id, process, since, &level, subsystems, raw, max_lines,
    )?;
    let udid = resolve_booted_sim_udid_no_boot(udid_opt.as_deref())?;
    filter_opts.resolve_bundle_executable(&udid);
    let filtered = fetch_sim_logs_snapshot(&udid, &filter_opts, None)?;
    let attached = if no_crash_attach {
        None
    } else {
        find_attached_crash_summary(&filter_opts, &udid)
    };
    let crash_line = attached.as_ref().map(|(s, _)| s.as_str());
    let crash_path = attached.as_ref().map(|(_, p)| p);
    let rendered = render_logs_human(&filtered, crash_line);

    Ok(serde_json::to_string_pretty(&json!({
        "ok": true,
        "udid": udid,
        "since": filter_opts.since_spec,
        "level": filter_opts.min_level.as_str(),
        "raw": filter_opts.raw,
        "logs": filtered,
        "crash_summary": crash_line,
        "crash_report_path": crash_path,
        "rendered": rendered,
    }))?)
}

// ============================================================================
// 3. `xcloom trace` & MCP `xcloom_trace`
// ============================================================================

/// CLI arguments for `xcloom trace`.
#[derive(Args, Debug, Clone)]
pub struct TraceArgs {
    /// Target: `last` (default) or path to a gzipped `.xcactivitylog` or persisted trace `.json`
    #[arg(value_name = "LAST|XCACTIVITYLOG")]
    pub target: Option<String>,
    /// Explicitly load the latest build trace for `--repo`
    #[arg(long)]
    pub last: bool,
    /// Repository root used to resolve persisted build traces and DerivedData (default: `.`)
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Export a `chrome://tracing` / Perfetto JSON timeline file atomically
    #[arg(long = "chrome-trace", value_name = "OUT_JSON")]
    pub chrome_trace: Option<PathBuf>,
    /// Compare the target trace (head) against a baseline `.xcactivitylog` or trace `.json`
    #[arg(long = "diff", value_name = "BASE_TRACE")]
    pub diff: Option<PathBuf>,
    /// Maximum rows shown in Targets, Slowest files, Peak memory, and Slow Swift type-checks tables
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub top: usize,
    /// Print the build trace report as JSON
    #[arg(long)]
    pub json: bool,
}

fn write_atomic_no_symlink(dest: &Path, bytes: &[u8], label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked {label} '{}'",
            dest.display()
        );
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory for {label} {}", dest.display()))?;
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked {label} '{}'",
            dest.display()
        );
    }
    let stem = dest.file_name().and_then(|s| s.to_str()).unwrap_or("trace");
    let mut nonce = [0u8; 8];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce)
        .expect("OS CSPRNG failed");
    let tmp = parent.join(format!(
        ".{stem}.xcloom-tmp-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("creating temp {label} {}", tmp.display()))?;
    if let Err(err) = file
        .write_all(bytes)
        .and_then(|()| crate::durable::sync_to_disk(&file))
    {
        drop(file);
        drop(fs::remove_file(&tmp));
        return Err(err).with_context(|| format!("writing {label} {}", dest.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, dest) {
        drop(fs::remove_file(&tmp));
        return Err(err).with_context(|| format!("renaming temp {label} into {}", dest.display()));
    }
    Ok(())
}

fn resolve_trace_cache_and_dd_roots(repo_real: &Path) -> (PathBuf, String, Vec<PathBuf>) {
    let repo_id = repo_id_for_dir(repo_real);
    let custom_cache = xcloom_core::cache_root::local_cache_override().is_some();
    let cache_base = xcloom_core::cache_root::cache_root();

    let mut dd_roots = Vec::new();
    if let Ok(explicit_dd) = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR") {
        let t = explicit_dd.trim();
        if !t.is_empty() {
            dd_roots.push(PathBuf::from(t));
        }
    }
    for sub in ["derived-data", "local-dd"] {
        let cand = cache_base.join(sub).join(&repo_id);
        if cand.is_dir() && !dd_roots.contains(&cand) {
            dd_roots.push(cand);
        }
    }
    #[cfg(target_os = "macos")]
    if !custom_cache {
        let xcode_dd = home_dir()
            .join("Library")
            .join("Developer")
            .join("Xcode")
            .join("DerivedData");
        if xcode_dd.is_dir() && !dd_roots.contains(&xcode_dd) {
            dd_roots.push(xcode_dd);
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = custom_cache;

    (cache_base, repo_id, dd_roots)
}

fn load_trace_from_target(
    target: Option<&str>,
    force_last: bool,
    repo: &Path,
) -> Result<(BuildTraceSource, BuildTraceReport)> {
    let cleaned = target.map(str::trim).filter(|s| !s.is_empty());
    let want_last =
        force_last || cleaned.is_none() || cleaned.is_some_and(|t| t.eq_ignore_ascii_case("last"));

    if want_last {
        if let Some(t) = cleaned
            && force_last
            && !t.eq_ignore_ascii_case("last")
        {
            bail!("pass either `--last` or an explicit trace path ('{t}'), not both");
        }
        let repo_real = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
        let (cache_base, repo_id, dd_roots) = resolve_trace_cache_and_dd_roots(&repo_real);
        let loaded =
            load_latest_build_trace(&cache_base, Some(&repo_id), Some(&repo_real), &dd_roots)?;
        return Ok((loaded.source, loaded.report));
    }

    let path = PathBuf::from(cleaned.expect("checked non-empty target"));
    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("inspecting trace file {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlinked trace file {}", path.display());
    }
    if !meta.file_type().is_file() {
        bail!("trace target is not a regular file: {}", path.display());
    }

    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        let raw = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let report: BuildTraceReport = serde_json::from_slice(&raw)
            .with_context(|| format!("parsing BuildTraceReport JSON {}", path.display()))?;
        Ok((BuildTraceSource::PersistedJson(path), report))
    } else {
        let report = parse_xcactivitylog_file(&path)?;
        Ok((BuildTraceSource::Xcactivitylog(path), report))
    }
}

/// CLI entrypoint for `xcloom trace`.
pub(crate) fn run_trace_cmd(args: TraceArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(args.json);
    let top = validate_trace_top(args.top)?;
    let (source, report) = load_trace_from_target(args.target.as_deref(), args.last, &args.repo)?;

    if let Some(ref base_path) = args.diff {
        let base_str = base_path.to_string_lossy();
        let (base_source, base_report) =
            load_trace_from_target(Some(&base_str), false, &args.repo)?;
        let diff = diff_build_traces(&base_report, &report);
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&json!({
                "ok": true,
                "base_source": base_source,
                "head_source": source,
                "diff": diff,
            }))?);
        } else {
            print!("{}", render_build_trace_diff_human(&diff, top));
        }
        return Ok(());
    }

    let mut chrome_trace_written: Option<PathBuf> = None;
    if let Some(ref ct_path) = args.chrome_trace {
        let ct_json = render_chrome_trace_json(&report)?;
        write_atomic_no_symlink(ct_path, ct_json.as_bytes(), "chrome trace JSON")?;
        chrome_trace_written = Some(fs::canonicalize(ct_path).unwrap_or_else(|_| ct_path.clone()));
    }

    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "ok": true,
            "source": source,
            "chrome_trace_path": chrome_trace_written,
            "report": report,
        }))?);
    } else {
        print!("{}", render_build_trace_human_with_limit(&report, top));
        if let Some(ref ct) = chrome_trace_written {
            println!(
                "\nChrome Trace: {} (open in https://ui.perfetto.dev or chrome://tracing)",
                ct.display()
            );
        }
    }
    Ok(())
}

/// MCP entrypoint for `xcloom_trace`.
pub(crate) fn run_mcp_trace(args_obj: &Value) -> Result<String> {
    let target = parse_opt_str(args_obj, "xcloom_trace", "target")?.or(parse_opt_str(
        args_obj,
        "xcloom_trace",
        "path",
    )?);
    let force_last = parse_opt_bool(args_obj, "xcloom_trace", "last")?.unwrap_or(false);
    let repo = parse_opt_str(args_obj, "xcloom_trace", "repo_dir")?
        .or(parse_opt_str(args_obj, "xcloom_trace", "repo")?)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let raw_top = parse_opt_usize(args_obj, "xcloom_trace", "top")?.unwrap_or(10);
    let top = validate_trace_top(raw_top).map_err(|e| anyhow::anyhow!("xcloom_trace: {e}"))?;
    let chrome_trace_raw = parse_opt_str(args_obj, "xcloom_trace", "chrome_trace")?;
    let diff_against = parse_opt_str(args_obj, "xcloom_trace", "diff_against")?;

    let (source, report) = load_trace_from_target(target.as_deref(), force_last, &repo)?;

    if let Some(ref base_str) = diff_against {
        let (base_source, base_report) = load_trace_from_target(Some(base_str), false, &repo)?;
        let diff = diff_build_traces(&base_report, &report);
        let rendered = render_build_trace_diff_human(&diff, top);
        return Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "base_source": base_source,
            "head_source": source,
            "diff": diff,
            "rendered": rendered,
        }))?);
    }

    let mut chrome_trace_written: Option<PathBuf> = None;
    if let Some(ct_str) = chrome_trace_raw {
        let canon_repo = fs::canonicalize(&repo).with_context(|| {
            format!(
                "xcloom_trace: `repo_dir` '{}' does not exist",
                repo.display()
            )
        })?;
        let confined = crate::diff_ui_cli::confine_mcp_output_path(
            &canon_repo,
            Path::new(&ct_str),
            "xcloom_trace",
            "chrome_trace",
        )?;
        let ct_json = render_chrome_trace_json(&report)?;
        write_atomic_no_symlink(&confined, ct_json.as_bytes(), "chrome trace JSON")?;
        chrome_trace_written = Some(confined);
    }

    let rendered = render_build_trace_human_with_limit(&report, top);
    Ok(serde_json::to_string_pretty(&json!({
        "ok": true,
        "source": source,
        "chrome_trace_path": chrome_trace_written,
        "report": report,
        "rendered": rendered,
    }))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use xcloom_core::trace::{finalize_build_trace_report, BuildTraceSpan};
    use xcloom_sim::{parse_and_filter_unified_logs, render_logs_human};
    use xcloom_worker::persist_build_trace_report;

    fn sample_ips_v2(app_name: &str, bundle_id: &str) -> String {
        let header = json!({
            "app_name": app_name,
            "timestamp": "2026-11-22 10:15:30.00 +0000",
            "bug_type": "309",
            "bundleID": bundle_id
        });
        let body = json!({
            "procName": app_name,
            "pid": 4242,
            "osVersion": {"train": "iOS 26.0", "build": "23A340"},
            "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP"},
            "asi": {
                "libswiftCore.dylib": ["Fatal error: Unexpectedly found nil while unwrapping an Optional value"]
            },
            "faultingThread": 0,
            "usedImages": [
                {"uuid": "11111111-2222-3333-4444-555555555555", "base": 4294967296u64, "name": app_name, "path": format!("/Applications/{app_name}.app/{app_name}"), "arch": "arm64"},
                {"uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "base": 6442450944u64, "name": "libswiftCore.dylib", "path": "/usr/lib/swift/libswiftCore.dylib", "arch": "arm64"}
            ],
            "threads": [{
                "triggered": true,
                "name": "com.apple.main-thread",
                "frames": [
                    {"imageIndex": 1, "imageOffset": 100, "symbol": "_swift_runtime_on_report"},
                    {"imageIndex": 0, "imageOffset": 4096, "symbol": "CheckoutViewModel.submitOrder()", "sourceFile": "CheckoutViewModel.swift", "sourceLine": 84}
                ]
            }]
        });
        format!("{header}\n{body}\n")
    }

    #[test]
    fn mcp_crash_list_and_analyze_work_on_ips_fixture() {
        let td = tempfile::tempdir().unwrap();
        let ips_path = td.path().join("ShopApp-2026-11-22.ips");
        fs::write(&ips_path, sample_ips_v2("ShopApp", "org.xcloom.shop")).unwrap();

        let list_raw = run_mcp_crash(&json!({
            "action": "list",
            "reports_dir": td.path().to_string_lossy(),
            "app": "ShopApp",
        }))
        .unwrap();
        let list_doc: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(list_doc["ok"], json!(true));
        assert_eq!(list_doc["count"], json!(1));

        let ana_raw = run_mcp_crash(&json!({
            "action": "analyze",
            "path": ips_path.to_string_lossy(),
            "search_roots": [td.path().to_string_lossy()],
        }))
        .unwrap();
        let ana_doc: Value = serde_json::from_str(&ana_raw).unwrap();
        assert_eq!(ana_doc["ok"], json!(true));
        assert_eq!(ana_doc["app_name"], json!("ShopApp"));
        assert_eq!(
            ana_doc["root_cause"]["kind"],
            json!("swift_force_unwrap_or_fatal_error")
        );
        assert!(ana_doc["one_liner"]
            .as_str()
            .unwrap()
            .contains("CheckoutViewModel.swift:84"));
    }

    #[test]
    fn mcp_crash_latest_prefers_app_crash_over_newer_daemon_crash() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("ShopApp-2026-11-22-101530.ips");
        fs::write(&app, sample_ips_v2("ShopApp", "org.xcloom.shop")).unwrap();
        let daemon = td.path().join("tccd-2026-11-22-101531.ips");
        let daemon_body = sample_ips_v2("tccd", "").replace("\"bundleID\":\"\",", "");
        fs::write(&daemon, daemon_body).unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        fs::OpenOptions::new()
            .write(true)
            .open(&daemon)
            .unwrap()
            .set_modified(later)
            .unwrap();

        // `search_roots` keeps dSYM discovery inside the tempdir (never the host's DerivedData).
        let dir = td.path().to_string_lossy().into_owned();
        let latest: Value = serde_json::from_str(
            &run_mcp_crash(&json!({ "reports_dir": dir, "search_roots": [dir] })).unwrap(),
        )
        .unwrap();
        assert_eq!(latest["app_name"], json!("ShopApp"));
        assert_eq!(latest["file_path"], json!(app.to_string_lossy()));

        let any: Value = serde_json::from_str(
            &run_mcp_crash(&json!({
                "reports_dir": dir,
                "search_roots": [dir],
                "include_system": true
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(any["app_name"], json!("tccd"));

        let opts = latest_crash_discovery(Vec::new(), None, None, false);
        assert!(opts.apps_only);
        assert!(!latest_crash_discovery(Vec::new(), Some("tccd".into()), None, false).apps_only);
        let msg = no_latest_crash_message(&[td.path().to_path_buf()], &opts);
        assert!(msg.contains("--include-system"), "{msg}");
    }

    #[test]
    fn logs_validates_explicit_uuid_and_denoises_ndjson() {
        assert!(resolve_booted_sim_udid_no_boot(Some("booted")).is_err());
        assert!(resolve_booted_sim_udid_no_boot(Some("iPhone 16")).is_err());
        assert!(resolve_booted_sim_udid_no_boot(Some("--bad")).is_err());
        let ok =
            resolve_booted_sim_udid_no_boot(Some("12345678-1234-1234-1234-1234567890ab")).unwrap();
        assert_eq!(ok, "12345678-1234-1234-1234-1234567890AB");

        let ndjson = concat!(
            "{\"eventType\":\"logEvent\",\"timestamp\":\"2026-11-22 10:15:30.100000+0000\",\"messageType\":\"Default\",\"process\":\"ShopApp\",\"processID\":42,\"subsystem\":\"com.apple.UIKit\",\"category\":\"Layout\",\"eventMessage\":\"noisy framework chatter\"}\n",
            "{\"eventType\":\"logEvent\",\"timestamp\":\"2026-11-22 10:15:30.200000+0000\",\"messageType\":\"Error\",\"process\":\"ShopApp\",\"processID\":42,\"subsystem\":\"org.xcloom.shop\",\"category\":\"Checkout\",\"eventMessage\":\"Payment request timed out\"}\n",
            "{\"eventType\":\"logEvent\",\"timestamp\":\"2026-11-22 10:15:30.300000+0000\",\"messageType\":\"Error\",\"process\":\"ShopApp\",\"processID\":42,\"subsystem\":\"org.xcloom.shop\",\"category\":\"Checkout\",\"eventMessage\":\"Payment request timed out\"}\n"
        );
        let opts = build_log_filter_options(
            Some("org.xcloom.shop".into()),
            Some("ShopApp".into()),
            "5m".into(),
            "default",
            Vec::new(),
            false,
            50,
        )
        .unwrap();
        let filtered = parse_and_filter_unified_logs(ndjson, &opts);
        assert_eq!(filtered.suppressed_noise_count, 1);
        assert_eq!(filtered.collapsed_repeat_count, 1);
        assert_eq!(filtered.entries.len(), 1);
        let rendered =
            render_logs_human(&filtered, Some("CRASH: ShopApp [EXC_BREAKPOINT/SIGTRAP]"));
        assert!(
            rendered.contains("Payment request timed out (repeated 2x)"),
            "{rendered}"
        );
        assert!(rendered.contains("CRASH: ShopApp"), "{rendered}");
        assert!(
            rendered.contains("filtered 1 Apple framework lines"),
            "{rendered}"
        );
    }

    #[test]
    fn trace_loads_persisted_json_and_xcactivitylog_and_exports_chrome_trace_confined() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(&repo).unwrap();

        let report = finalize_build_trace_report(
            "direct",
            1_763_800_000,
            Some(repo.to_string_lossy().into_owned()),
            Some("ShopApp".into()),
            Some(1200.0),
            vec![
                BuildTraceSpan {
                    id: "s1".into(),
                    name: "Compile CheckoutView.swift".into(),
                    category: "compile-swift".into(),
                    target: "ShopApp".into(),
                    file: Some("Sources/CheckoutView.swift".into()),
                    start_ms: 0.0,
                    duration_ms: 820.0,
                    cached: false,
                    lane: 1,
                    max_rss_bytes: None,
                    cpu_time_ms: None,
                },
                BuildTraceSpan {
                    id: "s2".into(),
                    name: "Link ShopApp".into(),
                    category: "link".into(),
                    target: "ShopApp".into(),
                    file: None,
                    start_ms: 820.0,
                    duration_ms: 380.0,
                    cached: false,
                    lane: 1,
                    max_rss_bytes: None,
                    cpu_time_ms: None,
                },
            ],
            Vec::new(),
            Vec::new(),
        );
        let trace_json = td.path().join("trace.json");
        let _saved = persist_build_trace_report(td.path(), Some("shop"), &report).unwrap();
        fs::write(&trace_json, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

        // Write a tiny valid gzipped SLF0 `.xcactivitylog`.
        let slf_payload = "SLF010#22%IDEActivityLogSection@1#0\"28\"com.apple.dt.IDE.BuildLogSection\"13\"Build ShopApp\"13\"Build ShopApp\"0000000000000000^000000000000f03f^-0\"0\"0#0#--";
        let xclog = td.path().join("build.xcactivitylog");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(slf_payload.as_bytes()).unwrap();
        fs::write(&xclog, gz.finish().unwrap()).unwrap();

        // MCP `xcloom_trace` exports chrome_trace confined inside repo_dir.
        let ct_rel = "out/build-trace.json";
        let mcp_raw = run_mcp_trace(&json!({
            "path": trace_json.to_string_lossy(),
            "repo_dir": repo.to_string_lossy(),
            "chrome_trace": ct_rel,
            "top": 5,
        }))
        .unwrap();
        let mcp_doc: Value = serde_json::from_str(&mcp_raw).unwrap();
        assert_eq!(mcp_doc["ok"], json!(true));
        let ct_file = repo.join(ct_rel);
        assert!(ct_file.is_file());
        let ct_parsed: Value =
            serde_json::from_str(&fs::read_to_string(&ct_file).unwrap()).unwrap();
        assert_eq!(ct_parsed["traceEvents"].as_array().unwrap().len(), 2);

        // Escaping chrome_trace outside repo_dir must be refused.
        let outside_ct = td.path().join("escaped-trace.json");
        let err = run_mcp_trace(&json!({
            "path": trace_json.to_string_lossy(),
            "repo_dir": repo.to_string_lossy(),
            "chrome_trace": outside_ct.to_string_lossy(),
        }))
        .expect_err("must refuse chrome_trace outside repo_dir");
        assert!(format!("{err:#}").contains("confined"), "{err:#}");
        assert!(!outside_ct.exists());
    }

    #[test]
    fn logs_max_lines_and_trace_top_reject_zero_and_out_of_range_without_coercion() {
        // `max_lines` must be in 1..=10_000 for both CLI helper and MCP `xcloom_logs`.
        assert!(
            build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 0).is_err()
        );
        assert!(build_log_filter_options(
            None,
            None,
            "5m".into(),
            "default",
            vec![],
            false,
            10_001
        )
        .is_err());
        assert_eq!(
            build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 1)
                .unwrap()
                .max_lines,
            1
        );
        assert_eq!(
            build_log_filter_options(None, None, "5m".into(), "default", vec![], false, 10_000)
                .unwrap()
                .max_lines,
            10_000
        );
        let mcp_logs_zero = run_mcp_logs(&json!({ "max_lines": 0 })).unwrap_err();
        assert!(
            format!("{mcp_logs_zero:#}").contains("1 and 10000"),
            "{mcp_logs_zero:#}"
        );
        let mcp_logs_hi = run_mcp_logs(&json!({ "max_lines": 10_001 })).unwrap_err();
        assert!(
            format!("{mcp_logs_hi:#}").contains("1 and 10000"),
            "{mcp_logs_hi:#}"
        );

        // `top` must be in 1..=100 for both CLI helper and MCP `xcloom_trace`.
        assert!(validate_trace_top(0).is_err());
        assert!(validate_trace_top(101).is_err());
        assert_eq!(validate_trace_top(1).unwrap(), 1);
        assert_eq!(validate_trace_top(100).unwrap(), 100);
        let mcp_trace_zero = run_mcp_trace(&json!({ "top": 0 })).unwrap_err();
        assert!(
            format!("{mcp_trace_zero:#}").contains("1 and 100"),
            "{mcp_trace_zero:#}"
        );
        let mcp_trace_hi = run_mcp_trace(&json!({ "top": 101 })).unwrap_err();
        assert!(
            format!("{mcp_trace_hi:#}").contains("1 and 100"),
            "{mcp_trace_hi:#}"
        );
    }

    #[test]
    fn logs_prefers_caller_leased_simulator_when_multiple_simulators_are_booted() {
        use xcloom_sim::boot::{SimPlatformFamily, SimulatorDevice};
        use xcloom_sim::SimLease;

        let devs = vec![
            SimulatorDevice {
                udid: "11111111-2222-3333-4444-555555555551".into(),
                name: "iPhone 17 Pro".into(),
                state: "Booted".into(),
                runtime: "iOS 27.0".into(),
                is_available: true,
                platform_family: SimPlatformFamily::Ios,
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".into(),
            },
            SimulatorDevice {
                udid: "11111111-2222-3333-4444-555555555552".into(),
                name: "iPhone 17".into(),
                state: "Booted".into(),
                runtime: "iOS 27.0".into(),
                is_available: true,
                platform_family: SimPlatformFamily::Ios,
                device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
            },
        ];
        let mk_lease = |udid: &str, pid: u32| SimLease {
            udid: udid.into(),
            device_name: "iPhone".into(),
            runtime: "iOS 27.0".into(),
            platform_family: SimPlatformFamily::Ios,
            owner_pid: pid,
            owner_start_time: None,
            acquired_at_epoch_secs: 1000,
            heartbeat_at_epoch_secs: 1000,
            expires_at_epoch_secs: 2000,
            ttl_secs: 1000,
            reaper_pid: None,
            booted_by_xcloom: true,
            adopted: false,
            slim: true,
            slim_plan: None,
            ..SimLease::default()
        };

        let caller_pid = std::process::id();

        // 1. One booted sim leased by caller -> automatically selected!
        let picked = select_booted_sim_udid_with(
            &devs,
            1100,
            Some(caller_pid),
            |udid| match udid {
                "11111111-2222-3333-4444-555555555551" => Ok(Some(mk_lease(udid, 1))),
                "11111111-2222-3333-4444-555555555552" => Ok(Some(mk_lease(udid, caller_pid))),
                _ => Ok(None),
            },
            |pid| pid == caller_pid,
        )
        .unwrap();
        assert_eq!(picked, "11111111-2222-3333-4444-555555555552");

        // 2. Neither booted sim leased by caller -> still returns ambiguous_booted_error.
        let ambig_none = select_booted_sim_udid_with(
            &devs,
            1100,
            Some(caller_pid),
            |udid| Ok(Some(mk_lease(udid, 1))),
            |pid| pid == caller_pid,
        )
        .unwrap_err();
        assert!(
            format!("{ambig_none:#}").contains("multiple"),
            "{ambig_none:#}"
        );

        // 3. Both booted sims leased by caller -> ambiguous_booted_error.
        let ambig_both = select_booted_sim_udid_with(
            &devs,
            1100,
            Some(caller_pid),
            |udid| Ok(Some(mk_lease(udid, caller_pid))),
            |pid| pid == caller_pid,
        )
        .unwrap_err();
        assert!(
            format!("{ambig_both:#}").contains("multiple"),
            "{ambig_both:#}"
        );
    }
}
