//! Denoised structured Apple unified log parser, Apple framework noise folder,
//! `simctl spawn log` command builder/snapshot runner, and terminal formatter.

use crate::udid::validate_explicit_sim_udid;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::io::Read;
use std::str::FromStr;
use std::time::Duration;

#[cfg(target_os = "macos")]
use anyhow::Context;
#[cfg(target_os = "macos")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
#[cfg(target_os = "macos")]
use std::time::Instant;

/// Default lookback duration passed to `log show --last`.
pub const DEFAULT_LOG_SINCE_SPEC: &str = "5m";
/// Default tail line cap returned by `parse_and_filter_unified_logs`.
pub const DEFAULT_LOG_MAX_LINES: usize = 200;
/// Maximum seconds allowed for a `--since` lookback window (30 days).
const MAX_SINCE_SECS: u64 = 30 * 24 * 3600;
#[cfg(target_os = "macos")]
const DEFAULT_LOG_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// Most `log show` output kept in memory; past it the oldest lines are dropped.
pub const MAX_LOG_STDOUT_BYTES: usize = 16 * 1024 * 1024;
#[cfg(target_os = "macos")]
const MAX_LOG_STDERR_BYTES: usize = 64 * 1024;

/// Noisy Apple framework subsystems folded when `hide_apple_noise` is active for non-Error entries.
pub const APPLE_NOISE_SUBSYSTEMS: &[&str] = &[
    "com.apple.UIKit",
    "com.apple.CoreAnalytics",
    "com.apple.runningboard",
    "com.apple.FrontBoard",
    "com.apple.BoardServices",
    "com.apple.network",
    "com.apple.Metal",
    "com.apple.CoreText",
    "com.apple.CoreAnimation",
    "com.apple.QuartzCore",
    "com.apple.Accessibility",
    "com.apple.CFNetwork",
    "com.apple.xpc",
    "com.apple.libsqlite3",
    "com.apple.CoreFoundation",
    "com.apple.Foundation",
    "com.apple.CoreGraphics",
    "com.apple.CoreHaptics",
    "com.apple.CoreMedia",
    "com.apple.CoreServices",
    "com.apple.CoreTelephony",
    "com.apple.CoreUI",
    "com.apple.BackBoard",
    "com.apple.SpringBoard",
    "com.apple.TextInput",
    "com.apple.WebKit",
    "com.apple.AudioToolbox",
    "com.apple.avfaudio",
    "com.apple.hangtracer",
    "com.apple.ConditionInducer",
    "com.apple.MobileAsset",
    "com.apple.securityd",
    "com.apple.libboringssl",
    "com.apple.quic",
    "com.apple.os_eligibility",
    "com.apple.AttributeGraph",
    "com.apple.SwiftUI",
    "com.apple.ShareSheet",
    "com.apple.ViewBridge",
    "com.apple.iconservices",
    "com.apple.launchservices",
    "com.apple.containermanager",
    "com.apple.userdefaults",
    "com.apple.defaults",
];

/// Apple unified logging severity levels in ascending order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Default,
    Error,
    Fault,
}

impl LogLevel {
    /// Parse a CLI or Apple `messageType` level name (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" | "dbg" => Ok(Self::Debug),
            "info" | "inf" => Ok(Self::Info),
            "default" | "log" | "notice" | "" => Ok(Self::Default),
            "error" | "err" => Ok(Self::Error),
            "fault" | "flt" | "critical" => Ok(Self::Fault),
            other => bail!(
                "invalid log level '{other}'; expected one of debug, info, default, error, fault"
            ),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Default => "default",
            Self::Error => "error",
            Self::Fault => "fault",
        }
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Debug => "[DBG]",
            Self::Info => "[INF]",
            Self::Default => "[LOG]",
            Self::Error => "[ERR]",
            Self::Fault => "[FLT]",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Filter, noise-folding, and retention configuration for unified simulator/device logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogFilterOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// `CFBundleExecutable` of `bundle_id`, read from the installed app by
    /// [`LogFilterOptions::resolve_bundle_executable`]. When unset, the last bundle-id segment is
    /// used as the process name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default = "default_since_spec")]
    pub since_spec: String,
    #[serde(default = "default_min_level")]
    pub min_level: LogLevel,
    #[serde(default)]
    pub subsystems: Vec<String>,
    #[serde(default = "default_true")]
    pub hide_apple_noise: bool,
    #[serde(default)]
    pub raw: bool,
    #[serde(default = "default_max_lines")]
    pub max_lines: usize,
    #[serde(default = "default_true")]
    pub dedupe_repeats: bool,
}

fn default_since_spec() -> String {
    DEFAULT_LOG_SINCE_SPEC.to_string()
}

fn default_min_level() -> LogLevel {
    LogLevel::Default
}

fn default_max_lines() -> usize {
    DEFAULT_LOG_MAX_LINES
}

fn default_true() -> bool {
    true
}

impl Default for LogFilterOptions {
    fn default() -> Self {
        Self {
            bundle_id: None,
            bundle_executable: None,
            process_name: None,
            since_spec: DEFAULT_LOG_SINCE_SPEC.to_string(),
            min_level: LogLevel::Default,
            subsystems: Vec::new(),
            hide_apple_noise: true,
            raw: false,
            max_lines: DEFAULT_LOG_MAX_LINES,
            dedupe_repeats: true,
        }
    }
}

impl LogFilterOptions {
    /// Read `CFBundleExecutable` of `bundle_id` from the app installed on `udid`, so apps whose
    /// bundle id does not end in the executable name (`com.example.sample.ios` -> `Sample`) match
    /// their process. Leaves the field unset when the app is not installed.
    pub fn resolve_bundle_executable(&mut self, udid: &str) {
        if self.bundle_executable.is_some() {
            return;
        }
        let Some(bid) = self
            .bundle_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        self.bundle_executable = crate::runtime_launch::verify_sim_app_installed(udid, bid)
            .ok()
            .and_then(|app| {
                xcloom_core::plist_ext::extract_bundle_executable_from_plist(
                    &app.join("Info.plist"),
                )
                .ok()
            });
    }

    /// Process name that `bundle_id` runs as: the resolved executable, else the bundle id's last
    /// segment.
    pub fn bundle_process_name(&self) -> Option<&str> {
        let bid = self
            .bundle_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        self.bundle_executable
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| bid.rsplit('.').next().filter(|s| !s.is_empty()))
    }
}

/// One parsed Apple unified log event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredLogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub process: String,
    pub pid: u32,
    pub subsystem: String,
    pub category: String,
    pub message: String,
}

/// A surviving log entry with consecutive duplicate repeat folding count (`>= 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollapsedLogEntry {
    #[serde(flatten)]
    pub entry: StructuredLogEntry,
    pub repeat_count: usize,
}

/// Filtered, denoised, repeat-collapsed log result with transparent accounting of everything hidden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteredLogsResult {
    pub entries: Vec<CollapsedLogEntry>,
    pub total_parsed: usize,
    pub malformed_lines: usize,
    pub suppressed_noise_count: usize,
    pub suppressed_level_count: usize,
    pub suppressed_filter_count: usize,
    pub collapsed_repeat_count: usize,
    pub truncated_count: usize,
    /// Oldest `log show` lines dropped before parsing because the output passed
    /// [`MAX_LOG_STDOUT_BYTES`]; the newest lines are always kept.
    #[serde(default)]
    pub read_cap_dropped_lines: usize,
    pub raw_mode: bool,
}

fn subsystem_matches_prefix(subsystem: &str, prefix: &str) -> bool {
    let sub_low = subsystem.trim().to_ascii_lowercase();
    let pfx_low = prefix.trim().to_ascii_lowercase();
    if pfx_low.is_empty() {
        return false;
    }
    if sub_low == pfx_low {
        return true;
    }
    sub_low
        .strip_prefix(&pfx_low)
        .is_some_and(|rest| rest.starts_with('.'))
}

/// Returns `true` when `entry` is non-error Apple system framework chatter that should be folded
/// during denoised log inspection.
///
/// Always returns `false` for:
/// - `LogLevel::Error` and `LogLevel::Fault` (errors and faults are never suppressed)
/// - empty `subsystem` (`print`, `NSLog`, and default `os_log` from the app process)
/// - non-Apple / app subsystems
pub fn is_apple_framework_noise(entry: &StructuredLogEntry) -> bool {
    if entry.level >= LogLevel::Error {
        return false;
    }
    let sub = entry.subsystem.trim();
    if sub.is_empty() {
        return false;
    }
    APPLE_NOISE_SUBSYSTEMS
        .iter()
        .any(|noisy| subsystem_matches_prefix(sub, noisy))
}

/// With `--bundle-id` / `--process`, Apple frameworks running inside the app process
/// (`com.apple.coreaudio`, `com.apple.PlugInKit`, ...) log under the app's process name. Below
/// `error` those lines are framework chatter rather than the app's own output, so they are
/// folded as noise too. Errors and faults, the app's own subsystem (a `com.apple.` bundle id
/// included), lines without a subsystem (`print`, `NSLog`) and every non-Apple subsystem stay.
fn is_app_process_framework_log(entry: &StructuredLogEntry, opts: &LogFilterOptions) -> bool {
    if entry.level >= LogLevel::Error {
        return false;
    }
    let non_empty = |s: &Option<String>| s.as_deref().is_some_and(|v| !v.trim().is_empty());
    if !non_empty(&opts.bundle_id) && !non_empty(&opts.process_name) {
        return false;
    }
    let sub = entry.subsystem.trim();
    if !subsystem_matches_prefix(sub, "com.apple") {
        return false;
    }
    !opts
        .bundle_id
        .as_deref()
        .is_some_and(|bid| subsystem_matches_prefix(sub, bid))
}

fn is_log_tool_preamble(line: &str) -> bool {
    line.starts_with("Filtering the log data")
        || line.starts_with("Skipping info and debug")
        || line.starts_with("Timestamp")
}

/// Parse one line from `log show --style ndjson` or `log stream --style ndjson`.
///
/// Returns:
/// - `None` for blank lines, `log` tool plain-text preamble lines, or non-`logEvent` JSON records
///   (such as `activityCreateEvent` or `timesyncEvent`).
/// - `Some(Ok(entry))` for a parsed log event.
/// - `Some(Err(err))` for a malformed JSON record.
pub fn parse_unified_log_ndjson_line(line: &str) -> Option<Result<StructuredLogEntry>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_log_tool_preamble(trimmed) {
        return None;
    }
    let val: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(err) => return Some(Err(anyhow::anyhow!("invalid unified log JSON: {err}"))),
    };
    let Some(obj) = val.as_object() else {
        return Some(Err(anyhow::anyhow!(
            "expected JSON object in unified log NDJSON line"
        )));
    };
    match obj.get("eventType").and_then(Value::as_str) {
        Some(ev_type) if ev_type != "logEvent" => return None,
        // `log show` ends its output with a `{"count":N,"finished":1}` summary record.
        None if !obj.contains_key("eventMessage") && !obj.contains_key("message") => return None,
        _ => {}
    }
    let message = obj
        .get("eventMessage")
        .or_else(|| obj.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let timestamp = obj
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let process = obj
        .get("process")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            obj.get("processImagePath")
                .and_then(Value::as_str)
                .and_then(|p| p.rsplit('/').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_default();

    let pid = obj
        .get("processID")
        .or_else(|| obj.get("pid"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);

    let subsystem = obj
        .get("subsystem")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    let category = obj
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    let level = obj
        .get("messageType")
        .or_else(|| obj.get("level"))
        .and_then(Value::as_str)
        .and_then(|s| LogLevel::parse(s).ok())
        .unwrap_or(LogLevel::Default);

    Some(Ok(StructuredLogEntry {
        timestamp,
        level,
        process,
        pid,
        subsystem,
        category,
        message,
    }))
}

fn entry_matches_process_or_bundle(entry: &StructuredLogEntry, opts: &LogFilterOptions) -> bool {
    let proc_flt = opts
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let bid_flt = opts
        .bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if proc_flt.is_none() && bid_flt.is_none() {
        return true;
    }

    let proc_match = proc_flt.is_some_and(|p| entry.process.eq_ignore_ascii_case(p));
    let bid_match = bid_flt.is_some_and(|bid| {
        subsystem_matches_prefix(&entry.subsystem, bid)
            || opts
                .bundle_process_name()
                .is_some_and(|exe| entry.process.eq_ignore_ascii_case(exe))
    });

    proc_match || bid_match
}

fn entry_matches_explicit_subsystems(entry: &StructuredLogEntry, subsystems: &[String]) -> bool {
    let active: Vec<&str> = subsystems
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if active.is_empty() {
        return true;
    }
    active
        .iter()
        .any(|wanted| subsystem_matches_prefix(&entry.subsystem, wanted))
}

fn same_log_signature(a: &StructuredLogEntry, b: &StructuredLogEntry) -> bool {
    a.level == b.level
        && a.process == b.process
        && a.subsystem == b.subsystem
        && a.category == b.category
        && a.message == b.message
}

/// Parse NDJSON unified logs, apply process/bundle/subsystem/level/noise filters, collapse
/// consecutive duplicates, and enforce `max_lines` tail retention.
pub fn parse_and_filter_unified_logs(ndjson: &str, opts: &LogFilterOptions) -> FilteredLogsResult {
    let mut total_parsed = 0usize;
    let mut malformed_lines = 0usize;
    let mut suppressed_noise_count = 0usize;
    let mut suppressed_level_count = 0usize;
    let mut suppressed_filter_count = 0usize;
    let mut collapsed_repeat_count = 0usize;
    let mut entries: Vec<CollapsedLogEntry> = Vec::new();

    let has_explicit_subsystems = opts.subsystems.iter().any(|s| !s.trim().is_empty());

    for line in ndjson.lines() {
        let Some(parsed) = parse_unified_log_ndjson_line(line) else {
            continue;
        };
        let entry = match parsed {
            Ok(e) => e,
            Err(_) => {
                malformed_lines += 1;
                continue;
            }
        };
        total_parsed += 1;

        if !entry_matches_process_or_bundle(&entry, opts)
            || !entry_matches_explicit_subsystems(&entry, &opts.subsystems)
        {
            suppressed_filter_count += 1;
            continue;
        }

        if entry.level < opts.min_level {
            suppressed_level_count += 1;
            continue;
        }

        let explicitly_requested_apple_sub =
            has_explicit_subsystems && entry_matches_explicit_subsystems(&entry, &opts.subsystems);
        if opts.hide_apple_noise
            && !opts.raw
            && !explicitly_requested_apple_sub
            && (is_apple_framework_noise(&entry) || is_app_process_framework_log(&entry, opts))
        {
            suppressed_noise_count += 1;
            continue;
        }

        if opts.dedupe_repeats
            && !opts.raw
            && let Some(last) = entries.last_mut()
            && same_log_signature(&last.entry, &entry)
        {
            last.repeat_count += 1;
            collapsed_repeat_count += 1;
            continue;
        }

        entries.push(CollapsedLogEntry {
            entry,
            repeat_count: 1,
        });
    }

    let truncated_count = if opts.max_lines > 0 && entries.len() > opts.max_lines {
        let drop_n = entries.len() - opts.max_lines;
        entries.drain(0..drop_n);
        drop_n
    } else {
        0
    };

    FilteredLogsResult {
        entries,
        total_parsed,
        malformed_lines,
        suppressed_noise_count,
        suppressed_level_count,
        suppressed_filter_count,
        collapsed_repeat_count,
        truncated_count,
        read_cap_dropped_lines: 0,
        raw_mode: opts.raw,
    }
}

/// Validate a lookback duration string accepted by Apple's `log show --last` (`30s`, `5m`, `1h`, `2d`).
pub fn validate_since_spec(spec: &str) -> Result<String> {
    let trimmed = spec.trim();
    if trimmed.len() < 2 {
        bail!(
            "invalid --since duration '{trimmed}'; expected a positive value with unit s, m, h, or d (e.g. 30s, 5m, 1h)"
        );
    }
    if trimmed.starts_with('-') {
        bail!("invalid --since duration '{trimmed}'; leading '-' is not allowed");
    }
    let unit = trimmed.as_bytes()[trimmed.len() - 1] as char;
    let num_part = &trimmed[..trimmed.len() - 1];
    if !num_part.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "invalid --since duration '{trimmed}'; expected digits followed by s, m, h, or d (e.g. 5m)"
        );
    }
    let val: u64 = num_part.parse().map_err(|_| {
        anyhow::anyhow!("invalid --since duration '{trimmed}'; numeric value overflowed")
    })?;
    if val == 0 {
        bail!("invalid --since duration '{trimmed}'; value must be greater than zero");
    }
    let unit_low = unit.to_ascii_lowercase();
    let mult: u64 = match unit_low {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => bail!("invalid --since duration unit '{unit}' in '{trimmed}'; expected s, m, h, or d"),
    };
    let total_secs = val
        .checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("--since duration '{trimmed}' exceeds maximum range"))?;
    if total_secs > MAX_SINCE_SECS {
        bail!("--since duration '{trimmed}' exceeds maximum allowed window of 30d");
    }
    Ok(format!("{val}{unit_low}"))
}

/// Safely escape a string value for embedding inside an NSPredicate double-quoted literal.
pub fn escape_predicate_string(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("predicate filter value must not be empty");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("predicate filter value must not contain control characters or newlines");
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Build a safe Apple `NSPredicate` expression for `log show` / `log stream` from [`LogFilterOptions`].
pub fn build_sim_log_predicate(opts: &LogFilterOptions) -> Result<Option<String>> {
    let mut clauses: Vec<String> = Vec::new();

    let mut target_terms: Vec<String> = Vec::new();
    if let Some(proc_raw) = opts
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let escaped = escape_predicate_string(proc_raw)?;
        target_terms.push(format!("process == \"{escaped}\""));
    }
    if let Some(bid_raw) = opts
        .bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let escaped_bid = escape_predicate_string(bid_raw)?;
        target_terms.push(format!("subsystem BEGINSWITH \"{escaped_bid}\""));
        if opts
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
            && let Some(exe) = opts.bundle_process_name()
        {
            let escaped_exec = escape_predicate_string(exe)?;
            target_terms.push(format!("process == \"{escaped_exec}\""));
        }
    }
    if !target_terms.is_empty() {
        if target_terms.len() == 1 {
            clauses.push(target_terms.remove(0));
        } else {
            clauses.push(format!("({})", target_terms.join(" OR ")));
        }
    }

    let mut sub_terms: Vec<String> = Vec::new();
    for raw_sub in &opts.subsystems {
        let trimmed = raw_sub.trim();
        if trimmed.is_empty() {
            continue;
        }
        let escaped = escape_predicate_string(trimmed)?;
        sub_terms.push(format!("subsystem BEGINSWITH \"{escaped}\""));
    }
    if !sub_terms.is_empty() {
        if sub_terms.len() == 1 {
            clauses.push(sub_terms.remove(0));
        } else {
            clauses.push(format!("({})", sub_terms.join(" OR ")));
        }
    }

    if clauses.is_empty() {
        Ok(None)
    } else {
        Ok(Some(clauses.join(" AND ")))
    }
}

/// Construct validated `xcrun simctl spawn <udid> log show ...` argv for a snapshot log fetch.
pub fn build_sim_log_args(udid: &str, opts: &LogFilterOptions) -> Result<Vec<String>> {
    let clean_udid = validate_explicit_sim_udid(udid)?.to_ascii_uppercase();
    let since = validate_since_spec(&opts.since_spec)?;
    let predicate = build_sim_log_predicate(opts)?;

    let mut args = vec![
        "simctl".to_string(),
        "spawn".to_string(),
        clean_udid,
        "log".to_string(),
        "show".to_string(),
        "--last".to_string(),
        since,
        "--style".to_string(),
        "ndjson".to_string(),
    ];
    if opts.min_level <= LogLevel::Info {
        args.push("--info".to_string());
    }
    if opts.min_level == LogLevel::Debug {
        args.push("--debug".to_string());
    }
    if let Some(pred) = predicate {
        args.push("--predicate".to_string());
        args.push(pred);
    }
    Ok(args)
}

/// Construct validated `xcrun simctl spawn <udid> log stream ...` argv for live streaming (`--follow`).
pub fn build_sim_log_stream_args(udid: &str, opts: &LogFilterOptions) -> Result<Vec<String>> {
    let clean_udid = validate_explicit_sim_udid(udid)?.to_ascii_uppercase();
    let predicate = build_sim_log_predicate(opts)?;

    let stream_level = match opts.min_level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Default | LogLevel::Error | LogLevel::Fault => "default",
    };

    let mut args = vec![
        "simctl".to_string(),
        "spawn".to_string(),
        clean_udid,
        "log".to_string(),
        "stream".to_string(),
        "--style".to_string(),
        "ndjson".to_string(),
        "--level".to_string(),
        stream_level.to_string(),
    ];
    if let Some(pred) = predicate {
        args.push("--predicate".to_string());
        args.push(pred);
    }
    Ok(args)
}

#[cfg(target_os = "macos")]
fn read_bounded_stream<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(cap as u64).read_to_end(&mut buf);
    // Drain any excess bytes without storing them so the child never blocks on a full pipe.
    let mut discard = [0u8; 4096];
    while let Ok(n) = reader.read(&mut discard) {
        if n == 0 {
            break;
        }
    }
    buf
}

/// Read `reader` to the end keeping at most the last `cap` bytes, cut at a line start. Returns
/// the kept bytes and how many lines before them were dropped. `log show` prints oldest first,
/// so the kept lines are the newest ones.
pub fn read_newest_lines_bounded<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, usize) {
    let mut buf: Vec<u8> = Vec::new();
    let mut dropped_lines = 0usize;
    // Whether bytes were dropped and the kept bytes start mid-line.
    let mut starts_mid_line = false;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut trim = |buf: &mut Vec<u8>, keep: usize| {
        if buf.len() > keep {
            let cut = buf.len() - keep;
            dropped_lines += buf[..cut].iter().filter(|&&b| b == b'\n').count();
            starts_mid_line = buf[cut - 1] != b'\n';
            buf.drain(..cut);
        }
    };
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                // Trim in batches so the drain cost stays linear in the input size.
                if buf.len() >= cap.saturating_mul(2).max(chunk.len()) {
                    trim(&mut buf, cap);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    trim(&mut buf, cap);
    if starts_mid_line {
        // The first kept bytes may be the tail of a dropped line: drop through its newline.
        match buf.iter().position(|&b| b == b'\n') {
            Some(nl) => {
                buf.drain(..=nl);
                dropped_lines += 1;
            }
            None => {
                dropped_lines += usize::from(!buf.is_empty());
                buf.clear();
            }
        }
    }
    (buf, dropped_lines)
}

/// Run a bounded `xcrun simctl spawn <udid> log show` snapshot on macOS and return denoised,
/// structured logs. Returns an explicit error on non-macOS hosts.
pub fn fetch_sim_logs_snapshot(
    udid: &str,
    opts: &LogFilterOptions,
    timeout: Option<Duration>,
) -> Result<FilteredLogsResult> {
    let args = build_sim_log_args(udid, opts)?;

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (args, timeout);
        bail!("Simulator unified logs (`xcrun simctl spawn log show`) require macOS");
    }

    #[cfg(target_os = "macos")]
    {
        let budget = timeout.unwrap_or(DEFAULT_LOG_FETCH_TIMEOUT);
        let mut child = Command::new("/usr/bin/xcrun")
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .context("spawning xcrun simctl spawn log show")?;

        let stdout_pipe = child
            .stdout
            .take()
            .context("capturing stdout from simctl spawn log show")?;
        let stderr_pipe = child
            .stderr
            .take()
            .context("capturing stderr from simctl spawn log show")?;

        let out_handle = std::thread::spawn(move || {
            read_newest_lines_bounded(stdout_pipe, MAX_LOG_STDOUT_BYTES)
        });
        let err_handle =
            std::thread::spawn(move || read_bounded_stream(stderr_pipe, MAX_LOG_STDERR_BYTES));

        let deadline = Instant::now() + budget;
        let status = loop {
            if let Some(st) = child.try_wait().context("polling simctl log show child")? {
                break st;
            }
            if Instant::now() >= deadline {
                let pgid = child.id() as libc::pid_t;
                if pgid > 0 {
                    // Kill the entire process group (xcrun + simctl + log grandchildren) so hung
                    // descendants release stdout/stderr pipes promptly before joining readers.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                bail!(
                    "simctl spawn log show timed out after {} ms on {udid}",
                    budget.as_millis()
                );
            }
            crate::lease::wait_briefly(Duration::from_millis(20));
        };

        let (stdout_bytes, read_cap_dropped_lines) = out_handle.join().unwrap_or_default();
        let stderr_bytes = err_handle.join().unwrap_or_default();

        if !status.success() {
            bail!(
                "simctl spawn log show failed on {udid} (exit {:?}): {}",
                status.code(),
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }

        let ndjson = String::from_utf8_lossy(&stdout_bytes);
        let mut result = parse_and_filter_unified_logs(&ndjson, opts);
        result.read_cap_dropped_lines = read_cap_dropped_lines;
        Ok(result)
    }
}

fn format_compact_timestamp(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "--:--:--.---".to_string();
    }
    // Extract `HH:MM:SS.mmm` from `YYYY-MM-DD HH:MM:SS.ffffff+ZZZZ`, `... UTC`, or ISO-8601 `...T...`.
    // Prefer `' '` before `'T'` (requiring a leading digit on the time token) so timezone suffixes
    // like `UTC` or `PST` in space-separated timestamps are never mis-split on `'T'`.
    let time_part = trimmed
        .split_once(' ')
        .filter(|(_, t)| t.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .or_else(|| {
            trimmed
                .split_once('T')
                .filter(|(_, t)| t.as_bytes().first().is_some_and(u8::is_ascii_digit))
        })
        .map(|(_, t)| t)
        .unwrap_or(trimmed);
    let clean: String = time_part
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ':' || *c == '.')
        .collect();
    if let Some((hms, frac)) = clean.split_once('.') {
        let ms: String = frac.chars().take(3).collect();
        return format!("{hms}.{ms:0<3}");
    }
    if clean.len() >= 8 {
        clean
    } else {
        trimmed.to_string()
    }
}

/// Render denoised unified logs with aligned timestamps, compact level tags, subsystem/category,
/// repeat counters, optional attached crash one-liner, and honest noise-suppression footer.
pub fn render_logs_human(result: &FilteredLogsResult, crash_one_liner: Option<&str>) -> String {
    let mut out = String::new();

    if result.entries.is_empty() {
        out.push_str("(no matching log entries)\n");
    } else {
        let mut source_labels: Vec<String> = Vec::with_capacity(result.entries.len());
        let mut max_source_len = 0usize;
        for item in &result.entries {
            let e = &item.entry;
            let proc_name = if e.process.is_empty() {
                "process"
            } else {
                e.process.as_str()
            };
            let label = match (e.subsystem.is_empty(), e.category.is_empty()) {
                (true, true) => proc_name.to_string(),
                (false, true) => format!("{proc_name} ({})", e.subsystem),
                (false, false) => format!("{proc_name} ({}/{})", e.subsystem, e.category),
                (true, false) => format!("{proc_name} ({})", e.category),
            };
            max_source_len = max_source_len.max(label.len()).min(44);
            source_labels.push(label);
        }

        for (item, label) in result.entries.iter().zip(source_labels.iter()) {
            let e = &item.entry;
            let ts = format_compact_timestamp(&e.timestamp);
            let tag = e.level.short_tag();
            let repeat_suffix = if item.repeat_count > 1 {
                format!(" (repeated {}x)", item.repeat_count)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "{ts} {tag} {:<width$}  {}{repeat_suffix}\n",
                label,
                e.message,
                width = max_source_len
            ));
        }
    }

    if let Some(crash) = crash_one_liner.map(str::trim).filter(|s| !s.is_empty()) {
        out.push('\n');
        out.push_str(crash);
        out.push('\n');
    }

    let mut footer_parts: Vec<String> = Vec::new();
    if result.suppressed_noise_count > 0 {
        footer_parts.push(format!(
            "filtered {} Apple framework lines",
            result.suppressed_noise_count
        ));
    }
    if result.collapsed_repeat_count > 0 {
        footer_parts.push(format!(
            "collapsed {} duplicate lines",
            result.collapsed_repeat_count
        ));
    }
    if result.truncated_count > 0 {
        footer_parts.push(format!(
            "showing last {} lines ({} older omitted)",
            result.entries.len(),
            result.truncated_count
        ));
    }
    if result.read_cap_dropped_lines > 0 {
        footer_parts.push(format!(
            "log output passed the {} MiB read cap: {} older lines dropped before filtering (narrow --since or add --bundle-id)",
            MAX_LOG_STDOUT_BYTES / (1024 * 1024),
            result.read_cap_dropped_lines
        ));
    }
    if result.malformed_lines > 0 {
        footer_parts.push(format!(
            "{} malformed lines skipped",
            result.malformed_lines
        ));
    }
    if !footer_parts.is_empty() {
        let hint = if result.suppressed_noise_count > 0 && !result.raw_mode {
            "; pass --raw to show all"
        } else {
            ""
        };
        out.push_str(&format!("[{}{hint}]\n", footer_parts.join("; ")));
    }

    out
}

#[cfg(test)]
#[path = "logs_tests.rs"]
mod logs_tests;
