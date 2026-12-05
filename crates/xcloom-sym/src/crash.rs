//! Auto-discovering crash report scanner, UUID-matched dSYM resolver, root-cause classifier,
//! and terminal card renderer built on top of [`DsymIndex::symbolicate_ips_crash`].

use crate::ips::{
    frame_text_lines, looks_like_apple_text_crash, parse_v1_binary_image_line, source_suffix,
};
use crate::{
    format_hyphenated_uuid_32, norm_uuid, DsymIndex, SourceFrame, SymbolicatedCrashReport,
    SymbolicatedLocation,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use xcloom_core::config::home_dir;
use xcloom_core::macho::{is_macho_or_fat_file, parse_macho_uuids};

/// Default per-file bounded read cap for crash report inspection (8 MiB).
pub const DEFAULT_CRASH_READ_CAP_BYTES: usize = 8 * 1024 * 1024;
/// Default recursion depth cap when scanning search roots for matching dSYMs.
pub const DEFAULT_DSYM_SCAN_MAX_DEPTH: usize = 8;
/// Default total filesystem entry budget when scanning search roots for matching dSYMs.
pub const DEFAULT_DSYM_SCAN_MAX_ENTRIES: usize = 25_000;
/// Maximum number of entries inspected inside a single crash report directory.
const MAX_CRASH_DIR_ENTRIES: usize = 4_096;

/// Options controlling [`discover_crash_reports`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashDiscoveryOptions {
    /// Directories to scan. When empty, [`default_diagnostic_reports_dirs`] is used.
    #[serde(default)]
    pub search_dirs: Vec<PathBuf>,
    /// Case-insensitive filter matched against `app_name` or report filename.
    #[serde(default)]
    pub app_filter: Option<String>,
    /// Case-insensitive filter matched against `bundle_id`.
    #[serde(default)]
    pub bundle_id_filter: Option<String>,
    /// Keep only crash reports captured at or after `since_unix`: the report's own capture time
    /// when it has one, else the file modification time (which later reads can move forward).
    #[serde(default)]
    pub since_unix: Option<u64>,
    /// Keep only crashes from processes that ran in this iOS Simulator (case-insensitive UDID).
    #[serde(default)]
    pub simulator_udid_filter: Option<String>,
    /// Maximum number of newest crash reports to return (`None` = all matches).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Bounded per-file read cap in bytes (`0` defaults to [`DEFAULT_CRASH_READ_CAP_BYTES`]).
    #[serde(default = "default_crash_read_cap")]
    pub max_read_bytes: usize,
    /// Also scan non-symlink `Retired/` subdirectories under each search root.
    #[serde(default = "default_true")]
    pub include_retired: bool,
    /// Keep only crashes of app bundles (a bundle ID outside `com.apple.`), dropping system
    /// daemons and command-line tools. `xcloom crash latest` sets this when no filter is given.
    #[serde(default)]
    pub apps_only: bool,
}

fn default_crash_read_cap() -> usize {
    DEFAULT_CRASH_READ_CAP_BYTES
}

fn default_true() -> bool {
    true
}

impl Default for CrashDiscoveryOptions {
    fn default() -> Self {
        Self {
            search_dirs: Vec::new(),
            app_filter: None,
            bundle_id_filter: None,
            since_unix: None,
            simulator_udid_filter: None,
            limit: None,
            max_read_bytes: DEFAULT_CRASH_READ_CAP_BYTES,
            include_retired: true,
            apps_only: false,
        }
    }
}

/// Lightweight metadata extracted from an `.ips` or `.crash` report without full stack decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashReportHeader {
    pub app_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub modified_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_subtype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// UDID of the iOS Simulator the process ran in (`None` for host processes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator_udid: Option<String>,
    pub file_path: PathBuf,
    pub size_bytes: u64,
}

impl CrashReportHeader {
    /// `true` for app bundles outside Apple's `com.apple.` namespace.
    pub fn is_third_party_app(&self) -> bool {
        self.bundle_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|b| !b.is_empty() && !b.to_ascii_lowercase().starts_with("com.apple."))
    }

    /// Unix time of the crash from the report's own timestamp (`2026-11-23 15:18:58.7143 +0700`
    /// or `2026-11-23 08:18:58Z`), or `None` when the report has none or it does not parse.
    pub fn captured_unix(&self) -> Option<u64> {
        let ts = self.timestamp.as_deref()?.trim();
        let ts = match ts.strip_suffix('Z') {
            Some(utc) => format!("{} +0000", utc.trim_end()),
            None => ts.to_string(),
        };
        chrono::DateTime::parse_from_str(&ts, "%Y-%m-%d %H:%M:%S%.f %z")
            .ok()
            .and_then(|t| u64::try_from(t.timestamp()).ok())
    }

    /// Unix time used to order reports and where it came from: the report's own timestamp
    /// ([`Self::captured_unix`], `"report_timestamp"`), or the file's modification time
    /// (`"file_mtime"`) when the report has none. Copying or syncing reports rewrites mtimes, so
    /// they are only a fallback.
    pub fn sort_time(&self) -> (u64, &'static str) {
        match self.captured_unix() {
            Some(t) => (t, CRASH_TIME_REPORT),
            None => (self.modified_unix, CRASH_TIME_FILE_MTIME),
        }
    }

    /// [`Self::sort_time`] in this machine's local time zone (`2026-11-25 07:30:00 +0700`), so
    /// reports written in different zones read in the order they are listed.
    pub fn sort_time_local(&self) -> String {
        use chrono::TimeZone;
        let secs = i64::try_from(self.sort_time().0).unwrap_or(i64::MAX);
        chrono::Local
            .timestamp_opt(secs, 0)
            .single()
            .map(|t| t.format("%Y-%m-%d %H:%M:%S %z").to_string())
            .unwrap_or_else(|| "-".to_string())
    }
}

/// [`CrashReportHeader::sort_time`] source: the report's `timestamp` / `captureTime` field.
pub const CRASH_TIME_REPORT: &str = "report_timestamp";
/// [`CrashReportHeader::sort_time`] source: the file's modification time.
pub const CRASH_TIME_FILE_MTIME: &str = "file_mtime";

fn is_uuid_shaped(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// UDID of the iOS Simulator a crashed process ran in, found in its coalition name
/// (`com.apple.CoreSimulator.SimDevice.<UDID>`) or a path under `CoreSimulator/Devices/<UDID>/`.
pub fn simulator_udid_from_crash_text(raw: &str) -> Option<String> {
    for marker in ["CoreSimulator.SimDevice.", "/CoreSimulator/Devices/"] {
        for (idx, _) in raw.match_indices(marker) {
            let start = idx + marker.len();
            if let Some(cand) = raw.get(start..start + 36)
                && is_uuid_shaped(cand)
            {
                return Some(cand.to_ascii_uppercase());
            }
        }
    }
    None
}

/// One Mach-O binary image referenced by an `.ips` or `.crash` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashImageRef {
    pub name: String,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub is_system_image: bool,
}

/// Options controlling [`discover_matching_dsyms`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsymDiscoveryOptions {
    /// Explicit `--dsym` files or directories searched first with highest priority.
    #[serde(default)]
    pub extra_dsym_paths: Vec<PathBuf>,
    /// Additional roots to scan (DerivedData, Archives, XCLoom caches). When empty and
    /// `use_default_roots` is `true`, [`default_dsym_search_roots`] is used.
    #[serde(default)]
    pub search_roots: Vec<PathBuf>,
    /// Whether to include [`default_dsym_search_roots`] when `search_roots` is empty.
    #[serde(default = "default_true")]
    pub use_default_roots: bool,
    /// Maximum directory recursion depth per root (`0` defaults to [`DEFAULT_DSYM_SCAN_MAX_DEPTH`]).
    #[serde(default = "default_dsym_max_depth")]
    pub max_depth: usize,
    /// Maximum filesystem entries inspected across all roots (`0` defaults to [`DEFAULT_DSYM_SCAN_MAX_ENTRIES`]).
    #[serde(default = "default_dsym_max_entries")]
    pub max_entries: usize,
}

fn default_dsym_max_depth() -> usize {
    DEFAULT_DSYM_SCAN_MAX_DEPTH
}

fn default_dsym_max_entries() -> usize {
    DEFAULT_DSYM_SCAN_MAX_ENTRIES
}

impl Default for DsymDiscoveryOptions {
    fn default() -> Self {
        Self {
            extra_dsym_paths: Vec::new(),
            search_roots: Vec::new(),
            use_default_roots: true,
            max_depth: DEFAULT_DSYM_SCAN_MAX_DEPTH,
            max_entries: DEFAULT_DSYM_SCAN_MAX_ENTRIES,
        }
    }
}

/// Serializable provenance summary from UUID-matched dSYM discovery.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DsymDiscoveryReport {
    pub matched_uuids: Vec<String>,
    pub missing_uuids: Vec<String>,
    pub searched_roots: Vec<PathBuf>,
    pub loaded_dsym_paths: Vec<PathBuf>,
    pub entries_scanned: usize,
    pub truncated: bool,
}

/// Result of [`discover_matching_dsyms`], bundling the lazy [`DsymIndex`] with exact provenance.
pub struct DsymDiscoveryResult {
    pub index: DsymIndex,
    pub matched_uuids: Vec<String>,
    pub missing_uuids: Vec<String>,
    pub searched_roots: Vec<PathBuf>,
    pub loaded_dsym_paths: Vec<PathBuf>,
    pub entries_scanned: usize,
    pub truncated: bool,
}

impl DsymDiscoveryResult {
    /// Convert the provenance fields into a serializable [`DsymDiscoveryReport`].
    pub fn provenance(&self) -> DsymDiscoveryReport {
        DsymDiscoveryReport {
            matched_uuids: self.matched_uuids.clone(),
            missing_uuids: self.missing_uuids.clone(),
            searched_roots: self.searched_roots.clone(),
            loaded_dsym_paths: self.loaded_dsym_paths.clone(),
            entries_scanned: self.entries_scanned,
            truncated: self.truncated,
        }
    }
}

/// Concrete crash root-cause categories classified from exception metadata and stack frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashRootCauseKind {
    SwiftForceUnwrapOrFatalError,
    SwiftArrayBoundsOrOverflow,
    SwiftConcurrencyActorTrap,
    ObjCUnrecognizedSelector,
    ObjCException,
    WatchdogTimeout0x8badf00d,
    BackgroundFileLock0xdead10cc,
    DyldMissingLibrary,
    NullPointerOrMemoryAccess,
    Unknown,
}

impl CrashRootCauseKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SwiftForceUnwrapOrFatalError => "Swift force-unwrap or fatalError",
            Self::SwiftArrayBoundsOrOverflow => "Swift array bounds or arithmetic overflow",
            Self::SwiftConcurrencyActorTrap => "Swift Concurrency actor isolation trap",
            Self::ObjCUnrecognizedSelector => "Objective-C unrecognized selector",
            Self::ObjCException => "Uncaught Objective-C exception",
            Self::WatchdogTimeout0x8badf00d => "Watchdog timeout (0x8badf00d)",
            Self::BackgroundFileLock0xdead10cc => "Background file lock held (0xdead10cc)",
            Self::DyldMissingLibrary => "Dynamic linker missing library or symbol",
            Self::NullPointerOrMemoryAccess => "Invalid memory access / null pointer dereference",
            Self::Unknown => "Unclassified crash",
        }
    }
}

/// Actionable root-cause diagnosis for humans and coding agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashRootCause {
    pub kind: CrashRootCauseKind,
    pub summary: String,
    pub next_step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_message: Option<String>,
}

/// Topmost application (non-Apple-system) frame on the crashing thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashAppFrame {
    pub frame_index: usize,
    pub image_name: String,
    pub symbol: String,
    pub symbol_offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub resolved: bool,
    pub inlined: bool,
    /// The frame's address as the report gives it (`0x1a0001234`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

impl CrashAppFrame {
    /// Short `File.swift:line` location when DWARF or report source info names a real source
    /// file (`<compiler-generated>` is not one).
    pub fn short_location(&self) -> Option<String> {
        let file = self
            .file
            .as_ref()
            .filter(|f| !f.ends_with("<compiler-generated>"));
        match (file, self.line) {
            (Some(f), Some(l)) => {
                let leaf = f.rsplit('/').next().unwrap_or(f);
                Some(format!("{leaf}:{l}"))
            }
            (Some(f), None) => Some(f.rsplit('/').next().unwrap_or(f).to_string()),
            _ => None,
        }
    }
}

/// Full analyzed crash report combining symbolication, root-cause classification, app frame,
/// and exact dSYM provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashAnalysisReport {
    pub app_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_subtype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<PathBuf>,
    /// UDID of the iOS Simulator the process ran in (`None` for host processes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator_udid: Option<String>,
    pub root_cause: CrashRootCause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_app_frame: Option<CrashAppFrame>,
    pub app_images: Vec<CrashImageRef>,
    /// Binary image paths (`name -> path`) retained across all referenced images (including Apple
    /// system frameworks) so renderers can classify path-only Apple frameworks accurately.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub image_paths: BTreeMap<String, String>,
    pub matched_app_dsyms: Vec<String>,
    pub missing_app_dsyms: Vec<CrashImageRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsym_discovery: Option<DsymDiscoveryReport>,
    pub symbolicated: SymbolicatedCrashReport,
}

/// Default directories scanned for macOS/iOS Simulator crash reports.
///
/// Respects `XCLOOM_DIAGNOSTIC_REPORTS_DIR` when set; otherwise defaults to
/// `~/Library/Logs/DiagnosticReports` on macOS.
pub fn default_diagnostic_reports_dirs() -> Vec<PathBuf> {
    if let Ok(custom) = std::env::var("XCLOOM_DIAGNOSTIC_REPORTS_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return vec![PathBuf::from(trimmed)];
        }
    }
    #[cfg(target_os = "macos")]
    {
        vec![home_dir()
            .join("Library")
            .join("Logs")
            .join("DiagnosticReports")]
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Default local roots searched for UUID-matched `.dSYM` bundles and unstripped Mach-O binaries.
pub fn default_dsym_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = home_dir();
    #[cfg(target_os = "macos")]
    {
        roots.push(
            home.join("Library")
                .join("Developer")
                .join("Xcode")
                .join("DerivedData"),
        );
        roots.push(
            home.join("Library")
                .join("Developer")
                .join("Xcode")
                .join("Archives"),
        );
    }
    let cache_root = xcloom_core::cache_root::cache_root();
    let home_cache = xcloom_core::cache_root::home_state_dir_in(&home);
    if cache_root != home_cache {
        roots.push(cache_root);
    }
    roots.push(home_cache);
    if let Ok(cwd) = std::env::current_dir() {
        let local_xcloom = cwd.join(".xcloom");
        if local_xcloom.is_dir() {
            roots.push(local_xcloom);
        }
    }
    roots.retain(|p| p.is_dir());
    roots
}

/// Safely read a regular crash report file with a bounded byte cap (defaulting to
/// [`DEFAULT_CRASH_READ_CAP_BYTES`] = 8 MiB when `cap_bytes == 0`), refusing symlinks,
/// FIFOs, sockets, and other non-regular files via `O_NOFOLLOW | O_NONBLOCK` + `fstat`.
pub fn read_crash_file_bounded(path: &Path, cap_bytes: usize) -> Result<(String, u64)> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat crash report {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!("refusing non-regular or symlink file {}", path.display());
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let fd_meta = file
        .metadata()
        .with_context(|| format!("fstat crash report {}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        bail!("refusing non-regular file {}", path.display());
    }
    let size_bytes = fd_meta.len();
    let limit = if cap_bytes == 0 {
        DEFAULT_CRASH_READ_CAP_BYTES
    } else {
        cap_bytes
    };
    let mut buf = Vec::with_capacity((size_bytes as usize).min(limit).min(256 * 1024));
    file.take(limit as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok((String::from_utf8_lossy(&buf).into_owned(), size_bytes))
}

fn read_bounded_utf8(path: &Path, cap_bytes: usize) -> Result<(String, u64)> {
    read_crash_file_bounded(path, cap_bytes)
}

fn mtime_unix_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_crash_report_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ips") || ext.eq_ignore_ascii_case("crash"))
}

/// Split raw `.ips` text into `(optional_line1_json_header, optional_v2_json_body, raw_body_str)`.
fn split_ips_parts(raw: &str) -> (Option<Value>, Option<Value>, &str) {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return (None, None, "");
    }
    if trimmed.starts_with('{')
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return (None, Some(v), trimmed);
    }
    if let Some((first_line, rest)) = trimmed.split_once('\n') {
        let first_trim = first_line.trim();
        let rest_trim = rest.trim();
        if first_trim.starts_with('{')
            && let Ok(hdr) = serde_json::from_str::<Value>(first_trim)
            && hdr.is_object()
        {
            if rest_trim.starts_with('{') {
                let body = serde_json::from_str::<Value>(rest_trim)
                    .ok()
                    .filter(|v| v.is_object());
                return (Some(hdr), body, rest_trim);
            }
            return (Some(hdr), None, rest_trim);
        }
    }
    (None, None, trimmed)
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn format_v2_os_version(hdr: Option<&Value>, body: Option<&Value>) -> Option<String> {
    if let Some(os) = body.and_then(|b| b.get("osVersion")) {
        if let Some(s) = os.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
        let train = non_empty_str(os.get("train"));
        let build = non_empty_str(os.get("build"));
        match (train, build) {
            (Some(t), Some(b)) => return Some(format!("{t} ({b})")),
            (Some(t), None) => return Some(t),
            (None, Some(b)) => return Some(b),
            (None, None) => {}
        }
    }
    non_empty_str(hdr.and_then(|h| h.get("os_version")))
}

fn format_v2_termination(body: &Value) -> Option<String> {
    let term = body.get("termination")?;
    let mut parts: Vec<String> = Vec::new();
    if let Some(ns) = non_empty_str(term.get("namespace")) {
        parts.push(format!("Namespace {ns}"));
    }
    if let Some(code) = term.get("code") {
        if let Some(n) = code.as_u64() {
            parts.push(format!("Code 0x{n:x}"));
        } else if let Some(s) = code.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            parts.push(format!("Code {s}"));
        }
    }
    if let Some(ind) = non_empty_str(term.get("indicator")) {
        parts.push(ind);
    }
    if let Some(reasons) = term.get("reasons").and_then(Value::as_array) {
        for r in reasons.iter().filter_map(Value::as_str).take(2) {
            let trimmed = r.trim();
            if !trimmed.is_empty() && !parts.iter().any(|p| p.contains(trimmed)) {
                parts.push(trimmed.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn split_v1_exception_type_and_signal(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some((lhs, rhs)) = trimmed.split_once('(') {
        let etype = lhs.trim();
        let sig = rhs.trim().trim_end_matches(')').trim();
        return (
            (!etype.is_empty()).then(|| etype.to_string()),
            (!sig.is_empty()).then(|| sig.to_string()),
        );
    }
    (Some(trimmed.to_string()), None)
}

fn extract_json_object_slice_lightweight<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = raw[search_from..].find(&needle) {
        let key_end = search_from + rel + needle.len();
        let after_key = &raw[key_end..];
        let trimmed_ws = after_key.trim_start();
        if let Some(after_colon) = trimmed_ws.strip_prefix(':') {
            let after_colon_ws = after_colon.trim_start();
            if after_colon_ws.starts_with('{') {
                let obj_start = raw.len() - after_colon_ws.len();
                let mut depth = 0usize;
                let mut in_string = false;
                let mut escaped = false;
                for (off, ch) in raw[obj_start..].char_indices() {
                    if in_string {
                        if escaped {
                            escaped = false;
                        } else if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            in_string = false;
                        }
                    } else {
                        match ch {
                            '"' => in_string = true,
                            '{' => depth += 1,
                            '}' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    return Some(&raw[obj_start..obj_start + off + 1]);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                // Truncated inside the target JSON object: return the partial object slice.
                return Some(&raw[obj_start..]);
            }
        }
        search_from = key_end;
    }
    None
}

fn extract_json_string_field_lightweight(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start();
    let after_colon = rest.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_quote.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return (!out.trim().is_empty()).then_some(out);
        } else {
            out.push(ch);
        }
        if out.len() > 256 {
            break;
        }
    }
    None
}

/// Extract lightweight metadata from a raw `.ips` v1/v2 or `.crash` report string.
pub fn extract_crash_header(
    raw: &str,
    file_path: &Path,
    size_bytes: u64,
    modified_unix: u64,
) -> Option<CrashReportHeader> {
    let (hdr_val, body_val, body_str) = split_ips_parts(raw);
    if hdr_val.is_none() && body_val.is_none() && !looks_like_apple_text_crash(body_str) {
        return None;
    }

    if let Some(ref body) = body_val {
        let app_name = non_empty_str(body.get("procName"))
            .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("app_name"))))
            .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("name"))))
            .or_else(|| non_empty_str(body.get("coalitionName")))
            .or_else(|| {
                non_empty_str(body.get("procPath"))
                    .and_then(|p| p.rsplit('/').next().map(str::to_string))
            })
            .unwrap_or_else(|| {
                file_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string()
            });

        let bundle_id = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("bundleID")))
            .or_else(|| non_empty_str(body.get("bundleID")))
            .or_else(|| {
                non_empty_str(
                    body.get("bundleInfo")
                        .and_then(|b| b.get("CFBundleIdentifier")),
                )
            })
            .or_else(|| {
                // A simulator daemon's coalition is its device (`...SimDevice.<UDID>`), not a bundle.
                non_empty_str(body.get("coalitionName"))
                    .filter(|c| c.contains('.') && !c.contains("CoreSimulator.SimDevice."))
            });

        let timestamp = non_empty_str(body.get("captureTime"))
            .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("timestamp"))));
        let exception_type = non_empty_str(body.get("exception").and_then(|e| e.get("type")));
        let exception_signal = non_empty_str(body.get("exception").and_then(|e| e.get("signal")));
        let exception_subtype = non_empty_str(body.get("exception").and_then(|e| e.get("subtype")))
            .or_else(|| non_empty_str(body.get("exception").and_then(|e| e.get("codes"))));
        let termination_reason = format_v2_termination(body);
        let os_version = format_v2_os_version(hdr_val.as_ref(), Some(body));
        let pid = body
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok());

        return Some(CrashReportHeader {
            app_name,
            bundle_id,
            timestamp,
            modified_unix,
            exception_type,
            exception_signal,
            exception_subtype,
            termination_reason,
            os_version,
            pid,
            simulator_udid: simulator_udid_from_crash_text(raw),
            file_path: file_path.to_path_buf(),
            size_bytes,
        });
    }

    // Truncated v2 JSON body with valid line-1 JSON metadata header
    if let Some(ref hdr) = hdr_val
        && body_str.starts_with('{')
    {
        let app_name = non_empty_str(hdr.get("app_name"))
            .or_else(|| non_empty_str(hdr.get("name")))
            .or_else(|| extract_json_string_field_lightweight(body_str, "procName"))
            .unwrap_or_else(|| "App".to_string());
        let bundle_id = non_empty_str(hdr.get("bundleID"))
            .or_else(|| extract_json_string_field_lightweight(body_str, "CFBundleIdentifier"));
        let timestamp = non_empty_str(hdr.get("timestamp"))
            .or_else(|| extract_json_string_field_lightweight(body_str, "captureTime"));
        let os_version = format_v2_os_version(Some(hdr), None);
        let exc_slice = extract_json_object_slice_lightweight(body_str, "exception");
        let exception_type =
            exc_slice.and_then(|s| extract_json_string_field_lightweight(s, "type"));
        let exception_signal =
            exc_slice.and_then(|s| extract_json_string_field_lightweight(s, "signal"));
        let exception_subtype = exc_slice
            .and_then(|s| extract_json_string_field_lightweight(s, "subtype"))
            .or_else(|| exc_slice.and_then(|s| extract_json_string_field_lightweight(s, "codes")));
        return Some(CrashReportHeader {
            app_name,
            bundle_id,
            timestamp,
            modified_unix,
            exception_type,
            exception_signal,
            exception_subtype,
            termination_reason: None,
            os_version,
            pid: None,
            simulator_udid: simulator_udid_from_crash_text(raw),
            file_path: file_path.to_path_buf(),
            size_bytes,
        });
    }

    // Classic `.ips` v1 / `.crash` plain text
    let mut app_name = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("app_name")))
        .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("name"))))
        .unwrap_or_default();
    let mut bundle_id = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("bundleID")));
    let mut timestamp = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("timestamp")));
    let mut exception_type = None;
    let mut exception_signal = None;
    let mut exception_subtype = None;
    let mut termination_reason = None;
    let mut os_version = format_v2_os_version(hdr_val.as_ref(), None);
    let mut pid = None;

    for raw_line in body_str.lines().take(120) {
        let line = raw_line.trim();
        if line.starts_with("Thread 0") || line.starts_with("Binary Images:") {
            break;
        }
        if let Some(rest) = line.strip_prefix("Process:") {
            let proc_raw = rest.trim();
            if let Some((name_part, pid_part)) = proc_raw.rsplit_once('[') {
                let clean = name_part.trim();
                if !clean.is_empty() {
                    app_name = clean.to_string();
                }
                let pid_digits: String = pid_part
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(p) = pid_digits.parse::<u32>() {
                    pid = Some(p);
                }
            } else if !proc_raw.is_empty() {
                app_name = proc_raw.to_string();
            }
        } else if let Some(rest) = line.strip_prefix("Identifier:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                bundle_id = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Date/Time:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                timestamp = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("OS Version:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                os_version = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Exception Type:") {
            let (et, sig) = split_v1_exception_type_and_signal(rest);
            exception_type = et;
            exception_signal = sig;
        } else if let Some(rest) = line.strip_prefix("Exception Subtype:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                exception_subtype = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Exception Codes:") {
            if exception_subtype.is_none() {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    exception_subtype = Some(trimmed.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("Termination Reason:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                termination_reason = Some(trimmed.to_string());
            }
        }
    }

    if app_name.is_empty() {
        app_name = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("App")
            .to_string();
    }

    Some(CrashReportHeader {
        app_name,
        bundle_id,
        timestamp,
        modified_unix,
        exception_type,
        exception_signal,
        exception_subtype,
        termination_reason,
        os_version,
        pid,
        simulator_udid: simulator_udid_from_crash_text(raw),
        file_path: file_path.to_path_buf(),
        size_bytes,
    })
}

fn collect_crash_files_in_dir(dir: &Path, out: &mut Vec<(PathBuf, u64)>) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.take(MAX_CRASH_DIR_ENTRIES).flatten() {
        let p = entry.path();
        if !is_crash_report_extension(&p) {
            continue;
        }
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() || !sm.file_type().is_file() {
            continue;
        }
        out.push((p, mtime_unix_secs(&sm)));
    }
}

/// Scan diagnostic report directories for `.ips` and `.crash` files, returning lightweight headers
/// filtered by app / bundle ID / timestamp and sorted newest first by
/// [`CrashReportHeader::sort_time`] (the report's own timestamp, else the file mtime).
pub fn discover_crash_reports(opts: &CrashDiscoveryOptions) -> Result<Vec<CrashReportHeader>> {
    let dirs = if opts.search_dirs.is_empty() {
        default_diagnostic_reports_dirs()
    } else {
        opts.search_dirs.clone()
    };

    let mut candidates: Vec<(PathBuf, u64)> = Vec::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    for dir in dirs {
        if !visited_dirs.insert(dir.clone()) {
            continue;
        }
        collect_crash_files_in_dir(&dir, &mut candidates);
        if opts.include_retired {
            let retired = dir.join("Retired");
            if visited_dirs.insert(retired.clone()) {
                collect_crash_files_in_dir(&retired, &mut candidates);
            }
        }
    }

    if let Some(since) = opts.since_unix {
        candidates.retain(|(_, mtime)| *mtime >= since);
    }

    // Sort newest first before reading so bounded limits inspect the freshest reports first.
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    let app_flt = opts
        .app_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let bid_flt = opts
        .bundle_id_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut headers = Vec::new();
    for (path, mtime) in candidates {
        let Ok((raw, size_bytes)) = read_bounded_utf8(&path, opts.max_read_bytes) else {
            continue;
        };
        let Some(hdr) = extract_crash_header(&raw, &path, size_bytes, mtime) else {
            continue;
        };

        if let Some(ref flt) = app_flt {
            let app_low = hdr.app_name.to_ascii_lowercase();
            let fname_low = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let bid_match = hdr
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(flt));
            if !app_low.contains(flt) && !fname_low.contains(flt) && !bid_match {
                continue;
            }
        }
        if opts.apps_only && !hdr.is_third_party_app() {
            continue;
        }
        if let (Some(since), Some(captured)) = (opts.since_unix, hdr.captured_unix())
            && captured < since
        {
            continue;
        }
        if let Some(want) = opts
            .simulator_udid_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !hdr
                .simulator_udid
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(want))
        {
            continue;
        }
        if let Some(ref bflt) = bid_flt {
            let matches_bid = hdr
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(bflt));
            if !matches_bid {
                continue;
            }
        }

        headers.push(hdr);
    }

    headers.sort_by(|a, b| {
        b.sort_time()
            .0
            .cmp(&a.sort_time().0)
            .then_with(|| b.modified_unix.cmp(&a.modified_unix))
            .then_with(|| b.file_path.cmp(&a.file_path))
    });

    if let Some(limit) = opts.limit {
        headers.truncate(limit);
    }
    Ok(headers)
}

/// Returns `true` when `image_name` or `image_path` belongs to Apple's OS/system frameworks or
/// runtime libraries rather than the application or its embedded frameworks.
pub fn is_apple_system_image(image_name: &str, image_path: Option<&str>) -> bool {
    let trimmed = image_name.trim();
    if trimmed.is_empty() || trimmed == "??" {
        return true;
    }
    if let Some(path) = image_path.map(str::trim).filter(|s| !s.is_empty())
        && (path.starts_with("/System/Library/")
            || path.starts_with("/usr/lib/")
            || path.starts_with("/usr/libexec/")
            || path.contains("/RuntimeRoot/System/Library/")
            || path.contains("/RuntimeRoot/usr/lib/")
            || path.contains("/Platforms/") && path.contains("/Library/Developer/"))
    {
        return true;
    }

    const EXACT_SYSTEM_IMAGES: &[&str] = &[
        "dyld",
        "dyld_sim",
        "CoreFoundation",
        "Foundation",
        "UIKit",
        "UIKitCore",
        "UIKitServices",
        "SwiftUI",
        "SwiftUICore",
        "AttributeGraph",
        "RenderBox",
        "AppKit",
        "QuartzCore",
        "CoreGraphics",
        "GraphicsServices",
        "CoreAnimation",
        "CoreText",
        "CoreData",
        "CoreMedia",
        "CoreServices",
        "CoreImage",
        "CoreAudio",
        "CoreHaptics",
        "CoreUI",
        "Combine",
        "CFNetwork",
        "Network",
        "Security",
        "Metal",
        "MetalPerformanceShaders",
        "FrontBoard",
        "FrontBoardServices",
        "BoardServices",
        "RunningBoardServices",
        "BackBoardServices",
        "SpringBoardServices",
        "Accessibility",
        "WebKit",
        "JavaScriptCore",
        "UpdateCycle",
        "AudioToolbox",
        "AVFAudio",
        "AVFoundation",
        "StoreKit",
        "UserNotifications",
        "WatchKit",
        "RealityKit",
        "ARKit",
        "SceneKit",
        "SpriteKit",
        "CloudKit",
        "MapKit",
        "Photos",
        "Contacts",
        "EventKit",
    ];
    if EXACT_SYSTEM_IMAGES
        .iter()
        .any(|sys| trimmed.eq_ignore_ascii_case(sys))
    {
        return true;
    }

    const SYSTEM_PREFIXES: &[&str] = &[
        "libsystem_",
        "libobjc",
        "libdispatch",
        "libdyld",
        "libswift",
        "libc++",
        "libxpc",
        "libsqlite3",
        "libboringssl",
        "libnetwork",
        "libBacktraceRecording",
        "libMainThreadChecker",
        "libclang_rt",
        "libAccessibility",
        "libicucore",
        "libxml2",
        "libz.",
    ];
    let low = trimmed.to_ascii_lowercase();
    SYSTEM_PREFIXES
        .iter()
        .any(|pfx| low.starts_with(&pfx.to_ascii_lowercase()))
}

/// Extract all unique Mach-O image descriptors (`name`, canonical `uuid`, `path`, `is_system_image`)
/// referenced in an `.ips` v2 JSON or `.ips` v1 / `.crash` report, preserving first-seen order.
pub fn extract_ips_image_refs(ips_raw: &str) -> Result<Vec<CrashImageRef>> {
    let trimmed = ips_raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("empty .ips crash report");
    }

    let (_hdr, body_val, body_str) = split_ips_parts(trimmed);
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Some(body) = body_val {
        if let Some(images) = body.get("usedImages").and_then(Value::as_array) {
            for img in images {
                let Some(raw_uuid) = img.get("uuid").and_then(Value::as_str) else {
                    continue;
                };
                let norm = norm_uuid(raw_uuid);
                if norm.len() < 16 {
                    continue;
                }
                let canonical = format_hyphenated_uuid_32(&norm);
                if !seen.insert(canonical.clone()) {
                    continue;
                }
                let path = non_empty_str(img.get("path"));
                let name = non_empty_str(img.get("name"))
                    .or_else(|| {
                        path.as_deref()
                            .and_then(|p| p.rsplit('/').next())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let is_sys = is_apple_system_image(&name, path.as_deref());
                out.push(CrashImageRef {
                    name,
                    uuid: canonical,
                    path,
                    is_system_image: is_sys,
                });
            }
        }
        return Ok(out);
    }

    if !looks_like_apple_text_crash(body_str) {
        bail!("unrecognized .ips crash format (expected Apple .ips v1 text or .ips v2 JSON)");
    }

    let mut in_binary_images = false;
    for raw_line in body_str.lines() {
        let line = raw_line.trim();
        if line.starts_with("Binary Images:") {
            in_binary_images = true;
            continue;
        }
        if !in_binary_images {
            continue;
        }
        if line.starts_with("EOF")
            || line.starts_with("External Modification")
            || line.starts_with("VM Region")
        {
            break;
        }
        if let Some((_base, _end, name, uuid_fmt)) = parse_v1_binary_image_line(line) {
            if !seen.insert(uuid_fmt.clone()) {
                continue;
            }
            let path = line
                .find('>')
                .map(|gt| line[gt + 1..].trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let is_sys = is_apple_system_image(&name, path.as_deref());
            out.push(CrashImageRef {
                name,
                uuid: uuid_fmt,
                path,
                is_system_image: is_sys,
            });
        }
    }
    Ok(out)
}

/// Extract all unique canonical hyphenated Mach-O image UUIDs referenced by a crash report.
pub fn extract_ips_image_uuids(ips_raw: &str) -> Result<Vec<String>> {
    Ok(extract_ips_image_refs(ips_raw)?
        .into_iter()
        .map(|img| img.uuid)
        .collect())
}

fn should_skip_dsym_scan_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "Index.noindex"
            | "ModuleCache.noindex"
            | "SDKStatCaches.noindex"
            | "Logs"
            | "Test"
            | "SourcePackages"
    )
}

fn should_skip_candidate_file_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "swift"
            | "m"
            | "mm"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "o"
            | "pcm"
            | "swiftmodule"
            | "swiftdoc"
            | "swiftinterface"
            | "swiftsourceinfo"
            | "plist"
            | "json"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "txt"
            | "md"
            | "log"
            | "ips"
            | "crash"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "svg"
            | "pdf"
            | "car"
            | "nib"
            | "storyboardc"
            | "strings"
            | "xcstrings"
            | "zip"
            | "tar"
            | "gz"
            | "a"
            | "tbd"
            | "d"
            | "dia"
            | "lock"
    )
}

struct DsymScanState {
    required_norm: HashSet<String>,
    /// `norm_uuid -> (path, is_from_dsym_bundle)`
    matched: HashMap<String, (PathBuf, bool)>,
    entries_scanned: usize,
    max_entries: usize,
    max_depth: usize,
    truncated: bool,
}

impl DsymScanState {
    fn all_matched_with_dsym(&self) -> bool {
        !self.required_norm.is_empty()
            && self
                .required_norm
                .iter()
                .all(|u| self.matched.get(u).is_some_and(|(_, is_dsym)| *is_dsym))
    }

    fn inspect_macho_file(&mut self, path: &Path, is_dsym_bundle: bool) {
        if !is_dsym_bundle && should_skip_candidate_file_ext(path) {
            return;
        }
        if !is_macho_or_fat_file(path) {
            return;
        }
        let Ok(uuids) = parse_macho_uuids(path) else {
            return;
        };
        for u in uuids {
            let key = norm_uuid(&u.uuid);
            if !self.required_norm.contains(&key) {
                continue;
            }
            let should_insert = match self.matched.get(&key) {
                None => true,
                // Upgrade an unstripped binary match when a full `.dSYM` bundle is found.
                Some((_, existing_is_dsym)) => !*existing_is_dsym && is_dsym_bundle,
            };
            if should_insert {
                self.matched
                    .insert(key, (path.to_path_buf(), is_dsym_bundle));
            }
        }
    }

    fn scan_path(&mut self, path: &Path, depth: usize) {
        if self.all_matched_with_dsym() || self.truncated {
            return;
        }
        if self.entries_scanned >= self.max_entries {
            self.truncated = true;
            return;
        }
        let Ok(sm) = fs::symlink_metadata(path) else {
            return;
        };
        if sm.file_type().is_symlink() {
            return;
        }
        self.entries_scanned += 1;

        if sm.file_type().is_file() {
            let in_dsym = path
                .ancestors()
                .any(|a| a.extension().and_then(|s| s.to_str()) == Some("dSYM"));
            self.inspect_macho_file(path, in_dsym);
            return;
        }
        if !sm.file_type().is_dir() {
            return;
        }

        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext == "dSYM" {
            let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
            if let Ok(dm) = fs::symlink_metadata(&dwarf_dir)
                && !dm.file_type().is_symlink()
                && dm.file_type().is_dir()
                && let Ok(rd) = fs::read_dir(&dwarf_dir)
            {
                for entry in rd.flatten() {
                    if self.entries_scanned >= self.max_entries {
                        self.truncated = true;
                        return;
                    }
                    let p = entry.path();
                    if let Ok(em) = fs::symlink_metadata(&p)
                        && !em.file_type().is_symlink()
                        && em.file_type().is_file()
                    {
                        self.entries_scanned += 1;
                        self.inspect_macho_file(&p, true);
                    }
                }
            }
            return;
        }

        if depth >= self.max_depth {
            return;
        }

        if ext == "xcarchive" {
            let dsyms = path.join("dSYMs");
            if dsyms.exists() {
                self.scan_path(&dsyms, depth + 1);
            }
            let products = path.join("Products");
            if products.exists() {
                self.scan_path(&products, depth + 1);
            }
            return;
        }

        let Ok(rd) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        // Inspect `.dSYM` bundles before regular files/directories at the same level.
        children.sort_by(|a, b| {
            let a_dsym = a.extension().and_then(|s| s.to_str()) == Some("dSYM");
            let b_dsym = b.extension().and_then(|s| s.to_str()) == Some("dSYM");
            b_dsym.cmp(&a_dsym).then_with(|| a.cmp(b))
        });

        for child in children {
            if self.all_matched_with_dsym() || self.truncated {
                break;
            }
            if let Some(name) = child.file_name().and_then(|s| s.to_str())
                && should_skip_dsym_scan_dir(name)
            {
                continue;
            }
            self.scan_path(&child, depth + 1);
        }
    }
}

/// Build products sit at a fixed depth under a search root: xcloom builds in
/// `<cache>/derived-data/<repo>/{direct-build,Build}/Products/<config>/*.dSYM` and Xcode in
/// `DerivedData/<project>/Build/Products/<config>/*.dSYM`. List those bundles directly, newest
/// configuration folder first, so they are inspected before the bounded tree walk can run out
/// of entries in unrelated cache folders.
fn product_dsym_bundles(root: &Path) -> Vec<PathBuf> {
    fn real_dirs(dir: &Path) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect()
    }
    let mut config_dirs: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for base in [root.join("derived-data"), root.to_path_buf()] {
        for repo in real_dirs(&base) {
            for products in ["direct-build/Products", "Build/Products"] {
                for cfg in real_dirs(&repo.join(products)) {
                    let mtime = fs::metadata(&cfg)
                        .and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH);
                    config_dirs.push((mtime, cfg));
                }
            }
        }
    }
    config_dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    config_dirs
        .into_iter()
        .flat_map(|(_, cfg)| real_dirs(&cfg))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("dSYM"))
        .collect()
}

/// A symbolicated crash report with the provenance of its dSYMs and any warnings.
#[derive(Debug, Clone, Serialize)]
pub struct CrashSymbolication {
    #[serde(flatten)]
    pub report: SymbolicatedCrashReport,
    #[serde(rename = "dsym_discovery", skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DsymDiscoveryReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Symbolicate the text of an `.ips` / `.crash` report. Without `dsym`, or when `dsym` matches
/// none of the report's app images, UUID-matched dSYMs are discovered with `opts` exactly as
/// `xcloom crash` does; the mismatch case adds a warning naming both sets of UUIDs.
pub fn symbolicate_crash_text(
    raw: &str,
    dsym: Option<&Path>,
    opts: &DsymDiscoveryOptions,
) -> Result<CrashSymbolication> {
    let image_uuids: Vec<String> = extract_ips_image_refs(raw)?
        .into_iter()
        .filter(|im| !im.is_system_image)
        .map(|im| im.uuid)
        .collect();
    let mut warnings = Vec::new();
    if let Some(dsym_path) = dsym {
        let idx = DsymIndex::load(dsym_path)?;
        if image_uuids.is_empty() || image_uuids.iter().any(|u| idx.path_for_uuid(u).is_some()) {
            return Ok(CrashSymbolication {
                report: idx.symbolicate_ips_crash(raw)?,
                discovery: None,
                warnings,
            });
        }
        warnings.push(format!(
            "--dsym {} matches no image in the crash report (dSYM UUIDs: {}; report image UUIDs: {}); searching for matching dSYMs as `xcloom crash` does",
            dsym_path.display(),
            idx.uuids().join(", "),
            image_uuids.join(", ")
        ));
    }
    let disc = discover_matching_dsyms(&image_uuids, opts)?;
    Ok(CrashSymbolication {
        report: disc.index.symbolicate_ips_crash(raw)?,
        discovery: Some(disc.provenance()),
        warnings,
    })
}

impl CrashSymbolication {
    /// The error for a run given an explicit `dsym` that resolved nothing: the dSYM matches no
    /// app image and discovery found no other dSYM for them either. `None` when any dSYM matched.
    pub fn explicit_dsym_failure(&self, dsym: Option<&Path>) -> Option<String> {
        let dsym = dsym?;
        if !self.report.matched_dsyms.is_empty() {
            return None;
        }
        let missing = self
            .discovery
            .as_ref()
            .map(|d| d.missing_uuids.join(", "))
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "none listed".into());
        Some(format!(
            "--dsym {} does not match the crash report, and no dSYM with the report's image UUIDs ({missing}) was found; nothing was symbolicated. Pass the dSYM from the build that crashed (`dwarfdump --uuid <App.dSYM>` shows its UUIDs)",
            dsym.display()
        ))
    }
}

/// Walk search roots (bounded depth/entries, symlink-safe) to locate `.dSYM/Contents/Resources/DWARF/*`
/// and unstripped Mach-O binaries matching `required_uuids`, loading matches into a lazy [`DsymIndex`].
pub fn discover_matching_dsyms(
    required_uuids: &[String],
    opts: &DsymDiscoveryOptions,
) -> Result<DsymDiscoveryResult> {
    let mut ordered_req: Vec<(String, String)> = Vec::new();
    let mut required_norm: HashSet<String> = HashSet::new();
    for raw in required_uuids {
        let norm = norm_uuid(raw);
        if norm.len() >= 16 && required_norm.insert(norm.clone()) {
            ordered_req.push((norm.clone(), format_hyphenated_uuid_32(&norm)));
        }
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    for p in &opts.extra_dsym_paths {
        if seen_roots.insert(p.clone()) {
            roots.push(p.clone());
        }
    }
    let explicit_count = roots.len();
    let configured_roots = if opts.search_roots.is_empty() && opts.use_default_roots {
        default_dsym_search_roots()
    } else {
        opts.search_roots.clone()
    };
    for p in configured_roots {
        if seen_roots.insert(p.clone()) {
            roots.push(p);
        }
    }

    let mut state = DsymScanState {
        required_norm,
        matched: HashMap::new(),
        entries_scanned: 0,
        max_entries: if opts.max_entries == 0 {
            DEFAULT_DSYM_SCAN_MAX_ENTRIES
        } else {
            opts.max_entries
        },
        max_depth: if opts.max_depth == 0 {
            DEFAULT_DSYM_SCAN_MAX_DEPTH
        } else {
            opts.max_depth
        },
        truncated: false,
    };

    if !ordered_req.is_empty() {
        // Explicit `--dsym` paths first, then build products at their fixed depth, then the
        // bounded walk of the remaining roots.
        let (explicit, walked) = roots.split_at(explicit_count);
        for root in explicit {
            state.scan_path(root, 0);
        }
        for root in walked {
            for bundle in product_dsym_bundles(root) {
                if state.all_matched_with_dsym() || state.truncated {
                    break;
                }
                state.scan_path(&bundle, 0);
            }
        }
        for root in walked {
            if state.all_matched_with_dsym() || state.truncated {
                break;
            }
            state.scan_path(root, 0);
        }
    }

    let mut matched_uuids = Vec::new();
    let mut missing_uuids = Vec::new();
    let mut loaded_paths_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut index_entries: Vec<(String, PathBuf)> = Vec::new();

    for (norm, canonical) in ordered_req {
        if let Some((path, _)) = state.matched.get(&norm) {
            matched_uuids.push(canonical.clone());
            loaded_paths_set.insert(path.clone());
            index_entries.push((canonical, path.clone()));
        } else {
            missing_uuids.push(canonical);
        }
    }

    let index = DsymIndex::from_uuid_paths(index_entries);
    Ok(DsymDiscoveryResult {
        index,
        matched_uuids,
        missing_uuids,
        searched_roots: roots,
        loaded_dsym_paths: loaded_paths_set.into_iter().collect(),
        entries_scanned: state.entries_scanned,
        truncated: state.truncated,
    })
}

fn extract_diagnostic_messages(ips_raw: &str) -> Vec<String> {
    let mut msgs = Vec::new();
    let (_hdr, body_val, body_str) = split_ips_parts(ips_raw);
    if let Some(body) = body_val {
        if let Some(asi) = body.get("asi").and_then(Value::as_object) {
            for arr in asi.values().filter_map(Value::as_array) {
                for v in arr.iter().filter_map(Value::as_str) {
                    let t = v.trim();
                    if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                        msgs.push(t.to_string());
                    }
                }
            }
        }
        if let Some(sigs) = body.get("asiSignatures").and_then(Value::as_array) {
            for v in sigs.iter().filter_map(Value::as_str) {
                let t = v.trim();
                if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                    msgs.push(t.to_string());
                }
            }
        }
        if let Some(reasons) = body
            .get("termination")
            .and_then(|t| t.get("reasons"))
            .and_then(Value::as_array)
        {
            for v in reasons.iter().filter_map(Value::as_str) {
                let t = v.trim();
                if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                    msgs.push(t.to_string());
                }
            }
        }
        if let Some(desc) = body
            .get("termination")
            .and_then(|t| t.get("indicator"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !msgs.iter().any(|m| m == desc)
        {
            msgs.push(desc.to_string());
        }
        if let Some(notes) = body
            .get("exception")
            .and_then(|e| e.get("note"))
            .and_then(Value::as_str)
        {
            let t = notes.trim();
            if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                msgs.push(t.to_string());
            }
        }
    } else {
        let mut in_asi = false;
        for raw_line in body_str.lines().take(200) {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("Application Specific Information:") {
                in_asi = true;
                let rest = rest.trim();
                if !rest.is_empty() {
                    msgs.push(rest.to_string());
                }
                continue;
            }
            if in_asi {
                if line.is_empty()
                    || line.starts_with("Thread ")
                    || line.starts_with("Last Exception Backtrace:")
                    || line.starts_with("Binary Images:")
                {
                    in_asi = false;
                } else {
                    msgs.push(line.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("Termination Description:") {
                let t = rest.trim();
                if !t.is_empty() {
                    msgs.push(t.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("Dyld Error Message:") {
                let t = rest.trim();
                if !t.is_empty() {
                    msgs.push(t.to_string());
                }
            }
        }
    }
    msgs
}

fn find_first_app_frame(
    symbolicated: &SymbolicatedCrashReport,
    image_paths: &BTreeMap<String, String>,
) -> Option<CrashAppFrame> {
    let triggered = symbolicated
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| {
            symbolicated
                .faulting_thread
                .and_then(|idx| symbolicated.threads.iter().find(|t| t.index == idx))
        })
        .or_else(|| symbolicated.threads.first())?;

    let app_frames: Vec<(usize, &SymbolicatedLocation)> = triggered
        .rich_frames
        .iter()
        .enumerate()
        .filter(|(_, loc)| {
            let path = image_paths.get(&loc.image_name).map(String::as_str);
            !is_apple_system_image(&loc.image_name, path)
        })
        .collect();

    // The innermost stack frame that runs app code. Within a frame, prefer the innermost source
    // frame from app source: inlined Swift runtime helpers and `<compiler-generated>` thunks sit
    // on top of the app function that called them. A frame without app source still counts when
    // its out-of-line function is an app function (a synthesized getter has no source line).
    for &(f_idx, loc) in &app_frames {
        if let Some(fr) = loc.frames.iter().find(|fr| is_app_source_frame(fr)) {
            return Some(app_frame_from_source(f_idx, loc, fr));
        }
        if loc.resolved && is_app_function_name(&loc.symbol) {
            let out_of_line = loc.frames.iter().find(|fr| !fr.inlined);
            return Some(CrashAppFrame {
                frame_index: f_idx,
                image_name: loc.image_name.clone(),
                symbol: loc.symbol.clone(),
                symbol_offset: loc.symbol_offset,
                file: out_of_line.map_or_else(|| loc.file.clone(), |fr| fr.file.clone()),
                line: out_of_line.map_or(loc.line, |fr| fr.line),
                column: out_of_line.map_or(loc.column, |fr| fr.column),
                resolved: true,
                inlined: false,
                address: Some(loc.query_address.clone()),
            });
        }
    }
    let &(f_idx, loc) = app_frames.first()?;
    if let Some(inner) = loc.frames.first() {
        return Some(app_frame_from_source(f_idx, loc, inner));
    }
    Some(CrashAppFrame {
        frame_index: f_idx,
        image_name: loc.image_name.clone(),
        symbol: loc.symbol.clone(),
        symbol_offset: loc.symbol_offset,
        file: loc.file.clone(),
        line: loc.line,
        column: loc.column,
        resolved: loc.resolved,
        inlined: false,
        address: Some(loc.query_address.clone()),
    })
}

fn app_frame_from_source(
    f_idx: usize,
    loc: &SymbolicatedLocation,
    fr: &SourceFrame,
) -> CrashAppFrame {
    CrashAppFrame {
        frame_index: f_idx,
        image_name: loc.image_name.clone(),
        symbol: fr.function.clone(),
        symbol_offset: if fr.inlined { 0 } else { loc.symbol_offset },
        file: fr.file.clone().or_else(|| loc.file.clone()),
        line: fr.line.or(loc.line),
        column: fr.column.or(loc.column),
        resolved: loc.resolved,
        inlined: fr.inlined,
        address: Some(loc.query_address.clone()),
    }
}

/// `true` when a DWARF source frame points at app source: it has a real file and is neither a
/// `<compiler-generated>` thunk nor Swift standard library / runtime code inlined into the app.
pub(crate) fn is_app_source_frame(fr: &SourceFrame) -> bool {
    let Some(file) = fr.file.as_deref() else {
        return false;
    };
    if file.ends_with("<compiler-generated>") || file.contains("/swift/stdlib/") {
        return false;
    }
    !is_swift_runtime_function(&fr.function)
}

fn is_swift_runtime_function(f: &str) -> bool {
    const RUNTIME_PREFIXES: &[&str] = &["Swift.", "(extension in Swift):", "_Concurrency."];
    const RUNTIME_SCOPES: &[&str] = &[
        " in Swift.",
        " of Swift.",
        " in _Concurrency.",
        " in (extension in Swift):",
    ];
    RUNTIME_PREFIXES.iter().any(|p| f.starts_with(p))
        || RUNTIME_SCOPES.iter().any(|s| f.contains(s))
}

/// `true` for a demangled function name that is app code: neither Swift runtime code nor a
/// helper the compiler emits (thunks, witnesses, outlined copies, metadata accessors).
pub(crate) fn is_app_function_name(f: &str) -> bool {
    const COMPILER_HELPER_PREFIXES: &[&str] = &[
        "thunk for ",
        "reabstraction thunk",
        "partial apply",
        "protocol witness for ",
        "dispatch thunk of ",
        "@objc ",
        "merged ",
        "outlined ",
        "OUTLINED_FUNCTION_",
        "type metadata ",
        "lazy protocol witness table ",
        "value witness ",
        "key path ",
        "initializeBufferWithCopyOfBuffer ",
        "destroy for ",
        "assignWithCopy for ",
        "assignWithTake for ",
        "initializeWithCopy for ",
        "initializeWithTake for ",
        "getEnumTagSinglePayload for ",
        "storeEnumTagSinglePayload for ",
        "0x",
    ];
    let f = f.trim();
    !f.is_empty()
        && !is_swift_runtime_function(f)
        && !COMPILER_HELPER_PREFIXES.iter().any(|p| f.starts_with(p))
}

fn format_frame_hint(first_app_frame: Option<&CrashAppFrame>) -> String {
    match first_app_frame {
        Some(f) => match f.short_location() {
            Some(loc) => format!("{loc} ({})", f.symbol),
            None if f.resolved && !f.inlined => {
                format!("{} + {} ({})", f.symbol, f.symbol_offset, f.image_name)
            }
            None if f.resolved => format!("{} ({})", f.symbol, f.image_name),
            None => format!("frame #{} in {}", f.frame_index, f.image_name),
        },
        None => "the triggered thread stack".to_string(),
    }
}

fn append_location_if_new(
    detail: &str,
    first_app_frame: Option<&CrashAppFrame>,
    where_hint: &str,
) -> String {
    let trimmed = detail.trim().trim_end_matches('.');
    if let Some(loc) = first_app_frame.and_then(CrashAppFrame::short_location)
        && trimmed.contains(&loc)
    {
        return format!("{trimmed}.");
    }
    format!("{trimmed} at {where_hint}.")
}

/// Where the logs around a crash are, by where the process ran: `xcloom logs` reads only
/// simulator logs, so device and Mac reports point elsewhere.
fn recent_logs_hint(header: &CrashReportHeader) -> String {
    if let Some(udid) = header.simulator_udid.as_deref() {
        return format!("recent simulator logs (`xcloom logs --udid {udid}`)");
    }
    let os = header
        .os_version
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    if os.contains("macos") || os.contains("mac os") {
        "the Mac's unified log around the crash time (`log show --last 10m`)".to_string()
    } else {
        "the device's crash reports and console (`xcloom device crashes`, or Xcode > Devices and Simulators > Open Console)".to_string()
    }
}

fn classify_crash_root_cause(
    header: &CrashReportHeader,
    symbolicated: &SymbolicatedCrashReport,
    diagnostic_msgs: &[String],
    first_app_frame: Option<&CrashAppFrame>,
) -> CrashRootCause {
    let exc_type = header.exception_type.as_deref().unwrap_or("");
    let exc_sig = header.exception_signal.as_deref().unwrap_or("");
    let exc_sub = header.exception_subtype.as_deref().unwrap_or("");
    let term = header.termination_reason.as_deref().unwrap_or("");

    let triggered_frames: &[SymbolicatedLocation] = symbolicated
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| {
            symbolicated
                .faulting_thread
                .and_then(|idx| symbolicated.threads.iter().find(|t| t.index == idx))
        })
        .map(|t| t.rich_frames.as_slice())
        .unwrap_or(&[]);

    let frame_symbols_joined = triggered_frames
        .iter()
        .take(24)
        .map(|f| format!("{} {}", f.image_name, f.symbol))
        .collect::<Vec<_>>()
        .join("\n");

    let top_frames_joined = triggered_frames
        .iter()
        .take(4)
        .map(|f| format!("{} {}", f.image_name, f.symbol))
        .collect::<Vec<_>>()
        .join("\n");
    let top_frames_low = top_frames_joined.to_ascii_lowercase();
    let top_frames_have_swift_concurrency = triggered_frames.iter().take(4).any(|f| {
        f.image_name
            .to_ascii_lowercase()
            .contains("libswift_concurrency")
    });

    let meta_only = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        exc_type,
        exc_sig,
        exc_sub,
        term,
        symbolicated.exception_summary,
        diagnostic_msgs.join("\n"),
    );
    let meta_low = meta_only.to_ascii_lowercase();

    let combined = format!("{meta_only}\n{frame_symbols_joined}");
    let low = combined.to_ascii_lowercase();
    let primary_msg = diagnostic_msgs.first().cloned().filter(|s| !s.is_empty());
    let where_hint = format_frame_hint(first_app_frame);

    // 1. Watchdog timeout (0x8badf00d)
    if low.contains("0x8badf00d")
        || low.contains("8badf00d")
        || low.contains("2343432205")
        || (low.contains("frontboard")
            && (low.contains("failed to scene-update")
                || low.contains("failed to launch")
                || low.contains("watchdog")))
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::WatchdogTimeout0x8badf00d,
            summary: format!(
                "iOS/macOS watchdog killed {} (0x8badf00d) because the main thread stayed blocked during launch or scene transition.",
                symbolicated.app_name
            ),
            next_step: format!(
                "Move synchronous I/O, locks, or heavy initialization off the main thread around {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 2. Background file lock (0xdead10cc)
    if low.contains("0xdead10cc")
        || low.contains("dead10cc")
        || low.contains("3735883980")
        || (low.contains("file lock") && low.contains("background"))
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::BackgroundFileLock0xdead10cc,
            summary: format!(
                "The OS terminated {} (0xdead10cc) for holding a shared SQLite/file lock while suspended in the background.",
                symbolicated.app_name
            ),
            next_step: "Wrap background database work in `beginBackgroundTask` and close or checkpoint shared files before suspension.".to_string(),
            diagnostic_message: primary_msg,
        };
    }

    // 3. Dynamic linker missing library / symbol (scoped strictly to termination/exception/
    // diagnostic metadata — never deep stack frames where `dyld start` sits on every main thread).
    if meta_low.contains("namespace dyld")
        || meta_low.contains("library not loaded")
        || meta_low.contains("symbol not found")
        || meta_low.contains("dyld_fatal_error")
        || (meta_low.contains("dyld")
            && (meta_low.contains("missing") || meta_low.contains("termination namespace: dyld")))
    {
        let detail = primary_msg
            .as_deref()
            .or(header.termination_reason.as_deref())
            .unwrap_or("required dynamic library or symbol was not found at launch");
        return CrashRootCause {
            kind: CrashRootCauseKind::DyldMissingLibrary,
            summary: format!("Dynamic linker aborted launch: {detail}."),
            next_step: "Verify the framework is embedded in `Frameworks/`, signed with the same identity, and matches `@rpath` / deployment target.".to_string(),
            diagnostic_message: primary_msg,
        };
    }

    // 4. Explicit Swift Concurrency actor isolation / dispatch queue assertion trap.
    // Generic `libswift_Concurrency` frame fallback runs AFTER array-bounds & Swift force-unwrap
    // checks so a `fatalError`/force-unwrap inside a `Task` is never misclassified.
    if meta_low.contains("incorrect actor executor")
        || meta_low.contains("data race detected")
        || low.contains("swift_task_iscurrentexecutor")
        || low.contains("swift_task_checkisolated")
        || low.contains("_dispatch_assert_queue_fail")
        || low.contains("dispatch_assert_queue")
        || top_frames_low.contains("swift_task_iscurrentexecutor")
        || top_frames_low.contains("swift_task_checkisolated")
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftConcurrencyActorTrap,
            summary: format!(
                "Swift Concurrency or dispatch queue isolation check failed at {where_hint}."
            ),
            next_step: format!(
                "Ensure UI/actor state accessed at {where_hint} runs on `@MainActor` or the expected actor executor."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 5. Swift array bounds or integer overflow
    if low.contains("index out of range")
        || low.contains("index out of bounds")
        || low.contains("arithmetic overflow")
        || low.contains("integer overflow")
        || low.contains("not enough bits to represent")
        || low.contains("range requires lowerbound <= upperbound")
        || low.contains("_checksubscript")
        || low.contains("array.subscript")
    {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("Swift collection index or arithmetic bounds check trapped");
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftArrayBoundsOrOverflow,
            summary: append_location_if_new(detail, first_app_frame, &where_hint),
            next_step: format!(
                "Validate collection indices and arithmetic ranges before indexing at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 6. Objective-C unrecognized selector (before generic ObjCException)
    if low.contains("unrecognized selector sent to") || low.contains("doesnotrecognizeselector") {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("unrecognized selector sent to Objective-C receiver");
        return CrashRootCause {
            kind: CrashRootCauseKind::ObjCUnrecognizedSelector,
            summary: format!("Objective-C runtime threw unrecognized selector exception: {detail}."),
            next_step: format!(
                "Check target/action wiring, `@objc` annotations, or dynamic casts near {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 7. Generic uncaught Objective-C exception
    if low.contains("nsinvalidargumentexception")
        || low.contains("nsrangeexception")
        || low.contains("nsinternalinconsistencyexception")
        || low.contains("nsgenericexception")
        || low.contains("uncaught exception")
        || low.contains("objc_exception_throw")
        || low.contains("__exceptionpreprocess")
    {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("uncaught NSException aborted the process");
        return CrashRootCause {
            kind: CrashRootCauseKind::ObjCException,
            summary: format!("Uncaught Objective-C exception: {detail}."),
            next_step: format!(
                "Inspect the arguments and preconditions passed into the Cocoa/UIKit API at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 8. Swift force-unwrap / fatalError / preconditionFailure
    let is_swift_trap_signal = exc_type.eq_ignore_ascii_case("EXC_BREAKPOINT")
        || exc_type.eq_ignore_ascii_case("EXC_BAD_INSTRUCTION")
        || exc_sig.eq_ignore_ascii_case("SIGTRAP")
        || exc_sig.eq_ignore_ascii_case("SIGILL");
    if low.contains("unexpectedly found nil")
        || low.contains("fatal error:")
        || low.contains("precondition failed")
        || low.contains("assertion failed")
        || low.contains("_swift_runtime_on_report")
        || low.contains("_swift_stdlib_reportfatalerror")
        || low.contains("_fatalerrormessage")
        || low.contains("_assertionfailure")
        || low.contains("swift_unexpectederror")
        || (is_swift_trap_signal
            && (low.contains("libswiftcore") || low.contains("swift_dynamiccast")))
    {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("Swift runtime trap (force-unwrap, force-cast, or fatalError)");
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftForceUnwrapOrFatalError,
            summary: append_location_if_new(detail, first_app_frame, &where_hint),
            next_step: format!(
                "Inspect optional unwraps, force casts (`as!`), and `precondition`/`fatalError` calls at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 8b. Fallback Swift Concurrency trap when `libswift_Concurrency` sits in top frames (#0..#3)
    // and no more specific Swift/ObjC failure was identified above.
    if top_frames_have_swift_concurrency
        && (is_swift_trap_signal || exc_sig.eq_ignore_ascii_case("SIGABRT"))
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftConcurrencyActorTrap,
            summary: format!(
                "Swift Concurrency or dispatch queue isolation check failed at {where_hint}."
            ),
            next_step: format!(
                "Ensure UI/actor state accessed at {where_hint} runs on `@MainActor` or the expected actor executor."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 9. Null pointer / invalid memory access
    if exc_type.eq_ignore_ascii_case("EXC_BAD_ACCESS")
        || exc_sig.eq_ignore_ascii_case("SIGSEGV")
        || exc_sig.eq_ignore_ascii_case("SIGBUS")
        || low.contains("kern_invalid_address")
        || low.contains("kern_protection_failure")
        || low.contains("segv_accerr")
    {
        let subtype_note = if !exc_sub.is_empty() {
            format!(" ({exc_sub})")
        } else {
            String::new()
        };
        return CrashRootCause {
            kind: CrashRootCauseKind::NullPointerOrMemoryAccess,
            summary: format!(
                "Invalid memory access{subtype_note} crashed {} at {where_hint}.",
                symbolicated.app_name
            ),
            next_step: format!(
                "Check for deallocated references (`unowned`/dangling pointers) or unsafe pointer dereferences at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 10. Honest unclassified fallback
    let fallback_exc = if !symbolicated.exception_summary.is_empty() {
        symbolicated.exception_summary.clone()
    } else {
        "unclassified crash signal".to_string()
    };
    CrashRootCause {
        kind: CrashRootCauseKind::Unknown,
        summary: format!(
            "{} terminated with {fallback_exc} at {where_hint}.",
            symbolicated.app_name
        ),
        next_step: format!(
            "Inspect the triggered thread stack around {where_hint} and {}.",
            recent_logs_hint(header)
        ),
        diagnostic_message: primary_msg,
    }
}

/// Analyze a raw `.ips` v1/v2 or `.crash` report using [`DsymIndex::symbolicate_ips_crash`],
/// identifying the topmost app frame, concrete root cause, and exact dSYM symbolication provenance.
pub fn analyze_crash_report(
    ips_raw: &str,
    dsym_index: Option<&DsymIndex>,
    dsym_discovery: Option<DsymDiscoveryReport>,
) -> Result<CrashAnalysisReport> {
    let empty = DsymIndex::empty();
    let idx = dsym_index.unwrap_or(&empty);
    let symbolicated = idx.symbolicate_ips_crash(ips_raw)?;

    let default_report_path = Path::new("crash.ips");
    let header = extract_crash_header(ips_raw, default_report_path, ips_raw.len() as u64, 0)
        .unwrap_or(CrashReportHeader {
            app_name: symbolicated.app_name.clone(),
            bundle_id: None,
            timestamp: None,
            modified_unix: 0,
            exception_type: None,
            exception_signal: None,
            exception_subtype: None,
            termination_reason: None,
            os_version: None,
            pid: None,
            simulator_udid: None,
            file_path: default_report_path.to_path_buf(),
            size_bytes: ips_raw.len() as u64,
        });

    let all_images = extract_ips_image_refs(ips_raw).unwrap_or_default();
    let mut image_paths: BTreeMap<String, String> = BTreeMap::new();
    for im in &all_images {
        if let Some(p) = im.path.as_ref() {
            image_paths
                .entry(im.name.clone())
                .or_insert_with(|| p.clone());
        }
    }
    let app_images: Vec<CrashImageRef> = all_images
        .into_iter()
        .filter(|im| !im.is_system_image)
        .collect();

    let mut matched_uuid_set: HashSet<String> = HashSet::new();
    for label in &symbolicated.matched_dsyms {
        if let (Some(lp), Some(rp)) = (label.rfind('('), label.rfind(')'))
            && rp > lp + 1
        {
            matched_uuid_set.insert(norm_uuid(&label[lp + 1..rp]));
        }
    }
    if let Some(ref disc) = dsym_discovery {
        for u in &disc.matched_uuids {
            matched_uuid_set.insert(norm_uuid(u));
        }
    }

    let mut matched_app_dsyms = Vec::new();
    let mut missing_app_dsyms = Vec::new();
    for img in &app_images {
        let key = norm_uuid(&img.uuid);
        if matched_uuid_set.contains(&key) {
            matched_app_dsyms.push(format!("{} ({})", img.name, img.uuid));
        } else {
            missing_app_dsyms.push(img.clone());
        }
    }

    let diagnostic_msgs = extract_diagnostic_messages(ips_raw);
    let first_app_frame = find_first_app_frame(&symbolicated, &image_paths);
    let root_cause = classify_crash_root_cause(
        &header,
        &symbolicated,
        &diagnostic_msgs,
        first_app_frame.as_ref(),
    );

    Ok(CrashAnalysisReport {
        app_name: symbolicated.app_name.clone(),
        bundle_id: header.bundle_id,
        timestamp: header.timestamp,
        os_version: header.os_version,
        pid: header.pid,
        exception_type: header.exception_type,
        exception_signal: header.exception_signal,
        exception_subtype: header.exception_subtype,
        termination_reason: header.termination_reason,
        file_path: None,
        simulator_udid: header.simulator_udid,
        root_cause,
        first_app_frame,
        app_images,
        image_paths,
        matched_app_dsyms,
        missing_app_dsyms,
        dsym_discovery,
        symbolicated,
    })
}

/// One-shot helper: read a crash report file (bounded), auto-discover UUID-matched dSYMs for its
/// app/embedded images, symbolicate, and classify the root cause.
pub fn analyze_crash_file(
    path: &Path,
    dsym_opts: Option<&DsymDiscoveryOptions>,
) -> Result<CrashAnalysisReport> {
    let (raw, _size) = read_bounded_utf8(path, DEFAULT_CRASH_READ_CAP_BYTES)?;
    let image_refs = extract_ips_image_refs(&raw)?;
    let target_uuids: Vec<String> = image_refs
        .iter()
        .filter(|im| !im.is_system_image)
        .map(|im| im.uuid.clone())
        .collect();

    let mut report = if let Some(opts) = dsym_opts {
        let disc = discover_matching_dsyms(&target_uuids, opts)?;
        let prov = disc.provenance();
        analyze_crash_report(&raw, Some(&disc.index), Some(prov))?
    } else {
        analyze_crash_report(&raw, None, None)?
    };
    report.file_path = Some(path.to_path_buf());
    Ok(report)
}

/// Push one stack frame in the same text `xcloom symbolicate` prints (`atos -i` order: inlined
/// frames innermost first, the out-of-line function last). The first line carries the marker,
/// index and image; the rest follow on continuation lines aligned under it.
fn push_frame_lines(out: &mut String, marker: &str, idx: usize, loc: &SymbolicatedLocation) {
    let head = format!("  {marker} #{idx:<2} {:<22} ", loc.image_name);
    let indent = " ".repeat(head.chars().count());
    for (i, line) in frame_text_lines(loc).into_iter().enumerate() {
        if i == 0 {
            out.push_str(&head);
        } else {
            out.push_str(&indent);
        }
        out.push_str(&line);
        out.push('\n');
    }
}

/// Render a high-craft, scannable terminal card designed for both human engineers and coding agents.
///
/// When `full_stack` is `false`, deep contiguous runs of Apple system framework frames are
/// collapsed while always preserving the top 3 frames and every in-app frame (`-->`).
pub fn render_crash_report_human(report: &CrashAnalysisReport, full_stack: bool) -> String {
    let mut out = String::new();

    // 1. Clean single-line header
    let mut header_parts = Vec::new();
    let app_label = match &report.bundle_id {
        Some(bid) => format!("{} ({bid})", report.app_name),
        None => report.app_name.clone(),
    };
    header_parts.push(format!("Crash: {app_label}"));
    if let Some(ref ts) = report.timestamp {
        header_parts.push(ts.clone());
    }
    if let Some(ref et) = report.exception_type {
        header_parts.push(et.clone());
    }
    if let Some(ref sig) = report.exception_signal {
        header_parts.push(sig.clone());
    }
    out.push_str(&header_parts.join(" | "));
    out.push('\n');

    if let Some(ref os) = report.os_version {
        let pid_str = report
            .pid
            .map(|p| format!(" | PID {p}"))
            .unwrap_or_default();
        out.push_str(&format!("Environment: {os}{pid_str}\n"));
    }
    if let Some(ref udid) = report.simulator_udid {
        out.push_str(&format!("Simulator: {udid}\n"));
    }
    if let Some(ref path) = report.file_path {
        out.push_str(&format!("Report: {}\n", path.display()));
    }

    // 2. Highlighted root cause + next step
    out.push_str(&format!(
        "Root Cause: [{}] {}\n",
        report.root_cause.kind.label(),
        report.root_cause.summary
    ));
    out.push_str(&format!("Next Step:  {}\n", report.root_cause.next_step));

    // 3. First app frame callout
    if let Some(ref app_frame) = report.first_app_frame {
        let src = source_suffix(app_frame.file.as_deref(), app_frame.line);
        let body = if !app_frame.resolved {
            format!(
                "{} ({} + {}) [unresolved]",
                app_frame.address.as_deref().unwrap_or(&app_frame.symbol),
                app_frame.image_name,
                app_frame.symbol_offset
            )
        } else if app_frame.inlined {
            format!("{} [inlined]{src}", app_frame.symbol)
        } else {
            format!("{} + {}{src}", app_frame.symbol, app_frame.symbol_offset)
        };
        out.push_str(&format!(
            "First App Frame:\n  --> #{:<2} {:<22} {body}\n",
            app_frame.frame_index, app_frame.image_name
        ));
    } else {
        out.push_str("First App Frame: (none in triggered thread; only system frames present)\n");
    }

    // 4. Compact triggered thread stack
    let mut image_paths: HashMap<&str, &str> = report
        .image_paths
        .iter()
        .map(|(name, path)| (name.as_str(), path.as_str()))
        .collect();
    for im in &report.app_images {
        if let Some(p) = im.path.as_deref() {
            image_paths.entry(im.name.as_str()).or_insert(p);
        }
    }

    if let Some(thread) = report
        .symbolicated
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| {
            report
                .symbolicated
                .faulting_thread
                .and_then(|idx| report.symbolicated.threads.iter().find(|t| t.index == idx))
        })
        .or_else(|| report.symbolicated.threads.first())
    {
        let tname_suffix = thread
            .name
            .as_deref()
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "\nTriggered Thread {}{tname_suffix}:\n",
            thread.index
        ));

        let total_frames = thread.rich_frames.len();
        let mut idx = 0usize;
        while idx < total_frames {
            let loc = &thread.rich_frames[idx];
            let is_sys = is_apple_system_image(
                &loc.image_name,
                image_paths.get(loc.image_name.as_str()).copied(),
            );
            let keep = full_stack || !is_sys || idx < 3 || idx + 1 == total_frames;

            if keep {
                let marker = if is_sys { "   " } else { "-->" };
                push_frame_lines(&mut out, marker, idx, loc);
                idx += 1;
            } else {
                let run_start = idx;
                while idx < total_frames {
                    let cur = &thread.rich_frames[idx];
                    let cur_sys = is_apple_system_image(
                        &cur.image_name,
                        image_paths.get(cur.image_name.as_str()).copied(),
                    );
                    if !cur_sys || idx + 1 == total_frames {
                        break;
                    }
                    idx += 1;
                }
                let run_len = idx - run_start;
                if run_len <= 2 {
                    for (j, cur) in thread.rich_frames[run_start..idx].iter().enumerate() {
                        push_frame_lines(&mut out, "   ", run_start + j, cur);
                    }
                } else {
                    out.push_str(&format!(
                        "      ... ({run_len} Apple system frames collapsed; pass --full to expand) ...\n"
                    ));
                }
            }
        }
    }

    // 5. Honest symbolication provenance
    let total_app = report.app_images.len();
    let matched_app = report.matched_app_dsyms.len();
    if total_app == 0 {
        out.push_str(&format!(
            "\nSymbolication: dSYMs matched: {} (no app image UUIDs recorded in report)\n",
            report.symbolicated.matched_dsyms.len()
        ));
    } else if report.missing_app_dsyms.is_empty() {
        out.push_str(&format!(
            "\nSymbolication: dSYMs matched: {matched_app}/{total_app} ({})\n",
            report.matched_app_dsyms.join(", ")
        ));
    } else {
        out.push_str(&format!(
            "\nSymbolication: dSYMs matched: {matched_app}/{total_app} | missing dSYM UUIDs:\n"
        ));
        for missing in &report.missing_app_dsyms {
            out.push_str(&format!("  - {} ({})\n", missing.name, missing.uuid));
        }
        if let Some(disc) = report.dsym_discovery.as_ref().filter(|d| d.truncated) {
            out.push_str(&format!(
                "  dSYM search stopped after {} entries before every root was scanned; pass --search-root <dir> (the folder with the build products) or --dsym <App.dSYM>.\n",
                disc.entries_scanned
            ));
        }
    }

    out
}

/// Compact one-line crash summary suitable for embedding at the footer of `xcloom logs`.
pub fn render_crash_summary_one_liner(report: &CrashAnalysisReport) -> String {
    let exc = match (&report.exception_type, &report.exception_signal) {
        (Some(et), Some(sig)) => format!("{et}/{sig}"),
        (Some(et), None) => et.clone(),
        (None, Some(sig)) => sig.clone(),
        (None, None) => "CRASH".to_string(),
    };
    let where_str = match &report.first_app_frame {
        Some(f) => match f.short_location() {
            Some(loc) => format!(" at {loc} ({})", f.symbol),
            None if f.resolved => format!(" in {} ({})", f.symbol, f.image_name),
            None => format!(" in {} [unresolved]", f.image_name),
        },
        None => String::new(),
    };
    format!(
        "CRASH: {} [{exc}] {}{where_str}",
        report.app_name,
        report.root_cause.kind.label()
    )
}

#[cfg(test)]
#[path = "crash_tests.rs"]
mod crash_tests;
