//! Data models, discovery options, and classification types for crash analysis.

use crate::{DsymIndex, SymbolicatedCrashReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Default per-file bounded read cap for crash report inspection (8 MiB).
pub const DEFAULT_CRASH_READ_CAP_BYTES: usize = 8 * 1024 * 1024;
/// Default recursion depth cap when scanning search roots for matching dSYMs.
pub const DEFAULT_DSYM_SCAN_MAX_DEPTH: usize = 8;
/// Default total filesystem entry budget when scanning search roots for matching dSYMs.
pub const DEFAULT_DSYM_SCAN_MAX_ENTRIES: usize = 25_000;
/// Maximum number of entries inspected inside a single crash report directory.
pub(super) const MAX_CRASH_DIR_ENTRIES: usize = 4_096;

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
