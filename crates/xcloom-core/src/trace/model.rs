//! Serializable data types and shared timing helpers for unified build traces.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current schema version for serialized [`BuildTraceReport`] JSON documents.
pub const BUILD_TRACE_SCHEMA_VERSION: u32 = 1;

/// Strict upper bound (64 MiB) on decompressed `.xcactivitylog` payload size to prevent gzip bombs.
pub const MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum entries retained in `slowest_files` and `slow_typechecks` leaderboards.
pub(super) const DEFAULT_MAX_SLOW_FILES: usize = 25;
pub(super) const DEFAULT_MAX_SLOW_TYPECHECKS: usize = 25;

/// Wall time no span covers is reported once it reaches this share of the wall time.
pub(super) const UNCOVERED_WALL_REPORT_SHARE: f64 = 0.01;

/// Single timed build operation in a unified build trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuildTraceSpan {
    pub id: String,
    pub name: String,
    /// Canonical category: `"compile-swift"`, `"compile-c"`, `"explicit-modules"`,
    /// `"link"`, `"resource"`, `"script"`, `"codesign"`, `"target"`, or `"other"`.
    pub category: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub start_ms: f64,
    pub duration_ms: f64,
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub lane: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rss_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_time_ms: Option<f64>,
}

/// Ranked peak-memory build task extracted from Xcode `TaskMetrics` attachments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySpanEntry {
    pub name: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub max_rss_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_time_ms: Option<f64>,
    pub duration_ms: f64,
}

/// Ranked slow source file entry extracted from build spans.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlowSourceEntry {
    /// Source path, or `<Target> batch (N files)` for a task that compiled several files at once
    /// (whole-module or batch mode), whose time cannot be split between them.
    pub file: String,
    pub target: String,
    pub duration_ms: f64,
    pub category: String,
    /// File names of a batch entry, in the order the task listed them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_files: Vec<String>,
}

/// Slow Swift function-body or expression type-checking warning emitted by `swiftc`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlowTypecheckEntry {
    pub file: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub duration_ms: f64,
    pub symbol_or_message: String,
}

/// Aggregated timing and cache breakdown for a single build target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetTimingSummary {
    pub target: String,
    pub total_ms: f64,
    pub span_count: usize,
    pub cached_count: usize,
    pub slowest_span_ms: f64,
}

/// Unified build trace report produced by both Direct Engine builds and `.xcactivitylog` parsing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuildTraceReport {
    pub schema_version: u32,
    pub engine: String,
    pub recorded_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub total_wall_ms: f64,
    pub critical_path_ms: f64,
    #[serde(default)]
    pub critical_path_spans: Vec<String>,
    #[serde(default)]
    pub spans: Vec<BuildTraceSpan>,
    #[serde(default)]
    pub target_breakdown: Vec<TargetTimingSummary>,
    #[serde(default)]
    pub slowest_files: Vec<SlowSourceEntry>,
    #[serde(default)]
    pub slow_typechecks: Vec<SlowTypecheckEntry>,
    /// Largest `maxRSS` any single task reported. Tasks run in parallel and only some report
    /// memory ([`Self::rss_reported_spans`]), so this is not the build's peak memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_rss_bytes: Option<u64>,
    /// Number of spans that reported `maxRSS`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub rss_reported_spans: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_memory_spans: Vec<MemorySpanEntry>,
    /// How the build ended, from the log: `succeeded`, `failed`, `cancelled`, or the log's own
    /// words (`None` when the source does not record it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_result: Option<String>,
    /// Wall time during which no span ran (the log names no task for it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncovered_wall_ms: Option<f64>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Target-level timing delta between two build traces (`head - base`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetTimingDelta {
    pub target: String,
    pub base_ms: f64,
    pub head_ms: f64,
    pub delta_ms: f64,
    pub delta_pct: Option<f64>,
}

/// Source-file timing delta between two build traces (`head - base`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileTimingDelta {
    pub file: String,
    pub target: String,
    pub base_ms: f64,
    pub head_ms: f64,
    pub delta_ms: f64,
}

/// Structured comparison between a baseline and head [`BuildTraceReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuildTraceDiff {
    pub base_engine: String,
    pub head_engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub base_wall_ms: f64,
    pub head_wall_ms: f64,
    pub wall_delta_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_delta_pct: Option<f64>,
    pub base_critical_path_ms: f64,
    pub head_critical_path_ms: f64,
    pub critical_path_delta_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_peak_rss_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_peak_rss_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_rss_delta_bytes: Option<i64>,
    #[serde(default)]
    pub target_deltas: Vec<TargetTimingDelta>,
    #[serde(default)]
    pub file_deltas: Vec<FileTimingDelta>,
}

/// A single compiler, linker, or resource-compiler driver invocation extracted from an Apple
/// `.xcactivitylog` SLF0 section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLogDriverLine {
    pub target: String,
    pub tool: String,
    pub title: String,
    pub command_line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

/// Summary of compiler/linker driver invocations parsed from an `.xcactivitylog` SLF0 archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLogDriverSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_result: Option<String>,
    #[serde(default)]
    pub targets_seen: Vec<String>,
    #[serde(default)]
    pub targets_with_driver_lines: Vec<String>,
    #[serde(default)]
    pub driver_line_counts_by_target: BTreeMap<String, usize>,
    #[serde(default)]
    pub driver_lines: Vec<ActivityLogDriverLine>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// [`BuildTraceReport::build_result`] from an activity log's `localizedResultString`
/// ("Build succeeded", "Build failed", ...).
pub(super) fn normalize_build_result(localized: Option<&str>) -> Option<String> {
    let raw = localized.map(str::trim).filter(|s| !s.is_empty())?;
    let low = raw.to_ascii_lowercase();
    Some(
        if low.contains("fail") {
            "failed"
        } else if low.contains("succeed") {
            "succeeded"
        } else if low.contains("cancel") {
            "cancelled"
        } else {
            return Some(raw.to_string());
        }
        .to_string(),
    )
}

pub(super) fn round_ms(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

pub(super) fn round_signed_ms(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
