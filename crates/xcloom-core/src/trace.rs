//! Build trace data model, Apple `.xcactivitylog` (gzipped SLF0) parser,
//! critical-path & slow Swift type-check analyzer, Chrome Trace JSON exporter,
//! and terminal waterfall renderer.

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current schema version for serialized [`BuildTraceReport`] JSON documents.
pub const BUILD_TRACE_SCHEMA_VERSION: u32 = 1;

/// Strict upper bound (64 MiB) on decompressed `.xcactivitylog` payload size to prevent gzip bombs.
pub const MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum SLF0 tokens accepted from a single log stream to bound memory on corrupt inputs.
const MAX_SLF_TOKENS: usize = 4_000_000;

/// Maximum section nesting depth to prevent stack overflow on hostile/corrupt SLF0 inputs.
const MAX_SECTION_DEPTH: usize = 128;

/// Maximum entries retained in `slowest_files` and `slow_typechecks` leaderboards.
const DEFAULT_MAX_SLOW_FILES: usize = 25;
const DEFAULT_MAX_SLOW_TYPECHECKS: usize = 25;

/// Seconds between Unix epoch (1970-01-01) and Apple CFAbsoluteTime epoch (2001-01-01).
const CF_ABSOLUTE_TIME_EPOCH_OFFSET_SECS: f64 = 978_307_200.0;

/// Maximum credible line/column index from Xcode `DVTTextDocumentLocation` (guards `NSNotFound`).
const MAX_REASONABLE_SOURCE_LOC: u64 = 10_000_000;

/// A task section whose child sections cover less than this share of its own time is reported as
/// one span instead of its children.
const TASK_CHILD_COVERAGE: f64 = 0.9;

/// Wall time no span covers is reported once it reaches this share of the wall time.
const UNCOVERED_WALL_REPORT_SHARE: f64 = 0.01;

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

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// [`BuildTraceReport::build_result`] from an activity log's `localizedResultString`
/// ("Build succeeded", "Build failed", ...).
fn normalize_build_result(localized: Option<&str>) -> Option<String> {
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

fn round_ms(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Build a finalized [`BuildTraceReport`] from raw spans, slow type-checks, and wall timing,
/// computing concurrency lanes, target breakdowns, exact critical-path chain, and slowest files.
#[allow(clippy::too_many_arguments)]
pub fn finalize_build_trace_report(
    engine: impl Into<String>,
    recorded_at_unix: u64,
    repo: Option<String>,
    scheme: Option<String>,
    explicit_wall_ms: Option<f64>,
    mut spans: Vec<BuildTraceSpan>,
    mut slow_typechecks: Vec<SlowTypecheckEntry>,
    mut warnings: Vec<String>,
) -> BuildTraceReport {
    for (idx, span) in spans.iter_mut().enumerate() {
        if span.id.trim().is_empty() {
            span.id = format!("span-{:04}", idx + 1);
        }
        if span.target.trim().is_empty() {
            span.target = "build".to_string();
        }
        span.start_ms = round_ms(span.start_ms);
        span.duration_ms = round_ms(span.duration_ms);
    }

    // Assign Perfetto/Chrome Trace concurrency lanes when caller did not pre-assign them.
    if spans.iter().all(|s| s.lane == 0) {
        assign_concurrency_lanes(&mut spans);
    }

    let spans_max_end = spans
        .iter()
        .map(|s| s.start_ms + s.duration_ms)
        .fold(0.0_f64, f64::max);
    let total_wall_ms = round_ms(match explicit_wall_ms {
        Some(w) if w.is_finite() && w > 0.0 => w.max(spans_max_end),
        _ => spans_max_end,
    });

    let (raw_cp_ms, critical_path_spans) = compute_critical_path(&spans);
    let critical_path_ms = round_ms(if total_wall_ms > 0.0 {
        raw_cp_ms.min(total_wall_ms)
    } else {
        raw_cp_ms
    });

    let target_breakdown = compute_target_breakdown(&spans);
    let slowest_files = compute_slowest_files(&spans, DEFAULT_MAX_SLOW_FILES);
    let top_memory_spans = compute_top_memory_spans(&spans, DEFAULT_MAX_SLOW_FILES);
    let peak_rss_bytes = top_memory_spans.first().map(|m| m.max_rss_bytes);
    let rss_reported_spans = spans
        .iter()
        .filter(|s| s.max_rss_bytes.is_some_and(|b| b > 0))
        .count();

    dedup_and_sort_slow_typechecks(&mut slow_typechecks, DEFAULT_MAX_SLOW_TYPECHECKS);

    let span_refs: Vec<&BuildTraceSpan> = spans.iter().collect();
    let uncovered = round_ms(total_wall_ms - merged_interval_union_ms(&span_refs));
    let uncovered_wall_ms = (total_wall_ms > 0.0
        && uncovered >= total_wall_ms * UNCOVERED_WALL_REPORT_SHARE)
        .then_some(uncovered);
    if let Some(u) = uncovered_wall_ms {
        warnings.push(format!(
            "spans cover {} of {} wall time; {} has no task in the log",
            format_secs_short(total_wall_ms - u),
            format_secs_short(total_wall_ms),
            format_secs_short(u)
        ));
    }

    BuildTraceReport {
        schema_version: BUILD_TRACE_SCHEMA_VERSION,
        engine: engine.into(),
        recorded_at_unix,
        repo,
        scheme,
        total_wall_ms,
        critical_path_ms,
        critical_path_spans,
        spans,
        target_breakdown,
        slowest_files,
        slow_typechecks,
        peak_rss_bytes,
        rss_reported_spans,
        top_memory_spans,
        build_result: None,
        uncovered_wall_ms,
        warnings,
    }
}

fn compute_top_memory_spans(spans: &[BuildTraceSpan], limit: usize) -> Vec<MemorySpanEntry> {
    let mut entries: Vec<MemorySpanEntry> = spans
        .iter()
        .filter_map(|s| {
            let rss = s.max_rss_bytes.filter(|&b| b > 0)?;
            Some(MemorySpanEntry {
                name: s.name.clone(),
                target: s.target.clone(),
                file: s.file.clone(),
                max_rss_bytes: rss,
                cpu_time_ms: s.cpu_time_ms,
                duration_ms: s.duration_ms,
            })
        })
        .collect();
    entries.sort_by(|a, b| {
        b.max_rss_bytes
            .cmp(&a.max_rss_bytes)
            .then_with(|| b.duration_ms.total_cmp(&a.duration_ms))
            .then_with(|| a.name.cmp(&b.name))
    });
    entries.truncate(limit);
    entries
}

/// Compare a baseline and head [`BuildTraceReport`], ranking targets and files by absolute delta.
pub fn diff_build_traces(base: &BuildTraceReport, head: &BuildTraceReport) -> BuildTraceDiff {
    let wall_delta_ms = round_signed_ms(head.total_wall_ms - base.total_wall_ms);
    let wall_delta_pct = if base.total_wall_ms > 0.0 {
        Some(
            ((head.total_wall_ms - base.total_wall_ms) / base.total_wall_ms * 1000.0).round()
                / 10.0,
        )
    } else {
        None
    };
    let critical_path_delta_ms = round_signed_ms(head.critical_path_ms - base.critical_path_ms);
    let peak_rss_delta_bytes = match (base.peak_rss_bytes, head.peak_rss_bytes) {
        (Some(b), Some(h)) => Some(h as i64 - b as i64),
        _ => None,
    };

    let mut base_targets: BTreeMap<&str, f64> = BTreeMap::new();
    for t in &base.target_breakdown {
        base_targets.insert(t.target.as_str(), t.total_ms);
    }
    let mut head_targets: BTreeMap<&str, f64> = BTreeMap::new();
    for t in &head.target_breakdown {
        head_targets.insert(t.target.as_str(), t.total_ms);
    }
    let mut all_targets: HashSet<&str> = HashSet::new();
    all_targets.extend(base_targets.keys().copied());
    all_targets.extend(head_targets.keys().copied());
    let mut target_deltas: Vec<TargetTimingDelta> = all_targets
        .into_iter()
        .map(|tgt| {
            let b_ms = base_targets.get(tgt).copied().unwrap_or(0.0);
            let h_ms = head_targets.get(tgt).copied().unwrap_or(0.0);
            let delta_ms = round_signed_ms(h_ms - b_ms);
            let delta_pct = if b_ms > 0.0 {
                Some(((h_ms - b_ms) / b_ms * 1000.0).round() / 10.0)
            } else {
                None
            };
            TargetTimingDelta {
                target: tgt.to_string(),
                base_ms: round_ms(b_ms),
                head_ms: round_ms(h_ms),
                delta_ms,
                delta_pct,
            }
        })
        .filter(|d| d.delta_ms.abs() >= 0.1)
        .collect();
    target_deltas.sort_by(|a, b| {
        b.delta_ms
            .abs()
            .total_cmp(&a.delta_ms.abs())
            .then_with(|| a.target.cmp(&b.target))
    });

    let mut base_files: BTreeMap<(&str, String), f64> = BTreeMap::new();
    for s in &base.spans {
        if let Some((f, _)) = span_source_key(s) {
            let e = base_files.entry((s.target.as_str(), f)).or_insert(0.0);
            if s.duration_ms > *e {
                *e = s.duration_ms;
            }
        }
    }
    let mut head_files: BTreeMap<(&str, String), f64> = BTreeMap::new();
    for s in &head.spans {
        if let Some((f, _)) = span_source_key(s) {
            let e = head_files.entry((s.target.as_str(), f)).or_insert(0.0);
            if s.duration_ms > *e {
                *e = s.duration_ms;
            }
        }
    }
    let mut all_files: HashSet<&(&str, String)> = HashSet::new();
    all_files.extend(base_files.keys());
    all_files.extend(head_files.keys());
    let mut file_deltas: Vec<FileTimingDelta> = all_files
        .into_iter()
        .map(|key| {
            let (tgt, file) = key;
            let b_ms = base_files.get(key).copied().unwrap_or(0.0);
            let h_ms = head_files.get(key).copied().unwrap_or(0.0);
            FileTimingDelta {
                file: file.clone(),
                target: tgt.to_string(),
                base_ms: round_ms(b_ms),
                head_ms: round_ms(h_ms),
                delta_ms: round_signed_ms(h_ms - b_ms),
            }
        })
        .filter(|d| d.delta_ms.abs() >= 1.0)
        .collect();
    file_deltas.sort_by(|a, b| {
        b.delta_ms
            .abs()
            .total_cmp(&a.delta_ms.abs())
            .then_with(|| a.file.cmp(&b.file))
    });
    file_deltas.truncate(DEFAULT_MAX_SLOW_FILES);

    BuildTraceDiff {
        base_engine: base.engine.clone(),
        head_engine: head.engine.clone(),
        scheme: head.scheme.clone().or_else(|| base.scheme.clone()),
        base_wall_ms: base.total_wall_ms,
        head_wall_ms: head.total_wall_ms,
        wall_delta_ms,
        wall_delta_pct,
        base_critical_path_ms: base.critical_path_ms,
        head_critical_path_ms: head.critical_path_ms,
        critical_path_delta_ms,
        base_peak_rss_bytes: base.peak_rss_bytes,
        head_peak_rss_bytes: head.peak_rss_bytes,
        peak_rss_delta_bytes,
        target_deltas,
        file_deltas,
    }
}

fn round_signed_ms(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

fn assign_concurrency_lanes(spans: &mut [BuildTraceSpan]) {
    let mut order: Vec<usize> = (0..spans.len()).collect();
    order.sort_by(|&a, &b| {
        spans[a]
            .start_ms
            .total_cmp(&spans[b].start_ms)
            .then_with(|| {
                let end_a = spans[a].start_ms + spans[a].duration_ms;
                let end_b = spans[b].start_ms + spans[b].duration_ms;
                end_a.total_cmp(&end_b)
            })
            .then_with(|| spans[a].id.cmp(&spans[b].id))
    });

    let mut lane_ends: Vec<f64> = Vec::new();
    for idx in order {
        let start = spans[idx].start_ms;
        let end = start + spans[idx].duration_ms;
        let mut chosen: Option<usize> = None;
        for (lane_idx, lane_end) in lane_ends.iter().enumerate() {
            if *lane_end <= start + 1e-6 {
                chosen = Some(lane_idx);
                break;
            }
        }
        let lane_idx = match chosen {
            Some(li) => {
                lane_ends[li] = end;
                li
            }
            None => {
                lane_ends.push(end);
                lane_ends.len() - 1
            }
        };
        spans[idx].lane = (lane_idx as u32) + 1;
    }
}

/// Weighted interval scheduling DP computing the longest non-overlapping timeline chain.
fn compute_critical_path(spans: &[BuildTraceSpan]) -> (f64, Vec<String>) {
    let has_action_spans = spans.iter().any(|s| s.category != "target");
    let mut candidates: Vec<&BuildTraceSpan> = spans
        .iter()
        .filter(|s| s.duration_ms > 0.0 && (!has_action_spans || s.category != "target"))
        .collect();
    if candidates.is_empty() {
        return (0.0, Vec::new());
    }

    candidates.sort_by(|a, b| {
        let end_a = a.start_ms + a.duration_ms;
        let end_b = b.start_ms + b.duration_ms;
        end_a
            .total_cmp(&end_b)
            .then_with(|| a.start_ms.total_cmp(&b.start_ms))
            .then_with(|| a.id.cmp(&b.id))
    });

    let n = candidates.len();
    let ends: Vec<f64> = candidates
        .iter()
        .map(|s| s.start_ms + s.duration_ms)
        .collect();

    // `pred[i]` is the index `j < i` with largest `ends[j] <= candidates[i].start_ms + eps`.
    let mut pred: Vec<Option<usize>> = vec![None; n];
    for i in 0..n {
        let start = candidates[i].start_ms + 1e-6;
        let pos = ends[..i].partition_point(|&e| e <= start);
        if pos > 0 {
            pred[i] = Some(pos - 1);
        }
    }

    let mut dp = vec![0.0_f64; n];
    let mut take = vec![false; n];
    for i in 0..n {
        let include = candidates[i].duration_ms + pred[i].map(|p| dp[p]).unwrap_or(0.0);
        let exclude = if i > 0 { dp[i - 1] } else { 0.0 };
        if include > exclude + 1e-9 {
            dp[i] = include;
            take[i] = true;
        } else {
            dp[i] = exclude;
            take[i] = false;
        }
    }

    let mut chain_rev: Vec<String> = Vec::new();
    let mut cur = Some(n - 1);
    while let Some(i) = cur {
        if take[i] {
            chain_rev.push(candidates[i].id.clone());
            cur = pred[i];
        } else if i > 0 {
            cur = Some(i - 1);
        } else {
            cur = None;
        }
    }
    chain_rev.reverse();
    (dp[n - 1], chain_rev)
}

fn merged_interval_union_ms(spans: &[&BuildTraceSpan]) -> f64 {
    let mut intervals: Vec<(f64, f64)> = spans
        .iter()
        .filter(|s| s.duration_ms > 0.0)
        .map(|s| (s.start_ms, s.start_ms + s.duration_ms))
        .collect();
    if intervals.is_empty() {
        return 0.0;
    }
    intervals.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let mut total = 0.0;
    let (mut cur_s, mut cur_e) = intervals[0];
    for (s, e) in intervals.into_iter().skip(1) {
        if s <= cur_e {
            if e > cur_e {
                cur_e = e;
            }
        } else {
            total += cur_e - cur_s;
            cur_s = s;
            cur_e = e;
        }
    }
    total += cur_e - cur_s;
    round_ms(total)
}

fn compute_target_breakdown(spans: &[BuildTraceSpan]) -> Vec<TargetTimingSummary> {
    let mut by_target: BTreeMap<&str, Vec<&BuildTraceSpan>> = BTreeMap::new();
    for s in spans {
        by_target.entry(s.target.as_str()).or_default().push(s);
    }

    let mut summaries: Vec<TargetTimingSummary> = Vec::with_capacity(by_target.len());
    for (target, group) in by_target {
        let action: Vec<&BuildTraceSpan> = group
            .iter()
            .copied()
            .filter(|s| s.category != "target")
            .collect();
        let wrappers: Vec<&BuildTraceSpan> = group
            .iter()
            .copied()
            .filter(|s| s.category == "target")
            .collect();

        let (span_count, cached_count, slowest_span_ms, total_ms) = if !action.is_empty() {
            let count = action.len();
            let cached = action.iter().filter(|s| s.cached).count();
            let slowest = action.iter().map(|s| s.duration_ms).fold(0.0_f64, f64::max);
            let action_wall = merged_interval_union_ms(&action);
            let wrapper_wall = merged_interval_union_ms(&wrappers);
            (
                count,
                cached,
                round_ms(slowest),
                action_wall.max(wrapper_wall),
            )
        } else {
            let count = group.len();
            let cached = group.iter().filter(|s| s.cached).count();
            let slowest = group.iter().map(|s| s.duration_ms).fold(0.0_f64, f64::max);
            let wall = merged_interval_union_ms(&group);
            (count, cached, round_ms(slowest), wall)
        };

        summaries.push(TargetTimingSummary {
            target: target.to_string(),
            total_ms,
            span_count,
            cached_count,
            slowest_span_ms,
        });
    }

    summaries.sort_by(|a, b| {
        b.total_ms
            .total_cmp(&a.total_ms)
            .then_with(|| a.target.cmp(&b.target))
    });
    summaries
}

/// File names of a task that compiles several sources at once: Xcode titles a whole-module or
/// batch `SwiftCompile` task `Compiling A.swift, B.swift, C.swift`. `None` for a single file.
fn batch_compile_files(title: &str) -> Option<Vec<&str>> {
    const SOURCE_EXTS: [&str; 7] = [".swift", ".m", ".mm", ".c", ".cc", ".cpp", ".cxx"];
    let list = title
        .split_once("Compiling ")?
        .1
        .trim()
        .trim_end_matches('\'');
    let names: Vec<&str> = list.split(", ").map(str::trim).collect();
    let all_sources = names
        .iter()
        .all(|n| !n.contains('/') && SOURCE_EXTS.iter().any(|e| n.ends_with(e)));
    (names.len() > 1 && all_sources).then_some(names)
}

/// What a span's time is attributed to in file tables: its source file, or for a multi-file
/// compile task `<Target> batch (N files)` together with the file names.
fn span_source_key(s: &BuildTraceSpan) -> Option<(String, Vec<String>)> {
    if let Some(file) = s.file.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
        return Some((file.to_string(), Vec::new()));
    }
    if !s.name.starts_with("Compiling ") {
        return None;
    }
    let names = batch_compile_files(&s.name)?;
    Some((
        format!("{} batch ({} files)", s.target, names.len()),
        names.into_iter().map(String::from).collect(),
    ))
}

fn compute_slowest_files(spans: &[BuildTraceSpan], limit: usize) -> Vec<SlowSourceEntry> {
    let mut entries: Vec<SlowSourceEntry> = spans
        .iter()
        .filter_map(|s| {
            if s.duration_ms <= 0.0 {
                return None;
            }
            let (file, batch_files) = span_source_key(s)?;
            Some(SlowSourceEntry {
                file,
                target: s.target.clone(),
                duration_ms: round_ms(s.duration_ms),
                category: s.category.clone(),
                batch_files,
            })
        })
        .collect();
    entries.sort_by(|a, b| {
        b.duration_ms
            .total_cmp(&a.duration_ms)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.target.cmp(&b.target))
    });
    entries.truncate(limit);
    entries
}

fn dedup_and_sort_slow_typechecks(entries: &mut Vec<SlowTypecheckEntry>, limit: usize) {
    let mut seen: HashSet<(String, u32, Option<u32>, String)> = HashSet::new();
    entries.retain(|e| {
        e.duration_ms.is_finite()
            && e.duration_ms > 0.0
            && seen.insert((
                e.file.clone(),
                e.line,
                e.column,
                e.symbol_or_message.clone(),
            ))
    });
    for e in entries.iter_mut() {
        e.duration_ms = round_ms(e.duration_ms);
    }
    entries.sort_by(|a, b| {
        b.duration_ms
            .total_cmp(&a.duration_ms)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    entries.truncate(limit);
}

// ============================================================================
// Slow Swift Type-Check Warning Parser
// ============================================================================

/// Extract duration in milliseconds from a Swift `-warn-long-function-bodies` or
/// `-warn-long-expression-type-checking` message string.
pub fn extract_typecheck_duration_ms(message: &str) -> Option<f64> {
    let low = message.to_ascii_lowercase();
    if !low.contains("to type-check") {
        return None;
    }
    let took_idx = low.find("took ")?;
    let after_took = &message[took_idx + "took ".len()..];
    let trimmed = after_took.trim_start();
    let num_end = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    if num_end == 0 {
        return None;
    }
    let num_str = &trimmed[..num_end];
    let rest = trimmed[num_end..].trim_start();
    let rest_low = rest.to_ascii_lowercase();
    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    if rest_low
        .strip_prefix("ms")
        .is_some_and(|after| after.is_empty() || !after.as_bytes()[0].is_ascii_alphabetic())
    {
        Some(round_ms(val))
    } else if rest_low
        .strip_prefix('s')
        .is_some_and(|after| after.is_empty() || !after.as_bytes()[0].is_ascii_alphabetic())
    {
        Some(round_ms(val * 1000.0))
    } else {
        None
    }
}

/// Parse Swift `-Xfrontend -warn-long-function-bodies` and
/// `-Xfrontend -warn-long-expression-type-checking` warnings from compiler log text.
///
/// Splits on `\r\n`, `\n`, and standalone `\r` because Xcode `.xcactivitylog` embedded
/// section text uses `\r` as its line separator.
pub fn parse_slow_typecheck_warnings(text: &str) -> Vec<SlowTypecheckEntry> {
    let mut out = Vec::new();
    for raw_line in text.split(['\n', '\r']) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((prefix, msg_raw)) = line.split_once(": warning: ") else {
            continue;
        };
        let msg = msg_raw.trim();
        let Some(duration_ms) = extract_typecheck_duration_ms(msg) else {
            continue;
        };
        let Some((file_raw, line_no, col_no)) = parse_file_line_col_prefix(prefix) else {
            continue;
        };
        let file = normalize_source_path(&file_raw);
        out.push(SlowTypecheckEntry {
            file,
            line: line_no,
            column: col_no,
            duration_ms,
            symbol_or_message: msg.to_string(),
        });
    }
    dedup_and_sort_slow_typechecks(&mut out, DEFAULT_MAX_SLOW_TYPECHECKS);
    out
}

fn parse_file_line_col_prefix(prefix: &str) -> Option<(String, u32, Option<u32>)> {
    let mut rparts = prefix.rsplitn(3, ':');
    let p1 = rparts.next()?.trim();
    let p2 = rparts.next()?.trim();
    if let Some(file_part) = rparts.next()
        && let (Ok(col), Ok(ln)) = (p1.parse::<u32>(), p2.parse::<u32>())
    {
        let f = file_part.trim();
        if !f.is_empty() {
            return Some((f.to_string(), ln, Some(col)));
        }
    }
    if let Ok(ln) = p1.parse::<u32>()
        && !p2.is_empty()
    {
        return Some((p2.to_string(), ln, None));
    }
    None
}

fn normalize_source_path(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if let Some(stripped) = s.strip_prefix("file://") {
        s = percent_decode_path(stripped);
    }
    if let Some(rel) = s.strip_prefix("/^repo/") {
        s = rel.to_string();
    }
    s
}

fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Apple `.xcactivitylog` (Gzipped SLF0) Tokenizer & Parser
// ============================================================================

#[derive(Debug, Clone)]
enum SlfToken {
    Int(u64),
    Double(f64),
    Str(String),
    /// Binary `NSData` payload (`<len>*<raw bytes>`), used by Xcode 16+/26+/27+ SLF0 v13
    /// `IDEFoundation.IDEActivityLogSectionAttachment` records such as `TaskMetrics`.
    Data(Vec<u8>),
    /// Registers a class name in the 1-based class table; stores its 1-based class ID.
    ClassName(usize),
    /// Instantiates a class by 1-based class ID.
    ObjectRef(usize),
    /// Starts a fixed-length array of `count` elements.
    Array(usize),
    Nil,
}

fn tokenize_slf0(data: &[u8]) -> Result<(u64, Vec<SlfToken>, Vec<String>)> {
    if !data.starts_with(b"SLF0") {
        bail!("invalid SLF0 header: stream does not begin with 'SLF0'");
    }
    let mut pos = 4usize;
    let mut class_table: Vec<String> = Vec::new();
    let mut tokens: Vec<SlfToken> = Vec::new();

    while pos < data.len() {
        // Ignore trailing CR/LF only at end-of-stream.
        if (data[pos] == b'\n' || data[pos] == b'\r')
            && data[pos..].iter().all(|&b| b == b'\n' || b == b'\r')
        {
            break;
        }
        if tokens.len() >= MAX_SLF_TOKENS {
            bail!("SLF0 token limit ({MAX_SLF_TOKENS}) exceeded");
        }

        let start = pos;
        let mut all_decimal = true;
        while pos < data.len() && data[pos].is_ascii_hexdigit() {
            if !data[pos].is_ascii_digit() {
                all_decimal = false;
            }
            pos += 1;
            if pos - start > 32 {
                bail!("corrupt SLF0 numeric prefix exceeding 32 characters at byte {start}");
            }
        }
        if pos >= data.len() {
            bail!("truncated SLF0 token at byte {start}");
        }

        let prefix = std::str::from_utf8(&data[start..pos])
            .with_context(|| format!("non-ASCII SLF0 prefix at byte {start}"))?;
        let delim = data[pos];
        pos += 1;

        match delim {
            b'-' => {
                if !prefix.is_empty() {
                    bail!(
                        "corrupt SLF0 nil token with unexpected prefix '{prefix}' at byte {start}"
                    );
                }
                tokens.push(SlfToken::Nil);
            }
            b'#' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 integer token '{prefix}#' at byte {start}");
                }
                let val = prefix
                    .parse::<u64>()
                    .with_context(|| format!("invalid SLF0 integer '{prefix}' at byte {start}"))?;
                tokens.push(SlfToken::Int(val));
            }
            b'^' => {
                if prefix.is_empty() || prefix.len() > 16 {
                    bail!("corrupt SLF0 double token '{prefix}^' at byte {start}");
                }
                let raw = u64::from_str_radix(prefix, 16).with_context(|| {
                    format!("invalid SLF0 hex double '{prefix}' at byte {start}")
                })?;
                let val = f64::from_bits(raw.swap_bytes());
                tokens.push(SlfToken::Double(if val.is_finite() { val } else { 0.0 }));
            }
            b'"' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 string length '{prefix}\"' at byte {start}");
                }
                let len = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 string length '{prefix}' at byte {start}")
                })?;
                let end = pos.checked_add(len).ok_or_else(|| {
                    anyhow::anyhow!("SLF0 string length overflow at byte {start}")
                })?;
                if end > data.len() {
                    bail!(
                        "truncated SLF0 string: declared {len} bytes at byte {pos}, only {} bytes remaining",
                        data.len() - pos
                    );
                }
                let s = String::from_utf8_lossy(&data[pos..end]).into_owned();
                pos = end;
                tokens.push(SlfToken::Str(s));
            }
            b'*' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 data length '{prefix}*' at byte {start}");
                }
                let len = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 data length '{prefix}' at byte {start}")
                })?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("SLF0 data length overflow at byte {start}"))?;
                if end > data.len() {
                    bail!(
                        "truncated SLF0 data: declared {len} bytes at byte {pos}, only {} bytes remaining",
                        data.len() - pos
                    );
                }
                tokens.push(SlfToken::Data(data[pos..end].to_vec()));
                pos = end;
            }
            b'%' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 class length '{prefix}%' at byte {start}");
                }
                let len = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 class length '{prefix}' at byte {start}")
                })?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("SLF0 class length overflow at byte {start}"))?;
                if end > data.len() {
                    bail!(
                        "truncated SLF0 class name: declared {len} bytes at byte {pos}, only {} bytes remaining",
                        data.len() - pos
                    );
                }
                let name = String::from_utf8_lossy(&data[pos..end]).into_owned();
                pos = end;
                class_table.push(name);
                tokens.push(SlfToken::ClassName(class_table.len()));
            }
            b'@' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 object reference '{prefix}@' at byte {start}");
                }
                let cid = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 class ref '{prefix}' at byte {start}")
                })?;
                tokens.push(SlfToken::ObjectRef(cid));
            }
            b'(' => {
                if prefix.is_empty() || !all_decimal {
                    bail!("corrupt SLF0 array length '{prefix}(' at byte {start}");
                }
                let count = prefix.parse::<usize>().with_context(|| {
                    format!("invalid SLF0 array count '{prefix}' at byte {start}")
                })?;
                tokens.push(SlfToken::Array(count));
            }
            other => {
                bail!(
                    "unknown SLF0 token delimiter 0x{other:02x} ('{}') at byte {}",
                    other as char,
                    pos - 1
                );
            }
        }
    }

    let version = match tokens.first() {
        Some(SlfToken::Int(v)) => *v,
        _ => bail!("SLF0 stream missing leading format version integer"),
    };
    Ok((version, tokens, class_table))
}

#[derive(Debug, Default)]
struct RawDocumentLocation {
    document_url: Option<String>,
    starting_line: Option<u32>,
    starting_column: Option<u32>,
}

#[derive(Debug, Default)]
struct RawActivityMessage {
    title: String,
    location: Option<RawDocumentLocation>,
    submessages: Vec<RawActivityMessage>,
}

#[derive(Debug, Default, Clone, Copy)]
struct RawTaskMetrics {
    max_rss_bytes: u64,
    cpu_time_ms: f64,
}

#[derive(Debug, Default)]
struct RawActivitySection {
    domain_type: String,
    title: String,
    signature: String,
    time_started: f64,
    time_stopped: f64,
    sub_sections: Vec<RawActivitySection>,
    text: Option<String>,
    messages: Vec<RawActivityMessage>,
    was_fetched_from_cache: bool,
    command_detail: Option<String>,
    /// `localizedResultString` ("Build succeeded" / "Build failed" on the root section).
    result: Option<String>,
    task_metrics: Option<RawTaskMetrics>,
}

struct SlfCursor<'a> {
    tokens: &'a [SlfToken],
    class_table: &'a [String],
    pos: usize,
    warnings: Vec<String>,
    extra_typechecks: Vec<SlowTypecheckEntry>,
}

impl<'a> SlfCursor<'a> {
    fn new(tokens: &'a [SlfToken], class_table: &'a [String]) -> Self {
        Self {
            tokens,
            class_table,
            pos: 1, // Skip leading version integer.
            warnings: Vec::new(),
            extra_typechecks: Vec::new(),
        }
    }

    fn class_name(&self, cid: usize) -> Option<&str> {
        cid.checked_sub(1)
            .and_then(|idx| self.class_table.get(idx))
            .map(String::as_str)
    }

    fn is_section_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_section_class)
    }

    fn is_message_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_message_class)
    }

    fn is_location_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_location_class)
    }

    fn is_attachment_class_id(&self, cid: usize) -> bool {
        self.class_name(cid).is_some_and(is_attachment_class)
    }

    fn peek(&self) -> Option<&SlfToken> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&SlfToken> {
        self.tokens.get(self.pos + offset)
    }

    fn is_at_section_start(&self) -> bool {
        match self.peek() {
            Some(SlfToken::ObjectRef(cid)) => self.is_section_class_id(*cid),
            Some(SlfToken::ClassName(cid)) => self.is_section_class_id(*cid),
            _ => false,
        }
    }

    /// `localizedResultString` of the record that closes an `xcodebuild` log after the root
    /// section (`..., <log UUID>, "Build succeeded" | "Build failed", ...`): the string right
    /// after the first UUID-shaped string in the next few tokens.
    fn trailing_result_string(&self) -> Option<String> {
        let end = (self.pos + 48).min(self.tokens.len());
        let window = self.tokens.get(self.pos..end)?;
        for pair in window.windows(2) {
            if matches!(pair[0], SlfToken::ClassName(_) | SlfToken::ObjectRef(_)) {
                return None;
            }
            if let (SlfToken::Str(uid), SlfToken::Str(result)) = (&pair[0], &pair[1])
                && is_uuid_text(uid)
            {
                return Some(result.clone());
            }
        }
        None
    }

    fn take_int(&mut self) -> Option<u64> {
        if let Some(SlfToken::Int(v)) = self.peek() {
            let out = *v;
            self.pos += 1;
            Some(out)
        } else {
            None
        }
    }

    fn take_double(&mut self) -> Option<f64> {
        if let Some(SlfToken::Double(v)) = self.peek() {
            let out = *v;
            self.pos += 1;
            Some(out)
        } else {
            None
        }
    }

    fn take_opt_str(&mut self) -> Option<Option<String>> {
        match self.peek() {
            Some(SlfToken::Str(s)) => {
                let out = s.clone();
                self.pos += 1;
                Some(Some(out))
            }
            Some(SlfToken::Nil) => {
                self.pos += 1;
                Some(None)
            }
            _ => None,
        }
    }

    /// Consume a section header (`ClassName` + `ObjectRef`, bare `ObjectRef`, or compact `ClassName`
    /// followed directly by `Int`), returning the matched class name if present.
    fn consume_section_header(&mut self) -> Option<String> {
        match self.peek() {
            Some(SlfToken::ClassName(cid)) if self.is_section_class_id(*cid) => {
                let cid = *cid;
                self.pos += 1;
                if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                    && self.is_section_class_id(*cid2)
                {
                    let name = self.class_name(*cid2).unwrap_or_default().to_string();
                    self.pos += 1;
                    return Some(name);
                }
                self.class_name(cid).map(String::from)
            }
            Some(SlfToken::ObjectRef(cid)) if self.is_section_class_id(*cid) => {
                let name = self.class_name(*cid).unwrap_or_default().to_string();
                self.pos += 1;
                Some(name)
            }
            _ => None,
        }
    }

    fn is_at_message_start(&self) -> bool {
        match self.peek() {
            Some(SlfToken::ObjectRef(cid)) => self.is_message_class_id(*cid),
            Some(SlfToken::ClassName(cid)) => self.is_message_class_id(*cid),
            _ => false,
        }
    }

    fn advance_to_next_message_bounded(&mut self) -> bool {
        let saved = self.pos;
        let limit = (self.pos + 24).min(self.tokens.len());
        while self.pos < limit {
            if self.is_at_section_start() {
                self.pos = saved;
                return false;
            }
            if self.is_at_message_start() {
                return true;
            }
            self.pos += 1;
        }
        self.pos = saved;
        false
    }

    fn advance_to_next_section(&mut self) -> bool {
        while self.pos < self.tokens.len() {
            if self.is_at_section_start() {
                return true;
            }
            if let Some(SlfToken::Str(text)) = self.tokens.get(self.pos)
                && text.contains("to type-check")
            {
                self.extra_typechecks
                    .extend(parse_slow_typecheck_warnings(text));
            }
            self.pos += 1;
        }
        false
    }

    fn parse_section(&mut self, depth: usize) -> Option<RawActivitySection> {
        if depth > MAX_SECTION_DEPTH {
            self.warnings.push(format!(
                "stopped descending SLF0 section tree past depth {MAX_SECTION_DEPTH}"
            ));
            return None;
        }
        let _class_name = self.consume_section_header()?;
        let _section_type = self.take_int()?;
        let domain_type = self.take_opt_str()?.unwrap_or_default();
        let title = self.take_opt_str()?.unwrap_or_default();
        let signature = self.take_opt_str()?.unwrap_or_default();
        let time_started = self.take_double().unwrap_or(0.0);
        let time_stopped = self.take_double().unwrap_or(time_started);

        let mut sub_sections = Vec::new();
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
            }
            Some(SlfToken::Array(count)) => {
                let count = *count;
                self.pos += 1;
                for _ in 0..count {
                    if !self.advance_to_next_section() {
                        self.warnings.push(format!(
                            "SLF0 section '{title}' ended before all {count} subSections were read"
                        ));
                        break;
                    }
                    if let Some(child) = self.parse_section(depth + 1) {
                        sub_sections.push(child);
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }

        // Trailing section fields after `subSections` — guarded so older/compact SLF0 streams
        // never swallow the next sibling section.
        let text = if !self.is_at_section_start() {
            self.take_opt_str().flatten()
        } else {
            None
        };

        let mut messages = Vec::new();
        if !self.is_at_section_start() {
            match self.peek() {
                Some(SlfToken::Nil) => {
                    self.pos += 1;
                }
                Some(SlfToken::Array(count)) => {
                    let count = *count;
                    self.pos += 1;
                    for _ in 0..count {
                        if self.is_at_section_start() {
                            break;
                        }
                        if !self.is_at_message_start() && !self.advance_to_next_message_bounded() {
                            break;
                        }
                        if let Some(msg) = self.parse_message(depth + 1) {
                            messages.push(msg);
                        } else {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }

        let _was_cancelled = if !self.is_at_section_start() {
            self.take_int().unwrap_or(0) != 0
        } else {
            false
        };
        let _is_quiet = if !self.is_at_section_start() {
            self.take_int().unwrap_or(0) != 0
        } else {
            false
        };
        let was_fetched_from_cache = if !self.is_at_section_start() {
            self.take_int().unwrap_or(0) != 0
        } else {
            false
        };
        // SLF0 v11+ (Xcode 15/16/26/27) includes a 4th section flags integer before `subtitle`.
        if !self.is_at_section_start() && matches!(self.peek(), Some(SlfToken::Int(_))) {
            let _ = self.take_int();
        }

        // subtitle
        if !self.is_at_section_start() {
            let _ = self.take_opt_str();
        }
        // location
        if !self.is_at_section_start() {
            let _ = self.parse_optional_location();
        }
        // commandDetailDescription
        let command_detail = if !self.is_at_section_start() {
            self.take_opt_str().flatten()
        } else {
            None
        };
        // uniqueIdentifier, localizedResultString, xcbuildSignature (optional across versions)
        let mut result = None;
        for idx in 0..3 {
            if self.is_at_section_start() {
                break;
            }
            let Some(value) = self.take_opt_str() else {
                break;
            };
            if idx == 1 {
                result = value;
            }
        }
        // Optional SLF0 v13 attachments array (e.g. `TaskMetrics` with `maxRSS`, `utime`, `stime`).
        let task_metrics = if !self.is_at_section_start() {
            self.parse_optional_attachments()
        } else {
            None
        };

        Some(RawActivitySection {
            domain_type,
            title,
            signature,
            time_started,
            time_stopped,
            sub_sections,
            text,
            messages,
            was_fetched_from_cache,
            command_detail,
            result,
            task_metrics,
        })
    }

    fn parse_optional_attachments(&mut self) -> Option<RawTaskMetrics> {
        let count = match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
                return None;
            }
            Some(SlfToken::Array(c)) => {
                let c = *c;
                self.pos += 1;
                c
            }
            _ => return None,
        };
        let mut best: Option<RawTaskMetrics> = None;
        for _ in 0..count {
            if self.is_at_section_start() {
                break;
            }
            match self.peek() {
                Some(SlfToken::ClassName(cid)) if self.is_attachment_class_id(*cid) => {
                    self.pos += 1;
                    if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                        && self.is_attachment_class_id(*cid2)
                    {
                        self.pos += 1;
                    }
                }
                Some(SlfToken::ObjectRef(cid)) if self.is_attachment_class_id(*cid) => {
                    self.pos += 1;
                }
                _ => break,
            }
            let ident = self.take_opt_str().flatten().unwrap_or_default();
            let _major = self.take_int();
            let _minor = self.take_int();
            let payload_bytes: Option<Vec<u8>> = match self.peek() {
                Some(SlfToken::Data(b)) => {
                    let out = b.clone();
                    self.pos += 1;
                    Some(out)
                }
                Some(SlfToken::Str(s)) => {
                    let out = s.as_bytes().to_vec();
                    self.pos += 1;
                    Some(out)
                }
                Some(SlfToken::Nil) => {
                    self.pos += 1;
                    None
                }
                _ => None,
            };
            // Optional trailing attachment flags integer in Xcode 26/27 SLF0 v13.
            if matches!(self.peek(), Some(SlfToken::Int(_))) {
                let _ = self.take_int();
            }
            if ident.ends_with(".TaskMetrics")
                && let Some(raw) = payload_bytes.as_deref()
                && let Some(tm) = parse_task_metrics_json(raw)
            {
                let replace = best.is_none_or(|b| tm.max_rss_bytes > b.max_rss_bytes);
                if replace {
                    best = Some(tm);
                }
            }
        }
        best
    }

    fn parse_message(&mut self, depth: usize) -> Option<RawActivityMessage> {
        if depth > MAX_SECTION_DEPTH {
            return None;
        }
        // Consume optional ClassName + ObjectRef for message classes.
        match self.peek() {
            Some(SlfToken::ClassName(cid)) if self.is_message_class_id(*cid) => {
                self.pos += 1;
                if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                    && self.is_message_class_id(*cid2)
                {
                    self.pos += 1;
                }
            }
            Some(SlfToken::ObjectRef(cid)) if self.is_message_class_id(*cid) => {
                self.pos += 1;
            }
            _ => return None,
        }

        let title = self.take_opt_str()?.unwrap_or_default();
        let _short_title = self.take_opt_str();
        let _time_emitted = self.take_int();
        let _range_end = self.take_int();
        let _range_loc = self.take_int();

        let mut submessages = Vec::new();
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
            }
            Some(SlfToken::Array(count)) => {
                let count = *count;
                self.pos += 1;
                for _ in 0..count {
                    if let Some(sub) = self.parse_message(depth + 1) {
                        submessages.push(sub);
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }

        let _severity = self.take_int();
        let _msg_type = self.take_opt_str();
        let location = self.parse_optional_location();
        let _category_ident = self.take_opt_str();

        // secondaryLocations
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
            }
            Some(SlfToken::Array(count)) => {
                let count = *count;
                self.pos += 1;
                for _ in 0..count {
                    if self.parse_optional_location().is_none() {
                        break;
                    }
                }
            }
            _ => {}
        }
        // additionalDescription
        let _additional_desc = self.take_opt_str();

        Some(RawActivityMessage {
            title,
            location,
            submessages,
        })
    }

    fn parse_optional_location(&mut self) -> Option<RawDocumentLocation> {
        match self.peek() {
            Some(SlfToken::Nil) => {
                self.pos += 1;
                return None;
            }
            Some(SlfToken::ClassName(cid)) if self.is_location_class_id(*cid) => {
                let class_name = self.class_name(*cid).unwrap_or_default().to_string();
                self.pos += 1;
                if let Some(SlfToken::ObjectRef(cid2)) = self.peek()
                    && self.is_location_class_id(*cid2)
                {
                    self.pos += 1;
                }
                return Some(self.parse_location_fields(&class_name));
            }
            Some(SlfToken::ObjectRef(cid)) if self.is_location_class_id(*cid) => {
                let class_name = self.class_name(*cid).unwrap_or_default().to_string();
                self.pos += 1;
                return Some(self.parse_location_fields(&class_name));
            }
            _ => {}
        }
        // Handle unknown nested non-section class registered inline (skip its class token if needed).
        if let Some(SlfToken::ClassName(cid)) = self.peek()
            && !self.is_section_class_id(*cid)
            && matches!(self.peek_at(1), Some(SlfToken::ObjectRef(_)))
        {
            return None;
        }
        None
    }

    fn parse_location_fields(&mut self, class_name: &str) -> RawDocumentLocation {
        let document_url = self.take_opt_str().flatten();
        let _timestamp = self.take_double();
        if !class_name.contains("TextDocumentLocation") {
            return RawDocumentLocation {
                document_url,
                starting_line: None,
                starting_column: None,
            };
        }
        let start_line_raw = self.take_int();
        let start_col_raw = self.take_int();
        let _end_line = self.take_int();
        let _end_col = self.take_int();
        let _char_range_end = self.take_int();
        let _char_range_loc = self.take_int();
        // Optional `locationEncoding` integer present in newer Xcode logs.
        if matches!(self.peek(), Some(SlfToken::Int(_))) {
            let _ = self.take_int();
        }
        let starting_line = start_line_raw
            .filter(|&v| v < MAX_REASONABLE_SOURCE_LOC)
            .map(|v| (v as u32).saturating_add(1));
        let starting_column = start_col_raw
            .filter(|&v| v < MAX_REASONABLE_SOURCE_LOC)
            .map(|v| (v as u32).saturating_add(1));

        RawDocumentLocation {
            document_url,
            starting_line,
            starting_column,
        }
    }
}

fn is_uuid_text(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_section_class(class_name: &str) -> bool {
    class_name == "IDECommandLineBuildLog"
        || (class_name.contains("ActivityLog")
            && (class_name.ends_with("Section") || class_name.ends_with("Log")))
}

fn is_message_class(class_name: &str) -> bool {
    class_name.contains("ActivityLog") && class_name.ends_with("Message")
}

fn is_location_class(class_name: &str) -> bool {
    class_name.ends_with("DocumentLocation")
}

fn is_attachment_class(class_name: &str) -> bool {
    class_name.ends_with("ActivityLogSectionAttachment")
}

fn parse_task_metrics_json(raw: &[u8]) -> Option<RawTaskMetrics> {
    let val: Value = serde_json::from_slice(raw).ok()?;
    let obj = val.as_object()?;
    let max_rss_bytes = obj.get("maxRSS").and_then(Value::as_u64).unwrap_or(0);
    let utime_us = obj.get("utime").and_then(Value::as_u64).unwrap_or(0);
    let stime_us = obj.get("stime").and_then(Value::as_u64).unwrap_or(0);
    let cpu_time_ms = round_ms(utime_us.saturating_add(stime_us) as f64 / 1000.0);
    if max_rss_bytes == 0 && cpu_time_ms <= 0.0 {
        return None;
    }
    Some(RawTaskMetrics {
        max_rss_bytes,
        cpu_time_ms,
    })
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

struct DecodedSlf0Root {
    root: RawActivitySection,
    result: Option<String>,
    warnings: Vec<String>,
    extra_typechecks: Vec<SlowTypecheckEntry>,
}

fn decode_slf0_root_section(
    bytes: &[u8],
    max_decompressed_bytes: usize,
) -> Result<DecodedSlf0Root> {
    if bytes.is_empty() {
        bail!("xcactivitylog input is empty");
    }
    let decoded_owned: Vec<u8>;
    let slf_bytes: &[u8] = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut decoder =
            GzDecoder::new(bytes).take(max_decompressed_bytes.saturating_add(1) as u64);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .context("decompressing gzip .xcactivitylog stream")?;
        if out.len() > max_decompressed_bytes {
            bail!(
                "xcactivitylog decompressed payload exceeds safety limit of {max_decompressed_bytes} bytes"
            );
        }
        decoded_owned = out;
        &decoded_owned
    } else if bytes.starts_with(b"SLF0") {
        if bytes.len() > max_decompressed_bytes {
            bail!(
                "xcactivitylog SLF0 payload ({} bytes) exceeds safety limit of {max_decompressed_bytes} bytes",
                bytes.len()
            );
        }
        bytes
    } else {
        bail!("invalid xcactivitylog: expected gzip stream (0x1f 0x8b) or SLF0 magic header");
    };

    let (_version, tokens, class_table) = tokenize_slf0(slf_bytes)?;
    let mut cursor = SlfCursor::new(&tokens, &class_table);
    if !cursor.advance_to_next_section() {
        bail!("SLF0 stream contains no IDEActivityLogSection records");
    }
    let root = cursor
        .parse_section(0)
        .ok_or_else(|| anyhow::anyhow!("failed to parse root IDEActivityLogSection from SLF0"))?;
    let result = root
        .result
        .clone()
        .or_else(|| cursor.trailing_result_string());
    Ok(DecodedSlf0Root {
        root,
        result,
        warnings: cursor.warnings,
        extra_typechecks: cursor.extra_typechecks,
    })
}

/// Decompress (if gzipped) and parse an Apple `.xcactivitylog` byte slice using the default
/// 64 MiB decompressed safety cap.
pub fn parse_xcactivitylog_bytes(bytes: &[u8]) -> Result<BuildTraceReport> {
    parse_xcactivitylog_bytes_with_limit(bytes, MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES)
}

/// Decompress (if gzipped) and parse an Apple `.xcactivitylog` byte slice with a caller-specified
/// decompressed byte cap (useful for hermetic gzip-bomb tests).
pub fn parse_xcactivitylog_bytes_with_limit(
    bytes: &[u8],
    max_decompressed_bytes: usize,
) -> Result<BuildTraceReport> {
    let DecodedSlf0Root {
        root,
        result,
        warnings,
        extra_typechecks,
    } = decode_slf0_root_section(bytes, max_decompressed_bytes)?;

    let mut min_start = f64::INFINITY;
    collect_min_start(&root, &mut min_start);
    if !min_start.is_finite() {
        min_start = if root.time_started.is_finite() && root.time_started > 0.0 {
            root.time_started
        } else {
            0.0
        };
    }

    let recorded_at_unix = if min_start > 1_000_000.0 {
        (min_start + CF_ABSOLUTE_TIME_EPOCH_OFFSET_SECS) as u64
    } else {
        now_unix_secs()
    };

    let scheme = infer_scheme_from_root_title(&root.title);
    let root_wall_ms = if root.time_stopped >= root.time_started && root.time_started > 0.0 {
        Some((root.time_stopped - root.time_started) * 1000.0)
    } else {
        None
    };

    let mut spans = Vec::new();
    let mut slow_typechecks = extra_typechecks;
    let mut next_span_seq = 1usize;

    collect_spans_and_typechecks(
        &root,
        true,
        None,
        min_start,
        &mut next_span_seq,
        &mut spans,
        &mut slow_typechecks,
    );

    let mut report = finalize_build_trace_report(
        "xcactivitylog",
        recorded_at_unix,
        None,
        scheme,
        root_wall_ms,
        spans,
        slow_typechecks,
        warnings,
    );
    report.build_result = normalize_build_result(result.as_deref());
    Ok(report)
}

fn read_xcactivitylog_file_bytes(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting xcactivitylog {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlinked xcactivitylog {}",
            path.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!(
            "xcactivitylog path is not a regular file: {}",
            path.display()
        );
    }
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    if buf.len() > MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES {
        bail!(
            "xcactivitylog file {} exceeds maximum allowed size ({MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES} bytes)",
            path.display()
        );
    }
    Ok(buf)
}

/// Read and parse an `.xcactivitylog` file from disk safely (refusing symlinks and enforcing
/// size limits).
pub fn parse_xcactivitylog_file(path: &Path) -> Result<BuildTraceReport> {
    let buf = read_xcactivitylog_file_bytes(path)?;
    parse_xcactivitylog_bytes(&buf)
        .with_context(|| format!("parsing xcactivitylog {}", path.display()))
}

/// Maximum length of a single captured driver command line in [`ActivityLogDriverLine`].
const MAX_DRIVER_LINE_BYTES: usize = 8192;
/// Maximum representative driver lines retained per `(target, tool)` pair in a summary.
const MAX_DRIVER_LINES_PER_TARGET_TOOL: usize = 4;
/// Maximum total representative driver lines retained in [`ActivityLogDriverSummary`].
const MAX_DRIVER_LINES_TOTAL: usize = 128;

fn recognized_driver_tool_basename(exe: &str) -> Option<&'static str> {
    let unquoted = exe.trim_matches(|c| c == '"' || c == '\'');
    let base = unquoted.rsplit('/').next().unwrap_or(unquoted);
    match base {
        "swiftc" | "swift-driver" => Some("swiftc"),
        "swift-frontend" => Some("swift-frontend"),
        "clang" => Some("clang"),
        "clang++" => Some("clang++"),
        "ld" | "ld-prime" => Some("ld"),
        "libtool" => Some("libtool"),
        "actool" => Some("actool"),
        "ibtool" => Some("ibtool"),
        "metal" => Some("metal"),
        "metallib" => Some("metallib"),
        "momc" => Some("momc"),
        "dsymutil" => Some("dsymutil"),
        "xcstringstool" => Some("xcstringstool"),
        _ => None,
    }
}

/// Split off the leading executable token and trailing argument string from a build driver line.
/// Handles quoted paths (`"/Applications/Xcode 27.2.app/.../swift-frontend"`), backslash-escaped
/// spaces (`/Applications/Xcode\ 27.2.app/.../swift-frontend`), and unquoted `.app/Contents/...`
/// Xcode bundle paths containing spaces before the first argument.
fn split_leading_executable_token(line: &str) -> Option<(String, &str)> {
    let trimmed = line.trim();
    let mut chars = trimmed.char_indices().peekable();
    let (_, first_ch) = chars.peek().copied()?;

    if first_ch == '"' || first_ch == '\'' {
        let quote = first_ch;
        chars.next();
        let mut out = String::new();
        while let Some((idx, ch)) = chars.next() {
            if quote == '"'
                && ch == '\\'
                && let Some((_, escaped)) = chars.next()
            {
                out.push(escaped);
                continue;
            }
            if ch == quote {
                return Some((out, trimmed[idx + ch.len_utf8()..].trim_start()));
            }
            out.push(ch);
        }
        return Some((out, ""));
    }

    // Scan unquoted token honoring `\ ` shell escapes using UTF-8 char_indices.
    let mut out = String::new();
    let mut end_idx = trimmed.len();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\'
            && let Some((_, escaped)) = chars.next()
        {
            out.push(escaped);
            continue;
        }
        if ch.is_ascii_whitespace() {
            end_idx = idx;
            break;
        }
        out.push(ch);
    }
    let rest = trimmed[end_idx..].trim_start();

    // Unquoted Xcode bundle path with raw spaces (e.g.
    // `/Applications/Xcode 27.2.app/Contents/Developer/.../swift-frontend -c ...`):
    // extend across spaces into `.app/Contents/` ONLY when the initial whitespace-delimited token
    // is NOT already a recognized driver tool and there are no flags (` -`) or separate paths (` /`)
    // before `.app/`.
    if out.starts_with('/')
        && !out.contains(".app/")
        && recognized_driver_tool_basename(&out).is_none()
        && let Some(app_pos) = trimmed.find(".app/")
    {
        let before_app = &trimmed[..app_pos];
        let after_app = &trimmed[app_pos + 5..];
        if !before_app.contains(" -")
            && !before_app.contains(" /")
            && after_app.starts_with("Contents/")
        {
            let tail_len = after_app
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(after_app.len());
            let full_end = app_pos + 5 + tail_len;
            let candidate = trimmed[..full_end].replace("\\ ", " ");
            let tail = trimmed[full_end..].trim_start();
            return Some((candidate, tail));
        }
    }

    Some((out, rest))
}

fn recognize_driver_tool(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("cd ")
        || trimmed.starts_with("export ")
        || trimmed.starts_with("builtin-")
    {
        return None;
    }
    let (exe, _) = split_leading_executable_token(trimmed)?;
    recognized_driver_tool_basename(&exe)
}

fn extract_driver_flags(line: &str) -> Vec<String> {
    let mut flags = Vec::new();
    let mut seen = HashSet::new();
    let rest = split_leading_executable_token(line)
        .map(|(_, tail)| tail)
        .unwrap_or(line);
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut i = 0usize;
    while i < tokens.len() && flags.len() < 48 {
        let tok = tokens[i].trim_matches(|c| c == '"' || c == '\'');
        if tok.starts_with('-') && tok.len() <= 80 {
            let take_arg = matches!(
                tok,
                "-target"
                    | "-swift-version"
                    | "-module-name"
                    | "-sdk"
                    | "-isysroot"
                    | "-arch"
                    | "-std"
                    | "-platform_version"
                    | "-Xcc"
                    | "-Xlinker"
                    | "-Xfrontend"
            );
            let item = if take_arg && i + 1 < tokens.len() {
                let next = tokens[i + 1].trim_matches(|c| c == '"' || c == '\'');
                i += 1;
                if next.starts_with('/') {
                    format!("{tok} <path>")
                } else {
                    format!("{tok} {next}")
                }
            } else if tok.starts_with("-I/")
                || tok.starts_with("-F/")
                || tok.starts_with("-L/")
                || tok.starts_with("-fmodule-map-file=/")
            {
                let prefix = &tok[..tok.find('/').unwrap_or(tok.len())];
                format!("{prefix}<path>")
            } else {
                tok.to_string()
            };
            if seen.insert(item.clone()) {
                flags.push(item);
            }
        }
        i += 1;
    }
    flags
}

fn truncate_driver_line(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= MAX_DRIVER_LINE_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_DRIVER_LINE_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

fn collect_driver_lines_recursive(
    section: &RawActivitySection,
    inherited_target: Option<&str>,
    targets_seen: &mut BTreeSet<String>,
    targets_with_lines: &mut BTreeSet<String>,
    counts_by_target: &mut BTreeMap<String, usize>,
    per_target_tool_counts: &mut BTreeMap<(String, String), usize>,
    lines: &mut Vec<ActivityLogDriverLine>,
) {
    let own_target = extract_target_name(section);
    let current_target = own_target.as_deref().or(inherited_target);
    if let Some(t) = current_target
        && !t.trim().is_empty()
    {
        targets_seen.insert(t.to_string());
    }

    let mut found_in_command_detail = false;
    for source_opt in [section.command_detail.as_deref(), section.text.as_deref()] {
        if found_in_command_detail {
            break;
        }
        let Some(blob) = source_opt else {
            continue;
        };
        for raw_line in blob.split(['\n', '\r']) {
            let Some(tool) = recognize_driver_tool(raw_line) else {
                continue;
            };
            found_in_command_detail = true;
            let target = current_target.unwrap_or("build").to_string();
            targets_seen.insert(target.clone());
            targets_with_lines.insert(target.clone());
            *counts_by_target.entry(target.clone()).or_insert(0) += 1;
            let bucket = per_target_tool_counts
                .entry((target.clone(), tool.to_string()))
                .or_insert(0);
            if *bucket < MAX_DRIVER_LINES_PER_TARGET_TOOL && lines.len() < MAX_DRIVER_LINES_TOTAL {
                *bucket += 1;
                lines.push(ActivityLogDriverLine {
                    target,
                    tool: tool.to_string(),
                    title: section.title.trim().to_string(),
                    command_line: truncate_driver_line(raw_line),
                    flags: extract_driver_flags(raw_line),
                });
            }
        }
    }

    for child in &section.sub_sections {
        collect_driver_lines_recursive(
            child,
            current_target,
            targets_seen,
            targets_with_lines,
            counts_by_target,
            per_target_tool_counts,
            lines,
        );
    }
}

/// Decompress (if gzipped) and extract per-target compiler/linker driver invocations from an
/// `.xcactivitylog` byte slice using the default 64 MiB decompressed cap.
pub fn extract_xcactivitylog_driver_lines_bytes(bytes: &[u8]) -> Result<ActivityLogDriverSummary> {
    extract_xcactivitylog_driver_lines_bytes_with_limit(bytes, MAX_XCACTIVITYLOG_DECOMPRESSED_BYTES)
}

/// Decompress (if gzipped) and extract per-target compiler/linker driver invocations from an
/// `.xcactivitylog` byte slice with a caller-specified decompressed size limit.
pub fn extract_xcactivitylog_driver_lines_bytes_with_limit(
    bytes: &[u8],
    max_decompressed_bytes: usize,
) -> Result<ActivityLogDriverSummary> {
    let DecodedSlf0Root { root, result, .. } =
        decode_slf0_root_section(bytes, max_decompressed_bytes)?;
    let mut targets_seen = BTreeSet::new();
    let mut targets_with_lines = BTreeSet::new();
    let mut counts_by_target = BTreeMap::new();
    let mut per_target_tool_counts = BTreeMap::new();
    let mut driver_lines = Vec::new();
    collect_driver_lines_recursive(
        &root,
        None,
        &mut targets_seen,
        &mut targets_with_lines,
        &mut counts_by_target,
        &mut per_target_tool_counts,
        &mut driver_lines,
    );
    Ok(ActivityLogDriverSummary {
        scheme: infer_scheme_from_root_title(&root.title),
        build_result: normalize_build_result(result.as_deref()),
        targets_seen: targets_seen.into_iter().collect(),
        targets_with_driver_lines: targets_with_lines.into_iter().collect(),
        driver_line_counts_by_target: counts_by_target,
        driver_lines,
    })
}

/// Safely read and extract per-target compiler/linker driver lines from an `.xcactivitylog` file
/// on disk (refusing symlinks and enforcing size caps).
pub fn extract_xcactivitylog_driver_lines_file(path: &Path) -> Result<ActivityLogDriverSummary> {
    let buf = read_xcactivitylog_file_bytes(path)?;
    extract_xcactivitylog_driver_lines_bytes(&buf)
        .with_context(|| format!("extracting driver lines from {}", path.display()))
}

/// Scan DerivedData roots for the newest `Logs/Build/*.xcactivitylog` file (symlink-safe).
///
/// Accepts direct `Logs/Build` directories, single-project DerivedData directories containing
/// `Logs/Build`, or parent DerivedData directories containing `<Project-hash>/Logs/Build`.
///
/// With `workspace`, only DerivedData folders whose `info.plist` `WorkspacePath` lies inside
/// that directory count. A folder under a parent DerivedData root (Xcode's shared one holds
/// every project's builds) must name its workspace; a root given directly may lack `info.plist`.
pub fn find_latest_xcactivitylog(
    search_roots: &[PathBuf],
    workspace: Option<&Path>,
) -> Option<PathBuf> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    let workspace = workspace.map(|w| (w.to_path_buf(), crate::disk::canonical_or_lexical(w)));
    let belongs = |dd_dir: &Path, needs_plist: bool| match &workspace {
        None => true,
        Some((raw, canonical)) => match crate::disk::read_derived_data_workspace_path(dd_dir) {
            Some(p) => {
                p.starts_with(raw) || crate::disk::canonical_or_lexical(&p).starts_with(canonical)
            }
            None => !needs_plist,
        },
    };

    for root in search_roots {
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }

        // Case 1: root itself contains `*.xcactivitylog` (e.g. caller passed `.../Logs/Build`).
        if root.ancestors().nth(2).is_none_or(|dd| belongs(dd, false)) {
            scan_xcactivitylog_dir(root, &mut best);
        }

        // Case 2: root is a DerivedData project directory (`<root>/Logs/Build`).
        if belongs(root, false) {
            scan_xcactivitylog_dir(&root.join("Logs").join("Build"), &mut best);
        }

        // Case 3: root is a parent DerivedData folder (`<root>/<Project>/Logs/Build`).
        if let Ok(rd) = fs::read_dir(root) {
            let mut subdirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            subdirs.sort();
            for sub in subdirs {
                let Ok(sm) = fs::symlink_metadata(&sub) else {
                    continue;
                };
                if sm.file_type().is_symlink() || !sm.file_type().is_dir() || !belongs(&sub, true) {
                    continue;
                }
                let nested_logs = sub.join("Logs").join("Build");
                scan_xcactivitylog_dir(&nested_logs, &mut best);
            }
        }
    }

    best.map(|(_, p)| p)
}

fn scan_xcactivitylog_dir(dir: &Path, best: &mut Option<(SystemTime, PathBuf)>) {
    let Ok(dm) = fs::symlink_metadata(dir) else {
        return;
    };
    if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.extension().and_then(|s| s.to_str()) != Some("xcactivitylog") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        let replace = match best {
            None => true,
            Some((best_time, best_path)) => {
                modified > *best_time || (modified == *best_time && path > *best_path)
            }
        };
        if replace {
            *best = Some((modified, path));
        }
    }
}

fn collect_min_start(sec: &RawActivitySection, min_start: &mut f64) {
    if sec.time_started.is_finite() && sec.time_started > 0.0 && sec.time_started < *min_start {
        *min_start = sec.time_started;
    }
    for child in &sec.sub_sections {
        collect_min_start(child, min_start);
    }
}

fn infer_scheme_from_root_title(title: &str) -> Option<String> {
    let t = title.trim();
    if let Some(idx) = t.find(" with scheme ") {
        let rest = &t[idx + " with scheme ".len()..];
        let name = rest
            .split(" and configuration ")
            .next()
            .unwrap_or(rest)
            .trim()
            .trim_matches('\'')
            .trim_matches('"');
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    for prefix in [
        "Build ",
        "Archive ",
        "Test ",
        "Analyze ",
        "Clean ",
        "Building ",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            let clean = rest.trim().trim_matches('\'').trim_matches('"');
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn extract_target_name(section: &RawActivitySection) -> Option<String> {
    for source in [&section.signature, &section.title] {
        if let Some(idx) = source.find("(in target '") {
            let after = &source[idx + "(in target '".len()..];
            if let Some(end) = after.find('\'') {
                let t = after[..end].trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    let trimmed_title = section.title.trim();
    for prefix in ["Build target ", "Prepare target "] {
        if let Some(rest) = trimmed_title.strip_prefix(prefix) {
            let name = rest
                .split(" of project ")
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches('\'')
                .trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn is_target_wrapper_section(section: &RawActivitySection) -> bool {
    let dom = section.domain_type.to_ascii_lowercase();
    dom.contains(".target.")
        || dom.ends_with(".target")
        || section.title.trim().starts_with("Build target ")
}

fn classify_span_category(
    domain_type: &str,
    title: &str,
    signature: &str,
    command_detail: Option<&str>,
    file: Option<&str>,
) -> &'static str {
    let combined = format!(
        "{domain_type} {title} {signature} {}",
        command_detail.unwrap_or("")
    );
    let low = combined.to_ascii_lowercase();

    if low.contains("scandependencies")
        || low.contains("compileswiftmodule")
        || low.contains("compileclangmodule")
        || low.contains("explicit-module")
        || low.contains("explicitmodule")
        || low.contains("swiftemitmodule")
        || low.contains("emitswiftmodule")
    {
        return "explicit-modules";
    }
    if low.contains("compileswift")
        || low.contains("swiftcompile")
        || low.contains("compile swift")
        || low.contains("mergeswiftmodule")
        || low.contains("swift-frontend")
        || file.is_some_and(|f| f.ends_with(".swift"))
    {
        return "compile-swift";
    }
    if low.contains("compilec ")
        || low.contains("compileobjc")
        || low.contains("processpch")
        || file.is_some_and(|f| {
            f.ends_with(".c")
                || f.ends_with(".m")
                || f.ends_with(".mm")
                || f.ends_with(".cpp")
                || f.ends_with(".cc")
                || f.ends_with(".cxx")
        })
    {
        return "compile-c";
    }
    if low.contains("phasescriptexecution")
        || low.contains("run custom shell script")
        || low.contains("shellscript")
    {
        return "script";
    }
    if low.contains("codesign") || low.contains("processproductpackaging") {
        return "codesign";
    }
    if low.contains("compileassetcatalog")
        || low.contains("actool")
        || low.contains("compilestoryboard")
        || low.contains("compilexib")
        || low.contains("ibtool")
        || low.contains("cpresource")
        || low.contains("copypngfile")
        || low.contains("copystringsfile")
        || low.contains("compilemetalfile")
        || low.contains("processinfoplistfile")
        || low.contains("momc")
    {
        return "resource";
    }
    if signature.starts_with("Ld ")
        || title.starts_with("Link ")
        || low.contains("libtool ")
        || low.contains("createuniversalbinary")
        || low.contains("generatedsymfile")
    {
        return "link";
    }
    if dom_is_target(&low) || title.trim().starts_with("Build target ") {
        return "target";
    }
    "other"
}

fn dom_is_target(lower_combined: &str) -> bool {
    lower_combined.contains("domaintype.target.")
        || lower_combined.contains("buildlogsection.target")
}

fn extract_span_file(title: &str, signature: &str, command_detail: Option<&str>) -> Option<String> {
    const EXTS: [&str; 12] = [
        ".swift",
        ".mm",
        ".cpp",
        ".cc",
        ".cxx",
        ".m",
        ".c",
        ".xcassets",
        ".storyboard",
        ".xib",
        ".metal",
        ".xcdatamodeld",
    ];
    struct SpanTok {
        start: usize,
        end: usize,
        text: String,
        explicit_group: bool,
    }
    let tokenize_shell_aware = |line: &str| -> Vec<SpanTok> {
        let bytes = line.as_bytes();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            let mut buf = String::new();
            let mut explicit_group = false;
            let mut quote: Option<u8> = None;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = quote {
                    if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                        i += 1;
                        let ch = line[i..].chars().next().unwrap();
                        buf.push(ch);
                        i += ch.len_utf8();
                        continue;
                    }
                    if b == q {
                        quote = None;
                        i += 1;
                        continue;
                    }
                    let ch = line[i..].chars().next().unwrap();
                    buf.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                if b.is_ascii_whitespace() {
                    break;
                }
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                    explicit_group = true;
                    i += 1;
                    continue;
                }
                if b == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if next == b' '
                        || next == b'\t'
                        || next == b'\\'
                        || next == b'"'
                        || next == b'\''
                    {
                        explicit_group = true;
                        i += 1;
                        let ch = line[i..].chars().next().unwrap();
                        buf.push(ch);
                        i += ch.len_utf8();
                        continue;
                    }
                }
                let ch = line[i..].chars().next().unwrap();
                buf.push(ch);
                i += ch.len_utf8();
            }
            out.push(SpanTok {
                start,
                end: i,
                text: buf,
                explicit_group,
            });
        }
        out
    };

    let find_in = |text: &str| -> Option<String> {
        fn trim_delims(s: &str) -> &str {
            s.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '[' | ']'))
        }
        // `SwiftCompile normal arm64 Compiling\ File.swift /path/File.swift` starts with the
        // task's escaped description; it names the file only when no path follows.
        let mut description: Option<String> = None;
        for line in text.split(['\n', '\r']) {
            let toks = tokenize_shell_aware(line);
            for (idx, st) in toks.iter().enumerate() {
                let tok = trim_delims(&st.text);
                if tok.is_empty() || tok.starts_with('-') {
                    continue;
                }
                if !EXTS.iter().any(|ext| tok.ends_with(ext)) {
                    continue;
                }
                let is_path = tok.contains('/') || tok.starts_with("file://");
                if st.explicit_group && !is_path {
                    description.get_or_insert_with(|| normalize_source_path(tok));
                    continue;
                }
                if st.explicit_group || tok.starts_with('/') || tok.starts_with("file://") {
                    return Some(normalize_source_path(tok));
                }
                // Reconstruct unquoted paths containing spaces (e.g. Xcode activitylog signatures
                // `CompileSwift normal arm64 /Users/me/My App/My File.swift (in target 'App')`)
                // by looking back to the nearest unflagged `/` or `file://` path prefix on this line.
                let mut root_idx = None;
                for j in (0..idx).rev() {
                    let prev_tok = trim_delims(&toks[j].text);
                    if prev_tok.starts_with('-') {
                        break;
                    }
                    if prev_tok.starts_with('/') || prev_tok.starts_with("file://") {
                        let preceded_by_non_src_flag = j > 0
                            && trim_delims(&toks[j - 1].text).starts_with('-')
                            && !matches!(trim_delims(&toks[j - 1].text), "-c" | "-primary-file");
                        if !preceded_by_non_src_flag {
                            root_idx = Some(j);
                        }
                        break;
                    }
                }
                if let Some(ridx) = root_idx {
                    let raw_span = trim_delims(&line[toks[ridx].start..st.end]);
                    if !raw_span.is_empty() {
                        return Some(normalize_source_path(raw_span));
                    }
                }
                return Some(normalize_source_path(tok));
            }
        }
        description
    };

    find_in(signature)
        .or_else(|| command_detail.and_then(find_in))
        .or_else(|| find_in(title))
}

fn collect_messages_typechecks(messages: &[RawActivityMessage], out: &mut Vec<SlowTypecheckEntry>) {
    for msg in messages {
        if let Some(dur_ms) = extract_typecheck_duration_ms(&msg.title)
            && let Some(ref loc) = msg.location
            && let Some(ref url) = loc.document_url
        {
            let file = normalize_source_path(url);
            if !file.is_empty() {
                out.push(SlowTypecheckEntry {
                    file,
                    line: loc.starting_line.unwrap_or(1),
                    column: loc.starting_column,
                    duration_ms: dur_ms,
                    symbol_or_message: msg.title.trim().to_string(),
                });
            }
        }
        if !msg.submessages.is_empty() {
            collect_messages_typechecks(&msg.submessages, out);
        }
    }
}

fn collect_spans_and_typechecks(
    section: &RawActivitySection,
    is_root: bool,
    inherited_target: Option<&str>,
    min_start: f64,
    next_span_seq: &mut usize,
    spans: &mut Vec<BuildTraceSpan>,
    slow_typechecks: &mut Vec<SlowTypecheckEntry>,
) {
    if let Some(ref txt) = section.text {
        slow_typechecks.extend(parse_slow_typecheck_warnings(txt));
    }
    if !section.messages.is_empty() {
        collect_messages_typechecks(&section.messages, slow_typechecks);
    }

    let own_target = extract_target_name(section);
    let current_target = own_target.as_deref().or(inherited_target);

    if !section.sub_sections.is_empty() {
        let is_target_container = is_target_wrapper_section(section);
        // Recurse into child sections first.
        let before_len = spans.len();
        let before_seq = *next_span_seq;
        for child in &section.sub_sections {
            collect_spans_and_typechecks(
                child,
                false,
                current_target,
                min_start,
                next_span_seq,
                spans,
                slow_typechecks,
            );
        }
        if is_root {
            return;
        }
        if is_target_container {
            // Only emit a container span if it produced no child spans (or is an empty cached target).
            if spans.len() == before_len {
                emit_section_span(section, current_target, min_start, next_span_seq, spans);
            }
            return;
        }
        // A task section with sub-steps. Xcode 26/27 log each `SwiftCompile` and
        // `SwiftEmitModule` task as a section that runs for seconds and holds one sub-millisecond
        // `Compile <file>` child. When the children cover little of the task, the task itself is
        // the span; its children's type-check warnings were already collected above.
        let task_ms = (section.time_stopped - section.time_started) * 1000.0;
        let child_refs: Vec<&BuildTraceSpan> = spans[before_len..].iter().collect();
        let covered_ms = merged_interval_union_ms(&child_refs);
        if task_ms.is_finite() && task_ms > 0.0 && covered_ms < task_ms * TASK_CHILD_COVERAGE {
            spans.truncate(before_len);
            *next_span_seq = before_seq;
            emit_section_span(section, current_target, min_start, next_span_seq, spans);
        }
        return;
    }

    // Leaf section (or root with no children): emit a span if it has a meaningful title or timing.
    if !section.title.trim().is_empty() || !section.signature.trim().is_empty() {
        emit_section_span(section, current_target, min_start, next_span_seq, spans);
    }
}

fn emit_section_span(
    section: &RawActivitySection,
    current_target: Option<&str>,
    min_start: f64,
    next_span_seq: &mut usize,
    spans: &mut Vec<BuildTraceSpan>,
) {
    let start_ms = if section.time_started.is_finite() && section.time_started >= min_start {
        round_ms((section.time_started - min_start) * 1000.0)
    } else {
        0.0
    };
    let duration_ms =
        if section.time_started.is_finite() && section.time_stopped >= section.time_started {
            round_ms((section.time_stopped - section.time_started) * 1000.0)
        } else {
            0.0
        };

    let file = extract_span_file(
        &section.title,
        &section.signature,
        section.command_detail.as_deref(),
    );
    let category = classify_span_category(
        &section.domain_type,
        &section.title,
        &section.signature,
        section.command_detail.as_deref(),
        file.as_deref(),
    );
    // A task over several files names only the first one in its signature; crediting the whole
    // task to that file is wrong, so batch tasks carry no file (see `span_source_key`).
    let file = file.filter(|_| batch_compile_files(&section.title).is_none());
    let name = if !section.title.trim().is_empty() {
        section.title.trim().to_string()
    } else {
        section.signature.trim().to_string()
    };
    let target = current_target
        .filter(|t| !t.trim().is_empty())
        .unwrap_or("build")
        .to_string();

    let id = format!("span-{:04}", *next_span_seq);
    *next_span_seq += 1;

    spans.push(BuildTraceSpan {
        id,
        name,
        category: category.to_string(),
        target,
        file,
        start_ms,
        duration_ms,
        cached: section.was_fetched_from_cache,
        lane: 0,
        max_rss_bytes: section
            .task_metrics
            .and_then(|m| (m.max_rss_bytes > 0).then_some(m.max_rss_bytes)),
        cpu_time_ms: section
            .task_metrics
            .and_then(|m| (m.cpu_time_ms > 0.0).then_some(m.cpu_time_ms)),
    });
}

// ============================================================================
// Chrome Trace Event JSON Exporter (`chrome://tracing` / Perfetto)
// ============================================================================

/// Build a `chrome://tracing` / Perfetto JSON [`Value`] from a [`BuildTraceReport`].
///
/// Timestamps (`ts`) and durations (`dur`) are emitted in microseconds (`* 1000.0`).
pub fn build_chrome_trace_value(report: &BuildTraceReport) -> Value {
    let cp_set: HashSet<&str> = report
        .critical_path_spans
        .iter()
        .map(String::as_str)
        .collect();

    let events: Vec<Value> = report
        .spans
        .iter()
        .map(|s| {
            let mut args = json!({
                "id": s.id,
                "target": s.target,
                "cached": s.cached,
                "duration_ms": s.duration_ms,
                "critical_path": cp_set.contains(s.id.as_str()),
            });
            if let Some(ref f) = s.file {
                args["file"] = json!(f);
            }
            if let Some(rss) = s.max_rss_bytes {
                args["max_rss_bytes"] = json!(rss);
            }
            if let Some(cpu) = s.cpu_time_ms {
                args["cpu_time_ms"] = json!(cpu);
            }
            json!({
                "name": s.name,
                "cat": s.category,
                "ph": "X",
                "ts": round_ms(s.start_ms * 1000.0),
                "dur": round_ms(s.duration_ms * 1000.0),
                "pid": 1,
                "tid": if s.lane == 0 { 1 } else { s.lane },
                "args": args,
            })
        })
        .collect();

    json!({
        "traceEvents": events,
        "displayTimeUnit": "ms",
        "metadata": {
            "schema_version": report.schema_version,
            "engine": report.engine,
            "scheme": report.scheme,
            "total_wall_ms": report.total_wall_ms,
            "critical_path_ms": report.critical_path_ms,
            "peak_rss_bytes": report.peak_rss_bytes,
            "rss_reported_spans": report.rss_reported_spans,
            "build_result": report.build_result,
        }
    })
}

/// Render a [`BuildTraceReport`] as pretty-printed Chrome Trace Event JSON.
pub fn render_chrome_trace_json(report: &BuildTraceReport) -> Result<String> {
    serde_json::to_string_pretty(&build_chrome_trace_value(report))
        .context("serializing Chrome Trace Event JSON")
}

// ============================================================================
// Terminal Waterfall & Leaderboard Renderer
// ============================================================================

fn format_secs_short(ms: f64) -> String {
    format!("{:.2}s", ms / 1000.0)
}

fn format_bar(ratio: f64, width: usize) -> String {
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let mut bar = String::with_capacity(width * 3);
    for _ in 0..filled {
        bar.push('█');
    }
    for _ in filled..width {
        bar.push('░');
    }
    bar
}

fn format_rss_short(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn format_signed_secs(ms: f64) -> String {
    if ms >= 0.0 {
        format!("+{:.2}s", ms / 1000.0)
    } else {
        format!("-{:.2}s", (-ms) / 1000.0)
    }
}

/// Render a plain-text diff report comparing two build traces (`base` vs `head`).
pub fn render_build_trace_diff_human(diff: &BuildTraceDiff, top_n: usize) -> String {
    let top_n = top_n.max(1);
    let mut out = String::new();
    let scheme_part = diff
        .scheme
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!(" | scheme: {s}"))
        .unwrap_or_default();
    let pct_part = diff
        .wall_delta_pct
        .map(|p| format!(" ({p:+.1}%)"))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "xcloom trace --diff{scheme_part} | wall: {} -> {} ({}{}) | critical path: {} -> {} ({})",
        format_secs_short(diff.base_wall_ms),
        format_secs_short(diff.head_wall_ms),
        format_signed_secs(diff.wall_delta_ms),
        pct_part,
        format_secs_short(diff.base_critical_path_ms),
        format_secs_short(diff.head_critical_path_ms),
        format_signed_secs(diff.critical_path_delta_ms),
    );
    if let (Some(b), Some(h), Some(d)) = (
        diff.base_peak_rss_bytes,
        diff.head_peak_rss_bytes,
        diff.peak_rss_delta_bytes,
    ) {
        let sign = if d >= 0 { "+" } else { "-" };
        let _ = writeln!(
            out,
            "  largest task RSS: {} -> {} ({}{})",
            format_rss_short(b),
            format_rss_short(h),
            sign,
            format_rss_short(d.unsigned_abs()),
        );
    }

    if !diff.target_deltas.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Target timing deltas:");
        let w = diff
            .target_deltas
            .iter()
            .take(top_n)
            .map(|t| t.target.len())
            .max()
            .unwrap_or(6)
            .clamp(6, 28);
        let _ = writeln!(
            out,
            "  {:<w$} | {:>8} | {:>8} | {:>9}",
            "target", "base", "head", "delta"
        );
        let _ = writeln!(out, "  {:-<w$}-+-{:-<8}-+-{:-<8}-+-{:-<9}", "", "", "", "");
        for t in diff.target_deltas.iter().take(top_n) {
            let _ = writeln!(
                out,
                "  {:<w$} | {:>8} | {:>8} | {:>9}",
                t.target,
                format_secs_short(t.base_ms),
                format_secs_short(t.head_ms),
                format_signed_secs(t.delta_ms),
            );
        }
    }

    if !diff.file_deltas.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "File timing deltas:");
        let tw = diff
            .file_deltas
            .iter()
            .take(top_n)
            .map(|f| f.target.len())
            .max()
            .unwrap_or(6)
            .clamp(6, 24);
        let _ = writeln!(out, "  {:>9} | {:<tw$} | file", "delta ms", "target");
        let _ = writeln!(out, "  {:-<9}-+-{:-<tw$}-+-{:-<24}", "", "", "");
        for f in diff.file_deltas.iter().take(top_n) {
            let _ = writeln!(
                out,
                "  {:>+9.1} | {:<tw$} | {}",
                f.delta_ms, f.target, f.file
            );
        }
    }
    out
}

/// Render a crisp, plain-text terminal waterfall, slowest-files leaderboard, slow Swift
/// type-checks table, and bottleneck summary.
pub fn render_build_trace_human(report: &BuildTraceReport) -> String {
    render_build_trace_human_with_limit(report, 10)
}

/// Variant of [`render_build_trace_human`] capping each leaderboard table to `top_n` rows.
pub fn render_build_trace_human_with_limit(report: &BuildTraceReport, top_n: usize) -> String {
    let top_n = top_n.max(1);
    let mut out = String::new();

    let total_spans = report.spans.len();
    let cached_spans = report.spans.iter().filter(|s| s.cached).count();
    let scheme_part = report
        .scheme
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!(" | scheme: {s}"))
        .unwrap_or_default();

    let result_part = match report.build_result.as_deref() {
        Some("failed") => " | result: FAILED".to_string(),
        Some(r) if r.eq_ignore_ascii_case("canceled") || r.eq_ignore_ascii_case("cancelled") => {
            " | result: canceled".to_string()
        }
        Some(r) => format!(" | result: {r}"),
        None if report.engine == "xcactivitylog" => " | result: not in the log".to_string(),
        None => String::new(),
    };

    let _ = writeln!(
        out,
        "xcloom trace | engine: {}{scheme_part}{result_part} | wall: {} | critical path: {} | spans: {} ({} cached)",
        report.engine,
        format_secs_short(report.total_wall_ms),
        format_secs_short(report.critical_path_ms),
        total_spans,
        cached_spans
    );
    match report.build_result.as_deref() {
        Some("failed") => {
            let _ = writeln!(
                out,
                "the build failed: times cover only the tasks that ran before it stopped"
            );
        }
        Some(r) if r.eq_ignore_ascii_case("canceled") || r.eq_ignore_ascii_case("cancelled") => {
            let _ = writeln!(
                out,
                "the build was canceled: times cover only the tasks that ran before it stopped"
            );
        }
        _ => {}
    }
    if let Some(b) = report.peak_rss_bytes {
        let _ = writeln!(
            out,
            "memory: largest single-task RSS {} ({} of {} tasks report RSS; tasks run in parallel, so this is not the build's peak)",
            format_rss_short(b),
            report.rss_reported_spans,
            total_spans
        );
    }
    if let Some(u) = report.uncovered_wall_ms {
        let _ = writeln!(
            out,
            "uncovered: {} of the wall time has no span (no task in the log ran then)",
            format_secs_short(u)
        );
    }

    if !report.target_breakdown.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Targets:");
        let max_target_ms = report
            .target_breakdown
            .iter()
            .map(|t| t.total_ms)
            .fold(0.0_f64, f64::max)
            .max(1.0);
        let name_width = report
            .target_breakdown
            .iter()
            .take(top_n)
            .map(|t| t.target.len())
            .max()
            .unwrap_or(10)
            .clamp(10, 28);
        for t in report.target_breakdown.iter().take(top_n) {
            let ratio = t.total_ms / max_target_ms;
            let bar = format_bar(ratio, 12);
            let _ = writeln!(
                out,
                "  {:<width$}  [{bar}]  {:>6}  ({}/{} cached)",
                t.target,
                format_secs_short(t.total_ms),
                t.cached_count,
                t.span_count,
                width = name_width
            );
        }
    }

    if !report.slowest_files.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Slowest files:");
        let tgt_w = report
            .slowest_files
            .iter()
            .take(top_n)
            .map(|e| e.target.len())
            .max()
            .unwrap_or(6)
            .clamp(6, 24);
        let _ = writeln!(out, "  {:>8} | {:<tgt_w$} | file", "ms", "target");
        let _ = writeln!(out, "  {:-<8}-+-{:-<tgt_w$}-+-{:-<24}", "", "", "");
        for entry in report.slowest_files.iter().take(top_n) {
            let _ = writeln!(
                out,
                "  {:>8.1} | {:<tgt_w$} | {}",
                entry.duration_ms, entry.target, entry.file
            );
        }
    }

    if !report.slow_typechecks.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Slow Swift type-checks:");
        let locs: Vec<String> = report
            .slow_typechecks
            .iter()
            .take(top_n)
            .map(|e| match e.column {
                Some(col) => format!("{}:{}:{}", e.file, e.line, col),
                None => format!("{}:{}", e.file, e.line),
            })
            .collect();
        let loc_w = locs.iter().map(String::len).max().unwrap_or(8).clamp(8, 64);
        let _ = writeln!(
            out,
            "  {:>8} | {:<loc_w$} | expression / function",
            "ms", "location"
        );
        let _ = writeln!(out, "  {:-<8}-+-{:-<loc_w$}-+-{:-<28}", "", "", "");
        for (entry, loc) in report.slow_typechecks.iter().take(top_n).zip(locs.iter()) {
            let _ = writeln!(
                out,
                "  {:>8.1} | {:<loc_w$} | {}",
                entry.duration_ms, loc, entry.symbol_or_message
            );
        }
    }

    if !report.top_memory_spans.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Largest-RSS tasks:");
        let tgt_w = report
            .top_memory_spans
            .iter()
            .take(top_n)
            .map(|m| m.target.len())
            .max()
            .unwrap_or(6)
            .clamp(6, 24);
        let _ = writeln!(
            out,
            "  {:>10} | {:>8} | {:<tgt_w$} | task",
            "max RSS", "cpu", "target"
        );
        let _ = writeln!(
            out,
            "  {:-<10}-+-{:-<8}-+-{:-<tgt_w$}-+-{:-<24}",
            "", "", "", ""
        );
        for m in report.top_memory_spans.iter().take(top_n) {
            let cpu_s = m
                .cpu_time_ms
                .map(format_secs_short)
                .unwrap_or_else(|| "-".to_string());
            let label = m.file.as_deref().unwrap_or(m.name.as_str());
            let _ = writeln!(
                out,
                "  {:>10} | {:>8} | {:<tgt_w$} | {}",
                format_rss_short(m.max_rss_bytes),
                cpu_s,
                m.target,
                label
            );
        }
    }

    // Actionable bottleneck note
    let span_by_id: HashMap<&str, &BuildTraceSpan> =
        report.spans.iter().map(|s| (s.id.as_str(), s)).collect();
    let slowest_cp_span = report
        .critical_path_spans
        .iter()
        .filter_map(|id| span_by_id.get(id.as_str()).copied())
        .max_by(|a, b| a.duration_ms.total_cmp(&b.duration_ms));

    if let Some(top_target) = report.target_breakdown.first() {
        let _ = writeln!(out);
        let share_pct = if report.total_wall_ms > 0.0 {
            (top_target.total_ms / report.total_wall_ms * 100.0).min(100.0)
        } else {
            0.0
        };
        if let Some(cp_span) = slowest_cp_span {
            let _ = writeln!(
                out,
                "Bottleneck: target '{}' spans {:.1}% of wall time ({}); dominant critical-path step is '{}' ({}).",
                top_target.target,
                share_pct,
                format_secs_short(top_target.total_ms),
                cp_span.name,
                format_secs_short(cp_span.duration_ms),
            );
        } else {
            let _ = writeln!(
                out,
                "Bottleneck: target '{}' spans {:.1}% of wall time ({}).",
                top_target.target,
                share_pct,
                format_secs_short(top_target.total_ms),
            );
        }
    }

    if let Some(top_tc) = report.slow_typechecks.first() {
        let _ = writeln!(
            out,
            "Typecheck hotspot: {}:{} took {:.1} ms ({}).",
            top_tc.file, top_tc.line, top_tc.duration_ms, top_tc.symbol_or_message
        );
    }

    out
}

#[cfg(test)]
#[path = "trace_tests.rs"]
mod tests;
