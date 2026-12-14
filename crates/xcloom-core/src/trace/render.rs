//! Chrome Trace Event JSON export (`chrome://tracing` / Perfetto) and terminal waterfall /
//! leaderboard rendering for build traces and trace diffs.

use super::model::{round_ms, BuildTraceDiff, BuildTraceReport, BuildTraceSpan};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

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

pub(super) fn format_secs_short(ms: f64) -> String {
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
