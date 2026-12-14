//! Build trace report finalization, critical-path scheduling, trace diffing, and Swift
//! slow type-check warning parsing.

use super::model::{
    round_ms, round_signed_ms, BuildTraceDiff, BuildTraceReport, BuildTraceSpan, FileTimingDelta,
    MemorySpanEntry, SlowSourceEntry, SlowTypecheckEntry, TargetTimingDelta, TargetTimingSummary,
    BUILD_TRACE_SCHEMA_VERSION, DEFAULT_MAX_SLOW_FILES, DEFAULT_MAX_SLOW_TYPECHECKS,
    UNCOVERED_WALL_REPORT_SHARE,
};
use super::render::format_secs_short;
use std::collections::{BTreeMap, HashSet};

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

pub(super) fn merged_interval_union_ms(spans: &[&BuildTraceSpan]) -> f64 {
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
pub(super) fn batch_compile_files(title: &str) -> Option<Vec<&str>> {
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

pub(super) fn normalize_source_path(raw: &str) -> String {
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
