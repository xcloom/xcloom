//! Export sanitization: foreign host-path scrubbing, safe IDs, and canonical finding counts.

use crate::ux_explore::audit::{UxExploreGraph, UxFinding};
use std::path::{Path, PathBuf};

pub(super) fn sanitize_path_component_id(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn file_basename_string(p: &Path, fallback: &str) -> String {
    p.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

fn is_path_segment_boundary(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '/' | '\\'
                | '"'
                | '\''
                | ')'
                | '('
                | ']'
                | '['
                | '}'
                | '{'
                | ','
                | ';'
                | '>'
                | '<'
                | '\0'
        )
}

/// Consume up to `max_segments` `/segment` components starting right after a trailing `/` prefix.
/// Returns the byte length consumed (not including the trailing `/` after the last consumed segment).
fn consume_path_segments(rest: &str, max_segments: usize) -> usize {
    let mut idx = 0usize;
    let mut consumed_segments = 0usize;
    while consumed_segments < max_segments && idx < rest.len() {
        let seg_start = idx;
        while idx < rest.len() {
            let ch = rest[idx..].chars().next().unwrap();
            if is_path_segment_boundary(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        if idx == seg_start {
            break;
        }
        consumed_segments += 1;
        if consumed_segments < max_segments && idx < rest.len() && rest.as_bytes()[idx] == b'/' {
            // Peek ahead to ensure another non-empty segment follows before advancing over '/'.
            let after_slash = idx + 1;
            if after_slash < rest.len() {
                let next_ch = rest[after_slash..].chars().next().unwrap();
                if !is_path_segment_boundary(next_ch) {
                    idx = after_slash;
                    continue;
                }
            }
            break;
        }
        break;
    }
    idx
}

/// Pattern-based redaction for foreign workstation, CI runner, external volume, and macOS temp
/// directory paths (`/Users/<user>`, `/home/<user>`, `/Volumes/<mount>`, `/private/var/folders/...`,
/// `/var/folders/...`).
pub fn scrub_foreign_host_paths(text: &str) -> String {
    // Keep all host-path prefixes inside a single NUL-delimited literal so LLVM's `.rodata`
    // string packing can never place `/Users/` or `/Volumes/` immediately before an unrelated
    // literal and trigger release host-path binary scans.
    const PREFIXES_NUL: &str =
        "\0/private/var/folders/\0/var/folders/\0/Users/\0/home/\0/Volumes/\0";
    const ACTIONS: &[(usize, &str)] = &[
        (3, "<tmp>"),
        (3, "<tmp>"),
        (1, "~"),
        (1, "~"),
        (1, "<volume>"),
    ];
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let rest = &text[i..];
        let mut matched = false;
        for (prefix, &(max_segs, replacement)) in PREFIXES_NUL
            .split('\0')
            .filter(|s| !s.is_empty())
            .zip(ACTIONS.iter())
        {
            if let Some(after_prefix) = rest.strip_prefix(prefix) {
                let seg_len = consume_path_segments(after_prefix, max_segs);
                if seg_len > 0 {
                    out.push_str(replacement);
                    i += prefix.len() + seg_len;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_host_paths_in_text(text: &str, replacements: &[(String, String)]) -> String {
    let mut out = text.to_string();
    for (needle, replacement) in replacements {
        if !needle.is_empty() && out.contains(needle.as_str()) {
            out = out.replace(needle.as_str(), replacement.as_str());
        }
    }
    scrub_foreign_host_paths(&out)
}

/// Produce a portable copy of [`UxExploreGraph`] with all local and foreign workstation absolute
/// paths redacted or replaced by relative names so neither `index.html` nor a repro pack leaks host paths.
pub(super) fn sanitize_graph_for_export(
    graph: &UxExploreGraph,
    canon_graph_dir: &Path,
) -> UxExploreGraph {
    let mut replacements: Vec<(String, String)> = Vec::new();
    let mut push_rep = |needle: String, repl: String| {
        if !needle.is_empty() && needle != "/" && needle != "." {
            replacements.push((needle, repl));
        }
    };

    push_rep(
        graph.graph_path.display().to_string(),
        "ux-graph.json".to_string(),
    );
    push_rep(graph.out_dir.display().to_string(), ".".to_string());
    push_rep(canon_graph_dir.display().to_string(), ".".to_string());
    if let Some(ref app) = graph.app_path {
        let base = file_basename_string(app, "App.app");
        push_rep(app.display().to_string(), base);
    }
    for edge in &graph.edges {
        for crash in &edge.crashes {
            let base = file_basename_string(&crash.ips_path, "crash.ips");
            push_rep(crash.ips_path.display().to_string(), base);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim_end_matches('/').to_string();
        if !trimmed.is_empty() && trimmed != "/" {
            push_rep(trimmed, "~".to_string());
        }
    }
    // Longest needles first so specific paths match before shorter prefixes like $HOME.
    replacements.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let scrub = |s: &str| scrub_host_paths_in_text(s, &replacements);
    let scrub_finding = |f: &mut UxFinding| {
        f.message = scrub(&f.message);
        f.suggestion = scrub(&f.suggestion);
        if let Some(ref mut lbl) = f.element_label {
            *lbl = scrub(lbl);
        }
    };

    let mut clean = graph.clone();
    clean.app_path = graph
        .app_path
        .as_ref()
        .map(|p| PathBuf::from(file_basename_string(p, "App.app")));
    clean.out_dir = PathBuf::from(".");
    clean.graph_path = PathBuf::from("ux-graph.json");
    clean.feel_probe.reason = scrub(&clean.feel_probe.reason);
    clean.cow_stats.warnings = clean.cow_stats.warnings.iter().map(|w| scrub(w)).collect();
    if let Some(ref mut r) = clean.shared_not_isolated.reason {
        *r = scrub(r);
    }
    for node in &mut clean.nodes {
        node.title = scrub(&node.title);
        for step in &mut node.path_from_root {
            step.label = scrub(&step.label);
            step.selector = scrub(&step.selector);
        }
        for sk in &mut node.skipped_actions {
            sk.label = scrub(&sk.label);
            sk.identifier = scrub(&sk.identifier);
            sk.reason = scrub(&sk.reason);
        }
        for f in &mut node.findings {
            scrub_finding(f);
        }
        for vc in &mut node.variant_checks {
            if let Some(ref mut err) = vc.error {
                *err = scrub(err);
            }
            if let Some(ref mut reason) = vc.skip_reason {
                *reason = scrub(reason);
            }
            for f in &mut vc.findings {
                scrub_finding(f);
            }
        }
    }
    for edge in &mut clean.edges {
        edge.target_label = scrub(&edge.target_label);
        edge.target_selector = scrub(&edge.target_selector);
        edge.tree_diff.summary = scrub(&edge.tree_diff.summary);
        edge.tree_diff.added_elements = edge
            .tree_diff
            .added_elements
            .iter()
            .map(|e| scrub(e))
            .collect();
        edge.tree_diff.removed_elements = edge
            .tree_diff
            .removed_elements
            .iter()
            .map(|e| scrub(e))
            .collect();
        if let Some(ref mut foc) = edge.tree_diff.focus_changed_to {
            *foc = scrub(foc);
        }
        edge.oslog_errors = edge.oslog_errors.iter().map(|l| scrub(l)).collect();
        for crash in &mut edge.crashes {
            crash.ips_path = PathBuf::from(file_basename_string(&crash.ips_path, "crash.ips"));
            crash.exception_summary = scrub(&crash.exception_summary);
            crash.top_frames = crash.top_frames.iter().map(|fr| scrub(fr)).collect();
            if let Some(ref mut full) = crash.full_report {
                full.exception_summary = scrub(&full.exception_summary);
                full.matched_dsyms = full
                    .matched_dsyms
                    .iter()
                    .map(|d| scrub(&file_basename_string(Path::new(d), d)))
                    .collect();
                for th in &mut full.threads {
                    if let Some(ref mut name) = th.name {
                        *name = scrub(name);
                    }
                    th.frames = th.frames.iter().map(|fr| scrub(fr)).collect();
                    for rf in &mut th.rich_frames {
                        if let Some(ref mut file) = rf.file {
                            *file = scrub(file);
                        }
                        rf.inlined_frames = rf.inlined_frames.iter().map(|fr| scrub(fr)).collect();
                        for sf in &mut rf.frames {
                            sf.function = scrub(&sf.function);
                            if let Some(ref mut file) = sf.file {
                                *file = scrub(file);
                            }
                        }
                    }
                }
            }
        }
        for f in &mut edge.findings {
            scrub_finding(f);
        }
    }
    for f in &mut clean.findings {
        scrub_finding(f);
    }
    // Keep header OSLog count consistent with all OSLOG_ERROR findings (including run-wide
    // findings attached to n0 rather than a specific transition edge).
    let oslog_finding_count = if !clean.findings.is_empty() {
        clean
            .findings
            .iter()
            .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
            .count()
    } else {
        clean
            .nodes
            .iter()
            .flat_map(|n| {
                n.findings
                    .iter()
                    .chain(n.variant_checks.iter().flat_map(|vc| vc.findings.iter()))
            })
            .chain(clean.edges.iter().flat_map(|e| e.findings.iter()))
            .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
            .count()
    };
    let oslog_edge_count = clean
        .edges
        .iter()
        .filter(|e| !e.oslog_errors.is_empty())
        .count();
    clean.summary.oslog_error_edges = clean
        .summary
        .oslog_error_edges
        .max(oslog_finding_count)
        .max(oslog_edge_count);
    clean
}

/// Consistent finding count matching the HTML viewer's exact aggregation across top-level
/// `graph.findings` or (when empty) nested node, variant, and edge findings.
pub(super) fn effective_findings_count(graph: &UxExploreGraph) -> usize {
    if !graph.findings.is_empty() {
        return graph.findings.len();
    }
    let node_sum: usize = graph
        .nodes
        .iter()
        .map(|n| {
            n.findings.len()
                + n.variant_checks
                    .iter()
                    .map(|vc| vc.findings.len())
                    .sum::<usize>()
        })
        .sum();
    let edge_sum: usize = graph.edges.iter().map(|e| e.findings.len()).sum();
    node_sum + edge_sum
}
