//! Human-readable terminal crash card and single-line summary formatters.

use super::header::is_apple_system_image;
use super::model::CrashAnalysisReport;
use crate::ips::{frame_text_lines, source_suffix};
use crate::SymbolicatedLocation;
use std::collections::HashMap;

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
