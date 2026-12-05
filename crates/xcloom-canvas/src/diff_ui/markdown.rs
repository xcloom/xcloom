use super::report::DiffUiReport;
use crate::layout_audit::LayoutAuditIssue;

pub(crate) fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB)
    } else if bytes as f64 >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn format_signed_bytes(delta: i64) -> String {
    let sign = if delta > 0 {
        "+"
    } else if delta < 0 {
        "-"
    } else {
        ""
    };
    format!("{sign}{}", format_bytes_human(delta.unsigned_abs()))
}

pub(crate) fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

pub(crate) fn short_sha(sha: &str) -> &str {
    let end = sha.len().min(8);
    &sha[..end]
}

/// Render a calm, structured GitHub PR Markdown health card from a [`DiffUiReport`].
pub fn render_diff_ui_markdown(report: &DiffUiReport, image_rel_path: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "## XCLoom UI Regression Report: {}\n\n",
        report.verdict.as_upper()
    ));

    match (&report.base_commit, &report.head_commit) {
        (Some(bc), Some(hc)) => {
            out.push_str(&format!(
                "Range: `{}..{}` (`{}` -> `{}`)\n\n",
                report.base_ref,
                report.head_ref,
                short_sha(bc),
                short_sha(hc)
            ));
        }
        _ => {
            out.push_str(&format!(
                "Range: `{}..{}`\n\n",
                report.base_ref, report.head_ref
            ));
        }
    }

    if !report.fail_reasons.is_empty() {
        out.push_str("### Blocking Regressions\n\n");
        for reason in &report.fail_reasons {
            out.push_str(&format!("- {reason}\n"));
        }
        out.push('\n');
    }

    if !report.warn_reasons.is_empty() {
        out.push_str("### Warnings\n\n");
        for reason in &report.warn_reasons {
            out.push_str(&format!("- {reason}\n"));
        }
        out.push('\n');
    }

    if let Some(rel) = image_rel_path.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("![UI visual diff]({rel})\n\n"));
    }

    out.push_str("### Visual and Layout Matrix\n\n");
    out.push_str("| State | Resolution | Changed Pixels | Changed % | Layout Diff |\n");
    out.push_str("| --- | --- | ---: | ---: | --- |\n");
    for st in &report.states {
        let res = if st.visual.size_mismatch {
            format!(
                "{}x{} -> {}x{} (mismatch)",
                st.visual.base_width,
                st.visual.base_height,
                st.visual.head_width,
                st.visual.head_height
            )
        } else {
            format!("{}x{}", st.visual.head_width, st.visual.head_height)
        };
        let layout_col = match &st.layout {
            Some(l) if l.new_issues.is_empty() && l.resolved_issues.is_empty() => {
                format!("unchanged ({} open)", l.unchanged_issues.len())
            }
            Some(l) => format!(
                "+{} new / -{} resolved (score {} -> {})",
                l.new_issues.len(),
                l.resolved_issues.len(),
                l.base_score,
                l.head_score
            ),
            None => "not audited".to_string(),
        };
        out.push_str(&format!(
            "| {} | {} | {} / {} | {:.2}% | {} |\n",
            escape_md_cell(&st.label),
            res,
            st.visual.changed_pixels,
            st.visual.total_pixels,
            st.visual.changed_percent,
            escape_md_cell(&layout_col)
        ));
    }
    out.push('\n');

    if !report.added_in_head.is_empty() {
        out.push_str(&format!(
            "Added states in head (not in base): {}\n\n",
            report
                .added_in_head
                .iter()
                .map(|s| format!("`{}`", escape_md_cell(s)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let mut new_rows: Vec<(&str, &LayoutAuditIssue)> = Vec::new();
    for st in &report.states {
        if let Some(ref layout) = st.layout {
            for issue in &layout.new_issues {
                new_rows.push((st.label.as_str(), issue));
            }
        }
    }
    if !new_rows.is_empty() {
        out.push_str("### New Layout Issues\n\n");
        out.push_str("| State | Code | Severity | Element | Detail |\n");
        out.push_str("| --- | --- | --- | --- | --- |\n");
        for (label, issue) in new_rows {
            let elem = issue.element_id.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "| {} | `{}` | {} | `{}` | {} |\n",
                escape_md_cell(label),
                escape_md_cell(&issue.code),
                escape_md_cell(&issue.severity),
                escape_md_cell(elem),
                escape_md_cell(&issue.message)
            ));
        }
        out.push('\n');
    }

    if let Some(ref feel) = report.feel_delta {
        out.push_str("### Runtime Feel\n\n");
        out.push_str("| Metric | Base | Head | Delta |\n");
        out.push_str("| --- | ---: | ---: | ---: |\n");
        out.push_str(&format!(
            "| Hitch count | {} | {} | {:+} |\n",
            feel.base.hitch_count, feel.head.hitch_count, feel.hitch_count_delta
        ));
        if feel.base.max_hitch_ms.is_some() || feel.head.max_hitch_ms.is_some() {
            let b = feel
                .base
                .max_hitch_ms
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| "-".to_string());
            let h = feel
                .head
                .max_hitch_ms
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| "-".to_string());
            let d = feel
                .max_hitch_ms_delta
                .map(|v| format!("{v:+.1} ms"))
                .unwrap_or_else(|| "-".to_string());
            out.push_str(&format!("| Max hitch | {b} | {h} | {d} |\n"));
        }
        if feel.base.p95_frame_ms.is_some() || feel.head.p95_frame_ms.is_some() {
            let b = feel
                .base
                .p95_frame_ms
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| "-".to_string());
            let h = feel
                .head
                .p95_frame_ms
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| "-".to_string());
            let d = feel
                .p95_frame_ms_delta
                .map(|v| format!("{v:+.1} ms"))
                .unwrap_or_else(|| "-".to_string());
            out.push_str(&format!("| p95 frame time | {b} | {h} | {d} |\n"));
        }
        out.push_str(&format!(
            "| Flicker | {} | {} | {} |\n",
            feel.base.flicker_detected || feel.base.flicker_count > 0,
            feel.head.flicker_detected || feel.head.flicker_count > 0,
            if feel.new_flicker_regression {
                "regressed"
            } else {
                "ok"
            }
        ));
        out.push_str(&format!(
            "| Scroll jumps | {} | {} | {} |\n",
            feel.base
                .scroll_jump_count
                .max(usize::from(feel.base.scroll_jump_detected)),
            feel.head
                .scroll_jump_count
                .max(usize::from(feel.head.scroll_jump_detected)),
            if feel.new_scroll_jump_regression {
                "regressed"
            } else {
                "ok"
            }
        ));
        out.push('\n');
    }

    if let Some(ref size) = report.binary_size_delta {
        out.push_str("### Binary Size\n\n");
        out.push_str("| Metric | Base | Head | Delta |\n");
        out.push_str("| --- | ---: | ---: | ---: |\n");
        out.push_str(&format!(
            "| Bundle size | {} | {} | {} ({:+.2}%) |\n",
            format_bytes_human(size.base_bundle_bytes),
            format_bytes_human(size.head_bundle_bytes),
            format_signed_bytes(size.bundle_delta_bytes),
            size.bundle_delta_percent
        ));
        out.push_str(&format!(
            "| Executable size | {} | {} | {} ({:+.2}%) |\n",
            format_bytes_human(size.base_executable_bytes),
            format_bytes_human(size.head_executable_bytes),
            format_signed_bytes(size.executable_delta_bytes),
            size.executable_delta_percent
        ));
        if !size.top_growing_components.is_empty() {
            out.push_str("\nTop growing components:\n\n");
            out.push_str("| Component | Base | Head | Growth |\n");
            out.push_str("| --- | ---: | ---: | ---: |\n");
            for comp in &size.top_growing_components {
                out.push_str(&format!(
                    "| {} | {} | {} | {} ({:+.2}%) |\n",
                    escape_md_cell(&comp.name),
                    format_bytes_human(comp.base_bytes),
                    format_bytes_human(comp.head_bytes),
                    format_signed_bytes(comp.delta_bytes),
                    comp.delta_percent
                ));
            }
        }
        out.push('\n');
    }

    out
}
