//! Markdown and JSON report formatters for order-file verification and LinkMap leaderboards.

use super::linkmap::signed_delta_i64;
use super::model::{LinkMapOrderAnalysis, OrderVerifyReport, PackageLaunchContribution};
use crate::report::{fmt_bytes, fmt_signed_bytes};
use anyhow::{Context, Result};

pub(super) fn fmt_opt_metric(val: Option<f64>, decimals: usize) -> String {
    match val {
        Some(v) => format!("{v:.decimals$}"),
        None => "n/a".to_string(),
    }
}

fn fmt_opt_delta(before: Option<f64>, after: Option<f64>, decimals: usize, suffix: &str) -> String {
    match (before, after) {
        (Some(b), Some(a)) => {
            let d = a - b;
            format!("{d:+.decimals$}{suffix}")
        }
        _ => "n/a".to_string(),
    }
}

fn fmt_opt_bytes(val: Option<f64>) -> String {
    match val {
        Some(v) if v >= 0.0 => fmt_bytes(v.round() as u64),
        _ => "n/a".to_string(),
    }
}

fn fmt_opt_bytes_delta(before: Option<f64>, after: Option<f64>) -> String {
    match (before, after) {
        (Some(b), Some(a)) => fmt_signed_bytes((a - b).round() as i64),
        _ => "n/a".to_string(),
    }
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('`', "'").replace('\n', " ")
}

fn page_size_label(page_size_bytes: u64) -> String {
    if page_size_bytes.is_multiple_of(1024) {
        format!("{} KiB", page_size_bytes / 1024)
    } else {
        format!("{page_size_bytes} B")
    }
}

/// Render a standalone Markdown table for [`LinkMapOrderAnalysis`].
pub fn render_linkmap_leaderboard_markdown(analysis: &LinkMapOrderAnalysis) -> String {
    let mut md = String::new();
    let page_lbl = page_size_label(analysis.page_size_bytes);
    md.push_str("## Cold-Launch LinkMap Contribution Leaderboard\n\n");
    md.push_str(&format!(
        "- Arch: `{}` (page size `{}`)\n",
        analysis.arch, page_lbl
    ));
    md.push_str(&format!(
        "- Hot symbol source: `{}` (`{}` matched, `{}` unmatched)\n",
        analysis.hot_symbol_source,
        analysis.matched_order_symbols,
        analysis.unmatched_order_symbols
    ));
    md.push_str(&format!(
        "- Static page locality: `{}` -> `{}` pages (`-{}` estimated pages saved, `{}` hot code / `{}` total code)\n\n",
        analysis.hot_pages_before,
        analysis.hot_pages_after,
        analysis.estimated_page_reduction,
        fmt_bytes(analysis.hot_symbol_bytes),
        fmt_bytes(analysis.total_code_bytes)
    ));

    append_package_leaderboard_table(&mut md, &analysis.package_leaderboard);
    md
}

fn append_package_leaderboard_table(md: &mut String, leaderboard: &[PackageLaunchContribution]) {
    if leaderboard.is_empty() {
        return;
    }
    md.push_str(
        "### Per-Package Cold-Launch Leaderboard\n\n\
         | Rank | Package | Kind | Hot Startup | Startup Share | Hot Pages | Total Code | Cold Code | Top Hot Symbol |\n\
         | ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |\n",
    );
    for (idx, pkg) in leaderboard.iter().enumerate() {
        let top_sym = pkg
            .top_hot_symbols
            .first()
            .map(|s| format!("`{}` ({})", escape_md_cell(&s.symbol), fmt_bytes(s.bytes)))
            .unwrap_or_else(|| "-".to_string());
        md.push_str(&format!(
            "| {} | `{}` | {} | {} | {:.1}% | {} | {} | {} | {} |\n",
            idx + 1,
            escape_md_cell(&pkg.package),
            pkg.kind.as_str(),
            fmt_bytes(pkg.hot_startup_bytes),
            pkg.share_of_startup_pct,
            pkg.hot_pages_touched,
            fmt_bytes(pkg.total_code_bytes),
            fmt_bytes(pkg.cold_bytes),
            top_sym
        ));
    }
    md.push('\n');
}

/// Render [`OrderVerifyReport`] as a concise, human-readable Markdown report.
pub fn render_order_verify_markdown(report: &OrderVerifyReport) -> String {
    let mut md = String::new();
    let page_lbl = page_size_label(report.page_size_bytes);
    let page_delta = signed_delta_i64(
        report.hot_pages_after as u64,
        report.hot_pages_before as u64,
    );
    let span_delta = signed_delta_i64(
        report.layout_check.hot_span_bytes_after,
        report.layout_check.hot_span_bytes_before,
    );

    md.push_str("## Order File Verification Report\n\n");
    md.push_str(&format!("- Status: `{}`\n", report.status.as_str()));
    md.push_str(&format!("- Summary: {}\n", report.status_reason));
    md.push_str(&format!(
        "- Target: `{}` (arch `{}`, page size `{}`)\n",
        report.target_kind, report.layout_check.arch, page_lbl
    ));
    md.push_str(&format!(
        "- Layout check: `{}` / `{}` order symbols matched, `{:.1}%` order concordance, leading offset `{}`\n\n",
        report.layout_check.matched_ordered_symbols,
        report.layout_check.total_order_symbols,
        report.layout_check.order_concordance_pct,
        fmt_bytes(report.layout_check.leading_text_offset_bytes)
    ));

    md.push_str(
        "### Baseline vs Ordered\n\n\
         | Metric | Baseline | Ordered | Delta |\n\
         | :--- | ---: | ---: | ---: |\n",
    );
    md.push_str(&format!(
        "| Hot Startup Pages ({page_lbl}) | {} | {} | {:+} |\n",
        report.hot_pages_before, report.hot_pages_after, page_delta
    ));
    md.push_str(&format!(
        "| Hot Symbol Address Span | {} | {} | {} |\n",
        fmt_bytes(report.layout_check.hot_span_bytes_before),
        fmt_bytes(report.layout_check.hot_span_bytes_after),
        fmt_signed_bytes(span_delta)
    ));
    md.push_str(&format!(
        "| Median Pageins (`ri_pageins`) | {} | {} | {} |\n",
        fmt_opt_metric(report.median_pageins_before, 1),
        fmt_opt_metric(report.median_pageins_after, 1),
        fmt_opt_delta(
            report.median_pageins_before,
            report.median_pageins_after,
            1,
            ""
        )
    ));
    md.push_str(&format!(
        "| Median Major Faults (`ru_majflt`) | {} | {} | {} |\n",
        fmt_opt_metric(report.median_majflt_before, 1),
        fmt_opt_metric(report.median_majflt_after, 1),
        fmt_opt_delta(
            report.median_majflt_before,
            report.median_majflt_after,
            1,
            ""
        )
    ));
    md.push_str(&format!(
        "| Median Minor Faults (`ru_minflt`) | {} | {} | {} |\n",
        fmt_opt_metric(report.median_minflt_before, 1),
        fmt_opt_metric(report.median_minflt_after, 1),
        fmt_opt_delta(
            report.median_minflt_before,
            report.median_minflt_after,
            1,
            ""
        )
    ));
    md.push_str(&format!(
        "| Median Physical Footprint | {} | {} | {} |\n",
        fmt_opt_bytes(report.median_phys_footprint_before),
        fmt_opt_bytes(report.median_phys_footprint_after),
        fmt_opt_bytes_delta(
            report.median_phys_footprint_before,
            report.median_phys_footprint_after
        )
    ));
    md.push_str(&format!(
        "| Median Launch Time | {} | {} | {} |\n\n",
        report
            .median_launch_ms_before
            .map(|v| format!("{v:.2} ms"))
            .unwrap_or_else(|| "n/a".to_string()),
        report
            .median_launch_ms_after
            .map(|v| format!("{v:.2} ms"))
            .unwrap_or_else(|| "n/a".to_string()),
        fmt_opt_delta(
            report.median_launch_ms_before,
            report.median_launch_ms_after,
            2,
            " ms"
        )
    ));

    if !report.rounds.is_empty() {
        md.push_str(
            "### Alternating A/B Rounds\n\n\
             | Round | Schedule | Baseline Launch | Ordered Launch | Baseline Pageins | Ordered Pageins | Baseline Minflt | Ordered Minflt |\n\
             | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n",
        );
        for r in &report.rounds {
            md.push_str(&format!(
                "| {} | `{}` | {:.2} ms | {:.2} ms | {} | {} | {} | {} |\n",
                r.round,
                r.order,
                r.baseline.launch_ms,
                r.ordered.launch_ms,
                r.baseline
                    .ri_pageins
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
                r.ordered
                    .ri_pageins
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
                r.baseline
                    .ru_minflt
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
                r.ordered
                    .ru_minflt
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
            ));
        }
        md.push('\n');
    }

    append_package_leaderboard_table(&mut md, &report.package_leaderboard);
    md
}

/// Serialize [`OrderVerifyReport`] as pretty JSON.
pub fn render_order_verify_json(report: &OrderVerifyReport) -> Result<String> {
    serde_json::to_string_pretty(report).context("serializing OrderVerifyReport as JSON")
}
