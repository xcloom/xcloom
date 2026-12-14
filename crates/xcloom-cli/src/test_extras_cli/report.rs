//! Human-readable rendering and slim-suspect annotation for `xcloom test` reports.

use super::test_dry_run;
use crate::devux::{StructuredTestReport, TestArgs};
use xcloom_direct::render_affected_tests_human;
use xcloom_worker::test_flakes::render_flake_summary_human;

/// Render human-readable output for `xcloom test` including affected impact, dry-run plans,
/// and honest `PASS (FLAKY)` flake summaries.
pub(crate) fn render_test_human_report(args: &TestArgs, rep: &StructuredTestReport) -> String {
    let mut out = String::new();

    if let Some(ref sel) = rep.affected_tests {
        out.push_str(&render_affected_tests_human(&sel.report));
        out.push('\n');
        out.push_str(&sel.render_human());
    }

    if rep.runner == "affected-skip" {
        let tag = if rep.dry_run {
            "DRY RUN"
        } else if rep.ok {
            "SKIP"
        } else {
            "NOT RUN"
        };
        let reason = rep
            .diagnostics
            .first()
            .map_or("No tests selected.", |d| d.message.as_str());
        out.push_str(&format!("xcloom test [{tag}] (affected): {reason}\n"));
        return out;
    }

    if rep.dry_run {
        out.push_str(&test_dry_run::render_test_dry_run_human(args, rep));
        return out;
    }

    if let Some(ref fr) = rep.flake_report
        && (args.retry_flakes > 0 || fr.flaky_count > 0)
    {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&render_flake_summary_human(fr));
        if let Some(ref sp) = rep.slim_plan {
            out.push_str(&format!("  slim_plan: {}\n", sp.format_inline()));
        }
        if let Some(ref ss) = rep.slim_suspect {
            out.push_str(&xcloom_sim::render_slim_suspect_summary_human(ss));
        }
        push_run_error_diagnostics(&mut out, rep);
        return out;
    }

    let tag = if rep.ok { "PASS" } else { "FAIL" };
    let expected = match rep.completeness.expected {
        Some(n) => format!(" of {n} expected"),
        None => String::new(),
    };
    out.push_str(&format!(
        "xcloom test [{tag}] ({}): {} passed, {} failed, {} skipped{expected} in {:.2}s\n",
        rep.runner, rep.passed, rep.failed, rep.skipped, rep.duration_secs
    ));
    if let Some(ref reason) = rep.completeness.report_incomplete {
        out.push_str(&format!("  [INCOMPLETE] {reason}\n"));
    }
    if let Some(ref sp) = rep.slim_plan {
        out.push_str(&format!("  slim_plan: {}\n", sp.format_inline()));
    }
    if let Some(ref ss) = rep.slim_suspect {
        out.push_str(&xcloom_sim::render_slim_suspect_summary_human(ss));
    }
    for f in &rep.failures {
        let loc = match (&f.file, f.line) {
            (Some(fp), Some(ln)) => format!(" ({fp}:{ln})"),
            _ => String::new(),
        };
        let label = match f.label.as_deref() {
            Some(l) if !l.trim().is_empty() => format!(" [{l}]"),
            _ => String::new(),
        };
        out.push_str(&format!(
            "  [FAIL]{label} {}{loc}: {}\n",
            f.test_case, f.message
        ));
    }
    push_run_error_diagnostics(&mut out, rep);
    out
}

/// Apply a slim-vs-stock rerun report onto `rep`, tagging failures that passed on stock with
/// `label = Some("slim_suspect")` without rewriting `rep.ok`.
pub(crate) fn apply_slim_suspect_report(
    rep: &mut StructuredTestReport,
    suspect: xcloom_sim::SlimSuspectReport,
) {
    for failure in &mut rep.failures {
        if suspect.is_slim_suspect(&failure.test_case) {
            failure.label = Some(xcloom_sim::SLIM_SUSPECT_LABEL.to_string());
        }
    }
    rep.slim_suspect = Some(suspect);
}

/// For a failed run without per-test failures (a build error, a runner that never started, a
/// selection that ran no test), print the error diagnostics the way `xcloom build` does.
fn push_run_error_diagnostics(out: &mut String, rep: &StructuredTestReport) {
    if rep.ok || !rep.failures.is_empty() {
        return;
    }
    if rep.test_build_failed && rep.executed == 0 {
        out.push_str("  Test build failed before any test ran.\n");
    }
    let human = xcloom_core::diagnostics::format_diagnostics_human(&rep.diagnostics, 10);
    if !human.is_empty() {
        out.push_str(&human);
        out.push('\n');
    }
}

/// JSON helper exposing `FlakeRunReport` status banner (`PASS`, `PASS (FLAKY)`, `FAIL`).
#[cfg(test)]
pub(crate) fn flake_status_banner(
    report: &xcloom_worker::test_flakes::FlakeRunReport,
) -> &'static str {
    if !report.overall_ok {
        "FAIL"
    } else if !report.clean_pass {
        "PASS (FLAKY)"
    } else {
        "PASS"
    }
}
