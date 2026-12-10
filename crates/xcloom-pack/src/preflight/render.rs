//! Terminal rendering of a [`PreflightReport`] for `xcloom preflight`.
//!
//! The default view states the verdict on the first line and prints one line per problem: a code
//! that fires many times (Swift dynamic-replacement entries fire once per function) becomes one
//! summary line. `--verbose` and `--json` keep every finding.

use super::guideline_252::swift_dynamic_replacement_symbol;
use super::{
    preflight_artifact_with_options, PreflightIssue, PreflightOptions, PreflightReport,
    SEVERITY_DEFERRED,
};
use anyhow::{bail, Result};
use std::fmt::Write as _;
use std::path::Path;

/// A code with more findings than this collapses into one line in the default view.
const COLLAPSE_AFTER: usize = 3;
/// Symbols quoted as examples in a collapsed dynamic-replacement line.
const SYMBOL_EXAMPLES: usize = 2;

const ARCHIVE_NEXT_STEP: &str =
    "for the App Store check, archive a Release build (`xcloom archive`) and run `xcloom preflight <App.ipa>`";

/// Findings that share a severity and code, in the order the first one appeared.
struct Group<'a> {
    severity: &'a str,
    code: &'a str,
    dynamic_replacement: bool,
    items: Vec<&'a PreflightIssue>,
}

impl Group<'_> {
    fn collapses(&self) -> bool {
        self.dynamic_replacement || self.items.len() > COLLAPSE_AFTER
    }

    /// Lines this group prints in the default view.
    fn line_count(&self) -> usize {
        if self.collapses() {
            1
        } else {
            self.items.len()
        }
    }
}

fn group_issues(issues: &[PreflightIssue]) -> Vec<Group<'_>> {
    let mut groups: Vec<Group<'_>> = Vec::new();
    for iss in issues {
        let dynamic_replacement = swift_dynamic_replacement_symbol(iss).is_some();
        match groups.iter_mut().find(|g| {
            g.severity == iss.severity
                && g.code == iss.code
                && g.dynamic_replacement == dynamic_replacement
        }) {
            Some(g) => g.items.push(iss),
            None => groups.push(Group {
                severity: &iss.severity,
                code: &iss.code,
                dynamic_replacement,
                items: vec![iss],
            }),
        }
    }
    groups
}

/// `ContentView.body.getter` for `_$s4Main11ContentViewV4bodyQrvgTX`; the mangled name when the
/// demangler does not know it.
pub(super) fn readable_swift_name(mangled: &str) -> String {
    let bare = mangled.strip_prefix('_').unwrap_or(mangled);
    let demangled = symbolic_demangle::demangle(bare);
    if demangled == bare {
        return mangled.to_string();
    }
    // "dynamically replaceable variable for Main.ContentView.body.getter : some View"
    let name = demangled
        .split_once(" for ")
        .map_or(demangled.as_ref(), |(_, rest)| rest);
    let name = name.split(" : ").next().unwrap_or(name);
    let name = name.split('(').next().unwrap_or(name).trim();
    // Drop the module prefix: every entry in one binary shares it.
    match name.split_once('.') {
        Some((_, rest)) if !rest.is_empty() => rest.to_string(),
        _ => name.to_string(),
    }
}

fn dynamic_replacement_line(group: &Group<'_>, rep: &PreflightReport) -> String {
    let n = group.items.len();
    let examples: Vec<String> = group
        .items
        .iter()
        .filter_map(|i| swift_dynamic_replacement_symbol(i))
        .take(SYMBOL_EXAMPLES)
        .map(readable_swift_name)
        .collect();
    let entries = if n == 1 { "entry" } else { "entries" };
    let mut line = format!(
        "{n} Swift dynamic-replacement {entries} (e.g. {}). XCLoom hot-reload Debug builds \
         (`-enable-implicit-dynamic`) have one per function; explicitly `dynamic` declarations look the same",
        examples.join(", ")
    );
    if rep.simulator_precheck {
        line.push_str("; the Release archive check decides");
    } else if rep.simulator_build {
        line.push_str("; this is a Debug simulator build, check the Release archive instead");
    } else {
        line.push_str(
            "; build Release without `-enable-implicit-dynamic` and remove `dynamic` from shipped code",
        );
    }
    line.push_str(" (--verbose lists all)");
    line
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// ` (N findings)` when collapsing printed fewer lines than there are findings.
fn findings_suffix(lines: usize, findings: usize) -> String {
    if lines == findings {
        String::new()
    } else {
        format!(" ({findings} findings)")
    }
}

/// Lines a severity prints in the default view, after collapsing.
fn line_count(groups: &[Group<'_>], severity: &str) -> usize {
    groups
        .iter()
        .filter(|g| g.severity == severity)
        .map(Group::line_count)
        .sum()
}

fn verdict_line(rep: &PreflightReport, groups: &[Group<'_>]) -> String {
    let s = &rep.summary;
    let problems = line_count(groups, "error");
    let mut facts = vec![format!("{} checks passed", rep.checks_passed)];
    if s.warnings > 0 {
        facts.push(plural(s.warnings, "warning", "warnings"));
    }
    if s.deferred > 0 {
        let lines = line_count(groups, SEVERITY_DEFERRED);
        facts.push(format!(
            "{lines} deferred to the Release archive{}",
            findings_suffix(lines, s.deferred)
        ));
    }
    let facts = facts.join(", ");
    let rules = if rep.simulator_precheck {
        "simulator precheck".to_string()
    } else {
        format!("{} rules", rep.method)
    };
    if rep.ok {
        return format!("preflight passed ({rules}): {facts}");
    }
    let blocks = if rep.simulator_precheck {
        "need fixing before you archive".to_string()
    } else if rep.method == "app-store" {
        "block App Store upload".to_string()
    } else {
        format!("block {} distribution", rep.method)
    };
    let noun = if problems == 1 { "problem" } else { "problems" };
    format!(
        "preflight failed ({rules}): {problems} {noun}{} {blocks}; {facts}",
        findings_suffix(problems, s.errors)
    )
}

fn mode_note(rep: &PreflightReport) -> Option<String> {
    if rep.simulator_precheck_auto {
        Some(format!(
            "this is a simulator build, so the simulator precheck ran (device signing waits for the archive); {ARCHIVE_NEXT_STEP}"
        ))
    } else if rep.simulator_precheck {
        Some(ARCHIVE_NEXT_STEP.to_string())
    } else if rep.simulator_build && rep.method == "app-store" {
        Some(format!(
            "this is a simulator build, which App Store Connect never accepts; drop `--method` for the simulator precheck, or {ARCHIVE_NEXT_STEP}"
        ))
    } else {
        None
    }
}

/// [`format_preflight_human_with`] in the default (collapsed) view.
pub fn format_preflight_human(rep: &PreflightReport) -> String {
    format_preflight_human_with(rep, false)
}

/// Human report: verdict line, the app, one line per problem (every finding with `verbose`), a
/// note on the mode and the next step, and the scope statement.
pub fn format_preflight_human_with(rep: &PreflightReport, verbose: bool) -> String {
    let groups = group_issues(&rep.issues);
    let mut out = String::new();
    let _ = writeln!(out, "{}", verdict_line(rep, &groups));
    let _ = writeln!(
        out,
        "  app: {} ({} {} build {})",
        rep.target, rep.bundle_id, rep.short_version, rep.build_version
    );
    for g in &groups {
        let tag = g.severity.to_ascii_uppercase();
        if verbose || !g.collapses() {
            for iss in &g.items {
                let _ = writeln!(out, "  [{tag}] {}: {}", g.code, iss.message);
            }
        } else if g.dynamic_replacement {
            let _ = writeln!(
                out,
                "  [{tag}] {}: {}",
                g.code,
                dynamic_replacement_line(g, rep)
            );
        } else {
            let _ = writeln!(
                out,
                "  [{tag}] {}: {} (+{} more {} findings; --verbose lists all)",
                g.code,
                g.items[0].message,
                g.items.len() - 1,
                g.code
            );
        }
    }
    if let Some(note) = mode_note(rep) {
        let _ = writeln!(out, "  note: {note}");
    }
    for boundary in &rep.unchecked_boundaries {
        let _ = writeln!(out, "  unchecked: {boundary}");
    }
    if !rep.scope.is_empty() {
        let _ = writeln!(out, "  scope: {}", rep.scope);
    }
    out
}

/// `xcloom preflight`: run, print (JSON or human), and fail when the report has errors.
pub fn run_preflight_cmd(
    target: &Path,
    method: &str,
    opts: PreflightOptions,
    as_json: bool,
    verbose: bool,
) -> Result<()> {
    let rep = preflight_artifact_with_options(target, method, opts)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        print!("{}", format_preflight_human_with(&rep, verbose));
    }
    if !rep.ok {
        bail!(
            "xcloom preflight failed with {} error(s)",
            rep.summary.errors
        );
    }
    Ok(())
}
