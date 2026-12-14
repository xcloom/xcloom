//! Idempotent GitHub PR health-card renderer and commenter for `xcloom diff-ui`.
//!
//! Renders a scannable Markdown PR card tagged with a stable HTML marker
//! (`<!-- xcloom-diff-ui-card:v1 -->` plus optional per-scheme marker) and upserts it on a GitHub
//! Pull Request via the `gh` CLI without duplicating comments across pushes.

use crate::diff_ui::{
    escape_md_cell, format_bytes_human, format_signed_bytes, short_sha, BinarySizeDeltaReport,
    DiffUiReport, FeelDeltaReport,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

/// Stable HTML comment marker identifying an `xcloom diff-ui` PR health card.
pub const DIFF_UI_PR_COMMENT_MARKER: &str = "<!-- xcloom-diff-ui-card:v1 -->";
/// Prefix of the optional per-scheme HTML marker (`<!-- xcloom-diff-ui-card:v1:scheme=<name> -->`).
pub const DIFF_UI_PR_SCHEME_MARKER_PREFIX: &str = "<!-- xcloom-diff-ui-card:v1:scheme=";
/// GitHub issue/PR comment maximum body length (characters).
pub const GITHUB_PR_COMMENT_MAX_CHARS: usize = 65_536;

const MAX_GH_REPO_SEGMENT_LEN: usize = 100;
const MAX_SCHEME_MARKER_LEN: usize = 128;

/// Options controlling Markdown rendering in [`render_pr_comment_body`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrCommentRenderOptions {
    /// Optional Xcode/SPM scheme name for scoping the idempotent marker and card header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Optional primary composite matrix image URL or repo-relative path to embed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite_image_url: Option<String>,
    /// Optional per-state diff image URLs keyed by `state_id` or state `label`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state_image_urls: BTreeMap<String, String>,
    /// Optional baseline config path displayed in summary metadata and repro command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_config_path: Option<String>,
    /// Explicit CLI reproduction command. Synthesized from refs + scheme when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_command: Option<String>,
    /// Optional CI workflow run or artifact URL shown in the footer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_url: Option<String>,
}

/// Options controlling [`upsert_github_pr_comment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrCommentUpsertOptions {
    /// Pull Request number (`>= 1`).
    pub pr_number: u64,
    /// Optional `owner/name` repository override. Resolved via `gh repo view` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gh_repo: Option<String>,
    /// Optional scheme tag matching `<!-- xcloom-diff-ui-card:v1:scheme=<name> -->`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Rendered Markdown comment body.
    pub body: String,
    /// When `true`, validates inputs and returns the planned action without invoking `gh`.
    #[serde(default)]
    pub dry_run: bool,
    /// Optional working directory for `gh repo view` auto-detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_dir: Option<PathBuf>,
}

/// Outcome action recorded in [`PrCommentUpsertReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrCommentUpsertAction {
    Created,
    Updated,
    DryRun,
}

impl PrCommentUpsertAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::DryRun => "dry_run",
        }
    }
}

/// Structured result returned by [`upsert_github_pr_comment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrCommentUpsertReport {
    pub action: PrCommentUpsertAction,
    pub dry_run: bool,
    pub pr_number: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gh_repo: Option<String>,
    pub marker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_url: Option<String>,
    pub planned_endpoint: String,
    pub body: String,
}

/// Minimal GitHub issue/PR comment record parsed from `gh api` JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingPrComment {
    pub id: u64,
    #[serde(default)]
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_url: Option<String>,
}

/// Validate a scheme name embedded in an HTML marker (`<!-- xcloom-diff-ui-card:v1:scheme=... -->`).
pub fn validate_pr_scheme_name(scheme: &str) -> Result<()> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        bail!("PR comment scheme name must not be empty");
    }
    if trimmed.len() > MAX_SCHEME_MARKER_LEN {
        bail!("PR comment scheme name exceeds maximum length ({MAX_SCHEME_MARKER_LEN} bytes)");
    }
    if trimmed.contains("-->") || trimmed.contains("<!--") {
        bail!("PR comment scheme name '{trimmed}' must not contain HTML comment delimiters");
    }
    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | '\r' | '\n') {
            bail!("PR comment scheme name '{trimmed}' contains disallowed character");
        }
    }
    Ok(())
}

/// Format the exact HTML comment marker for a given optional scheme.
pub fn format_pr_comment_marker(scheme: Option<&str>) -> Result<String> {
    match scheme.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            validate_pr_scheme_name(name)?;
            Ok(format!("{DIFF_UI_PR_SCHEME_MARKER_PREFIX}{name} -->"))
        }
        None => Ok(DIFF_UI_PR_COMMENT_MARKER.to_string()),
    }
}

/// Strictly validate a GitHub `owner/name` repository slug.
///
/// Enforces `[A-Za-z0-9._-]+/[A-Za-z0-9._-]+`, rejecting leading `-`, `.` / `..` segments,
/// whitespace, extra slashes, and shell metacharacters.
pub fn validate_gh_repo(repo: &str) -> Result<()> {
    let Some((owner, name)) = repo.split_once('/') else {
        bail!("invalid GitHub repository '{repo}': expected 'owner/name'");
    };
    if name.contains('/') {
        bail!("invalid GitHub repository '{repo}': expected exactly one '/' in 'owner/name'");
    }
    for (label, seg) in [("owner", owner), ("repo name", name)] {
        if seg.is_empty() || seg.len() > MAX_GH_REPO_SEGMENT_LEN {
            bail!("invalid GitHub repository {label} in '{repo}'");
        }
        if seg.starts_with('-') || seg.starts_with('.') || seg.ends_with('.') || seg == ".." {
            bail!("invalid GitHub repository {label} '{seg}' in '{repo}'");
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            bail!("invalid GitHub repository {label} '{seg}' in '{repo}': disallowed character");
        }
    }
    Ok(())
}

fn format_u64_commas(n: u64) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() || c == '\r' || c == '\n' {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_md_url(raw: &str) -> String {
    sanitize_single_line(raw)
        .replace(' ', "%20")
        .replace('(', "%28")
        .replace(')', "%29")
}

fn sanitize_scheme_for_marker(raw: &str) -> Option<String> {
    let cleaned = sanitize_single_line(raw)
        .replace("-->", "")
        .replace("<!--", "")
        .replace(['<', '>'], "");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(MAX_SCHEME_MARKER_LEN).collect())
    }
}

fn shell_quote_if_needed(arg: &str) -> String {
    let clean = sanitize_single_line(arg);
    if clean.is_empty() {
        return "''".to_string();
    }
    let safe_bare = clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '~' | '^'));
    if safe_bare {
        clean
    } else {
        format!("'{}'", clean.replace('\'', "'\\''"))
    }
}

fn build_repro_command(report: &DiffUiReport, opts: &PrCommentRenderOptions) -> String {
    if let Some(ref explicit) = opts.repro_command {
        let cleaned = sanitize_single_line(explicit).replace("```", "");
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let mut cmd = format!(
        "xcloom diff-ui {}",
        shell_quote_if_needed(&format!("{}..{}", report.base_ref, report.head_ref))
    );
    if let Some(ref scheme) = opts.scheme.as_deref().and_then(sanitize_scheme_for_marker) {
        cmd.push_str(&format!(" --scheme {}", shell_quote_if_needed(scheme)));
    }
    if let Some(cfg_path) = opts
        .baseline_config_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.push_str(&format!(
            " --baseline-config {}",
            shell_quote_if_needed(cfg_path)
        ));
    }
    cmd
}

/// Render an idempotent, scannable GitHub PR Markdown health card from a [`DiffUiReport`].
///
/// Starts with [`DIFF_UI_PR_COMMENT_MARKER`] (and optional per-scheme marker when
/// `opts.scheme` is set), summarizes visual pixel diffs, active ignore masks, layout regressions,
/// runtime feel deltas, and binary-size deltas, embeds optional composite/state image links, puts
/// detailed per-state breakdowns in a collapsible `<details>` section, and prints an exact CLI
/// reproduction command.
struct PrPixelTotals {
    changed_px: u64,
    compared_px: u64,
    masked_px: u64,
}

fn append_pr_summary_table(
    out: &mut String,
    report: &DiffUiReport,
    opts: &PrCommentRenderOptions,
    totals: &PrPixelTotals,
    active_masks: &[&str],
) {
    out.push_str("### Summary\n\n");
    out.push_str("| Check | Status | Detail |\n");
    out.push_str("| --- | --- | --- |\n");

    let visual_failed = report
        .fail_reasons
        .iter()
        .any(|r| r.contains("changed pixels") || r.contains("baseline state"));
    let visual_warned = report
        .warn_reasons
        .iter()
        .any(|r| r.contains("changed pixels") || r.contains("frame dimensions changed"));
    let visual_status = if visual_failed {
        "`FAIL`"
    } else if visual_warned {
        "`WARN`"
    } else {
        "`PASS`"
    };
    let peak_state = report.states.iter().max_by(|a, b| {
        a.visual
            .changed_percent
            .total_cmp(&b.visual.changed_percent)
    });
    let peak_note = match peak_state {
        Some(st) if st.visual.changed_pixels > 0 => format!(
            "max {:.2}% in {}",
            st.visual.changed_percent,
            escape_md_cell(&st.label)
        ),
        _ => "0.00% diff".to_string(),
    };
    out.push_str(&format!(
        "| Visual pixels | {visual_status} | {} / {} compared px changed ({peak_note}) |\n",
        format_u64_commas(totals.changed_px),
        format_u64_commas(totals.compared_px)
    ));

    if totals.masked_px > 0 || !active_masks.is_empty() {
        let mask_names = if active_masks.is_empty() {
            "custom".to_string()
        } else {
            active_masks
                .iter()
                .map(|m| format!("`{}`", escape_md_cell(m)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let cfg_note = opts
            .baseline_config_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| format!(" via `{}`", escape_md_cell(p)))
            .unwrap_or_default();
        out.push_str(&format!(
            "| Ignore masks | active | {} px masked ({mask_names}){cfg_note} |\n",
            format_u64_commas(totals.masked_px)
        ));
    } else {
        out.push_str("| Ignore masks | none | 0 px masked |\n");
    }

    let audited_states = report.states.iter().filter(|s| s.layout.is_some()).count();
    let layout_row = if audited_states == 0 {
        ("not run", "no layout audit evidence attached".to_string())
    } else {
        let layout_failed = report
            .fail_reasons
            .iter()
            .any(|r| r.contains("layout regression") || r.contains("layout warning"));
        let layout_warned = report
            .warn_reasons
            .iter()
            .any(|r| r.contains("layout regression") || r.contains("layout warning"));
        let status = if layout_failed {
            "`FAIL`"
        } else if layout_warned {
            "`WARN`"
        } else {
            "`PASS`"
        };
        let detail = format!(
            "+{} new ({} critical), -{} resolved across {audited_states} state(s)",
            report.total_new_layout_issues,
            report.total_new_critical_issues,
            report.total_resolved_layout_issues
        );
        (status, detail)
    };
    out.push_str(&format!(
        "| Layout audit | {} | {} |\n",
        layout_row.0, layout_row.1
    ));

    if let Some(ref feel) = report.feel_delta {
        let feel_failed = report.fail_reasons.iter().any(|r| r.starts_with("feel:"));
        let feel_warned = report.warn_reasons.iter().any(|r| r.starts_with("feel:"));
        let status = if feel_failed {
            "`FAIL`"
        } else if feel_warned || feel.regressed {
            "`WARN`"
        } else {
            "`PASS`"
        };
        let mut parts = vec![format!(
            "hitches {} -> {} ({:+})",
            feel.base.hitch_count, feel.head.hitch_count, feel.hitch_count_delta
        )];
        if let (Some(b), Some(h)) = (feel.base.max_hitch_ms, feel.head.max_hitch_ms) {
            parts.push(format!("max hitch {b:.1} ms -> {h:.1} ms"));
        }
        if feel.new_flicker_regression {
            parts.push("flicker regressed".to_string());
        }
        if feel.new_scroll_jump_regression {
            parts.push("scroll jumps regressed".to_string());
        }
        out.push_str(&format!(
            "| Runtime feel | {status} | {} |\n",
            escape_md_cell(&parts.join("; "))
        ));
    } else {
        out.push_str("| Runtime feel | not run | no runtime feel telemetry attached |\n");
    }

    if let Some(ref size) = report.binary_size_delta {
        let size_failed = report
            .fail_reasons
            .iter()
            .any(|r| r.starts_with("binary size:"));
        let status = if size_failed { "`FAIL`" } else { "`PASS`" };
        let detail = format!(
            "bundle {} -> {} ({}, {:+.2}%); exec {}",
            format_bytes_human(size.base_bundle_bytes),
            format_bytes_human(size.head_bundle_bytes),
            format_signed_bytes(size.bundle_delta_bytes),
            size.bundle_delta_percent,
            format_signed_bytes(size.executable_delta_bytes)
        );
        out.push_str(&format!("| Binary size | {status} | {detail} |\n"));
    } else {
        out.push_str("| Binary size | not run | no binary size snapshot attached |\n");
    }
    out.push('\n');
}

fn append_pr_state_breakdown(
    out: &mut String,
    report: &DiffUiReport,
    opts: &PrCommentRenderOptions,
) {
    out.push_str(
        "| State | Resolution | Changed Pixels | Changed % | Masked Pixels | Active Masks | Layout Diff |\n",
    );
    out.push_str("| --- | --- | ---: | ---: | ---: | --- | --- |\n");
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
        let compared_px = st
            .visual
            .total_pixels
            .saturating_sub(st.visual.masked_pixels);
        let masks_col = if st.visual.active_ignore_regions.is_empty() {
            "-".to_string()
        } else {
            st.visual
                .active_ignore_regions
                .iter()
                .map(|m| format!("`{}`", escape_md_cell(m)))
                .collect::<Vec<_>>()
                .join(", ")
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
        let state_cell = if let Some(url) = opts
            .state_image_urls
            .get(&st.state_id)
            .or_else(|| opts.state_image_urls.get(&st.label))
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            format!("[{}]({})", escape_md_cell(&st.label), sanitize_md_url(url))
        } else {
            escape_md_cell(&st.label)
        };
        out.push_str(&format!(
            "| {state_cell} | {res} | {} / {} | {:.2}% | {} | {masks_col} | {} |\n",
            format_u64_commas(st.visual.changed_pixels),
            format_u64_commas(compared_px),
            st.visual.changed_percent,
            format_u64_commas(st.visual.masked_pixels),
            escape_md_cell(&layout_col)
        ));
    }
    out.push('\n');

    let mut new_rows = Vec::new();
    for st in &report.states {
        if let Some(ref layout) = st.layout {
            for issue in &layout.new_issues {
                new_rows.push((st.label.as_str(), issue));
            }
        }
    }
    if !new_rows.is_empty() {
        out.push_str("#### New Layout Issues\n\n");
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
}

fn append_pr_feel_details(out: &mut String, feel: &FeelDeltaReport) {
    out.push_str("#### Runtime Feel\n\n");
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

fn append_pr_binary_size_details(out: &mut String, size: &BinarySizeDeltaReport) {
    out.push_str("#### Binary Size\n\n");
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

pub fn render_pr_comment_body(report: &DiffUiReport, opts: &PrCommentRenderOptions) -> String {
    let mut out = String::new();

    out.push_str(DIFF_UI_PR_COMMENT_MARKER);
    out.push('\n');
    let clean_scheme = opts.scheme.as_deref().and_then(sanitize_scheme_for_marker);
    if let Some(ref scheme) = clean_scheme {
        out.push_str(&format!("{DIFF_UI_PR_SCHEME_MARKER_PREFIX}{scheme} -->\n"));
    }

    let verdict = report.verdict.as_upper();
    if let Some(ref scheme) = clean_scheme {
        out.push_str(&format!(
            "## XCLoom UI Diff ({}): `{verdict}`\n\n",
            escape_md_cell(scheme)
        ));
    } else {
        out.push_str(&format!("## XCLoom UI Diff: `{verdict}`\n\n"));
    }

    let totals = PrPixelTotals {
        changed_px: report.states.iter().map(|s| s.visual.changed_pixels).sum(),
        compared_px: report
            .states
            .iter()
            .map(|s| s.visual.total_pixels.saturating_sub(s.visual.masked_pixels))
            .sum(),
        masked_px: report.states.iter().map(|s| s.visual.masked_pixels).sum(),
    };

    let mut active_masks = Vec::new();
    let mut seen_masks = BTreeSet::new();
    for st in &report.states {
        for mask in &st.visual.active_ignore_regions {
            if seen_masks.insert(mask.as_str()) {
                active_masks.push(mask.as_str());
            }
        }
    }

    let range_text = match (&report.base_commit, &report.head_commit) {
        (Some(bc), Some(hc)) => format!(
            "`{}..{}` (`{}` -> `{}`)",
            sanitize_single_line(&report.base_ref),
            sanitize_single_line(&report.head_ref),
            short_sha(bc),
            short_sha(hc)
        ),
        _ => format!(
            "`{}..{}`",
            sanitize_single_line(&report.base_ref),
            sanitize_single_line(&report.head_ref)
        ),
    };

    let state_word = if report.states.len() == 1 {
        "state"
    } else {
        "states"
    };
    out.push_str(&format!(
        "{range_text} | {} {state_word} | {} changed px (max {:.2}%)",
        report.states.len(),
        format_u64_commas(totals.changed_px),
        report.max_changed_percent
    ));
    if totals.masked_px > 0 {
        out.push_str(&format!(
            " | {} masked px",
            format_u64_commas(totals.masked_px)
        ));
    }
    out.push_str("\n\n");

    if !report.fail_reasons.is_empty() {
        out.push_str("### Blocking Regressions\n\n");
        for reason in &report.fail_reasons {
            out.push_str(&format!("- {}\n", sanitize_single_line(reason)));
        }
        out.push('\n');
    }

    if !report.warn_reasons.is_empty() {
        out.push_str("### Warnings\n\n");
        for reason in &report.warn_reasons {
            out.push_str(&format!("- {}\n", sanitize_single_line(reason)));
        }
        out.push('\n');
    }

    if let Some(img) = opts
        .composite_image_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!(
            "![UI visual diff matrix]({})\n\n",
            sanitize_md_url(img)
        ));
    }

    // High-signal summary table covering visual, masks, layout, feel, and binary size.
    append_pr_summary_table(&mut out, report, opts, &totals, &active_masks);

    // Collapsible per-state and detailed regression breakdowns for clean PR scanning.
    out.push_str(&format!(
        "<details>\n<summary>Per-state visual, layout, feel, and size breakdown ({} {state_word})</summary>\n\n",
        report.states.len()
    ));
    append_pr_state_breakdown(&mut out, report, opts);
    if let Some(ref feel) = report.feel_delta {
        append_pr_feel_details(&mut out, feel);
    }
    if let Some(ref size) = report.binary_size_delta {
        append_pr_binary_size_details(&mut out, size);
    }
    out.push_str("</details>\n\n");

    let repro_cmd = build_repro_command(report, opts);
    out.push_str("Reproduce locally:\n\n```sh\n");
    out.push_str(&repro_cmd);
    out.push_str("\n```\n");

    if let Some(run_url) = opts
        .run_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("\n[Workflow run]({})\n", sanitize_md_url(run_url)));
    }

    out
}

/// Find the existing PR comment matching our HTML marker (scoped by `scheme` when provided).
///
/// - When `scheme` is `Some(name)`: matches the first comment containing
///   `<!-- xcloom-diff-ui-card:v1:scheme=<name> -->`.
/// - When `scheme` is `None`: matches the first comment containing
///   `<!-- xcloom-diff-ui-card:v1 -->` that does NOT carry a per-scheme tag, so unscoped and
///   scheme-scoped cards coexist cleanly on the same PR.
pub fn find_matching_pr_comment<'a>(
    comments: &'a [ExistingPrComment],
    scheme: Option<&str>,
) -> Result<Option<&'a ExistingPrComment>> {
    let trimmed_scheme = scheme.map(str::trim).filter(|s| !s.is_empty());
    let marker = format_pr_comment_marker(trimmed_scheme)?;
    if trimmed_scheme.is_some() {
        Ok(comments.iter().find(|c| c.body.contains(&marker)))
    } else {
        Ok(comments.iter().find(|c| {
            c.body.contains(DIFF_UI_PR_COMMENT_MARKER)
                && !c.body.contains(DIFF_UI_PR_SCHEME_MARKER_PREFIX)
        }))
    }
}

/// Parse JSON returned by `gh api repos/{owner}/{repo}/issues/{pr}/comments --paginate`.
///
/// Handles both a single JSON array (`[...]`) and concatenated multi-page arrays (`[...][...]`)
/// emitted by `gh api --paginate`.
pub fn parse_gh_issue_comments_json(raw: &str) -> Result<Vec<ExistingPrComment>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut comments = Vec::new();
    let stream = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
    for item in stream {
        let val = item.context("parsing GitHub PR comments JSON from gh api")?;
        collect_comments_from_json(&val, &mut comments)?;
    }
    Ok(comments)
}

fn collect_comments_from_json(val: &Value, out: &mut Vec<ExistingPrComment>) -> Result<()> {
    match val {
        Value::Array(arr) => {
            for entry in arr {
                if entry.is_array() {
                    collect_comments_from_json(entry, out)?;
                } else {
                    let parsed: ExistingPrComment = serde_json::from_value(entry.clone())
                        .context("decoding GitHub PR comment entry")?;
                    out.push(parsed);
                }
            }
            Ok(())
        }
        other => bail!(
            "expected JSON array from GitHub PR comments API, got {}",
            json_kind(other)
        ),
    }
}

fn json_kind(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[derive(Debug, Clone)]
struct GhCliOutput {
    success: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

trait GhCliTransport {
    fn exec(&self, args: &[String], cwd: Option<&Path>) -> Result<GhCliOutput>;
}

struct SystemGhTransport;

impl GhCliTransport for SystemGhTransport {
    fn exec(&self, args: &[String], cwd: Option<&Path>) -> Result<GhCliOutput> {
        let mut cmd = Command::new("gh");
        cmd.args(args);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!(
                    "GitHub CLI 'gh' not found on PATH; install GitHub CLI (https://cli.github.com/) and run 'gh auth login' before using --comment-pr"
                );
            }
            Err(e) => {
                bail!("failed to spawn 'gh {}': {e}", args.join(" "));
            }
        };
        Ok(GhCliOutput {
            success: out.status.success(),
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

fn looks_like_gh_auth_error(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("gh auth login")
        || low.contains("not logged into")
        || low.contains("not authenticated")
        || low.contains("bad credentials")
        || low.contains("http 401")
        || low.contains("401 unauthorized")
        || low.contains("requires authentication")
        || low.contains("github_token")
        || low.contains("gh_token")
}

fn format_gh_failure(context_msg: &str, out: &GhCliOutput) -> anyhow::Error {
    let detail = out.stderr.trim();
    let code_str = out
        .exit_code
        .map(|c| format!("exit {c}"))
        .unwrap_or_else(|| "terminated by signal".to_string());
    if looks_like_gh_auth_error(detail) {
        anyhow::anyhow!(
            "{context_msg} ({code_str}): {detail}. Authenticate with 'gh auth login' or export GH_TOKEN / GITHUB_TOKEN with pull-requests:write permission"
        )
    } else if detail.is_empty() {
        anyhow::anyhow!("{context_msg} failed ({code_str})")
    } else {
        anyhow::anyhow!("{context_msg} failed ({code_str}): {detail}")
    }
}

/// RAII temporary Markdown file created exclusively (`create_new`, `0o600`, `O_NOFOLLOW`) and
/// unconditionally unlinked on drop.
struct TempBodyFile {
    path: PathBuf,
}

impl TempBodyFile {
    fn write_new(body: &str) -> Result<Self> {
        let tmp_dir = std::env::temp_dir();
        let file_name = format!(
            "xcloom-diff-ui-pr-{}-{}.md",
            std::process::id(),
            Uuid::new_v4().simple()
        );
        let path = tmp_dir.join(file_name);

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
            open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }

        let mut file = open_opts.open(&path).with_context(|| {
            format!(
                "creating temporary PR comment payload file '{}'",
                path.display()
            )
        })?;
        file.write_all(body.as_bytes()).with_context(|| {
            format!(
                "writing temporary PR comment payload file '{}'",
                path.display()
            )
        })?;
        file.flush().with_context(|| {
            format!(
                "flushing temporary PR comment payload file '{}'",
                path.display()
            )
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempBodyFile {
    fn drop(&mut self) {
        let rm_res = fs::remove_file(&self.path);
        drop(rm_res);
    }
}

fn ensure_body_contains_marker(body: &str, scheme: Option<&str>, marker: &str) -> String {
    if body.contains(marker) {
        return body.to_string();
    }
    let mut prefix = String::new();
    if !body.contains(DIFF_UI_PR_COMMENT_MARKER) {
        prefix.push_str(DIFF_UI_PR_COMMENT_MARKER);
        prefix.push('\n');
    }
    if scheme.map(str::trim).is_some_and(|s| !s.is_empty()) {
        prefix.push_str(marker);
        prefix.push('\n');
    }
    format!("{prefix}{body}")
}

fn upsert_github_pr_comment_with_transport(
    opts: &PrCommentUpsertOptions,
    transport: &dyn GhCliTransport,
) -> Result<PrCommentUpsertReport> {
    if opts.pr_number == 0 {
        bail!("GitHub PR number must be >= 1 (got 0)");
    }
    if let Some(ref repo) = opts.gh_repo {
        validate_gh_repo(repo)?;
    }
    let marker = format_pr_comment_marker(opts.scheme.as_deref())?;
    if opts.body.trim().is_empty() {
        bail!("GitHub PR comment body must not be empty");
    }
    let final_body = ensure_body_contains_marker(&opts.body, opts.scheme.as_deref(), &marker);
    let body_chars = final_body.chars().count();
    if body_chars > GITHUB_PR_COMMENT_MAX_CHARS {
        bail!(
            "GitHub PR comment body length ({body_chars} chars) exceeds GitHub limit ({GITHUB_PR_COMMENT_MAX_CHARS} chars)"
        );
    }

    if opts.dry_run {
        let planned_endpoint = match opts.gh_repo {
            Some(ref repo) => format!("repos/{repo}/issues/{}/comments", opts.pr_number),
            None => format!(
                "repos/{{owner}}/{{repo}}/issues/{}/comments",
                opts.pr_number
            ),
        };
        return Ok(PrCommentUpsertReport {
            action: PrCommentUpsertAction::DryRun,
            dry_run: true,
            pr_number: opts.pr_number,
            gh_repo: opts.gh_repo.clone(),
            marker,
            comment_id: None,
            comment_url: None,
            planned_endpoint,
            body: final_body,
        });
    }

    let cwd = opts.repo_dir.as_deref();
    let repo = match opts.gh_repo {
        Some(ref explicit) => explicit.clone(),
        None => {
            let args: Vec<String> = [
                "repo",
                "view",
                "--json",
                "nameWithOwner",
                "-q",
                ".nameWithOwner",
            ]
            .into_iter()
            .map(String::from)
            .collect();
            let out = transport.exec(&args, cwd)?;
            if !out.success {
                return Err(format_gh_failure(
                    "resolving GitHub repository via 'gh repo view'",
                    &out,
                ));
            }
            let resolved = out.stdout.trim().to_string();
            validate_gh_repo(&resolved).with_context(|| {
                format!("'gh repo view' returned invalid repository slug '{resolved}'")
            })?;
            resolved
        }
    };

    let list_endpoint = format!("repos/{repo}/issues/{}/comments", opts.pr_number);
    let list_args = vec![
        "api".to_string(),
        list_endpoint.clone(),
        "--paginate".to_string(),
    ];
    let list_out = transport.exec(&list_args, cwd)?;
    if !list_out.success {
        return Err(format_gh_failure(
            &format!("listing existing comments on {repo}#{}", opts.pr_number),
            &list_out,
        ));
    }
    let existing_comments = parse_gh_issue_comments_json(&list_out.stdout)?;
    let matched = find_matching_pr_comment(&existing_comments, opts.scheme.as_deref())?;

    let tmp_body = TempBodyFile::write_new(&final_body)?;
    let body_field = format!("body=@{}", tmp_body.path().display());

    let (action, endpoint, method) = match matched {
        Some(existing) => (
            PrCommentUpsertAction::Updated,
            format!("repos/{repo}/issues/comments/{}", existing.id),
            "PATCH",
        ),
        None => (PrCommentUpsertAction::Created, list_endpoint, "POST"),
    };

    let mutate_args = vec![
        "api".to_string(),
        "-X".to_string(),
        method.to_string(),
        endpoint.clone(),
        "-F".to_string(),
        body_field,
    ];
    let mutate_out = transport.exec(&mutate_args, cwd)?;
    // Explicitly drop temp payload right after `gh` finishes.
    drop(tmp_body);

    if !mutate_out.success {
        return Err(format_gh_failure(
            &format!("{method} PR comment at {endpoint}"),
            &mutate_out,
        ));
    }

    let resp: Value = serde_json::from_str(mutate_out.stdout.trim())
        .with_context(|| format!("parsing GitHub API JSON response from {method} {endpoint}"))?;
    let comment_id = resp.get("id").and_then(Value::as_u64).ok_or_else(|| {
        anyhow::anyhow!("GitHub API response from {method} {endpoint} missing numeric 'id'")
    })?;
    let comment_url = resp
        .get("html_url")
        .or_else(|| resp.get("url"))
        .and_then(Value::as_str)
        .map(String::from);

    Ok(PrCommentUpsertReport {
        action,
        dry_run: false,
        pr_number: opts.pr_number,
        gh_repo: Some(repo),
        marker,
        comment_id: Some(comment_id),
        comment_url,
        planned_endpoint: endpoint,
        body: final_body,
    })
}

/// Idempotently create or update an `xcloom diff-ui` health-card comment on a GitHub PR.
///
/// Uses `gh api` to locate any existing comment carrying the matching HTML marker and updates it
/// in place (`PATCH`) or creates a new comment (`POST`). Returns an explicit error with actionable
/// authentication instructions if `gh` is missing or unauthenticated.
pub fn upsert_github_pr_comment(opts: &PrCommentUpsertOptions) -> Result<PrCommentUpsertReport> {
    upsert_github_pr_comment_with_transport(opts, &SystemGhTransport)
}

#[cfg(test)]
#[path = "diff_ui_pr_tests.rs"]
mod tests;
