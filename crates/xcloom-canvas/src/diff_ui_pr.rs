//! Idempotent GitHub PR health-card renderer and commenter for `xcloom diff-ui`.
//!
//! Renders a scannable Markdown PR card tagged with a stable HTML marker
//! (`<!-- xcloom-diff-ui-card:v1 -->` plus optional per-scheme marker) and upserts it on a GitHub
//! Pull Request via the `gh` CLI without duplicating comments across pushes.

use crate::diff_ui::{
    escape_md_cell, format_bytes_human, format_signed_bytes, short_sha, DiffUiReport,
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

    let total_changed_px: u64 = report.states.iter().map(|s| s.visual.changed_pixels).sum();
    let total_compared_px: u64 = report
        .states
        .iter()
        .map(|s| s.visual.total_pixels.saturating_sub(s.visual.masked_pixels))
        .sum();
    let total_masked_px: u64 = report.states.iter().map(|s| s.visual.masked_pixels).sum();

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
        format_u64_commas(total_changed_px),
        report.max_changed_percent
    ));
    if total_masked_px > 0 {
        out.push_str(&format!(
            " | {} masked px",
            format_u64_commas(total_masked_px)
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
        format_u64_commas(total_changed_px),
        format_u64_commas(total_compared_px)
    ));

    if total_masked_px > 0 || !active_masks.is_empty() {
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
            format_u64_commas(total_masked_px)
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

    // Collapsible per-state and detailed regression breakdowns for clean PR scanning.
    out.push_str(&format!(
        "<details>\n<summary>Per-state visual, layout, feel, and size breakdown ({} {state_word})</summary>\n\n",
        report.states.len()
    ));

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

    if let Some(ref feel) = report.feel_delta {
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

    if let Some(ref size) = report.binary_size_delta {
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
mod tests {
    use super::*;
    use crate::diff_ui::{
        assemble_diff_ui_report, compare_png_frames_with_masks, diff_layout_audits,
        BinarySizeSnapshot, DiffUiAssembleInput, DiffUiBudgets, DiffUiStateInput, FeelSnapshot,
        PixelDiffOptions,
    };
    use crate::diff_ui_baseline::{expand_baseline_preset, PRESET_IOS_STATUS_BAR};
    use crate::layout_audit::{LayoutAuditIssue, LayoutAuditReport, VIEWPORT_OVERFLOW};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use xcloom_sim::png_diff::{encode_png_rgba, RgbaImage};

    struct RecordedCall {
        args: Vec<String>,
        body_file_contents: Option<String>,
        body_file_path: Option<PathBuf>,
    }

    struct ScriptedGhTransport {
        responses: RefCell<VecDeque<Result<GhCliOutput>>>,
        calls: RefCell<Vec<RecordedCall>>,
    }

    impl ScriptedGhTransport {
        fn new(responses: Vec<Result<GhCliOutput>>) -> Self {
            Self {
                responses: RefCell::new(VecDeque::from(responses)),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl GhCliTransport for ScriptedGhTransport {
        fn exec(&self, args: &[String], _cwd: Option<&Path>) -> Result<GhCliOutput> {
            let mut body_file_contents = None;
            let mut body_file_path = None;
            for arg in args {
                if let Some(path_str) = arg.strip_prefix("body=@") {
                    let p = PathBuf::from(path_str);
                    body_file_contents = Some(fs::read_to_string(&p).unwrap());
                    body_file_path = Some(p);
                }
            }
            self.calls.borrow_mut().push(RecordedCall {
                args: args.to_vec(),
                body_file_contents,
                body_file_path,
            });
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected extra gh invocation")
        }
    }

    fn ok_out(stdout: &str) -> Result<GhCliOutput> {
        Ok(GhCliOutput {
            success: true,
            exit_code: Some(0),
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    fn err_out(code: i32, stderr: &str) -> Result<GhCliOutput> {
        Ok(GhCliOutput {
            success: false,
            exit_code: Some(code),
            stdout: String::new(),
            stderr: stderr.to_string(),
        })
    }

    fn build_fixture_report() -> DiffUiReport {
        let base_img = RgbaImage {
            width: 40,
            height: 40,
            pixels: [240u8, 240, 240, 255].repeat(40 * 40),
        };
        let mut head_img = base_img.clone();
        // Change a 4x4 block in the content area.
        for y in 12..16usize {
            for x in 10..14usize {
                let p = (y * 40 + x) * 4;
                head_img.pixels[p..p + 4].copy_from_slice(&[30, 30, 30, 255]);
            }
        }
        let base_png = encode_png_rgba(&base_img).unwrap();
        let head_png = encode_png_rgba(&head_img).unwrap();

        let status_masks = expand_baseline_preset(PRESET_IOS_STATUS_BAR).unwrap();
        let visual = compare_png_frames_with_masks(
            &base_png,
            &head_png,
            &PixelDiffOptions::default(),
            &status_masks,
        )
        .unwrap();

        let base_layout = LayoutAuditReport {
            node_id: "base".to_string(),
            viewport_width_pt: 393.0,
            viewport_height_pt: 852.0,
            passed: true,
            score: 100,
            issues: Vec::new(),
            evidence: "provided".to_string(),
            source: "uikit_view_hierarchy".to_string(),
            limitations: Vec::new(),
        };
        let head_layout = LayoutAuditReport {
            node_id: "head".to_string(),
            viewport_width_pt: 393.0,
            viewport_height_pt: 852.0,
            passed: false,
            score: 82,
            issues: vec![LayoutAuditIssue {
                code: VIEWPORT_OVERFLOW.to_string(),
                severity: "error".to_string(),
                element_id: Some("btn_checkout".to_string()),
                related_element_id: None,
                message: "Element btn_checkout (360,720 80x44pt) overflows 393x852pt viewport"
                    .to_string(),
                suggestion: "Constrain trailing edge to safe area".to_string(),
            }],
            evidence: "provided".to_string(),
            source: "uikit_view_hierarchy".to_string(),
            limitations: Vec::new(),
        };
        let layout_diff = diff_layout_audits(&base_layout, &head_layout);

        let mut base_components = BTreeMap::new();
        base_components.insert("Mach-O Binaries".to_string(), 6_000_000);
        base_components.insert("Asset Catalogs (CAR)".to_string(), 4_000_000);
        let mut head_components = BTreeMap::new();
        head_components.insert("Mach-O Binaries".to_string(), 6_250_000);
        head_components.insert("Asset Catalogs (CAR)".to_string(), 4_500_000);

        assemble_diff_ui_report(DiffUiAssembleInput {
            base_ref: "main".to_string(),
            head_ref: "feat/checkout-card".to_string(),
            base_commit: Some("1111111122223333".to_string()),
            head_commit: Some("aaaaaaaabbbbcccc".to_string()),
            states: vec![DiffUiStateInput {
                state_id: "standard_light".to_string(),
                label: "Standard Light".to_string(),
                visual,
                layout: Some(layout_diff),
            }],
            missing_in_head: Vec::new(),
            added_in_head: Vec::new(),
            feel_base: Some(FeelSnapshot {
                hitch_count: 0,
                max_hitch_ms: Some(7.2),
                p95_frame_ms: Some(8.0),
                ..FeelSnapshot::default()
            }),
            feel_head: Some(FeelSnapshot {
                hitch_count: 2,
                max_hitch_ms: Some(24.5),
                p95_frame_ms: Some(18.6),
                flicker_detected: true,
                flicker_count: 1,
                ..FeelSnapshot::default()
            }),
            size_base: Some(BinarySizeSnapshot {
                total_bundle_bytes: 10_000_000,
                executable_bytes: 6_000_000,
                compressed_bytes: Some(4_500_000),
                components: base_components,
            }),
            size_head: Some(BinarySizeSnapshot {
                total_bundle_bytes: 10_750_000,
                executable_bytes: 6_250_000,
                compressed_bytes: Some(4_900_000),
                components: head_components,
            }),
            budgets: DiffUiBudgets {
                max_bundle_growth_bytes: Some(512 * 1024),
                ..DiffUiBudgets::default()
            },
        })
        .unwrap()
    }

    #[test]
    fn validate_gh_repo_accepts_valid_and_rejects_malicious_slugs() {
        for ok in ["acme/ios-app", "my_org/App.iOS", "a1/b2-c3.d4"] {
            assert!(
                validate_gh_repo(ok).is_ok(),
                "expected valid repo '{ok}' to pass"
            );
        }
        for bad in [
            "",
            "noslash",
            "a/b/c",
            "-owner/repo",
            "owner/-repo",
            "../repo",
            "owner/..",
            "owner/repo;id",
            "owner/repo$(whoami)",
            "owner/repo name",
            "owner/.hidden",
            "owner/trailing.",
        ] {
            assert!(
                validate_gh_repo(bad).is_err(),
                "expected invalid repo '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn render_pr_comment_body_is_scannable_calm_and_emoji_free() {
        let report = build_fixture_report();
        let mut state_urls = BTreeMap::new();
        state_urls.insert(
            "standard_light".to_string(),
            "https://ci.invalid/artifacts/standard_light.diff.png".to_string(),
        );
        let body = render_pr_comment_body(
            &report,
            &PrCommentRenderOptions {
                scheme: Some("FoodTruck".to_string()),
                composite_image_url: Some(
                    "https://ci.invalid/artifacts/diff-matrix.png".to_string(),
                ),
                state_image_urls: state_urls,
                baseline_config_path: Some(".xcloom-ui-baseline.json".to_string()),
                repro_command: None,
                run_url: Some("https://github.com/acme/foodtruck/actions/runs/42".to_string()),
            },
        );

        assert!(body.starts_with(DIFF_UI_PR_COMMENT_MARKER));
        assert!(body.contains("<!-- xcloom-diff-ui-card:v1:scheme=FoodTruck -->"));
        assert!(body.contains("## XCLoom UI Diff (FoodTruck): `FAIL`"));
        assert!(body.contains("`main..feat/checkout-card` (`11111111` -> `aaaaaaaa`)"));
        assert!(body.contains("ios-status-bar"));
        assert!(
            body.contains("![UI visual diff matrix](https://ci.invalid/artifacts/diff-matrix.png)")
        );
        assert!(body.contains("<details>"));
        assert!(body.contains("</details>"));
        assert!(body.contains("VIEWPORT_OVERFLOW"));
        assert!(body.contains("Asset Catalogs (CAR)"));
        assert!(body.contains(
            "xcloom diff-ui main..feat/checkout-card --scheme FoodTruck --baseline-config .xcloom-ui-baseline.json"
        ));

        // Zero decorative emojis or theatrical em-dash chains.
        assert!(
            !body.chars().any(|c| (c as u32) >= 0x1F300),
            "PR card must contain zero decorative emojis"
        );
        assert!(
            !body.contains('\u{2014}') && !body.contains("--\n"),
            "PR card must avoid theatrical em-dash chains"
        );
    }

    #[test]
    fn marker_matching_scopes_schemes_without_colliding() {
        let comments = vec![
            ExistingPrComment {
                id: 101,
                body: "Regular reviewer comment".to_string(),
                html_url: None,
            },
            ExistingPrComment {
                id: 102,
                body: format!(
                    "{DIFF_UI_PR_COMMENT_MARKER}\n<!-- xcloom-diff-ui-card:v1:scheme=Widget -->\nWidget card"
                ),
                html_url: Some("https://github.com/acme/app/pull/7#issuecomment-102".to_string()),
            },
            ExistingPrComment {
                id: 103,
                body: format!("{DIFF_UI_PR_COMMENT_MARKER}\nDefault card"),
                html_url: Some("https://github.com/acme/app/pull/7#issuecomment-103".to_string()),
            },
        ];

        let widget = find_matching_pr_comment(&comments, Some("Widget"))
            .unwrap()
            .unwrap();
        assert_eq!(widget.id, 102);

        let app_missing = find_matching_pr_comment(&comments, Some("MainApp")).unwrap();
        assert!(app_missing.is_none());

        let unscoped = find_matching_pr_comment(&comments, None).unwrap().unwrap();
        assert_eq!(unscoped.id, 103);
    }

    #[test]
    fn upsert_patches_existing_comment_and_cleans_up_temp_file() {
        let report = build_fixture_report();
        let body = render_pr_comment_body(
            &report,
            &PrCommentRenderOptions {
                scheme: Some("FoodTruck".to_string()),
                ..PrCommentRenderOptions::default()
            },
        );

        // Multi-page concatenated arrays emitted by `gh api --paginate`.
        let page1 = serde_json::json!([
            { "id": 11, "body": "LGTM", "html_url": "https://github.com/acme/app/pull/42#issuecomment-11" }
        ]);
        let page2 = serde_json::json!([
            {
                "id": 77,
                "body": format!("{DIFF_UI_PR_COMMENT_MARKER}\n<!-- xcloom-diff-ui-card:v1:scheme=FoodTruck -->\nOld card"),
                "html_url": "https://github.com/acme/app/pull/42#issuecomment-77"
            }
        ]);
        let paginated_stdout = format!("{page1}\n{page2}");
        let patch_resp = serde_json::json!({
            "id": 77,
            "html_url": "https://github.com/acme/app/pull/42#issuecomment-77"
        })
        .to_string();

        let transport =
            ScriptedGhTransport::new(vec![ok_out(&paginated_stdout), ok_out(&patch_resp)]);
        let res = upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 42,
                gh_repo: Some("acme/app".to_string()),
                scheme: Some("FoodTruck".to_string()),
                body: body.clone(),
                dry_run: false,
                repo_dir: None,
            },
            &transport,
        )
        .unwrap();

        assert_eq!(res.action, PrCommentUpsertAction::Updated);
        assert_eq!(res.action.as_str(), "updated");
        assert_eq!(res.comment_id, Some(77));
        assert_eq!(
            res.comment_url.as_deref(),
            Some("https://github.com/acme/app/pull/42#issuecomment-77")
        );

        let calls = transport.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].args,
            vec!["api", "repos/acme/app/issues/42/comments", "--paginate"]
        );
        assert_eq!(calls[1].args[0], "api");
        assert_eq!(calls[1].args[1], "-X");
        assert_eq!(calls[1].args[2], "PATCH");
        assert_eq!(calls[1].args[3], "repos/acme/app/issues/comments/77");
        assert_eq!(calls[1].args[4], "-F");
        assert_eq!(calls[1].body_file_contents.as_deref(), Some(body.as_str()));
        // Temp payload file must be removed after upsert finishes.
        assert!(!calls[1].body_file_path.as_ref().unwrap().exists());
    }

    #[test]
    fn upsert_creates_new_comment_with_auto_resolved_repo() {
        let report = build_fixture_report();
        let body = render_pr_comment_body(&report, &PrCommentRenderOptions::default());

        let post_resp = serde_json::json!({
            "id": 205,
            "html_url": "https://github.com/acme/ios/pull/9#issuecomment-205"
        })
        .to_string();

        let transport =
            ScriptedGhTransport::new(vec![ok_out("acme/ios\n"), ok_out("[]"), ok_out(&post_resp)]);

        let res = upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 9,
                gh_repo: None,
                scheme: None,
                body: body.clone(),
                dry_run: false,
                repo_dir: None,
            },
            &transport,
        )
        .unwrap();

        assert_eq!(res.action, PrCommentUpsertAction::Created);
        assert_eq!(res.action.as_str(), "created");
        assert_eq!(res.gh_repo.as_deref(), Some("acme/ios"));
        assert_eq!(res.comment_id, Some(205));

        let calls = transport.calls.borrow();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[0].args,
            vec![
                "repo",
                "view",
                "--json",
                "nameWithOwner",
                "-q",
                ".nameWithOwner"
            ]
        );
        assert_eq!(calls[2].args[2], "POST");
        assert_eq!(calls[2].args[3], "repos/acme/ios/issues/9/comments");
        assert_eq!(calls[2].body_file_contents.as_deref(), Some(body.as_str()));
    }

    #[test]
    fn upsert_dry_run_never_invokes_gh_and_validation_rejects_bad_inputs() {
        let report = build_fixture_report();
        let body = render_pr_comment_body(&report, &PrCommentRenderOptions::default());

        let transport = ScriptedGhTransport::new(Vec::new());
        let dry = upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 18,
                gh_repo: Some("acme/ios".to_string()),
                scheme: None,
                body: body.clone(),
                dry_run: true,
                repo_dir: None,
            },
            &transport,
        )
        .unwrap();
        assert_eq!(dry.action, PrCommentUpsertAction::DryRun);
        assert!(dry.dry_run);
        assert_eq!(dry.planned_endpoint, "repos/acme/ios/issues/18/comments");
        assert_eq!(dry.body, body);
        assert!(transport.calls.borrow().is_empty());

        // PR number 0 rejected.
        assert!(upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 0,
                gh_repo: Some("acme/ios".to_string()),
                scheme: None,
                body: body.clone(),
                dry_run: true,
                repo_dir: None,
            },
            &transport,
        )
        .is_err());

        // Invalid repo rejected.
        assert!(upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 18,
                gh_repo: Some("-evil/repo".to_string()),
                scheme: None,
                body: body.clone(),
                dry_run: true,
                repo_dir: None,
            },
            &transport,
        )
        .is_err());

        // Unauthenticated gh surfaces actionable auth hint.
        let unauth = ScriptedGhTransport::new(vec![err_out(
            1,
            "gh: To use GitHub CLI in a GitHub Actions workflow, set GH_TOKEN or run gh auth login",
        )]);
        let err = upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 18,
                gh_repo: Some("acme/ios".to_string()),
                scheme: None,
                body,
                dry_run: false,
                repo_dir: None,
            },
            &unauth,
        )
        .unwrap_err();
        assert!(err.to_string().contains("gh auth login"));
    }

    #[test]
    fn pr_comment_scheme_validation_marker_auto_prepend_and_pass_card() {
        assert!(validate_pr_scheme_name("FoodTruck").is_ok());
        assert!(validate_pr_scheme_name("My App iOS").is_ok());
        assert!(validate_pr_scheme_name("").is_err());
        assert!(validate_pr_scheme_name("bad-->inject").is_err());
        assert!(validate_pr_scheme_name("bad<tag>").is_err());

        // Custom body without marker gets the idempotent marker prepended automatically.
        let transport = ScriptedGhTransport::new(Vec::new());
        let dry = upsert_github_pr_comment_with_transport(
            &PrCommentUpsertOptions {
                pr_number: 5,
                gh_repo: Some("acme/app".to_string()),
                scheme: Some("Widget".to_string()),
                body: "## Custom body".to_string(),
                dry_run: true,
                repo_dir: None,
            },
            &transport,
        )
        .unwrap();
        assert!(dry.body.contains(DIFF_UI_PR_COMMENT_MARKER));
        assert!(dry
            .body
            .contains("<!-- xcloom-diff-ui-card:v1:scheme=Widget -->"));
        assert!(dry.body.ends_with("## Custom body"));

        // Clean PASS report renders concise green card without blocking/warning headings.
        let clean_img = RgbaImage {
            width: 32,
            height: 32,
            pixels: [255u8, 255, 255, 255].repeat(32 * 32),
        };
        let png = encode_png_rgba(&clean_img).unwrap();
        let visual =
            compare_png_frames_with_masks(&png, &png, &PixelDiffOptions::default(), &[]).unwrap();
        let pass_report = assemble_diff_ui_report(DiffUiAssembleInput {
            base_ref: "main".to_string(),
            head_ref: "feat/clean".to_string(),
            base_commit: Some("0123456789abcdef".to_string()),
            head_commit: Some("fedcba9876543210".to_string()),
            states: vec![DiffUiStateInput {
                state_id: "standard_light".to_string(),
                label: "Standard Light".to_string(),
                visual,
                layout: None,
            }],
            missing_in_head: Vec::new(),
            added_in_head: Vec::new(),
            feel_base: None,
            feel_head: None,
            size_base: None,
            size_head: None,
            budgets: DiffUiBudgets::default(),
        })
        .unwrap();

        let md = render_pr_comment_body(&pass_report, &PrCommentRenderOptions::default());
        assert!(md.starts_with(DIFF_UI_PR_COMMENT_MARKER));
        assert!(md.contains("## XCLoom UI Diff: `PASS`"));
        assert!(!md.contains("### Blocking Regressions"));
        assert!(!md.contains("### Warnings"));
        assert!(md.contains("0.00% diff"));
        assert!(!md.chars().any(|c| (c as u32) >= 0x1F300));
    }
}
