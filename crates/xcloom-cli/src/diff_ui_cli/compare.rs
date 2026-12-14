//! Artifact directory loading and visual, layout, feel, and binary-size comparison for
//! `xcloom diff-ui`.

use super::fs_safety::{
    reject_symlink_if_exists, sanitize_filename_token, write_bytes_atomic_nofollow,
};
use super::types::DiffUiCommandOutput;
use crate::output::CliError;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_canvas::diff_ui::{
    annotation_rects_from_matrix_findings, assemble_diff_ui_report, compare_png_frames_with_masks,
    compose_diff_ui_matrix_png, diff_layout_audits, extract_issue_annotation_rect,
    render_diff_ui_markdown, BinarySizeSnapshot, DiffUiAssembleInput, DiffUiBudgets, DiffUiReport,
    DiffUiStateInput, DiffUiVerdict, FeelSnapshot, IssueAnnotationRect, PixelDiffOptions,
    StateDiffCompositeInput, DEFAULT_PIXEL_THRESHOLD,
};
use xcloom_canvas::diff_ui_baseline::{discover_baseline_config, DiffUiBaselineConfig};
use xcloom_canvas::diff_ui_pr::{
    format_pr_comment_marker, render_pr_comment_body, upsert_github_pr_comment, validate_gh_repo,
    PrCommentRenderOptions, PrCommentUpsertAction, PrCommentUpsertOptions, PrCommentUpsertReport,
};
use xcloom_canvas::feel_gate::CanvasNodeFeelSummary;
use xcloom_canvas::layout_audit::{LayoutAuditIssue, LayoutAuditReport};
use xcloom_canvas::matrix_act::{MatrixActResponse, MatrixCellReport};
use xcloom_feel::FeelAuditReport;
use xcloom_sim::{MatrixLayoutFinding, ParallelMatrixPlan, ParallelMatrixTelemetry};

fn collect_png_map(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    if !dir.is_dir() {
        bail!("artifact directory does not exist: {}", dir.display());
    }
    let mut all_pngs = BTreeMap::new();
    let rd = fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let is_png = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"));
        if !is_png {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            all_pngs.insert(stem.to_string(), path);
        }
    }
    if all_pngs.len() > 1 {
        all_pngs.remove("composite");
        all_pngs.remove("diff-matrix");
    }
    Ok(all_pngs)
}

fn matrix_cell_to_layout_report(cell: &MatrixCellReport) -> LayoutAuditReport {
    let issues: Vec<LayoutAuditIssue> = cell
        .findings
        .iter()
        .map(|f| LayoutAuditIssue {
            code: f.code.clone(),
            severity: f.severity.clone(),
            element_id: Some(f.element_id.clone()),
            related_element_id: None,
            message: format!(
                "{} ({:.0},{:.0} {:.0}x{:.0}pt)",
                f.message, f.frame.x, f.frame.y, f.frame.w, f.frame.h
            ),
            suggestion: format!("Inspect {} in state {}", f.element_id, cell.label),
        })
        .collect();
    let mut score: u8 = 100;
    for issue in &issues {
        let penalty = match issue.severity.to_ascii_lowercase().as_str() {
            "error" | "critical" => 25,
            "warning" | "warn" => 10,
            _ => 2,
        };
        score = score.saturating_sub(penalty);
    }
    let passed = !issues.iter().any(|i| {
        matches!(
            i.severity.to_ascii_lowercase().as_str(),
            "error" | "critical" | "warning" | "warn"
        )
    });
    LayoutAuditReport {
        node_id: cell.id.clone(),
        viewport_width_pt: f64::from(cell.width_pt),
        viewport_height_pt: f64::from(cell.height_pt),
        passed,
        score,
        issues,
        evidence: "snapshot".to_string(),
        source: "uikit_view_hierarchy".to_string(),
        limitations: Vec::new(),
    }
}

struct DirAuxArtifacts {
    labels: BTreeMap<String, String>,
    layouts: BTreeMap<String, LayoutAuditReport>,
    fallback_layout: Option<LayoutAuditReport>,
    matrix_findings: BTreeMap<String, Vec<MatrixLayoutFinding>>,
    feel: Option<FeelSnapshot>,
    size: Option<BinarySizeSnapshot>,
}

fn load_feel_snapshot_file(path: &Path) -> Result<Option<FeelSnapshot>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let val: Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    if let Ok(audit) = serde_json::from_value::<FeelAuditReport>(val.clone()) {
        return Ok(Some(FeelSnapshot::from_feel_audit_report(&audit)));
    }
    if (val.get("scroll_jumps_count").is_some()
        || val.get("max_hitch_ms").is_some() && val.get("flicker_detected").is_none())
        && let Ok(summary) = serde_json::from_value::<CanvasNodeFeelSummary>(val.clone())
    {
        return Ok(Some(FeelSnapshot::from_canvas_feel_summary(&summary)));
    }
    let snap: FeelSnapshot = serde_json::from_value(val)
        .with_context(|| format!("decoding FeelSnapshot from {}", path.display()))?;
    Ok(Some(snap))
}

fn load_xray_snapshot_file(path: &Path) -> Result<Option<BinarySizeSnapshot>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let val: Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    let target = val.get("report").filter(|v| v.is_object()).unwrap_or(&val);
    let snap = BinarySizeSnapshot::from_xray_json(target)
        .with_context(|| format!("decoding BinarySizeSnapshot from {}", path.display()))?;
    Ok(Some(snap))
}

fn load_dir_aux_artifacts(dir: &Path) -> Result<DirAuxArtifacts> {
    let mut labels = BTreeMap::new();
    let mut layouts = BTreeMap::new();
    let mut fallback_layout = None;
    let mut matrix_findings = BTreeMap::new();

    let manifest_p = dir.join("manifest.json");
    if manifest_p.is_file() {
        let raw = fs::read_to_string(&manifest_p)
            .with_context(|| format!("reading {}", manifest_p.display()))?;
        if let Ok(resp) = serde_json::from_str::<MatrixActResponse>(&raw) {
            for cell in &resp.cells {
                let stem_key = cell
                    .cell_png_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(String::from)
                    .unwrap_or_else(|| cell.id.clone());
                labels.insert(stem_key.clone(), cell.label.clone());
                labels.insert(cell.id.clone(), cell.label.clone());
                let rep = matrix_cell_to_layout_report(cell);
                layouts.insert(stem_key.clone(), rep.clone());
                layouts.insert(cell.id.clone(), rep);
                matrix_findings.insert(stem_key, cell.findings.clone());
                matrix_findings.insert(cell.id.clone(), cell.findings.clone());
            }
        }
    }

    let layout_p = dir.join("layout.json");
    if layout_p.is_file() {
        let raw = fs::read_to_string(&layout_p)
            .with_context(|| format!("reading {}", layout_p.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing {}", layout_p.display()))?;
        if let Ok(single) = serde_json::from_value::<LayoutAuditReport>(val.clone()) {
            fallback_layout = Some(single);
        } else if let Ok(map) = serde_json::from_value::<BTreeMap<String, LayoutAuditReport>>(val) {
            for (k, v) in map {
                layouts.insert(k, v);
            }
        } else {
            bail!(
                "{} must be a LayoutAuditReport object or map of state_id -> LayoutAuditReport",
                layout_p.display()
            );
        }
    }

    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(state_id) = fname.strip_suffix(".layout.json") {
                let raw =
                    fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
                let rep: LayoutAuditReport = serde_json::from_str(&raw)
                    .with_context(|| format!("parsing {}", p.display()))?;
                layouts.insert(state_id.to_string(), rep);
            }
        }
    }

    let feel = load_feel_snapshot_file(&dir.join("feel.json"))?;
    let size = load_xray_snapshot_file(&dir.join("xray.json"))?;

    Ok(DirAuxArtifacts {
        labels,
        layouts,
        fallback_layout,
        matrix_findings,
        feel,
        size,
    })
}

fn png_header_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    None
}

fn friendly_state_label_with_dims(state_id: &str, dims: Option<(u32, u32)>) -> String {
    match state_id {
        "light_standard" => match dims {
            Some((w, h)) => format!("Light {w}x{h}"),
            None => "Light".to_string(),
        },
        "dark_standard" => match dims {
            Some((w, h)) => format!("Dark {w}x{h}"),
            None => "Dark".to_string(),
        },
        "compact_se" => match dims {
            Some((w, h)) => format!("Compact {w}x{h}"),
            None => "Compact".to_string(),
        },
        "dark_ax_xxxl" => "Dark + AX-XXXL".to_string(),
        "light_ax_xxxl" => "Light + AX-XXXL".to_string(),
        "rtl" => match dims {
            Some((w, h)) => format!("RTL {w}x{h}"),
            None => "RTL".to_string(),
        },
        "dark_rtl" => "Dark + RTL".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
pub(super) fn friendly_state_label(state_id: &str) -> String {
    friendly_state_label_with_dims(state_id, None)
}

pub(super) struct CompareDirsRequest<'a> {
    pub(super) repo_root: &'a Path,
    pub(super) base_dir: &'a Path,
    pub(super) head_dir: &'a Path,
    pub(super) base_ref: String,
    pub(super) head_ref: String,
    pub(super) base_commit: Option<String>,
    pub(super) head_commit: Option<String>,
    pub(super) scheme: Option<String>,
    pub(super) out_dir: &'a Path,
    pub(super) out_md: Option<&'a Path>,
    pub(super) pixel_threshold: Option<u8>,
    pub(super) max_changed_pct: Option<f64>,
    pub(super) no_pixel_budget: bool,
    pub(super) baseline_config: Option<&'a Path>,
    pub(super) no_baseline_config: bool,
    pub(super) parallel_plan: Option<ParallelMatrixPlan>,
    pub(super) parallel_telemetry: Option<ParallelMatrixTelemetry>,
    pub(super) comment_pr: Option<u64>,
    pub(super) gh_repo: Option<&'a str>,
    pub(super) dry_run_comment: bool,
    pub(super) composite_image_url: Option<&'a str>,
    pub(super) run_url: Option<&'a str>,
    pub(super) size_unavailable: Option<String>,
}

pub(super) fn validate_pixel_budget_flags(
    no_pixel_budget: bool,
    max_changed_pct: Option<f64>,
) -> Result<()> {
    if no_pixel_budget && max_changed_pct.is_some() {
        return Err(CliError::err(
            "usage_error",
            "cannot combine `no_pixel_budget` (`--no-pixel-budget`) with `max_changed_pct` (`--max-changed-pct`)",
        ));
    }
    if let Some(pct) = max_changed_pct
        && (!pct.is_finite() || !(0.0..=100.0).contains(&pct))
    {
        return Err(CliError::err(
            "usage_error",
            format!(
                "`max_changed_pct` (`--max-changed-pct`) must be a finite percentage in 0.0..=100.0 (got {pct})"
            ),
        ));
    }
    Ok(())
}

struct ComparedState {
    diff_png_path: PathBuf,
    composite: StateDiffCompositeInput,
    state_input: DiffUiStateInput,
    masked_pixels: u64,
    active_ignore_regions: Vec<String>,
}

struct CompareStateCtx<'a> {
    base_aux: &'a DirAuxArtifacts,
    head_aux: &'a DirAuxArtifacts,
    baseline_cfg: Option<&'a DiffUiBaselineConfig>,
    pixel_threshold: Option<u8>,
    max_changed_pct: Option<f64>,
    canon_out_dir: &'a Path,
}

fn compare_single_state(
    state_id: &str,
    base_png_path: &Path,
    head_png_path: &Path,
    ctx: &CompareStateCtx<'_>,
) -> Result<ComparedState> {
    let base_png_bytes = fs::read(base_png_path)
        .with_context(|| format!("reading base PNG {}", base_png_path.display()))?;
    let head_png_bytes = fs::read(head_png_path)
        .with_context(|| format!("reading head PNG {}", head_png_path.display()))?;

    let frame_dims =
        png_header_dimensions(&head_png_bytes).or_else(|| png_header_dimensions(&base_png_bytes));
    let label = ctx
        .head_aux
        .labels
        .get(state_id)
        .or_else(|| ctx.base_aux.labels.get(state_id))
        .cloned()
        .unwrap_or_else(|| friendly_state_label_with_dims(state_id, frame_dims));

    let base_layout = ctx
        .base_aux
        .layouts
        .get(state_id)
        .or(ctx.base_aux.fallback_layout.as_ref());
    let head_layout = ctx
        .head_aux
        .layouts
        .get(state_id)
        .or(ctx.head_aux.fallback_layout.as_ref());

    let layout_diff = match (base_layout, head_layout) {
        (Some(b), Some(h)) => Some(diff_layout_audits(b, h)),
        _ => None,
    };

    let mut new_issue_rects: Vec<IssueAnnotationRect> = Vec::new();
    if let Some(ref ldiff) = layout_diff {
        for issue in &ldiff.new_issues {
            if let Some(rect) = extract_issue_annotation_rect(issue) {
                new_issue_rects.push(rect);
            }
        }
        if new_issue_rects.is_empty()
            && !ldiff.new_issues.is_empty()
            && let Some(findings) = ctx.head_aux.matrix_findings.get(state_id)
        {
            let new_codes: BTreeSet<&str> =
                ldiff.new_issues.iter().map(|i| i.code.as_str()).collect();
            let filtered: Vec<MatrixLayoutFinding> = findings
                .iter()
                .filter(|f| new_codes.contains(f.code.as_str()))
                .cloned()
                .collect();
            new_issue_rects.extend(annotation_rects_from_matrix_findings(&filtered));
        }
    }

    let (eff_threshold, ignore_regions) = if let Some(cfg) = ctx.baseline_cfg {
        let resolved = cfg.resolve_for_state(state_id, ctx.pixel_threshold, ctx.max_changed_pct)?;
        (resolved.pixel_threshold, resolved.ignore_regions)
    } else {
        (
            ctx.pixel_threshold.unwrap_or(DEFAULT_PIXEL_THRESHOLD),
            Vec::new(),
        )
    };

    let visual = compare_png_frames_with_masks(
        &base_png_bytes,
        &head_png_bytes,
        &PixelDiffOptions {
            pixel_threshold: eff_threshold,
            render_composite: true,
            state_label: Some(label.clone()),
            new_issue_rects,
            annotation_scale: 1.0,
        },
        &ignore_regions,
    )
    .with_context(|| format!("comparing PNG frames for state '{state_id}'"))?;

    let safe_stem = sanitize_filename_token(state_id);
    let diff_png_path = ctx.canon_out_dir.join(format!("{safe_stem}.diff.png"));
    write_bytes_atomic_nofollow(&diff_png_path, &visual.panel_png, "state diff PNG")?;

    let new_layout_issues = layout_diff.as_ref().map_or(0, |l| l.new_issues.len());
    let masked_pixels = visual.masked_pixels;
    let active_ignore_regions = visual.active_ignore_regions.clone();
    let composite = StateDiffCompositeInput {
        state_id: state_id.to_string(),
        label: label.clone(),
        panel_png: visual.panel_png.clone(),
        changed_percent: visual.changed_percent,
        new_layout_issues,
        size_mismatch: visual.size_mismatch,
    };
    let state_input = DiffUiStateInput {
        state_id: state_id.to_string(),
        label,
        visual,
        layout: layout_diff,
    };

    Ok(ComparedState {
        diff_png_path,
        composite,
        state_input,
        masked_pixels,
        active_ignore_regions,
    })
}

fn resolve_diff_ui_budgets(
    no_pixel_budget: bool,
    max_changed_pct: Option<f64>,
    baseline_cfg: Option<&DiffUiBaselineConfig>,
) -> DiffUiBudgets {
    if no_pixel_budget {
        let mut b = baseline_cfg
            .map(|cfg| cfg.to_diff_ui_budgets(None))
            .unwrap_or_default();
        b.max_changed_percent = None;
        b.per_state_max_changed_percent.clear();
        b.warn_changed_percent = None;
        b.no_pixel_budget = true;
        b.budget_source = Some("disabled".to_string());
        return b;
    }
    if let Some(cfg) = baseline_cfg {
        let mut b = cfg.to_diff_ui_budgets(max_changed_pct);
        let src = if max_changed_pct.is_some() {
            "cli"
        } else if b.max_changed_percent.is_some() || !b.per_state_max_changed_percent.is_empty() {
            "baseline_config"
        } else {
            "default"
        };
        b.budget_source = Some(src.to_string());
        return b;
    }
    let src = if max_changed_pct.is_some() {
        "cli"
    } else {
        "default"
    };
    DiffUiBudgets {
        max_changed_percent: max_changed_pct,
        budget_source: Some(src.to_string()),
        ..DiffUiBudgets::default()
    }
}

fn build_pr_comment_for_compare(
    req: &CompareDirsRequest<'_>,
    report: &DiffUiReport,
    image_ref: &str,
    baseline_config_path: Option<&Path>,
) -> Result<Option<PrCommentUpsertReport>> {
    if req.comment_pr.is_none() && !req.dry_run_comment {
        return Ok(None);
    }
    let pr_body = render_pr_comment_body(
        report,
        &PrCommentRenderOptions {
            scheme: req.scheme.clone(),
            composite_image_url: req
                .composite_image_url
                .map(str::to_string)
                .or_else(|| Some(image_ref.to_string())),
            state_image_urls: BTreeMap::new(),
            baseline_config_path: baseline_config_path.map(|p| p.display().to_string()),
            repro_command: None,
            run_url: req.run_url.map(str::to_string),
        },
    );
    if let Some(pr_number) = req.comment_pr {
        Ok(Some(upsert_github_pr_comment(&PrCommentUpsertOptions {
            pr_number,
            gh_repo: req.gh_repo.map(str::to_string),
            scheme: req.scheme.clone(),
            body: pr_body,
            dry_run: req.dry_run_comment,
            repo_dir: Some(req.repo_root.to_path_buf()),
        })?))
    } else {
        if let Some(slug) = req.gh_repo {
            validate_gh_repo(slug)?;
        }
        Ok(Some(PrCommentUpsertReport {
            action: PrCommentUpsertAction::DryRun,
            dry_run: true,
            pr_number: 0,
            gh_repo: req.gh_repo.map(str::to_string),
            marker: format_pr_comment_marker(req.scheme.as_deref())?,
            comment_id: None,
            comment_url: None,
            planned_endpoint: "dry-run (pass --comment-pr <N> to target a GitHub PR)".to_string(),
            body: pr_body,
        }))
    }
}

pub(super) fn compare_artifact_directories(
    req: CompareDirsRequest<'_>,
) -> Result<DiffUiCommandOutput> {
    validate_pixel_budget_flags(req.no_pixel_budget, req.max_changed_pct)?;
    let base_pngs = collect_png_map(req.base_dir)?;
    let head_pngs = collect_png_map(req.head_dir)?;

    let mut matched_keys: Vec<String> = base_pngs
        .keys()
        .filter(|k| head_pngs.contains_key(*k))
        .cloned()
        .collect();
    matched_keys.sort();
    let mut missing_in_head: Vec<String> = base_pngs
        .keys()
        .filter(|k| !head_pngs.contains_key(*k))
        .cloned()
        .collect();
    missing_in_head.sort();
    let mut added_in_head: Vec<String> = head_pngs
        .keys()
        .filter(|k| !base_pngs.contains_key(*k))
        .cloned()
        .collect();
    added_in_head.sort();

    if matched_keys.is_empty() {
        let base_names: Vec<&str> = base_pngs.keys().map(String::as_str).collect();
        let head_names: Vec<&str> = head_pngs.keys().map(String::as_str).collect();
        bail!(
            "no matching PNG filenames found between base ({}) [{}] and head ({}) [{}]",
            req.base_dir.display(),
            base_names.join(", "),
            req.head_dir.display(),
            head_names.join(", ")
        );
    }

    let loaded_baseline = if req.no_baseline_config {
        None
    } else {
        discover_baseline_config(req.repo_root, req.baseline_config)?
    };
    let baseline_config_path = loaded_baseline.as_ref().map(|(p, _)| p.clone());
    let baseline_cfg = loaded_baseline.as_ref().map(|(_, c)| c);

    let base_aux = load_dir_aux_artifacts(req.base_dir)?;
    let head_aux = load_dir_aux_artifacts(req.head_dir)?;

    reject_symlink_if_exists(req.out_dir, "out_dir")?;
    fs::create_dir_all(req.out_dir).with_context(|| {
        format!(
            "creating diff-ui output directory {}",
            req.out_dir.display()
        )
    })?;
    let canon_out_dir = fs::canonicalize(req.out_dir).unwrap_or_else(|_| req.out_dir.to_path_buf());

    let mut state_inputs = Vec::with_capacity(matched_keys.len());
    let mut composite_inputs = Vec::with_capacity(matched_keys.len());
    let mut state_diff_pngs = BTreeMap::new();
    let mut state_base_pngs = BTreeMap::new();
    let mut state_head_pngs = BTreeMap::new();
    let mut masked_pixels_total: u64 = 0;
    let mut active_ignore_regions: Vec<String> = Vec::new();
    let mut seen_ignore_regions: BTreeSet<String> = BTreeSet::new();

    let state_ctx = CompareStateCtx {
        base_aux: &base_aux,
        head_aux: &head_aux,
        baseline_cfg,
        pixel_threshold: req.pixel_threshold,
        max_changed_pct: req.max_changed_pct,
        canon_out_dir: &canon_out_dir,
    };
    for state_id in &matched_keys {
        state_base_pngs.insert(state_id.clone(), base_pngs[state_id].clone());
        state_head_pngs.insert(state_id.clone(), head_pngs[state_id].clone());
        let compared = compare_single_state(
            state_id,
            &base_pngs[state_id],
            &head_pngs[state_id],
            &state_ctx,
        )?;
        masked_pixels_total = masked_pixels_total.saturating_add(compared.masked_pixels);
        for region_label in compared.active_ignore_regions {
            if seen_ignore_regions.insert(region_label.clone()) {
                active_ignore_regions.push(region_label);
            }
        }
        state_diff_pngs.insert(state_id.clone(), compared.diff_png_path);
        composite_inputs.push(compared.composite);
        state_inputs.push(compared.state_input);
    }

    let matrix_png_bytes = compose_diff_ui_matrix_png(&composite_inputs)
        .context("stitching diff-ui composite matrix PNG")?;
    let matrix_png_path = canon_out_dir.join("diff-matrix.png");
    write_bytes_atomic_nofollow(&matrix_png_path, &matrix_png_bytes, "diff-matrix.png")?;

    let budgets = resolve_diff_ui_budgets(req.no_pixel_budget, req.max_changed_pct, baseline_cfg);

    let mut report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: req.base_ref.clone(),
        head_ref: req.head_ref.clone(),
        base_commit: req.base_commit.clone(),
        head_commit: req.head_commit.clone(),
        states: state_inputs,
        missing_in_head,
        added_in_head,
        feel_base: base_aux.feel,
        feel_head: head_aux.feel,
        size_base: base_aux.size,
        size_head: head_aux.size,
        budgets,
    })?;
    if let Some(ref reason) = req.size_unavailable {
        report
            .warn_reasons
            .push(format!("size_unavailable: {reason}"));
        if report.verdict == DiffUiVerdict::Pass {
            report.verdict = DiffUiVerdict::Warn;
        }
    }

    let report_json_path = canon_out_dir.join("diff-ui-report.json");
    let mut report_doc = serde_json::to_value(&report)?;
    if let Some(obj) = report_doc.as_object_mut() {
        if let Some(ref reason) = req.size_unavailable {
            obj.insert("size_unavailable".to_string(), json!(reason));
        }
        if let Some(ref cfg_path) = baseline_config_path {
            obj.insert("baseline_config_path".to_string(), json!(cfg_path));
        }
        if masked_pixels_total > 0 {
            obj.insert(
                "masked_pixels_total".to_string(),
                json!(masked_pixels_total),
            );
        }
        if !active_ignore_regions.is_empty() {
            obj.insert(
                "active_ignore_regions".to_string(),
                json!(&active_ignore_regions),
            );
        }
        if let Some(ref plan) = req.parallel_plan {
            obj.insert("parallel_plan".to_string(), serde_json::to_value(plan)?);
        }
        if let Some(ref telemetry) = req.parallel_telemetry {
            obj.insert(
                "parallel_telemetry".to_string(),
                serde_json::to_value(telemetry)?,
            );
        }
    }
    write_bytes_atomic_nofollow(
        &report_json_path,
        &serde_json::to_vec_pretty(&report_doc)?,
        "diff-ui-report.json",
    )?;

    let image_ref = if let Some(md_p) = req.out_md {
        let md_parent = md_p
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| fs::canonicalize(p).ok());
        match md_parent {
            Some(mp) => matrix_png_path
                .strip_prefix(&mp)
                .map(|rel| rel.to_string_lossy().into_owned())
                .unwrap_or_else(|_| matrix_png_path.display().to_string()),
            None => matrix_png_path.display().to_string(),
        }
    } else {
        "diff-matrix.png".to_string()
    };

    let markdown = render_diff_ui_markdown(&report, Some(&image_ref));
    let mut written_md = None;
    if let Some(md_path) = req.out_md {
        write_bytes_atomic_nofollow(md_path, markdown.as_bytes(), "out_md")?;
        written_md = Some(fs::canonicalize(md_path).unwrap_or_else(|_| md_path.to_path_buf()));
    }

    let pr_comment =
        build_pr_comment_for_compare(&req, &report, &image_ref, baseline_config_path.as_deref())?;

    Ok(DiffUiCommandOutput {
        ok: report.verdict != DiffUiVerdict::Fail,
        verdict: report.verdict,
        out_dir: canon_out_dir,
        matrix_png: matrix_png_path,
        report_json: report_json_path,
        markdown_path: written_md,
        baseline_config_path,
        masked_pixels_total,
        active_ignore_regions,
        parallel_plan: req.parallel_plan,
        parallel_telemetry: req.parallel_telemetry,
        pr_comment,
        cloud_audit: None,
        size_unavailable: req.size_unavailable,
        state_diff_pngs,
        state_base_pngs,
        state_head_pngs,
        report,
        markdown,
        slim_source: None,
    })
}
