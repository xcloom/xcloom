//! Objective `xcloom-feel` hitch and scroll-jump gate attached to each Canvas variant node.
//!
//! Ingests `xcloom_feel::FeelAuditReport` / probe JSONL streams, `CADisplayLink`
//! `ScrollViewFrameSnapshot` batches (evaluated via `xcloom_feel::ScrollJumpDetector`), and/or
//! raw frame-duration samples to compute an honest [`CanvasNodeFeelSummary`]. Empty or
//! unmeasured inputs never pass.

use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::Path;
use xcloom_feel::{
    BudgetEvaluation, BudgetViolation, DetectedScrollJump, FeelAuditReport, FeelBudget,
    MetricState, ScrollAnchorJump, ScrollJumpDetector, ScrollJumpDetectorConfig,
    ScrollViewFrameSnapshot,
};

/// Upper bound on inline or file-backed probe JSONL payloads accepted by node feel endpoints (16 MiB).
pub const MAX_NODE_FEEL_PROBE_JSONL_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bound on scroll snapshot count accepted in a single request.
pub const MAX_NODE_FEEL_SCROLL_SAMPLES: usize = 20_000;
/// Upper bound on frame-duration samples accepted in a single request.
pub const MAX_NODE_FEEL_FRAME_SAMPLES: usize = 60_000;

/// Persisted objective feel summary stored on `FrameNode::feel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasNodeFeelSummary {
    /// 99th-percentile frame duration in milliseconds (`None` when frame timing was not measured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_frame_ms: Option<f64>,
    /// Fraction of observed window spent over frame budget (`0.0..=1.0`, `None` when unavailable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitch_time_ratio: Option<f64>,
    /// Number of abnormal single-frame scroll jumps detected (`ScrollAnchorJump` / `ScrollJumpDetector`).
    pub scroll_jumps_count: usize,
    /// Largest single-frame scroll jump magnitude in points (`None` when `scroll_jumps_count == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_scroll_jump_pt: Option<f64>,
    /// Count of frame hitches exceeding the configured frame budget.
    #[serde(default)]
    pub hitch_count: usize,
    /// Longest observed hitch duration in milliseconds (`None` when hitch timing was not measured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hitch_ms: Option<f64>,
    /// Active feel budget mode (`"strict_120hz"` or `"sixty_hz"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_mode: Option<String>,
    /// Human-readable violation messages that caused the gate to fail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<String>,
    /// `true` only when at least one real domain was measured and zero hitch/scroll-jump/budget violations occurred.
    pub passed: bool,
    /// RFC 3339 UTC timestamp when this evaluation completed.
    pub evaluated_at: String,
}

/// Request payload for `POST /api/canvas/nodes/:id/feel` (and `/api/nodes/:id/feel`).
#[derive(Debug, Default, Deserialize)]
pub struct NodeFeelEvaluateRequest {
    /// Inline `libXCLoomFeelProbe.dylib` JSONL telemetry stream.
    #[serde(default)]
    pub probe_jsonl: Option<String>,
    /// Confined repo-relative path to a probe JSONL report file.
    #[serde(default)]
    pub probe_jsonl_rel: Option<String>,
    /// Pre-parsed `xcloom_feel::FeelAuditReport` (also accepted under `"feel_report"`).
    #[serde(default, alias = "feel_report")]
    pub report: Option<FeelAuditReport>,
    /// Sequential `UIScrollView` geometry snapshots fed into `ScrollJumpDetector::observe`.
    #[serde(default)]
    pub scroll_samples: Vec<ScrollViewFrameSnapshot>,
    /// Per-frame batches of visible `UIScrollView` snapshots fed into `ScrollJumpDetector::process_frame`.
    #[serde(default)]
    pub scroll_frames: Vec<Vec<ScrollViewFrameSnapshot>>,
    /// Optional detector thresholds (defaults to `ScrollJumpDetectorConfig::default()`, `24.0pt`).
    #[serde(default)]
    pub scroll_detector_config: Option<ScrollJumpDetectorConfig>,
    /// Measured per-frame durations in milliseconds for exact `p99_frame_ms` and `hitch_time_ratio`.
    #[serde(default)]
    pub frame_durations_ms: Vec<f64>,
    /// Optional total observation window in milliseconds used for `hitch_time_ratio` on probe-only inputs.
    #[serde(default)]
    pub window_ms: Option<f64>,
    /// Budget mode: `"120hz"` / `"strict"` (default, `8.33ms`) or `"60hz"` (`16.67ms`).
    #[serde(default)]
    pub budget_mode: Option<String>,
}

/// Full persisted evaluation response returned by `POST` and `GET /api/canvas/nodes/:id/feel`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeFeelEvaluateResponse {
    pub ok: bool,
    pub node_id: String,
    pub budget_mode: String,
    pub measured_domains: usize,
    pub scroll_samples_processed: u64,
    pub frame_samples_processed: usize,
    pub feel: CanvasNodeFeelSummary,
    pub detected_scroll_jumps: Vec<DetectedScrollJump>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<FeelAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<BudgetEvaluation>,
}

fn select_budget(raw: Option<&str>) -> Result<(FeelBudget, String)> {
    match raw.map(str::trim) {
        Some("60hz") | Some("sixty_hz") => Ok((FeelBudget::sixty_hz(), "sixty_hz".to_string())),
        None | Some("") | Some("120hz") | Some("strict") | Some("strict_120hz") => {
            Ok((FeelBudget::strict(), "strict_120hz".to_string()))
        }
        Some(other) => bail!("unsupported budget_mode '{other}' (expected '120hz' or '60hz')"),
    }
}

fn percentile_99(sorted_asc: &[f64]) -> Option<f64> {
    if sorted_asc.is_empty() {
        return None;
    }
    let idx = ((sorted_asc.len() as f64 * 0.99).ceil() as usize)
        .saturating_sub(1)
        .min(sorted_asc.len() - 1);
    Some(sorted_asc[idx])
}

/// Evaluate `xcloom_feel` probe reports, `ScrollJumpDetector` snapshots, and/or raw frame timings
/// into an objective [`CanvasNodeFeelSummary`].
pub fn evaluate_node_feel(
    node_id: &str,
    worktree_dir: &Path,
    req: &NodeFeelEvaluateRequest,
) -> Result<NodeFeelEvaluateResponse> {
    let (budget, budget_mode) = select_budget(req.budget_mode.as_deref())?;

    let total_scroll_inputs =
        req.scroll_samples.len() + req.scroll_frames.iter().map(Vec::len).sum::<usize>();
    if total_scroll_inputs > MAX_NODE_FEEL_SCROLL_SAMPLES {
        bail!(
            "scroll sample count {total_scroll_inputs} exceeds limit {MAX_NODE_FEEL_SCROLL_SAMPLES}"
        );
    }
    if req.frame_durations_ms.len() > MAX_NODE_FEEL_FRAME_SAMPLES {
        bail!(
            "frame duration sample count {} exceeds limit {MAX_NODE_FEEL_FRAME_SAMPLES}",
            req.frame_durations_ms.len()
        );
    }

    // 1. Optional FeelAuditReport (direct struct, inline JSONL, or confined worktree file).
    let report_opt: Option<FeelAuditReport> = if let Some(ref rep) = req.report {
        Some(rep.clone())
    } else if let Some(inline) = req.probe_jsonl.as_deref().filter(|s| !s.trim().is_empty()) {
        if inline.len() as u64 > MAX_NODE_FEEL_PROBE_JSONL_BYTES {
            bail!(
                "inline probe_jsonl ({} bytes) exceeds limit {MAX_NODE_FEEL_PROBE_JSONL_BYTES}",
                inline.len()
            );
        }
        Some(FeelAuditReport::from_probe_jsonl(inline)?)
    } else if let Some(rel) = req
        .probe_jsonl_rel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let resolved = crate::dag::resolve_confined_worktree_path(worktree_dir, rel, false)?;
        let bytes = crate::motion_video::read_regular_file_nofollow_bounded(
            &resolved,
            MAX_NODE_FEEL_PROBE_JSONL_BYTES,
        )?;
        let text = String::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("probe_jsonl_rel '{rel}' is not valid UTF-8: {e}"))?;
        Some(FeelAuditReport::from_probe_jsonl(&text)?)
    } else {
        None
    };

    let mut violations: Vec<BudgetViolation> = Vec::new();
    let mut measured_domains: usize = 0;

    let evaluation_opt = if let Some(ref rep) = report_opt {
        let eval = budget.evaluate(rep);
        measured_domains += eval.measured_domains;
        violations.extend(eval.violations.iter().cloned());
        Some(eval)
    } else {
        None
    };

    // 2. Run ScrollJumpDetector on supplied UIScrollView geometry snapshots.
    let mut detector = ScrollJumpDetector::new(req.scroll_detector_config.unwrap_or_default());
    let mut detected_scroll_jumps: Vec<DetectedScrollJump> = Vec::new();
    for frame_batch in &req.scroll_frames {
        detected_scroll_jumps.extend(detector.process_frame(frame_batch));
    }
    for snap in &req.scroll_samples {
        if let Some(jump) = detector.observe(snap) {
            detected_scroll_jumps.push(jump);
        }
    }
    let scroll_samples_processed = detector.samples_processed();
    if scroll_samples_processed > 0 {
        measured_domains += 1;
        for jump in &detected_scroll_jumps {
            violations.push(BudgetViolation {
                code: "SCROLL_ANCHOR_JUMP".to_string(),
                detail: format!(
                    "scroll view '{}' jumped {:.1}pt ({}) at {:.1}ms",
                    jump.scroll_view,
                    jump.delta_pt,
                    jump.reason.as_str(),
                    jump.frame_timestamp_ms
                ),
            });
        }
    }

    // Collect report scroll jumps + detector scroll jumps for unified count & peak jump magnitude.
    let mut all_scroll_jumps: Vec<ScrollAnchorJump> = Vec::new();
    if let Some(ref rep) = report_opt
        && let Some(jumps) = rep.scroll_jumps.value()
    {
        all_scroll_jumps.extend(jumps.iter().cloned());
    }
    for j in &detected_scroll_jumps {
        all_scroll_jumps.push(j.clone().into_report_event(Some(j.frame_timestamp_ms)));
    }
    let scroll_jumps_count = all_scroll_jumps.len();
    let max_scroll_jump_pt = all_scroll_jumps
        .iter()
        .map(|j| j.delta_pt.abs())
        .filter(|d| d.is_finite())
        .reduce(f64::max);

    // 3. Evaluate raw per-frame durations (if supplied) + probe hitch telemetry.
    let mut valid_frames: Vec<f64> = req
        .frame_durations_ms
        .iter()
        .copied()
        .filter(|d| d.is_finite() && *d >= 0.0)
        .collect();
    let frame_samples_processed = valid_frames.len();

    let mut computed_p99: Option<f64> = None;
    let mut computed_hitch_ratio: Option<f64> = None;
    let mut computed_max_hitch: Option<f64> = None;
    let mut hitch_count: usize = 0;

    if !valid_frames.is_empty() {
        measured_domains += 1;
        valid_frames.sort_by(|a, b| a.total_cmp(b));
        let p99_val = percentile_99(&valid_frames);
        computed_p99 = p99_val;

        let total_window_ms = req
            .window_ms
            .filter(|w| w.is_finite() && *w > 0.0)
            .unwrap_or_else(|| valid_frames.iter().sum::<f64>());
        let mut excess_hitch_ms = 0.0f64;
        for &dur in &valid_frames {
            if dur > budget.max_hitch_ms {
                hitch_count += 1;
                excess_hitch_ms += dur - budget.max_hitch_ms;
                computed_max_hitch = Some(computed_max_hitch.map_or(dur, |prev| prev.max(dur)));
            }
        }
        if total_window_ms > 0.0 {
            computed_hitch_ratio = Some((excess_hitch_ms / total_window_ms).clamp(0.0, 1.0));
        }
        if hitch_count > 0 {
            violations.push(BudgetViolation {
                code: "FRAME_HITCH_BUDGET".to_string(),
                detail: format!(
                    "{hitch_count} frame(s) exceeded {:.2}ms budget (p99 {:.2}ms, max {:.2}ms)",
                    budget.max_hitch_ms,
                    p99_val.unwrap_or(budget.max_hitch_ms),
                    computed_max_hitch.unwrap_or(budget.max_hitch_ms)
                ),
            });
        }
    }

    if let Some(ref rep) = report_opt
        && let MetricState::Measured { value: hrep } | MetricState::Partial { value: hrep, .. } =
            &rep.hitches
    {
        let probe_over_budget = hrep
            .hitches
            .iter()
            .filter(|h| h.duration_ms > budget.max_hitch_ms)
            .count();
        hitch_count += probe_over_budget;
        if hrep.max_hitch_ms.is_finite() && hrep.max_hitch_ms > 0.0 {
            computed_max_hitch = Some(
                computed_max_hitch.map_or(hrep.max_hitch_ms, |prev| prev.max(hrep.max_hitch_ms)),
            );
        }
        if computed_p99.is_none() && !hrep.hitches.is_empty() {
            let mut hdurs: Vec<f64> = hrep
                .hitches
                .iter()
                .map(|h| h.duration_ms)
                .filter(|d| d.is_finite() && *d >= 0.0)
                .collect();
            hdurs.sort_by(|a, b| a.total_cmp(b));
            computed_p99 = percentile_99(&hdurs);
        }
        if computed_hitch_ratio.is_none() {
            let excess_ms: f64 = hrep
                .hitches
                .iter()
                .map(|h| (h.duration_ms - budget.max_hitch_ms).max(0.0))
                .sum();
            let meta_window_ms =
                rep.probe_metadata
                    .value()
                    .and_then(|m| match (m.ts_ms, m.summary_ts_ms) {
                        (Some(start), Some(end)) if end > start => Some(end - start),
                        _ => None,
                    });
            let denom_ms = req
                .window_ms
                .filter(|w| w.is_finite() && *w > 0.0)
                .or(meta_window_ms);
            if excess_ms == 0.0 {
                let zero_ratio = 0.0f64;
                computed_hitch_ratio = Some(zero_ratio);
            } else if let Some(win) = denom_ms {
                computed_hitch_ratio = Some((excess_ms / win).clamp(0.0, 1.0));
            } else {
                let hitch_sum: f64 = hrep.hitches.iter().map(|h| h.duration_ms).sum();
                if hitch_sum > 0.0 {
                    computed_hitch_ratio = Some((excess_ms / hitch_sum).clamp(0.0, 1.0));
                }
            }
        }
    }

    if measured_domains == 0 {
        bail!(
            "no measurable feel evidence supplied (provide verified probe_jsonl/report, scroll_samples/scroll_frames, or frame_durations_ms)"
        );
    }

    let violation_texts: Vec<String> = violations
        .iter()
        .map(|v| format!("{}: {}", v.code, v.detail))
        .collect();
    let passed = measured_domains > 0
        && violation_texts.is_empty()
        && scroll_jumps_count == 0
        && hitch_count == 0;

    let summary = CanvasNodeFeelSummary {
        p99_frame_ms: computed_p99,
        hitch_time_ratio: computed_hitch_ratio,
        scroll_jumps_count,
        max_scroll_jump_pt,
        hitch_count,
        max_hitch_ms: computed_max_hitch,
        budget_mode: Some(budget_mode.clone()),
        violations: violation_texts,
        passed,
        evaluated_at: Utc::now().to_rfc3339(),
    };

    Ok(NodeFeelEvaluateResponse {
        ok: true,
        node_id: node_id.to_string(),
        budget_mode,
        measured_domains,
        scroll_samples_processed,
        frame_samples_processed,
        feel: summary,
        detected_scroll_jumps,
        report: report_opt,
        evaluation: evaluation_opt,
    })
}

/// Format an actionable gate failure explanation for `POST /promote` with `require_feel_pass: true`.
pub fn format_feel_gate_rejection(node_id: &str, feel: Option<&CanvasNodeFeelSummary>) -> String {
    match feel {
        None => format!(
            "FEEL_GATE_UNAVAILABLE: cannot promote node '{node_id}' with require_feel_pass=true before evaluating xcloom-feel via POST /api/canvas/nodes/{node_id}/feel"
        ),
        Some(summary) => {
            let mut parts = Vec::new();
            if summary.scroll_jumps_count > 0 {
                if let Some(max_pt) = summary.max_scroll_jump_pt {
                    parts.push(format!(
                        "scroll_jumps={} (max +{:.0}pt)",
                        summary.scroll_jumps_count, max_pt
                    ));
                } else {
                    parts.push(format!("scroll_jumps={}", summary.scroll_jumps_count));
                }
            }
            if summary.hitch_count > 0 {
                parts.push(format!("hitches={}", summary.hitch_count));
            }
            if let Some(p99) = summary.p99_frame_ms {
                parts.push(format!("p99={p99:.1}ms"));
            }
            if let Some(first) = summary.violations.first() {
                parts.push(first.clone());
            }
            let detail = if parts.is_empty() {
                "feel gate did not pass".to_string()
            } else {
                parts.join(", ")
            };
            format!("FEEL_GATE_FAILED: refusing to promote node '{node_id}' ({detail})")
        }
    }
}
