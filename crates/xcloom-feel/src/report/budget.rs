//! Feel budget thresholds and per-domain pass/fail evaluation.

use super::model::{FeelAuditReport, MetricState, ProbeMetadata};
use crate::probe_source::{DEFAULT_HITCH_BUDGET_120HZ_MS, DEFAULT_HITCH_BUDGET_60HZ_MS};
use serde::{Deserialize, Serialize};

/// Pass/fail thresholds for runtime feel, responsiveness, and visual stability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeelBudget {
    pub max_body_evals_per_action: u64,
    pub max_hitch_ms: f64,
    pub allow_scroll_jumps: bool,
    pub allow_visual_flicker: bool,
    pub require_idle_quiescence: bool,
    pub allow_dead_interactions: bool,
    pub max_keyboard_detach_gap_pt: f64,
}

/// Single budget failure with its machine-readable defect code and factual description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetViolation {
    pub code: String,
    pub detail: String,
}

/// Complete budget audit verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetEvaluation {
    pub passed: bool,
    pub measured_domains: usize,
    pub violations: Vec<BudgetViolation>,
    pub unavailable_metrics: Vec<String>,
}

impl BudgetEvaluation {
    pub fn has_violation_code(&self, code: &str) -> bool {
        self.violations.iter().any(|v| v.code == code)
    }
}

#[derive(Default)]
struct BudgetEvalAcc {
    violations: Vec<BudgetViolation>,
    unavailable_metrics: Vec<String>,
    measured_domains: usize,
}

impl BudgetEvalAcc {
    fn push_violation(&mut self, code: impl Into<String>, detail: impl Into<String>) {
        self.violations.push(BudgetViolation {
            code: code.into(),
            detail: detail.into(),
        });
    }

    fn record_unverified(&mut self, domain: &str, detail: String) {
        self.unavailable_metrics.push(format!("{domain}: {detail}"));
        self.push_violation("UNVERIFIED_PROBE_EVIDENCE", detail);
    }

    fn record_unavailable(&mut self, domain: &str, reason: &str) {
        self.unavailable_metrics.push(format!("{domain}: {reason}"));
    }
}

fn verify_probe_metadata(report: &FeelAuditReport) -> Result<&ProbeMetadata, String> {
    match &report.probe_metadata {
        MetricState::Measured { value } | MetricState::Partial { value, .. } => {
            if value.pid <= 0 {
                Err(format!(
                    "probe_metadata has invalid pid {} (expected > 0)",
                    value.pid
                ))
            } else if value.mach_arch.trim().is_empty() {
                Err("probe_metadata has empty mach_arch".to_string())
            } else if !value.hitch_budget_ms.is_finite() || value.hitch_budget_ms <= 0.0 {
                Err(format!(
                    "probe_metadata has invalid hitch_budget_ms {}",
                    value.hitch_budget_ms
                ))
            } else {
                Ok(value)
            }
        }
        MetricState::Unavailable { reason } => {
            Err(format!("probe_metadata is unavailable ({reason})"))
        }
    }
}

impl FeelBudget {
    /// Strict 120Hz budget enforcing zero scroll jumps, zero flicker, zero dead taps, and idle quiescence.
    pub fn strict() -> Self {
        Self {
            max_body_evals_per_action: 4,
            max_hitch_ms: DEFAULT_HITCH_BUDGET_120HZ_MS,
            allow_scroll_jumps: false,
            allow_visual_flicker: false,
            require_idle_quiescence: true,
            allow_dead_interactions: false,
            max_keyboard_detach_gap_pt: 1.0,
        }
    }

    /// Strict 60Hz budget (`16.67ms` frame time) with identical stability invariants.
    pub fn sixty_hz() -> Self {
        Self {
            max_hitch_ms: DEFAULT_HITCH_BUDGET_60HZ_MS,
            ..Self::strict()
        }
    }

    /// Evaluate a [`FeelAuditReport`] against this budget.
    pub fn evaluate(&self, report: &FeelAuditReport) -> BudgetEvaluation {
        let mut acc = BudgetEvalAcc::default();
        let verified_meta = verify_probe_metadata(report);

        self.eval_hitches(report, &verified_meta, &mut acc);
        self.eval_body_evaluations(report, &verified_meta, &mut acc);
        self.eval_scroll_jumps(report, &verified_meta, &mut acc);
        self.eval_dead_interactions(report, &verified_meta, &mut acc);
        self.eval_idle_quiescence(report, &verified_meta, &mut acc);
        self.eval_visual_stability(report, &mut acc);
        self.eval_keyboard_geometry(report, &mut acc);

        if acc.measured_domains == 0 {
            acc.push_violation(
                "TELEMETRY_UNAVAILABLE",
                "no feel telemetry domains were measured; refusing to pass an empty audit",
            );
        }

        BudgetEvaluation {
            passed: acc.violations.is_empty(),
            measured_domains: acc.measured_domains,
            violations: acc.violations,
            unavailable_metrics: acc.unavailable_metrics,
        }
    }

    fn eval_hitches(
        &self,
        report: &FeelAuditReport,
        verified_meta: &Result<&ProbeMetadata, String>,
        acc: &mut BudgetEvalAcc,
    ) {
        match &report.hitches {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match verified_meta {
                    Err(meta_reason) => acc.record_unverified(
                        "hitches",
                        format!(
                            "hitches reported as measured without verified probe_metadata: {meta_reason}"
                        ),
                    ),
                    Ok(meta) => {
                        if !meta.observer_active
                            || !meta.watcher_active
                            || meta.runloop_iterations == 0
                        {
                            acc.record_unverified(
                                "hitches",
                                format!(
                                    "hitches reported as measured without active main-thread RunLoop sampler evidence (observer_active={}, watcher_active={}, runloop_iterations={})",
                                    meta.observer_active,
                                    meta.watcher_active,
                                    meta.runloop_iterations
                                ),
                            );
                        } else if !value.budget_ms.is_finite()
                            || value.budget_ms <= 0.0
                            || meta.hitch_budget_ms.max(value.budget_ms) > self.max_hitch_ms + 1e-6
                        {
                            let collected_budget_ms = meta.hitch_budget_ms.max(value.budget_ms);
                            let reason = format!(
                                "probe collected hitches at {:.2}ms threshold, looser than evaluation budget {:.2}ms; stalls between {:.2}ms and {:.2}ms were not recorded",
                                collected_budget_ms,
                                self.max_hitch_ms,
                                self.max_hitch_ms,
                                collected_budget_ms
                            );
                            acc.record_unavailable("hitches", &reason);
                            acc.push_violation("HITCH_BUDGET_MISMATCH", reason);
                        } else {
                            acc.measured_domains += 1;
                        }
                    }
                }
                for h in &value.hitches {
                    if h.duration_ms > self.max_hitch_ms {
                        let top_frame = h
                            .frames
                            .first()
                            .and_then(|f| f.demangled_symbol.as_deref())
                            .unwrap_or("<unresolved>");
                        let loc_suffix = h
                            .frames
                            .first()
                            .and_then(|f| {
                                let file = f.file.as_deref()?;
                                let line = f.line?;
                                let base = file.rsplit('/').next().unwrap_or(file);
                                Some(format!(" at {base}:{line}"))
                            })
                            .unwrap_or_default();
                        acc.push_violation(
                            "MAIN_THREAD_HITCH",
                            format!(
                                "main-thread stall {:.2}ms exceeded budget {:.2}ms (top frame: {}{})",
                                h.duration_ms, self.max_hitch_ms, top_frame, loc_suffix
                            ),
                        );
                    }
                }
            }
            MetricState::Unavailable { reason } => acc.record_unavailable("hitches", reason),
        }
    }

    fn eval_body_evaluations(
        &self,
        report: &FeelAuditReport,
        verified_meta: &Result<&ProbeMetadata, String>,
        acc: &mut BudgetEvalAcc,
    ) {
        match &report.body_evaluations {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if let MetricState::Partial {
                    dropped, reason, ..
                } = &report.body_evaluations
                {
                    acc.unavailable_metrics.push(format!(
                        "body_evaluations (partial, dropped={dropped}): {reason}"
                    ));
                }
                match verified_meta {
                    Err(meta_reason) => acc.record_unverified(
                        "body_evaluations",
                        format!(
                            "body_evaluations reported as measured without verified probe_metadata: {meta_reason}"
                        ),
                    ),
                    Ok(meta) => {
                        if meta.body_counter_state != "measured"
                            && value.total_evals == 0
                            && value.per_view.is_empty()
                        {
                            acc.record_unverified(
                                "body_evaluations",
                                format!(
                                    "body_evaluations reported as measured while probe_metadata body_counter_state is '{}' with 0 recorded evals",
                                    meta.body_counter_state
                                ),
                            );
                        } else {
                            acc.measured_domains += 1;
                        }
                    }
                }
                for (view, &count) in &value.per_view {
                    if count > self.max_body_evals_per_action {
                        let loc_suffix = value
                            .per_view_locations
                            .get(view)
                            .and_then(|loc| {
                                let f = loc.file.as_deref()?;
                                let l = loc.line?;
                                let base = f.rsplit('/').next().unwrap_or(f);
                                Some(format!(" ({base}:{l})"))
                            })
                            .unwrap_or_default();
                        acc.push_violation(
                            "EXCESSIVE_BODY_EVALS",
                            format!(
                                "view '{view}'{loc_suffix} evaluated body {count} times (limit: {})",
                                self.max_body_evals_per_action
                            ),
                        );
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                acc.record_unavailable("body_evaluations", reason)
            }
        }
    }

    fn eval_scroll_jumps(
        &self,
        report: &FeelAuditReport,
        verified_meta: &Result<&ProbeMetadata, String>,
        acc: &mut BudgetEvalAcc,
    ) {
        match &report.scroll_jumps {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match verified_meta {
                    Err(meta_reason) => acc.record_unverified(
                        "scroll_jumps",
                        format!(
                            "scroll_jumps reported as measured without verified probe_metadata: {meta_reason}"
                        ),
                    ),
                    Ok(meta) if meta.scroll_hook_calls == 0 => acc.record_unverified(
                        "scroll_jumps",
                        "scroll_jumps reported as measured with scroll_hook_calls=0 in probe_metadata"
                            .to_string(),
                    ),
                    Ok(_) => acc.measured_domains += 1,
                }
                if !self.allow_scroll_jumps {
                    for jump in value {
                        acc.push_violation(
                            jump.code.clone(),
                            format!(
                                "scroll view '{}' jumped {:.2}pt ({:.2} -> {:.2}) outside tracking/animation",
                                jump.scroll_view,
                                jump.delta_pt,
                                jump.previous_offset_pt,
                                jump.current_offset_pt
                            ),
                        );
                    }
                }
            }
            MetricState::Unavailable { reason } => acc.record_unavailable("scroll_jumps", reason),
        }
    }

    fn eval_dead_interactions(
        &self,
        report: &FeelAuditReport,
        verified_meta: &Result<&ProbeMetadata, String>,
        acc: &mut BudgetEvalAcc,
    ) {
        match &report.dead_interactions {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match verified_meta {
                    Err(meta_reason) => acc.record_unverified(
                        "dead_interactions",
                        format!(
                            "dead_interactions reported as measured without verified probe_metadata: {meta_reason}"
                        ),
                    ),
                    Ok(meta) if meta.interaction_hook_calls == 0 => acc.record_unverified(
                        "dead_interactions",
                        "dead_interactions reported as measured with interaction_hook_calls=0 in probe_metadata"
                            .to_string(),
                    ),
                    Ok(_) => acc.measured_domains += 1,
                }
                if !self.allow_dead_interactions {
                    for dead in value {
                        let occ = dead
                            .occluding_view
                            .as_deref()
                            .map(|o| format!(" [occluding_view: {o}]"))
                            .unwrap_or_default();
                        acc.push_violation(
                            dead.code.clone(),
                            format!(
                                "interaction target '{}' had zero side effects over {:.1}ms{}",
                                dead.target, dead.window_ms, occ
                            ),
                        );
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                acc.record_unavailable("dead_interactions", reason)
            }
        }
    }

    fn eval_idle_quiescence(
        &self,
        report: &FeelAuditReport,
        verified_meta: &Result<&ProbeMetadata, String>,
        acc: &mut BudgetEvalAcc,
    ) {
        match &report.idle_quiescence {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                match verified_meta {
                    Err(meta_reason) => acc.record_unverified(
                        "idle_quiescence",
                        format!(
                            "idle_quiescence reported as measured without verified probe_metadata: {meta_reason}"
                        ),
                    ),
                    Ok(meta) if !meta.observer_active || meta.runloop_iterations == 0 => acc
                        .record_unverified(
                            "idle_quiescence",
                            format!(
                                "idle_quiescence reported as measured without active RunLoop observer evidence (observer_active={}, runloop_iterations={})",
                                meta.observer_active, meta.runloop_iterations
                            ),
                        ),
                    Ok(_) => acc.measured_domains += 1,
                }
                if self.require_idle_quiescence && !value.quiescent {
                    for spin in &value.spins {
                        acc.push_violation(
                            spin.code.clone(),
                            format!(
                                "main RunLoop fired {} callbacks in {:.1}ms after {:.1}ms settle",
                                spin.callbacks_in_window, spin.window_ms, spin.settle_ms
                            ),
                        );
                    }
                    if value.spins.is_empty() {
                        acc.push_violation(
                            "IDLE_CPU_SPIN",
                            "idle quiescence check reported non-quiescent RunLoop",
                        );
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                acc.record_unavailable("idle_quiescence", reason)
            }
        }
    }

    fn eval_visual_stability(&self, report: &FeelAuditReport, acc: &mut BudgetEvalAcc) {
        match &report.visual_stability {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if value.frame_count < 2 || value.width == 0 || value.height == 0 {
                    acc.record_unverified(
                        "visual_stability",
                        format!(
                            "visual_stability reported as measured with insufficient frame evidence (frame_count={}, dimensions={}x{})",
                            value.frame_count, value.width, value.height
                        ),
                    );
                } else {
                    acc.measured_domains += 1;
                }
                if !self.allow_visual_flicker {
                    for f in &value.flickers {
                        acc.push_violation(
                            f.code.clone(),
                            format!(
                                "transient flash on frames {}..={} reverting at frame {} ({:.1}% pixels, mean delta {:.2})",
                                f.spike_start_frame,
                                f.spike_end_frame,
                                f.revert_frame,
                                f.affected_pixel_ratio * 100.0,
                                f.mean_luma_delta
                            ),
                        );
                    }
                }
                match &value.jitter {
                    MetricState::Measured { value: jitters }
                    | MetricState::Partial { value: jitters, .. } => {
                        if !self.allow_visual_flicker {
                            for j in jitters {
                                acc.push_violation(
                                    j.code.clone(),
                                    format!(
                                        "element '{}' oscillated {} times across frames {}..={} (max {:.2}pt)",
                                        j.element_id,
                                        j.oscillation_count,
                                        j.start_frame,
                                        j.end_frame,
                                        j.max_displacement_pt
                                    ),
                                );
                            }
                        }
                    }
                    MetricState::Unavailable { reason } => {
                        acc.record_unavailable("sibling_jitter", reason);
                        if !self.allow_visual_flicker {
                            for j in &value.sibling_jitters {
                                acc.push_violation(
                                    j.code.clone(),
                                    format!(
                                        "element '{}' oscillated {} times across frames {}..={} (max {:.2}pt)",
                                        j.element_id,
                                        j.oscillation_count,
                                        j.start_frame,
                                        j.end_frame,
                                        j.max_displacement_pt
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                acc.record_unavailable("visual_stability", reason)
            }
        }
    }

    fn eval_keyboard_geometry(&self, report: &FeelAuditReport, acc: &mut BudgetEvalAcc) {
        match &report.keyboard_geometry {
            MetricState::Measured { value } | MetricState::Partial { value, .. } => {
                if value.visible_frame_count == 0 {
                    acc.record_unverified(
                        "keyboard_geometry",
                        "keyboard_geometry reported as measured with visible_frame_count=0"
                            .to_string(),
                    );
                } else {
                    acc.measured_domains += 1;
                }
                for v in &value.violations {
                    if v.gap_pt.abs() > self.max_keyboard_detach_gap_pt {
                        acc.push_violation(
                            v.code.clone(),
                            format!(
                                "frame {} input_bottom_y={:.2} vs keyboard_top_y={:.2} (gap {:.2}pt > {:.2}pt)",
                                v.frame_index,
                                v.input_bottom_y,
                                v.keyboard_top_y,
                                v.gap_pt,
                                self.max_keyboard_detach_gap_pt
                            ),
                        );
                    }
                }
            }
            MetricState::Unavailable { reason } => {
                acc.record_unavailable("keyboard_geometry", reason)
            }
        }
    }
}
