use super::comparators::{
    diff_binary_sizes, diff_feel_metrics, BinarySizeDeltaReport, BinarySizeSnapshot,
    FeelDeltaReport, FeelSnapshot, LayoutRegressionDiff,
};
use super::markdown::format_signed_bytes;
use super::pixel::StateVisualDiff;
use super::{default_true, DEFAULT_DIFF_UI_MAX_CHANGED_PCT};
use crate::diff_ui_baseline::canonical_state_key;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Overall gate verdict for a `diff-ui` comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffUiVerdict {
    Pass,
    Warn,
    Fail,
}

impl DiffUiVerdict {
    pub fn as_upper(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Optional numeric regression thresholds enforced by [`assemble_diff_ui_report`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffUiBudgets {
    /// Fail if any state's `changed_percent` exceeds this percentage (`0.0..=100.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_changed_percent: Option<f64>,
    /// Optional per-state `changed_percent` budget overrides keyed by state ID or label.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_state_max_changed_percent: BTreeMap<String, f64>,
    /// Warn if any state's `changed_percent` exceeds this percentage (`0.0..=100.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_changed_percent: Option<f64>,
    /// Fail if bundle size growth exceeds this many bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bundle_growth_bytes: Option<i64>,
    /// Fail if bundle size growth exceeds this percentage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bundle_growth_percent: Option<f64>,
    /// Promote newly introduced warning-level layout issues to `Fail` instead of `Warn`.
    #[serde(default)]
    pub fail_on_layout_warnings: bool,
    /// Fail the verdict when new critical layout regressions are introduced (default `true`).
    #[serde(default = "default_true")]
    pub fail_on_new_layout_issues: bool,
    /// Fail the verdict when runtime feel metrics regress (default `true`).
    #[serde(default = "default_true")]
    pub fail_on_feel_regression: bool,
    /// Explicitly opt out of the default pixel-change failure budget
    /// (`DEFAULT_DIFF_UI_MAX_CHANGED_PCT`) when no explicit threshold is configured.
    #[serde(default)]
    pub no_pixel_budget: bool,
    /// Optional origin tag describing where the active pixel budget came from (`"cli"`,
    /// `"baseline_config"`, `"default"`, `"warn_only"`, `"disabled"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_source: Option<String>,
}

impl Default for DiffUiBudgets {
    fn default() -> Self {
        Self {
            max_changed_percent: None,
            per_state_max_changed_percent: BTreeMap::new(),
            warn_changed_percent: None,
            max_bundle_growth_bytes: None,
            max_bundle_growth_percent: None,
            fail_on_layout_warnings: false,
            fail_on_new_layout_issues: true,
            fail_on_feel_regression: true,
            no_pixel_budget: false,
            budget_source: None,
        }
    }
}

impl DiffUiBudgets {
    fn max_changed_percent_for_state(&self, state_id: &str, label: &str) -> Option<f64> {
        if let Some(exact) = self
            .per_state_max_changed_percent
            .get(state_id)
            .or_else(|| self.per_state_max_changed_percent.get(label))
        {
            return Some(*exact);
        }
        let id_key = canonical_state_key(state_id);
        let label_key = canonical_state_key(label);
        for (k, v) in &self.per_state_max_changed_percent {
            let ck = canonical_state_key(k);
            if !ck.is_empty() && (ck == id_key || ck == label_key) {
                return Some(*v);
            }
        }
        self.max_changed_percent
    }
}

/// Per-state visual + optional layout input passed to [`assemble_diff_ui_report`].
#[derive(Debug, Clone)]
pub struct DiffUiStateInput {
    pub state_id: String,
    pub label: String,
    pub visual: StateVisualDiff,
    pub layout: Option<LayoutRegressionDiff>,
}

/// Per-state output entry persisted inside [`DiffUiReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffUiStateReport {
    pub state_id: String,
    pub label: String,
    pub visual: StateVisualDiff,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<LayoutRegressionDiff>,
}

/// Input bundle for [`assemble_diff_ui_report`].
#[derive(Debug, Clone)]
pub struct DiffUiAssembleInput {
    pub base_ref: String,
    pub head_ref: String,
    pub base_commit: Option<String>,
    pub head_commit: Option<String>,
    pub states: Vec<DiffUiStateInput>,
    pub missing_in_head: Vec<String>,
    pub added_in_head: Vec<String>,
    pub feel_base: Option<FeelSnapshot>,
    pub feel_head: Option<FeelSnapshot>,
    pub size_base: Option<BinarySizeSnapshot>,
    pub size_head: Option<BinarySizeSnapshot>,
    pub budgets: DiffUiBudgets,
}

/// Complete structured UI, layout, feel, and binary-size regression report for `xcloom diff-ui`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffUiReport {
    pub base_ref: String,
    pub head_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    pub verdict: DiffUiVerdict,
    pub fail_reasons: Vec<String>,
    pub warn_reasons: Vec<String>,
    pub states: Vec<DiffUiStateReport>,
    /// States present in base artifacts that were missing from head (blocking failure).
    #[serde(default)]
    pub missing_in_head: Vec<String>,
    /// States newly present in head artifacts that did not exist in base (informational).
    #[serde(default)]
    pub added_in_head: Vec<String>,
    /// Origin of the active pixel-change budget (`"cli"`, `"baseline_config"`, `"default"`, `"explicit"`, `"warn_only"`, or `"disabled"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_source: Option<String>,
    /// Default changed-pixel percentage budget applied when no explicit threshold was configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_changed_percent: Option<f64>,
    pub max_changed_percent: f64,
    pub total_new_layout_issues: usize,
    pub total_resolved_layout_issues: usize,
    pub total_new_critical_issues: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feel_delta: Option<FeelDeltaReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_size_delta: Option<BinarySizeDeltaReport>,
}

/// Assemble a full [`DiffUiReport`] and compute its overall verdict (`Pass`, `Warn`, or `Fail`).
pub fn assemble_diff_ui_report(input: DiffUiAssembleInput) -> Result<DiffUiReport> {
    if input.states.is_empty() {
        bail!("cannot assemble diff-ui report with zero compared visual states");
    }

    let feel_delta = diff_feel_metrics(input.feel_base.as_ref(), input.feel_head.as_ref());
    let binary_size_delta = diff_binary_sizes(input.size_base.as_ref(), input.size_head.as_ref());

    let mut fail_reasons = Vec::new();
    let mut warn_reasons = Vec::new();
    let mut max_changed_percent = 0.0f64;
    let mut total_new_layout_issues = 0usize;
    let mut total_resolved_layout_issues = 0usize;
    let mut total_new_critical_issues = 0usize;
    let mut used_default_pixel_budget = false;
    let mut used_explicit_pixel_budget = false;

    if let Some(pct) = input.budgets.max_changed_percent
        && (!pct.is_finite() || !(0.0..=100.0).contains(&pct))
    {
        bail!("max_changed_percent must be a finite percentage in 0.0..=100.0 (got {pct})");
    }
    if let Some(pct) = input.budgets.warn_changed_percent
        && (!pct.is_finite() || !(0.0..=100.0).contains(&pct))
    {
        bail!("warn_changed_percent must be a finite percentage in 0.0..=100.0 (got {pct})");
    }
    for (state_key, &pct) in &input.budgets.per_state_max_changed_percent {
        if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
            bail!(
                "per_state_max_changed_percent[{state_key}] must be a finite percentage in 0.0..=100.0 (got {pct})"
            );
        }
    }

    let mut missing_in_head = input.missing_in_head;
    missing_in_head.sort();
    missing_in_head.dedup();
    let mut added_in_head = input.added_in_head;
    added_in_head.sort();
    added_in_head.dedup();
    if !missing_in_head.is_empty() {
        fail_reasons.push(format!(
            "missing {} baseline state(s) in head: {}",
            missing_in_head.len(),
            missing_in_head.join(", ")
        ));
    }

    let mut state_reports = Vec::with_capacity(input.states.len());
    for st in input.states {
        if st.visual.changed_percent > max_changed_percent {
            max_changed_percent = st.visual.changed_percent;
        }
        if st.visual.size_mismatch {
            warn_reasons.push(format!(
                "{}: frame dimensions changed ({}x{} -> {}x{})",
                st.label,
                st.visual.base_width,
                st.visual.base_height,
                st.visual.head_width,
                st.visual.head_height
            ));
        }
        if !input.budgets.no_pixel_budget {
            if let Some(max_pct) = input
                .budgets
                .max_changed_percent_for_state(&st.state_id, &st.label)
            {
                used_explicit_pixel_budget = true;
                if st.visual.changed_percent > max_pct {
                    fail_reasons.push(format!(
                        "{}: changed pixels {:.2}% exceeds max budget {:.2}%",
                        st.label, st.visual.changed_percent, max_pct
                    ));
                } else if let Some(warn_pct) = input.budgets.warn_changed_percent
                    && st.visual.changed_percent > warn_pct
                {
                    warn_reasons.push(format!(
                        "{}: changed pixels {:.2}% exceeds warning threshold {:.2}%",
                        st.label, st.visual.changed_percent, warn_pct
                    ));
                }
            } else if let Some(warn_pct) = input.budgets.warn_changed_percent {
                if st.visual.changed_percent > warn_pct {
                    warn_reasons.push(format!(
                        "{}: changed pixels {:.2}% exceeds warning threshold {:.2}%",
                        st.label, st.visual.changed_percent, warn_pct
                    ));
                }
            } else {
                used_default_pixel_budget = true;
                if st.visual.changed_percent > DEFAULT_DIFF_UI_MAX_CHANGED_PCT {
                    fail_reasons.push(format!(
                        "{}: changed pixels {:.2}% exceeds default max budget {:.2}% (pass --max-changed-pct or configure .xcloom-ui-baseline.json to override)",
                        st.label, st.visual.changed_percent, DEFAULT_DIFF_UI_MAX_CHANGED_PCT
                    ));
                }
            }
        }

        if let Some(ref layout) = st.layout {
            total_new_layout_issues += layout.new_issues.len();
            total_resolved_layout_issues += layout.resolved_issues.len();
            total_new_critical_issues += layout.new_critical_count;

            if layout.new_critical_count > 0 {
                let msg = format!(
                    "{}: {} new critical layout regression(s)",
                    st.label, layout.new_critical_count
                );
                if input.budgets.fail_on_new_layout_issues {
                    fail_reasons.push(msg);
                } else {
                    warn_reasons.push(msg);
                }
            }
            if layout.new_warning_count > 0 {
                let msg = format!(
                    "{}: {} new layout warning(s)",
                    st.label, layout.new_warning_count
                );
                if input.budgets.fail_on_layout_warnings {
                    fail_reasons.push(msg);
                } else {
                    warn_reasons.push(msg);
                }
            }
        }

        state_reports.push(DiffUiStateReport {
            state_id: st.state_id,
            label: st.label,
            visual: st.visual,
            layout: st.layout,
        });
    }

    if let Some(ref feel) = feel_delta
        && feel.regressed
    {
        for reason in &feel.regression_reasons {
            let msg = format!("feel: {reason}");
            if input.budgets.fail_on_feel_regression {
                fail_reasons.push(msg);
            } else {
                warn_reasons.push(msg);
            }
        }
    }

    if let Some(ref size) = binary_size_delta {
        if let Some(max_bytes) = input.budgets.max_bundle_growth_bytes
            && size.bundle_delta_bytes > max_bytes
        {
            fail_reasons.push(format!(
                "binary size: bundle grew by {} bytes (budget {} bytes)",
                format_signed_bytes(size.bundle_delta_bytes),
                format_signed_bytes(max_bytes)
            ));
        }
        if let Some(max_pct) = input.budgets.max_bundle_growth_percent
            && size.bundle_delta_percent > max_pct
        {
            fail_reasons.push(format!(
                "binary size: bundle grew by {:+.2}% (budget {:+.2}%)",
                size.bundle_delta_percent, max_pct
            ));
        }
    }

    let verdict = if !fail_reasons.is_empty() {
        DiffUiVerdict::Fail
    } else if !warn_reasons.is_empty() {
        DiffUiVerdict::Warn
    } else {
        DiffUiVerdict::Pass
    };

    let budget_source = if input.budgets.no_pixel_budget {
        Some("disabled".to_string())
    } else if let Some(src) = input.budgets.budget_source {
        if used_default_pixel_budget && src == "baseline_config" {
            Some(if used_explicit_pixel_budget {
                "baseline_config+default".to_string()
            } else {
                "default".to_string()
            })
        } else {
            Some(src)
        }
    } else if used_default_pixel_budget && used_explicit_pixel_budget {
        Some("explicit+default".to_string())
    } else if used_default_pixel_budget {
        Some("default".to_string())
    } else if used_explicit_pixel_budget {
        Some("explicit".to_string())
    } else if input.budgets.warn_changed_percent.is_some() {
        Some("warn_only".to_string())
    } else {
        Some("default".to_string())
    };
    let default_max_changed_percent =
        used_default_pixel_budget.then_some(DEFAULT_DIFF_UI_MAX_CHANGED_PCT);

    Ok(DiffUiReport {
        base_ref: input.base_ref,
        head_ref: input.head_ref,
        base_commit: input.base_commit,
        head_commit: input.head_commit,
        verdict,
        fail_reasons,
        warn_reasons,
        states: state_reports,
        missing_in_head,
        added_in_head,
        budget_source,
        default_max_changed_percent,
        max_changed_percent,
        total_new_layout_issues,
        total_resolved_layout_issues,
        total_new_critical_issues,
        feel_delta,
        binary_size_delta,
    })
}
