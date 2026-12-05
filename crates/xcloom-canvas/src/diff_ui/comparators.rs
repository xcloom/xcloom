use super::pixel::IssueAnnotationRect;
use crate::feel_gate::CanvasNodeFeelSummary;
use crate::layout_audit::{LayoutAuditIssue, LayoutAuditReport, HITCH_BUDGET_MS};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use xcloom_feel::FeelAuditReport;
use xcloom_sim::MatrixLayoutFinding;
use xcloom_xray::XrayReport;

const TOP_GROWING_COMPONENTS_LIMIT: usize = 10;
const MAX_HITCH_REGRESSION_DELTA_MS: f64 = 2.0;
const MAX_P95_REGRESSION_DELTA_MS: f64 = 2.0;
const RECT_BUCKET_PT: f64 = 8.0;

/// Classification of layout audit issues between `base` and `head`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutRegressionDiff {
    pub base_has_evidence: bool,
    pub head_has_evidence: bool,
    pub base_score: u8,
    pub head_score: u8,
    pub score_delta: i16,
    pub new_issues: Vec<LayoutAuditIssue>,
    pub resolved_issues: Vec<LayoutAuditIssue>,
    pub unchanged_issues: Vec<LayoutAuditIssue>,
    pub new_critical_count: usize,
    pub new_warning_count: usize,
    pub new_info_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LayoutIssueKey {
    kind: String,
    element: String,
    approx_rect: Option<(i32, i32, i32, i32)>,
}

fn quantize_pt(v: f64) -> i32 {
    (v / RECT_BUCKET_PT).round() as i32
}

/// Best-effort extraction of an element rectangle `(x, y, w, h)` embedded in a `LayoutAuditIssue`
/// message (e.g. `Element @e4 (12,40 380x44pt) overflows ...`).
pub fn extract_issue_annotation_rect(issue: &LayoutAuditIssue) -> Option<IssueAnnotationRect> {
    let bytes = issue.message.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'(' {
            continue;
        }
        let rest = &issue.message[idx + 1..];
        let Some(end) = rest.find(')') else {
            continue;
        };
        let inside = rest[..end].trim();
        let parts: Vec<&str> = inside.split_whitespace().collect();
        if parts.len() == 2 {
            let Some((xs, ys)) = parts[0].split_once(',') else {
                continue;
            };
            let dims = parts[1].trim_end_matches("pt");
            let Some((ws, hs)) = dims.split_once('x') else {
                continue;
            };
            if let (Ok(x), Ok(y), Ok(w), Ok(h)) = (
                xs.parse::<f64>(),
                ys.parse::<f64>(),
                ws.parse::<f64>(),
                hs.parse::<f64>(),
            ) && w > 0.0
                && h > 0.0
            {
                return Some(IssueAnnotationRect {
                    x,
                    y,
                    w,
                    h,
                    code: Some(issue.code.clone()),
                    label: issue.element_id.clone(),
                });
            }
        }
    }
    None
}

/// Convert `xcloom_sim::MatrixLayoutFinding` entries into [`IssueAnnotationRect`] overlays for the
/// `Head` panel.
pub fn annotation_rects_from_matrix_findings(
    findings: &[MatrixLayoutFinding],
) -> Vec<IssueAnnotationRect> {
    findings
        .iter()
        .filter(|f| f.frame.w > 0.0 && f.frame.h > 0.0)
        .map(|f| IssueAnnotationRect {
            x: f.frame.x,
            y: f.frame.y,
            w: f.frame.w,
            h: f.frame.h,
            code: Some(f.code.clone()),
            label: Some(f.element_id.clone()),
        })
        .collect()
}

fn normalized_message_fingerprint(msg: &str) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in msg.chars() {
        if ch.is_ascii_alphabetic() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space && !out.is_empty() {
            out.push(' ');
            prev_space = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    out.trim().to_string()
}

fn layout_issue_key(issue: &LayoutAuditIssue) -> LayoutIssueKey {
    let kind = issue.code.trim().to_ascii_uppercase();
    let element = match (
        issue
            .element_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        issue
            .related_element_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => {
            let a_low = a.to_ascii_lowercase();
            let b_low = b.to_ascii_lowercase();
            if a_low <= b_low {
                format!("{a_low}<>{b_low}")
            } else {
                format!("{b_low}<>{a_low}")
            }
        }
        (Some(a), None) => a.to_ascii_lowercase(),
        (None, Some(b)) => b.to_ascii_lowercase(),
        (None, None) => normalized_message_fingerprint(&issue.message),
    };
    let approx_rect = extract_issue_annotation_rect(issue).map(|r| {
        (
            quantize_pt(r.x),
            quantize_pt(r.y),
            quantize_pt(r.w),
            quantize_pt(r.h),
        )
    });
    LayoutIssueKey {
        kind,
        element,
        approx_rect,
    }
}

/// Compare two [`LayoutAuditReport`]s and classify issues into `new_issues`, `resolved_issues`,
/// and `unchanged_issues` keyed by `(kind, element_id/text, approximate_rect)`.
pub fn diff_layout_audits(
    base: &LayoutAuditReport,
    head: &LayoutAuditReport,
) -> LayoutRegressionDiff {
    let mut base_buckets: BTreeMap<LayoutIssueKey, Vec<LayoutAuditIssue>> = BTreeMap::new();
    for issue in &base.issues {
        base_buckets
            .entry(layout_issue_key(issue))
            .or_default()
            .push(issue.clone());
    }

    let mut new_issues = Vec::new();
    let mut unchanged_issues = Vec::new();

    for issue in &head.issues {
        let key = layout_issue_key(issue);
        let matched = base_buckets.get_mut(&key).and_then(|v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        });
        if matched.is_some() {
            unchanged_issues.push(issue.clone());
        } else {
            new_issues.push(issue.clone());
        }
    }

    let mut resolved_issues = Vec::new();
    for remaining in base_buckets.into_values() {
        resolved_issues.extend(remaining);
    }

    let mut new_critical_count = 0usize;
    let mut new_warning_count = 0usize;
    let mut new_info_count = 0usize;
    for issue in &new_issues {
        match issue.severity.to_ascii_lowercase().as_str() {
            "error" | "critical" => new_critical_count += 1,
            "warning" | "warn" => new_warning_count += 1,
            _ => new_info_count += 1,
        }
    }

    LayoutRegressionDiff {
        base_has_evidence: base.has_evidence(),
        head_has_evidence: head.has_evidence(),
        base_score: base.score,
        head_score: head.score,
        score_delta: i16::from(head.score) - i16::from(base.score),
        new_issues,
        resolved_issues,
        unchanged_issues,
        new_critical_count,
        new_warning_count,
        new_info_count,
    }
}

/// Measured runtime feel snapshot for either `base` or `head`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FeelSnapshot {
    #[serde(default)]
    pub hitch_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hitch_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_frame_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_frame_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitch_time_ratio: Option<f64>,
    #[serde(default)]
    pub flicker_detected: bool,
    #[serde(default)]
    pub flicker_count: usize,
    #[serde(default)]
    pub scroll_jump_detected: bool,
    #[serde(default)]
    pub scroll_jump_count: usize,
}

impl FeelSnapshot {
    /// Convert a persisted [`CanvasNodeFeelSummary`] into a [`FeelSnapshot`].
    pub fn from_canvas_feel_summary(summary: &CanvasNodeFeelSummary) -> Self {
        Self {
            hitch_count: summary.hitch_count,
            max_hitch_ms: summary.max_hitch_ms,
            p95_frame_ms: None,
            p99_frame_ms: summary.p99_frame_ms,
            hitch_time_ratio: summary.hitch_time_ratio,
            flicker_detected: false,
            flicker_count: 0,
            scroll_jump_detected: summary.scroll_jumps_count > 0,
            scroll_jump_count: summary.scroll_jumps_count,
        }
    }

    /// Convert a measured `xcloom_feel::FeelAuditReport` into a [`FeelSnapshot`].
    pub fn from_feel_audit_report(report: &FeelAuditReport) -> Self {
        let (hitch_count, max_hitch_ms) = match report.hitches.value() {
            Some(h) => (
                h.hitches.len(),
                (h.max_hitch_ms > 0.0).then_some(h.max_hitch_ms),
            ),
            None => (0, None),
        };
        let scroll_jump_count = report.scroll_jumps.value().map_or(0, Vec::len);
        let flicker_count = report
            .visual_stability
            .value()
            .map_or(0, |v| v.flickers.len());
        Self {
            hitch_count,
            max_hitch_ms,
            p95_frame_ms: None,
            p99_frame_ms: None,
            hitch_time_ratio: None,
            flicker_detected: flicker_count > 0,
            flicker_count,
            scroll_jump_detected: scroll_jump_count > 0,
            scroll_jump_count,
        }
    }
}

/// Regression diff between two measured [`FeelSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeelDeltaReport {
    pub base: FeelSnapshot,
    pub head: FeelSnapshot,
    pub hitch_count_delta: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hitch_ms_delta: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_frame_ms_delta: Option<f64>,
    pub new_flicker_regression: bool,
    pub new_scroll_jump_regression: bool,
    pub regressed: bool,
    pub regression_reasons: Vec<String>,
}

/// Compare two optional [`FeelSnapshot`]s. Returns `None` if either side was not measured.
pub fn diff_feel_metrics(
    base: Option<&FeelSnapshot>,
    head: Option<&FeelSnapshot>,
) -> Option<FeelDeltaReport> {
    let (base, head) = (base?, head?);

    let hitch_count_delta = (head.hitch_count as i64) - (base.hitch_count as i64);
    let max_hitch_ms_delta = match (base.max_hitch_ms, head.max_hitch_ms) {
        (Some(b), Some(h)) if b.is_finite() && h.is_finite() => Some(h - b),
        _ => None,
    };
    let p95_frame_ms_delta = match (base.p95_frame_ms, head.p95_frame_ms) {
        (Some(b), Some(h)) if b.is_finite() && h.is_finite() => Some(h - b),
        _ => None,
    };

    let base_flickers = base.flicker_count.max(usize::from(base.flicker_detected));
    let head_flickers = head.flicker_count.max(usize::from(head.flicker_detected));
    let new_flicker_regression = head_flickers > base_flickers;

    let base_jumps = base
        .scroll_jump_count
        .max(usize::from(base.scroll_jump_detected));
    let head_jumps = head
        .scroll_jump_count
        .max(usize::from(head.scroll_jump_detected));
    let new_scroll_jump_regression = head_jumps > base_jumps;

    let mut regression_reasons = Vec::new();
    if hitch_count_delta > 0 {
        regression_reasons.push(format!(
            "hitch count increased from {} to {} (+{})",
            base.hitch_count, head.hitch_count, hitch_count_delta
        ));
    }
    if let (Some(b), Some(h)) = (base.max_hitch_ms, head.max_hitch_ms) {
        if h.is_finite()
            && b.is_finite()
            && h >= HITCH_BUDGET_MS
            && (h - b) >= MAX_HITCH_REGRESSION_DELTA_MS
        {
            regression_reasons.push(format!(
                "max hitch duration regressed from {b:.1} ms to {h:.1} ms (+{:.1} ms)",
                h - b
            ));
        }
    } else if let Some(h) = head.max_hitch_ms
        && h.is_finite()
        && h >= HITCH_BUDGET_MS
        && base.max_hitch_ms.is_none()
    {
        regression_reasons.push(format!("new frame hitch recorded at {h:.1} ms"));
    }
    if let (Some(b), Some(h)) = (base.p95_frame_ms, head.p95_frame_ms)
        && h.is_finite()
        && b.is_finite()
        && h >= HITCH_BUDGET_MS
        && (h - b) >= MAX_P95_REGRESSION_DELTA_MS
    {
        regression_reasons.push(format!(
            "p95 frame time regressed from {b:.1} ms to {h:.1} ms (+{:.1} ms)",
            h - b
        ));
    }
    if new_flicker_regression {
        regression_reasons.push(format!(
            "visual flicker regressed ({base_flickers} -> {head_flickers})"
        ));
    }
    if new_scroll_jump_regression {
        regression_reasons.push(format!(
            "scroll anchor jumps regressed ({base_jumps} -> {head_jumps})"
        ));
    }

    let regressed = !regression_reasons.is_empty();
    Some(FeelDeltaReport {
        base: base.clone(),
        head: head.clone(),
        hitch_count_delta,
        max_hitch_ms_delta,
        p95_frame_ms_delta,
        new_flicker_regression,
        new_scroll_jump_regression,
        regressed,
        regression_reasons,
    })
}

/// Binary and bundle size snapshot compatible with `xcloom xray --json` output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySizeSnapshot {
    pub total_bundle_bytes: u64,
    pub executable_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_bytes: Option<u64>,
    #[serde(default)]
    pub components: BTreeMap<String, u64>,
}

impl BinarySizeSnapshot {
    /// Build a [`BinarySizeSnapshot`] directly from an `xcloom_xray::XrayReport`.
    pub fn from_xray_report(report: &XrayReport) -> Self {
        let mut components = BTreeMap::new();
        for (cat, bytes) in &report.categories {
            *components.entry(cat.clone()).or_insert(0) += *bytes;
        }
        let binary_sum: u64 = report.binaries.iter().map(|b| b.total_file_bytes).sum();
        let executable_bytes = if binary_sum > 0 {
            binary_sum
        } else {
            components.get("Mach-O Binaries").copied().unwrap_or(0)
        };
        Self {
            total_bundle_bytes: report.uncompressed_bytes,
            executable_bytes,
            compressed_bytes: Some(report.compressed_bytes),
            components,
        }
    }

    /// Parse a [`BinarySizeSnapshot`] from raw `xcloom xray --json` output without requiring a
    /// direct Rust struct dependency on the caller side.
    pub fn from_xray_json(val: &Value) -> Result<Self> {
        let obj = val
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("xray JSON payload must be a JSON object"))?;

        let total_bundle_bytes = obj
            .get("uncompressed_bytes")
            .or_else(|| obj.get("total_bundle_bytes"))
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                anyhow::anyhow!("xray JSON missing 'uncompressed_bytes' / 'total_bundle_bytes'")
            })?;

        let compressed_bytes = obj.get("compressed_bytes").and_then(Value::as_u64);

        let mut components = BTreeMap::new();
        if let Some(cats) = obj.get("categories").and_then(Value::as_array) {
            for entry in cats {
                if let Some(pair) = entry.as_array()
                    && pair.len() == 2
                    && let (Some(name), Some(bytes)) = (pair[0].as_str(), pair[1].as_u64())
                {
                    *components.entry(name.to_string()).or_insert(0) += bytes;
                }
            }
        } else if let Some(comp_map) = obj.get("components").and_then(Value::as_object) {
            for (k, v) in comp_map {
                if let Some(bytes) = v.as_u64() {
                    components.insert(k.clone(), bytes);
                }
            }
        }

        let mut executable_bytes = obj
            .get("executable_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if executable_bytes == 0
            && let Some(bins) = obj.get("binaries").and_then(Value::as_array)
        {
            executable_bytes = bins
                .iter()
                .filter_map(|b| b.get("total_file_bytes").and_then(Value::as_u64))
                .sum();
        }
        if executable_bytes == 0
            && let Some(macho_cat) = components.get("Mach-O Binaries")
        {
            executable_bytes = *macho_cat;
        }

        Ok(Self {
            total_bundle_bytes,
            executable_bytes,
            compressed_bytes,
            components,
        })
    }
}

/// Growth entry for a single bundle component (category, framework, or file).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentSizeDelta {
    pub name: String,
    pub base_bytes: u64,
    pub head_bytes: u64,
    pub delta_bytes: i64,
    pub delta_percent: f64,
}

/// Bundle and executable size regression diff between `base` and `head`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinarySizeDeltaReport {
    pub base_bundle_bytes: u64,
    pub head_bundle_bytes: u64,
    pub bundle_delta_bytes: i64,
    pub bundle_delta_percent: f64,
    pub base_executable_bytes: u64,
    pub head_executable_bytes: u64,
    pub executable_delta_bytes: i64,
    pub executable_delta_percent: f64,
    pub top_growing_components: Vec<ComponentSizeDelta>,
}

fn delta_percent_u64(base: u64, head: u64) -> f64 {
    if base == 0 {
        if head == 0 {
            0.0
        } else {
            100.0
        }
    } else {
        ((head as f64 - base as f64) / base as f64) * 100.0
    }
}

/// Compare two optional [`BinarySizeSnapshot`]s. Returns `None` when either side is absent.
pub fn diff_binary_sizes(
    base: Option<&BinarySizeSnapshot>,
    head: Option<&BinarySizeSnapshot>,
) -> Option<BinarySizeDeltaReport> {
    let (base, head) = (base?, head?);

    let bundle_delta_bytes = (head.total_bundle_bytes as i128 - base.total_bundle_bytes as i128)
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    let executable_delta_bytes = (head.executable_bytes as i128 - base.executable_bytes as i128)
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

    let mut all_keys: Vec<String> = base
        .components
        .keys()
        .chain(head.components.keys())
        .cloned()
        .collect();
    all_keys.sort();
    all_keys.dedup();

    let mut growing: Vec<ComponentSizeDelta> = all_keys
        .into_iter()
        .filter_map(|name| {
            let b = base.components.get(&name).copied().unwrap_or(0);
            let h = head.components.get(&name).copied().unwrap_or(0);
            let delta =
                (h as i128 - b as i128).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
            (delta > 0).then(|| ComponentSizeDelta {
                name,
                base_bytes: b,
                head_bytes: h,
                delta_bytes: delta,
                delta_percent: delta_percent_u64(b, h),
            })
        })
        .collect();

    growing.sort_by(|a, b| {
        b.delta_bytes
            .cmp(&a.delta_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });
    growing.truncate(TOP_GROWING_COMPONENTS_LIMIT);

    Some(BinarySizeDeltaReport {
        base_bundle_bytes: base.total_bundle_bytes,
        head_bundle_bytes: head.total_bundle_bytes,
        bundle_delta_bytes,
        bundle_delta_percent: delta_percent_u64(base.total_bundle_bytes, head.total_bundle_bytes),
        base_executable_bytes: base.executable_bytes,
        head_executable_bytes: head.executable_bytes,
        executable_delta_bytes,
        executable_delta_percent: delta_percent_u64(base.executable_bytes, head.executable_bytes),
        top_growing_components: growing,
    })
}
