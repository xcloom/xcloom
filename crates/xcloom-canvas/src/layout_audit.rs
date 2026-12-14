use crate::dag::FrameNode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const HIG_TAP_TARGET_TOO_SMALL: &str = "HIG_TAP_TARGET_TOO_SMALL";
pub const TEXT_TRUNCATION: &str = "TEXT_TRUNCATION";
pub const SIBLING_OVERLAP: &str = "SIBLING_OVERLAP";
pub const VIEWPORT_OVERFLOW: &str = "VIEWPORT_OVERFLOW";
pub const FRAME_HITCH: &str = "FRAME_HITCH";
pub const DUO_HINGE_CREASE_OCCLUSION: &str = "DUO_HINGE_CREASE_OCCLUSION";
pub const DUO_LETTERBOX_FIXED_WIDTH: &str = "DUO_LETTERBOX_FIXED_WIDTH";

pub const MIN_HIG_TAP_TARGET_PT: f64 = 44.0;
pub const HITCH_BUDGET_MS: f64 = 16.7;

/// Width of the `iPhone Duo` inner-display fold crease band checked by
/// `DUO_HINGE_CREASE_OCCLUSION`.
///
/// This is a **configured assumption**, not a measured hardware value: Apple has not published
/// a crease width, so XCLoom's `iPhone Duo` device preset assumes a 24pt band centered on the
/// fold (`x = 463.5..487.5pt` on the 951pt-wide unfolded display). A view tree may override it
/// per audit with a top-level `"crease_width_pt"` number.
pub const DUO_CREASE_WIDTH_PT: f64 = 24.0;

/// Single Apple HIG, layout geometry, or frame-pacing violation detected on a `FrameNode`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutAuditIssue {
    /// `"HIG_TAP_TARGET_TOO_SMALL"`, `"TEXT_TRUNCATION"`, `"SIBLING_OVERLAP"`,
    /// `"VIEWPORT_OVERFLOW"`, or `"FRAME_HITCH"`.
    pub code: String,
    /// `"info"` (heuristic hint, not scored), `"warning"`, or `"error"`.
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_element_id: Option<String>,
    pub message: String,
    pub suggestion: String,
}

/// Complete Apple HIG & Geometry self-critique report for a `FrameNode`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutAuditReport {
    pub node_id: String,
    pub viewport_width_pt: f64,
    pub viewport_height_pt: f64,
    /// `true` only when real view-tree evidence was audited and no warning/error was found.
    pub passed: bool,
    /// 0..=100 composite quality score (`0` when there is no evidence).
    pub score: u8,
    pub issues: Vec<LayoutAuditIssue>,
    /// Where the audited tree came from: `"live_tree"` (fetched from a running host),
    /// `"snapshot"` (stored `tree.json` captured earlier), `"provided"` (caller-supplied), or
    /// `"none"` (nothing to audit — the report carries no findings).
    #[serde(default = "default_evidence")]
    pub evidence: String,
    /// Detected hierarchy kind: `"macos_nsview_hierarchy"`, `"uikit_view_hierarchy"`, or `"unknown"`.
    #[serde(default)]
    pub source: String,
    /// Known limitations of this audit's evidence (shown to users and agents).
    #[serde(default)]
    pub limitations: Vec<String>,
}

fn default_evidence() -> String {
    "provided".to_string()
}

impl LayoutAuditReport {
    /// Explicit "no evidence" result: no tree was available, so nothing was checked.
    pub fn no_evidence(node_id: &str, viewport_w: f64, viewport_h: f64, reason: &str) -> Self {
        Self {
            node_id: node_id.to_string(),
            viewport_width_pt: viewport_w,
            viewport_height_pt: viewport_h,
            passed: false,
            score: 0,
            issues: Vec::new(),
            evidence: "none".to_string(),
            source: "unknown".to_string(),
            limitations: vec![format!("No layout evidence: {reason}")],
        }
    }

    /// `true` when the report audited real evidence (not a "no evidence" placeholder).
    pub fn has_evidence(&self) -> bool {
        self.evidence != "none"
    }

    /// Format unresolved HIG & geometry violations into a concise critique block appended to
    /// `CanvasWorkspace::spawn_prompt_variants` agent prompts.
    pub fn to_critique_prompt_block(&self) -> String {
        if self.issues.is_empty() {
            return String::new();
        }
        let mut out = String::from("\n[Apple HIG & Layout Critique:");
        for issue in &self.issues {
            let target = issue.element_id.as_deref().unwrap_or("node");
            out.push_str(&format!(
                "\n- {} [{}] ({}): {} — Fix: {}",
                issue.code, issue.severity, target, issue.message, issue.suggestion
            ));
        }
        for lim in &self.limitations {
            out.push_str(&format!("\n- Note: {lim}"));
        }
        out.push(']');
        out
    }
}

/// Hierarchy kind detected from an explicit `"source"`/`"platform"` key or from element roles.
fn detect_tree_source(tree_json: &Value, elements: &[ParsedElement]) -> &'static str {
    let explicit = tree_json
        .get("source")
        .or_else(|| tree_json.get("platform"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    if let Some(s) = explicit {
        if s.contains("macos") || s.contains("appkit") || s.contains("nsview") {
            return "macos_nsview_hierarchy";
        }
        if s.contains("ios") || s.contains("uikit") {
            return "uikit_view_hierarchy";
        }
    }
    let ns = elements
        .iter()
        .filter(|e| e.role.starts_with("NS") || e.swift_type.starts_with("AppKit."))
        .count();
    let ui = elements
        .iter()
        .filter(|e| e.role.starts_with("UI") || e.swift_type.starts_with("UIKit."))
        .count();
    if ns > 0 && ns >= ui {
        "macos_nsview_hierarchy"
    } else if ui > 0 {
        "uikit_view_hierarchy"
    } else {
        "unknown"
    }
}

/// System standard controls whose touch region is provided by the system and may exceed the
/// visual frame (e.g. `UISwitch` draws 51×31pt). HIG's 44×44pt minimum concerns the hit
/// region, so their visual frame alone is not evidence of a violation.
fn is_system_standard_control(role: &str, swift_type: &str) -> bool {
    [role, swift_type].iter().any(|r| {
        let lower = r.to_ascii_lowercase();
        lower.contains("switch")
            || lower.contains("toggle")
            || lower.contains("slider")
            || lower.contains("stepper")
            || lower.contains("segmented")
            || lower.contains("pagecontrol")
    })
}

#[derive(Debug, Clone)]
struct ParsedElement {
    id: String,
    role: String,
    swift_type: String,
    label: String,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    /// Explicit hit region `(x, y, w, h)` when the hierarchy reports one (`hit_frame`).
    hit: Option<(f64, f64, f64, f64)>,
    explicit_truncated: bool,
    explicit_parent_idx: Option<usize>,
}

fn parse_rect(obj: &serde_json::Map<String, Value>) -> (f64, f64, f64, f64) {
    let x = obj.get("x").and_then(Value::as_f64).unwrap_or(0.0);
    let y = obj.get("y").and_then(Value::as_f64).unwrap_or(0.0);
    let w = obj
        .get("w")
        .or_else(|| obj.get("width"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let h = obj
        .get("h")
        .or_else(|| obj.get("height"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    (x, y, w, h)
}

/// Audit a `FrameNode` and its view-hierarchy `tree_json` against Apple Human Interface Guidelines
/// (`44x44pt` minimum hit regions), text truncation, overlapping sibling controls, viewport
/// overflow, `iPhone Duo` crease/letterbox layout, and `16.7ms` / `oslog_faults` runtime telemetry.
///
/// Findings backed only by heuristics are reported with severity `"info"` and are not scored.
/// When the tree is a macOS `NSView` hierarchy (the macOS preview host), control metrics are
/// AppKit's, not UIKit's: the report lists that limitation and downgrades touch-target findings.
fn rect_is_sane(x: f64, y: f64, w: f64, h: f64) -> bool {
    const MAX_COORD: f64 = 100_000.0;
    x.is_finite()
        && y.is_finite()
        && w.is_finite()
        && h.is_finite()
        && x.abs() <= MAX_COORD
        && y.abs() <= MAX_COORD
        && (0.0..=MAX_COORD).contains(&w)
        && (0.0..=MAX_COORD).contains(&h)
}

fn is_private_uikit_chrome(role: &str, swift_type: &str) -> bool {
    let check = |s: &str| {
        s.starts_with("_UIBarBackground")
            || s.starts_with("_UISplitViewController")
            || s.starts_with("_UINavigationBar")
            || s.starts_with("_UITabBar")
            || s.starts_with("_UIVisualEffect")
            || s.starts_with("_UIBackdropView")
            || s.starts_with("_UIPortalView")
            || s.starts_with("_UIStatusBar")
            || s.starts_with("_UIGrabber")
            || s.starts_with("_UIScrollViewScrollIndicator")
            || s.contains("ScrollEdgeEffectView")
    };
    check(role) || check(swift_type)
}

fn audit_element_hig_and_bounds(
    node: &FrameNode,
    elements: &[ParsedElement],
    vw: f64,
    vh: f64,
    is_macos_tree: bool,
    issues: &mut Vec<LayoutAuditIssue>,
) {
    for el in elements {
        if !rect_is_sane(el.x, el.y, el.w, el.h) || el.w <= 0.0 || el.h <= 0.0 {
            continue;
        }

        if is_interactive_control(&el.role, &el.swift_type) {
            let (hit_w, hit_h, from_hit_region) = match el.hit {
                Some((_, _, w, h)) => (w, h, true),
                None => (el.w, el.h, false),
            };
            let too_small =
                hit_w + 0.01 < MIN_HIG_TAP_TARGET_PT || hit_h + 0.01 < MIN_HIG_TAP_TARGET_PT;
            // System standard controls (UISwitch 51x31, sliders, steppers, segmented controls)
            // get their touch region from the system; their visual frame is not a violation.
            let system_control =
                !from_hit_region && is_system_standard_control(&el.role, &el.swift_type);
            if too_small && !system_control {
                let severity = if is_macos_tree { "info" } else { "warning" };
                issues.push(LayoutAuditIssue {
                    code: HIG_TAP_TARGET_TOO_SMALL.to_string(),
                    severity: severity.to_string(),
                    element_id: Some(el.id.clone()),
                    related_element_id: None,
                    message: format!(
                        "{} '{}' {} measures {:.0}x{:.0}pt (below Apple HIG 44x44pt minimum hit region)",
                        el.role,
                        el.label,
                        if from_hit_region { "hit region" } else { "frame" },
                        hit_w,
                        hit_h
                    ),
                    suggestion:
                        "Expand the hit region to >= 44x44pt via .frame(minWidth: 44, minHeight: 44) + .contentShape(Rectangle())"
                            .to_string(),
                });
            }
        }

        if let Some(sev) = text_truncation_severity(el, node) {
            issues.push(LayoutAuditIssue {
                code: TEXT_TRUNCATION.to_string(),
                severity: sev.to_string(),
                element_id: Some(el.id.clone()),
                related_element_id: None,
                message: if sev == "info" {
                    format!(
                        "Text in {} '{}' may be truncated ({:.0}x{:.0}pt): heuristic hint only (an ellipsis can be intentional); verify on device",
                        el.id, el.label, el.w, el.h
                    )
                } else {
                    format!(
                        "Text in {} '{}' is reported truncated by the view hierarchy inside {:.0}x{:.0}pt bounds",
                        el.id, el.label, el.w, el.h
                    )
                },
                suggestion:
                    "Allow multiline wrapping (.fixedSize(horizontal: false, vertical: true)) or .minimumScaleFactor(0.85)"
                        .to_string(),
            });
        }

        if vw > 0.0
            && vh > 0.0
            && !is_private_uikit_chrome(&el.role, &el.swift_type)
            && (el.x < -0.5 || el.y < -0.5 || (el.x + el.w) > vw + 0.5 || (el.y + el.h) > vh + 0.5)
        {
            issues.push(LayoutAuditIssue {
                code: VIEWPORT_OVERFLOW.to_string(),
                severity: "error".to_string(),
                element_id: Some(el.id.clone()),
                related_element_id: None,
                message: format!(
                    "Element {} ({:.0},{:.0} {:.0}x{:.0}pt) overflows {:.0}x{:.0}pt device viewport",
                    el.id, el.x, el.y, el.w, el.h, vw, vh
                ),
                suggestion:
                    "Constrain width inside safe horizontal padding or wrap overflowing content in ScrollView / ViewThatFits"
                        .to_string(),
            });
        }
    }
}

fn audit_sibling_overlaps(
    elements: &[ParsedElement],
    parent_indices: &[Option<usize>],
    issues: &mut Vec<LayoutAuditIssue>,
) {
    for i in 0..elements.len() {
        let a = &elements[i];
        if a.w <= 0.0 || a.h <= 0.0 || !is_interactive_control(&a.role, &a.swift_type) {
            continue;
        }
        for j in (i + 1)..elements.len() {
            if parent_indices[i] != parent_indices[j] {
                continue;
            }
            let b = &elements[j];
            if b.w <= 0.0 || b.h <= 0.0 || !is_interactive_control(&b.role, &b.swift_type) {
                continue;
            }
            if rect_contains(a, b, 1.0) || rect_contains(b, a, 1.0) || same_control_frames(a, b) {
                continue;
            }
            let ix_left = a.x.max(b.x);
            let ix_top = a.y.max(b.y);
            let ix_right = (a.x + a.w).min(b.x + b.w);
            let ix_bottom = (a.y + a.h).min(b.y + b.h);
            let ix_w = ix_right - ix_left;
            let ix_h = ix_bottom - ix_top;
            if ix_w > 1.0 && ix_h > 1.0 && (ix_w * ix_h) > 4.0 {
                issues.push(LayoutAuditIssue {
                    code: SIBLING_OVERLAP.to_string(),
                    severity: "error".to_string(),
                    element_id: Some(a.id.clone()),
                    related_element_id: Some(b.id.clone()),
                    message: format!(
                        "Sibling controls {} and {} overlap by {:.0}x{:.0}pt (ambiguous hit testing)",
                        a.id, b.id, ix_w, ix_h
                    ),
                    suggestion:
                        "Place sibling controls inside a VStack/HStack with explicit spacing instead of overlapping offsets"
                            .to_string(),
                });
            }
        }
    }
}

fn audit_frame_hitches(node: &FrameNode, tree_json: &Value, issues: &mut Vec<LayoutAuditIssue>) {
    let tree_hitch_ms = tree_json.get("hitch_ms").and_then(Value::as_f64);
    let max_hitch_ms = match (node.telemetry.hitch_ms, tree_hitch_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let faults = node.telemetry.oslog_faults;
    if max_hitch_ms.is_some_and(|h| h >= HITCH_BUDGET_MS) || faults > 0 {
        let hitch_desc = match (max_hitch_ms, faults > 0) {
            (Some(h), true) if h >= HITCH_BUDGET_MS => {
                format!(
                    "main-thread hitch {h:.1}ms (>= 16.7ms 60fps budget) and {faults} os_log fault(s)"
                )
            }
            (Some(h), _) if h >= HITCH_BUDGET_MS => {
                format!("main-thread frame hitch {h:.1}ms exceeds 16.7ms 60fps frame budget")
            }
            _ => format!("{faults} runtime os_log fault(s) recorded on node"),
        };
        issues.push(LayoutAuditIssue {
            code: FRAME_HITCH.to_string(),
            severity: "error".to_string(),
            element_id: None,
            related_element_id: None,
            message: hitch_desc,
            suggestion:
                "Move synchronous decoding/layout churn off main thread and prefer LazyVStack / equatable subviews"
                    .to_string(),
        });
    }
}

fn audit_iphone_duo_layout(
    node: &FrameNode,
    tree_json: &Value,
    elements: &[ParsedElement],
    vw: f64,
    vh: f64,
    issues: &mut Vec<LayoutAuditIssue>,
) {
    let Some(duo_posture) = duo_unfolded_posture(node, vw, vh) else {
        return;
    };
    let crease_width = tree_json
        .get("crease_width_pt")
        .and_then(Value::as_f64)
        .filter(|w| *w > 0.0)
        .unwrap_or(DUO_CREASE_WIDTH_PT);
    let is_horizontal_crease = matches!(duo_posture, "unfolded_portrait" | "tent");
    let axis_len = if is_horizontal_crease { vh } else { vw };
    let crease_center = axis_len * 0.5;
    let crease_min = crease_center - crease_width * 0.5;
    let crease_max = crease_center + crease_width * 0.5;

    for el in elements {
        if el.w <= 0.0 || el.h <= 0.0 || !is_interactive_control(&el.role, &el.swift_type) {
            continue;
        }
        let (el_start, el_span) = if is_horizontal_crease {
            (el.y, el.h)
        } else {
            (el.x, el.w)
        };
        let el_end = el_start + el_span;
        // Any intersection with the crease band counts: straddling it, sitting inside it,
        // or starting inside it and extending outwards on either side.
        let touches_crease = el_start < crease_max && el_end > crease_min;
        if el_span < axis_len * 0.75 && touches_crease {
            let axis_desc = match duo_posture {
                "tent" => {
                    format!("horizontal tent fold band y={crease_min:.1}..{crease_max:.1}pt")
                }
                "unfolded_portrait" => {
                    format!("horizontal inner fold band y={crease_min:.1}..{crease_max:.1}pt")
                }
                _ => format!("vertical inner fold band x={crease_min:.1}..{crease_max:.1}pt"),
            };
            issues.push(LayoutAuditIssue {
                code: DUO_HINGE_CREASE_OCCLUSION.to_string(),
                severity: "warning".to_string(),
                element_id: Some(el.id.clone()),
                related_element_id: None,
                message: format!(
                    "{} '{}' ({:.0}x{:.0}pt) intersects the {:.0}pt iPhone Duo {} (crease width is a configured assumption)",
                    el.role, el.label, el.w, el.h, crease_width, axis_desc
                ),
                suggestion:
                    "Keep interactive controls clear of the fold crease using iOS 27.1 GeometryProxy.reservedRegions(kind: .division), ArrangementView, or open-source openHacking/DuoKit / iPhone-Duo-by-Examples directly"
                        .to_string(),
            });
        }
    }

    if vw >= 620.0 {
        let valid_elems: Vec<&ParsedElement> = elements
            .iter()
            .filter(|e| e.w > 0.0 && e.h > 0.0 && !is_overlay_backdrop_role(&e.role, &e.swift_type))
            .collect();
        if !valid_elems.is_empty() {
            let has_narrower = valid_elems.iter().any(|e| e.w < vw * 0.85);
            let content_elems: Vec<&&ParsedElement> = if has_narrower {
                valid_elems.iter().filter(|e| e.w < vw * 0.90).collect()
            } else {
                valid_elems.iter().collect()
            };
            if !content_elems.is_empty() {
                let min_left = content_elems
                    .iter()
                    .map(|e| e.x)
                    .fold(f64::INFINITY, f64::min);
                let max_right = content_elems
                    .iter()
                    .map(|e| e.x + e.w)
                    .fold(f64::NEG_INFINITY, f64::max);
                let content_span = (max_right - min_left).max(0.0);
                if content_span > 0.0 && content_span <= 440.0 && content_span < vw * 0.55 {
                    issues.push(LayoutAuditIssue {
                        code: DUO_LETTERBOX_FIXED_WIDTH.to_string(),
                        severity: "warning".to_string(),
                        element_id: content_elems.first().map(|e| e.id.clone()),
                        related_element_id: None,
                        message: format!(
                            "Content horizontal span is {:.0}pt on {:.0}pt iPhone Duo inner display (<= 440pt fixed compact phone width / letterboxed layout)",
                            content_span, vw
                        ),
                        suggestion:
                            "Adopt adaptive multi-column containers via .tabViewStyle(.sidebarAdaptable), NavigationSplitView, horizontalSizeClass, or open-source openHacking/DuoKit directly instead of hardcoded 375/393pt widths or UIScreen.main.bounds"
                                .to_string(),
                    });
                }
            }
        }
    }
}

pub fn audit_node_layout(node: &FrameNode, tree_json: &Value) -> LayoutAuditReport {
    let (vw, vh) = extract_viewport_dims(node, tree_json);
    let mut elements = Vec::new();
    let mut has_nested_children = false;
    collect_elements(tree_json, None, &mut elements, &mut has_nested_children);

    let source = detect_tree_source(tree_json, &elements);
    let is_macos_tree = source == "macos_nsview_hierarchy";
    let mut limitations = Vec::new();
    if is_macos_tree {
        limitations.push(
            "View tree comes from a macOS NSHostingView preview host (NSView hierarchy), not an iOS device or Simulator: AppKit control sizes, safe areas, and Dynamic Type differ from UIKit, so touch-target findings are informational approximations of the iOS layout".to_string(),
        );
    }

    // When `tree_json` comes from a flat `elements: [...]` dump (e.g. `XCLoomHotAgent` `walk`),
    // infer tightest enclosing parent containers so parent-child containment is never misreported
    // as `SIBLING_OVERLAP`.
    let parent_indices = if has_nested_children {
        elements.iter().map(|e| e.explicit_parent_idx).collect()
    } else {
        infer_enclosing_parents(&elements)
    };

    let mut issues = Vec::new();
    audit_element_hig_and_bounds(node, &elements, vw, vh, is_macos_tree, &mut issues);
    audit_sibling_overlaps(&elements, &parent_indices, &mut issues);
    audit_frame_hitches(node, tree_json, &mut issues);
    audit_iphone_duo_layout(node, tree_json, &elements, vw, vh, &mut issues);

    let penalty: usize = issues
        .iter()
        .map(|iss| match iss.severity.as_str() {
            "error" => 20,
            "warning" => 12,
            _ => 0,
        })
        .sum();
    let score = 100usize.saturating_sub(penalty) as u8;
    let passed = !issues
        .iter()
        .any(|i| i.severity == "error" || i.severity == "warning");

    LayoutAuditReport {
        node_id: node.id.clone(),
        viewport_width_pt: vw,
        viewport_height_pt: vh,
        passed,
        score,
        issues,
        evidence: default_evidence(),
        source: source.to_string(),
        limitations,
    }
}

/// Frames that are (almost) identical belong to the same control's nested views
/// (e.g. a button and its label/cell view), not to two sibling controls.
fn same_control_frames(a: &ParsedElement, b: &ParsedElement) -> bool {
    let ix_w = ((a.x + a.w).min(b.x + b.w) - a.x.max(b.x)).max(0.0);
    let ix_h = ((a.y + a.h).min(b.y + b.h) - a.y.max(b.y)).max(0.0);
    let inter = ix_w * ix_h;
    let union = a.w * a.h + b.w * b.h - inter;
    union > 0.0 && inter / union >= 0.9
}

fn extract_viewport_dims(node: &FrameNode, tree_json: &Value) -> (f64, f64) {
    if let Some(vp) = tree_json.get("viewport").and_then(Value::as_object) {
        let w = vp
            .get("width")
            .or_else(|| vp.get("w"))
            .and_then(Value::as_f64)
            .filter(|&v| v > 0.0);
        let h = vp
            .get("height")
            .or_else(|| vp.get("h"))
            .and_then(Value::as_f64)
            .filter(|&v| v > 0.0);
        if let (Some(vw), Some(vh)) = (w, h) {
            return (vw, vh);
        }
    }
    (
        f64::from(node.env.width_pt.max(1)),
        f64::from(node.env.height_pt.max(1)),
    )
}

fn collect_elements(
    val: &Value,
    parent_idx: Option<usize>,
    out: &mut Vec<ParsedElement>,
    saw_nested: &mut bool,
) {
    if out.len() >= 4_096 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_elements(item, parent_idx, out, saw_nested);
            }
        }
        Value::Object(map) => {
            if let Some(elems) = map.get("elements").and_then(Value::as_array) {
                for item in elems {
                    collect_elements(item, parent_idx, out, saw_nested);
                }
                return;
            }

            let mut my_idx = parent_idx;
            if let Some(frame_obj) = map
                .get("frame")
                .or_else(|| map.get("rect"))
                .and_then(Value::as_object)
            {
                let (x, y, w, h) = parse_rect(frame_obj);
                let hit = map
                    .get("hit_frame")
                    .or_else(|| map.get("hit_rect"))
                    .and_then(Value::as_object)
                    .map(parse_rect)
                    .filter(|r| r.2 > 0.0 && r.3 > 0.0);
                let id = map
                    .get("id")
                    .or_else(|| map.get("ref"))
                    .or_else(|| map.get("ref_id"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("@e{}", out.len() + 1));
                let role = map
                    .get("role")
                    .or_else(|| map.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("View")
                    .to_string();
                let swift_type = map
                    .get("swift_type")
                    .and_then(Value::as_str)
                    .unwrap_or(&role)
                    .to_string();
                let label = map
                    .get("label")
                    .or_else(|| map.get("title"))
                    .or_else(|| map.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let explicit_truncated = map
                    .get("truncated")
                    .or_else(|| map.get("is_truncated"))
                    .or_else(|| map.get("clipped"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let idx = out.len();
                out.push(ParsedElement {
                    id,
                    role,
                    swift_type,
                    label,
                    x,
                    y,
                    w,
                    h,
                    hit,
                    explicit_truncated,
                    explicit_parent_idx: parent_idx,
                });
                my_idx = Some(idx);
            }

            if let Some(children) = map
                .get("children")
                .or_else(|| map.get("nodes"))
                .and_then(Value::as_array)
            {
                if !children.is_empty() {
                    *saw_nested = true;
                }
                for child in children {
                    collect_elements(child, my_idx, out, saw_nested);
                }
            }
        }
        _ => {}
    }
}

fn rect_contains(outer: &ParsedElement, inner: &ParsedElement, tol: f64) -> bool {
    let outer_area = outer.w * outer.h;
    let inner_area = inner.w * inner.h;
    outer_area > inner_area + 1.0
        && inner.x >= outer.x - tol
        && inner.y >= outer.y - tol
        && (inner.x + inner.w) <= (outer.x + outer.w) + tol
        && (inner.y + inner.h) <= (outer.y + outer.h) + tol
}

fn infer_enclosing_parents(elements: &[ParsedElement]) -> Vec<Option<usize>> {
    let mut parents = vec![None; elements.len()];
    for i in 0..elements.len() {
        let mut best_parent: Option<(usize, f64)> = None;
        for j in 0..elements.len() {
            if i == j {
                continue;
            }
            if rect_contains(&elements[j], &elements[i], 1.0) {
                let area = elements[j].w * elements[j].h;
                if best_parent.is_none_or(|(_, best_area)| area < best_area) {
                    best_parent = Some((j, area));
                }
            }
        }
        parents[i] = best_parent.map(|(idx, _)| idx);
    }
    parents
}

fn is_interactive_control(role: &str, swift_type: &str) -> bool {
    for r in [role, swift_type] {
        let lower = r.to_ascii_lowercase();
        if lower.contains("button")
            || lower.contains("toggle")
            || lower.contains("switch")
            || lower.contains("textfield")
            || lower.contains("securefield")
            || lower.contains("searchfield")
            || lower.contains("slider")
            || lower.contains("stepper")
            || lower.contains("picker")
            || lower.contains("checkbox")
            || lower.contains("segmented")
            || lower == "link"
        {
            return true;
        }
    }
    false
}

fn is_overlay_backdrop_role(role: &str, swift_type: &str) -> bool {
    for r in [role, swift_type] {
        let lower = r.to_ascii_lowercase();
        if lower.contains("background") || lower.contains("backdrop") || lower.contains("scrim") {
            return true;
        }
    }
    false
}

fn duo_unfolded_posture(node: &FrameNode, vw: f64, vh: f64) -> Option<&'static str> {
    node.env
        .infer_duo_posture_for_dims(vw.round().max(1.0) as u32, vh.round().max(1.0) as u32)
        .filter(|&p| p != "folded")
}

/// `Some("warning")` when the hierarchy explicitly reports truncation (`truncated`/`clipped`),
/// `Some("info")` for heuristic hints (ellipsis in the label, squeezed bounds), `None` otherwise.
/// An ellipsis alone is not evidence: labels such as "Loading…" are intentional.
fn text_truncation_severity(el: &ParsedElement, node: &FrameNode) -> Option<&'static str> {
    if el.explicit_truncated {
        return Some("warning");
    }
    let trimmed = el.label.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('…') || trimmed.ends_with("...") || trimmed.contains("... ") {
        return Some("info");
    }
    if trimmed.chars().count() >= 4 && (el.h < 12.0 || el.w < 18.0) {
        return Some("info");
    }
    if (node.env.pseudo_locale_2x || node.env.dynamic_type.eq_ignore_ascii_case("xxxl"))
        && el.h <= 28.0
        && (trimmed.chars().count() as f64) * 9.5 > el.w
    {
        return Some("info");
    }
    None
}

#[cfg(test)]
#[path = "layout_audit_tests.rs"]
mod tests;
