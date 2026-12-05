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

    // 1–3. Per-element checks: HIG hit region, text truncation, viewport overflow
    for el in &elements {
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

    // 4. Overlapping sibling controls: only interactive elements that share a parent, where
    // neither contains the other and the frames are not the same control's nested views.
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

    // 5. Frame hitch (`>= 16.7ms`) or `oslog_faults > 0` check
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
                format!("main-thread hitch {h:.1}ms (>= 16.7ms 60fps budget) and {faults} os_log fault(s)")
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

    // 6. `iPhone Duo` unfolded / unfolded_portrait / tent crease & fixed-width letterbox checks
    if let Some(duo_posture) = duo_unfolded_posture(node, vw, vh) {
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

        for el in &elements {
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
                .filter(|e| {
                    e.w > 0.0 && e.h > 0.0 && !is_overlay_backdrop_role(&e.role, &e.swift_type)
                })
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
mod tests {
    use super::*;
    use crate::dag::{BranchAxis, DiffStat, NodeEnvProfile, NodeTelemetryHud};
    use proptest::prelude::*;
    use serde_json::json;
    use std::path::PathBuf;

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn make_test_node() -> FrameNode {
        FrameNode {
            id: "node-audit".to_string(),
            parent_id: Some("root".to_string()),
            axis: BranchAxis::Variant,
            label: "Checkout".to_string(),
            env: NodeEnvProfile::default(),
            pos: (0.0, 0.0),
            worktree_dir: PathBuf::from("/tmp/wt"),
            container_dir: None,
            replay_actions: Vec::new(),
            frame_png_path: PathBuf::from("/tmp/frame.png"),
            tree_json_path: None,
            control_port: None,
            pid: None,
            patch_gen: 1,
            telemetry: NodeTelemetryHud {
                fps: Some(60.0),
                hitch_ms: Some(1.2),
                rss_bytes: Some(32 * 1024 * 1024),
                rss_delta_bytes: Some(0),
                ipa_delta_bytes: Some(0),
                last_patch_ms: Some(140.0),
                oslog_faults: 0,
                health: "ok".to_string(),
            },
            diff_stat: DiffStat::clean(),
            status: "ready".to_string(),
            created_at: "2026-11-18T00:00:00Z".to_string(),
            pin_comments: Vec::new(),
            agent_status: None,
            prompt: None,
            last_diagnostics: Vec::new(),
            motion_video: None,
            simulator_udid: None,
            surfaces: None,
            feel: None,
            last_build: None,
        }
    }

    #[test]
    fn no_evidence_report_never_passes_or_scores() {
        let rep = LayoutAuditReport::no_evidence("node-x", 393.0, 852.0, "no live tree");
        assert!(!rep.passed);
        assert_eq!(rep.score, 0);
        assert!(rep.issues.is_empty());
        assert!(!rep.has_evidence());
        assert_eq!(rep.evidence, "none");
        assert!(rep.limitations[0].contains("no live tree"));
    }

    #[test]
    fn hig_rules_respect_system_controls_hit_regions_intentional_ellipsis_and_crease_edges() {
        let node = make_test_node();
        // 1. System UISwitch draws 51x31pt but its touch region is system-provided: no violation.
        //    A custom control with an explicit 44x44 hit region also passes; a 30x30 hit region fails.
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@sw", "role": "UISwitch", "label": "Wi-Fi", "frame": { "x": 300, "y": 100, "w": 51, "h": 31 } },
                { "id": "@b1", "role": "UIButton", "label": "Info", "frame": { "x": 20, "y": 100, "w": 22, "h": 22 },
                  "hit_frame": { "x": 9, "y": 89, "w": 44, "h": 44 } },
                { "id": "@b2", "role": "UIButton", "label": "Close", "frame": { "x": 20, "y": 200, "w": 30, "h": 30 },
                  "hit_frame": { "x": 20, "y": 200, "w": 30, "h": 30 } },
                { "id": "@l1", "role": "UILabel", "label": "Loading…", "frame": { "x": 20, "y": 300, "w": 200, "h": 24 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        let small: Vec<&str> = rep
            .issues
            .iter()
            .filter(|i| i.code == HIG_TAP_TARGET_TOO_SMALL)
            .filter_map(|i| i.element_id.as_deref())
            .collect();
        assert_eq!(small, vec!["@b2"], "issues={:#?}", rep.issues);
        let trunc = rep
            .issues
            .iter()
            .find(|i| i.code == TEXT_TRUNCATION)
            .unwrap();
        assert_eq!(trunc.severity, "info", "ellipsis alone is only a hint");
        assert_eq!(rep.source, "uikit_view_hierarchy");

        // 2. Only the explicit runtime flag makes truncation a scored warning.
        let flagged = audit_node_layout(
            &node,
            &json!({ "elements": [
                { "id": "@t", "role": "UILabel", "label": "Loading…", "truncated": false, "frame": { "x": 20, "y": 80, "w": 200, "h": 24 } }
            ]}),
        );
        assert!(flagged.passed, "{flagged:#?}");

        // 3. A control that starts inside the crease band and extends outwards is reported.
        let mut duo = make_test_node();
        duo.env = duo.env.iphone_duo_unfolded_preset();
        let crease_tree = json!({
            "viewport": { "width": 951, "height": 669 },
            "elements": [
                { "id": "@edge", "role": "Button", "label": "Next", "frame": { "x": 470, "y": 300, "w": 120, "h": 50 } },
                { "id": "@left", "role": "Button", "label": "Back", "frame": { "x": 300, "y": 300, "w": 150, "h": 50 } }
            ]
        });
        let crease = audit_node_layout(&duo, &crease_tree);
        let hit: Vec<&str> = crease
            .issues
            .iter()
            .filter(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
            .filter_map(|i| i.element_id.as_deref())
            .collect();
        assert_eq!(hit, vec!["@edge"], "{:#?}", crease.issues);
        assert!(crease.issues[0].message.contains("configured assumption"));
    }

    #[test]
    fn sibling_overlap_ignores_nested_views_of_one_control_and_flags_real_sibling_controls() {
        let node = make_test_node();
        // NSButton and its inner cell/label view report the same frame: one control, no overlap.
        let nested = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@btn", "role": "NSButton", "label": "Pay", "frame": { "x": 20, "y": 100, "w": 120, "h": 44 } },
                { "id": "@btn_label", "role": "NSButtonCell", "label": "Pay", "frame": { "x": 20, "y": 100, "w": 120, "h": 44 } },
                { "id": "@btn_text", "role": "NSButton", "label": "Pay", "frame": { "x": 20.5, "y": 100, "w": 119.5, "h": 44 } },
                { "id": "@txt_a", "role": "Text", "label": "Total", "frame": { "x": 20, "y": 200, "w": 120, "h": 20 } },
                { "id": "@txt_b", "role": "Text", "label": "Tax", "frame": { "x": 60, "y": 205, "w": 120, "h": 20 } },
                { "id": "@small", "role": "NSButton", "label": "?", "frame": { "x": 300, "y": 400, "w": 22, "h": 22 } }
            ]
        });
        let rep = audit_node_layout(&node, &nested);
        assert!(
            !rep.issues.iter().any(|i| i.code == SIBLING_OVERLAP),
            "{:#?}",
            rep.issues
        );
        assert_eq!(rep.source, "macos_nsview_hierarchy");
        assert!(rep.limitations.iter().any(|l| l.contains("NSHostingView")));
        // On a macOS NSView tree, touch-target findings are informational only.
        let small: Vec<&LayoutAuditIssue> = rep
            .issues
            .iter()
            .filter(|i| i.code == HIG_TAP_TARGET_TOO_SMALL)
            .collect();
        assert_eq!(small.len(), 1);
        assert_eq!(small[0].severity, "info");
        assert!(rep.passed, "info findings are not scored: {rep:#?}");

        let siblings = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@a", "role": "UIButton", "label": "Buy", "frame": { "x": 20, "y": 100, "w": 120, "h": 50 } },
                { "id": "@b", "role": "UIButton", "label": "Share", "frame": { "x": 100, "y": 120, "w": 120, "h": 50 } }
            ]
        });
        let rep2 = audit_node_layout(&node, &siblings);
        assert!(rep2.issues.iter().any(|i| i.code == SIBLING_OVERLAP));
    }

    #[test]
    fn detects_all_five_hig_and_geometry_violation_classes() {
        let mut node = make_test_node();
        node.telemetry.hitch_ms = Some(23.4);
        node.telemetry.oslog_faults = 2;

        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                // Parent root view enclosing `@e2`, `@e3`, `@e4` (must NOT trigger sibling overlap with children)
                { "id": "@e1", "role": "NSView", "label": "", "frame": { "x": 0, "y": 0, "w": 393, "h": 852 } },
                // 1. Small tap target (`28x28pt < 44x44pt`)
                { "id": "@e2", "role": "UIButton", "label": "Close", "frame": { "x": 20, "y": 60, "w": 28, "h": 28 } },
                // 2. Truncated ellipsis title (heuristic hint) on a control colliding with sibling `@e4`
                { "id": "@e3", "role": "UIButton", "label": "Shipping Address Summary…", "frame": { "x": 20, "y": 140, "w": 220, "h": 30 } },
                // 3. Overlapping sibling control (`y: 150` overlaps `@e3` `140..170`)
                { "id": "@e4", "role": "UIButton", "label": "Price $49", "frame": { "x": 120, "y": 150, "w": 140, "h": 30 } },
                // 4. Viewport horizontal overflow (`x + w = 430 > 393`)
                { "id": "@e5", "role": "Card", "label": "Wide Banner", "frame": { "x": 30, "y": 240, "w": 400, "h": 80 } }
            ]
        });

        let report = audit_node_layout(&node, &tree);
        assert!(!report.passed);
        let codes: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&HIG_TAP_TARGET_TOO_SMALL), "codes={codes:?}");
        assert!(codes.contains(&TEXT_TRUNCATION), "codes={codes:?}");
        assert!(codes.contains(&SIBLING_OVERLAP), "codes={codes:?}");
        assert!(codes.contains(&VIEWPORT_OVERFLOW), "codes={codes:?}");
        assert!(codes.contains(&FRAME_HITCH), "codes={codes:?}");

        let critique = report.to_critique_prompt_block();
        assert!(critique.contains("HIG_TAP_TARGET_TOO_SMALL"));
        assert!(critique.contains("SIBLING_OVERLAP"));
        assert!(critique.contains("FRAME_HITCH"));
    }

    #[test]
    fn parent_container_enclosing_buttons_does_not_false_positive_sibling_overlap() {
        let node = make_test_node();
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@e1", "role": "Card", "label": "Container", "frame": { "x": 16, "y": 100, "w": 361, "h": 200 } },
                { "id": "@e2", "role": "Button", "label": "Primary", "frame": { "x": 32, "y": 120, "w": 329, "h": 50 } },
                { "id": "@e3", "role": "Button", "label": "Secondary", "frame": { "x": 32, "y": 190, "w": 329, "h": 50 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        assert!(rep.passed, "unexpected issues: {:#?}", rep.issues);
    }

    #[test]
    fn detects_three_dot_ascii_ellipsis_and_explicit_truncated_flag() {
        let node = make_test_node();
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@e1", "role": "Text", "label": "Billing address...", "frame": { "x": 20, "y": 80, "w": 200, "h": 24 } },
                { "id": "@e2", "role": "Text", "label": "Full text", "truncated": true, "frame": { "x": 20, "y": 120, "w": 200, "h": 24 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        let trunc: Vec<(&str, &str)> = rep
            .issues
            .iter()
            .filter(|i| i.code == TEXT_TRUNCATION)
            .map(|i| (i.element_id.as_deref().unwrap_or(""), i.severity.as_str()))
            .collect();
        assert_eq!(trunc, vec![("@e1", "info"), ("@e2", "warning")]);
    }

    #[test]
    fn detects_pseudo_2x_and_xxxl_dynamic_type_horizontal_squeeze() {
        let mut node = make_test_node();
        node.env.pseudo_locale_2x = true;
        let tree = json!({
            "viewport": { "width": 375, "height": 667 },
            "elements": [
                { "id": "@e1", "role": "UILabel", "label": "[~~ CONFIRM ORDER NOW ~~]", "frame": { "x": 20, "y": 80, "w": 110, "h": 22 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        assert!(rep.issues.iter().any(|i| i.code == TEXT_TRUNCATION));
    }

    #[test]
    fn detects_negative_coordinate_and_vertical_bottom_viewport_overflow() {
        let node = make_test_node();
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@e1", "role": "View", "label": "LeftBleed", "frame": { "x": -12, "y": 100, "w": 100, "h": 50 } },
                { "id": "@e2", "role": "View", "label": "BottomBleed", "frame": { "x": 20, "y": 820, "w": 100, "h": 60 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        let overflow_count = rep
            .issues
            .iter()
            .filter(|i| i.code == VIEWPORT_OVERFLOW)
            .count();
        assert_eq!(overflow_count, 2);
    }

    #[test]
    fn detects_nested_children_tree_sibling_overlap_accurately() {
        let node = make_test_node();
        let tree = json!({
            "id": "@root",
            "role": "VStack",
            "frame": { "x": 0, "y": 0, "w": 393, "h": 852 },
            "children": [
                { "id": "@c1", "role": "Button", "frame": { "x": 20, "y": 100, "w": 200, "h": 80 } },
                { "id": "@c2", "role": "Button", "frame": { "x": 20, "y": 150, "w": 200, "h": 80 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        assert!(rep.issues.iter().any(|i| i.code == SIBLING_OVERLAP));
    }

    #[test]
    fn ignores_background_and_scrim_roles_for_sibling_overlap() {
        let node = make_test_node();
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@bg", "role": "BackgroundView", "label": "", "frame": { "x": 20, "y": 100, "w": 300, "h": 120 } },
                { "id": "@fg", "role": "Card", "label": "Hero", "frame": { "x": 20, "y": 100, "w": 300, "h": 120 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        assert!(!rep.issues.iter().any(|i| i.code == SIBLING_OVERLAP));
    }

    #[test]
    fn detects_oslog_faults_even_when_hitch_ms_is_low() {
        let mut node = make_test_node();
        node.telemetry.hitch_ms = Some(2.0);
        node.telemetry.oslog_faults = 3;
        let tree = json!({ "viewport": { "width": 393, "height": 852 }, "elements": [] });
        let rep = audit_node_layout(&node, &tree);
        assert!(rep.issues.iter().any(|i| i.code == FRAME_HITCH));
    }

    #[test]
    fn interactive_controls_at_exact_44x44pt_pass_hig_minimum() {
        let node = make_test_node();
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "@b1", "role": "Button", "label": "OK", "frame": { "x": 20, "y": 100, "w": 44, "h": 44 } },
                { "id": "@t1", "role": "Toggle", "label": "Wi-Fi", "frame": { "x": 80, "y": 100, "w": 51, "h": 44 } }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        assert!(rep.passed);
    }

    #[test]
    fn score_clamps_cleanly_at_zero_under_many_violations() {
        let mut node = make_test_node();
        node.telemetry.hitch_ms = Some(40.0);
        let elems: Vec<Value> = (0..12)
            .map(|i| {
                json!({
                    "id": format!("@b{i}"),
                    "role": "Button",
                    "label": "Tiny…",
                    "frame": { "x": 450, "y": i * 30, "w": 20, "h": 20 }
                })
            })
            .collect();
        let rep = audit_node_layout(&node, &json!({ "elements": elems }));
        assert_eq!(rep.score, 0);
        assert!(!rep.passed);
    }

    #[test]
    fn audits_iphone_duo_hinge_crease_occlusion_tent_pose_and_letterbox_fixed_width() {
        // 1. Clean two-column `NavigationSplitView` on unfolded 951x669 iPhone Duo passes with 100!
        let mut duo_ok = make_test_node();
        duo_ok.env = duo_ok.env.iphone_duo_unfolded_preset();
        let split_tree = json!({
            "viewport": { "width": 951, "height": 669 },
            "elements": [
                { "id": "@root", "role": "View", "frame": { "x": 0, "y": 0, "w": 951, "h": 669 } },
                { "id": "@sidebar", "role": "Card", "label": "Wallet Sidebar", "frame": { "x": 24, "y": 60, "w": 427, "h": 560 } },
                { "id": "@detail", "role": "Card", "label": "Balance Detail", "frame": { "x": 500, "y": 60, "w": 427, "h": 560 } },
                { "id": "@pay", "role": "Button", "label": "Send Money", "frame": { "x": 520, "y": 540, "w": 220, "h": 50 } }
            ]
        });
        let ok_rep = audit_node_layout(&duo_ok, &split_tree);
        assert!(
            ok_rep.passed,
            "expected 2-column Duo split view to pass: {ok_rep:#?}"
        );
        assert_eq!(ok_rep.score, 100);

        // 2. Centered compact 393pt column with interactive button straddling x=463.5..487.5 triggers BOTH warnings!
        let letterboxed_crease_tree = json!({
            "viewport": { "width": 951, "height": 669 },
            "elements": [
                { "id": "@wrapper", "role": "UIWindow", "frame": { "x": 0, "y": 0, "w": 951, "h": 669 } },
                { "id": "@col", "role": "Card", "label": "Hardcoded 393pt", "frame": { "x": 279, "y": 60, "w": 393, "h": 540 } },
                { "id": "@cta", "role": "Button", "label": "Confirm Pay", "frame": { "x": 375.5, "y": 500, "w": 200, "h": 50 } }
            ]
        });
        let bad_rep = audit_node_layout(&duo_ok, &letterboxed_crease_tree);
        let codes: Vec<&str> = bad_rep.issues.iter().map(|i| i.code.as_str()).collect();
        assert!(
            codes.contains(&DUO_HINGE_CREASE_OCCLUSION),
            "codes={codes:?}"
        );
        assert!(
            codes.contains(&DUO_LETTERBOX_FIXED_WIDTH),
            "codes={codes:?}"
        );
        let hinge_issue = bad_rep
            .issues
            .iter()
            .find(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
            .unwrap();
        assert_eq!(hinge_issue.severity, "warning");
        assert!(hinge_issue
            .suggestion
            .contains("GeometryProxy.reservedRegions(kind: .division)"));
        assert!(hinge_issue.suggestion.contains("openHacking/DuoKit"));
        let letter_issue = bad_rep
            .issues
            .iter()
            .find(|i| i.code == DUO_LETTERBOX_FIXED_WIDTH)
            .unwrap();
        assert_eq!(letter_issue.severity, "warning");
        assert!(letter_issue.suggestion.contains("NavigationSplitView"));
        assert!(letter_issue.suggestion.contains("sidebarAdaptable"));

        // 3. Tent pose (669x951) checks horizontal central crease y=463.5..487.5pt!
        let mut duo_tent = make_test_node();
        duo_tent.env = duo_tent.env.iphone_duo_tent_preset();
        assert_eq!((duo_tent.env.width_pt, duo_tent.env.height_pt), (669, 951));
        let tent_tree = json!({
            "viewport": { "width": 669, "height": 951 },
            "elements": [
                { "id": "@top", "role": "Card", "label": "Video Player", "frame": { "x": 24, "y": 24, "w": 621, "h": 420 } },
                { "id": "@hinge_btn", "role": "Button", "label": "Play/Pause", "frame": { "x": 260, "y": 450, "w": 150, "h": 52 } }
            ]
        });
        let tent_rep = audit_node_layout(&duo_tent, &tent_tree);
        let tent_issue = tent_rep
            .issues
            .iter()
            .find(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
            .expect("expected horizontal tent crease warning at y=463.5..487.5");
        assert!(
            tent_issue.message.contains("y=463.5..487.5pt"),
            "msg={}",
            tent_issue.message
        );

        // 3b. Unfolded portrait (669x951) ALSO checks horizontal crease y=463.5..487.5pt (not vertical x=334.5)!
        let mut duo_portrait = make_test_node();
        duo_portrait.env = duo_portrait.env.iphone_duo_unfolded_portrait_preset();
        let portrait_clean_tree = json!({
            "viewport": { "width": 669, "height": 951 },
            "elements": [
                { "id": "@top_left", "role": "Card", "label": "Summary Left", "frame": { "x": 24, "y": 40, "w": 298, "h": 280 } },
                { "id": "@top_right", "role": "Card", "label": "Summary Right", "frame": { "x": 347, "y": 40, "w": 298, "h": 280 } },
                { "id": "@centered_top_btn", "role": "Button", "label": "Action Above Hinge", "frame": { "x": 260, "y": 360, "w": 150, "h": 50 } },
                { "id": "@bottom_pane", "role": "Card", "label": "Bottom Pane", "frame": { "x": 24, "y": 500, "w": 580, "h": 400 } }
            ]
        });
        let portrait_ok = audit_node_layout(&duo_portrait, &portrait_clean_tree);
        assert!(
            portrait_ok.passed,
            "centered button above y=463.5 must pass in portrait: {portrait_ok:#?}"
        );

        let portrait_bad_tree = json!({
            "viewport": { "width": 669, "height": 951 },
            "elements": [
                { "id": "@root", "role": "View", "frame": { "x": 0, "y": 0, "w": 669, "h": 951 } },
                { "id": "@straddle_y", "role": "Button", "label": "Across Fold", "frame": { "x": 40, "y": 455, "w": 200, "h": 48 } }
            ]
        });
        let portrait_bad = audit_node_layout(&duo_portrait, &portrait_bad_tree);
        let portrait_issue = portrait_bad
            .issues
            .iter()
            .find(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
            .expect("expected horizontal portrait crease warning at y=463.5..487.5");
        assert!(
            portrait_issue.message.contains("y=463.5..487.5pt"),
            "msg={}",
            portrait_issue.message
        );

        // 4. Folded 466x678 Cover posture has no inner crease and is compact width -> zero Duo warnings!
        let mut duo_cover = make_test_node();
        duo_cover.env = duo_cover.env.iphone_duo_folded_preset();
        let cover_tree = json!({
            "viewport": { "width": 466, "height": 678 },
            "elements": [
                { "id": "@cta", "role": "Button", "label": "Pay", "frame": { "x": 133, "y": 560, "w": 200, "h": 50 } }
            ]
        });
        let cover_rep = audit_node_layout(&duo_cover, &cover_tree);
        assert!(cover_rep.passed, "cover_rep={cover_rep:#?}");
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_hig_tap_target_and_viewport_bounds_invariants(
            btn_w in 10u16..120u16,
            btn_h in 10u16..120u16,
            btn_x in 0u16..420u16,
            hitch_tenths in 0u16..400u16,
        ) {
            let mut node = make_test_node();
            let hitch_ms = f64::from(hitch_tenths) / 10.0;
            node.telemetry.hitch_ms = Some(hitch_ms);

            let tree = json!({
                "viewport": { "width": 393, "height": 852 },
                "elements": [
                    {
                        "id": "@e1",
                        "role": "Button",
                        "label": "Tap",
                        "frame": { "x": btn_x, "y": 100, "w": btn_w, "h": btn_h }
                    }
                ]
            });

            let rep = audit_node_layout(&node, &tree);
            let has_small_tap = rep.issues.iter().any(|i| i.code == HIG_TAP_TARGET_TOO_SMALL);
            let has_overflow = rep.issues.iter().any(|i| i.code == VIEWPORT_OVERFLOW);
            let has_hitch = rep.issues.iter().any(|i| i.code == FRAME_HITCH);

            prop_assert_eq!(has_small_tap, btn_w < 44 || btn_h < 44);
            prop_assert_eq!(has_overflow, (btn_x + btn_w) > 393);
            prop_assert_eq!(has_hitch, hitch_ms >= 16.7);
        }
    }

    #[test]
    fn cgrect_infinite_and_private_uikit_chrome_never_emit_spurious_viewport_overflow() {
        let node = make_test_node();
        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                {
                    "id": "@e45",
                    "role": "_UISplitViewControllerAdaptiveColumnSeparatorView",
                    "label": "",
                    "frame": { "x": -8.988465674311579e307, "y": -8.988465674311579e307, "w": 1.7976931348623157e308, "h": 1.7976931348623157e308 }
                },
                {
                    "id": "@e23",
                    "role": "_UIBarBackground",
                    "label": "",
                    "frame": { "x": 0, "y": -44, "w": 393, "h": 168 }
                },
                {
                    "id": "@e10",
                    "role": "UILabel",
                    "label": "Real Overflow",
                    "frame": { "x": 350, "y": 100, "w": 120, "h": 30 }
                }
            ]
        });
        let rep = audit_node_layout(&node, &tree);
        let overflows: Vec<_> = rep
            .issues
            .iter()
            .filter(|i| i.code == VIEWPORT_OVERFLOW)
            .collect();
        assert_eq!(overflows.len(), 1, "issues={:?}", rep.issues);
        assert_eq!(overflows[0].element_id.as_deref(), Some("@e10"));
    }
}
