//! Declarative single-command simulator UI and health assertion engine (`xcloom sim assert`).
//!
//! Combines accessibility-tree selector checks (`--exists`, `--not-exists`, `--text-contains`),
//! layout truncation / viewport-overflow checks (`--no-truncation`), crash-report verification
//! (`--no-crashes`), and unified OSLog error verification (`--no-error-logs`) into one compact,
//! machine-checkable report.

use crate::display::SimDisplayTarget;
use crate::occlusion::OcclusionScan;
use crate::telemetry::SymbolicatedCrashSummary;
use crate::text_ocr::{
    find_drawn_text, normalize_for_match, read_drawn_text, DrawnText, NeedleSighting, ScreenOcr,
    ScreenText,
};
use crate::tree::{
    is_private_uikit_chrome_name, is_sane_ax_frame, UiElementNode, UiTreeFilterOptions,
    UiTreeSnapshot,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Declarative assertions evaluated against a simulator UI snapshot and optional runtime health.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SimAssertSpec {
    #[serde(default)]
    pub exists: Vec<String>,
    #[serde(default)]
    pub not_exists: Vec<String>,
    #[serde(default)]
    pub text_contains: Vec<String>,
    #[serde(default)]
    pub no_truncation: bool,
    #[serde(default)]
    pub no_crashes: bool,
    #[serde(default)]
    pub no_error_logs: bool,
    #[serde(default)]
    pub include_private_views: bool,
    /// For `exists`: take the first usable match of a selector that matches several elements
    /// instead of failing with `ambiguous_selector`.
    #[serde(default)]
    pub first: bool,
    /// For `no_truncation`: any on-screen text OCR could not match to its label makes the check
    /// `not_checked` instead of a pass that lists the unchecked texts.
    #[serde(default)]
    pub strict_coverage: bool,
}

impl SimAssertSpec {
    pub fn has_any_check(&self) -> bool {
        !self.exists.is_empty()
            || !self.not_exists.is_empty()
            || !self.text_contains.is_empty()
            || self.no_truncation
            || self.no_crashes
            || self.no_error_logs
    }

    pub fn tree_filter_options(&self) -> UiTreeFilterOptions {
        UiTreeFilterOptions {
            include_private_views: self.include_private_views,
        }
    }
}

/// Full execution request for [`crate::run_sim_assert`].
#[derive(Debug, Clone, Default)]
pub struct SimAssertRequest {
    pub udid: String,
    pub display: Option<SimDisplayTarget>,
    pub app: Option<String>,
    pub process: Option<String>,
    pub dsym: Option<PathBuf>,
    pub last_secs: u64,
    pub spec: SimAssertSpec,
}

/// Outcome of one individual assertion rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimAssertCheck {
    pub kind: String,
    pub target: String,
    pub passed: bool,
    pub detail: String,
    /// `true` when the data needed to decide the check was not available, so it neither
    /// passed nor failed (`passed` is `false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_checked: bool,
    /// For `no_truncation` once OCR read the screen: how many texts were compared with their
    /// labels and which could not be.
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<TextCoverage>,
}

/// How much of the on-screen text `--no-truncation` compared with its label.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextCoverage {
    pub checked_text_count: usize,
    pub unchecked_text_count: usize,
    /// `tag: reason` for each text OCR could not match to its label.
    #[serde(default)]
    pub unchecked_elements: Vec<String>,
}

/// Structured report returned by `xcloom sim assert` and MCP `xcloom_sim(action="assert")`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimAssertReport {
    pub ok: bool,
    pub udid: String,
    pub passed_count: usize,
    pub failed_count: usize,
    /// Checks that could not look (see [`SimAssertCheck::not_checked`]); `ok` is `false`
    /// when there are any.
    #[serde(default)]
    pub not_checked_count: usize,
    pub element_count: usize,
    pub checks: Vec<SimAssertCheck>,
    pub summary: String,
    /// Which elements a later layer covers; absent when no UI tree was needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occlusion: Option<OcclusionScan>,
}

/// Roles whose label is text drawn on screen.
const TEXT_ROLES: [&str; 2] = ["StaticText", "Heading"];
/// Roles whose label may be drawn text or may name an icon: read when drawn, never counted as
/// unchecked text when nothing matching is read.
const CONTROL_ROLES: [&str; 2] = ["Button", "Link"];

fn is_control_role(role: &str) -> bool {
    CONTROL_ROLES.contains(&role)
}

/// Least visible height, in points, of a text cut by the top or bottom screen edge that is
/// still read; below it only a sliver of the glyphs shows.
const EDGE_SLIVER_MIN_HEIGHT: f64 = 8.0;
/// Least visible share of a text's frame cut by a screen edge that is still read.
const EDGE_SLIVER_MIN_SHARE: f64 = 0.35;

/// A text cut by the top or bottom screen edge with too little of it showing for OCR to read
/// (a row scrolled under the edge).
fn is_edge_sliver(node: &UiElementNode, vw: f64, vh: f64) -> bool {
    if vw <= 1.0 || vh <= 1.0 || node.width <= 0.0 || node.height <= 0.0 {
        return false;
    }
    let (top, bottom) = (node.y.max(0.0), (node.y + node.height).min(vh));
    if node.y >= 0.0 && node.y + node.height <= vh {
        return false;
    }
    let visible_h = (bottom - top).max(0.0);
    let visible_w = ((node.x + node.width).min(vw) - node.x.max(0.0)).max(0.0);
    let share = visible_h * visible_w / (node.width * node.height);
    visible_h < EDGE_SLIVER_MIN_HEIGHT || share < EDGE_SLIVER_MIN_SHARE
}

fn element_has_truncation_ellipsis(node: &UiElementNode) -> bool {
    let check_str = |s: &str| {
        let t = s.trim();
        t.ends_with('…') || t.ends_with("...")
    };
    check_str(&node.label) || check_str(&node.value)
}

fn element_overflows_viewport(node: &UiElementNode, vw: f64, vh: f64) -> bool {
    if !is_sane_ax_frame(node.x, node.y, node.width, node.height) {
        return false;
    }
    if node.width <= 0.5 || node.height <= 0.5 || vw <= 1.0 || vh <= 1.0 {
        return false;
    }
    // Allow 4pt tolerance for hairline borders, rounded subpixel frames, and offscreen scroll rows.
    const TOL: f64 = 4.0;
    let right = node.x + node.width;
    let bottom = node.y + node.height;
    let horizontally_visible = right > 0.0 && node.x < vw;
    let vertically_visible = bottom > 0.0 && node.y < vh;
    if !horizontally_visible || !vertically_visible {
        return false;
    }
    node.x < -TOL || right > vw + TOL
}

/// Why `node` cannot be seen or tapped: off screen, or covered by a later layer. `None` when it
/// is visible.
fn hidden_reason(
    node: &UiElementNode,
    tree: Option<&UiTreeSnapshot>,
    occlusion: Option<&OcclusionScan>,
) -> Option<String> {
    if let Some(snap) = tree
        && !crate::selector::frame_on_screen(node, snap.viewport_width, snap.viewport_height)
    {
        return Some(format!(
            "lies outside the screen at ({:.0},{:.0} {:.0}x{:.0}); scroll it into view first",
            node.x, node.y, node.width, node.height
        ));
    }
    occlusion
        .and_then(|scan| scan.covered_by(&node.ref_id))
        .map(|by| {
            format!(
                "is covered by {by} (a sheet, alert or other window above it); dismiss it first"
            )
        })
}

fn tag_list(tags: &[String]) -> String {
    let shown: Vec<&str> = tags.iter().take(3).map(String::as_str).collect();
    let more = if tags.len() > shown.len() {
        ", ..."
    } else {
        ""
    };
    format!("{}{more}", shown.join(", "))
}

/// The on-screen part of an element's frame, as a [`ScreenText`] for OCR matching.
fn screen_text(node: &UiElementNode, vw: f64, vh: f64) -> ScreenText {
    let (x0, y0) = (node.x.max(0.0), node.y.max(0.0));
    let (mut x1, mut y1) = (node.x + node.width, node.y + node.height);
    if vw > 1.0 && vh > 1.0 {
        x1 = x1.min(vw);
        y1 = y1.min(vh);
    }
    ScreenText {
        id: node.ref_id.clone(),
        label: node.label.clone(),
        x: x0,
        y: y0,
        w: (x1 - x0).max(0.0),
        h: (y1 - y0).max(0.0),
        is_control: is_control_role(&node.role),
    }
}

/// Whether OCR read the screenshot `--no-truncation` compares labels with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcrReading {
    /// No screenshot was read.
    NotTaken,
    Unavailable(String),
    Read,
}

/// What `--no-truncation` gathered before its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruncationTally {
    pub tree_captured: bool,
    /// Labels ending in an ellipsis, frames past the screen edge, and texts OCR read cut.
    pub offenders: Vec<String>,
    /// On-screen, uncovered texts (not buttons or links) compared with what is drawn.
    pub text_count: usize,
    /// Texts OCR read in full.
    pub read_count: usize,
    /// `tag: reason` for each text OCR could not match to its label.
    pub unread: Vec<String>,
    pub ocr: OcrReading,
    /// The accessibility tree held no element at all.
    pub tree_empty: bool,
    /// Lines OCR read below the status bar (see [`STATUS_BAR_BAND_PT`]).
    pub ocr_text_lines: usize,
}

/// Height of the band at the top of the screen whose text (the status bar clock and carrier) is
/// never part of the app's accessibility tree.
pub const STATUS_BAR_BAND_PT: f64 = 60.0;

/// The `--no-truncation` verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TruncationVerdict {
    /// No UI tree: nothing was looked at.
    NoTree,
    /// A text is cut or a frame runs past the screen edge.
    Truncated,
    /// No text on screen and nothing past the edge.
    NoText,
    /// Text is on screen but none of it could be compared with what is drawn (OCR missing,
    /// failed, or matched nothing), or the accessibility tree is empty while OCR reads text on
    /// the screen (or cannot look).
    Blind,
    /// OCR compared some texts and found none cut; the rest are listed as unchecked.
    Partial,
    /// As [`Self::Partial`] under `strict_coverage`, where every text must be compared.
    PartialStrict,
    /// Every text was compared and none is cut.
    Full,
}

impl TruncationVerdict {
    /// `(passed, not_checked)` of the check.
    pub fn outcome(self) -> (bool, bool) {
        match self {
            Self::Truncated => (false, false),
            Self::NoTree | Self::Blind | Self::PartialStrict => (false, true),
            Self::NoText | Self::Partial | Self::Full => (true, false),
        }
    }
}

/// Judge a [`TruncationTally`]. A real cut always fails; a check that saw no drawn text fails
/// closed as not checked; partial OCR coverage passes unless `strict_coverage` asks for every
/// text.
pub fn truncation_verdict(t: &TruncationTally, strict_coverage: bool) -> TruncationVerdict {
    use TruncationVerdict as V;
    if !t.tree_captured {
        return V::NoTree;
    }
    if !t.offenders.is_empty() {
        return V::Truncated;
    }
    if t.text_count == 0 {
        // An empty tree shows nothing about the screen; only OCR reading no text vouches for it.
        let tree_blind = t.tree_empty && (t.ocr != OcrReading::Read || t.ocr_text_lines > 0);
        return if tree_blind { V::Blind } else { V::NoText };
    }
    if t.ocr != OcrReading::Read || t.read_count == 0 {
        return V::Blind;
    }
    match (t.unread.is_empty(), strict_coverage) {
        (true, _) => V::Full,
        (false, false) => V::Partial,
        (false, true) => V::PartialStrict,
    }
}

/// `--no-truncation`. The accessibility tree holds the full string of every text, never what is
/// drawn, so the tree alone shows only a label that itself ends in an ellipsis or a frame past the
/// screen edge. The drawn text comes from one OCR pass over a screenshot (`ocr`): a text whose
/// drawn text ends in "…" and is shorter than its label is truncated. Elements a later layer
/// covers (`occlusion`) and texts cut by the top or bottom edge down to a sliver are skipped;
/// see [`truncation_verdict`] for how the rest decides the check.
fn no_truncation_check(
    spec: &SimAssertSpec,
    tree: Option<&UiTreeSnapshot>,
    occlusion: Option<&OcclusionScan>,
    ocr: Option<&ScreenOcr>,
) -> SimAssertCheck {
    let Some(snap) = tree else {
        let tally = TruncationTally {
            tree_captured: false,
            offenders: Vec::new(),
            text_count: 0,
            read_count: 0,
            unread: Vec::new(),
            ocr: OcrReading::NotTaken,
            tree_empty: true,
            ocr_text_lines: 0,
        };
        return truncation_check(
            &tally,
            spec.strict_coverage,
            "not checked: no UI tree was captured".into(),
            None,
        );
    };
    let (vw, vh) = (snap.viewport_width, snap.viewport_height);
    let mut offenders = Vec::new();
    let mut texts = Vec::new();
    let (mut covered, mut slivers) = (0usize, 0usize);
    for el in &snap.elements {
        if !spec.include_private_views && is_private_uikit_chrome_name(&el.role) {
            continue;
        }
        if occlusion.is_some_and(|scan| scan.covered_by(&el.ref_id).is_some()) {
            covered += 1;
            continue;
        }
        if element_has_truncation_ellipsis(el) {
            offenders.push(format!("ellipsis in {}", el.concise_tag()));
        } else if element_overflows_viewport(el, vw, vh) {
            offenders.push(format!(
                "horizontal overflow in {} ({:.0}..{:.0} > {:.0}pt)",
                el.concise_tag(),
                el.x,
                el.x + el.width,
                vw
            ));
        } else if (TEXT_ROLES.contains(&el.role.as_str()) || is_control_role(&el.role))
            && !normalize_for_match(&el.label).is_empty()
            && crate::selector::frame_on_screen(el, vw, vh)
        {
            if is_edge_sliver(el, vw, vh) {
                slivers += 1;
            } else {
                texts.push(el);
            }
        }
    }
    let nodes = snap.element_count;
    let text_count = texts.iter().filter(|e| !is_control_role(&e.role)).count();
    let page = match ocr {
        Some(ScreenOcr::Read(page)) => Some(page),
        _ => None,
    };
    let mut unread = Vec::new();
    let mut read_count = 0usize;
    // Texts (not controls) OCR read and found cut: compared with their labels, so checked.
    let mut cut_texts = 0usize;
    if let Some(page) = page {
        for el in &texts {
            match read_drawn_text(page, &screen_text(el, vw, vh)) {
                DrawnText::Truncated { read } => {
                    if !is_control_role(&el.role) {
                        cut_texts += 1;
                    }
                    offenders.push(format!(
                        "{} is drawn as \"{read}\" (cut with an ellipsis)",
                        el.concise_tag()
                    ))
                }
                DrawnText::Fits { .. } if !is_control_role(&el.role) => read_count += 1,
                DrawnText::Fits { .. } => {}
                // A control's label can name an icon; only text that reads as nothing is unchecked.
                DrawnText::Unread { reason } if !is_control_role(&el.role) => {
                    unread.push(format!("{}: {reason}", el.concise_tag()))
                }
                DrawnText::Unread { .. } => {}
            }
        }
    }
    let tally = TruncationTally {
        tree_captured: true,
        offenders,
        text_count,
        read_count,
        unread,
        ocr: match ocr {
            Some(ScreenOcr::Read(_)) => OcrReading::Read,
            Some(ScreenOcr::Unavailable(err)) => OcrReading::Unavailable(err.clone()),
            None => OcrReading::NotTaken,
        },
        tree_empty: snap.elements.is_empty(),
        ocr_text_lines: page.map_or(0, |p| {
            p.lines
                .iter()
                .filter(|l| l.y + l.h / 2.0 > STATUS_BAR_BAND_PT)
                .filter(|l| !normalize_for_match(&l.text).is_empty())
                .count()
        }),
    };
    let mut skipped = String::new();
    if covered > 0 {
        skipped.push_str(&format!("; skipped {covered} covered by a later layer"));
    }
    if slivers > 0 {
        skipped.push_str(&format!("; skipped {slivers} edge sliver(s)"));
    }
    let coverage = page.map(|_| TextCoverage {
        checked_text_count: tally.read_count + cut_texts,
        unchecked_text_count: tally.unread.len(),
        unchecked_elements: tally.unread.clone(),
    });
    let verdict = truncation_verdict(&tally, spec.strict_coverage);
    let detail = match verdict {
        TruncationVerdict::NoTree => "not checked: no UI tree was captured".into(),
        TruncationVerdict::Truncated => {
            let preview: Vec<&str> = tally.offenders.iter().take(5).map(String::as_str).collect();
            format!(
                "{} layout/truncation issue(s): {}{skipped}",
                tally.offenders.len(),
                preview.join("; ")
            )
        }
        TruncationVerdict::NoText => format!(
            "no text on screen; 0 horizontally overflowing elements across {nodes} nodes{skipped}"
        ),
        TruncationVerdict::Blind if tally.tree_empty => {
            let seen = match &tally.ocr {
                OcrReading::Read => format!(
                    "OCR reads {} line(s) of text on the screen",
                    tally.ocr_text_lines
                ),
                OcrReading::Unavailable(err) => format!("OCR unavailable: {err}"),
                OcrReading::NotTaken => "no screenshot was read".to_string(),
            };
            format!(
                "not checked: the accessibility tree is empty ({nodes} nodes) and {seen}; \
                 no text could be compared with its label{skipped}"
            )
        }
        TruncationVerdict::Blind => {
            let why = match (&tally.ocr, page) {
                (OcrReading::Unavailable(err), _) => format!("OCR unavailable: {err}"),
                (OcrReading::NotTaken, _) => "no screenshot was read".to_string(),
                (OcrReading::Read, _) => {
                    format!("OCR matched none of them ({})", tag_list(&tally.unread))
                }
            };
            let tags: Vec<String> = texts
                .iter()
                .filter(|e| !is_control_role(&e.role))
                .map(|e| e.concise_tag())
                .collect();
            format!(
                "not checked: {} on-screen text element(s) ({}); the accessibility tree holds \
                 each text's full string, not the drawn text, and the drawn text could not be \
                 read ({why}). Checked: 0 labels ending in an ellipsis and 0 horizontally \
                 overflowing elements across {nodes} nodes{skipped}",
                tags.len(),
                tag_list(&tags),
            )
        }
        TruncationVerdict::Partial => format!(
            "{read_count} of {text_count} text element(s) read on screen by OCR, none cut with an \
             ellipsis; OCR could not match {} of {text_count} to what is drawn ({}); 0 \
             horizontally overflowing elements across {nodes} nodes{skipped}",
            tally.unread.len(),
            tag_list(&tally.unread),
        ),
        TruncationVerdict::PartialStrict => format!(
            "not checked (--strict-coverage): OCR could not match {} of {text_count} text \
             element(s) to what is drawn ({}); {read_count} element(s) read in full and none cut \
             with an ellipsis{skipped}",
            tally.unread.len(),
            tag_list(&tally.unread),
        ),
        TruncationVerdict::Full => format!(
            "{read_count} text element(s) read on screen by OCR, none cut with an ellipsis; 0 \
             horizontally overflowing elements across {nodes} nodes{skipped}"
        ),
    };
    truncation_check(&tally, spec.strict_coverage, detail, coverage)
}

fn truncation_check(
    tally: &TruncationTally,
    strict_coverage: bool,
    detail: String,
    coverage: Option<TextCoverage>,
) -> SimAssertCheck {
    let (passed, not_checked) = truncation_verdict(tally, strict_coverage).outcome();
    SimAssertCheck {
        kind: "no_truncation".into(),
        target: "viewport".into(),
        passed,
        detail,
        not_checked,
        coverage,
    }
}

/// Outcome of `--text-contains` for an element the tree places on screen and uncovered: OCR
/// confirms the needle is drawn inside its frame, or shows what is drawn there instead.
fn confirm_drawn(
    node: &UiElementNode,
    needle: &str,
    tree: Option<&UiTreeSnapshot>,
    ocr: Option<&ScreenOcr>,
) -> (bool, String) {
    let (vw, vh) = tree
        .map(|t| (t.viewport_width, t.viewport_height))
        .unwrap_or((0.0, 0.0));
    let tag = node.concise_tag();
    let page = match ocr {
        Some(ScreenOcr::Read(page)) => page,
        Some(ScreenOcr::Unavailable(err)) => {
            return (
                true,
                format!(
                    "matched {tag}; not confirmed as drawn (OCR unavailable: {err}), and a view \
                     in the same layer drawn over it is not detected"
                ),
            )
        }
        None => return (true, format!("matched {tag}")),
    };
    let st = screen_text(node, vw, vh);
    match find_drawn_text(page, needle, st.x, st.y, st.w, st.h) {
        NeedleSighting::Seen => (true, format!("matched {tag}; OCR read it on screen")),
        NeedleSighting::Covered { read } => (
            false,
            format!(
                "{tag} contains {needle:?} but OCR reads \"{read}\" where it should be drawn: \
                 something is drawn over it"
            ),
        ),
        NeedleSighting::NotRead => (
            false,
            format!(
                "{tag} contains {needle:?} but OCR read no text inside its frame: it is drawn \
                 over, clipped, or too faint to read"
            ),
        ),
    }
}

/// What [`evaluate_sim_assertions_with`] judges: the UI tree, which elements a later layer
/// covers, the text read from a screenshot, recent crashes and recent error log lines.
#[derive(Debug, Clone, Copy, Default)]
pub struct SimAssertEvidence<'a> {
    pub tree: Option<&'a UiTreeSnapshot>,
    pub occlusion: Option<&'a OcclusionScan>,
    pub ocr: Option<&'a ScreenOcr>,
    pub crashes: &'a [SymbolicatedCrashSummary],
    pub error_logs: &'a [String],
}

/// Pure, deterministic evaluation of [`SimAssertSpec`] against a captured [`UiTreeSnapshot`],
/// recent crashes, and recent OSLog error lines, without occlusion data or OCR.
pub fn evaluate_sim_assertions(
    udid: &str,
    spec: &SimAssertSpec,
    tree: Option<&UiTreeSnapshot>,
    crashes: &[SymbolicatedCrashSummary],
    error_logs: &[String],
) -> SimAssertReport {
    evaluate_sim_assertions_with(
        udid,
        spec,
        &SimAssertEvidence {
            tree,
            crashes,
            error_logs,
            ..Default::default()
        },
    )
}

/// Evaluate `spec`. With `occlusion`, `--exists` and `--text-contains` also require the element
/// to be uncovered by a later layer (see [`crate::occlusion`]); with `ocr`, `--text-contains`
/// also requires the text to be drawn where the tree places it, and `--no-truncation` compares
/// drawn text with labels.
pub fn evaluate_sim_assertions_with(
    udid: &str,
    spec: &SimAssertSpec,
    evidence: &SimAssertEvidence<'_>,
) -> SimAssertReport {
    let SimAssertEvidence {
        tree,
        occlusion,
        ocr,
        crashes,
        error_logs,
    } = *evidence;
    let mut checks = Vec::new();
    let element_count = tree.map(|t| t.element_count).unwrap_or(0);

    let opts = crate::selector::SelectOptions { first: spec.first };
    for selector in &spec.exists {
        // The same choice `sim tap` makes: off-screen and covered matches do not count, and
        // several usable matches without `#N` are `ambiguous_selector`.
        match crate::selector::resolve(selector, tree, occlusion, opts) {
            Ok(crate::selector::Resolved {
                node: Some(node),
                unchecked,
                ..
            }) => match (hidden_reason(&node, tree, occlusion), unchecked) {
                (Some(why), _) => checks.push(SimAssertCheck {
                    kind: "exists".into(),
                    target: selector.clone(),
                    passed: false,
                    detail: format!("{} {why}", node.concise_tag()),
                    not_checked: false,
                    coverage: None,
                }),
                (None, Some(why)) => checks.push(SimAssertCheck {
                    kind: "exists".into(),
                    target: selector.clone(),
                    passed: false,
                    detail: format!(
                        "found {} but could not check whether something covers it: {why}",
                        node.concise_tag()
                    ),
                    not_checked: true,
                    coverage: None,
                }),
                (None, None) => {
                    let (x, y) = node.center_point();
                    checks.push(SimAssertCheck {
                        kind: "exists".into(),
                        target: selector.clone(),
                        passed: true,
                        detail: format!("found {} at ({x:.0},{y:.0})", node.concise_tag()),
                        not_checked: false,
                        coverage: None,
                    })
                }
            },
            Ok(crate::selector::Resolved {
                point: (x, y),
                node: None,
                ..
            }) => checks.push(SimAssertCheck {
                kind: "exists".into(),
                target: selector.clone(),
                passed: true,
                detail: format!("matched point ({x:.0},{y:.0})"),
                not_checked: false,
                coverage: None,
            }),
            Err(err) => checks.push(SimAssertCheck {
                kind: "exists".into(),
                target: selector.clone(),
                passed: false,
                detail: err.to_string(),
                not_checked: false,
                coverage: None,
            }),
        }
    }

    for selector in &spec.not_exists {
        // Any match counts, covered, off screen or one of several.
        let found = tree.and_then(|snap| crate::selector::first_match(selector, snap));
        match (found, crate::selector::parse_coordinate_selector(selector)) {
            (Some(node), _) => checks.push(SimAssertCheck {
                kind: "not_exists".into(),
                target: selector.clone(),
                passed: false,
                detail: format!("unexpectedly found {}", node.concise_tag()),
                not_checked: false,
                coverage: None,
            }),
            (None, Some((x, y))) => checks.push(SimAssertCheck {
                kind: "not_exists".into(),
                target: selector.clone(),
                passed: false,
                detail: format!("unexpectedly matched point ({x:.0},{y:.0})"),
                not_checked: false,
                coverage: None,
            }),
            (None, None) => checks.push(SimAssertCheck {
                kind: "not_exists".into(),
                target: selector.clone(),
                passed: true,
                detail: "element absent".into(),
                not_checked: false,
                coverage: None,
            }),
        }
    }

    for needle in &spec.text_contains {
        let matches: Vec<&UiElementNode> = tree
            .map(|snap| {
                snap.elements
                    .iter()
                    .filter(|el| {
                        el.label.contains(needle.as_str()) || el.value.contains(needle.as_str())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let visible = matches
            .iter()
            .find(|el| hidden_reason(el, tree, occlusion).is_none());
        // Report a covered on-screen match before an off-screen one.
        let hidden = matches
            .iter()
            .filter_map(|el| Some((el, hidden_reason(el, tree, occlusion)?)))
            .min_by_key(|(_, why)| why.starts_with("lies outside"));
        let (passed, detail) = match (visible, hidden) {
            (Some(node), _) => confirm_drawn(node, needle, tree, ocr),
            (None, Some((node, why))) => (
                false,
                format!("{} contains {needle:?} but {why}", node.concise_tag()),
            ),
            (None, None) => (
                false,
                format!(
                    "no on-screen element label or value contained {needle:?} ({element_count} elements scanned)"
                ),
            ),
        };
        checks.push(SimAssertCheck {
            kind: "text_contains".into(),
            target: needle.clone(),
            passed,
            detail,
            not_checked: false,
            coverage: None,
        });
    }

    if spec.no_truncation {
        checks.push(no_truncation_check(spec, tree, occlusion, ocr));
    }

    if spec.no_crashes {
        let passed = crashes.is_empty();
        let detail = if passed {
            "0 recent crash reports".into()
        } else {
            let first = &crashes[0];
            format!(
                "{} recent crash report(s); latest: {} ({})",
                crashes.len(),
                first.app_name,
                first.exception_summary
            )
        };
        checks.push(SimAssertCheck {
            kind: "no_crashes".into(),
            target: "crashes".into(),
            passed,
            detail,
            not_checked: false,
            coverage: None,
        });
    }

    if spec.no_error_logs {
        let passed = error_logs.is_empty();
        let detail = if passed {
            "0 recent error/fault log lines".into()
        } else {
            let sample = error_logs
                .first()
                .map(|s| s.chars().take(160).collect::<String>())
                .unwrap_or_default();
            format!(
                "{} recent error/fault log line(s); first: {sample}",
                error_logs.len()
            )
        };
        checks.push(SimAssertCheck {
            kind: "no_error_logs".into(),
            target: "logs".into(),
            passed,
            detail,
            not_checked: false,
            coverage: None,
        });
    }

    let passed_count = checks.iter().filter(|c| c.passed).count();
    let not_checked_count = checks.iter().filter(|c| c.not_checked).count();
    let failed_count = checks.len() - passed_count - not_checked_count;
    let ok = failed_count == 0 && not_checked_count == 0;
    let total = checks.len();
    let summary = match (failed_count, not_checked_count) {
        (0, 0) => format!("PASS: {passed_count}/{total} simulator assertions passed on {udid}"),
        (0, n) => format!(
            "NOT CHECKED: {n}/{total} simulator assertions could not be checked on {udid} ({passed_count} passed)"
        ),
        (f, 0) => format!("FAIL: {f}/{total} simulator assertions failed on {udid}"),
        (f, n) => format!(
            "FAIL: {f}/{total} simulator assertions failed and {n} could not be checked on {udid}"
        ),
    };

    SimAssertReport {
        ok,
        udid: udid.to_string(),
        passed_count,
        failed_count,
        not_checked_count,
        element_count,
        checks,
        summary,
        occlusion: occlusion.cloned(),
    }
}

/// Render a human-readable summary of [`SimAssertReport`].
pub fn render_sim_assert_human(report: &SimAssertReport) -> String {
    let mut out = format!("{}\n", report.summary);
    for c in &report.checks {
        let mark = match (c.passed, c.not_checked) {
            (true, _) => "PASS",
            (false, true) => "NOT CHECKED",
            (false, false) => "FAIL",
        };
        out.push_str(&format!(
            "  [{mark}] {} ({}): {}\n",
            c.kind, c.target, c.detail
        ));
        if let Some(cov) = &c.coverage
            && cov.unchecked_text_count > 0
        {
            out.push_str(&format!(
                "    checked {} of {} text element(s); unchecked:\n",
                cov.checked_text_count,
                cov.checked_text_count + cov.unchecked_text_count
            ));
            for el in &cov.unchecked_elements {
                out.push_str(&format!("      - {el}\n"));
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "assert_tests.rs"]
mod tests;
