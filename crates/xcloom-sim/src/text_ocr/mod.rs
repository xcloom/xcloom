//! Reads the text drawn on a screenshot with Apple's Vision framework (`xcloom_ocr.swift`) and
//! compares it with the accessibility labels of the text elements on screen.
//!
//! The accessibility tree holds each text's full string, never what is drawn, so a SwiftUI
//! `Text` cut off with "…" looks complete in it. One OCR pass over the screenshot shows what is
//! drawn: a text element whose drawn text inside its frame ends in an ellipsis and is shorter
//! than its label is truncated (see [`read_drawn_texts`]). The same reading confirms that a
//! text is visible rather than drawn over (see [`find_drawn_text`]).

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
#[cfg(not(target_os = "macos"))]
#[path = "stub.rs"]
mod imp;

#[cfg(test)]
mod tests;

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Swift source of the host `xcloom-ocr` tool, built by
/// [`crate::native_bridge::ensure_host_swift_tool`].
pub const XCLOOM_OCR_SWIFT: &str = include_str!("../../runtime/xcloom_ocr.swift");

/// Cache name of the compiled OCR tool in `~/.cache/xcloom/bin`.
pub const OCR_TOOL_NAME: &str = "xcloom-ocr-v1";

/// One line of text Vision read, in screen points with the origin at the top-left corner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcrLine {
    pub text: String,
    pub confidence: f64,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

/// Every line Vision read on one screenshot.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct OcrPage {
    pub lines: Vec<OcrLine>,
}

/// Result of reading a screenshot: the lines read, or why reading was not possible.
#[derive(Debug, Clone, PartialEq)]
pub enum ScreenOcr {
    Read(OcrPage),
    Unavailable(String),
}

impl ScreenOcr {
    /// Read the text drawn on `png` (captured at `scale` pixels per point); a failure becomes
    /// [`ScreenOcr::Unavailable`] with the reason.
    pub fn read_png(png: &[u8], scale: f64) -> Self {
        match read_png_text(png, scale) {
            Ok(page) => Self::Read(page),
            Err(err) => Self::Unavailable(format!("{err:#}")),
        }
    }

    /// [`ScreenOcr::read_png`] for a full-screen screenshot of a `viewport_w_pt` wide screen;
    /// the scale is the PNG width over the viewport width.
    pub fn read_screenshot(png: &[u8], viewport_w_pt: f64) -> Self {
        match png_size(png) {
            Some((w, _)) if viewport_w_pt > 1.0 => {
                Self::read_png(png, f64::from(w) / viewport_w_pt)
            }
            _ => Self::Unavailable("screenshot size or screen width unknown".into()),
        }
    }
}

/// Width and height from a PNG's `IHDR` chunk.
pub fn png_size(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[..8] != b"\x89PNG\r\n\x1a\n" || &png[12..16] != b"IHDR" {
        return None;
    }
    let be = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    Some((be(&png[16..20]), be(&png[20..24])))
}

/// Run one `VNRecognizeTextRequest` (accurate, language correction off) over `png` and return
/// the lines in points (`scale` pixels per point). macOS only.
pub fn read_png_text(png: &[u8], scale: f64) -> Result<OcrPage> {
    if !(scale.is_finite() && scale > 0.0) {
        anyhow::bail!("invalid screenshot scale {scale}");
    }
    let mut page = imp::recognize_png(png)?;
    for line in &mut page.lines {
        line.x /= scale;
        line.y /= scale;
        line.w /= scale;
        line.h /= scale;
    }
    Ok(page)
}

/// Parse the JSON the OCR tool prints (boxes in pixels).
pub fn parse_ocr_tool_output(stdout: &[u8]) -> Result<OcrPage> {
    #[derive(Deserialize)]
    struct ToolOutput {
        ok: bool,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        observations: Vec<OcrLine>,
    }
    let out: ToolOutput = serde_json::from_slice(stdout)
        .map_err(|e| anyhow::anyhow!("unreadable OCR tool output: {e}"))?;
    if !out.ok {
        anyhow::bail!(
            "OCR failed: {}",
            out.error.unwrap_or_else(|| "no reason given".into())
        );
    }
    Ok(OcrPage {
        lines: out.observations,
    })
}

/// A text element on screen: its accessibility label and its frame in points, clipped to what
/// is visible.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenText {
    pub id: String,
    pub label: String,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    /// A button or link: its label may name an icon instead of drawn text, so an element that
    /// reads as nothing is not counted as unchecked text.
    #[serde(default)]
    pub is_control: bool,
}

/// What OCR read inside one text element's frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DrawnText {
    /// The drawn text matches the label and is not cut with an ellipsis.
    Fits { read: String },
    /// The drawn text is a shortened label that ends (or breaks) with "…" or "...".
    Truncated { read: String },
    /// Nothing that matches the label was read inside the frame.
    Unread { reason: String },
}

impl DrawnText {
    pub fn is_unread(&self) -> bool {
        matches!(self, Self::Unread { .. })
    }
}

/// Least fraction of the shorter normalized string the two must share (longest common
/// subsequence) for OCR text to count as a reading of a label.
const MATCH_RATIO: f64 = 0.75;
/// Longest normalized string compared; longer text is cut to keep the comparison cheap.
const MAX_COMPARE_CHARS: usize = 400;

/// Letters and digits, lowercased: what is left of a text once punctuation, spacing and
/// ellipses (which OCR reads inconsistently) are dropped.
pub fn normalize_for_match(s: &str) -> Vec<char> {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .take(MAX_COMPARE_CHARS)
        .collect()
}

fn lcs_len(a: &[char], b: &[char]) -> usize {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let mut prev = vec![0usize; b.len() + 1];
    let mut cur = vec![0usize; b.len() + 1];
    for ca in a {
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = if ca == cb {
                prev[j] + 1
            } else {
                cur[j].max(prev[j + 1])
            };
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Share of the shorter of `a` and `b` found, in order, in the other.
fn match_ratio(a: &[char], b: &[char]) -> f64 {
    let shorter = a.len().min(b.len());
    if shorter == 0 {
        return 0.0;
    }
    lcs_len(a, b) as f64 / shorter as f64
}

fn has_ellipsis(s: &str) -> bool {
    s.contains('…') || s.contains("...")
}

/// `read` shows a cut: an ellipsis the label does not have. A trailing ".." counts too when the
/// label does not end with a period, since Vision sometimes reads "…" as two dots.
fn shows_cut(read: &str, label: &str) -> bool {
    let read = read.trim();
    let label = label.trim();
    if has_ellipsis(label) {
        return false;
    }
    has_ellipsis(read) || (read.ends_with("..") && !label.ends_with('.'))
}

fn overlap(a0: f64, a1: f64, b0: f64, b1: f64) -> f64 {
    (a1.min(b1) - a0.max(b0)).max(0.0)
}

/// Lines that belong to the `x, y, w, h` frame: their center lies inside it, or at least half of
/// their area does. Returned top to bottom, then left to right.
fn lines_in_frame(page: &OcrPage, x: f64, y: f64, w: f64, h: f64) -> Vec<&OcrLine> {
    let mut lines: Vec<&OcrLine> = page
        .lines
        .iter()
        .filter(|l| {
            let (cx, cy) = (l.x + l.w / 2.0, l.y + l.h / 2.0);
            let center_in = cx >= x && cx <= x + w && cy >= y && cy <= y + h;
            let area = (l.w * l.h).max(f64::EPSILON);
            let shared = overlap(l.x, l.x + l.w, x, x + w) * overlap(l.y, l.y + l.h, y, y + h);
            center_in || shared / area >= 0.5
        })
        .collect();
    lines.sort_by(|a, b| {
        let same_row = (a.y - b.y).abs() < a.h.min(b.h) * 0.5;
        if same_row {
            a.x.total_cmp(&b.x)
        } else {
            a.y.total_cmp(&b.y)
        }
    });
    lines
}

fn joined(lines: &[&OcrLine]) -> String {
    lines
        .iter()
        .map(|l| l.text.trim())
        .collect::<Vec<_>>()
        .join(" ")
}

fn preview(s: &str) -> String {
    const MAX: usize = 60;
    if s.chars().count() <= MAX {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(MAX).collect::<String>())
    }
}

/// Compare what is drawn inside `text`'s frame with its label.
pub fn read_drawn_text(page: &OcrPage, text: &ScreenText) -> DrawnText {
    let lines = lines_in_frame(page, text.x, text.y, text.w, text.h);
    if lines.is_empty() {
        return DrawnText::Unread {
            reason: "no text read inside its frame".into(),
        };
    }
    let read = joined(&lines);
    let label_n = normalize_for_match(&text.label);
    let read_n = normalize_for_match(&read);
    if label_n.is_empty() || match_ratio(&label_n, &read_n) < MATCH_RATIO {
        return DrawnText::Unread {
            reason: format!(
                "read \"{}\" inside its frame, which does not match the label",
                preview(&read)
            ),
        };
    }
    if shows_cut(&read, &text.label) && read_n.len() < label_n.len() {
        DrawnText::Truncated { read }
    } else {
        DrawnText::Fits { read }
    }
}

/// [`read_drawn_text`] for every element, in order.
pub fn read_drawn_texts(page: &OcrPage, texts: &[ScreenText]) -> Vec<DrawnText> {
    texts.iter().map(|t| read_drawn_text(page, t)).collect()
}

/// Whether `needle` is drawn inside the `x, y, w, h` frame.
#[derive(Debug, Clone, PartialEq)]
pub enum NeedleSighting {
    /// OCR read the needle inside the frame.
    Seen,
    /// OCR read other text there: something is drawn over it.
    Covered { read: String },
    /// OCR read nothing there (drawn over by a view without text, or too faint to read).
    NotRead,
}

/// Look for `needle` among the lines read inside a frame.
pub fn find_drawn_text(
    page: &OcrPage,
    needle: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> NeedleSighting {
    let lines = lines_in_frame(page, x, y, w, h);
    if lines.is_empty() {
        return NeedleSighting::NotRead;
    }
    let read = joined(&lines);
    let needle_n = normalize_for_match(needle);
    let read_n = normalize_for_match(&read);
    if needle_n.is_empty() {
        return NeedleSighting::Seen;
    }
    // Every needle character must show up in order, allowing for one misread in eight.
    let found = lcs_len(&needle_n, &read_n) as f64 / needle_n.len() as f64;
    if found >= 0.875 {
        NeedleSighting::Seen
    } else {
        NeedleSighting::Covered {
            read: preview(&read),
        }
    }
}
