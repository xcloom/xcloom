//! Agent "One-Action Multi-Screenshot" Matrix (`matrix_act`):
//! - Executes an optional UI action on a Canvas node (`SimSessionManager` / `MatrixProbeClient` /
//!   live preview host) and waits for screen settle (`SettleMode`);
//! - Captures a single-RunLoop 4-cell trait/viewport sweep (`Light 393x852`, `Compact 375x667`,
//!   `Dark + AX-XXXL`, `RTL`, or `iPhone Duo` Cover + Unfolded) at `1.0x` point scale;
//! - Draws red bounding boxes around truncated/overflowing views, renders crisp top header bars,
//!   stitches a single `2x2` `1x` composite PNG, and flags unchanged quadrants `"unchanged"` via
//!   per-cell SHA-256 comparison against the node's previous `matrix_act` capture.

use crate::motion_video::{read_regular_file_nofollow_bounded, write_file_atomically_nofollow};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use xcloom_sim::{
    default_duo_four_cell_matrix, default_four_cell_matrix, MatrixCellCapture, MatrixCellSpec,
    MatrixElementCounts, MatrixLayoutFinding, MatrixRawCellCapture, SettleMode,
};

pub const MATRIX_HEADER_HEIGHT_PX: u32 = 34;
pub const MATRIX_OUTER_PAD_PX: u32 = 12;
pub const MATRIX_CELL_GAP_PX: u32 = 12;

fn default_matrix_action_op() -> String {
    "tap".to_string()
}

/// Optional UI interaction executed immediately prior to the 4-cell matrix sweep.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixActionSpec {
    #[serde(default = "default_matrix_action_op")]
    pub op: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub target_accessibility_id: Option<String>,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default)]
    pub x_pt: Option<f64>,
    #[serde(default)]
    pub y_pt: Option<f64>,
    #[serde(default)]
    pub end_x: Option<f64>,
    #[serde(default)]
    pub end_y: Option<f64>,
    #[serde(default)]
    pub end_x_pt: Option<f64>,
    #[serde(default)]
    pub end_y_pt: Option<f64>,
    #[serde(default)]
    pub waypoints_pt: Option<Vec<(f64, f64)>>,
    #[serde(default)]
    pub delta_x: Option<f64>,
    #[serde(default)]
    pub delta_y: Option<f64>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

impl MatrixActionSpec {
    pub fn is_noop(&self) -> bool {
        let low = self.op.trim().to_ascii_lowercase();
        low.is_empty() || low == "none" || low == "noop" || low == "no_op"
    }
}

/// Request payload for `POST /api/canvas/nodes/:id/matrix-act`.
#[derive(Clone, Default, Deserialize)]
pub struct MatrixActRequest {
    #[serde(default)]
    pub action: Option<MatrixActionSpec>,
    #[serde(default)]
    pub settle: Option<SettleMode>,
    #[serde(default)]
    pub cells: Option<Vec<MatrixCellSpec>>,
    #[serde(default)]
    pub udid: Option<String>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub probe_port: Option<u16>,
    #[serde(default)]
    pub probe_socket: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub probe_token: Option<String>,
}

impl fmt::Debug for MatrixActRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatrixActRequest")
            .field("action", &self.action)
            .field("settle", &self.settle)
            .field("cells", &self.cells)
            .field("udid", &self.udid)
            .field("bundle_id", &self.bundle_id)
            .field("probe_port", &self.probe_port)
            .field("probe_socket", &self.probe_socket)
            .field(
                "probe_token",
                &self.probe_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Per-quadrant summary inside a [`MatrixActResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixCellReport {
    pub id: String,
    pub label: String,
    /// `"changed"` or `"unchanged"` compared against the previous `matrix_act` SHA-256 on this node.
    pub status: String,
    pub sha256: String,
    pub width_pt: u32,
    pub height_pt: u32,
    pub style: String,
    pub dynamic_type: String,
    pub direction: String,
    #[serde(flatten)]
    pub counts: MatrixElementCounts,
    pub findings: Vec<MatrixLayoutFinding>,
    /// How the cell image was produced (`screen` or `offscreen`).
    #[serde(default)]
    pub capture: MatrixCellCapture,
    /// For `screen` cells: whether the display stopped changing before the capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled: Option<bool>,
    /// `[x, y, width, height]` of this quadrant (including header bar) inside `composite.png`.
    pub quadrant_bounds_px: [u32; 4],
    pub cell_png_path: PathBuf,
}

/// Severity that fails a matrix result. `warning` findings are reported but do not fail it.
pub const MATRIX_FAILING_SEVERITY: &str = "error";

/// The one pass rule for every matrix result (`xcloom matrix`, MCP `xcloom_matrix`, and the
/// Canvas `matrix-act` route): it passes when no cell has an `error`-severity finding.
pub fn matrix_cells_pass(cells: &[MatrixCellReport]) -> bool {
    !cells
        .iter()
        .flat_map(|c| &c.findings)
        .any(|f| f.severity == MATRIX_FAILING_SEVERITY)
}

/// Persisted manifest and HTTP JSON response for `POST /api/canvas/nodes/:id/matrix-act`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixActResponse {
    /// `false` when any cell has an `error`-severity finding (see [`matrix_cells_pass`]).
    pub ok: bool,
    pub captured_at: String,
    pub node_id: String,
    pub action_performed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_summary: Option<String>,
    pub settle_mode: String,
    pub settle_ms: u64,
    pub composite_png_path: PathBuf,
    pub composite_width_px: u32,
    pub composite_height_px: u32,
    pub changed_cells_count: usize,
    pub unchanged_cells_count: usize,
    pub total_findings_count: usize,
    pub cells: Vec<MatrixCellReport>,
}

/// Select the default 4-cell matrix for a node (`iPhone Duo` Cover + Unfolded vs standard iPhone).
pub fn resolve_requested_matrix_cells(
    requested: Option<&[MatrixCellSpec]>,
    is_iphone_duo: bool,
) -> Vec<MatrixCellSpec> {
    if let Some(custom) = requested.filter(|c| !c.is_empty()) {
        return custom.iter().take(4).cloned().collect();
    }
    if is_iphone_duo {
        default_duo_four_cell_matrix()
    } else {
        default_four_cell_matrix()
    }
}

/// Load previous per-cell SHA-256 map from `<node_dir>/matrix/manifest.json` if present.
pub fn load_persisted_matrix_hashes(node_dir: &Path) -> BTreeMap<String, String> {
    let manifest_path = node_dir.join("matrix").join("manifest.json");
    let Ok(bytes) = read_regular_file_nofollow_bounded(&manifest_path, 2 * 1024 * 1024) else {
        return BTreeMap::new();
    };
    let Ok(prev) = serde_json::from_slice::<MatrixActResponse>(&bytes) else {
        return BTreeMap::new();
    };
    prev.cells.into_iter().map(|c| (c.id, c.sha256)).collect()
}

/// Read the latest persisted `2x2` composite PNG from `<node_dir>/matrix/composite.png`.
pub fn read_node_matrix_composite_png(node_dir: &Path) -> Result<Vec<u8>> {
    let path = node_dir.join("matrix").join("composite.png");
    read_regular_file_nofollow_bounded(&path, 32 * 1024 * 1024).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Annotate each captured 1x cell with red overflow/truncation bounding boxes, stitch a crisp `2x2`
/// composite PNG with top header labels, compute per-cell SHA-256 `"changed"` / `"unchanged"`
/// deltas, and persist all artifacts under `<node_dir>/matrix/`.
#[allow(clippy::too_many_arguments)]
pub fn finalize_and_persist_matrix_capture(
    node_id: &str,
    node_dir: &Path,
    raw_cells: &[MatrixRawCellCapture],
    prev_hashes: &BTreeMap<String, String>,
    action_performed: bool,
    action_summary: Option<String>,
    settle_mode: SettleMode,
    settle_ms: u64,
) -> Result<(MatrixActResponse, BTreeMap<String, String>)> {
    if raw_cells.is_empty() {
        bail!("cannot compose matrix PNG from 0 captured cells");
    }

    let matrix_dir = node_dir.join("matrix");
    fs::create_dir_all(&matrix_dir)
        .with_context(|| format!("creating matrix dir {}", matrix_dir.display()))?;

    struct DecodedQuad {
        spec: MatrixRawCellCapture,
        img: RgbaImage,
        sha256: String,
        unchanged: bool,
        cell_png_path: PathBuf,
    }

    let mut quads = Vec::with_capacity(raw_cells.len());
    let mut next_hashes = BTreeMap::new();

    for cell in raw_cells.iter().take(4) {
        let mut img = decode_png_rgba(&cell.png_bytes)
            .with_context(|| format!("decoding 1x PNG for matrix cell '{}'", cell.id))?;
        let sha256 = hex::encode(Sha256::digest(&cell.png_bytes));
        let unchanged = prev_hashes
            .get(&cell.id)
            .is_some_and(|prev| prev == &sha256);
        next_hashes.insert(cell.id.clone(), sha256.clone());

        // Draw 2px red bounding boxes around truncated, overflowing, or undersized-hit views.
        for finding in &cell.findings {
            let rx = finding.frame.x.round().max(0.0) as u32;
            let ry = finding.frame.y.round().max(0.0) as u32;
            let rw = finding.frame.w.round().max(4.0) as u32;
            let rh = finding.frame.h.round().max(4.0) as u32;
            let color = if finding.severity == "error" {
                [239, 68, 68, 255]
            } else {
                [249, 115, 22, 255]
            };
            // Always highlight truncation & overflow in bright red as requested for instant visual scan.
            let box_color = if finding.code == "TEXT_TRUNCATION"
                || finding.code == "VIEWPORT_OVERFLOW"
                || finding.code == "CHILD_BOUNDS_OVERFLOW"
            {
                [239, 68, 68, 255]
            } else {
                color
            };
            draw_rect_outline(&mut img, rx, ry, rw, rh, 2, box_color);
        }

        let safe_id: String = cell
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let cell_fname = format!(
            "cell-{}.png",
            if safe_id.is_empty() { "quad" } else { &safe_id }
        );
        write_file_atomically_nofollow(&matrix_dir, &cell_fname, &cell.png_bytes)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        quads.push(DecodedQuad {
            spec: cell.clone(),
            img,
            sha256,
            unchanged,
            cell_png_path: matrix_dir.join(cell_fname),
        });
    }

    let cols = if quads.len() == 1 { 1usize } else { 2usize };
    let rows = quads.len().div_ceil(cols);

    let mut col_widths = vec![0u32; cols];
    let mut row_heights = vec![0u32; rows];
    for (idx, q) in quads.iter().enumerate() {
        let c = idx % cols;
        let r = idx / cols;
        col_widths[c] = col_widths[c].max(q.img.width.max(180));
        row_heights[r] = row_heights[r].max(q.img.height + MATRIX_HEADER_HEIGHT_PX);
    }

    let comp_w: u32 = MATRIX_OUTER_PAD_PX * 2
        + col_widths.iter().sum::<u32>()
        + MATRIX_CELL_GAP_PX * (cols.saturating_sub(1) as u32);
    let comp_h: u32 = MATRIX_OUTER_PAD_PX * 2
        + row_heights.iter().sum::<u32>()
        + MATRIX_CELL_GAP_PX * (rows.saturating_sub(1) as u32);

    let mut canvas = RgbaImage {
        width: comp_w,
        height: comp_h,
        pixels: [15u8, 17, 23, 255].repeat((comp_w as usize) * (comp_h as usize)),
    };

    let mut reports = Vec::with_capacity(quads.len());
    let mut changed_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut total_findings = 0usize;

    let mut cur_y = MATRIX_OUTER_PAD_PX;
    for (r, &rh) in row_heights.iter().enumerate() {
        let mut cur_x = MATRIX_OUTER_PAD_PX;
        for (c, &cw) in col_widths.iter().enumerate() {
            let idx = r * cols + c;
            if let Some(q) = quads.get(idx) {
                let slot_w = q.img.width.max(180).min(cw);
                let slot_h = q.img.height + MATRIX_HEADER_HEIGHT_PX;

                // Header bar background
                fill_rect_rgba(
                    &mut canvas,
                    cur_x,
                    cur_y,
                    slot_w,
                    MATRIX_HEADER_HEIGHT_PX,
                    [30, 34, 45, 255],
                );
                // Header label text (2x crisp 5x7 font => 10x14px glyphs)
                draw_bitmap_text(
                    &mut canvas,
                    cur_x + 8,
                    cur_y + 10,
                    &q.spec.label,
                    2,
                    [248, 250, 252, 255],
                );

                // Right-aligned badge (`ISSUES:N` in red, `UNCHANGED` in slate, or `CHANGED` in blue)
                let (badge_txt, badge_bg) = if !q.spec.findings.is_empty() {
                    (
                        format!("ISSUES:{}", q.spec.findings.len()),
                        [220, 38, 38, 255],
                    )
                } else if q.unchanged {
                    ("UNCHANGED".to_string(), [71, 85, 105, 255])
                } else {
                    ("OK".to_string(), [22, 163, 74, 255])
                };
                let badge_w = bitmap_text_width_px(&badge_txt, 1) + 10;
                if slot_w > badge_w + 16 {
                    let bx = cur_x + slot_w - badge_w - 6;
                    fill_rect_rgba(&mut canvas, bx, cur_y + 8, badge_w, 18, badge_bg);
                    draw_bitmap_text(
                        &mut canvas,
                        bx + 5,
                        cur_y + 13,
                        &badge_txt,
                        1,
                        [255, 255, 255, 255],
                    );
                }

                // Blit cell 1x image directly below the header bar
                blit_rgba(&mut canvas, &q.img, cur_x, cur_y + MATRIX_HEADER_HEIGHT_PX);

                // Subtle 1px border around quadrant
                let border_col = if !q.spec.findings.is_empty() {
                    [239, 68, 68, 255]
                } else {
                    [51, 65, 85, 255]
                };
                draw_rect_outline(&mut canvas, cur_x, cur_y, slot_w, slot_h, 1, border_col);

                let status_str = if q.unchanged {
                    unchanged_count += 1;
                    "unchanged"
                } else {
                    changed_count += 1;
                    "changed"
                };
                total_findings += q.spec.findings.len();

                reports.push(MatrixCellReport {
                    id: q.spec.id.clone(),
                    label: q.spec.label.clone(),
                    status: status_str.to_string(),
                    sha256: q.sha256.clone(),
                    width_pt: q.spec.width_pt,
                    height_pt: q.spec.height_pt,
                    style: q.spec.style.clone(),
                    dynamic_type: q.spec.dynamic_type.clone(),
                    direction: q.spec.direction.clone(),
                    counts: q.spec.counts,
                    findings: q.spec.findings.clone(),
                    capture: q.spec.capture,
                    settled: q.spec.settled,
                    quadrant_bounds_px: [cur_x, cur_y, slot_w, slot_h],
                    cell_png_path: q.cell_png_path.clone(),
                });
            }
            cur_x += cw + MATRIX_CELL_GAP_PX;
        }
        cur_y += rh + MATRIX_CELL_GAP_PX;
    }

    let composite_png = encode_png_rgba(&canvas)?;
    write_file_atomically_nofollow(&matrix_dir, "composite.png", &composite_png)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let composite_path = matrix_dir.join("composite.png");

    let resp = MatrixActResponse {
        ok: matrix_cells_pass(&reports),
        captured_at: Utc::now().to_rfc3339(),
        node_id: node_id.to_string(),
        action_performed,
        action_summary,
        settle_mode: settle_mode.mode_name().to_string(),
        settle_ms,
        composite_png_path: composite_path,
        composite_width_px: comp_w,
        composite_height_px: comp_h,
        changed_cells_count: changed_count,
        unchanged_cells_count: unchanged_count,
        total_findings_count: total_findings,
        cells: reports,
    };

    let manifest_json = serde_json::to_vec_pretty(&resp)?;
    write_file_atomically_nofollow(&matrix_dir, "manifest.json", &manifest_json)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok((resp, next_hashes))
}

/// Fill a solid clamped rectangle on `dst`.
pub(crate) fn fill_rect_rgba(dst: &mut RgbaImage, x: u32, y: u32, w: u32, h: u32, color: [u8; 4]) {
    let x_end = x.saturating_add(w).min(dst.width);
    let y_end = y.saturating_add(h).min(dst.height);
    if x >= x_end || y >= y_end {
        return;
    }
    let stride = (dst.width as usize) * 4;
    for py in y..y_end {
        let row_off = (py as usize) * stride;
        for px in x..x_end {
            let off = row_off + (px as usize) * 4;
            dst.pixels[off..off + 4].copy_from_slice(&color);
        }
    }
}

/// Draw a clamped border rectangle of `thickness` pixels on `dst`.
pub(crate) fn draw_rect_outline(
    dst: &mut RgbaImage,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    thickness: u32,
    color: [u8; 4],
) {
    if w == 0 || h == 0 || thickness == 0 {
        return;
    }
    let t = thickness.min(w).min(h);
    fill_rect_rgba(dst, x, y, w, t, color);
    fill_rect_rgba(dst, x, y.saturating_add(h.saturating_sub(t)), w, t, color);
    fill_rect_rgba(dst, x, y, t, h, color);
    fill_rect_rgba(dst, x.saturating_add(w.saturating_sub(t)), y, t, h, color);
}

/// Copy `src` onto `dst` at `(dst_x, dst_y)`.
pub(crate) fn blit_rgba(dst: &mut RgbaImage, src: &RgbaImage, dst_x: u32, dst_y: u32) {
    if dst_x >= dst.width || dst_y >= dst.height {
        return;
    }
    let copy_w = src.width.min(dst.width - dst_x) as usize;
    let copy_h = src.height.min(dst.height - dst_y) as usize;
    let dst_stride = (dst.width as usize) * 4;
    let src_stride = (src.width as usize) * 4;
    for row in 0..copy_h {
        let s_off = row * src_stride;
        let d_off = ((dst_y as usize) + row) * dst_stride + (dst_x as usize) * 4;
        dst.pixels[d_off..d_off + copy_w * 4]
            .copy_from_slice(&src.pixels[s_off..s_off + copy_w * 4]);
    }
}

pub(crate) fn bitmap_text_width_px(text: &str, scale: u32) -> u32 {
    let s = scale.max(1);
    let chars = text.chars().count() as u32;
    if chars == 0 {
        0
    } else {
        chars * 6 * s - s
    }
}

/// Render crisp 5x7 ASCII glyphs onto `dst` at integer `scale`.
pub(crate) fn draw_bitmap_text(
    dst: &mut RgbaImage,
    x: u32,
    y: u32,
    text: &str,
    scale: u32,
    color: [u8; 4],
) {
    let s = scale.max(1);
    let mut cursor_x = x;
    for ch in text.chars() {
        let mapped = if ch == '×' {
            'x'
        } else {
            ch.to_ascii_uppercase()
        };
        let glyph = glyph_5x7(mapped);
        for (ry, &row_bits) in glyph.iter().enumerate() {
            for rx in 0..5u32 {
                if (row_bits >> (4 - rx)) & 1 == 1 {
                    fill_rect_rgba(dst, cursor_x + rx * s, y + (ry as u32) * s, s, s, color);
                }
            }
        }
        cursor_x = cursor_x.saturating_add(6 * s);
        if cursor_x >= dst.width {
            break;
        }
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '+' => [
            0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        ':' => [
            0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100,
        ],
        '/' => [
            0b00001, 0b00010, 0b00100, 0b00100, 0b01000, 0b10000, 0b00000,
        ],
        '(' => [
            0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010,
        ],
        ')' => [
            0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        _ => [0; 7],
    }
}

#[cfg(test)]
#[path = "matrix_act_tests.rs"]
mod tests;
