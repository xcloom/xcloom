//! Multi-Branch "Ghost-Hand" Synchronized Gesture Broadcast (`POST /api/canvas/gestures/broadcast`):
//! - Resolves target coordinates per node by `accessibilityIdentifier` / label in each node's view
//!   tree first, falling back to normalized `(x, y)` coordinates when absent;
//! - Aligns gesture dispatch across all 2–4 target nodes to a common start instant (`now + 25ms`);
//! - Detects cross-branch hit-target divergence (`"hit_mismatch": true`);
//! - Renders a side-by-side horizontal comparison strip PNG across all target nodes.

use crate::live_stream::{
    map_gesture_to_simulator_points, MappedSimulatorGesture, NodeGestureRequest,
};
use crate::matrix_act::{
    bitmap_text_width_px, blit_rgba, draw_bitmap_text, draw_rect_outline, fill_rect_rgba,
    MATRIX_CELL_GAP_PX, MATRIX_HEADER_HEIGHT_PX, MATRIX_OUTER_PAD_PX,
};
use crate::motion_video::{read_regular_file_nofollow_bounded, write_file_atomically_nofollow};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use xcloom_sim::{MatrixRect, SettleMode};

/// Default common-start barrier lead time (`25ms`) for Ghost-Hand synchronized broadcast.
pub const DEFAULT_BROADCAST_ALIGN_DELAY_MS: u64 = 25;

/// Request payload for `POST /api/canvas/gestures/broadcast`.
#[derive(Debug, Clone, Deserialize)]
pub struct GestureBroadcastRequest {
    pub node_ids: Vec<String>,
    pub gesture: NodeGestureRequest,
    #[serde(default)]
    pub target_accessibility_id: Option<String>,
    #[serde(default)]
    pub settle: Option<SettleMode>,
    #[serde(default)]
    pub align_delay_ms: Option<u64>,
}

/// Element resolved or hit at a node's gesture target point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BroadcastHitElement {
    pub id: String,
    pub role: String,
    pub label: String,
    pub frame: MatrixRect,
}

impl BroadcastHitElement {
    /// Canonical semantic identity used to detect cross-branch hit divergence.
    pub fn identity_key(&self) -> String {
        let id_clean = self.id.trim();
        let lbl_clean = self.label.trim();
        let primary = if !id_clean.is_empty() && !id_clean.starts_with("@e") {
            id_clean.to_ascii_lowercase()
        } else if !lbl_clean.is_empty() {
            lbl_clean.to_ascii_lowercase()
        } else {
            id_clean.to_ascii_lowercase()
        };
        format!("{}:{}", self.role.trim().to_ascii_lowercase(), primary)
    }
}

/// Per-node execution receipt in a [`GestureBroadcastResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BroadcastNodeReceipt {
    pub node_id: String,
    pub node_label: String,
    pub driver: String,
    /// `"accessibility_id"`, `"normalized_fallback"`, or `"normalized_coords"`.
    pub resolved_by: String,
    pub mapped_gesture: MappedSimulatorGesture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_element: Option<BroadcastHitElement>,
    pub hit_mismatch: bool,
    pub dispatch_skew_ms: u64,
    pub settle_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_sha256: Option<String>,
}

/// Structured HTTP response for `POST /api/canvas/gestures/broadcast`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GestureBroadcastResponse {
    pub ok: bool,
    pub aligned_start_delay_ms: u64,
    pub hit_mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_png_path: Option<PathBuf>,
    pub strip_width_px: u32,
    pub strip_height_px: u32,
    pub nodes: Vec<BroadcastNodeReceipt>,
}

#[derive(Debug, Clone)]
struct TreeCandidate {
    id: String,
    ax_id: String,
    role: String,
    label: String,
    frame: MatrixRect,
    depth: usize,
}

fn parse_tree_rect(map: &serde_json::Map<String, Value>) -> Option<MatrixRect> {
    let f = map.get("frame").or_else(|| map.get("rect"))?.as_object()?;
    let x = f.get("x").and_then(Value::as_f64).unwrap_or(0.0);
    let y = f.get("y").and_then(Value::as_f64).unwrap_or(0.0);
    let w = f
        .get("w")
        .or_else(|| f.get("width"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let h = f
        .get("h")
        .or_else(|| f.get("height"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    (w > 0.5 && h > 0.5).then_some(MatrixRect { x, y, w, h })
}

fn collect_tree_candidates(val: &Value, depth: usize, out: &mut Vec<TreeCandidate>) {
    if depth > 32 || out.len() >= 4096 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_tree_candidates(item, depth, out);
            }
        }
        Value::Object(map) => {
            if let Some(elems) = map.get("elements").and_then(Value::as_array) {
                for item in elems {
                    collect_tree_candidates(item, depth + 1, out);
                }
                return;
            }
            if let Some(tree_arr) = map.get("tree").and_then(Value::as_array) {
                for item in tree_arr {
                    collect_tree_candidates(item, depth + 1, out);
                }
                return;
            }

            if let Some(frame) = parse_tree_rect(map) {
                let id = map
                    .get("id")
                    .or_else(|| map.get("accessibility_id"))
                    .or_else(|| map.get("ref_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let ax_id = map
                    .get("AXUniqueId")
                    .or_else(|| map.get("identifier"))
                    .or_else(|| map.get("accessibilityIdentifier"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let role = map
                    .get("role")
                    .or_else(|| map.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("View")
                    .to_string();
                let label = map
                    .get("label")
                    .or_else(|| map.get("AXLabel"))
                    .or_else(|| map.get("title"))
                    .or_else(|| map.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();

                out.push(TreeCandidate {
                    id,
                    ax_id,
                    role,
                    label,
                    frame,
                    depth,
                });
            }

            if let Some(children) = map
                .get("children")
                .or_else(|| map.get("nodes"))
                .and_then(Value::as_array)
            {
                for ch in children {
                    collect_tree_candidates(ch, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

fn is_root_backdrop_candidate(c: &TreeCandidate, vw: f64, vh: f64) -> bool {
    let low = c.role.to_ascii_lowercase();
    if low.contains("window")
        || low == "nsview"
        || low == "uiview" && c.id == "@e1" && c.label.is_empty()
    {
        return true;
    }
    c.frame.w >= vw * 0.98 && c.frame.h >= vh * 0.98 && c.label.is_empty() && c.ax_id.is_empty()
}

/// Resolve a node's gesture coordinates and expected hit element by searching `tree_json` for
/// `target_accessibility_id` first, falling back to normalized `(x, y)` coordinates when absent.
pub fn resolve_node_broadcast_target(
    base_gesture: &NodeGestureRequest,
    target_accessibility_id: Option<&str>,
    tree_json: Option<&Value>,
    viewport_width_pt: u32,
    viewport_height_pt: u32,
) -> Result<(MappedSimulatorGesture, String, Option<BroadcastHitElement>)> {
    let mut candidates = Vec::new();
    if let Some(tree) = tree_json {
        collect_tree_candidates(tree, 0, &mut candidates);
    }

    let clean_target = target_accessibility_id
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(tid) = clean_target {
        let tid_no_at = tid.strip_prefix('@').unwrap_or(tid);
        let found = candidates.iter().find(|c| {
            c.id.eq_ignore_ascii_case(tid)
                || c.id.eq_ignore_ascii_case(tid_no_at)
                || c.ax_id.eq_ignore_ascii_case(tid)
                || c.ax_id.eq_ignore_ascii_case(tid_no_at)
                || (!c.label.is_empty() && c.label.eq_ignore_ascii_case(tid))
        });

        if let Some(hit) = found {
            let cx =
                (hit.frame.x + hit.frame.w * 0.5).clamp(0.0, f64::from(viewport_width_pt.max(1)));
            let cy =
                (hit.frame.y + hit.frame.h * 0.5).clamp(0.0, f64::from(viewport_height_pt.max(1)));

            let mut adjusted = base_gesture.clone();
            if let (Some(orig_x), Some(orig_ex)) = (base_gesture.x, base_gesture.end_x) {
                let dx = (orig_ex - orig_x) * f64::from(viewport_width_pt.max(1));
                adjusted.end_x_pt = Some((cx + dx).clamp(0.0, f64::from(viewport_width_pt.max(1))));
            }
            if let (Some(orig_y), Some(orig_ey)) = (base_gesture.y, base_gesture.end_y) {
                let dy = (orig_ey - orig_y) * f64::from(viewport_height_pt.max(1));
                adjusted.end_y_pt =
                    Some((cy + dy).clamp(0.0, f64::from(viewport_height_pt.max(1))));
            }
            adjusted.x_pt = Some(cx);
            adjusted.y_pt = Some(cy);

            let mapped =
                map_gesture_to_simulator_points(&adjusted, viewport_width_pt, viewport_height_pt)?;
            let eff_id = if !hit.ax_id.is_empty() {
                hit.ax_id.clone()
            } else {
                hit.id.clone()
            };
            return Ok((
                mapped,
                "accessibility_id".to_string(),
                Some(BroadcastHitElement {
                    id: eff_id,
                    role: hit.role.clone(),
                    label: hit.label.clone(),
                    frame: hit.frame,
                }),
            ));
        }
    }

    let mapped =
        map_gesture_to_simulator_points(base_gesture, viewport_width_pt, viewport_height_pt)?;
    let resolved_by = if clean_target.is_some() {
        "normalized_fallback".to_string()
    } else {
        "normalized_coords".to_string()
    };

    let vw = f64::from(viewport_width_pt.max(1));
    let vh = f64::from(viewport_height_pt.max(1));
    let px = mapped.start_x_pt;
    let py = mapped.start_y_pt;

    let hit = candidates
        .iter()
        .filter(|c| {
            !is_root_backdrop_candidate(c, vw, vh)
                && px >= c.frame.x
                && px <= c.frame.x + c.frame.w
                && py >= c.frame.y
                && py <= c.frame.y + c.frame.h
        })
        // Smallest area (or deepest child on tie) wins hit-testing
        .min_by(|a, b| {
            let area_a = a.frame.w * a.frame.h;
            let area_b = b.frame.w * b.frame.h;
            area_a
                .partial_cmp(&area_b)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.depth.cmp(&a.depth))
        })
        .map(|c| BroadcastHitElement {
            id: if !c.ax_id.is_empty() {
                c.ax_id.clone()
            } else {
                c.id.clone()
            },
            role: c.role.clone(),
            label: c.label.clone(),
            frame: c.frame,
        });

    Ok((mapped, resolved_by, hit))
}

/// Evaluate cross-node hit consistency and mark `hit_mismatch` on divergent nodes.
pub fn annotate_hit_mismatches(
    receipts: &mut [BroadcastNodeReceipt],
    target_accessibility_id: Option<&str>,
) -> bool {
    if receipts.len() <= 1 {
        return false;
    }

    let mut keys: BTreeSet<String> = BTreeSet::new();
    let mut missing_hit = false;
    for r in receipts.iter() {
        match r.hit_element {
            Some(ref h) => {
                keys.insert(h.identity_key());
            }
            None => {
                missing_hit = true;
            }
        }
    }

    let expected_tid = target_accessibility_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix('@').unwrap_or(s).to_ascii_lowercase());

    let any_mismatch = if let Some(ref tid) = expected_tid {
        let mut mismatch = false;
        for r in receipts.iter_mut() {
            let matches_tid = r.resolved_by == "accessibility_id"
                || r.hit_element.as_ref().is_some_and(|h| {
                    h.id.to_ascii_lowercase() == *tid || h.label.to_ascii_lowercase() == *tid
                });
            if !matches_tid {
                r.hit_mismatch = true;
                mismatch = true;
            }
        }
        mismatch || keys.len() > 1
    } else {
        keys.len() > 1 || (missing_hit && !keys.is_empty())
    };

    if any_mismatch && expected_tid.is_none() {
        let majority = receipts.first().and_then(|r| {
            r.hit_element
                .as_ref()
                .map(BroadcastHitElement::identity_key)
        });
        for r in receipts.iter_mut() {
            let k = r
                .hit_element
                .as_ref()
                .map(BroadcastHitElement::identity_key);
            if k != majority {
                r.hit_mismatch = true;
            }
        }
    }

    any_mismatch
}

/// Stitch a crisp horizontal side-by-side comparison strip PNG from per-node post-gesture PNGs
/// and persist it atomically at `<canvas_dir>/broadcast/latest_strip.png`.
pub fn compose_and_persist_broadcast_strip(
    canvas_dir: &Path,
    panels: &[(BroadcastNodeReceipt, Option<Vec<u8>>)],
) -> Result<(Option<PathBuf>, u32, u32)> {
    let mut decoded: Vec<(&BroadcastNodeReceipt, RgbaImage)> = Vec::new();
    for (rec, maybe_png) in panels {
        if let Some(bytes) = maybe_png
            && let Ok(img) = decode_png_rgba(bytes)
        {
            decoded.push((rec, img));
        }
    }
    if decoded.is_empty() {
        return Ok((None, 0, 0));
    }

    let total_panels_w: u32 = decoded.iter().map(|(_, im)| im.width.max(180)).sum();
    let max_panel_h: u32 = decoded
        .iter()
        .map(|(_, im)| im.height + MATRIX_HEADER_HEIGHT_PX)
        .max()
        .unwrap_or(MATRIX_HEADER_HEIGHT_PX);

    let strip_w = MATRIX_OUTER_PAD_PX * 2
        + total_panels_w
        + MATRIX_CELL_GAP_PX * (decoded.len().saturating_sub(1) as u32);
    let strip_h = MATRIX_OUTER_PAD_PX * 2 + max_panel_h;

    let mut strip = RgbaImage {
        width: strip_w,
        height: strip_h,
        pixels: [15u8, 17, 23, 255].repeat((strip_w as usize) * (strip_h as usize)),
    };

    let mut cur_x = MATRIX_OUTER_PAD_PX;
    let cur_y = MATRIX_OUTER_PAD_PX;

    for (rec, mut img) in decoded {
        // Highlight gesture target coordinate on each panel
        let gx = rec.mapped_gesture.start_x_pt.round().max(0.0) as u32;
        let gy = rec.mapped_gesture.start_y_pt.round().max(0.0) as u32;
        let marker_col = if rec.hit_mismatch {
            [239, 68, 68, 255]
        } else {
            [14, 165, 233, 255]
        };
        let half = 8u32;
        draw_rect_outline(
            &mut img,
            gx.saturating_sub(half),
            gy.saturating_sub(half),
            half * 2,
            half * 2,
            2,
            marker_col,
        );

        let slot_w = img.width.max(180);
        let slot_h = img.height + MATRIX_HEADER_HEIGHT_PX;
        fill_rect_rgba(
            &mut strip,
            cur_x,
            cur_y,
            slot_w,
            MATRIX_HEADER_HEIGHT_PX,
            [30, 34, 45, 255],
        );

        let title = format!(
            "{} {}x{}",
            rec.node_label,
            rec.mapped_gesture.viewport_width_pt,
            rec.mapped_gesture.viewport_height_pt
        );
        draw_bitmap_text(
            &mut strip,
            cur_x + 8,
            cur_y + 10,
            &title,
            2,
            [248, 250, 252, 255],
        );

        let (badge, badge_col) = if rec.hit_mismatch {
            ("MISMATCH", [220, 38, 38, 255])
        } else {
            ("SYNC", [22, 163, 74, 255])
        };
        let bw = bitmap_text_width_px(badge, 1) + 10;
        if slot_w > bw + 16 {
            let bx = cur_x + slot_w - bw - 6;
            fill_rect_rgba(&mut strip, bx, cur_y + 8, bw, 18, badge_col);
            draw_bitmap_text(
                &mut strip,
                bx + 5,
                cur_y + 13,
                badge,
                1,
                [255, 255, 255, 255],
            );
        }

        blit_rgba(&mut strip, &img, cur_x, cur_y + MATRIX_HEADER_HEIGHT_PX);
        draw_rect_outline(&mut strip, cur_x, cur_y, slot_w, slot_h, 1, marker_col);

        cur_x += slot_w + MATRIX_CELL_GAP_PX;
    }

    let png_bytes = encode_png_rgba(&strip)?;
    let bcast_dir = canvas_dir.join("broadcast");
    fs::create_dir_all(&bcast_dir)
        .with_context(|| format!("creating broadcast dir {}", bcast_dir.display()))?;
    write_file_atomically_nofollow(&bcast_dir, "latest_strip.png", &png_bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((Some(bcast_dir.join("latest_strip.png")), strip_w, strip_h))
}

/// Read the most recent horizontal broadcast comparison strip PNG.
pub fn read_latest_broadcast_strip_png(canvas_dir: &Path) -> Result<Vec<u8>> {
    let p = canvas_dir.join("broadcast").join("latest_strip.png");
    if !p.is_file() {
        bail!("no gesture broadcast comparison strip has been captured yet");
    }
    read_regular_file_nofollow_bounded(&p, 32 * 1024 * 1024).map_err(|e| anyhow::anyhow!("{e}"))
}
