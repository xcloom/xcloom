use super::{
    default_true, DEFAULT_PIXEL_THRESHOLD, DIFF_UI_MASK_BORDER_RGBA, DIFF_UI_PANEL_GAP_PX,
    DIFF_UI_PANEL_HEADER_PX, DIFF_UI_PANEL_PAD_PX, MAX_DIFF_IMAGE_PIXELS,
};
use crate::diff_ui_baseline::{IgnoreRegionRect, ResolvedIgnoreRegion};
use crate::matrix_act::{
    bitmap_text_width_px, blit_rgba, draw_bitmap_text, draw_rect_outline, fill_rect_rgba,
    MATRIX_CELL_GAP_PX, MATRIX_HEADER_HEIGHT_PX, MATRIX_OUTER_PAD_PX,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};

const MASK_FILL_TINT_RGB: [u8; 3] = [100, 116, 139];
const MASK_HATCH_STRIPE_RGB: [u8; 3] = [180, 192, 208];

fn default_pixel_threshold() -> u8 {
    DEFAULT_PIXEL_THRESHOLD
}

fn default_annotation_scale() -> f64 {
    1.0
}

/// Rectangular highlight drawn on the `Head` panel for a newly introduced layout issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IssueAnnotationRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Options controlling pixel-level PNG comparison and 3-panel rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PixelDiffOptions {
    /// Per-channel absolute difference threshold (`0..=255`, default `6`).
    #[serde(default = "default_pixel_threshold")]
    pub pixel_threshold: u8,
    /// When `true`, renders the 3-panel PNG (`Base | Diff Heatmap | Head`) into `panel_png`.
    #[serde(default = "default_true")]
    pub render_composite: bool,
    /// Optional short label rendered on the 3-panel header bar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_label: Option<String>,
    /// Newly introduced layout issue rectangles drawn as vivid red boxes on the `Head` panel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_issue_rects: Vec<IssueAnnotationRect>,
    /// Scale multiplier converting `new_issue_rects` into `Head` image pixels (default `1.0`).
    #[serde(default = "default_annotation_scale")]
    pub annotation_scale: f64,
}

impl Default for PixelDiffOptions {
    fn default() -> Self {
        Self {
            pixel_threshold: DEFAULT_PIXEL_THRESHOLD,
            render_composite: true,
            state_label: None,
            new_issue_rects: Vec::new(),
            annotation_scale: 1.0,
        }
    }
}

/// Pixel-level comparison summary and optional 3-panel PNG for a single UI trait state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateVisualDiff {
    pub base_width: u32,
    pub base_height: u32,
    pub head_width: u32,
    pub head_height: u32,
    pub compared_width: u32,
    pub compared_height: u32,
    pub size_mismatch: bool,
    pub pixel_threshold: u8,
    pub total_pixels: u64,
    pub changed_pixels: u64,
    pub changed_percent: f64,
    pub max_channel_delta: u8,
    pub mean_rgb_delta: f64,
    /// Inclusive `[min_x, min_y, max_x, max_y]` bounding box of all changed pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_bbox: Option<[u32; 4]>,
    /// Exact count of unique pixels excluded from comparison by active ignore regions.
    #[serde(default)]
    pub masked_pixels: u64,
    /// Human-readable labels of ignore regions applied to this frame.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_ignore_regions: Vec<String>,
    pub base_sha256: String,
    pub head_sha256: String,
    pub annotated_issues_count: usize,
    /// Rendered 3-panel PNG (`Base | Diff Heatmap | Head`), omitted from JSON payloads.
    #[serde(skip_serializing, default)]
    pub panel_png: Vec<u8>,
}

fn pad_rgba_for_display(src: &RgbaImage, target_w: u32, target_h: u32) -> RgbaImage {
    if src.width == target_w && src.height == target_h {
        return src.clone();
    }
    let mut dst = RgbaImage {
        width: target_w,
        height: target_h,
        pixels: [24u8, 28, 38, 255].repeat((target_w as usize) * (target_h as usize)),
    };
    blit_rgba(&mut dst, src, 0, 0);
    // Draw a subtle border showing the original frame edge inside the padded canvas.
    draw_rect_outline(&mut dst, 0, 0, src.width, src.height, 1, [71, 85, 105, 255]);
    dst
}

fn heatmap_color_for_delta(dmax: u8) -> [u8; 4] {
    let t = (f32::from(dmax) / 255.0).clamp(0.25, 1.0);
    let r = (210.0 + 45.0 * t).round().clamp(0.0, 255.0) as u8;
    let g = (96.0 * (1.0 - t * 0.85)).round().clamp(0.0, 255.0) as u8;
    let b = (196.0 * (1.0 - t * 0.65)).round().clamp(0.0, 255.0) as u8;
    [r, g, b, 255]
}

fn dimmed_gray_rgba(r: u8, g: u8, b: u8) -> [u8; 4] {
    let luma = ((u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29) >> 8) as u8;
    let dimmed = ((u16::from(luma) * 35) / 100) as u8 + 18;
    [dimmed, dimmed, dimmed, 255]
}

fn blend_rgb_over(bg: [u8; 4], fg: [u8; 3], alpha_pct: u16) -> [u8; 4] {
    let inv = 100u16.saturating_sub(alpha_pct);
    let r = ((u16::from(bg[0]) * inv + u16::from(fg[0]) * alpha_pct) / 100) as u8;
    let g = ((u16::from(bg[1]) * inv + u16::from(fg[1]) * alpha_pct) / 100) as u8;
    let b = ((u16::from(bg[2]) * inv + u16::from(fg[2]) * alpha_pct) / 100) as u8;
    [r, g, b, 255]
}

fn masked_hatch_rgba(base_rgb: Option<(u8, u8, u8)>, x: u32, y: u32) -> [u8; 4] {
    let bg = match base_rgb {
        Some((br, bg, bb)) => dimmed_gray_rgba(br, bg, bb),
        None => [18, 20, 26, 255],
    };
    if (x.wrapping_add(y)) % 6 < 2 {
        blend_rgb_over(bg, MASK_HATCH_STRIPE_RGB, 58)
    } else {
        blend_rgb_over(bg, MASK_FILL_TINT_RGB, 30)
    }
}

struct FrameMaskPlan {
    bitmap: Vec<bool>,
    resolved: Vec<ResolvedIgnoreRegion>,
    masked_pixels: u64,
    active_labels: Vec<String>,
}

fn build_mask_bitmap(
    comp_w: u32,
    comp_h: u32,
    state_label: Option<&str>,
    ignore_regions: &[IgnoreRegionRect],
) -> Result<FrameMaskPlan> {
    let mut resolved = Vec::new();
    let mut active_labels = Vec::new();
    for rect in ignore_regions {
        rect.validate()?;
        if !rect.applies_to_state(state_label) {
            continue;
        }
        if let Some(px_rect) = rect.resolve_to_pixel_rect(comp_w, comp_h) {
            if !active_labels.contains(&px_rect.label) {
                active_labels.push(px_rect.label.clone());
            }
            resolved.push(px_rect);
        }
    }

    if resolved.is_empty() {
        return Ok(FrameMaskPlan {
            bitmap: Vec::new(),
            resolved,
            masked_pixels: 0,
            active_labels,
        });
    }

    let comp_w_usize = comp_w as usize;
    let total = comp_w_usize.saturating_mul(comp_h as usize);
    let mut bitmap = vec![false; total];
    let mut masked_pixels: u64 = 0;

    for r in &resolved {
        let y_end = r.y.saturating_add(r.height).min(comp_h);
        let x_end = r.x.saturating_add(r.width).min(comp_w);
        for y in r.y..y_end {
            let row_offset = (y as usize) * comp_w_usize;
            for x in r.x..x_end {
                let idx = row_offset + (x as usize);
                if !bitmap[idx] {
                    bitmap[idx] = true;
                    masked_pixels += 1;
                }
            }
        }
    }

    Ok(FrameMaskPlan {
        bitmap,
        resolved,
        masked_pixels,
        active_labels,
    })
}

fn annotate_head_panel(
    head_img: &mut RgbaImage,
    rects: &[IssueAnnotationRect],
    scale: f64,
) -> usize {
    let eff_scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let mut drawn = 0usize;
    for rect in rects {
        if !rect.x.is_finite() || !rect.y.is_finite() || !rect.w.is_finite() || !rect.h.is_finite()
        {
            continue;
        }
        let sx = (rect.x * eff_scale).round().max(0.0) as u32;
        let sy = (rect.y * eff_scale).round().max(0.0) as u32;
        if sx >= head_img.width || sy >= head_img.height {
            continue;
        }
        let sw = (rect.w * eff_scale)
            .round()
            .max(4.0)
            .min(f64::from(head_img.width - sx)) as u32;
        let sh = (rect.h * eff_scale)
            .round()
            .max(4.0)
            .min(f64::from(head_img.height - sy)) as u32;
        if sw == 0 || sh == 0 {
            continue;
        }
        draw_rect_outline(head_img, sx, sy, sw, sh, 2, [239, 36, 48, 255]);
        drawn += 1;
    }
    drawn
}

fn render_three_panel_png(
    base_panel: &RgbaImage,
    diff_panel: &RgbaImage,
    head_panel: &RgbaImage,
    changed_percent: f64,
    size_mismatch: bool,
    annotated_issues_count: usize,
) -> Result<Vec<u8>> {
    let panel_w = base_panel.width.max(1);
    let panel_h = base_panel.height.max(1);
    let slot_w = panel_w.max(96);
    let slot_h = panel_h + DIFF_UI_PANEL_HEADER_PX;

    let comp_w = DIFF_UI_PANEL_PAD_PX * 2 + slot_w * 3 + DIFF_UI_PANEL_GAP_PX * 2;
    let comp_h = DIFF_UI_PANEL_PAD_PX * 2 + slot_h;

    let mut canvas = RgbaImage {
        width: comp_w,
        height: comp_h,
        pixels: [15u8, 17, 23, 255].repeat((comp_w as usize) * (comp_h as usize)),
    };

    let diff_badge = if size_mismatch {
        format!("RESIZED {changed_percent:.1}%")
    } else {
        format!("{changed_percent:.2}%")
    };
    let head_badge = if annotated_issues_count > 0 {
        Some(format!("NEW:{annotated_issues_count}"))
    } else {
        None
    };

    let panels: [(&str, Option<String>, [u8; 4], &RgbaImage); 3] = [
        ("BASE", None, [51, 65, 85, 255], base_panel),
        (
            "DIFF",
            Some(diff_badge),
            if changed_percent > 0.0 {
                [219, 39, 119, 255]
            } else {
                [51, 65, 85, 255]
            },
            diff_panel,
        ),
        (
            "HEAD",
            head_badge,
            if annotated_issues_count > 0 {
                [239, 36, 48, 255]
            } else {
                [51, 65, 85, 255]
            },
            head_panel,
        ),
    ];

    for (idx, (title, badge, border_col, img)) in panels.iter().enumerate() {
        let cur_x = DIFF_UI_PANEL_PAD_PX + (idx as u32) * (slot_w + DIFF_UI_PANEL_GAP_PX);
        let cur_y = DIFF_UI_PANEL_PAD_PX;
        fill_rect_rgba(
            &mut canvas,
            cur_x,
            cur_y,
            slot_w,
            DIFF_UI_PANEL_HEADER_PX,
            [30, 34, 45, 255],
        );
        draw_bitmap_text(
            &mut canvas,
            cur_x + 6,
            cur_y + 8,
            title,
            1,
            [248, 250, 252, 255],
        );
        if let Some(btxt) = badge {
            let bw = bitmap_text_width_px(btxt, 1) + 8;
            if slot_w > bw + 36 {
                let bx = cur_x + slot_w - bw - 4;
                let bg = if idx == 2 && annotated_issues_count > 0 {
                    [220, 38, 38, 255]
                } else if changed_percent > 0.0 {
                    [190, 24, 93, 255]
                } else {
                    [22, 163, 74, 255]
                };
                fill_rect_rgba(&mut canvas, bx, cur_y + 4, bw, 16, bg);
                draw_bitmap_text(
                    &mut canvas,
                    bx + 4,
                    cur_y + 8,
                    btxt,
                    1,
                    [255, 255, 255, 255],
                );
            }
        }
        blit_rgba(&mut canvas, img, cur_x, cur_y + DIFF_UI_PANEL_HEADER_PX);
        draw_rect_outline(&mut canvas, cur_x, cur_y, slot_w, slot_h, 1, *border_col);
    }

    encode_png_rgba(&canvas)
}

/// Compare two real PNG frames pixel-by-pixel, handling dimension mismatch cleanly by padding to
/// `(max_w, max_h)`, and render a 3-panel annotated PNG (`Base | Diff Heatmap | Head`).
pub fn compare_png_frames(
    base_png: &[u8],
    head_png: &[u8],
    opts: &PixelDiffOptions,
) -> Result<StateVisualDiff> {
    compare_png_frames_with_masks(base_png, head_png, opts, &[])
}

/// Compare two real PNG frames pixel-by-pixel while excluding pixels inside `ignore_regions`.
///
/// Masked pixels do not contribute to `changed_pixels`, `changed_percent`, `max_channel_delta`,
/// `mean_rgb_delta`, or `changed_bbox`, and are rendered on the center `Diff` panel with a
/// translucent gray diagonal hatch and crisp slate outline so reviewers can inspect every mask.
pub fn compare_png_frames_with_masks(
    base_png: &[u8],
    head_png: &[u8],
    opts: &PixelDiffOptions,
    ignore_regions: &[IgnoreRegionRect],
) -> Result<StateVisualDiff> {
    let base = decode_png_rgba(base_png).context("decoding base PNG frame")?;
    let head = decode_png_rgba(head_png).context("decoding head PNG frame")?;

    let comp_w = base.width.max(head.width);
    let comp_h = base.height.max(head.height);
    let total_pixels = u64::from(comp_w).saturating_mul(u64::from(comp_h));
    if total_pixels == 0 || total_pixels > MAX_DIFF_IMAGE_PIXELS {
        bail!(
            "compared PNG dimensions {}x{} ({total_pixels} pixels) exceed supported bounds",
            comp_w,
            comp_h
        );
    }
    let size_mismatch = base.width != head.width || base.height != head.height;

    let mask_plan = build_mask_bitmap(comp_w, comp_h, opts.state_label.as_deref(), ignore_regions)?;
    let mask_bitmap = mask_plan.bitmap;
    let resolved_masks = mask_plan.resolved;
    let masked_pixels = mask_plan.masked_pixels;
    let active_ignore_regions = mask_plan.active_labels;
    let has_mask = !mask_bitmap.is_empty();

    let mut diff_pixels = if opts.render_composite {
        vec![0u8; (total_pixels as usize) * 4]
    } else {
        Vec::new()
    };

    let mut changed_pixels: u64 = 0;
    let mut max_channel_delta: u8 = 0;
    let mut rgb_delta_sum: u128 = 0;
    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;

    let base_w = base.width as usize;
    let head_w = head.width as usize;
    let comp_w_usize = comp_w as usize;

    for y in 0..comp_h {
        let y_usize = y as usize;
        let y_in_base = y < base.height;
        let y_in_head = y < head.height;
        for x in 0..comp_w {
            let x_usize = x as usize;
            let pixel_idx = y_usize * comp_w_usize + x_usize;
            let in_base = y_in_base && x < base.width;
            let in_head = y_in_head && x < head.width;

            if has_mask && mask_bitmap[pixel_idx] {
                if opts.render_composite {
                    let base_rgb = if in_base {
                        let bp = (y_usize * base_w + x_usize) * 4;
                        Some((base.pixels[bp], base.pixels[bp + 1], base.pixels[bp + 2]))
                    } else {
                        None
                    };
                    let dp = pixel_idx * 4;
                    let px = masked_hatch_rgba(base_rgb, x, y);
                    diff_pixels[dp..dp + 4].copy_from_slice(&px);
                }
                continue;
            }

            let (dmax, rgb_sum, base_rgb) = if in_base && in_head {
                let bp = (y_usize * base_w + x_usize) * 4;
                let hp = (y_usize * head_w + x_usize) * 4;
                let br = base.pixels[bp];
                let bg = base.pixels[bp + 1];
                let bb = base.pixels[bp + 2];
                let ba = base.pixels[bp + 3];
                let dr = br.abs_diff(head.pixels[hp]);
                let dg = bg.abs_diff(head.pixels[hp + 1]);
                let db = bb.abs_diff(head.pixels[hp + 2]);
                let da = ba.abs_diff(head.pixels[hp + 3]);
                let dm = dr.max(dg).max(db).max(da);
                let rsum = u128::from(dr) + u128::from(dg) + u128::from(db);
                (dm, rsum, Some((br, bg, bb)))
            } else {
                let base_rgb = if in_base {
                    let bp = (y_usize * base_w + x_usize) * 4;
                    Some((base.pixels[bp], base.pixels[bp + 1], base.pixels[bp + 2]))
                } else {
                    None
                };
                // Out-of-bounds mismatch pixel counts at full channel delta.
                (255u8, 255u128 * 3, base_rgb)
            };

            if dmax > max_channel_delta {
                max_channel_delta = dmax;
            }
            rgb_delta_sum += rgb_sum;

            let is_changed = dmax > opts.pixel_threshold;
            if is_changed {
                changed_pixels += 1;
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }

            if opts.render_composite {
                let dp = pixel_idx * 4;
                let px = if is_changed {
                    heatmap_color_for_delta(dmax)
                } else if let Some((br, bg, bb)) = base_rgb {
                    dimmed_gray_rgba(br, bg, bb)
                } else {
                    [18, 20, 26, 255]
                };
                diff_pixels[dp..dp + 4].copy_from_slice(&px);
            }
        }
    }

    let unmasked_pixels = total_pixels.saturating_sub(masked_pixels);
    let (changed_percent, mean_rgb_delta) = if unmasked_pixels == 0 {
        (0.0, 0.0)
    } else {
        (
            (changed_pixels as f64 / unmasked_pixels as f64) * 100.0,
            (rgb_delta_sum as f64) / (3.0 * unmasked_pixels as f64),
        )
    };
    let changed_bbox = (changed_pixels > 0).then_some([min_x, min_y, max_x, max_y]);

    let base_sha256 = hex::encode(Sha256::digest(base_png));
    let head_sha256 = hex::encode(Sha256::digest(head_png));

    let (panel_png, annotated_issues_count) = if opts.render_composite {
        let base_display = pad_rgba_for_display(&base, comp_w, comp_h);
        let mut head_display = pad_rgba_for_display(&head, comp_w, comp_h);
        let drawn = annotate_head_panel(
            &mut head_display,
            &opts.new_issue_rects,
            opts.annotation_scale,
        );
        let mut diff_display = RgbaImage {
            width: comp_w,
            height: comp_h,
            pixels: diff_pixels,
        };
        for mask_rect in &resolved_masks {
            draw_rect_outline(
                &mut diff_display,
                mask_rect.x,
                mask_rect.y,
                mask_rect.width,
                mask_rect.height,
                1,
                DIFF_UI_MASK_BORDER_RGBA,
            );
        }
        let encoded = render_three_panel_png(
            &base_display,
            &diff_display,
            &head_display,
            changed_percent,
            size_mismatch,
            drawn,
        )?;
        (encoded, drawn)
    } else {
        (Vec::new(), 0)
    };

    Ok(StateVisualDiff {
        base_width: base.width,
        base_height: base.height,
        head_width: head.width,
        head_height: head.height,
        compared_width: comp_w,
        compared_height: comp_h,
        size_mismatch,
        pixel_threshold: opts.pixel_threshold,
        total_pixels,
        changed_pixels,
        changed_percent,
        max_channel_delta,
        mean_rgb_delta,
        changed_bbox,
        masked_pixels,
        active_ignore_regions,
        base_sha256,
        head_sha256,
        annotated_issues_count,
        panel_png,
    })
}

/// Input cell stitched by [`compose_diff_ui_matrix_png`].
#[derive(Debug, Clone)]
pub struct StateDiffCompositeInput {
    pub state_id: String,
    pub label: String,
    pub panel_png: Vec<u8>,
    pub changed_percent: f64,
    pub new_layout_issues: usize,
    pub size_mismatch: bool,
}

/// Stitch 1..N state diff panels (e.g. 4-state `Compact Light`, `Standard Light`, `Dark`,
/// `Dark + AX-XXXL`) into a single crisp `2x2` (or `2xR`) PR composite PNG.
///
/// Never substitutes a blank or fabricated frame: every input must contain valid decodable PNG
/// bytes.
pub fn compose_diff_ui_matrix_png(states: &[StateDiffCompositeInput]) -> Result<Vec<u8>> {
    if states.is_empty() {
        bail!("cannot compose diff-ui matrix PNG from 0 states");
    }

    let mut decoded: Vec<(&StateDiffCompositeInput, RgbaImage)> = Vec::with_capacity(states.len());
    for st in states {
        if st.panel_png.is_empty() {
            bail!(
                "diff-ui matrix state '{}' ({}) has empty panel PNG bytes",
                st.state_id,
                st.label
            );
        }
        let img = decode_png_rgba(&st.panel_png).with_context(|| {
            format!(
                "decoding diff-ui panel PNG for state '{}' ({})",
                st.state_id, st.label
            )
        })?;
        decoded.push((st, img));
    }

    let cols = if decoded.len() == 1 { 1usize } else { 2usize };
    let rows = decoded.len().div_ceil(cols);

    let mut col_widths = vec![0u32; cols];
    let mut row_heights = vec![0u32; rows];
    for (idx, (_, img)) in decoded.iter().enumerate() {
        let c = idx % cols;
        let r = idx / cols;
        col_widths[c] = col_widths[c].max(img.width.max(220));
        row_heights[r] = row_heights[r].max(img.height + MATRIX_HEADER_HEIGHT_PX);
    }

    let comp_w = MATRIX_OUTER_PAD_PX * 2
        + col_widths.iter().sum::<u32>()
        + MATRIX_CELL_GAP_PX * (cols.saturating_sub(1) as u32);
    let comp_h = MATRIX_OUTER_PAD_PX * 2
        + row_heights.iter().sum::<u32>()
        + MATRIX_CELL_GAP_PX * (rows.saturating_sub(1) as u32);

    if u64::from(comp_w).saturating_mul(u64::from(comp_h)) > MAX_DIFF_IMAGE_PIXELS {
        bail!(
            "composed diff-ui matrix PNG {}x{} exceeds pixel safety cap",
            comp_w,
            comp_h
        );
    }

    let mut canvas = RgbaImage {
        width: comp_w,
        height: comp_h,
        pixels: [11u8, 13, 18, 255].repeat((comp_w as usize) * (comp_h as usize)),
    };

    let mut cur_y = MATRIX_OUTER_PAD_PX;
    for (r, &rh) in row_heights.iter().enumerate() {
        let mut cur_x = MATRIX_OUTER_PAD_PX;
        for (c, &cw) in col_widths.iter().enumerate() {
            let idx = r * cols + c;
            if let Some((st, img)) = decoded.get(idx) {
                let slot_w = img.width.max(220).min(cw);
                let slot_h = img.height + MATRIX_HEADER_HEIGHT_PX;

                fill_rect_rgba(
                    &mut canvas,
                    cur_x,
                    cur_y,
                    slot_w,
                    MATRIX_HEADER_HEIGHT_PX,
                    [24, 28, 38, 255],
                );
                draw_bitmap_text(
                    &mut canvas,
                    cur_x + 8,
                    cur_y + 10,
                    &st.label,
                    2,
                    [248, 250, 252, 255],
                );

                let (badge_txt, badge_bg) = if st.new_layout_issues > 0 {
                    (
                        format!("REGRESSIONS:{}", st.new_layout_issues),
                        [220, 38, 38, 255],
                    )
                } else if st.size_mismatch {
                    (
                        format!("RESIZED {:.1}%", st.changed_percent),
                        [217, 119, 6, 255],
                    )
                } else if st.changed_percent == 0.0 {
                    ("0.00%".to_string(), [22, 163, 74, 255])
                } else {
                    (format!("{:.2}%", st.changed_percent), [2, 132, 199, 255])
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

                blit_rgba(&mut canvas, img, cur_x, cur_y + MATRIX_HEADER_HEIGHT_PX);

                let border_col = if st.new_layout_issues > 0 {
                    [239, 68, 68, 255]
                } else if st.size_mismatch {
                    [217, 119, 6, 255]
                } else {
                    [51, 65, 85, 255]
                };
                draw_rect_outline(&mut canvas, cur_x, cur_y, slot_w, slot_h, 1, border_col);
            }
            cur_x += cw + MATRIX_CELL_GAP_PX;
        }
        cur_y += rh + MATRIX_CELL_GAP_PX;
    }

    encode_png_rgba(&canvas)
}
