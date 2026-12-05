//! Secure-screen detection and the wireframe PNG drawn from a UI tree when iOS blocks capture.

#![allow(clippy::chunks_exact_to_as_chunks)]

use crate::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use crate::tree::UiTreeSnapshot;
use anyhow::Result;

pub(super) fn is_secure_masked_blank_png(png_bytes: &[u8]) -> bool {
    let Ok(img) = decode_png_rgba(png_bytes) else {
        return true;
    };
    if img.pixels.is_empty() {
        return true;
    }
    // Sample every 16th pixel: if 100% of RGB channels are <= 2, iOS replaced the screen with a black DRM/Secure mask!
    let mut non_black = 0usize;
    for px in img.pixels.chunks_exact(4).step_by(16) {
        if px[0] > 2 || px[1] > 2 || px[2] > 2 {
            non_black += 1;
            if non_black >= 3 {
                return false;
            }
        }
    }
    true
}

fn put_px(img: &mut RgbaImage, x: i32, y: i32, rgba: [u8; 4]) {
    if x < 0 || y < 0 || x >= img.width as i32 || y >= img.height as i32 {
        return;
    }
    let idx = ((y as u32 * img.width + x as u32) * 4) as usize;
    img.pixels[idx..idx + 4].copy_from_slice(&rgba);
}

fn draw_rect_outline(
    img: &mut RgbaImage,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    thickness: i32,
    rgba: [u8; 4],
) {
    if w <= 1 || h <= 1 {
        return;
    }
    for t in 0..thickness {
        for cx in (x + t)..(x + w - t) {
            put_px(img, cx, y + t, rgba);
            put_px(img, cx, y + h - 1 - t, rgba);
        }
        for cy in (y + t)..(y + h - t) {
            put_px(img, x + t, cy, rgba);
            put_px(img, x + w - 1 - t, cy, rgba);
        }
    }
}

fn fill_rect(img: &mut RgbaImage, x: i32, y: i32, w: i32, h: i32, rgba: [u8; 4]) {
    let x0 = x.max(0);
    let y0 = y.max(0);
    let x1 = (x + w).min(img.width as i32);
    let y1 = (y + h).min(img.height as i32);
    for cy in y0..y1 {
        for cx in x0..x1 {
            put_px(img, cx, cy, rgba);
        }
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'e' | 'E' => [
            0b11111, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000, 0b11111,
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
            0b10010, 0b10010, 0b10010, 0b11111, 0b00010, 0b00010, 0b00010,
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
        '*' => [
            0b00100, 0b10101, 0b01110, 0b11111, 0b01110, 0b10101, 0b00100,
        ],
        _ => [0b00000; 7],
    }
}

fn draw_tag_text(img: &mut RgbaImage, mut x: i32, y: i32, text: &str, rgba: [u8; 4]) {
    for ch in text.chars() {
        let rows = glyph_5x7(ch);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits >> (4 - rx)) & 1 == 1 {
                    put_px(img, x + rx, y + ry as i32, rgba);
                }
            }
        }
        x += 6;
    }
}

/// Render a deterministic pure-Rust semantic Wireframe PNG when iOS blocks screenshots
/// on password, Apple Pay, or FairPlay-protected sheets!
pub fn render_wireframe_png(snap: &UiTreeSnapshot) -> Result<Vec<u8>> {
    let w = (snap.viewport_width.round() as u32).clamp(160, 1920);
    let h = (snap.viewport_height.round() as u32).clamp(160, 1920);
    let mut img = RgbaImage {
        width: w,
        height: h,
        pixels: vec![0u8; (w * h * 4) as usize],
    };
    // Slate-950 background `#0f172a`
    for px in img.pixels.chunks_exact_mut(4) {
        px.copy_from_slice(&[15, 23, 42, 255]);
    }
    draw_rect_outline(&mut img, 0, 0, w as i32, h as i32, 2, [51, 65, 85, 255]);

    for el in &snap.elements {
        let ex = el.x.round() as i32;
        let ey = el.y.round() as i32;
        let ew = (el.width.round() as i32).max(4);
        let eh = (el.height.round() as i32).max(4);

        let (fill, stroke) = if el.role == "SecureTextField" {
            ([69, 26, 3, 255], [245, 158, 11, 255]) // Amber secure input highlight
        } else if el.focused {
            ([6, 78, 59, 255], [16, 185, 129, 255]) // Emerald focus ring
        } else if !el.enabled {
            ([30, 41, 59, 255], [100, 116, 139, 255]) // Muted disabled
        } else if el.is_interactive_control() {
            ([23, 37, 84, 255], [59, 130, 246, 255]) // Interactive blue
        } else {
            ([30, 41, 59, 255], [148, 163, 184, 255]) // Neutral semantic text/container
        };

        fill_rect(&mut img, ex, ey, ew, eh, fill);
        let border_w = if el.focused { 3 } else { 1 };
        draw_rect_outline(&mut img, ex, ey, ew, eh, border_w, stroke);

        let tag = if el.role == "SecureTextField" {
            format!("{}*", el.ref_id)
        } else {
            el.ref_id.clone()
        };
        draw_tag_text(&mut img, ex + 3, ey + 3, &tag, [248, 250, 252, 255]);
    }

    encode_png_rgba(&img)
}
