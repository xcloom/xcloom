use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufWriter, Cursor};
use std::path::{Path, PathBuf};
use xcloom_core::plist_ext::read_plist_preserving_format;

/// PNG `tEXt` chunk keyword used to record idempotent badge application (`XCLoomBadge=<label>`).
pub const BADGE_TEXT_CHUNK_KEYWORD: &str = "XCLoomBadge";

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
const MAX_BADGE_DIMENSION: u32 = 8_192;
const MAX_BADGE_PIXELS: u64 = 33_554_432; // 32 megapixels
const MAX_BADGE_DECODED_BYTES: usize = 128 * 1024 * 1024;
const MAX_RENDERED_LABEL_CHARS: usize = 10;

/// Normalize and validate a badge label (trims ASCII whitespace, uppercases ASCII letters, rejects empty or control chars).
pub fn normalize_badge_label(label: &str) -> Result<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        bail!("badge label must not be empty");
    }
    if trimmed.len() > 32 {
        bail!("badge label exceeds maximum length of 32 bytes");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || !c.is_ascii() || c == '\0')
    {
        bail!("badge label must contain printable ASCII characters without control bytes");
    }
    Ok(trimmed.to_ascii_uppercase())
}

/// Inspect raw PNG chunks and return `true` if a CRC-valid `tEXt` chunk already marks this PNG
/// with `XCLoomBadge=<label>` (matching `label` after normalization).
pub fn has_badge_marker(png_bytes: &[u8], label: &str) -> bool {
    let Ok(want) = normalize_badge_label(label) else {
        return false;
    };
    let want_kv = format!("{BADGE_TEXT_CHUNK_KEYWORD}={want}");

    if png_bytes.len() < 8 || png_bytes[..8] != PNG_SIGNATURE {
        return false;
    }
    let mut pos = 8usize;
    while let Some(hdr) = png_bytes.get(pos..pos.saturating_add(8)) {
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let ctype = &hdr[4..8];
        let Some(data_start) = pos.checked_add(8) else {
            return false;
        };
        let Some(data_end) = data_start.checked_add(len) else {
            return false;
        };
        let Some(crc_end) = data_end.checked_add(4) else {
            return false;
        };
        if crc_end > png_bytes.len() {
            return false;
        }
        if ctype == b"tEXt" {
            let expected_crc = u32::from_be_bytes([
                png_bytes[data_end],
                png_bytes[data_end + 1],
                png_bytes[data_end + 2],
                png_bytes[data_end + 3],
            ]);
            let actual_crc = crc32fast::hash(&png_bytes[pos + 4..data_end]);
            if expected_crc == actual_crc {
                let data = &png_bytes[data_start..data_end];
                if let Some(nul_idx) = data.iter().position(|&b| b == 0) {
                    let kw = std::str::from_utf8(&data[..nul_idx]).unwrap_or("");
                    let txt = std::str::from_utf8(&data[nul_idx + 1..]).unwrap_or("");
                    if (kw == BADGE_TEXT_CHUNK_KEYWORD && (txt == want || txt == want_kv))
                        || txt == want_kv
                    {
                        return true;
                    }
                }
            }
        } else if ctype == b"IEND" {
            break;
        }
        pos = crc_end;
    }
    false
}

struct DecodedRgba8 {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

fn decode_png_to_rgba8(png_bytes: &[u8]) -> Result<DecodedRgba8> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().context("decoding PNG header")?;

    let info = reader.info();
    let w = info.width;
    let h = info.height;
    if w == 0
        || h == 0
        || w > MAX_BADGE_DIMENSION
        || h > MAX_BADGE_DIMENSION
        || (w as u64) * (h as u64) > MAX_BADGE_PIXELS
    {
        bail!(
            "PNG dimensions {}x{} out of allowed badge bounds (1..={})",
            w,
            h,
            MAX_BADGE_DIMENSION
        );
    }

    let buf_size = reader.output_buffer_size();
    if buf_size > MAX_BADGE_DECODED_BYTES {
        bail!("PNG decoded frame buffer ({buf_size} bytes) exceeds safety limit");
    }
    let mut raw = vec![0u8; buf_size];
    let out = reader.next_frame(&mut raw).context("decoding PNG frame")?;
    let frame = &raw[..out.buffer_size()];
    let width = out.width;
    let height = out.height;
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| anyhow::anyhow!("PNG pixel count overflow"))?;

    let mut rgba = Vec::with_capacity(pixel_count * 4);
    match out.color_type {
        png::ColorType::Rgba => {
            rgba.extend_from_slice(&frame[..pixel_count * 4]);
        }
        png::ColorType::Rgb => {
            for px in frame[..pixel_count * 3].as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in frame[..pixel_count * 2].as_chunks::<2>().0 {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
        }
        png::ColorType::Grayscale => {
            for &g in &frame[..pixel_count] {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        png::ColorType::Indexed => {
            bail!("unexpected unexpanded Indexed PNG color type");
        }
    }

    Ok(DecodedRgba8 {
        width,
        height,
        rgba,
    })
}

/// Built-in crisp 5x7 bitmap glyph table (`A-Z`, `0-9`, `-`, `.`, `_`, `+`, `/`, `' '`).
/// Each row uses the low 5 bits (`bit 4` = leftmost column `0`, `bit 0` = rightmost column `4`).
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
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b00001, 0b00001, 0b11110,
        ],
        '6' => [
            0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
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
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        '+' => [
            0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        ' ' => [0b00000; 7],
        _ => [
            0b11111, 0b10001, 0b10101, 0b10101, 0b10101, 0b10001, 0b11111,
        ],
    }
}

#[inline]
fn blend_over_rgba(dst: &mut [u8], src: [u8; 4]) {
    let sa = src[3] as u32;
    if sa == 0 {
        return;
    }
    if sa == 255 {
        dst[0] = src[0];
        dst[1] = src[1];
        dst[2] = src[2];
        dst[3] = 255;
        return;
    }
    let da = dst[3] as u32;
    let inv_sa = 255 - sa;
    let out_a = sa + (da * inv_sa + 127) / 255;
    if out_a == 0 {
        dst.copy_from_slice(&[0, 0, 0, 0]);
        return;
    }
    for c in 0..3 {
        let premul = src[c] as u32 * sa + ((dst[c] as u32 * da + 127) / 255) * inv_sa;
        dst[c] = ((premul + out_a / 2) / out_a).min(255) as u8;
    }
    dst[3] = out_a.min(255) as u8;
}

/// Signed distance from pixel center `(px + 0.5, py + 0.5)` to a rounded rectangle `[x0..x0+w, y0..y0+h]`
/// with corner radius `r`. Negative inside, positive outside.
#[inline]
fn rounded_rect_sdf(px: u32, py: u32, x0: u32, y0: u32, w: u32, h: u32, r: f32) -> f32 {
    let cx = x0 as f32 + w as f32 * 0.5;
    let cy = y0 as f32 + h as f32 * 0.5;
    let hx = (w as f32 * 0.5 - r).max(0.0);
    let hy = (h as f32 * 0.5 - r).max(0.0);
    let dx = ((px as f32 + 0.5) - cx).abs() - hx;
    let dy = ((py as f32 + 0.5) - cy).abs() - hy;
    let out_dist = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt();
    let in_dist = dx.max(dy).min(0.0);
    out_dist + in_dist - r
}

fn draw_badge_overlay(img: &mut DecodedRgba8, normalized_label: &str) {
    let w = img.width;
    let h = img.height;
    let chars: Vec<char> = normalized_label
        .chars()
        .take(MAX_RENDERED_LABEL_CHARS)
        .collect();
    if chars.is_empty() || w == 0 || h == 0 {
        return;
    }

    let n = chars.len() as u32;
    let base_text_w = n * 5 + n.saturating_sub(1);
    let base_text_h = 7u32;
    let unscaled_pill_w = base_text_w + 6;
    let unscaled_pill_h = base_text_h + 4;

    let max_scale_h = (h.saturating_mul(28) / 100) / unscaled_pill_h;
    let max_scale_w = (w.saturating_mul(78) / 100) / unscaled_pill_w;
    let scale = max_scale_h.min(max_scale_w).max(1);

    let pill_w = (unscaled_pill_w.saturating_mul(scale)).min(w).max(1);
    let pill_h = (unscaled_pill_h.saturating_mul(scale)).min(h).max(1);

    let margin_x = (w / 20).min(w.saturating_sub(pill_w));
    let margin_y = (h / 20).min(h.saturating_sub(pill_h));
    let pill_x0 = w.saturating_sub(pill_w).saturating_sub(margin_x);
    let pill_y0 = h.saturating_sub(pill_h).saturating_sub(margin_y);

    let radius = (pill_h as f32 * 0.46).max(0.5);
    let border_px = (scale as f32 * 0.45).clamp(1.0, 6.0);

    // 1. Render anti-aliased dark-red pill with warm amber border in bottom-right corner.
    for py in pill_y0..pill_y0.saturating_add(pill_h).min(h) {
        let t = if pill_h > 1 {
            (py - pill_y0) as f32 / (pill_h - 1) as f32
        } else {
            0.5
        };
        let fill_r = (192.0 - 46.0 * t).round() as u8;
        let fill_g = (32.0 - 14.0 * t).round() as u8;
        let fill_b = (26.0 - 10.0 * t).round() as u8;

        for px in pill_x0..pill_x0.saturating_add(pill_w).min(w) {
            let sdf = rounded_rect_sdf(px, py, pill_x0, pill_y0, pill_w, pill_h, radius);
            if sdf >= 0.5 {
                continue;
            }
            let outer_cov = (0.5 - sdf).clamp(0.0, 1.0);
            let color = if pill_w >= 4 && pill_h >= 4 && sdf >= -border_px {
                // Warm amber-gold high-contrast border
                let b_t = ((sdf + border_px) / border_px).clamp(0.0, 1.0);
                let r = (fill_r as f32 * (1.0 - b_t) + 245.0 * b_t).round() as u8;
                let g = (fill_g as f32 * (1.0 - b_t) + 178.0 * b_t).round() as u8;
                let b = (fill_b as f32 * (1.0 - b_t) + 52.0 * b_t).round() as u8;
                [r, g, b, (250.0 * outer_cov).round() as u8]
            } else {
                [fill_r, fill_g, fill_b, (246.0 * outer_cov).round() as u8]
            };
            let idx = ((py as usize) * (w as usize) + (px as usize)) * 4;
            blend_over_rgba(&mut img.rgba[idx..idx + 4], color);
        }
    }

    // 2. Render crisp 5x7 bitmap glyphs centered inside the pill banner.
    let text_px_w = base_text_w.saturating_mul(scale);
    let text_px_h = base_text_h.saturating_mul(scale);
    let text_x0 = pill_x0 + pill_w.saturating_sub(text_px_w) / 2;
    let text_y0 = pill_y0 + pill_h.saturating_sub(text_px_h) / 2;

    let draw_pixel_block = |rgba: &mut [u8], bx: u32, by: u32, bw: u32, bh: u32, color: [u8; 4]| {
        let x_end = bx.saturating_add(bw).min(w);
        let y_end = by.saturating_add(bh).min(h);
        for y in by.min(h)..y_end {
            for x in bx.min(w)..x_end {
                let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
                blend_over_rgba(&mut rgba[idx..idx + 4], color);
            }
        }
    };

    // Subtle dark drop shadow for extra contrast when scale >= 2
    if scale >= 2 {
        let shadow_off = (scale / 3).max(1);
        for (ci, &ch) in chars.iter().enumerate() {
            let rows = glyph_5x7(ch);
            let char_x = text_x0.saturating_add((ci as u32) * 6 * scale);
            for (ry, &bits) in rows.iter().enumerate() {
                for cx in 0..5u32 {
                    if (bits & (1 << (4 - cx))) != 0 {
                        draw_pixel_block(
                            &mut img.rgba,
                            char_x.saturating_add(cx * scale).saturating_add(shadow_off),
                            text_y0
                                .saturating_add((ry as u32) * scale)
                                .saturating_add(shadow_off),
                            scale,
                            scale,
                            [52, 8, 8, 185],
                        );
                    }
                }
            }
        }
    }

    for (ci, &ch) in chars.iter().enumerate() {
        let rows = glyph_5x7(ch);
        let char_x = text_x0.saturating_add((ci as u32) * 6 * scale);
        for (ry, &bits) in rows.iter().enumerate() {
            for cx in 0..5u32 {
                if (bits & (1 << (4 - cx))) != 0 {
                    draw_pixel_block(
                        &mut img.rgba,
                        char_x.saturating_add(cx * scale),
                        text_y0.saturating_add((ry as u32) * scale),
                        scale,
                        scale,
                        [255, 250, 240, 255],
                    );
                }
            }
        }
    }
}

fn encode_badged_rgba8_png(width: u32, height: u32, rgba: &[u8], label: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(rgba.len() / 2 + 256);
    {
        let w = BufWriter::new(&mut out);
        let mut encoder = png::Encoder::new(w, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder
            .add_text_chunk(BADGE_TEXT_CHUNK_KEYWORD.to_string(), label.to_string())
            .context("adding XCLoomBadge PNG tEXt chunk")?;
        encoder
            .add_text_chunk(
                "Comment".to_string(),
                format!("{BADGE_TEXT_CHUNK_KEYWORD}={label}"),
            )
            .context("adding XCLoomBadge marker comment chunk")?;
        let mut writer = encoder
            .write_header()
            .context("writing badged PNG header")?;
        writer
            .write_image_data(rgba)
            .context("writing badged PNG image data")?;
    }
    Ok(out)
}

/// Overlay a high-contrast dark-red/amber pill banner with `label` (e.g. `"DEV"`) in the bottom-right
/// corner of `png_bytes` in pure Rust, returning RGBA8 PNG bytes with an embedded `tEXt` idempotency
/// marker (`XCLoomBadge=<label>`) so calling `badge_png_bytes` twice with the same label produces
/// byte-for-byte identical output (`f(f(x)) == f(x)`).
pub fn badge_png_bytes(png_bytes: &[u8], label: &str) -> Result<Vec<u8>> {
    let norm = normalize_badge_label(label)?;
    let mut decoded = decode_png_to_rgba8(png_bytes)?;
    if has_badge_marker(png_bytes, &norm) {
        return Ok(png_bytes.to_vec());
    }
    draw_badge_overlay(&mut decoded, &norm);
    encode_badged_rgba8_png(decoded.width, decoded.height, &decoded.rgba, &norm)
}

fn collect_plist_icon_prefixes(plist_dict: &Dictionary, out: &mut BTreeSet<String>) {
    let push_prefix = |s: &str, set: &mut BTreeSet<String>| {
        let leaf = s.rsplit('/').next().unwrap_or(s).trim();
        let stem = leaf.strip_suffix(".png").unwrap_or(leaf);
        if !stem.is_empty() {
            set.insert(stem.to_ascii_lowercase());
        }
    };

    if let Some(s) = plist_dict
        .get("CFBundleIconFile")
        .and_then(PlistValue::as_string)
    {
        push_prefix(s, out);
    }
    if let Some(s) = plist_dict
        .get("CFBundleIconName")
        .and_then(PlistValue::as_string)
    {
        push_prefix(s, out);
    }
    if let Some(arr) = plist_dict
        .get("CFBundleIconFiles")
        .and_then(PlistValue::as_array)
    {
        for v in arr {
            if let Some(s) = v.as_string() {
                push_prefix(s, out);
            }
        }
    }
    for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
        let Some(icons_dict) = plist_dict.get(key).and_then(PlistValue::as_dictionary) else {
            continue;
        };
        if let Some(prim) = icons_dict
            .get("CFBundlePrimaryIcon")
            .and_then(PlistValue::as_dictionary)
        {
            if let Some(name) = prim.get("CFBundleIconName").and_then(PlistValue::as_string) {
                push_prefix(name, out);
            }
            if let Some(arr) = prim.get("CFBundleIconFiles").and_then(PlistValue::as_array) {
                for v in arr {
                    if let Some(s) = v.as_string() {
                        push_prefix(s, out);
                    }
                }
            }
        }
        if let Some(alts) = icons_dict
            .get("CFBundleAlternateIcons")
            .and_then(PlistValue::as_dictionary)
        {
            for alt_val in alts.values() {
                if let Some(ad) = alt_val.as_dictionary()
                    && let Some(arr) = ad.get("CFBundleIconFiles").and_then(PlistValue::as_array)
                {
                    for v in arr {
                        if let Some(s) = v.as_string() {
                            push_prefix(s, out);
                        }
                    }
                }
            }
        }
    }
}

fn load_bundle_icon_prefixes(dir: &Path) -> BTreeSet<String> {
    let mut prefixes = BTreeSet::new();
    for cand in [dir.join("Info.plist"), dir.join("Contents/Info.plist")] {
        if let Ok(sm) = fs::symlink_metadata(&cand)
            && sm.file_type().is_file()
            && let Ok((dict, _)) = read_plist_preserving_format(&cand)
        {
            collect_plist_icon_prefixes(&dict, &mut prefixes);
        }
    }
    prefixes
}

fn is_app_icon_png_path(path: &Path, active_prefixes: &BTreeSet<String>) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext != "png" {
        return false;
    }
    if path
        .parent()
        .and_then(|p| p.extension())
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("appiconset"))
    {
        return true;
    }
    let stem_lower = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if stem_lower.starts_with("appicon") || stem_lower.starts_with("icon") {
        return true;
    }
    active_prefixes
        .iter()
        .any(|pref| !pref.is_empty() && stem_lower.starts_with(pref))
}

fn walk_and_collect_icon_pngs(
    cur: &Path,
    inherited_prefixes: &BTreeSet<String>,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut active_prefixes = inherited_prefixes.clone();
    for p in load_bundle_icon_prefixes(cur) {
        active_prefixes.insert(p);
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(cur)
        .with_context(|| format!("reading directory {}", cur.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();

    for p in entries {
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "_CodeSignature" || fname == "SC_Info" || fname.starts_with("._") {
            continue;
        }
        if sm.is_dir() {
            walk_and_collect_icon_pngs(&p, &active_prefixes, out)?;
        } else if sm.is_file() && is_app_icon_png_path(&p, &active_prefixes) {
            out.push(p);
        }
    }
    Ok(())
}

/// Discover and badge all app-icon `.png` files inside an `.app` bundle or asset directory
/// (`AppIcon*.png`, `Icon*.png`, `*.appiconset/*.png`, and any `CFBundleIconFiles` entries in `Info.plist`).
/// Idempotent: already-badged PNGs with the same `label` retain exact bytes on disk.
/// Returns the number of app-icon PNG files processed.
pub fn badge_app_icons_in_dir(dir: &Path, label: &str) -> Result<usize> {
    let norm = normalize_badge_label(label)?;
    let sm = fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting badge target directory {}", dir.display()))?;
    if sm.file_type().is_symlink() {
        bail!(
            "refusing to badge symlinked root directory: {}",
            dir.display()
        );
    }
    if !sm.is_dir() {
        bail!("badge target is not a directory: {}", dir.display());
    }

    let initial_prefixes = load_bundle_icon_prefixes(dir);
    let mut icon_paths = Vec::new();
    walk_and_collect_icon_pngs(dir, &initial_prefixes, &mut icon_paths)?;

    for icon_path in &icon_paths {
        let raw = fs::read(icon_path)
            .with_context(|| format!("reading app icon PNG {}", icon_path.display()))?;
        let badged = badge_png_bytes(&raw, &norm)
            .with_context(|| format!("badging app icon PNG {}", icon_path.display()))?;
        if badged != raw {
            let perms = fs::metadata(icon_path).ok().map(|m| m.permissions());
            let tmp = unique_badge_tmp_path(icon_path);
            if let Err(err) = fs::write(&tmp, &badged) {
                let _ = fs::remove_file(&tmp);
                return Err(err)
                    .with_context(|| format!("writing temporary badged PNG {}", tmp.display()));
            }
            if let Some(p) = perms {
                let _ = fs::set_permissions(&tmp, p);
            }
            if let Err(err) = fs::rename(&tmp, icon_path) {
                let _ = fs::remove_file(&tmp);
                return Err(err)
                    .with_context(|| format!("replacing app icon PNG {}", icon_path.display()));
            }
        }
    }

    Ok(icon_paths.len())
}

fn unique_badge_tmp_path(icon_path: &Path) -> PathBuf {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};

    static BADGE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = BADGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = RandomState::new().hash_one((std::process::id(), seq, icon_path));
    let fname = icon_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("icon.png");
    icon_path.with_file_name(format!(
        ".{fname}.{}-{seq}-{nonce:016x}.xcloom-badge.tmp",
        std::process::id()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn encode_test_png(
        width: u32,
        height: u32,
        color_type: png::ColorType,
        bit_depth: png::BitDepth,
        palette: Option<&[u8]>,
        data: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, width, height);
            enc.set_color(color_type);
            enc.set_depth(bit_depth);
            if let Some(pal) = palette {
                enc.set_palette(pal.to_vec());
            }
            let mut w = enc.write_header().unwrap();
            w.write_image_data(data).unwrap();
        }
        buf
    }

    #[test]
    fn expands_indexed_grayscale_rgb_and_rgba_pngs_and_embeds_marker() {
        // 1. Indexed-color 24x24 PNG (palette index 0 = navy blue)
        let palette = [20u8, 40, 120, 200, 210, 220];
        let idx_pixels = vec![0u8; 24 * 24];
        let indexed_png = encode_test_png(
            24,
            24,
            png::ColorType::Indexed,
            png::BitDepth::Eight,
            Some(&palette),
            &idx_pixels,
        );
        let badged_idx = badge_png_bytes(&indexed_png, "DEV").unwrap();
        assert!(has_badge_marker(&badged_idx, "DEV"));
        assert!(badged_idx
            .windows(b"XCLoomBadge=DEV".len())
            .any(|w| w == b"XCLoomBadge=DEV"));

        // Verify bottom-right corner changed while top-left stayed navy blue
        let dec = decode_png_to_rgba8(&badged_idx).unwrap();
        assert_eq!(&dec.rgba[0..4], &[20, 40, 120, 255]);
        assert_ne!(dec.rgba, [20, 40, 120, 255].repeat(24 * 24));

        // 2. Grayscale 32x32 PNG
        let gray_png = encode_test_png(
            32,
            32,
            png::ColorType::Grayscale,
            png::BitDepth::Eight,
            None,
            &vec![90u8; 32 * 32],
        );
        let badged_gray = badge_png_bytes(&gray_png, "BETA-2").unwrap();
        assert!(has_badge_marker(&badged_gray, "beta-2"));
        assert_eq!(
            badge_png_bytes(&badged_gray, "BETA-2").unwrap(),
            badged_gray
        );

        // 3. RGB 120x120 PNG
        let rgb_png = encode_test_png(
            120,
            120,
            png::ColorType::Rgb,
            png::BitDepth::Eight,
            None,
            &[40u8, 90, 180].repeat(120 * 120),
        );
        let badged_rgb = badge_png_bytes(&rgb_png, "DEV").unwrap();
        let badged_rgb_twice = badge_png_bytes(&badged_rgb, "dev").unwrap();
        assert_eq!(badged_rgb_twice, badged_rgb);
    }

    #[test]
    fn badge_app_icons_in_dir_badges_plist_and_appicon_pngs_while_skipping_other_pngs() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Sample.app");
        fs::create_dir_all(&app).unwrap();

        let solid = encode_test_png(
            60,
            60,
            png::ColorType::Rgba,
            png::BitDepth::Eight,
            None,
            &[30u8, 120, 200, 255].repeat(60 * 60),
        );
        fs::write(app.join("AppIcon60x60@2x.png"), &solid).unwrap();
        fs::write(app.join("BrandPrimary60x60@3x.png"), &solid).unwrap();
        fs::write(app.join("onboarding_banner.png"), &solid).unwrap();

        let mut primary = Dictionary::new();
        primary.insert(
            "CFBundleIconFiles".into(),
            PlistValue::Array(vec![PlistValue::String("BrandPrimary60x60".into())]),
        );
        let mut icons = Dictionary::new();
        icons.insert(
            "CFBundlePrimaryIcon".into(),
            PlistValue::Dictionary(primary),
        );
        let mut info = Dictionary::new();
        info.insert("CFBundleIcons".into(), PlistValue::Dictionary(icons));
        xcloom_core::plist_ext::write_plist_with_format(
            &app.join("Info.plist"),
            &info,
            xcloom_core::plist_ext::PlistFormat::Xml,
        )
        .unwrap();

        let n1 = badge_app_icons_in_dir(&app, "DEV").unwrap();
        assert_eq!(n1, 2);

        let icon1 = fs::read(app.join("AppIcon60x60@2x.png")).unwrap();
        let icon2 = fs::read(app.join("BrandPrimary60x60@3x.png")).unwrap();
        let banner = fs::read(app.join("onboarding_banner.png")).unwrap();
        assert!(has_badge_marker(&icon1, "DEV"));
        assert!(has_badge_marker(&icon2, "DEV"));
        assert_eq!(banner, solid, "non-icon PNGs must remain untouched");

        // Second pass must be 100% byte-for-byte idempotent
        let n2 = badge_app_icons_in_dir(&app, "DEV").unwrap();
        assert_eq!(n2, 2);
        assert_eq!(fs::read(app.join("AppIcon60x60@2x.png")).unwrap(), icon1);
        assert_eq!(
            fs::read(app.join("BrandPrimary60x60@3x.png")).unwrap(),
            icon2
        );
    }

    #[test]
    fn rejects_empty_or_control_char_labels_and_corrupt_pngs() {
        let valid = encode_test_png(
            8,
            8,
            png::ColorType::Rgba,
            png::BitDepth::Eight,
            None,
            &[0u8; 8 * 8 * 4],
        );
        assert!(badge_png_bytes(&valid, "").is_err());
        assert!(badge_png_bytes(&valid, "   ").is_err());
        assert!(badge_png_bytes(&valid, "DEV\nBAD").is_err());
        assert!(badge_png_bytes(b"not-a-png", "DEV").is_err());
    }

    #[test]
    fn badge_tmp_paths_include_pid_and_unique_nonce() {
        let p = Path::new("/tmp/App.app/AppIcon60x60@2x.png");
        let a = unique_badge_tmp_path(p);
        let b = unique_badge_tmp_path(p);
        assert_ne!(a, b);
        assert_eq!(a.parent(), p.parent());
        let name = a.file_name().unwrap().to_string_lossy();
        assert!(name.contains(&std::process::id().to_string()));
        assert!(name.ends_with(".xcloom-badge.tmp"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 48,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_badge_png_bytes_is_strictly_idempotent_across_arbitrary_dims_and_labels(
            w in 1u32..72,
            h in 1u32..72,
            label in "[A-Za-z0-9.-]{1,8}",
            fill in any::<[u8; 4]>(),
        ) {
            let pixels = fill.repeat((w * h) as usize);
            let raw_png = encode_test_png(
                w,
                h,
                png::ColorType::Rgba,
                png::BitDepth::Eight,
                None,
                &pixels,
            );
            let once = badge_png_bytes(&raw_png, &label).unwrap();
            let twice = badge_png_bytes(&once, &label).unwrap();
            prop_assert_eq!(&twice, &once, "f(f(x)) must equal f(x) byte-for-byte");
            prop_assert!(has_badge_marker(&once, &label));
        }
    }
}
