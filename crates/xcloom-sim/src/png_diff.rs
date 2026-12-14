#![allow(clippy::chunks_exact_to_as_chunks)]

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>, // width * height * 4 (RGBA8)
}

impl RgbaImage {
    /// Crop the `out_w x out_h` point rectangle at (`x_pt`, `y_pt`) out of an image captured at
    /// `scale` pixels per point and box-average it down to 1 pixel per point. Source pixels outside
    /// the image are treated as opaque black.
    pub fn crop_points_to_1x(
        &self,
        x_pt: f64,
        y_pt: f64,
        out_w: u32,
        out_h: u32,
        scale: f64,
    ) -> Result<RgbaImage> {
        if !(scale.is_finite() && scale > 0.0) || out_w == 0 || out_h == 0 {
            bail!("invalid crop: {out_w}x{out_h}pt at scale {scale}");
        }
        let mut pixels = Vec::with_capacity(out_w as usize * out_h as usize * 4);
        for oy in 0..out_h {
            let sy0 = ((y_pt + f64::from(oy)) * scale).floor() as i64;
            let sy1 = (((y_pt + f64::from(oy + 1)) * scale).floor() as i64).max(sy0 + 1);
            for ox in 0..out_w {
                let sx0 = ((x_pt + f64::from(ox)) * scale).floor() as i64;
                let sx1 = (((x_pt + f64::from(ox + 1)) * scale).floor() as i64).max(sx0 + 1);
                let mut acc = [0u64; 4];
                let mut n = 0u64;
                for sy in sy0..sy1 {
                    for sx in sx0..sx1 {
                        n += 1;
                        if sx < 0
                            || sy < 0
                            || sx >= i64::from(self.width)
                            || sy >= i64::from(self.height)
                        {
                            acc[3] += 255;
                            continue;
                        }
                        let i = (sy as usize * self.width as usize + sx as usize) * 4;
                        for (a, &c) in acc.iter_mut().zip(&self.pixels[i..i + 4]) {
                            *a += u64::from(c);
                        }
                    }
                }
                pixels.extend(acc.iter().map(|a| ((a + n / 2) / n) as u8));
            }
        }
        Ok(RgbaImage {
            width: out_w,
            height: out_h,
            pixels,
        })
    }

    /// Share (`0.0..=1.0`) of the rows from `top_frac` to `bottom_frac` of the height that fall in
    /// the most common colour, with each RGB channel bucketed to 5 bits. Every second pixel of
    /// every second row is sampled. A solid launch screen measures `1.0`.
    pub fn dominant_color_share(&self, top_frac: f64, bottom_frac: f64) -> f64 {
        let (w, h) = (self.width as usize, self.height as usize);
        if w == 0 || h == 0 || self.pixels.len() < w * h * 4 {
            return 0.0;
        }
        let y0 = ((h as f64 * top_frac.clamp(0.0, 1.0)) as usize).min(h - 1);
        let y1 = ((h as f64 * bottom_frac.clamp(0.0, 1.0)) as usize).clamp(y0 + 1, h);
        let mut buckets = vec![0u32; 1 << 15];
        let mut total = 0u32;
        for y in (y0..y1).step_by(2) {
            let row = &self.pixels[y * w * 4..(y + 1) * w * 4];
            for px in row.chunks_exact(4).step_by(2) {
                let key = (usize::from(px[0] >> 3) << 10)
                    | (usize::from(px[1] >> 3) << 5)
                    | usize::from(px[2] >> 3);
                buckets[key] += 1;
                total += 1;
            }
        }
        let max = buckets.iter().copied().max().unwrap_or(0);
        if total == 0 {
            0.0
        } else {
            f64::from(max) / f64::from(total)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualDiffSummary {
    pub width: u32,
    pub height: u32,
    pub total_pixels: u64,
    pub mismatched_pixels: u64,
    pub mismatch_pct: f64,
    pub max_channel_delta: u8,
    pub changed_bbox: Option<[u32; 4]>, // [min_x, min_y, max_x, max_y]
    pub passed: bool,
}

impl VisualDiffSummary {
    /// The changed region for text output: `x,y WxH` in pixels (the bbox corners are
    /// inclusive), or `none` when no pixel changed.
    pub fn changed_bbox_text(&self) -> String {
        match self.changed_bbox {
            Some([x0, y0, x1, y1]) => format!(
                "{x0},{y0} {}x{}",
                x1.saturating_sub(x0) + 1,
                y1.saturating_sub(y0) + 1
            ),
            None => "none".to_string(),
        }
    }
}

/// Pure-Rust PNG decoder backed by `png 0.17` (verifies chunk CRCs, supports 1/2/4/8/16-bit
/// Grayscale, RGB, Indexed+tRNS, Grayscale+Alpha, RGBA, and interlaced PNGs) with strict
/// dimension and zlib-bomb bounds.
pub fn decode_png_rgba(raw: &[u8]) -> Result<RgbaImage> {
    const MAX_PNG_DIM: u32 = 16_384;
    const MAX_PNG_PIXELS: u64 = 64_000_000;
    const MAX_COMPRESSED_IDAT: usize = 64 * 1024 * 1024;
    const PNG_HEADER_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

    if raw.len() < 33 || raw[0..8] != PNG_HEADER_SIG {
        bail!("invalid PNG signature");
    }

    // Pre-scan IHDR dimensions and collect IDAT slice ranges before allocating decoder buffers.
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut idat_bytes = 0usize;
    let mut idat_slices: Vec<&[u8]> = Vec::new();
    let mut pos = 8usize;
    while pos + 12 <= raw.len() {
        let clen = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let ctype = &raw[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(clen) else {
            bail!("PNG chunk length overflow");
        };
        if data_end + 4 > raw.len() {
            bail!("truncated PNG chunk {:?}", std::str::from_utf8(ctype));
        }
        let cdata = &raw[data_start..data_end];
        match ctype {
            b"IHDR" => {
                if cdata.len() < 13 {
                    bail!("short PNG IHDR");
                }
                width = u32::from_be_bytes(cdata[0..4].try_into().unwrap());
                height = u32::from_be_bytes(cdata[4..8].try_into().unwrap());
                bit_depth = cdata[8];
                color_type = cdata[9];
                interlace = cdata[12];
            }
            b"IDAT" => {
                idat_bytes = idat_bytes.saturating_add(cdata.len());
                if idat_bytes > MAX_COMPRESSED_IDAT {
                    bail!("compressed PNG IDAT exceeds 64 MiB limit");
                }
                idat_slices.push(cdata);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if width == 0 || height == 0 {
        bail!("PNG missing valid dimensions");
    }
    if width > MAX_PNG_DIM
        || height > MAX_PNG_DIM
        || (width as u64).saturating_mul(height as u64) > MAX_PNG_PIXELS
    {
        bail!(
            "PNG dimensions {}x{} exceed safety cap ({}x{}, {}M pixels)",
            width,
            height,
            MAX_PNG_DIM,
            MAX_PNG_DIM,
            MAX_PNG_PIXELS / 1_000_000
        );
    }

    // Reject trailing-IDAT zlib bombs in O(1) memory (`png 0.17` stops reading once the declared
    // frame finishes, so an 8x8 PNG carrying megabytes of trailing zero-filled zlib data would
    // otherwise slip past `next_frame`).
    let channels_per_px: u64 = match color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => 4,
    };
    let bits_per_row = (width as u64)
        .saturating_mul(channels_per_px)
        .saturating_mul((bit_depth as u64).max(1));
    let raw_row_bytes = bits_per_row.div_ceil(8).saturating_add(1);
    let expected_raw = (height as u64).saturating_mul(raw_row_bytes);
    let max_inflate = if interlace != 0 {
        expected_raw.saturating_mul(2).saturating_add(1024)
    } else {
        expected_raw.saturating_add(1024)
    };
    if !idat_slices.is_empty() {
        struct SliceChain<'a> {
            slices: &'a [&'a [u8]],
            idx: usize,
            off: usize,
        }
        impl Read for SliceChain<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                while self.idx < self.slices.len() {
                    let cur = &self.slices[self.idx][self.off..];
                    if cur.is_empty() {
                        self.idx += 1;
                        self.off = 0;
                        continue;
                    }
                    let n = cur.len().min(out.len());
                    out[..n].copy_from_slice(&cur[..n]);
                    self.off += n;
                    return Ok(n);
                }
                Ok(0)
            }
        }
        let chain = SliceChain {
            slices: &idat_slices,
            idx: 0,
            off: 0,
        };
        let inflated_len = io::copy(
            &mut ZlibDecoder::new(chain).take(max_inflate),
            &mut io::sink(),
        )
        .map_err(|e| anyhow::anyhow!("decompressing PNG IDAT stream: {e}"))?;
        if inflated_len >= max_inflate {
            bail!("PNG IDAT decompressed stream exceeds expected size (zlib bomb rejected)");
        }
    }

    let max_frame_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| anyhow::anyhow!("PNG pixel buffer overflow"))?;
    let limits = png::Limits {
        bytes: max_frame_bytes.saturating_mul(2).saturating_add(128 * 1024),
    };

    let mut decoder = png::Decoder::new_with_limits(Cursor::new(raw), limits);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    decoder.set_ignore_text_chunk(true);
    let mut reader = decoder
        .read_info()
        .map_err(|e| anyhow::anyhow!("decoding PNG header: {e}"))?;

    let out_buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG output buffer size overflow"))?;
    let mut frame = vec![0u8; out_buf_size];
    let info = reader.next_frame(&mut frame).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("excess") || msg.contains("extra") || msg.contains("limit") {
            anyhow::anyhow!(
                "PNG IDAT decompressed stream exceeds expected size (zlib bomb rejected): {msg}"
            )
        } else {
            anyhow::anyhow!("decoding PNG frame: {msg}")
        }
    })?;
    if let Err(e) = reader.finish() {
        let msg = e.to_string();
        if msg.contains("excess")
            || msg.contains("extra")
            || msg.contains("more data")
            || msg.contains("unexpected")
            || msg.contains("limit")
        {
            bail!("PNG IDAT decompressed stream exceeds expected size (zlib bomb rejected): {msg}");
        }
        bail!("finalizing PNG stream: {msg}");
    }

    let src = &frame[..info.buffer_size()];
    let total_px = (info.width as usize) * (info.height as usize);
    let mut pixels = vec![255u8; total_px * 4];
    match info.color_type {
        png::ColorType::Rgba => {
            let need = pixels.len();
            if src.len() < need {
                bail!("decoded RGBA PNG buffer shorter than expected");
            }
            pixels.copy_from_slice(&src[..need]);
        }
        png::ColorType::Rgb => {
            for (i, rgb) in src.chunks_exact(3).take(total_px).enumerate() {
                let d = i * 4;
                pixels[d] = rgb[0];
                pixels[d + 1] = rgb[1];
                pixels[d + 2] = rgb[2];
                pixels[d + 3] = 255;
            }
        }
        png::ColorType::Grayscale => {
            for (i, &g) in src.iter().take(total_px).enumerate() {
                let d = i * 4;
                pixels[d] = g;
                pixels[d + 1] = g;
                pixels[d + 2] = g;
                pixels[d + 3] = 255;
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for (i, ga) in src.chunks_exact(2).take(total_px).enumerate() {
                let d = i * 4;
                pixels[d] = ga[0];
                pixels[d + 1] = ga[0];
                pixels[d + 2] = ga[0];
                pixels[d + 3] = ga[1];
            }
        }
        other => bail!("unsupported expanded PNG color type {other:?}"),
    }

    Ok(RgbaImage {
        width: info.width,
        height: info.height,
        pixels,
    })
}

const MAX_IMAGE_DIM: u32 = 16_384;

/// Pure-Rust RGBA8 PNG encoder backed by `png 0.17`.
pub fn encode_png_rgba(img: &RgbaImage) -> Result<Vec<u8>> {
    if img.width == 0 || img.height == 0 || img.width > MAX_IMAGE_DIM || img.height > MAX_IMAGE_DIM
    {
        bail!(
            "invalid PNG encode dimensions {}x{} (must be 1..={MAX_IMAGE_DIM})",
            img.width,
            img.height
        );
    }
    let w = img.width as usize;
    let h = img.height as usize;
    let stride = w
        .checked_mul(4)
        .ok_or_else(|| anyhow::anyhow!("PNG stride overflow for width {}", img.width))?;
    let expected = h.checked_mul(stride).ok_or_else(|| {
        anyhow::anyhow!("PNG pixel buffer overflow for {}x{}", img.width, img.height)
    })?;
    if img.pixels.len() < expected {
        bail!(
            "RGBA pixel buffer truncated for {}x{} PNG encode (expected {expected}, got {})",
            img.width,
            img.height,
            img.pixels.len()
        );
    }

    let mut out = Vec::with_capacity(64 + expected / 4);
    {
        let mut encoder = png::Encoder::new(&mut out, img.width, img.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::Filter::Sub);
        let mut writer = encoder
            .write_header()
            .map_err(|e| anyhow::anyhow!("writing PNG header: {e}"))?;
        writer
            .write_image_data(&img.pixels[..expected])
            .map_err(|e| anyhow::anyhow!("writing PNG image data: {e}"))?;
    }
    Ok(out)
}

/// Extract a channel value normalized to `0..=255` from a 32-bit pixel word using a BMP bitmask.
#[allow(dead_code)]
#[inline]
fn extract_bmp_masked_channel(word: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    let raw = (word & mask) >> shift;
    if max_val == 0xff {
        raw as u8
    } else if max_val == 0 {
        0
    } else {
        ((u64::from(raw) * 255 + u64::from(max_val) / 2) / u64::from(max_val)) as u8
    }
}

/// Decode an uncompressed 24-bit or 32-bit BMP (`BI_RGB` or `BI_BITFIELDS`, top-down or bottom-up,
/// `BITMAPINFOHEADER` through `BITMAPV5HEADER` as emitted by `simctl io screenshot --type=bmp`)
/// directly into [`RgbaImage`]. Fails closed on truncated or unsupported inputs.
#[allow(dead_code)]
pub(crate) fn decode_bmp_rgba(bytes: &[u8]) -> Result<RgbaImage> {
    if bytes.len() < 54 || bytes[0] != b'B' || bytes[1] != b'M' {
        bail!("not a valid BMP file (missing BM header)");
    }
    let data_offset = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let dib_size = u32::from_le_bytes(bytes[14..18].try_into().unwrap()) as usize;
    if dib_size < 40 || 14usize.saturating_add(dib_size) > bytes.len() {
        bail!("unsupported or truncated BMP DIB header (size={dib_size})");
    }
    let width_i32 = i32::from_le_bytes(bytes[18..22].try_into().unwrap());
    let height_i32 = i32::from_le_bytes(bytes[22..26].try_into().unwrap());
    let planes = u16::from_le_bytes(bytes[26..28].try_into().unwrap());
    let bpp = u16::from_le_bytes(bytes[28..30].try_into().unwrap());
    let compression = u32::from_le_bytes(bytes[30..34].try_into().unwrap());

    if width_i32 <= 0 || height_i32 == 0 {
        bail!("invalid BMP dimensions {width_i32}x{height_i32}");
    }
    let top_down = height_i32 < 0;
    let width = width_i32 as u32;
    let height = height_i32.unsigned_abs();
    const MAX_BMP_DIM: u32 = 16_384;
    if width > MAX_BMP_DIM || height > MAX_BMP_DIM {
        bail!("BMP dimensions {width}x{height} exceed safety cap ({MAX_BMP_DIM}x{MAX_BMP_DIM})");
    }
    if planes != 1 {
        bail!("unsupported BMP planes={planes}");
    }
    if !matches!(bpp, 24 | 32) {
        bail!("unsupported BMP bit depth {bpp} (only 24-bit and 32-bit supported)");
    }
    if !matches!(compression, 0 | 3) || (compression == 3 && bpp != 32) {
        bail!("unsupported BMP compression {compression} for {bpp}-bit pixels");
    }

    let (r_mask, g_mask, b_mask, a_mask) = if compression == 3 {
        let mask_end = if dib_size >= 56 { 70usize } else { 66usize };
        if bytes.len() < mask_end || data_offset < mask_end {
            bail!("truncated BMP BI_BITFIELDS channel masks");
        }
        let rm = u32::from_le_bytes(bytes[54..58].try_into().unwrap());
        let gm = u32::from_le_bytes(bytes[58..62].try_into().unwrap());
        let bm = u32::from_le_bytes(bytes[62..66].try_into().unwrap());
        let am = if dib_size >= 56 {
            u32::from_le_bytes(bytes[66..70].try_into().unwrap())
        } else {
            0
        };
        if rm == 0 || gm == 0 || bm == 0 {
            bail!("invalid zero RGB mask in BMP BI_BITFIELDS");
        }
        (rm, gm, bm, am)
    } else {
        // Under BI_RGB (compression == 0), 32-bit BMP pixels are BGRX where byte 3 is reserved
        // padding, not alpha; set a_mask = 0 so decoded alpha is opaque 255.
        (0x00ff_0000u32, 0x0000_ff00u32, 0x0000_00ffu32, 0u32)
    };

    let w = width as usize;
    let h = height as usize;
    let bytes_per_pixel = (bpp / 8) as usize;
    let raw_row = w
        .checked_mul(bytes_per_pixel)
        .ok_or_else(|| anyhow::anyhow!("BMP row width overflow"))?;
    let src_stride = (raw_row + 3) & !3;
    let src_total = h
        .checked_mul(src_stride)
        .ok_or_else(|| anyhow::anyhow!("BMP payload size overflow"))?;
    let end = data_offset
        .checked_add(src_total)
        .ok_or_else(|| anyhow::anyhow!("BMP data offset overflow"))?;
    if data_offset < 54 || end > bytes.len() {
        bail!(
            "BMP pixel payload truncated (need {end} bytes from offset {data_offset}, got {})",
            bytes.len()
        );
    }

    let dst_stride = w
        .checked_mul(4)
        .ok_or_else(|| anyhow::anyhow!("RGBA stride overflow"))?;
    let mut pixels = vec![
        255u8;
        h.checked_mul(dst_stride)
            .ok_or_else(|| anyhow::anyhow!("RGBA size overflow"))?
    ];
    let payload = &bytes[data_offset..end];

    let is_standard_bgra32 = bpp == 32
        && r_mask == 0x00ff_0000
        && g_mask == 0x0000_ff00
        && b_mask == 0x0000_00ff
        && (a_mask == 0xff00_0000 || a_mask == 0);

    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let src_row = &payload[src_y * src_stride..src_y * src_stride + raw_row];
        let dst_row = &mut pixels[y * dst_stride..(y + 1) * dst_stride];
        if bpp == 24 {
            for (s, d) in src_row.chunks_exact(3).zip(dst_row.chunks_exact_mut(4)) {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = 255;
            }
        } else if is_standard_bgra32 {
            let opaque_alpha = a_mask == 0;
            for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = if opaque_alpha { 255 } else { s[3] };
            }
        } else {
            for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                let word = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                d[0] = extract_bmp_masked_channel(word, r_mask);
                d[1] = extract_bmp_masked_channel(word, g_mask);
                d[2] = extract_bmp_masked_channel(word, b_mask);
                d[3] = if a_mask == 0 {
                    255
                } else {
                    extract_bmp_masked_channel(word, a_mask)
                };
            }
        }
    }

    Ok(RgbaImage {
        width,
        height,
        pixels,
    })
}

/// Encode an [`RgbaImage`] into a standard top-down 32-bit BGRA BMP (`BITMAPV4HEADER` / `BI_BITFIELDS`).
#[allow(dead_code)]
pub(crate) fn encode_bmp_rgba(img: &RgbaImage) -> Result<Vec<u8>> {
    if img.width == 0 || img.height == 0 || img.width > MAX_IMAGE_DIM || img.height > MAX_IMAGE_DIM
    {
        bail!(
            "invalid BMP encode dimensions {}x{} (must be 1..={MAX_IMAGE_DIM})",
            img.width,
            img.height
        );
    }
    let w = img.width as usize;
    let h = img.height as usize;
    let expected = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| anyhow::anyhow!("BMP encode size overflow"))?;
    if img.pixels.len() < expected {
        bail!("RGBA buffer truncated for BMP encode");
    }
    let width_i32 = i32::try_from(img.width).map_err(|_| anyhow::anyhow!("BMP width > i32"))?;
    let height_i32 = i32::try_from(img.height).map_err(|_| anyhow::anyhow!("BMP height > i32"))?;
    let pixel_bytes = u32::try_from(expected).map_err(|_| anyhow::anyhow!("BMP payload > u32"))?;
    const HEADER_LEN: u32 = 14 + 108;
    let file_size = HEADER_LEN
        .checked_add(pixel_bytes)
        .ok_or_else(|| anyhow::anyhow!("BMP file size overflow"))?;

    let mut out = vec![0u8; file_size as usize];
    out[0..2].copy_from_slice(b"BM");
    out[2..6].copy_from_slice(&file_size.to_le_bytes());
    out[10..14].copy_from_slice(&HEADER_LEN.to_le_bytes());
    out[14..18].copy_from_slice(&108u32.to_le_bytes()); // BITMAPV4HEADER
    out[18..22].copy_from_slice(&width_i32.to_le_bytes());
    out[22..26].copy_from_slice(&(-height_i32).to_le_bytes()); // top-down
    out[26..28].copy_from_slice(&1u16.to_le_bytes());
    out[28..30].copy_from_slice(&32u16.to_le_bytes());
    out[30..34].copy_from_slice(&3u32.to_le_bytes()); // BI_BITFIELDS
    out[34..38].copy_from_slice(&pixel_bytes.to_le_bytes());
    out[54..58].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
    out[58..62].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
    out[62..66].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
    out[66..70].copy_from_slice(&0xff00_0000u32.to_le_bytes());

    let dst = &mut out[HEADER_LEN as usize..];
    for (s, d) in img.pixels[..expected]
        .chunks_exact(4)
        .zip(dst.chunks_exact_mut(4))
    {
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = s[3];
    }
    Ok(out)
}

/// Compare two already-decoded RGBA8 images with per-channel tolerance (`channel_tolerance`, e.g.
/// 4 for subpixel AA) and optionally render a red-highlighted visual regression PNG.
pub fn compare_rgba_images(
    a: &RgbaImage,
    b: &RgbaImage,
    channel_tolerance: u8,
    max_mismatch_pct_threshold: f64,
    emit_diff_image: bool,
) -> Result<(VisualDiffSummary, Option<Vec<u8>>)> {
    if a.width != b.width || a.height != b.height {
        bail!(
            "screenshot dimensions differ: baseline {}x{} vs candidate {}x{}",
            a.width,
            a.height,
            b.width,
            b.height
        );
    }
    let expected = (a.width as usize)
        .checked_mul(a.height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "image dimensions overflow RGBA buffer size: {}x{}",
                a.width,
                a.height
            )
        })?;
    if a.pixels.len() < expected || b.pixels.len() < expected {
        bail!(
            "RGBA buffer truncated for {}x{} image: expected at least {expected} bytes, got baseline {} and candidate {}",
            a.width,
            a.height,
            a.pixels.len(),
            b.pixels.len()
        );
    }

    let total_pixels = (a.width as u64) * (a.height as u64);
    let mut mismatched = 0u64;
    let mut max_delta = 0u8;
    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;

    let mut diff_px = if emit_diff_image {
        vec![0u8; expected]
    } else {
        Vec::new()
    };

    for idx in 0..(total_pixels as usize) {
        let p = idx * 4;
        let dr = a.pixels[p].abs_diff(b.pixels[p]);
        let dg = a.pixels[p + 1].abs_diff(b.pixels[p + 1]);
        let db = a.pixels[p + 2].abs_diff(b.pixels[p + 2]);
        let da = a.pixels[p + 3].abs_diff(b.pixels[p + 3]);
        let dmax = dr.max(dg).max(db).max(da);
        if dmax > max_delta {
            max_delta = dmax;
        }

        let x = (idx as u32) % a.width;
        let y = (idx as u32) / a.width;

        if dmax > channel_tolerance {
            mismatched += 1;
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
            if emit_diff_image {
                diff_px[p] = 255;
                diff_px[p + 1] = 32;
                diff_px[p + 2] = 80;
                diff_px[p + 3] = 255;
            }
        } else if emit_diff_image {
            let luma = ((a.pixels[p] as u32 * 77
                + a.pixels[p + 1] as u32 * 150
                + a.pixels[p + 2] as u32 * 29)
                >> 8) as u8;
            let dimmed = (luma as u16 * 35 / 100) as u8 + 18;
            diff_px[p] = dimmed;
            diff_px[p + 1] = dimmed;
            diff_px[p + 2] = dimmed;
            diff_px[p + 3] = 255;
        }
    }

    let mismatch_pct = if total_pixels > 0 {
        (mismatched as f64 / total_pixels as f64) * 100.0
    } else {
        0.0
    };
    let changed_bbox = if mismatched > 0 {
        Some([min_x, min_y, max_x, max_y])
    } else {
        None
    };
    let summary = VisualDiffSummary {
        width: a.width,
        height: a.height,
        total_pixels,
        mismatched_pixels: mismatched,
        mismatch_pct,
        max_channel_delta: max_delta,
        changed_bbox,
        passed: mismatch_pct <= max_mismatch_pct_threshold,
    };

    let diff_png = if emit_diff_image {
        Some(encode_png_rgba(&RgbaImage {
            width: a.width,
            height: a.height,
            pixels: diff_px,
        })?)
    } else {
        None
    };

    Ok((summary, diff_png))
}

/// Compare two PNG buffers with per-channel tolerance (`channel_tolerance`, e.g. 4 for subpixel AA)
/// and optionally render a red-highlighted visual regression PNG!
pub fn compare_png_bytes(
    baseline_png: &[u8],
    candidate_png: &[u8],
    channel_tolerance: u8,
    max_mismatch_pct_threshold: f64,
    emit_diff_image: bool,
) -> Result<(VisualDiffSummary, Option<Vec<u8>>)> {
    let a = decode_png_rgba(baseline_png)?;
    let b = decode_png_rgba(candidate_png)?;
    compare_rgba_images(
        &a,
        &b,
        channel_tolerance,
        max_mismatch_pct_threshold,
        emit_diff_image,
    )
}

pub fn diff_png_files(
    baseline: &Path,
    candidate: &Path,
    diff_out: Option<&Path>,
    tolerance: u8,
    max_mismatch_pct: f64,
) -> Result<VisualDiffSummary> {
    let b1 =
        fs::read(baseline).with_context(|| format!("reading baseline {}", baseline.display()))?;
    let b2 = fs::read(candidate)
        .with_context(|| format!("reading candidate {}", candidate.display()))?;
    let (sum, img) = compare_png_bytes(&b1, &b2, tolerance, max_mismatch_pct, diff_out.is_some())?;
    if let (Some(out_p), Some(bytes)) = (diff_out, img) {
        if let Some(parent) = out_p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_p, bytes)?;
    }
    Ok(sum)
}

#[cfg(test)]
#[path = "png_diff_tests.rs"]
mod tests;
