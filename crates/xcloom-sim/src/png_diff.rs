#![allow(clippy::chunks_exact_to_as_chunks)]

use anyhow::{bail, Result};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use std::io::{self, Cursor, Read};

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

#[cfg(test)]
mod tests {
    use super::*;
    use crc32fast::Hasher as Crc32;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

    fn write_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) -> Result<()> {
        let len = u32::try_from(data.len())
            .map_err(|_| anyhow::anyhow!("PNG chunk payload length {} exceeds u32", data.len()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        let mut crc = Crc32::new();
        crc.update(ctype);
        crc.update(data);
        out.extend_from_slice(&crc.finalize().to_be_bytes());
        Ok(())
    }

    #[test]
    fn roundtrip_png_and_visual_diff_bbox() {
        let mut img_a = RgbaImage {
            width: 32,
            height: 24,
            pixels: vec![240u8; 32 * 24 * 4],
        };
        for a in img_a.pixels.chunks_exact_mut(4) {
            a[3] = 255;
        }
        let mut img_b = img_a.clone();
        // Paint a 3x2 changed patch at x=10..=12, y=5..=6
        for y in 5..=6usize {
            for x in 10..=12usize {
                let p = (y * 32 + x) * 4;
                img_b.pixels[p] = 10;
                img_b.pixels[p + 1] = 20;
                img_b.pixels[p + 2] = 200;
            }
        }
        let png_a = encode_png_rgba(&img_a).unwrap();
        let png_b = encode_png_rgba(&img_b).unwrap();

        let (sum, diff_out) = compare_png_bytes(&png_a, &png_b, 2, 0.0, true).unwrap();
        assert_eq!(sum.mismatched_pixels, 6);
        assert_eq!(sum.changed_bbox, Some([10, 5, 12, 6]));
        assert_eq!(sum.changed_bbox_text(), "10,5 3x2");
        assert!(!sum.passed);
        let (same, _) = compare_png_bytes(&png_a, &png_a, 2, 0.0, false).unwrap();
        assert_eq!(same.changed_bbox_text(), "none");
        let decoded_diff = decode_png_rgba(&diff_out.unwrap()).unwrap();
        assert_eq!(decoded_diff.width, 32);
        assert_eq!(decoded_diff.height, 24);
    }

    #[test]
    fn rejects_oversized_ihdr_dimensions_and_zlib_bombs_without_oom() {
        // 1. Forged 65535 x 65535 IHDR (~17 GB raw RGBA) must fail immediately with zero huge allocation
        let mut forged = Vec::new();
        forged.extend_from_slice(&PNG_SIG);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&65_535u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&65_535u32.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = 6;
        write_png_chunk(&mut forged, b"IHDR", &ihdr).unwrap();
        write_png_chunk(&mut forged, b"IEND", &[]).unwrap();
        let err = decode_png_rgba(&forged).unwrap_err().to_string();
        assert!(err.contains("exceed safety cap"), "unexpected err: {err}");

        // 2. 8x8 PNG header paired with a 2 MiB zlib zero-bomb IDAT must stop at .take(max_inflate)
        let mut zenc = ZlibEncoder::new(Vec::new(), Compression::fast());
        zenc.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        let bomb_idat = zenc.finish().unwrap();

        let mut bomb_png = Vec::new();
        bomb_png.extend_from_slice(&PNG_SIG);
        let mut small_ihdr = [0u8; 13];
        small_ihdr[0..4].copy_from_slice(&8u32.to_be_bytes());
        small_ihdr[4..8].copy_from_slice(&8u32.to_be_bytes());
        small_ihdr[8] = 8;
        small_ihdr[9] = 6;
        write_png_chunk(&mut bomb_png, b"IHDR", &small_ihdr).unwrap();
        write_png_chunk(&mut bomb_png, b"IDAT", &bomb_idat).unwrap();
        write_png_chunk(&mut bomb_png, b"IEND", &[]).unwrap();
        let bomb_err = decode_png_rgba(&bomb_png).unwrap_err().to_string();
        assert!(bomb_err.contains("zlib bomb"), "unexpected err: {bomb_err}");
    }

    #[test]
    fn decodes_grayscale_rgb_palette_trns_and_gray_alpha_color_types_with_all_5_filters() {
        let make_custom_png = |w: u32,
                               h: u32,
                               color_type: u8,
                               plte: Option<&[u8]>,
                               trns: Option<&[u8]>,
                               raw_scanlines: &[u8]|
         -> Vec<u8> {
            let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
            z.write_all(raw_scanlines).unwrap();
            let idat = z.finish().unwrap();

            let mut out = Vec::new();
            out.extend_from_slice(&PNG_SIG);
            let mut ihdr = [0u8; 13];
            ihdr[0..4].copy_from_slice(&w.to_be_bytes());
            ihdr[4..8].copy_from_slice(&h.to_be_bytes());
            ihdr[8] = 8;
            ihdr[9] = color_type;
            write_png_chunk(&mut out, b"IHDR", &ihdr).unwrap();
            if let Some(p) = plte {
                write_png_chunk(&mut out, b"PLTE", p).unwrap();
            }
            if let Some(t) = trns {
                write_png_chunk(&mut out, b"tRNS", t).unwrap();
            }
            write_png_chunk(&mut out, b"IDAT", &idat).unwrap();
            write_png_chunk(&mut out, b"IEND", &[]).unwrap();
            out
        };

        // 1. Grayscale (color_type=0), 2x1, filter 0 (None): [0, 80, 200]
        let g = decode_png_rgba(&make_custom_png(2, 1, 0, None, None, &[0, 80, 200])).unwrap();
        assert_eq!(&g.pixels[0..8], &[80, 80, 80, 255, 200, 200, 200, 255]);

        // 2. Indexed Palette (color_type=3) + tRNS alpha: index 0 -> (10,20,30,128), index 1 -> (200,210,220,255)
        let pal = [10u8, 20, 30, 200, 210, 220];
        let trns = [128u8];
        let p = decode_png_rgba(&make_custom_png(
            2,
            1,
            3,
            Some(&pal),
            Some(&trns),
            &[0, 0, 1],
        ))
        .unwrap();
        assert_eq!(&p.pixels[0..8], &[10, 20, 30, 128, 200, 210, 220, 255]);

        // 3. Grayscale+Alpha (color_type=4), filter 1 (Sub): [1, 50, 200, 10, 55] -> px0=(50,200), px1=(60,255)
        let ga =
            decode_png_rgba(&make_custom_png(2, 1, 4, None, None, &[1, 50, 200, 10, 55])).unwrap();
        assert_eq!(&ga.pixels[0..8], &[50, 50, 50, 200, 60, 60, 60, 255]);

        // 4. RGB (color_type=2), 1x5 testing filters 0 (None), 1 (Sub), 2 (Up), 3 (Average), 4 (Paeth)!
        let rows = [
            0, 10, 20, 30, // row 0 (None): (10,20,30)
            1, 15, 25, 35, // row 1 (Sub, left=0): (15,25,35)
            2, 5, 5, 5, // row 2 (Up + row1): (20,30,40)
            3, 10, 10, 10, // row 3 (Avg(0, row2) = (10,15,20) + 10): (20,25,30)
            4, 1, 2, 3, // row 4 (Paeth(0, row3, 0) = row3 + (1,2,3)): (21,27,33)
        ];
        let rgb = decode_png_rgba(&make_custom_png(1, 5, 2, None, None, &rows)).unwrap();
        assert_eq!(&rgb.pixels[16..20], &[21, 27, 33, 255]);
    }

    #[test]
    fn crop_points_to_1x_box_averages_3x_blocks_and_pads_outside_with_black() {
        // 6x3 px image at 3x = 2x1 pt: left point white, right point red.
        let mut pixels = Vec::new();
        for _y in 0..3 {
            for x in 0..6 {
                pixels.extend_from_slice(if x < 3 {
                    &[255, 255, 255, 255]
                } else {
                    &[255, 0, 0, 255]
                });
            }
        }
        let img = RgbaImage {
            width: 6,
            height: 3,
            pixels,
        };
        let one_x = img.crop_points_to_1x(0.0, 0.0, 2, 1, 3.0).unwrap();
        assert_eq!((one_x.width, one_x.height), (2, 1));
        assert_eq!(one_x.pixels, vec![255, 255, 255, 255, 255, 0, 0, 255]);

        let shifted = img.crop_points_to_1x(1.0, 0.0, 2, 1, 3.0).unwrap();
        assert_eq!(&shifted.pixels[0..4], &[255, 0, 0, 255]);
        assert_eq!(
            &shifted.pixels[4..8],
            &[0, 0, 0, 255],
            "outside the source is opaque black"
        );

        assert!(img.crop_points_to_1x(0.0, 0.0, 0, 1, 3.0).is_err());
        assert!(img.crop_points_to_1x(0.0, 0.0, 1, 1, f64::NAN).is_err());
    }

    #[test]
    fn decode_bmp_rgba_supports_top_down_bottom_up_24_32_bitfields_and_matches_png_parity() {
        // 1. Round-trip 3x2 RGBA image through encode_bmp_rgba (top-down 32-bit BI_BITFIELDS)
        //    and verify bit-for-bit parity with PNG encode/decode.
        let src = RgbaImage {
            width: 3,
            height: 2,
            pixels: vec![
                10, 20, 30, 255, 40, 50, 60, 128, 70, 80, 90, 255, // row 0
                100, 110, 120, 255, 130, 140, 150, 64, 160, 170, 180, 255, // row 1
            ],
        };
        let bmp = encode_bmp_rgba(&src).unwrap();
        let from_bmp = decode_bmp_rgba(&bmp).unwrap();
        let png = encode_png_rgba(&src).unwrap();
        let from_png = decode_png_rgba(&png).unwrap();
        assert_eq!(from_bmp.width, from_png.width);
        assert_eq!(from_bmp.height, from_png.height);
        assert_eq!(from_bmp.pixels, from_png.pixels);

        // 2. Bottom-up 24-bit BI_RGB BMP with 3-pixel rows (9 bytes padded to 12-byte 4-byte stride).
        let mut bmp24 = vec![0u8; 54 + 24];
        bmp24[0..2].copy_from_slice(b"BM");
        bmp24[2..6].copy_from_slice(&(78u32).to_le_bytes());
        bmp24[10..14].copy_from_slice(&(54u32).to_le_bytes());
        bmp24[14..18].copy_from_slice(&(40u32).to_le_bytes());
        bmp24[18..22].copy_from_slice(&(3i32).to_le_bytes());
        bmp24[22..26].copy_from_slice(&(2i32).to_le_bytes()); // bottom-up
        bmp24[26..28].copy_from_slice(&(1u16).to_le_bytes());
        bmp24[28..30].copy_from_slice(&(24u16).to_le_bytes());
        // Bottom row (row 1): (100,110,120), (130,140,150), (160,170,180) in BGR + 3 pad bytes
        bmp24[54..63].copy_from_slice(&[120, 110, 100, 150, 140, 130, 180, 170, 160]);
        // Top row (row 0): (10,20,30), (40,50,60), (70,80,90) in BGR + 3 pad bytes
        bmp24[66..75].copy_from_slice(&[30, 20, 10, 60, 50, 40, 90, 80, 70]);
        let dec24 = decode_bmp_rgba(&bmp24).unwrap();
        assert_eq!((dec24.width, dec24.height), (3, 2));
        assert_eq!(&dec24.pixels[0..4], &[10, 20, 30, 255]);
        assert_eq!(&dec24.pixels[12..16], &[100, 110, 120, 255]);

        // 3. Top-down 32-bit BITMAPV5HEADER (124-byte DIB header, BI_BITFIELDS, as emitted by
        //    macOS `simctl io screenshot --type=bmp`) with custom RGBA bitmasks.
        let mut bmp_v5 = vec![0u8; 138 + 4];
        bmp_v5[0..2].copy_from_slice(b"BM");
        bmp_v5[2..6].copy_from_slice(&(142u32).to_le_bytes());
        bmp_v5[10..14].copy_from_slice(&(138u32).to_le_bytes());
        bmp_v5[14..18].copy_from_slice(&(124u32).to_le_bytes()); // BITMAPV5HEADER
        bmp_v5[18..22].copy_from_slice(&(1i32).to_le_bytes());
        bmp_v5[22..26].copy_from_slice(&(-1i32).to_le_bytes()); // top-down
        bmp_v5[26..28].copy_from_slice(&(1u16).to_le_bytes());
        bmp_v5[28..30].copy_from_slice(&(32u16).to_le_bytes());
        bmp_v5[30..34].copy_from_slice(&(3u32).to_le_bytes()); // BI_BITFIELDS
                                                               // Custom RGBA order masks: R=0x000000ff, G=0x0000ff00, B=0x00ff0000, A=0 (opaque)
        bmp_v5[54..58].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
        bmp_v5[58..62].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
        bmp_v5[62..66].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
        bmp_v5[66..70].copy_from_slice(&0u32.to_le_bytes());
        bmp_v5[138..142].copy_from_slice(&[12, 34, 56, 0]);
        let dec_v5 = decode_bmp_rgba(&bmp_v5).unwrap();
        assert_eq!(dec_v5.pixels, vec![12, 34, 56, 255]);

        // 4. 32-bit BI_RGB (compression == 0): byte 3 is reserved BGRX padding, NOT alpha, so
        //    X=0x00 must decode as opaque A=255.
        let mut bmp32_rgb = vec![0u8; 54 + 4];
        bmp32_rgb[0..2].copy_from_slice(b"BM");
        bmp32_rgb[2..6].copy_from_slice(&(58u32).to_le_bytes());
        bmp32_rgb[10..14].copy_from_slice(&(54u32).to_le_bytes());
        bmp32_rgb[14..18].copy_from_slice(&(40u32).to_le_bytes());
        bmp32_rgb[18..22].copy_from_slice(&(1i32).to_le_bytes());
        bmp32_rgb[22..26].copy_from_slice(&(-1i32).to_le_bytes());
        bmp32_rgb[26..28].copy_from_slice(&(1u16).to_le_bytes());
        bmp32_rgb[28..30].copy_from_slice(&(32u16).to_le_bytes());
        bmp32_rgb[30..34].copy_from_slice(&(0u32).to_le_bytes()); // BI_RGB
        bmp32_rgb[54..58].copy_from_slice(&[90, 80, 70, 0]); // B=90, G=80, R=70, X=0
        let dec32_rgb = decode_bmp_rgba(&bmp32_rgb).unwrap();
        assert_eq!(dec32_rgb.pixels, vec![70, 80, 90, 255]);

        // 5. Fail-closed on malformed / truncated / unsupported BMP & 0x0 / huge encodes.
        assert!(decode_bmp_rgba(b"not a bmp").is_err());
        assert!(decode_bmp_rgba(&bmp[..40]).is_err());
        assert!(decode_bmp_rgba(&bmp[..bmp.len() - 1]).is_err());
        let mut bad_comp = bmp.clone();
        bad_comp[30..34].copy_from_slice(&1u32.to_le_bytes()); // BI_RLE8 unsupported
        assert!(decode_bmp_rgba(&bad_comp).is_err());
        let mut huge_dim = bmp.clone();
        huge_dim[18..22].copy_from_slice(&(20_000i32).to_le_bytes());
        assert!(decode_bmp_rgba(&huge_dim).is_err());

        let zero_img = RgbaImage {
            width: 0,
            height: 0,
            pixels: Vec::new(),
        };
        assert!(encode_png_rgba(&zero_img).is_err());
        assert!(encode_bmp_rgba(&zero_img).is_err());
        let huge_img = RgbaImage {
            width: 20_000,
            height: 1,
            pixels: Vec::new(),
        };
        assert!(encode_png_rgba(&huge_img).is_err());
        assert!(encode_bmp_rgba(&huge_img).is_err());
    }

    use proptest::prelude::*;
    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_png_rgba_encode_decode_lossless_roundtrip(
            w in 1u32..24u32,
            h in 1u32..24u32,
            seed in any::<u8>()
        ) {
            let mut pixels = vec![0u8; (w * h * 4) as usize];
            for (i, b) in pixels.iter_mut().enumerate() {
                *b = seed.wrapping_add((i as u8).wrapping_mul(17));
            }
            let img = RgbaImage { width: w, height: h, pixels: pixels.clone() };
            let encoded = encode_png_rgba(&img).unwrap();
            let decoded = decode_png_rgba(&encoded).unwrap();
            prop_assert_eq!(decoded.width, w);
            prop_assert_eq!(decoded.height, h);
            prop_assert_eq!(decoded.pixels, pixels);
        }
    }
}
