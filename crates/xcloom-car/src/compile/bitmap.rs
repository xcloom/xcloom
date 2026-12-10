use crate::raster::Canvas;
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::BufWriter;
use std::path::Path;

use super::rendition::{build_image_tlvs_ext, build_istc_block};

const MAX_PNG_DIMENSION: u32 = 16_384;
const MAX_PNG_PIXELS: u64 = 64_000_000;
const MAX_PNG_DECODED_BYTES: usize = 256 * 1024 * 1024;

pub(super) struct DecodedRgbaImage {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) rgba: Vec<u8>,
    pub(super) is_opaque: bool,
    pub(super) color_space_id: u32,
}

pub(super) fn decode_png_rgba8(
    png_bytes: &[u8],
    display_gamut_hint: Option<&str>,
) -> Result<DecodedRgbaImage> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().context("decoding PNG header")?;

    let hdr_info = reader.info();
    let hdr_w = hdr_info.width;
    let hdr_h = hdr_info.height;
    if hdr_w == 0
        || hdr_h == 0
        || hdr_w > MAX_PNG_DIMENSION
        || hdr_h > MAX_PNG_DIMENSION
        || (hdr_w as u64) * (hdr_h as u64) > MAX_PNG_PIXELS
    {
        bail!(
            "PNG dimensions {}x{} exceed safety limits (max {}x{} / {} pixels)",
            hdr_w,
            hdr_h,
            MAX_PNG_DIMENSION,
            MAX_PNG_DIMENSION,
            MAX_PNG_PIXELS
        );
    }

    let is_p3_profile = hdr_info
        .icc_profile
        .as_deref()
        .map(|icc| {
            // Scan ASCII profile description for "Display P3" / "P3"
            icc.windows(10)
                .any(|w| w.eq_ignore_ascii_case(b"Display P3"))
        })
        .unwrap_or(false)
        || matches!(
            display_gamut_hint
                .map(|s| s.to_ascii_lowercase())
                .as_deref(),
            Some("display-p3")
        );

    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG decoded frame buffer size overflow"))?;
    if buf_size > MAX_PNG_DECODED_BYTES {
        bail!("PNG decoded frame buffer ({buf_size} bytes) exceeds 256 MiB safety cap");
    }
    let mut raw = vec![0u8; buf_size];
    let out_info = reader.next_frame(&mut raw).context("decoding PNG frame")?;
    let frame = &raw[..out_info.buffer_size()];
    let width = out_info.width;
    let height = out_info.height;
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| anyhow::anyhow!("PNG dimensions overflow"))?;

    let mut rgba = Vec::with_capacity(pixel_count * 4);
    let mut is_opaque = true;

    match out_info.color_type {
        png::ColorType::Rgba => {
            rgba.extend_from_slice(&frame[..pixel_count * 4]);
            for px in rgba.as_chunks::<4>().0 {
                if px[3] != 255 {
                    is_opaque = false;
                    break;
                }
            }
        }
        png::ColorType::Rgb => {
            for px in frame[..pixel_count * 3].as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in frame[..pixel_count * 2].as_chunks::<2>().0 {
                if px[1] != 255 {
                    is_opaque = false;
                }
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

    Ok(DecodedRgbaImage {
        width,
        height,
        rgba,
        is_opaque,
        color_space_id: if is_p3_profile { 3 } else { 1 },
    })
}

pub(super) fn encode_png_rgba8_file(
    path: &Path,
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<()> {
    let file =
        fs::File::create(path).with_context(|| format!("creating PNG {}", path.display()))?;
    let w = BufWriter::new(file);
    let mut encoder = png::Encoder::new(w, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    encoder.set_filter(png::Filter::Sub);
    let mut writer = encoder.write_header().context("writing PNG header")?;
    writer
        .write_image_data(rgba)
        .context("writing PNG pixel data")?;
    Ok(())
}

/// Pixel storage of one bitmap rendition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PixelEncoding {
    /// Premultiplied BGRA8, sRGB / Display P3 (`BGRA`).
    Bgra,
    /// Premultiplied grey + alpha, Generic Gray Gamma 2.2 (`GA8`). `actool` stores every image
    /// whose pixels all have `r == g == b` this way.
    GrayAlpha,
}

/// A bitmap ready to encode (`premul` = premultiplied RGBA8, row 0 = top).
pub(super) struct Bitmap {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) premul: Vec<u8>,
    pub(super) encoding: PixelEncoding,
    pub(super) color_space_id: u32,
    pub(super) is_opaque: bool,
}

impl Bitmap {
    pub(super) fn from_straight(img: &DecodedRgbaImage) -> Bitmap {
        let mut premul = img.rgba.clone();
        for px in premul.as_chunks_mut::<4>().0 {
            let a = px[3] as u32;
            if a != 255 {
                for c in &mut px[..3] {
                    *c = ((*c as u32 * a + 127) / 255) as u8;
                }
            }
        }
        let gray = img.color_space_id == 1
            && img
                .rgba
                .as_chunks::<4>()
                .0
                .iter()
                .all(|p| p[0] == p[1] && p[1] == p[2]);
        Bitmap {
            width: img.width,
            height: img.height,
            premul,
            encoding: if gray {
                PixelEncoding::GrayAlpha
            } else {
                PixelEncoding::Bgra
            },
            color_space_id: if gray { 2 } else { img.color_space_id },
            is_opaque: img.is_opaque,
        }
    }

    pub(super) fn from_canvas(c: &Canvas) -> Bitmap {
        Bitmap {
            width: c.w as u32,
            height: c.h as u32,
            premul: c.px.clone(),
            encoding: PixelEncoding::Bgra,
            color_space_id: 1,
            is_opaque: c.is_opaque(),
        }
    }

    /// Grey + alpha mask with grey 0 (SF Symbol glyph caches).
    pub(super) fn from_alpha_mask(width: usize, height: usize, mask: &[u8]) -> Bitmap {
        let mut premul = vec![0u8; width * height * 4];
        for (px, &a) in premul.as_chunks_mut::<4>().0.iter_mut().zip(mask) {
            px[3] = a;
        }
        Bitmap {
            width: width as u32,
            height: height as u32,
            premul,
            encoding: PixelEncoding::GrayAlpha,
            color_space_id: 2,
            is_opaque: mask.iter().all(|&a| a == 255),
        }
    }

    /// Crop to the given column and row ranges (in order), used for 3-/9-part slicing.
    fn select(&self, cols: &[std::ops::Range<u32>], rows: &[std::ops::Range<u32>]) -> Bitmap {
        let xs: Vec<u32> = cols.iter().flat_map(|r| r.clone()).collect();
        let ys: Vec<u32> = rows.iter().flat_map(|r| r.clone()).collect();
        let mut premul = Vec::with_capacity(xs.len() * ys.len() * 4);
        for &y in &ys {
            for &x in &xs {
                let o = ((y * self.width + x) * 4) as usize;
                premul.extend_from_slice(&self.premul[o..o + 4]);
            }
        }
        Bitmap {
            width: xs.len() as u32,
            height: ys.len() as u32,
            is_opaque: premul.as_chunks::<4>().0.iter().all(|p| p[3] == 255),
            premul,
            encoding: self.encoding,
            color_space_id: self.color_space_id,
        }
    }

    fn pixel_format(&self) -> [u8; 4] {
        match self.encoding {
            PixelEncoding::Bgra => *b"BGRA",
            PixelEncoding::GrayAlpha => *b" 8AG",
        }
    }

    /// `(bytes_per_row, MLEC payload)`.
    fn encode(&self) -> (u32, Vec<u8>) {
        let w = self.width as usize;
        let h = self.height as usize;
        let bpp = match self.encoding {
            PixelEncoding::Bgra => 4,
            PixelEncoding::GrayAlpha => 2,
        };
        let bpr = (w * bpp + 31) & !31;
        let mut raw = vec![0u8; bpr * h];
        for y in 0..h {
            for x in 0..w {
                let s = &self.premul[(y * w + x) * 4..(y * w + x) * 4 + 4];
                let d = y * bpr + x * bpp;
                match self.encoding {
                    PixelEncoding::Bgra => raw[d..d + 4].copy_from_slice(&[s[2], s[1], s[0], s[3]]),
                    PixelEncoding::GrayAlpha => raw[d..d + 2].copy_from_slice(&[s[0], s[3]]),
                }
            }
        }
        (bpr as u32, mlec_payload(&raw, bpr, h, self.is_opaque))
    }
}

/// Wrap padded rows into a CoreUI `MLEC` payload (32-row `KCBC` LZFSE chunks, raw fallback).
fn mlec_payload(raw_bgra: &[u8], bpr: usize, h: usize, is_opaque: bool) -> Vec<u8> {
    const CHUNK_ROWS: usize = 32;
    let chunk_count = h.div_ceil(CHUNK_ROWS);
    let mut kcbc_buf = Vec::new();
    let mut lzfse_ok = h > 0;

    if lzfse_ok {
        let mut encoder = lzfse_rust::LzfseEncoder::default();
        let mut comp_chunk = Vec::new();
        for chunk_idx in 0..chunk_count {
            let start_row = chunk_idx * CHUNK_ROWS;
            let rows_in_chunk = (h - start_row).min(CHUNK_ROWS);
            let slice = &raw_bgra[start_row * bpr..(start_row + rows_in_chunk) * bpr];
            comp_chunk.clear();
            match encoder.encode_bytes(slice, &mut comp_chunk) {
                Ok(_) => {
                    kcbc_buf.extend_from_slice(b"KCBC");
                    kcbc_buf.extend_from_slice(&0u32.to_le_bytes());
                    kcbc_buf.extend_from_slice(&0u32.to_le_bytes());
                    kcbc_buf.extend_from_slice(&(rows_in_chunk as u32).to_le_bytes());
                    kcbc_buf.extend_from_slice(&(comp_chunk.len() as u32).to_le_bytes());
                    kcbc_buf.extend_from_slice(&comp_chunk);
                }
                Err(_) => {
                    lzfse_ok = false;
                    break;
                }
            }
        }
    }

    // CoreUI MLEC flags word: bit 0 (1) = chunked v1, bit 1 (2) = opaque bitmap.
    if lzfse_ok && kcbc_buf.len() < raw_bgra.len() {
        let mlec_ver: u32 = if is_opaque { 3 } else { 1 };
        let mut out = Vec::with_capacity(16 + kcbc_buf.len());
        out.extend_from_slice(b"MLEC");
        out.extend_from_slice(&mlec_ver.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes()); // compression = 4 (LZFSE)
        out.extend_from_slice(&(chunk_count as u32).to_le_bytes());
        out.extend_from_slice(&kcbc_buf);
        out
    } else {
        // Uncompressed raw premultiplied fallback (`version = 2, compression = 0`).
        let mut out = Vec::with_capacity(16 + raw_bgra.len());
        out.extend_from_slice(b"MLEC");
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(raw_bgra.len() as u32).to_le_bytes());
        out.extend_from_slice(raw_bgra);
        out
    }
}

/// Bitmap rendition `ISTC` with explicit slices / metrics (`layout` 12 = one-part scale,
/// 20..25 = three-part, 30/31 = nine-part).
#[allow(clippy::too_many_arguments)]
pub(super) fn bitmap_istc(
    bitmap: &Bitmap,
    rendition_flags: u32,
    scale: u16,
    layout: u16,
    name: &str,
    slices: &[[u32; 4]],
    metrics: [u32; 6],
) -> Vec<u8> {
    let (bpr, payload) = bitmap.encode();
    let tlvs = build_image_tlvs_ext(slices, metrics, Some(bpr));
    build_istc_block(
        rendition_flags,
        bitmap.width,
        bitmap.height,
        scale as u32 * 100,
        bitmap.pixel_format(),
        bitmap.color_space_id,
        layout,
        name,
        &tlvs,
        &payload,
    )
}

pub(super) fn plain_bitmap_istc(
    bitmap: &Bitmap,
    rendition_flags: u32,
    scale: u16,
    name: &str,
) -> Vec<u8> {
    let (w, h) = (bitmap.width, bitmap.height);
    bitmap_istc(
        bitmap,
        rendition_flags,
        scale,
        12,
        name,
        &[[0, 0, w, h]],
        [0, 0, 0, 0, w, h],
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliceMode {
    NinePart,
    ThreePartHorizontal,
    ThreePartVertical,
}

/// `resizing` of an image entry (cap insets and centre size in pixels).
#[derive(Debug, Clone, Copy)]
pub(super) struct SliceSpec {
    mode: SliceMode,
    tile: bool,
    top: u32,
    left: u32,
    bottom: u32,
    right: u32,
    center_w: Option<u32>,
    center_h: Option<u32>,
}

fn json_u32(v: Option<&serde_json::Value>) -> Option<u32> {
    let v = v?;
    let f = v
        .as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))?;
    (f.is_finite() && (0.0..=1_000_000.0).contains(&f)).then(|| f.round() as u32)
}

pub(super) fn parse_slice_spec(
    v: &serde_json::Value,
) -> std::result::Result<Option<SliceSpec>, String> {
    let mode = match v.get("mode").and_then(|m| m.as_str()).unwrap_or("") {
        "9-part" => SliceMode::NinePart,
        "3-part-horizontal" => SliceMode::ThreePartHorizontal,
        "3-part-vertical" => SliceMode::ThreePartVertical,
        "" | "none" => return Ok(None),
        other => return Err(format!("resizing mode '{other}' is not supported")),
    };
    let center = v.get("center");
    let tile = match center
        .and_then(|c| c.get("mode"))
        .and_then(|m| m.as_str())
        .unwrap_or("stretch")
    {
        "stretch" => false,
        "tile" => true,
        other => return Err(format!("resizing center mode '{other}' is not supported")),
    };
    let caps = v.get("cap-insets");
    let cap = |k: &str| json_u32(caps.and_then(|c| c.get(k))).unwrap_or(0);
    Ok(Some(SliceSpec {
        mode,
        tile,
        top: cap("top"),
        left: cap("left"),
        bottom: cap("bottom"),
        right: cap("right"),
        center_w: json_u32(center.and_then(|c| c.get("width"))),
        center_h: json_u32(center.and_then(|c| c.get("height"))),
    }))
}

/// Crop the stretchable centre to the declared centre size and compute `actool`'s slices.
/// Returns `(cropped bitmap, slices (y-up), layout)`.
pub(super) fn apply_slices(
    b: &Bitmap,
    s: &SliceSpec,
) -> std::result::Result<(Bitmap, Vec<[u32; 4]>, u16), String> {
    let (w, h) = (b.width, b.height);
    let horiz = matches!(s.mode, SliceMode::NinePart | SliceMode::ThreePartHorizontal);
    let vert = matches!(s.mode, SliceMode::NinePart | SliceMode::ThreePartVertical);
    let (left, right) = if horiz { (s.left, s.right) } else { (0, 0) };
    let (top, bottom) = if vert { (s.top, s.bottom) } else { (0, 0) };
    if left + right > w || top + bottom > h {
        return Err(format!(
            "cap insets ({left}+{right} x {top}+{bottom}) exceed the {w}x{h} image"
        ));
    }
    let cw = if horiz {
        s.center_w.unwrap_or(w - left - right).min(w - left - right)
    } else {
        w
    };
    let ch = if vert {
        s.center_h.unwrap_or(h - top - bottom).min(h - top - bottom)
    } else {
        h
    };
    let cols: Vec<std::ops::Range<u32>> = if horiz {
        vec![0..left + cw, w - right..w]
    } else {
        std::iter::once(0..w).collect()
    };
    let rows: Vec<std::ops::Range<u32>> = if vert {
        vec![0..top + ch, h - bottom..h]
    } else {
        std::iter::once(0..h).collect()
    };
    let cropped = b.select(&cols, &rows);
    let (cw2, ch2) = (cropped.width, cropped.height);
    let (mw, mh) = (cw2 - left - right, ch2 - top - bottom);
    let slices = match s.mode {
        SliceMode::NinePart => {
            let ys = [(ch2 - top, top), (bottom, mh), (0, bottom)];
            let xs = [(0, left), (left, mw), (cw2 - right, right)];
            let mut v = Vec::with_capacity(9);
            for (y, hh) in ys {
                for (x, ww) in xs {
                    v.push([x, y, ww, hh]);
                }
            }
            v
        }
        SliceMode::ThreePartHorizontal => vec![
            [0, 0, left, ch2],
            [left, 0, mw, ch2],
            [cw2 - right, 0, right, ch2],
        ],
        SliceMode::ThreePartVertical => vec![
            [0, ch2 - top, cw2, top],
            [0, bottom, cw2, mh],
            [0, 0, cw2, bottom],
        ],
    };
    let layout = match (s.mode, s.tile) {
        (SliceMode::NinePart, true) => 30,
        (SliceMode::NinePart, false) => 31,
        (SliceMode::ThreePartHorizontal, true) => 20,
        (SliceMode::ThreePartHorizontal, false) => 21,
        (SliceMode::ThreePartVertical, true) => 23,
        (SliceMode::ThreePartVertical, false) => 24,
    };
    Ok((cropped, slices, layout))
}

/// Alignment insets (`left, top, right, bottom`, pixels) from an entry.
pub(super) fn parse_alignment_insets(v: &serde_json::Value) -> [u32; 4] {
    let g = |k: &str| json_u32(v.get(k)).unwrap_or(0);
    [g("left"), g("top"), g("right"), g("bottom")]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SniffedImageFormat {
    Png,
    Jpeg,
    Webp,
    Heif,
    Pdf,
    Svg,
    Unknown,
}

fn is_heif_brand(brand: &[u8; 4]) -> bool {
    matches!(
        brand,
        b"mif1"
            | b"msf1"
            | b"heic"
            | b"heix"
            | b"hevc"
            | b"hevx"
            | b"heim"
            | b"heis"
            | b"hevm"
            | b"hevs"
            | b"avif"
            | b"avis"
    )
}

/// Sniff input image container format by magic bytes (with `%PDF-` strictly at offset 0)
/// for pixel decoding and unsupported-container detection. Output rendition encoding and
/// colorspace are decided by the filename extension to match Apple `actool`.
pub(super) fn sniff_image_format(bytes: &[u8], ext: &str) -> SniffedImageFormat {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        SniffedImageFormat::Png
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        SniffedImageFormat::Jpeg
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        SniffedImageFormat::Webp
    } else if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && bytes[8..12]
            .try_into()
            .ok()
            .is_some_and(|b: [u8; 4]| is_heif_brand(&b))
    {
        SniffedImageFormat::Heif
    } else if bytes.starts_with(b"%PDF-") {
        SniffedImageFormat::Pdf
    } else if ext == "webp" {
        SniffedImageFormat::Webp
    } else if ext == "heic" || ext == "heif" {
        SniffedImageFormat::Heif
    } else if ext == "svg" {
        SniffedImageFormat::Svg
    } else if ext == "pdf" {
        SniffedImageFormat::Pdf
    } else if ext == "jpg" || ext == "jpeg" {
        SniffedImageFormat::Jpeg
    } else {
        SniffedImageFormat::Unknown
    }
}

/// High-quality anti-aliased RGBA8 resampler: iteratively halves dimensions via exact 2x2 box
/// averaging while `src >= 2 * dst`, then finishes with smooth bilinear interpolation.
pub fn downsample_rgba_bilinear(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h {
        return src.to_vec();
    }
    let mut cur_w = src_w as usize;
    let mut cur_h = src_h as usize;
    let mut cur = src.to_vec();

    while cur_w >= (dst_w as usize) * 2 && cur_h >= (dst_h as usize) * 2 && cur_w >= 2 && cur_h >= 2
    {
        let nw = cur_w / 2;
        let nh = cur_h / 2;
        let mut next = vec![0u8; nw * nh * 4];
        for y in 0..nh {
            for x in 0..nw {
                let p00 = ((2 * y) * cur_w + (2 * x)) * 4;
                let p10 = p00 + 4;
                let p01 = p00 + cur_w * 4;
                let p11 = p01 + 4;
                let dst_off = (y * nw + x) * 4;
                for c in 0..4 {
                    let sum = cur[p00 + c] as u32
                        + cur[p10 + c] as u32
                        + cur[p01 + c] as u32
                        + cur[p11 + c] as u32;
                    next[dst_off + c] = ((sum + 2) / 4) as u8;
                }
            }
        }
        cur = next;
        cur_w = nw;
        cur_h = nh;
    }

    if cur_w == dst_w as usize && cur_h == dst_h as usize {
        return cur;
    }

    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let mut out = vec![0u8; dw * dh * 4];
    let scale_x = cur_w as f64 / dw as f64;
    let scale_y = cur_h as f64 / dh as f64;

    for y in 0..dh {
        let sy = ((y as f64 + 0.5) * scale_y - 0.5).clamp(0.0, (cur_h - 1) as f64);
        let y0 = sy.floor() as usize;
        let y1 = (y0 + 1).min(cur_h - 1);
        let wy = sy - y0 as f64;

        for x in 0..dw {
            let sx = ((x as f64 + 0.5) * scale_x - 0.5).clamp(0.0, (cur_w - 1) as f64);
            let x0 = sx.floor() as usize;
            let x1 = (x0 + 1).min(cur_w - 1);
            let wx = sx - x0 as f64;

            let i00 = (y0 * cur_w + x0) * 4;
            let i10 = (y0 * cur_w + x1) * 4;
            let i01 = (y1 * cur_w + x0) * 4;
            let i11 = (y1 * cur_w + x1) * 4;
            let out_off = (y * dw + x) * 4;

            for c in 0..4 {
                let top = cur[i00 + c] as f64 * (1.0 - wx) + cur[i10 + c] as f64 * wx;
                let bot = cur[i01 + c] as f64 * (1.0 - wx) + cur[i11 + c] as f64 * wx;
                let val = top * (1.0 - wy) + bot * wy;
                out[out_off + c] = val.round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    out
}
