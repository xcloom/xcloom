use anyhow::{bail, Context, Result};
use flate2::bufread::DeflateDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use xcloom_core::fs_safe::{atomic_write_bytes, read_bounded_regular_bytes};

/// PNG `tEXt` chunk keyword used to record idempotent badge application (`XCLoomBadge=<label>`).
pub const BADGE_TEXT_CHUNK_KEYWORD: &str = "XCLoomBadge";

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
const MAX_BADGE_DIMENSION: u32 = 8_192;
const MAX_BADGE_PIXELS: u64 = 33_554_432; // 32 megapixels
const MAX_BADGE_DECODED_BYTES: usize = 128 * 1024 * 1024;
const MAX_RENDERED_LABEL_CHARS: usize = 10;
const MAX_ICON_INFO_PLIST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ICON_PNG_BYTES: u64 = 16 * 1024 * 1024;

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

struct NormalizedCgbiPng {
    standard_png: Vec<u8>,
    ihdr_color_type: u8,
    /// Apple CgBI chunk flags (big-endian u32): bit `0x04` indicates opaque RGBX padding in the
    /// alpha channel (ImageIO forces alpha to 255 without unpremultiplying).
    cgbi_flags: u32,
}

fn check_badge_dimensions(w: u32, h: u32) -> Result<()> {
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
    Ok(())
}

/// Exact unfiltered raw PNG scanline byte count (including 1 filter byte per non-empty scanline)
/// implied by `IHDR` `(width, height, bit_depth, color_type, interlace)`.
fn expected_png_raw_scanline_bytes(
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    interlace: u8,
) -> Result<usize> {
    let channels: u64 = match (color_type, bit_depth) {
        (2, 8 | 16) => 3,
        (6, 8 | 16) => 4,
        _ => bail!("unsupported CgBI PNG color_type={color_type} bit_depth={bit_depth}"),
    };
    let bits_per_pixel = channels * (bit_depth as u64);
    let pass_bytes = |pw: u64, ph: u64| -> Option<u64> {
        if pw == 0 || ph == 0 {
            return Some(0);
        }
        let row_bits = pw.checked_mul(bits_per_pixel)?;
        let row_bytes = row_bits.checked_add(7)? / 8;
        ph.checked_mul(row_bytes.checked_add(1)?)
    };
    let total: u64 = match interlace {
        0 => pass_bytes(width as u64, height as u64)
            .ok_or_else(|| anyhow::anyhow!("CgBI PNG scanline size overflow"))?,
        1 => {
            // Standard Adam7 7-pass starting offsets and strides.
            const ADAM7: [(u64, u64, u64, u64); 7] = [
                (0, 0, 8, 8),
                (4, 0, 8, 8),
                (0, 4, 4, 8),
                (2, 0, 4, 4),
                (0, 2, 2, 4),
                (1, 0, 2, 2),
                (0, 1, 1, 2),
            ];
            let mut sum = 0u64;
            for (x0, y0, dx, dy) in ADAM7 {
                let pw = if (width as u64) > x0 {
                    ((width as u64) - x0).div_ceil(dx)
                } else {
                    0
                };
                let ph = if (height as u64) > y0 {
                    ((height as u64) - y0).div_ceil(dy)
                } else {
                    0
                };
                let pb = pass_bytes(pw, ph)
                    .ok_or_else(|| anyhow::anyhow!("CgBI Adam7 scanline size overflow"))?;
                sum = sum
                    .checked_add(pb)
                    .ok_or_else(|| anyhow::anyhow!("CgBI Adam7 scanline total overflow"))?;
            }
            sum
        }
        other => bail!("unsupported CgBI PNG interlace method {other}"),
    };
    // Allow 1 filter byte per scanline above MAX_BADGE_DECODED_BYTES (for 8-bit 32 MP images, or
    // 2x for 16-bit images before STRIP_16) while staying tightly bounded.
    let max_raw = (MAX_BADGE_DECODED_BYTES as u64) * (if bit_depth == 16 { 2 } else { 1 })
        + (MAX_BADGE_DIMENSION as u64) * 2;
    if total == 0 || total > max_raw {
        bail!("CgBI PNG expected scanline bytes ({total}) exceed safety limit");
    }
    usize::try_from(total).context("CgBI PNG expected scanline size overflow")
}

fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).context("PNG chunk length exceeds u32")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(ctype);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
    Ok(())
}

/// Detect and convert an Apple-optimized `CgBI` PNG (as emitted by `xcrun pngcrush -iphone` or
/// `xcrun actool --compress-pngs` in Xcode iOS device builds) into a standard zlib-framed PNG so
/// the standard `png` decoder can unfilter and expand it. Returns `Ok(None)` for non-`CgBI` PNGs.
fn normalize_apple_cgbi_png(png_bytes: &[u8]) -> Result<Option<NormalizedCgbiPng>> {
    if png_bytes.len() < 20 || png_bytes[..8] != PNG_SIGNATURE {
        return Ok(None);
    }
    if &png_bytes[12..16] != b"CgBI" {
        return Ok(None);
    }

    let mut pos = 8usize;
    let mut saw_cgbi = false;
    let mut cgbi_flags = 0u32;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut ihdr_color_type = 0u8;
    let mut expected_inflated = 0usize;
    let mut idat_raw = Vec::new();
    // Forward only decoding-essential chunks (`IHDR`, `PLTE`, `tRNS`): Apple `pngcrush -iphone`
    // also strips zlib headers from `iCCP`/`zTXt`, and `encode_badged_rgba8_png` re-encodes fresh
    // standard RGBA8 chunks while `has_badge_marker` inspects the original input bytes.
    let mut decode_chunks: Vec<([u8; 4], &[u8])> = Vec::new();
    let mut saw_idat = false;
    let mut idat_ended = false;

    while let Some(hdr) = png_bytes.get(pos..pos.saturating_add(8)) {
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let ctype: [u8; 4] = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let data_start = pos
            .checked_add(8)
            .ok_or_else(|| anyhow::anyhow!("CgBI PNG offset overflow"))?;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("CgBI PNG chunk length overflow"))?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| anyhow::anyhow!("CgBI PNG chunk CRC overflow"))?;
        if crc_end > png_bytes.len() {
            bail!("truncated CgBI PNG chunk");
        }

        let expected_crc = u32::from_be_bytes([
            png_bytes[data_end],
            png_bytes[data_end + 1],
            png_bytes[data_end + 2],
            png_bytes[data_end + 3],
        ]);
        let actual_crc = crc32fast::hash(&png_bytes[pos + 4..data_end]);
        if expected_crc != actual_crc {
            bail!("corrupt CRC in CgBI PNG chunk");
        }

        let data = &png_bytes[data_start..data_end];
        match &ctype {
            b"CgBI" => {
                if saw_cgbi || saw_ihdr || len != 4 {
                    bail!("malformed Apple CgBI chunk");
                }
                cgbi_flags = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                saw_cgbi = true;
            }
            b"IHDR" => {
                if saw_ihdr || len != 13 {
                    bail!("malformed IHDR chunk in CgBI PNG");
                }
                let w = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let h = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                check_badge_dimensions(w, h)?;
                let bit_depth = data[8];
                ihdr_color_type = data[9];
                let compression = data[10];
                let filter = data[11];
                let interlace = data[12];
                if compression != 0 || filter != 0 {
                    bail!("unsupported CgBI PNG compression={compression} filter={filter}");
                }
                expected_inflated =
                    expected_png_raw_scanline_bytes(w, h, bit_depth, ihdr_color_type, interlace)?;
                saw_ihdr = true;
                decode_chunks.push((ctype, data));
            }
            b"iDOT" => {
                if !saw_ihdr {
                    bail!("iDOT appeared before IHDR in CgBI PNG");
                }
                if saw_idat {
                    bail!("iDOT appeared after IDAT in CgBI PNG");
                }
                // Apple parallel-decode strip index: offsets are invalidated once IDAT is re-framed.
            }
            b"IDAT" => {
                if !saw_ihdr {
                    bail!("IDAT appeared before IHDR in CgBI PNG");
                }
                if idat_ended {
                    bail!("non-consecutive IDAT chunks in CgBI PNG");
                }
                if idat_raw.len().saturating_add(data.len()) > MAX_BADGE_DECODED_BYTES {
                    bail!("CgBI PNG compressed IDAT exceeds safety limit");
                }
                saw_idat = true;
                idat_raw.extend_from_slice(data);
            }
            b"IEND" => {
                if len != 0 {
                    bail!("malformed IEND chunk in CgBI PNG");
                }
                saw_iend = true;
                break;
            }
            _ => {
                if !saw_ihdr {
                    bail!("unexpected chunk before IHDR in CgBI PNG");
                }
                if saw_idat {
                    idat_ended = true;
                } else if matches!(&ctype, b"PLTE" | b"tRNS") {
                    decode_chunks.push((ctype, data));
                }
            }
        }
        pos = crc_end;
    }

    if !saw_cgbi || !saw_ihdr || !saw_idat || !saw_iend {
        bail!("incomplete CgBI PNG stream");
    }

    // Apple CgBI omits the 2-byte zlib header and 4-byte Adler-32 trailer (raw RFC 1951 deflate).
    // Real `actool --compress-pngs` writes one continuous raw-deflate stream split across IDATs
    // (`BFINAL=0` on the first strip); the loop defensively handles independently terminated
    // `BFINAL=1` strips as well while rejecting trailing streams and excess scanline bytes.
    let mut inflated = Vec::with_capacity(expected_inflated.min(4 * 1024 * 1024));
    let mut offset = 0usize;
    let mut decoder = DeflateDecoder::new(&idat_raw[..]);
    while offset < idat_raw.len() {
        let remaining = expected_inflated
            .saturating_sub(inflated.len())
            .saturating_add(1);
        decoder.reset(&idat_raw[offset..]);
        let before = inflated.len();
        decoder
            .by_ref()
            .take(remaining as u64)
            .read_to_end(&mut inflated)
            .context("inflating Apple CgBI raw-deflate IDAT stream")?;
        if inflated.len() > expected_inflated {
            bail!(
                "CgBI PNG inflated scanlines exceed expected IHDR size ({expected_inflated} bytes)"
            );
        }
        let consumed = usize::try_from(decoder.total_in())
            .context("CgBI deflate consumed byte count overflow")?;
        if consumed == 0 || inflated.len() == before {
            bail!("empty or stalled deflate stream in Apple CgBI IDAT");
        }
        offset += consumed;
        if inflated.len() == expected_inflated {
            break;
        }
    }
    if offset != idat_raw.len() {
        bail!(
            "unexpected trailing data ({} bytes) after Apple CgBI IDAT stream",
            idat_raw.len() - offset
        );
    }
    if inflated.len() != expected_inflated {
        bail!(
            "truncated Apple CgBI scanlines: got {} bytes, expected {expected_inflated}",
            inflated.len()
        );
    }

    let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    zlib_enc
        .write_all(&inflated)
        .context("re-framing CgBI scanlines into standard zlib IDAT")?;
    let standard_idat = zlib_enc
        .finish()
        .context("finishing standard zlib IDAT for CgBI PNG")?;

    let mut standard_png = Vec::with_capacity(png_bytes.len() + 32);
    standard_png.extend_from_slice(&PNG_SIGNATURE);
    for (ctype, data) in decode_chunks {
        push_png_chunk(&mut standard_png, &ctype, data)?;
    }
    push_png_chunk(&mut standard_png, b"IDAT", &standard_idat)?;
    push_png_chunk(&mut standard_png, b"IEND", &[])?;

    Ok(Some(NormalizedCgbiPng {
        standard_png,
        ihdr_color_type,
        cgbi_flags,
    }))
}

fn unpremultiply_cgbi_channel(premultiplied: u8, alpha: u8) -> u8 {
    match alpha {
        0 => 0,
        255 => premultiplied,
        a => ((((premultiplied as u32) * 255) + ((a as u32) / 2)) / (a as u32)).min(255) as u8,
    }
}

fn decode_png_to_rgba8(png_bytes: &[u8]) -> Result<DecodedRgba8> {
    let cgbi = normalize_apple_cgbi_png(png_bytes)?;
    let input = cgbi
        .as_ref()
        .map_or(png_bytes, |n| n.standard_png.as_slice());

    let mut decoder = png::Decoder::new(Cursor::new(input));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().context("decoding PNG header")?;

    let info = reader.info();
    check_badge_dimensions(info.width, info.height)?;

    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG decoded frame buffer size overflow"))?;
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

    // Apple CgBI stores RGB/RGBA channels in BGR/BGRA byte order with premultiplied alpha.
    // When flag bit `0x04` is set, Apple ImageIO treats the 4th byte as opaque padding (A=255)
    // without unpremultiplying RGB.
    if let Some(cgbi_meta) = cgbi {
        let opaque_padding = (cgbi_meta.cgbi_flags & 0x04) != 0;
        match cgbi_meta.ihdr_color_type {
            2 => {
                for px in rgba.as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                }
            }
            6 if opaque_padding => {
                for px in rgba.as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                    px[3] = 255;
                }
            }
            6 => {
                for px in rgba.as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                    let a = px[3];
                    px[0] = unpremultiply_cgbi_channel(px[0], a);
                    px[1] = unpremultiply_cgbi_channel(px[1], a);
                    px[2] = unpremultiply_cgbi_channel(px[2], a);
                }
            }
            _ => {}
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
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::Filter::Sub);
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

fn load_bundle_icon_prefixes(dir: &Path, root_canon: &Path) -> BTreeSet<String> {
    let mut prefixes = BTreeSet::new();
    for cand in [dir.join("Info.plist"), dir.join("Contents/Info.plist")] {
        let is_regular = fs::symlink_metadata(&cand)
            .ok()
            .is_some_and(|sm| sm.file_type().is_file());
        if !is_regular {
            continue;
        }
        let Ok(raw) =
            read_bounded_regular_bytes(&cand, MAX_ICON_INFO_PLIST_BYTES, Some(root_canon))
        else {
            continue;
        };
        if let Some(dict) = PlistValue::from_reader(Cursor::new(&raw))
            .ok()
            .and_then(PlistValue::into_dictionary)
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
    root_dir: &Path,
    root_canon: &Path,
    cur: &Path,
    inherited_prefixes: &BTreeSet<String>,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut active_prefixes = inherited_prefixes.clone();
    for p in load_bundle_icon_prefixes(cur, root_canon) {
        active_prefixes.insert(p);
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(cur)
        .with_context(|| format!("reading directory {}", cur.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("iterating directory {}", cur.display()))?
        .into_iter()
        .map(|x| x.path())
        .collect();
    entries.sort();

    for p in entries {
        let sm = fs::symlink_metadata(&p)
            .with_context(|| format!("inspecting bundle entry {}", p.display()))?;
        if sm.file_type().is_symlink() {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "_CodeSignature" || fname == "SC_Info" || fname.starts_with("._") {
            continue;
        }
        if sm.is_dir() {
            walk_and_collect_icon_pngs(root_dir, root_canon, &p, &active_prefixes, out)?;
        } else if sm.is_file() && is_app_icon_png_path(&p, &active_prefixes) {
            out.push(p.strip_prefix(root_dir).unwrap_or(&p).to_path_buf());
        }
    }
    Ok(())
}

fn collect_app_icon_pngs_with_canon(dir: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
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
    let root_canon = fs::canonicalize(dir)
        .with_context(|| format!("canonicalizing badge target directory {}", dir.display()))?;
    let empty_prefixes = BTreeSet::new();
    let mut rel_paths = Vec::new();
    walk_and_collect_icon_pngs(dir, &root_canon, dir, &empty_prefixes, &mut rel_paths)?;
    Ok((root_canon, rel_paths))
}

/// Discover all app-icon `.png` files inside an `.app` bundle or asset directory
/// (`AppIcon*.png`, `Icon*.png`, `*.appiconset/*.png`, and any `CFBundleIconFiles` entries in
/// `Info.plist`), returning deterministic paths relative to `dir`.
///
/// Fails closed if `dir` is a symlink or not a directory, reads `Info.plist` files via bounded
/// regular-file reads confined to `dir`, and skips symlinks, `_CodeSignature`, `SC_Info`, and
/// AppleDouble `._*` entries.
pub fn collect_app_icon_pngs(dir: &Path) -> Result<Vec<PathBuf>> {
    Ok(collect_app_icon_pngs_with_canon(dir)?.1)
}

/// Discover and badge all app-icon `.png` files inside an `.app` bundle or asset directory
/// (`AppIcon*.png`, `Icon*.png`, `*.appiconset/*.png`, and any `CFBundleIconFiles` entries in `Info.plist`).
/// Idempotent: already-badged PNGs with the same `label` retain exact bytes on disk.
/// Returns the number of app-icon PNG files processed.
pub fn badge_app_icons_in_dir(dir: &Path, label: &str) -> Result<usize> {
    let norm = normalize_badge_label(label)?;
    let (root_canon, rel_paths) = collect_app_icon_pngs_with_canon(dir)?;

    for rel_path in &rel_paths {
        let icon_path = dir.join(rel_path);
        let perms = fs::symlink_metadata(&icon_path)
            .with_context(|| format!("inspecting app icon PNG {}", icon_path.display()))?
            .permissions();
        let raw = read_bounded_regular_bytes(&icon_path, MAX_ICON_PNG_BYTES, Some(&root_canon))
            .map_err(|e| e.into_anyhow("app icon PNG", &icon_path, Some(&root_canon), None))?;
        let badged = badge_png_bytes(&raw, &norm)
            .with_context(|| format!("badging app icon PNG {}", icon_path.display()))?;
        if badged != raw {
            atomic_write_bytes(&icon_path, &badged)
                .with_context(|| format!("replacing app icon PNG {}", icon_path.display()))?;
            let _ = fs::set_permissions(&icon_path, perms);
        }
    }

    Ok(rel_paths.len())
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

        assert_eq!(
            collect_app_icon_pngs(&app).unwrap(),
            vec![
                PathBuf::from("AppIcon60x60@2x.png"),
                PathBuf::from("BrandPrimary60x60@3x.png"),
            ]
        );
        #[cfg(unix)]
        {
            let link_root = tmp.path().join("Link.app");
            std::os::unix::fs::symlink(&app, &link_root).unwrap();
            assert!(collect_app_icon_pngs(&link_root).is_err());
        }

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

    fn encode_synthetic_cgbi_png(
        width: u32,
        height: u32,
        color_type: u8,
        scanlines: &[u8],
        split_into_two_idat_with_idot: bool,
    ) -> Vec<u8> {
        use flate2::write::DeflateEncoder;

        let mut out = Vec::new();
        out.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(&mut out, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(color_type);
        ihdr.extend_from_slice(&[0, 0, 0]);
        push_png_chunk(&mut out, b"IHDR", &ihdr).unwrap();

        if split_into_two_idat_with_idot {
            push_png_chunk(&mut out, b"iDOT", &[0u8; 28]).unwrap();
            let mid = scanlines.len() / 2;
            for part in [&scanlines[..mid], &scanlines[mid..]] {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
                enc.write_all(part).unwrap();
                let raw_deflate = enc.finish().unwrap();
                push_png_chunk(&mut out, b"IDAT", &raw_deflate).unwrap();
            }
        } else {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(scanlines).unwrap();
            let raw_deflate = enc.finish().unwrap();
            push_png_chunk(&mut out, b"IDAT", &raw_deflate).unwrap();
        }
        push_png_chunk(&mut out, b"IEND", &[]).unwrap();
        out
    }

    #[test]
    fn badges_apple_cgbi_rgba_bgra_premultiplied_multi_idat_and_rgb_pngs() {
        // 1. 24x24 RGBA Apple CgBI PNG with iDOT + 2 independent raw-deflate IDAT chunks:
        //    logical straight RGBA pixel is [R=200, G=100, B=50, A=128] ->
        //    CgBI premultiplied BGRA is [B'=25, G'=50, R'=100, A=128].
        let w = 24u32;
        let h = 24u32;
        let mut row = Vec::with_capacity(1 + (w as usize) * 4);
        row.push(0); // Filter: None
        row.extend_from_slice(&[25u8, 50, 100, 128].repeat(w as usize));
        let scanlines = row.repeat(h as usize);
        let cgbi_rgba = encode_synthetic_cgbi_png(w, h, 6, &scanlines, true);
        let badged = badge_png_bytes(&cgbi_rgba, "DEV").unwrap();
        assert!(has_badge_marker(&badged, "DEV"));
        // Output is a standard PNG (no CgBI/iDOT) and strictly idempotent on second call.
        assert_ne!(&badged[12..16], b"CgBI");
        assert_eq!(badge_png_bytes(&badged, "DEV").unwrap(), badged);

        let dec = decode_png_to_rgba8(&badged).unwrap();
        assert_eq!((dec.width, dec.height), (w, h));
        // Top-left pixel (outside bottom-right badge) must be restored to straight RGBA
        // (within +/-1 rounding from 8-bit premultiplication).
        assert!((dec.rgba[0] as i16 - 200).abs() <= 1, "R={}", dec.rgba[0]);
        assert!((dec.rgba[1] as i16 - 100).abs() <= 1, "G={}", dec.rgba[1]);
        assert!((dec.rgba[2] as i16 - 50).abs() <= 1, "B={}", dec.rgba[2]);
        assert_eq!(dec.rgba[3], 128);

        // 2. 20x20 RGB (color_type=2) Apple CgBI PNG stored as BGR [50, 100, 200].
        let mut rgb_row = Vec::with_capacity(1 + 20 * 3);
        rgb_row.push(0);
        rgb_row.extend_from_slice(&[50u8, 100, 200].repeat(20));
        let rgb_scanlines = rgb_row.repeat(20);
        let cgbi_rgb = encode_synthetic_cgbi_png(20, 20, 2, &rgb_scanlines, false);
        let badged_rgb = badge_png_bytes(&cgbi_rgb, "DEV").unwrap();
        let dec_rgb = decode_png_to_rgba8(&badged_rgb).unwrap();
        assert_eq!(&dec_rgb.rgba[0..4], &[200, 100, 50, 255]);

        // 3. `badge_app_icons_in_dir` handles CgBI `AppIcon60x60@2x.png` in place.
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("CgbiApp.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("AppIcon60x60@2x.png"), &cgbi_rgba).unwrap();
        assert_eq!(badge_app_icons_in_dir(&app, "DEV").unwrap(), 1);
        let on_disk = fs::read(app.join("AppIcon60x60@2x.png")).unwrap();
        assert!(has_badge_marker(&on_disk, "DEV"));
        assert_eq!(badge_app_icons_in_dir(&app, "DEV").unwrap(), 1);
        assert_eq!(fs::read(app.join("AppIcon60x60@2x.png")).unwrap(), on_disk);

        // 4. Corrupt CgBI CRC and malformed CgBI payload length fail closed.
        let mut bad_crc = cgbi_rgba.clone();
        bad_crc[20] ^= 0xff;
        assert!(badge_png_bytes(&bad_crc, "DEV").is_err());

        let mut ihdr_1x1 = Vec::with_capacity(13);
        ihdr_1x1.extend_from_slice(&1u32.to_be_bytes());
        ihdr_1x1.extend_from_slice(&1u32.to_be_bytes());
        ihdr_1x1.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut raw_1x1_enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
        raw_1x1_enc.write_all(&[0, 50, 100, 200, 255]).unwrap();
        let raw_1x1 = raw_1x1_enc.finish().unwrap();

        let mut bad_len = Vec::new();
        bad_len.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(&mut bad_len, b"CgBI", &[1, 2, 3]).unwrap();
        push_png_chunk(&mut bad_len, b"IHDR", &ihdr_1x1).unwrap();
        push_png_chunk(&mut bad_len, b"IDAT", &raw_1x1).unwrap();
        push_png_chunk(&mut bad_len, b"IEND", &[]).unwrap();
        let bad_len_err = badge_png_bytes(&bad_len, "DEV").unwrap_err().to_string();
        assert!(
            bad_len_err.contains("malformed Apple CgBI chunk"),
            "{bad_len_err}"
        );

        // 5. Strict chunk ordering: iDOT before IHDR, non-consecutive IDAT, and unsupported ct4 fail closed.
        let mut idot_before_ihdr = Vec::new();
        idot_before_ihdr.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(&mut idot_before_ihdr, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
        push_png_chunk(&mut idot_before_ihdr, b"iDOT", &[0u8; 28]).unwrap();
        push_png_chunk(&mut idot_before_ihdr, b"IHDR", &ihdr_1x1).unwrap();
        push_png_chunk(&mut idot_before_ihdr, b"IDAT", &raw_1x1).unwrap();
        push_png_chunk(&mut idot_before_ihdr, b"IEND", &[]).unwrap();
        assert!(badge_png_bytes(&idot_before_ihdr, "DEV")
            .unwrap_err()
            .to_string()
            .contains("iDOT appeared before IHDR"));

        let mut split_idat_with_text = Vec::new();
        split_idat_with_text.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(
            &mut split_idat_with_text,
            b"CgBI",
            &[0x30, 0x00, 0x20, 0x02],
        )
        .unwrap();
        push_png_chunk(&mut split_idat_with_text, b"IHDR", &ihdr_1x1).unwrap();
        push_png_chunk(&mut split_idat_with_text, b"IDAT", &raw_1x1[..2]).unwrap();
        push_png_chunk(&mut split_idat_with_text, b"tEXt", b"k\0v").unwrap();
        push_png_chunk(&mut split_idat_with_text, b"IDAT", &raw_1x1[2..]).unwrap();
        push_png_chunk(&mut split_idat_with_text, b"IEND", &[]).unwrap();
        assert!(badge_png_bytes(&split_idat_with_text, "DEV")
            .unwrap_err()
            .to_string()
            .contains("non-consecutive IDAT"));

        // 6. Trailing empty or excess raw-deflate blocks fail closed immediately at IHDR scanline bound.
        let mut trailing_empty = raw_1x1.clone();
        trailing_empty.extend_from_slice(&[0x03, 0x00]); // empty final raw-deflate block
        let mut with_trailing = Vec::new();
        with_trailing.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(&mut with_trailing, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
        push_png_chunk(&mut with_trailing, b"IHDR", &ihdr_1x1).unwrap();
        push_png_chunk(&mut with_trailing, b"IDAT", &trailing_empty).unwrap();
        push_png_chunk(&mut with_trailing, b"IEND", &[]).unwrap();
        assert!(badge_png_bytes(&with_trailing, "DEV")
            .unwrap_err()
            .to_string()
            .contains("trailing data"));

        let mut excess_enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
        excess_enc.write_all(&[0u8; 64]).unwrap();
        let excess_raw = excess_enc.finish().unwrap();
        let mut with_excess = Vec::new();
        with_excess.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(&mut with_excess, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
        push_png_chunk(&mut with_excess, b"IHDR", &ihdr_1x1).unwrap();
        push_png_chunk(&mut with_excess, b"IDAT", &excess_raw).unwrap();
        push_png_chunk(&mut with_excess, b"IEND", &[]).unwrap();
        assert!(badge_png_bytes(&with_excess, "DEV")
            .unwrap_err()
            .to_string()
            .contains("exceed expected IHDR size"));

        // 7. CgBI flag bit 0x04 treats 4th byte as opaque RGBX padding (alpha=255, no unpremultiply)
        //    and raw-deflate iCCP/zTXt chunks are stripped cleanly from the normalized standard PNG.
        let mut opaque_flag_png = Vec::new();
        opaque_flag_png.extend_from_slice(&PNG_SIGNATURE);
        push_png_chunk(&mut opaque_flag_png, b"CgBI", &[0x30, 0x00, 0x20, 0x06]).unwrap();
        push_png_chunk(&mut opaque_flag_png, b"IHDR", &ihdr_1x1).unwrap();
        push_png_chunk(&mut opaque_flag_png, b"iCCP", b"P3\0\0\x95\xd0\x3f\x6b").unwrap();
        push_png_chunk(&mut opaque_flag_png, b"zTXt", b"k\0\0\xf3\x48\xcd\xc9").unwrap();
        let mut opaque_enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
        opaque_enc.write_all(&[0, 25, 50, 100, 128]).unwrap();
        let opaque_idat = opaque_enc.finish().unwrap();
        push_png_chunk(&mut opaque_flag_png, b"IDAT", &opaque_idat).unwrap();
        push_png_chunk(&mut opaque_flag_png, b"IEND", &[]).unwrap();
        let norm = normalize_apple_cgbi_png(&opaque_flag_png).unwrap().unwrap();
        assert!(!norm
            .standard_png
            .windows(4)
            .any(|w| w == b"iCCP" || w == b"zTXt"));
        let dec_opaque = decode_png_to_rgba8(&opaque_flag_png).unwrap();
        assert_eq!(dec_opaque.rgba, vec![100, 50, 25, 255]);

        // 8. 8192x4096 (MAX_BADGE_PIXELS = 32 MP) RGBA CgBI scanline budget allows filter bytes.
        assert_eq!(
            expected_png_raw_scanline_bytes(8192, 4096, 8, 6, 0).unwrap(),
            4096 * (1 + 8192 * 4)
        );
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
