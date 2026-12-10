//! ISO/IEC 18004 QR Code encoding backed by the `qrcode` crate (Versions 1..=40, optimal mode
//! segmentation), with UTF-8 half-block (`▀` / `▄` / `█`) terminal, compact SVG `<path>`, and
//! crisp high-contrast PNG renderers.

use anyhow::{bail, Context, Result};
use qrcode::{Color, EcLevel, QrCode, Version};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QrEcLevel {
    L,
    M,
}

impl From<QrEcLevel> for EcLevel {
    fn from(value: QrEcLevel) -> Self {
        match value {
            QrEcLevel::L => EcLevel::L,
            QrEcLevel::M => EcLevel::M,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub ec_level: QrEcLevel,
    pub mask: u8,
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        if x < self.size && y < self.size {
            self.modules[y * self.size + x]
        } else {
            false
        }
    }
}

/// Encode `data` into a standard QR Code matrix (ISO/IEC 18004 Versions 1..=40).
pub fn encode_qr_matrix(data: &[u8], ec_level: QrEcLevel) -> Result<QrMatrix> {
    if data.is_empty() {
        bail!("QR payload must not be empty");
    }
    let code = QrCode::with_error_correction_level(data, ec_level.into())
        .context("encoding ISO/IEC 18004 QR code")?;
    let version = match code.version() {
        Version::Normal(v) => u8::try_from(v).unwrap_or(40),
        Version::Micro(v) => u8::try_from(v).unwrap_or(1),
    };
    let size = code.width();
    let modules = code
        .to_colors()
        .into_iter()
        .map(|c| c == Color::Dark)
        .collect();
    Ok(QrMatrix {
        version,
        ec_level,
        mask: 0,
        size,
        modules,
    })
}

/// Render a [`QrMatrix`] as a scannable UTF-8 half-block QR string with a 2-module quiet zone.
pub fn render_qr_utf8_half_blocks(qr: &QrMatrix) -> String {
    let quiet = 2usize;
    let total = qr.size + quiet * 2;
    let is_dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= quiet + qr.size || y >= quiet + qr.size {
            false
        } else {
            qr.get(x - quiet, y - quiet)
        }
    };
    let mut out = String::new();
    let mut y = 0usize;
    while y < total {
        for x in 0..total {
            // Invert dark/light for dark terminals where foreground text is bright on dark bg.
            let top = !is_dark(x, y);
            let bot = if y + 1 < total {
                !is_dark(x, y + 1)
            } else {
                true
            };
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    out
}

/// Render a [`QrMatrix`] as a compact, crisp standalone `<svg>` document using a single `<path>`
/// element (`fill="#0b0b0c"` on `#ffffff` background) with the given `quiet_zone` module margin.
pub fn render_qr_svg(qr: &QrMatrix, quiet_zone: usize) -> String {
    let q = quiet_zone.max(1);
    let total = qr.size + q * 2;
    let mut path = String::with_capacity(qr.size * qr.size * 4);
    for y in 0..qr.size {
        let mut x = 0;
        while x < qr.size {
            if !qr.get(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < qr.size && qr.get(x, y) {
                x += 1;
            }
            let run = x - start;
            use std::fmt::Write;
            let _ = write!(path, "M{},{}h{}v1h-{}z", start + q, y + q, run, run);
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\"><rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#0b0b0c\"/></svg>"
    )
}

/// Encode `pixels` (row-major, one 8-bit gray value each, `width * height` of them) as a PNG.
pub fn encode_grayscale_png(width: usize, height: usize, pixels: &[u8]) -> Result<Vec<u8>> {
    anyhow::ensure!(
        width.checked_mul(height) == Some(pixels.len()),
        "grayscale PNG needs width * height pixels"
    );
    let w = u32::try_from(width).context("PNG width exceeds u32")?;
    let h = u32::try_from(height).context("PNG height exceeds u32")?;
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, w, h);
        encoder.set_color(png::ColorType::Grayscale);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::Filter::Sub);
        let mut writer = encoder.write_header().context("writing PNG header")?;
        writer
            .write_image_data(pixels)
            .context("encoding PNG image data")?;
    }
    Ok(out)
}

/// Render a [`QrMatrix`] as a crisp 8-bit grayscale PNG (`#ffffff` quiet-zone background,
/// `#000000` modules) scaled by `module_px` pixels per module.
pub fn render_qr_png(qr: &QrMatrix, quiet_zone: usize, module_px: usize) -> Result<Vec<u8>> {
    let q = quiet_zone.max(1);
    let scale = module_px.max(1);
    let total_modules = qr
        .size
        .checked_add(q.saturating_mul(2))
        .ok_or_else(|| anyhow::anyhow!("QR dimensions overflow"))?;
    let dim = total_modules
        .checked_mul(scale)
        .ok_or_else(|| anyhow::anyhow!("QR PNG pixel dimensions overflow"))?;
    u32::try_from(dim).context("QR PNG pixel dimension exceeds u32")?;

    let mut pixels = vec![0xffu8; dim * dim];
    for my in 0..qr.size {
        for mx in 0..qr.size {
            if !qr.get(mx, my) {
                continue;
            }
            let py0 = (my + q) * scale;
            let px0 = (mx + q) * scale;
            for dy in 0..scale {
                let row = (py0 + dy) * dim + px0;
                pixels[row..row + scale].fill(0x00);
            }
        }
    }

    encode_grayscale_png(dim, dim, &pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_encodes_short_and_long_urls_beyond_v10_and_renders_utf8_svg_and_png() {
        let install_url =
            "https://preview-edge.trycloudflare.com/install/9f8e7d6c5b4a3210fedcba9876543210";
        let qr = encode_qr_matrix(install_url.as_bytes(), QrEcLevel::M).unwrap();
        assert!((1..=40).contains(&qr.version));
        assert_eq!(qr.size, 17 + 4 * usize::from(qr.version));
        // Finder pattern centers must be dark.
        assert!(qr.get(3, 3));
        assert!(qr.get(qr.size - 4, 3));
        assert!(qr.get(3, qr.size - 4));

        let rendered = render_qr_utf8_half_blocks(&qr);
        assert!(rendered.contains('█'));
        assert!(rendered.contains('▀'));
        assert!(rendered.contains('▄'));
        assert!(!rendered.contains("127.0.0.1"));

        let svg = render_qr_svg(&qr, 4);
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("<path d=\"M"));
        assert!(svg.ends_with("</svg>"));

        let png_bytes = render_qr_png(&qr, 4, 8).unwrap();
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let expected_dim = u32::try_from((qr.size + 8) * 8).unwrap();
        assert_eq!(reader.info().width, expected_dim);
        assert_eq!(reader.info().height, expected_dim);
        assert_eq!(reader.info().color_type, png::ColorType::Grayscale);
        let mut buf = vec![0u8; reader.output_buffer_size().expect("PNG buffer size")];
        let frame = reader.next_frame(&mut buf).unwrap();
        let bytes = &buf[..frame.buffer_size()];
        let stride = expected_dim as usize;
        // Top-left quiet-zone pixel must be white (0xff).
        assert_eq!(bytes[0], 0xff);
        // Center of top-left finder pattern (module (3,3) + quiet zone 4) must be black (0x00).
        assert_eq!(bytes[((4 + 3) * 8) * stride + ((4 + 3) * 8)], 0x00);

        // Long custom-domain URLs (>271 bytes) encode cleanly into higher QR versions.
        let long_url = format!("https://preview.example.com/p/{}", "a".repeat(320));
        let long_qr = encode_qr_matrix(long_url.as_bytes(), QrEcLevel::M).unwrap();
        assert!(long_qr.version > 10);
        assert!(render_qr_svg(&long_qr, 4).contains("<path d=\"M"));
        assert!(render_qr_png(&long_qr, 4, 4)
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n"));

        assert!(encode_qr_matrix(b"", QrEcLevel::M).is_err());
    }
}
