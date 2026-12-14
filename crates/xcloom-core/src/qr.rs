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
#[path = "qr_tests.rs"]
mod tests;
