//! 16x16 downsampled Rec.601 luminance perceptual hash for screen-settle detection.

use crate::png_diff::decode_png_rgba;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// 16x16 downsampled Rec.601 luminance grid (`[u8; 256]`) plus 64-bit horizontal gradient dHash.
///
/// Computed once when a frame enters [`super::SimSession`]'s `watch` channel so consecutive frame
/// settle checks compare 256 bytes in nanoseconds without re-decoding full PNG buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LumaHash16x16 {
    #[serde(with = "luma_array_serde")]
    pub samples: [u8; 256],
    pub dhash64: u64,
}

mod luma_array_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(arr: &[u8; 256], ser: S) -> Result<S::Ok, S::Error> {
        arr.as_slice().serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 256], D::Error> {
        let vec = Vec::<u8>::deserialize(de)?;
        vec.try_into()
            .map_err(|_| serde::de::Error::custom("expected 256 luminance samples"))
    }
}

impl LumaHash16x16 {
    /// Construct from an already-downsampled 16x16 grayscale buffer (`256` bytes, row-major).
    pub fn from_luma_grid(samples: [u8; 256]) -> Self {
        let dhash64 = compute_dhash64(&samples);
        Self { samples, dhash64 }
    }

    /// Downsample an arbitrary `width x height` RGBA8 image into a 16x16 Rec.601 luminance grid
    /// (`Y = (77*R + 150*G + 29*B) >> 8`), sampling up to a 4x4 subgrid inside each cell.
    pub fn from_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Self> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| anyhow::anyhow!("RGBA dimensions overflow"))?;
        if width == 0 || height == 0 || rgba.len() < expected {
            bail!(
                "invalid RGBA buffer for 16x16 luminance hash ({}x{}, {} bytes)",
                width,
                height,
                rgba.len()
            );
        }

        let w = width as usize;
        let h = height as usize;
        let mut samples = [0u8; 256];

        for gy in 0..16usize {
            let y0 = gy * h / 16;
            let y1 = ((gy + 1) * h / 16).max(y0 + 1).min(h);
            let span_y = y1 - y0;
            let steps_y = span_y.min(4);

            for gx in 0..16usize {
                let x0 = gx * w / 16;
                let x1 = ((gx + 1) * w / 16).max(x0 + 1).min(w);
                let span_x = x1 - x0;
                let steps_x = span_x.min(4);

                let mut sum: u32 = 0;
                let mut count: u32 = 0;
                for sy in 0..steps_y {
                    let py = y0 + (sy * 2 + 1) * span_y / (steps_y * 2);
                    let row_off = py.min(h - 1) * w * 4;
                    for sx in 0..steps_x {
                        let px = x0 + (sx * 2 + 1) * span_x / (steps_x * 2);
                        let idx = row_off + px.min(w - 1) * 4;
                        let r = u32::from(rgba[idx]);
                        let g = u32::from(rgba[idx + 1]);
                        let b = u32::from(rgba[idx + 2]);
                        sum += (77 * r + 150 * g + 29 * b) >> 8;
                        count += 1;
                    }
                }
                samples[gy * 16 + gx] = ((sum + count / 2) / count.max(1)) as u8;
            }
        }

        Ok(Self::from_luma_grid(samples))
    }

    /// Decode a PNG once and extract `(LumaHash16x16, width_px, height_px)`.
    pub fn from_png_bytes(png_bytes: &[u8]) -> Result<(Self, u32, u32)> {
        let img = decode_png_rgba(png_bytes)?;
        let hash = Self::from_rgba(img.width, img.height, &img.pixels)?;
        Ok((hash, img.width, img.height))
    }

    /// Hamming distance (`0..=64`) between the 64-bit horizontal gradient hashes.
    pub fn hamming_distance(&self, other: &Self) -> u32 {
        (self.dhash64 ^ other.dhash64).count_ones()
    }

    /// Mean absolute per-cell luminance difference (`0.0..=255.0`) across all 256 cells.
    pub fn mean_abs_diff(&self, other: &Self) -> f64 {
        let total: u32 = self
            .samples
            .iter()
            .zip(other.samples.iter())
            .map(|(&a, &b)| u32::from(a.abs_diff(b)))
            .sum();
        f64::from(total) / 256.0
    }

    /// Maximum single-cell luminance difference (`0..=255`) across all 256 cells.
    pub fn max_cell_diff(&self, other: &Self) -> u8 {
        self.samples
            .iter()
            .zip(other.samples.iter())
            .map(|(&a, &b)| a.abs_diff(b))
            .max()
            .unwrap_or(0)
    }

    /// Returns `true` when two frames are visually settled/equivalent (tolerating minor 1-LSB
    /// compression noise while catching localized button, badge, or label transitions).
    pub fn frames_match(&self, other: &Self) -> bool {
        self.hamming_distance(other) <= 2
            && self.mean_abs_diff(other) <= 1.5
            && self.max_cell_diff(other) <= 6
    }
}

/// Compute an 8x8 horizontal gradient perceptual hash from the 16x16 luminance samples by pooling
/// 2x2 blocks into a 9x8 grid and comparing adjacent horizontal neighbors.
fn compute_dhash64(samples: &[u8; 256]) -> u64 {
    let mut pooled = [[0u16; 9]; 8];
    for (ry, row_out) in pooled.iter_mut().enumerate() {
        let y0 = ry * 2;
        for (rx, cell_out) in row_out.iter_mut().enumerate() {
            let x0 = (rx * 14) / 8;
            let x1 = (x0 + 1).min(15);
            *cell_out = u16::from(samples[y0 * 16 + x0])
                + u16::from(samples[y0 * 16 + x1])
                + u16::from(samples[(y0 + 1) * 16 + x0])
                + u16::from(samples[(y0 + 1) * 16 + x1]);
        }
    }

    let mut bits = 0u64;
    let mut bit_idx = 0u32;
    for row in &pooled {
        for x in 0..8usize {
            if row[x] < row[x + 1] {
                bits |= 1u64 << bit_idx;
            }
            bit_idx += 1;
        }
    }
    bits
}
