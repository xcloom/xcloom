//! Non-macOS stub for in-process CoreSimulator framebuffer capture.

use crate::display::SimDisplayTarget;
use crate::png_diff::RgbaImage;
use anyhow::{bail, Result};

pub(crate) fn invalidate_native_capture(_udid: &str) {}

pub(crate) fn capture_native_rgba(
    _udid: &str,
    _display: Option<SimDisplayTarget>,
    _require_srgb: bool,
) -> Result<RgbaImage> {
    bail!("native CoreSimulator IOSurface capture requires macOS")
}
