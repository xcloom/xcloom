//! Non-macOS stub for native CoreSimulator accessibility.

use crate::display::SimDisplayTarget;
use anyhow::{bail, Result};

pub fn is_native_sim_ax_available() -> bool {
    false
}

pub fn describe_ui_json(
    _canonical_udid: &str,
    _display: Option<SimDisplayTarget>,
    _timeout_ms: u64,
) -> Result<String> {
    bail!("native CoreSimulator accessibility requires macOS")
}

pub fn hit_test_point_json(
    _canonical_udid: &str,
    _x: f64,
    _y: f64,
    _ax_display_id: u32,
    _timeout_ms: u64,
) -> Result<serde_json::Value> {
    bail!("native CoreSimulator accessibility requires macOS")
}
