//! Non-macOS stubs for `libxcloom_matrix_probe.dylib`.

use super::MatrixProbeEndpoint;
use crate::runtime_launch::CompiledSimDylib;
use anyhow::{bail, Result};
use std::path::Path;

pub(super) fn ensure_matrix_probe_dylib_in_dir(_cache_dir: &Path) -> Result<CompiledSimDylib> {
    bail!("libxcloom_matrix_probe.dylib compilation requires macOS with Xcode iphonesimulator SDK")
}

pub(super) fn ensure_matrix_probe_dylib() -> Result<CompiledSimDylib> {
    bail!("libxcloom_matrix_probe.dylib compilation requires macOS with Xcode iphonesimulator SDK")
}

pub(super) fn discover_sim_matrix_probe_endpoint(
    _raw_udid: &str,
    _bundle_id: Option<&str>,
) -> Result<MatrixProbeEndpoint> {
    bail!("simulator matrix probe discovery requires macOS with CoreSimulator")
}
