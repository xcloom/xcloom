//! Non-macOS stubs for `view_inspector`.

use super::{ViewInspectorEndpoint, ViewInspectorLaunchReceipt};
use crate::runtime_launch::CompiledSimDylib;
use anyhow::{bail, Result};
use std::path::Path;

pub(super) fn ensure_view_inspector_dylib_in_dir(_cache_dir: &Path) -> Result<CompiledSimDylib> {
    bail!("iOS Simulator view inspector compilation requires macOS with Xcode")
}

pub(super) fn ensure_view_inspector_dylib() -> Result<CompiledSimDylib> {
    bail!("iOS Simulator view inspector compilation requires macOS with Xcode")
}

pub(super) fn clear_active_inspector_state(_raw_udid: &str) {}

pub(super) fn discover_view_inspector_endpoint(
    _raw_udid: &str,
    _bundle_id: Option<&str>,
) -> Result<(ViewInspectorEndpoint, Option<String>)> {
    bail!("iOS Simulator view inspector discovery requires macOS")
}

pub(super) fn discover_hot_agent_endpoint(
    _raw_udid: &str,
    _bundle_id: Option<&str>,
) -> Result<(ViewInspectorEndpoint, Option<String>)> {
    bail!("iOS Simulator hot agent discovery requires macOS")
}

pub(super) fn launch_app_with_view_inspector(
    _raw_udid: &str,
    _bundle_id: &str,
    _args: &[String],
    _terminate_existing: bool,
    _requested_port: Option<u16>,
) -> Result<ViewInspectorLaunchReceipt> {
    bail!("iOS Simulator --inspect launch requires macOS with xcrun simctl")
}
