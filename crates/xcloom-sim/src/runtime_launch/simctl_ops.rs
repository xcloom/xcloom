//! Cancellable `xcrun simctl` operations (APNs push, simulated location, privacy grants).

#[cfg(target_os = "macos")]
use super::launch::run_cancellable_pgid_command;
use super::launch_env::validate_bundle_id;
#[cfg(target_os = "macos")]
use super::XCRUN_BIN;
use crate::udid::validate_explicit_sim_udid;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

/// Deliver a real APNs JSON payload to a running app on an explicit simulator UUID via
/// `xcrun simctl push <udid> <bundle_id> <payload_path>` inside a cancellable process group.
#[cfg(target_os = "macos")]
pub fn simctl_push_apns_cancellable(
    udid: &str,
    bundle_id: &str,
    payload_path: &Path,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let udid = validate_explicit_sim_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    if timeout.is_zero() {
        bail!("APNs push timeout must be greater than zero");
    }
    if !payload_path.is_file() {
        bail!("APNs payload file not found: {}", payload_path.display());
    }

    let mut cmd = Command::new(XCRUN_BIN);
    cmd.args(["simctl", "push", udid, bundle_id])
        .arg(payload_path);

    let out = run_cancellable_pgid_command(cmd, timeout, cancel, None, None, || {}, || {})?;
    if let Some(reason) = out.cancelled_reason {
        bail!("simctl push interrupted ({reason}) for '{bundle_id}' on {udid}");
    }
    if out.timed_out {
        bail!(
            "simctl push timed out after {}s for '{bundle_id}' on {udid}",
            timeout.as_secs()
        );
    }
    if out.exit_code != Some(0) {
        bail!(
            "xcrun simctl push failed for '{bundle_id}' on {udid} (exit_code={:?}): {} {}",
            out.exit_code,
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(())
}

/// Non-macOS stub returning an explicit error when `xcrun simctl push` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn simctl_push_apns_cancellable(
    udid: &str,
    bundle_id: &str,
    _payload_path: &Path,
    _timeout: Duration,
    _cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let _u = validate_explicit_sim_udid(udid)?;
    let _b = validate_bundle_id(bundle_id)?;
    bail!("xcrun simctl push requires macOS")
}

/// Set an explicit simulator's real CoreLocation coordinates via `xcrun simctl location <udid> set <lat>,<lon>`.
#[cfg(target_os = "macos")]
pub fn simctl_location_set_cancellable(
    udid: &str,
    lat: f64,
    lon: f64,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let udid = validate_explicit_sim_udid(udid)?;
    if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
        bail!("invalid simulator latitude {lat} (must be finite and within -90..=90)");
    }
    if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
        bail!("invalid simulator longitude {lon} (must be finite and within -180..=180)");
    }
    if timeout.is_zero() {
        bail!("simctl location timeout must be greater than zero");
    }

    let coords = format!("{lat:.6},{lon:.6}");
    let mut cmd = Command::new(XCRUN_BIN);
    cmd.args(["simctl", "location", udid, "set", &coords]);

    let out = run_cancellable_pgid_command(cmd, timeout, cancel, None, None, || {}, || {})?;
    if let Some(reason) = out.cancelled_reason {
        bail!("simctl location set interrupted ({reason}) on {udid}");
    }
    if out.timed_out {
        bail!(
            "simctl location set timed out after {}s on {udid}",
            timeout.as_secs()
        );
    }
    if out.exit_code != Some(0) {
        bail!(
            "xcrun simctl location {udid} set {coords} failed (exit_code={:?}): {} {}",
            out.exit_code,
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(())
}

/// Non-macOS stub for [`simctl_location_set_cancellable`].
#[cfg(not(target_os = "macos"))]
pub fn simctl_location_set_cancellable(
    udid: &str,
    lat: f64,
    lon: f64,
    _timeout: Duration,
    _cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let _u = validate_explicit_sim_udid(udid)?;
    if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
        bail!("invalid simulator latitude {lat}");
    }
    if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
        bail!("invalid simulator longitude {lon}");
    }
    bail!("xcrun simctl location requires macOS")
}

/// Clear simulated location on an explicit simulator UUID via `xcrun simctl location <udid> clear`.
#[cfg(target_os = "macos")]
pub fn simctl_location_clear(udid: &str) -> Result<()> {
    let udid = validate_explicit_sim_udid(udid)?;
    let out = Command::new(XCRUN_BIN)
        .args(["simctl", "location", udid, "clear"])
        .output()
        .with_context(|| format!("running xcrun simctl location {udid} clear"))?;
    if !out.status.success() {
        bail!(
            "xcrun simctl location {udid} clear failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Non-macOS stub for [`simctl_location_clear`].
#[cfg(not(target_os = "macos"))]
pub fn simctl_location_clear(udid: &str) -> Result<()> {
    let _u = validate_explicit_sim_udid(udid)?;
    bail!("xcrun simctl location clear requires macOS")
}

/// Grant, revoke, or reset a simulator privacy permission via
/// `xcrun simctl privacy <udid> <action> <service> [<bundle_id>]` inside a cancellable process group.
#[cfg(target_os = "macos")]
pub fn simctl_privacy_cancellable(
    udid: &str,
    action: &str,
    service: &str,
    bundle_id: Option<&str>,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let udid = validate_explicit_sim_udid(udid)?;
    let action_norm = action.trim().to_ascii_lowercase();
    if !matches!(action_norm.as_str(), "grant" | "revoke" | "reset") {
        bail!("invalid simctl privacy action '{action}' (expected grant, revoke, or reset)");
    }
    let service_norm = service.trim().to_ascii_lowercase();
    if service_norm.is_empty() {
        bail!("simctl privacy service must not be empty");
    }
    let validated_bundle = match bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => Some(validate_bundle_id(b)?),
        None => {
            if action_norm != "reset" {
                bail!(
                    "simctl privacy '{action_norm}' for '{service_norm}' requires --bundle-id <BUNDLE_ID>"
                );
            }
            None
        }
    };
    if timeout.is_zero() {
        bail!("simctl privacy timeout must be greater than zero");
    }

    let mut cmd = Command::new(XCRUN_BIN);
    cmd.args(["simctl", "privacy", udid, &action_norm, &service_norm]);
    if let Some(bid) = validated_bundle {
        cmd.arg(bid);
    }

    let target_desc = validated_bundle.unwrap_or("<all>");
    let out = run_cancellable_pgid_command(cmd, timeout, cancel, None, None, || {}, || {})?;
    if let Some(reason) = out.cancelled_reason {
        bail!(
            "simctl privacy {action_norm} {service_norm} interrupted ({reason}) for '{target_desc}' on {udid}"
        );
    }
    if out.timed_out {
        bail!(
            "simctl privacy {action_norm} {service_norm} timed out after {}s for '{target_desc}' on {udid}",
            timeout.as_secs()
        );
    }
    if out.exit_code != Some(0) {
        bail!(
            "xcrun simctl privacy {udid} {action_norm} {service_norm} {target_desc} failed (exit_code={:?}): {} {}",
            out.exit_code,
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(())
}

/// Non-macOS stub for [`simctl_privacy_cancellable`].
#[cfg(not(target_os = "macos"))]
pub fn simctl_privacy_cancellable(
    udid: &str,
    action: &str,
    service: &str,
    bundle_id: Option<&str>,
    _timeout: Duration,
    _cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let _u = validate_explicit_sim_udid(udid)?;
    let _ = (action, service);
    if let Some(b) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        let _b = validate_bundle_id(b)?;
    }
    bail!("xcrun simctl privacy requires macOS")
}

/// Explicitly grant location privacy permission for `bundle_id` on an explicit simulator UUID via
/// `xcrun simctl privacy <udid> grant location <bundle_id>`.
///
/// Only call this when the user explicitly opts in (e.g. `--grant-location-privacy`) and report
/// `location_privacy_mutated: true` in structured output.
pub fn simctl_privacy_grant_location_cancellable(
    udid: &str,
    bundle_id: &str,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<()> {
    simctl_privacy_cancellable(udid, "grant", "location", Some(bundle_id), timeout, cancel)
}
