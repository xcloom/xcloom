//! Display geometry read from the device type's `capabilities.plist`.
//!
//! CoreSimulator describes every display of a device type in
//! `<devicetype>.simdevicetype/Contents/Resources/capabilities.plist` (`displays[]`: `deviceName`,
//! `screenID`, `width`, `height`, `scale`, `nativeRotation`, `hasDigitizer`). This module is the
//! only place that turns that data, or a display target, into geometry.

use super::target::SimDisplayTarget;
use super::transform::QuarterTurn;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// One display of a simulator device type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplaySpec {
    /// CoreSimulator `deviceName` (`primary`, `primary-1`).
    pub device_name: String,
    /// CoreSimulator screen ID (`simctl io <udid> enumerate` `Screen ID:`).
    pub screen_id: u32,
    /// Framebuffer size in pixels in the panel's native orientation.
    pub native_px: (u32, u32),
    pub scale: f64,
    /// Rotation of the panel's natural interface relative to its framebuffer.
    pub native_rotation: QuarterTurn,
    pub has_digitizer: bool,
}

impl DisplaySpec {
    /// Native framebuffer size in points.
    pub fn native_pt(&self) -> (f64, f64) {
        let s = if self.scale > 0.0 { self.scale } else { 1.0 };
        (
            f64::from(self.native_px.0) / s,
            f64::from(self.native_px.1) / s,
        )
    }
}

/// All touch-capable displays of one device type, in `capabilities.plist` order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceDisplaySpecs {
    pub device_type_id: String,
    pub displays: Vec<DisplaySpec>,
}

#[derive(Deserialize)]
struct RawDisplay {
    #[serde(rename = "deviceName")]
    device_name: Option<String>,
    #[serde(rename = "screenID")]
    screen_id: Option<u32>,
    width: Option<u32>,
    height: Option<u32>,
    scale: Option<f64>,
    #[serde(rename = "nativeRotation")]
    native_rotation: Option<i64>,
    #[serde(rename = "hasDigitizer")]
    has_digitizer: Option<bool>,
}

/// Parse `displays[]` from a `capabilities.plist` (binary or XML). Displays without a digitizer
/// (TV out, CarPlay) are dropped: no action or capture targets them.
pub fn parse_capabilities_plist(bytes: &[u8]) -> Result<Vec<DisplaySpec>> {
    let root: plist::Value = plist::from_bytes(bytes).context("parsing capabilities.plist")?;
    let dict = root
        .as_dictionary()
        .context("capabilities.plist root is not a dictionary")?;
    let displays = dict
        .get("displays")
        .or_else(|| {
            dict.get("capabilities")
                .and_then(|c| c.as_dictionary())
                .and_then(|c| c.get("displays"))
        })
        .context("capabilities.plist has no displays[]")?;
    let raw: Vec<RawDisplay> =
        plist::from_value(displays).context("decoding capabilities.plist displays[]")?;
    let mut out = Vec::new();
    for d in raw {
        if !d.has_digitizer.unwrap_or(false) {
            continue;
        }
        let (Some(name), Some(id), Some(w), Some(h)) =
            (d.device_name, d.screen_id, d.width, d.height)
        else {
            continue;
        };
        let Some(rotation) = QuarterTurn::from_degrees(d.native_rotation.unwrap_or(0)) else {
            bail!("display {name} has a nativeRotation that is not a multiple of 90");
        };
        out.push(DisplaySpec {
            device_name: name,
            screen_id: id,
            native_px: (w, h),
            scale: d.scale.unwrap_or(1.0),
            native_rotation: rotation,
            has_digitizer: true,
        });
    }
    if out.is_empty() {
        bail!("capabilities.plist lists no display with a digitizer");
    }
    Ok(out)
}

impl DeviceDisplaySpecs {
    pub fn from_capabilities(device_type_id: &str, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            device_type_id: device_type_id.to_string(),
            displays: parse_capabilities_plist(bytes)?,
        })
    }

    /// The display a target names. `None` is the device's default display (`primary`, or the
    /// first touch display when none is named `primary`).
    pub fn resolve(&self, target: Option<SimDisplayTarget>) -> Result<&DisplaySpec> {
        let found = match target {
            None => self
                .displays
                .iter()
                .find(|d| d.device_name == "primary")
                .or_else(|| self.displays.first()),
            Some(SimDisplayTarget::ScreenId(id)) => {
                self.displays.iter().find(|d| d.screen_id == id)
            }
            Some(t) => {
                let name = t.device_name().unwrap_or_default();
                self.displays.iter().find(|d| d.device_name == name)
            }
        };
        match found {
            Some(d) => Ok(d),
            None => bail!(
                "device type {} has no display {}; its displays are {}",
                self.device_type_id,
                target
                    .map(|t| t.simctl_arg())
                    .unwrap_or_else(|| "(default)".into()),
                self.display_list()
            ),
        }
    }

    /// Canonical target for a display: named targets for `primary` / `primary-1`, a screen ID
    /// for anything else. Turns `ScreenId(3)` on an iPhone Duo into `Primary1`.
    pub fn canonical_target(
        &self,
        target: Option<SimDisplayTarget>,
    ) -> Result<Option<SimDisplayTarget>> {
        let Some(t) = target else {
            return Ok(None);
        };
        let spec = self.resolve(Some(t))?;
        Ok(Some(match spec.device_name.as_str() {
            "primary" => SimDisplayTarget::Primary,
            "primary-1" => SimDisplayTarget::Primary1,
            _ => SimDisplayTarget::ScreenId(spec.screen_id),
        }))
    }

    /// Position of the display among the device's touch displays: the display index the
    /// accessibility translator takes (`0` for `primary`, `1` for `primary-1` on iPhone Duo).
    pub fn ax_display_index(&self, target: Option<SimDisplayTarget>) -> Result<u32> {
        let spec = self.resolve(target)?;
        let idx = self
            .displays
            .iter()
            .position(|d| d == spec)
            .unwrap_or_default();
        Ok(u32::try_from(idx).unwrap_or(0))
    }

    pub fn is_multi_display(&self) -> bool {
        self.displays.len() > 1
    }

    fn display_list(&self) -> String {
        self.displays
            .iter()
            .map(|d| format!("{} (screen {})", d.device_name, d.screen_id))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Display index the accessibility translator takes for `target` on the device `udid`. Named
/// targets map directly; a screen ID is looked up in the device type's specs.
pub fn ax_display_index_for_udid(udid: &str, target: Option<SimDisplayTarget>) -> Result<u32> {
    match target {
        None | Some(SimDisplayTarget::Primary) => Ok(0),
        Some(SimDisplayTarget::Primary1) => Ok(1),
        Some(SimDisplayTarget::ScreenId(_)) => {
            let dev = crate::boot::resolve_target_device(udid, false)?;
            load_device_display_specs(&dev.device_type_id)?.ax_display_index(target)
        }
    }
}

fn spec_cache() -> &'static Mutex<HashMap<String, DeviceDisplaySpecs>> {
    static CACHE: OnceLock<Mutex<HashMap<String, DeviceDisplaySpecs>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `capabilities.plist` path inside a `.simdevicetype` bundle.
pub fn capabilities_plist_path(bundle: &Path) -> PathBuf {
    bundle.join("Contents/Resources/capabilities.plist")
}

/// Read the display specs of `device_type_id` (`com.apple.CoreSimulator.SimDeviceType.*`) from
/// its bundle, found through `xcrun simctl list devicetypes -j`. Cached per process.
pub fn load_device_display_specs(device_type_id: &str) -> Result<DeviceDisplaySpecs> {
    if device_type_id.trim().is_empty() {
        bail!("empty simulator device type identifier");
    }
    if let Some(hit) = spec_cache()
        .lock()
        .ok()
        .and_then(|c| c.get(device_type_id).cloned())
    {
        return Ok(hit);
    }
    let bundle = devicetype_bundle_path(device_type_id)?;
    let path = capabilities_plist_path(&bundle);
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let specs = DeviceDisplaySpecs::from_capabilities(device_type_id, &bytes)
        .with_context(|| format!("in {}", path.display()))?;
    if let Ok(mut c) = spec_cache().lock() {
        c.insert(device_type_id.to_string(), specs.clone());
    }
    Ok(specs)
}

/// `bundlePath` of a device type from `simctl list devicetypes -j` output.
pub fn parse_devicetype_bundle_path(json: &[u8], device_type_id: &str) -> Option<PathBuf> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    v["devicetypes"]
        .as_array()?
        .iter()
        .find(|d| d["identifier"].as_str() == Some(device_type_id))
        .and_then(|d| d["bundlePath"].as_str())
        .map(PathBuf::from)
}

fn devicetype_bundle_path(device_type_id: &str) -> Result<PathBuf> {
    if !cfg!(target_os = "macos") {
        bail!("reading simulator display specs requires macOS with xcrun simctl");
    }
    let out = std::process::Command::new("/usr/bin/xcrun")
        .args(["simctl", "list", "devicetypes", "-j"])
        .output()
        .context("running xcrun simctl list devicetypes -j")?;
    if !out.status.success() {
        bail!(
            "xcrun simctl list devicetypes -j failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    parse_devicetype_bundle_path(&out.stdout, device_type_id)
        .with_context(|| format!("simctl lists no device type {device_type_id}"))
}
