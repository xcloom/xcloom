//! The transform for a booted device right now: its display spec, its reported interface
//! orientation, and the calibration status of that combination.
//!
//! HID delivery and the action executor both read it from here, so a tap is sent with the same
//! transform its outcome reports.

use super::calibration::{
    builtin_records, load_local_records, local_calibration_dir, status_for, CalibrationKey,
    CalibrationStatus,
};
use super::spec::{load_device_display_specs, DeviceDisplaySpecs};
use super::target::SimDisplayTarget;
use super::transform::{
    parse_enumerate, DisplayTransform, EnumeratedDisplay, QuarterTurn, UiOrientation,
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a read of `simctl io enumerate` is reused. `sim rotate`, `sim hinge`, and the daemon's
/// cache invalidation drop it immediately.
const LIVE_TTL: Duration = Duration::from_millis(1500);

/// The transform a touch on `display` is sent with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveTransform {
    pub display: Option<SimDisplayTarget>,
    pub device_name: String,
    /// Screen ID for the digitizer: `0` for the default display, the display's own ID otherwise.
    pub hid_screen_id: u64,
    pub orientation: Option<UiOrientation>,
    pub transform: DisplayTransform,
    pub calibration: CalibrationStatus,
}

impl LiveTransform {
    /// UI point to normalized digitizer coordinates with the calibrated (or formula) rotation.
    pub fn to_digitizer(&self, x_pt: f64, y_pt: f64) -> Result<(f64, f64)> {
        let Some(rotation) = self.calibration.rotation() else {
            bail!("{}", self.untrusted_reason());
        };
        let mut t = self.transform.clone();
        t.rotation = rotation;
        Ok(t.ui_to_native_norm(x_pt, y_pt))
    }

    pub fn ui_size_pt(&self) -> (f64, f64) {
        self.transform.ui_size_pt()
    }

    pub fn untrusted_reason(&self) -> String {
        match &self.calibration {
            CalibrationStatus::Unverified { reason, .. } | CalibrationStatus::Failed { reason } => {
                reason.clone()
            }
            _ => String::new(),
        }
    }
}

/// Device facts the transform needs, read once per device.
#[derive(Debug, Clone)]
pub struct DeviceFacts {
    pub device_type_id: String,
    pub runtime: String,
    pub runtime_build: Option<String>,
}

struct CacheEntry {
    at: Instant,
    displays: Vec<EnumeratedDisplay>,
}

fn live_cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static C: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

fn facts_cache() -> &'static Mutex<HashMap<String, DeviceFacts>> {
    static C: OnceLock<Mutex<HashMap<String, DeviceFacts>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Forget the cached orientation of `udid` (after a rotation, a hinge change, or a reboot).
pub fn invalidate_live_transform(udid: &str) {
    if let Ok(mut c) = live_cache().lock() {
        c.remove(udid);
    }
}

/// Test hook: mark `udid` as having a fresh cached enumeration.
#[cfg(test)]
pub(crate) fn seed_live_cache_for_test(udid: &str) {
    live_cache().lock().unwrap().insert(
        udid.to_string(),
        CacheEntry {
            at: Instant::now(),
            displays: Vec::new(),
        },
    );
}

/// Test hook: seed `facts_cache` for a synthetic test UDID with an uncalibrated/unknown device
/// type so unit tests using mock backends never shell out to host `xcrun simctl list`.
#[cfg(test)]
pub(crate) fn seed_unknown_device_facts_for_test(udid: &str) {
    facts_cache().lock().unwrap().insert(
        udid.to_string(),
        DeviceFacts {
            device_type_id: String::new(),
            runtime: String::new(),
            runtime_build: None,
        },
    );
}

/// Test hook: whether `udid` has a cached enumeration.
#[cfg(test)]
pub(crate) fn live_cache_holds_for_test(udid: &str) -> bool {
    live_cache().lock().unwrap().contains_key(udid)
}

fn enumerated(udid: &str) -> Result<Vec<EnumeratedDisplay>> {
    if let Some(hit) = live_cache().lock().ok().and_then(|c| {
        c.get(udid)
            .filter(|e| e.at.elapsed() < LIVE_TTL)
            .map(|e| e.displays.clone())
    }) {
        return Ok(hit);
    }
    let raw = crate::capture::enumerate_sim_displays(udid)?;
    let displays = parse_enumerate(&raw);
    if let Ok(mut c) = live_cache().lock() {
        c.insert(
            udid.to_string(),
            CacheEntry {
                at: Instant::now(),
                displays: displays.clone(),
            },
        );
    }
    Ok(displays)
}

/// Device type, runtime, and runtime build of `udid`, read from `simctl list` once per process.
pub fn device_facts(udid: &str) -> Result<DeviceFacts> {
    if let Some(hit) = facts_cache().lock().ok().and_then(|c| c.get(udid).cloned()) {
        return Ok(hit);
    }
    let dev = crate::boot::resolve_target_device(udid, false)?;
    let runtime_build = crate::boot::runtime_build_for(&dev.runtime).ok().flatten();
    let facts = DeviceFacts {
        device_type_id: dev.device_type_id,
        runtime: dev.runtime,
        runtime_build,
    };
    if let Ok(mut c) = facts_cache().lock() {
        c.insert(udid.to_string(), facts.clone());
    }
    Ok(facts)
}

/// Build the live transform from already-read parts. Pure, for tests and the daemon.
pub fn build_live_transform(
    specs: &DeviceDisplaySpecs,
    facts: &DeviceFacts,
    displays: &[EnumeratedDisplay],
    display: Option<SimDisplayTarget>,
    local: &[crate::display::calibration::CalibrationRecord],
    builtin: &[crate::display::calibration::CalibrationRecord],
) -> Result<LiveTransform> {
    let spec = specs.resolve(display)?.clone();
    let live = displays
        .iter()
        .find(|d| d.device_name == spec.device_name)
        .or_else(|| {
            displays
                .iter()
                .find(|d| d.screen_id == Some(spec.screen_id))
        });
    let orientation = live.and_then(|d| d.ui_orientation);
    let is_default =
        display.is_none_or(|d| specs.resolve(Some(d)).ok() == specs.resolve(None).ok());
    let hid_screen_id = if is_default {
        0
    } else {
        live.and_then(|d| d.screen_id)
            .unwrap_or(spec.screen_id)
            .into()
    };
    // Unreported orientation: the default display is taken as portrait (`nativeRotation` is not
    // the interface's natural turn: an iPad Pro 11-inch (M5) has 270 and shows portrait), another
    // display as its `nativeRotation` (the iPhone Duo inner panel shows landscape-left).
    let assumed = orientation.or(is_default.then_some(UiOrientation::Portrait));
    let mut transform = DisplayTransform::new(spec.clone(), assumed);
    transform.orientation_observed = orientation.is_some();
    let key = CalibrationKey {
        runtime: facts.runtime.clone(),
        runtime_build: facts.runtime_build.clone(),
        device_type_id: facts.device_type_id.clone(),
        display: spec.device_name.clone(),
        orientation: assumed.unwrap_or(natural_orientation(spec.native_rotation)),
    };
    let calibration = if orientation.is_none() && !is_default {
        CalibrationStatus::Unverified {
            rotation: transform.rotation,
            reason: format!(
                "`simctl io enumerate` reported no interface orientation for display {}",
                spec.device_name
            ),
        }
    } else {
        status_for(&key, transform.rotation, is_default, local, builtin)
    };
    Ok(LiveTransform {
        display,
        device_name: spec.device_name,
        hid_screen_id,
        orientation,
        transform,
        calibration,
    })
}

/// Interface orientation a panel shows when nothing rotated it.
pub fn natural_orientation(native_rotation: QuarterTurn) -> UiOrientation {
    match native_rotation {
        QuarterTurn::R0 => UiOrientation::Portrait,
        QuarterTurn::R90 => UiOrientation::LandscapeRight,
        QuarterTurn::R180 => UiOrientation::PortraitUpsideDown,
        QuarterTurn::R270 => UiOrientation::LandscapeLeft,
    }
}

fn builtin() -> &'static [crate::display::calibration::CalibrationRecord] {
    static B: OnceLock<Vec<crate::display::calibration::CalibrationRecord>> = OnceLock::new();
    B.get_or_init(builtin_records)
}

/// Local calibration records, re-read at most every few seconds (a touch drag maps dozens of
/// points through the transform).
type RecordCache = Mutex<Option<(Instant, Vec<crate::display::calibration::CalibrationRecord>)>>;

fn cached_local_records() -> Vec<crate::display::calibration::CalibrationRecord> {
    static C: OnceLock<RecordCache> = OnceLock::new();
    let cell = C.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, recs)) = guard.as_ref()
        && at.elapsed() < Duration::from_secs(5)
    {
        return recs.clone();
    }
    let recs = load_local_records(&local_calibration_dir());
    *guard = Some((Instant::now(), recs.clone()));
    recs
}

/// Drop cached calibration records so a new `sim calibrate` result is used at once.
pub fn invalidate_calibration_cache() {
    // The next read happens after the TTL check fails.
    if let Ok(mut c) = live_cache().lock() {
        c.clear();
    }
}

/// Check that a selector action on `display` may be sent: its transform is calibrated (or the
/// unrotated default display). Returns the transform, or `None` when the device type's display
/// specs cannot be read and the default display is used unrotated as before.
pub fn require_trusted_for_selector(
    udid: &str,
    display: Option<SimDisplayTarget>,
) -> Result<Option<LiveTransform>> {
    match live_transform(udid, display) {
        Ok(live) if live.device_name == "primary-1" && inner_display_folded(udid) => {
            Err(crate::error::SimError::err(
                "display_off",
                format!(
                    "{udid} is folded, so its inner display (`primary-1`) is off; run `xcloom sim unfold` first or target the cover display"
                ),
            ))
        }
        Ok(live) if live.calibration.is_trusted() => Ok(Some(live)),
        Ok(live) => Err(crate::error::SimError::err(
            "unverified_transform",
            format!(
                "not sending a selector action to display {} ({}): {}",
                live.device_name,
                live.orientation
                    .map(UiOrientation::as_str)
                    .unwrap_or("orientation unknown"),
                live.untrusted_reason()
            ),
        )),
        Err(_) if !super::target::is_non_primary(display) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `true` when XCLoom folded the iPhone Duo `udid` during this boot (its inner display is off).
pub fn inner_display_folded(udid: &str) -> bool {
    crate::posture::recorded_hinge_angle(udid)
        .is_some_and(|deg| crate::posture::classify_hinge_posture(deg) == "folded")
}

/// The live transform of `display` on the booted device `udid`.
pub fn live_transform(udid: &str, display: Option<SimDisplayTarget>) -> Result<LiveTransform> {
    let facts = device_facts(udid)?;
    let specs = load_device_display_specs(&facts.device_type_id)?;
    let displays = enumerated(udid)?;
    build_live_transform(
        &specs,
        &facts,
        &displays,
        display,
        &cached_local_records(),
        builtin(),
    )
}
