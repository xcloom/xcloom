//! `xcloom sim calibrate`: measure which rotation a runtime's digitizer applies.
//!
//! The touch probe app (`tests/fixtures/touch-probe`, bundle `dev.xcloom.touchprobe`) writes the
//! window point of every touch-down into one accessibility label. For each requested interface
//! orientation the calibrator sends five touches at known digitizer coordinates, reads back the
//! points UIKit received, fits the rotation that explains them, and stores a
//! [`CalibrationRecord`]. Combinations without a record stay `unverified` and selector actions
//! on them are refused.

use super::calibration::{
    fit_rotation, local_calibration_dir, save_local_record, CalibrationKey, CalibrationPoint,
    CalibrationRecord, CALIBRATION_TOLERANCE_PT,
};
use super::live::{device_facts, invalidate_live_transform, live_transform};
use super::target::SimDisplayTarget;
use super::transform::{rotate_norm, UiOrientation};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const TOUCH_PROBE_BUNDLE_ID: &str = "dev.xcloom.touchprobe";
pub const TOUCH_PROBE_ELEMENT_ID: &str = "touchprobe.last";

/// UI fractions the probe touches: spread over the screen, asymmetric so every rotation and
/// mirror gives a different answer.
const PROBE_FRACTIONS: [(f64, f64); 5] = [
    (0.2, 0.3),
    (0.8, 0.25),
    (0.5, 0.55),
    (0.3, 0.8),
    (0.75, 0.7),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CalibrateRequest {
    pub udid: String,
    #[serde(deserialize_with = "crate::display::target::deserialize_opt_display")]
    pub display: Option<SimDisplayTarget>,
    /// Orientations to measure. Empty: only the current one.
    pub orientations: Vec<UiOrientation>,
    /// Probe app bundle ID (default `dev.xcloom.touchprobe`).
    pub bundle_id: Option<String>,
    /// Measure only; do not write the record.
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrateOutcome {
    pub requested: Option<UiOrientation>,
    pub observed: Option<UiOrientation>,
    /// `verified` (the formula's rotation reproduced every touch), `measured` (another rotation
    /// did; it is recorded and used), `no_fit`, `no_touch`, or `unreachable`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<CalibrationRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_to: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrateReport {
    pub ok: bool,
    pub udid: String,
    pub device_type_id: String,
    pub runtime: String,
    pub runtime_build: Option<String>,
    pub display: String,
    pub results: Vec<CalibrateOutcome>,
}

/// Parse the probe label `n=<count> x=<x> y=<y>`.
pub fn parse_probe_label(label: &str) -> Option<(u64, f64, f64)> {
    let mut n = None;
    let mut x = None;
    let mut y = None;
    for part in label.split_whitespace() {
        if let Some(v) = part.strip_prefix("n=") {
            n = v.parse().ok();
        } else if let Some(v) = part.strip_prefix("x=") {
            x = v.parse().ok();
        } else if let Some(v) = part.strip_prefix("y=") {
            y = v.parse().ok();
        }
    }
    match (n, x, y) {
        (Some(n), Some(x), Some(y)) => Some((n, x, y)),
        (Some(0), _, _) => Some((0, f64::NAN, f64::NAN)),
        _ => None,
    }
}

fn read_probe(udid: &str, display: Option<SimDisplayTarget>) -> Result<Option<(u64, f64, f64)>> {
    crate::tree::invalidate_tree_cache(udid);
    let snap = crate::capture_ui_tree_for_display(udid, display)?;
    Ok(snap
        .elements
        .iter()
        .find(|e| e.identifier == TOUCH_PROBE_ELEMENT_ID)
        .and_then(|e| parse_probe_label(&e.label).or_else(|| parse_probe_label(&e.value))))
}

/// Wait until the probe label is in the tree (a just-launched app on the iPhone Duo inner
/// display takes a few seconds to publish its accessibility tree) and return its count.
fn wait_for_probe_label(
    udid: &str,
    display: Option<SimDisplayTarget>,
    timeout: Duration,
) -> Result<Option<u64>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some((n, _, _)) = read_probe(udid, display)? {
            return Ok(Some(n));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn wait_for_probe_after(
    udid: &str,
    display: Option<SimDisplayTarget>,
    after: u64,
    timeout: Duration,
) -> Result<Option<(f64, f64)>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some((n, x, y)) = read_probe(udid, display)?
            && n > after
        {
            return Ok(Some((x, y)));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

/// Run the calibration probe on a booted simulator with the probe app installed.
pub fn run_calibration(req: &CalibrateRequest) -> Result<CalibrateReport> {
    let udid = crate::boot::resolve_target_udid(&req.udid, true)?;
    let bundle = req.bundle_id.as_deref().unwrap_or(TOUCH_PROBE_BUNDLE_ID);
    crate::sim_launch_app(&udid, bundle, &[]).with_context(|| {
        format!(
            "launching the touch probe `{bundle}`; build tests/fixtures/touch-probe from the XCLoom source repository and install it first"
        )
    })?;
    let facts = device_facts(&udid)?;
    let wanted: Vec<Option<UiOrientation>> = if req.orientations.is_empty() {
        vec![None]
    } else {
        req.orientations.iter().copied().map(Some).collect()
    };
    let mut results = Vec::new();
    let mut display_name = String::new();
    for requested in wanted {
        if let Some(o) = requested {
            crate::posture::sim_rotate_orientation(&udid, o.device_orientation())?;
            // A touch during the rotation animation lands in a moving coordinate space.
            let _ = crate::wait_until_screen_settles(&udid, 3000);
        }
        invalidate_live_transform(&udid);
        let live = live_transform(&udid, req.display)?;
        display_name.clone_from(&live.device_name);
        if requested.is_some() && live.orientation != requested {
            results.push(CalibrateOutcome {
                requested,
                observed: live.orientation,
                status: "unreachable".into(),
                reason: Some(format!(
                    "the display reports {} after rotating; the device or the probe app does not support this orientation",
                    live.orientation.map(UiOrientation::as_str).unwrap_or("no orientation")
                )),
                record: None,
                saved_to: None,
            });
            continue;
        }
        let Some(orientation) = live.orientation else {
            bail!(
                "`simctl io enumerate` reports no interface orientation for display {}",
                live.device_name
            );
        };
        let formula = live.transform.rotation;
        let (wu, hu) = live.ui_size_pt();
        let mut points = Vec::new();
        let mut last = wait_for_probe_label(&udid, req.display, Duration::from_secs(10))?
            .context("the touch probe's label did not appear in the accessibility tree within 10 s; is the probe app in the foreground on this display?")?;
        // One uncounted touch first, so the measured ones never race the end of an animation.
        let (wu0, wv0) = rotate_norm(0.5, 0.5, formula);
        crate::daemon::native_tap_raw(&udid, wu0, wv0, live.hid_screen_id, 60)?;
        if wait_for_probe_after(&udid, req.display, last, Duration::from_secs(3))?.is_some() {
            last += 1;
        }
        for (fa, fb) in PROBE_FRACTIONS {
            let (u, v) = rotate_norm(fa, fb, formula);
            crate::daemon::native_tap_raw(&udid, u, v, live.hid_screen_id, 60)?;
            let observed = wait_for_probe_after(&udid, req.display, last, Duration::from_secs(3))?;
            if observed.is_some() {
                last += 1;
            }
            points.push(CalibrationPoint {
                ui: (fa * wu, fb * hu),
                sent_native: (u, v),
                observed_ui: observed,
            });
        }
        let key = CalibrationKey {
            runtime: facts.runtime.clone(),
            runtime_build: facts.runtime_build.clone(),
            device_type_id: facts.device_type_id.clone(),
            display: live.device_name.clone(),
            orientation,
        };
        let touched = points.iter().filter(|p| p.observed_ui.is_some()).count();
        let fit = fit_rotation(&points, live.transform.spec.native_pt());
        let record = CalibrationRecord {
            key,
            formula_rotation: formula,
            measured_rotation: fit.map(|(r, _)| r),
            max_error_pt: fit.map(|(_, e)| e),
            points,
            measured_at_epoch_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default(),
            xcloom_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let (status, reason) = match (touched, fit) {
            (t, _) if t < 3 => (
                "no_touch",
                Some(format!(
                    "the probe received {t} of {} touches",
                    PROBE_FRACTIONS.len()
                )),
            ),
            (_, None) => (
                "no_fit",
                Some(format!(
                    "no rotation maps the touches within {CALIBRATION_TOLERANCE_PT} pt"
                )),
            ),
            (_, Some((r, _))) if r == formula => ("verified", None),
            (_, Some((r, _))) => (
                "measured",
                Some(format!(
                    "the digitizer used {} degrees where the formula predicts {}",
                    r.degrees(),
                    formula.degrees()
                )),
            ),
        };
        // A run where the probe saw too few touches proves nothing; do not store it.
        let saved_to = if req.dry_run || status == "no_touch" {
            None
        } else {
            Some(save_local_record(&local_calibration_dir(), &record)?)
        };
        results.push(CalibrateOutcome {
            requested,
            observed: Some(orientation),
            status: status.into(),
            reason,
            record: Some(record),
            saved_to,
        });
    }
    super::live::invalidate_calibration_cache();
    let ok = results
        .iter()
        .all(|r| matches!(r.status.as_str(), "verified" | "measured" | "unreachable"));
    Ok(CalibrateReport {
        ok,
        udid,
        device_type_id: facts.device_type_id,
        runtime: facts.runtime,
        runtime_build: facts.runtime_build,
        display: display_name,
        results,
    })
}

/// Parse orientation names for `--orientation` / MCP `orientations`: `portrait`,
/// `portrait-upside-down`, `landscape-left`, `landscape-right`, or `all`.
pub fn parse_orientations(raw: &[String]) -> Result<Vec<UiOrientation>> {
    let mut out = Vec::new();
    for item in raw
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if item.eq_ignore_ascii_case("all") {
            out.extend([
                UiOrientation::Portrait,
                UiOrientation::LandscapeLeft,
                UiOrientation::PortraitUpsideDown,
                UiOrientation::LandscapeRight,
            ]);
            continue;
        }
        let Some(o) = UiOrientation::parse(item) else {
            bail!("unknown orientation '{item}' (expected portrait, portrait-upside-down, landscape-left, landscape-right, or all)");
        };
        out.push(o);
    }
    out.dedup();
    Ok(out)
}
