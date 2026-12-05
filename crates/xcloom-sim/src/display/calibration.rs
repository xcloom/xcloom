//! Measured UI-to-digitizer rotations.
//!
//! The rotation table in `transform` is derived from CoreSimulator's reported interface
//! orientation. Whether a runtime's digitizer follows it is measured with a probe app that echoes
//! the point UIKit received (`xcloom sim calibrate`). A record per (runtime, device type,
//! display, orientation) says which rotation the digitizer actually used. Records ship in
//! `calibration_builtin.json` (measured by the maintainers) and are added locally by
//! `xcloom sim calibrate` under `~/.cache/xcloom/sim-calibration/`.

use super::transform::{QuarterTurn, UiOrientation};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Largest distance in points between the point sent and the point the probe app received for a
/// calibration to count as verified.
pub const CALIBRATION_TOLERANCE_PT: f64 = 3.0;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CalibrationKey {
    /// CoreSimulator runtime identifier (`com.apple.CoreSimulator.SimRuntime.iOS-27-3`).
    pub runtime: String,
    /// Runtime build (`23D5103a`), when known. A record with a build only matches that build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_build: Option<String>,
    pub device_type_id: String,
    /// CoreSimulator `deviceName` of the display (`primary`, `primary-1`).
    pub display: String,
    pub orientation: UiOrientation,
}

impl CalibrationKey {
    fn matches(&self, want: &CalibrationKey) -> bool {
        self.runtime == want.runtime
            && self.device_type_id == want.device_type_id
            && self.display == want.display
            && self.orientation == want.orientation
            && match (&self.runtime_build, &want.runtime_build) {
                (Some(a), Some(b)) => a == b,
                (Some(_), None) => false,
                (None, _) => true,
            }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationPoint {
    /// UI point the probe asked for.
    pub ui: (f64, f64),
    /// Normalized native coordinates sent to the digitizer.
    pub sent_native: (f64, f64),
    /// Point the probe app received, or `None` when no touch arrived.
    pub observed_ui: Option<(f64, f64)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationRecord {
    pub key: CalibrationKey,
    /// Rotation the formula predicts from the reported interface orientation.
    pub formula_rotation: QuarterTurn,
    /// Rotation that maps the sent native points onto the received UI points, or `None` when
    /// no rotation fits within [`CALIBRATION_TOLERANCE_PT`].
    pub measured_rotation: Option<QuarterTurn>,
    /// Largest error of `measured_rotation` over all points, in points.
    pub max_error_pt: Option<f64>,
    pub points: Vec<CalibrationPoint>,
    pub measured_at_epoch_secs: u64,
    pub xcloom_version: String,
}

impl CalibrationRecord {
    pub fn formula_matches(&self) -> bool {
        self.measured_rotation == Some(self.formula_rotation)
    }
}

/// What is known about the rotation used for a touch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CalibrationStatus {
    /// A calibration record exists; `rotation` is the measured one.
    Verified {
        source: CalibrationSource,
        rotation: QuarterTurn,
        formula_matched: bool,
    },
    /// Unrotated default display: normalized UI coordinates are the digitizer coordinates.
    Identity,
    /// No record for this combination; the formula rotation is used and selector actions are
    /// refused (`unverified_transform`).
    Unverified {
        rotation: QuarterTurn,
        reason: String,
    },
    /// A record exists but no rotation reproduced the probe's points.
    Failed { reason: String },
}

impl CalibrationStatus {
    /// Rotation to send touches with, or `None` when calibration showed none works.
    pub fn rotation(&self) -> Option<QuarterTurn> {
        match self {
            Self::Verified { rotation, .. } | Self::Unverified { rotation, .. } => Some(*rotation),
            Self::Identity => Some(QuarterTurn::R0),
            Self::Failed { .. } => None,
        }
    }

    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Verified { .. } | Self::Identity)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::Identity => "identity",
            Self::Unverified { .. } => "unverified",
            Self::Failed { .. } => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationSource {
    Builtin,
    Local,
}

/// Records measured by the maintainers and shipped with XCLoom.
pub fn builtin_records() -> Vec<CalibrationRecord> {
    serde_json::from_str(include_str!("calibration_builtin.json")).unwrap_or_default()
}

pub fn local_calibration_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("sim-calibration")
}

fn record_file_name(key: &CalibrationKey) -> String {
    let raw = format!(
        "{}__{}__{}__{}__{}",
        key.runtime,
        key.runtime_build.as_deref().unwrap_or("any"),
        key.device_type_id,
        key.display,
        key.orientation.as_str()
    );
    let safe: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}.json")
}

pub fn load_local_records(dir: &Path) -> Vec<CalibrationRecord> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        if let Some(rec) = std::fs::read(&p)
            .ok()
            .and_then(|b| serde_json::from_slice::<CalibrationRecord>(&b).ok())
        {
            out.push(rec);
        }
    }
    out
}

pub fn save_local_record(dir: &Path, rec: &CalibrationRecord) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(record_file_name(&rec.key));
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(rec)?)
        .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("renaming {}", path.display()))?;
    Ok(path)
}

/// Decide the rotation and its status for `key`. Local records win over builtin ones; a record
/// for the exact runtime build wins over a build-less one.
pub fn status_for(
    key: &CalibrationKey,
    formula: QuarterTurn,
    is_default_display: bool,
    local: &[CalibrationRecord],
    builtin: &[CalibrationRecord],
) -> CalibrationStatus {
    let pick = |recs: &[CalibrationRecord]| -> Option<CalibrationRecord> {
        let mut hits: Vec<&CalibrationRecord> =
            recs.iter().filter(|r| r.key.matches(key)).collect();
        hits.sort_by_key(|r| {
            (
                r.key.runtime_build.is_none(),
                std::cmp::Reverse(r.measured_at_epoch_secs),
            )
        });
        hits.first().map(|r| (*r).clone())
    };
    let found = pick(local)
        .map(|r| (r, CalibrationSource::Local))
        .or_else(|| pick(builtin).map(|r| (r, CalibrationSource::Builtin)));
    match found {
        Some((rec, source)) => match rec.measured_rotation {
            Some(rotation) => CalibrationStatus::Verified {
                source,
                rotation,
                formula_matched: rotation == formula,
            },
            None => CalibrationStatus::Failed {
                reason: format!(
                    "calibration of {} {} {} found no rotation that reproduces the probe's touches; recalibrate with `xcloom sim calibrate`",
                    key.device_type_id, key.display, key.orientation.as_str()
                ),
            },
        },
        None if is_default_display && formula == QuarterTurn::R0 => CalibrationStatus::Identity,
        None => CalibrationStatus::Unverified {
            rotation: formula,
            reason: format!(
                "no calibration for {} on {} display {} in {}; run `xcloom sim calibrate --udid <udid>{}` with the touch probe app installed",
                key.runtime,
                key.device_type_id,
                key.display,
                key.orientation.as_str(),
                if is_default_display { String::new() } else { format!(" --display {}", key.display) }
            ),
        },
    }
}

/// Fit the rotation that maps `points[i].sent_native` onto `points[i].observed_ui` for a display
/// whose native size in points is `native_pt`. Returns the best rotation and its largest error
/// when that error is within [`CALIBRATION_TOLERANCE_PT`].
pub fn fit_rotation(
    points: &[CalibrationPoint],
    native_pt: (f64, f64),
) -> Option<(QuarterTurn, f64)> {
    let observed: Vec<_> = points
        .iter()
        .filter_map(|p| p.observed_ui.map(|o| (p.sent_native, o)))
        .collect();
    if observed.len() < 3 {
        return None;
    }
    let mut best: Option<(QuarterTurn, f64)> = None;
    for r in QuarterTurn::ALL {
        let (wu, hu) = if r.swaps_axes() {
            (native_pt.1, native_pt.0)
        } else {
            native_pt
        };
        let err = observed
            .iter()
            .map(|((u, v), (ox, oy))| {
                let (a, b) = super::transform::rotate_norm(*u, *v, r.inverse());
                ((a * wu - ox).powi(2) + (b * hu - oy).powi(2)).sqrt()
            })
            .fold(0.0_f64, f64::max);
        if best.is_none_or(|(_, e)| err < e) {
            best = Some((r, err));
        }
    }
    best.filter(|(_, e)| *e <= CALIBRATION_TOLERANCE_PT)
}
