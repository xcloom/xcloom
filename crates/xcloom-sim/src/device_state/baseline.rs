//! The clean-room baseline a newly leased simulator starts from.

use super::ledger::{DeviceField, DeviceUiState, FieldValue, UiOrientation};
use super::ops::{DeviceOps, SystemDeviceOps};
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Light appearance, default text size, normal contrast, 12-hour clock (24-hour not forced),
/// no status bar override, natural orientation.
///
/// A shared simulator keeps whatever the previous user set: `ax-xxxl` text from an accessibility
/// screenshot breaks the next user's `label:` selectors and screenshots, and CoreSimulator keeps
/// appearance, text size and contrast across reboots.
pub fn clean_baseline() -> Vec<FieldValue> {
    vec![
        FieldValue::Appearance("light".into()),
        FieldValue::ContentSize("large".into()),
        FieldValue::IncreaseContrast(false),
        FieldValue::Clock24h(false),
        FieldValue::StatusBarOverridden(false),
        FieldValue::Orientation(UiOrientation::Portrait),
    ]
}

/// What [`reset_to_clean_baseline`] found and changed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResetReport {
    /// Fields that differed from the baseline (or could not be read) and were set to it.
    pub reset: Vec<String>,
    /// State after the reset.
    pub state: DeviceUiState,
    /// Fields that could not be read before the reset (they were set to the baseline anyway).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
    /// Fields left out, with the reason (`orientation` on an iPhone Duo, which keeps the
    /// orientation of its fold posture).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    /// Fields the reset failed on (`field: error`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Read the actual state of a booted simulator, compare it with [`clean_baseline`], and set
/// every field that differs. The changes are recorded in the ledger, so [`super::restore_all`]
/// at lease release puts the previous user's values back.
pub fn reset_to_clean_baseline(udid: &str) -> Result<ResetReport> {
    let dev = crate::boot::resolve_target_device(udid, true)?;
    Ok(reset_to_clean_baseline_with(
        &mut SystemDeviceOps,
        &dev.udid,
        !dev.is_iphone_duo(),
    ))
}

pub(crate) fn reset_to_clean_baseline_with(
    ops: &mut dyn DeviceOps,
    udid: &str,
    natural_orientation_applies: bool,
) -> ResetReport {
    let mut report = ResetReport::default();
    let targets: Vec<FieldValue> = clean_baseline()
        .into_iter()
        .filter(|v| {
            let keep = natural_orientation_applies || v.field() != DeviceField::Orientation;
            if !keep {
                report.skipped.push(
                    "orientation: an iPhone Duo keeps the orientation of its fold posture".into(),
                );
            }
            keep
        })
        .collect();
    let fields: Vec<DeviceField> = targets.iter().map(FieldValue::field).collect();
    let now = ops.read(udid, &fields);
    let mut to_set = Vec::new();
    for t in &targets {
        match t.field().get(&now) {
            Some(cur) if cur.same_as(t) => report.state.set(t),
            Some(_) => to_set.push(t.clone()),
            None => {
                report.unreadable.push(t.field().name().to_string());
                to_set.push(t.clone());
            }
        }
    }
    let (ui, other): (Vec<FieldValue>, Vec<FieldValue>) = to_set
        .into_iter()
        .partition(|v| DeviceField::UI.contains(&v.field()));
    let mut groups: Vec<Vec<FieldValue>> = Vec::new();
    if !ui.is_empty() {
        groups.push(ui);
    }
    groups.extend(other.into_iter().map(|v| vec![v]));
    for group in groups {
        match ops.apply(udid, &group) {
            Ok(_) => {
                for v in &group {
                    report.reset.push(v.field().name().to_string());
                    report.state.set(v);
                }
            }
            Err(err) => {
                for v in &group {
                    report.errors.push(format!("{}: {err:#}", v.field().name()));
                    if let Some(cur) = v.field().get(&now) {
                        report.state.set(&cur);
                    }
                }
            }
        }
    }
    report
}
