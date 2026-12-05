//! Simulator UI settings (`xcrun simctl ui`): light/dark appearance, preferred text size, and
//! Increase Contrast. One path for `xcloom sim ui`, `sim screenshot --appearance/--content-size`,
//! and MCP `xcloom_sim` `ui`.

use crate::boot::resolve_target_device;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;

/// Text sizes `simctl ui content_size` accepts, smallest first.
pub const CONTENT_SIZES: [&str; 12] = [
    "extra-small",
    "small",
    "medium",
    "large",
    "extra-large",
    "extra-extra-large",
    "extra-extra-extra-large",
    "accessibility-medium",
    "accessibility-large",
    "accessibility-extra-large",
    "accessibility-extra-extra-large",
    "accessibility-extra-extra-extra-large",
];

/// Settings to apply; `None` leaves a setting unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SimUiSettings {
    /// `light` or `dark`.
    pub appearance: Option<String>,
    /// One of [`CONTENT_SIZES`], or a short alias (`xs`..`xxxl`, `ax-m`..`ax-xxxl`, `default`).
    pub content_size: Option<String>,
    /// `true` enables Increase Contrast, `false` disables it.
    pub increase_contrast: Option<bool>,
}

impl SimUiSettings {
    pub fn is_empty(&self) -> bool {
        self.appearance.is_none() && self.content_size.is_none() && self.increase_contrast.is_none()
    }
}

/// Current values read back from the simulator after any change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimUiReport {
    pub udid: String,
    pub device_name: String,
    pub appearance: String,
    pub content_size: String,
    pub increase_contrast: String,
}

/// Normalize `light` / `dark`.
pub fn parse_appearance(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "light" => Ok("light"),
        "dark" => Ok("dark"),
        other => bail!("unknown appearance '{other}' (use light or dark)"),
    }
}

/// Normalize a text size to the `simctl` name. Accepts the full names, `default` (= `large`),
/// and the short forms used by `matrix` (`xxxl`, `ax-xxxl`, ...).
pub fn parse_content_size(raw: &str) -> Result<&'static str> {
    let v = raw.trim().to_ascii_lowercase().replace('_', "-");
    let alias = match v.as_str() {
        "default" | "l" => "large",
        "xs" => "extra-small",
        "s" => "small",
        "m" => "medium",
        "xl" => "extra-large",
        "xxl" => "extra-extra-large",
        "xxxl" => "extra-extra-extra-large",
        "ax-m" => "accessibility-medium",
        "ax-l" => "accessibility-large",
        "ax-xl" => "accessibility-extra-large",
        "ax-xxl" => "accessibility-extra-extra-large",
        "ax-xxxl" => "accessibility-extra-extra-extra-large",
        other => other,
    };
    CONTENT_SIZES
        .iter()
        .copied()
        .find(|s| *s == alias)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown content size '{raw}' (use {} or a short form such as xxxl / ax-xxxl)",
                CONTENT_SIZES.join(", ")
            )
        })
}

/// `simctl ui` argument lists (after `xcrun`) needed to apply `settings` to `udid`.
pub fn build_simctl_ui_args(udid: &str, settings: &SimUiSettings) -> Result<Vec<Vec<String>>> {
    let cmd = |opt: &str, val: &str| {
        vec![
            "simctl".to_string(),
            "ui".to_string(),
            udid.to_string(),
            opt.to_string(),
            val.to_string(),
        ]
    };
    let mut out = Vec::new();
    if let Some(a) = settings.appearance.as_deref() {
        out.push(cmd("appearance", parse_appearance(a)?));
    }
    if let Some(c) = settings.content_size.as_deref() {
        out.push(cmd("content_size", parse_content_size(c)?));
    }
    if let Some(on) = settings.increase_contrast {
        out.push(cmd(
            "increase_contrast",
            if on { "enabled" } else { "disabled" },
        ));
    }
    Ok(out)
}

fn run_simctl(args: &[String]) -> Result<String> {
    let out = Command::new("/usr/bin/xcrun")
        .args(args)
        .output()
        .with_context(|| format!("running xcrun {}", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "xcrun {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Apply `settings` to a booted simulator and read every value back. With empty `settings` this
/// only reports the current values.
pub fn sim_set_ui(udid_or_name: &str, settings: &SimUiSettings) -> Result<SimUiReport> {
    if !cfg!(target_os = "macos") {
        bail!("simulator UI settings (`xcrun simctl ui`) require macOS");
    }
    let dev = resolve_target_device(udid_or_name, true)?;
    let changes = crate::device_state::DeviceUiState::values_from_ui(settings);
    // The value before XCLoom's first change of each trait goes into the device state ledger.
    let before = changes
        .iter()
        .any(|v| crate::device_state::ledger::needs_original(&dev.udid, v.field()))
        .then(|| sim_read_ui_best_effort(&dev.udid));
    let args = build_simctl_ui_args(&dev.udid, settings)?;
    for args in &args {
        run_simctl(args)?;
    }
    let get = |opt: &str| {
        run_simctl(&[
            "simctl".to_string(),
            "ui".to_string(),
            dev.udid.clone(),
            opt.to_string(),
        ])
    };
    let report = SimUiReport {
        appearance: get("appearance")?,
        content_size: get("content_size")?,
        increase_contrast: get("increase_contrast")?,
        udid: dev.udid,
        device_name: dev.name,
    };
    record_ui_changes(&report, &changes, before.as_ref());
    Ok(report)
}

/// Record each trait `changes` set, with the value read back after the change.
fn record_ui_changes(
    report: &SimUiReport,
    changes: &[crate::device_state::FieldValue],
    before: Option<&SimUiSettings>,
) {
    use crate::device_state::{record_change, DeviceUiState, FieldValue};
    let before = before.map(|b| {
        let mut st = DeviceUiState::default();
        for v in DeviceUiState::values_from_ui(b) {
            st.set(&v);
        }
        st
    });
    for change in changes {
        let field = change.field();
        let after = match change {
            FieldValue::Appearance(_) => parse_appearance(&report.appearance)
                .map(|a| FieldValue::Appearance(a.to_string()))
                .ok(),
            FieldValue::ContentSize(_) => parse_content_size(&report.content_size)
                .map(|c| FieldValue::ContentSize(c.to_string()))
                .ok(),
            FieldValue::IncreaseContrast(_) => {
                crate::device_state::ops_parse_enabled(&report.increase_contrast)
                    .map(FieldValue::IncreaseContrast)
            }
            _ => None,
        }
        .unwrap_or_else(|| change.clone());
        let prior = before.as_ref().and_then(|b| field.get(b));
        record_change(&report.udid, prior, after, "sim ui");
    }
}

/// Read simulator UI traits individually best-effort so a failure reading one trait leaves ONLY
/// that trait `None` rather than discarding or guessing the other traits.
pub(crate) fn sim_read_ui_best_effort(udid: &str) -> SimUiSettings {
    if !cfg!(target_os = "macos") {
        return SimUiSettings::default();
    }
    crate::device_state::read_device_state_with(
        &mut crate::boot::SystemCommandRunner,
        udid,
        &crate::device_state::DeviceField::UI,
    )
    .ui_settings()
}

#[cfg(test)]
#[path = "ui_settings_tests.rs"]
mod tests;
