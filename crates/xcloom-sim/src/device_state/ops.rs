//! Reading and changing device state on a real simulator.

use super::ledger::{DeviceField, DeviceUiState, FieldValue, UiOrientation};
use crate::boot::{CmdOutput, CommandRunner, SystemCommandRunner};
use anyhow::{bail, Result};

const XCRUN: &str = "/usr/bin/xcrun";

/// Reads and changes device state. Production code uses [`SystemDeviceOps`]; tests use a fake.
pub trait DeviceOps {
    /// Current values of `fields` (`None` where a value could not be read).
    fn read(&mut self, udid: &str, fields: &[DeviceField]) -> DeviceUiState;
    /// Set `values`, stopping at the first error. Returns the state the change reports back.
    fn apply(&mut self, udid: &str, values: &[FieldValue]) -> Result<DeviceUiState>;
}

/// [`DeviceOps`] on the real simulator through `xcrun simctl` / `devicectl` and the hinge bridge.
/// Every change goes through the entry point that records it in the ledger.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDeviceOps;

impl DeviceOps for SystemDeviceOps {
    fn read(&mut self, udid: &str, fields: &[DeviceField]) -> DeviceUiState {
        let mut st = read_device_state_with(&mut SystemCommandRunner, udid, fields);
        if fields.contains(&DeviceField::HingeDeg) {
            st.hinge_deg = super::recorded_hinge_angle(udid);
        }
        st
    }

    fn apply(&mut self, udid: &str, values: &[FieldValue]) -> Result<DeviceUiState> {
        let mut out = DeviceUiState::default();
        let mut ui = crate::SimUiSettings::default();
        for v in values {
            match v {
                FieldValue::Appearance(a) => ui.appearance = Some(a.clone()),
                FieldValue::ContentSize(c) => ui.content_size = Some(c.clone()),
                FieldValue::IncreaseContrast(i) => ui.increase_contrast = Some(*i),
                _ => {}
            }
        }
        if !ui.is_empty() {
            let rep = crate::sim_set_ui(udid, &ui)?;
            out.appearance = Some(rep.appearance);
            out.content_size = Some(rep.content_size);
            out.increase_contrast = parse_enabled(&rep.increase_contrast);
        }
        for v in values {
            match v {
                FieldValue::Appearance(_)
                | FieldValue::ContentSize(_)
                | FieldValue::IncreaseContrast(_) => continue,
                FieldValue::Locale(l) => {
                    crate::ux_primitives::sim_set_locale(udid, l, None)?;
                }
                FieldValue::Clock24h(on) => set_clock_24h(udid, *on)?,
                FieldValue::StatusBarOverridden(true) => {
                    crate::boot::override_status_bar_941(udid)?
                }
                FieldValue::StatusBarOverridden(false) => crate::boot::clear_status_bar(udid)?,
                FieldValue::Orientation(q) => {
                    crate::posture::sim_rotate_orientation(udid, q.device_orientation())?;
                }
                FieldValue::HingeDeg(d) => {
                    crate::posture::sim_set_hinge_angle(udid, *d, crate::DEFAULT_HINGE_SETTLE_MS)?;
                }
            }
            out.set(v);
        }
        Ok(out)
    }
}

pub(crate) fn parse_enabled(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "enabled" | "on" | "true" | "1" | "yes" => Some(true),
        "disabled" | "off" | "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn run_ok(runner: &mut dyn CommandRunner, args: &[&str]) -> Option<CmdOutput> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    runner.run(XCRUN, &args).ok()
}

fn stdout_line(out: &CmdOutput) -> Option<String> {
    out.success
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// `simctl status_bar <udid> list` prints a header and one `Key: value` line per override.
pub(crate) fn status_bar_list_has_override(stdout: &str) -> bool {
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| !l.starts_with("Current Status Bar Overrides") && !l.starts_with("==="))
        .any(|l| l.contains(':'))
}

/// `defaults read .GlobalPreferences AppleICUForce24HourTime`: `1` when forced, an error naming
/// the missing key when it is not set (the locale then decides).
pub(crate) fn parse_clock_24h(out: &CmdOutput) -> Option<bool> {
    if out.success {
        return parse_enabled(&String::from_utf8_lossy(&out.stdout));
    }
    let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    (err.contains("does not exist") || err.contains("could not find")).then_some(false)
}

/// Read `fields` from a booted simulator through `runner`. Unreadable values stay `None`;
/// the hinge angle is not readable from the device and is left to the caller.
pub fn read_device_state_with(
    runner: &mut dyn CommandRunner,
    udid: &str,
    fields: &[DeviceField],
) -> DeviceUiState {
    let mut st = DeviceUiState::default();
    for f in fields {
        match f {
            DeviceField::Appearance => {
                st.appearance = run_ok(runner, &["simctl", "ui", udid, "appearance"])
                    .and_then(|o| stdout_line(&o))
                    .and_then(|v| crate::ui_settings::parse_appearance(&v).ok())
                    .map(str::to_string);
            }
            DeviceField::ContentSize => {
                st.content_size = run_ok(runner, &["simctl", "ui", udid, "content_size"])
                    .and_then(|o| stdout_line(&o))
                    .and_then(|v| crate::ui_settings::parse_content_size(&v).ok())
                    .map(str::to_string);
            }
            DeviceField::IncreaseContrast => {
                st.increase_contrast = run_ok(runner, &["simctl", "ui", udid, "increase_contrast"])
                    .and_then(|o| stdout_line(&o))
                    .and_then(|v| parse_enabled(&v));
            }
            DeviceField::Locale => {
                st.locale = run_ok(
                    runner,
                    &[
                        "simctl",
                        "spawn",
                        udid,
                        "defaults",
                        "read",
                        ".GlobalPreferences",
                        "AppleLocale",
                    ],
                )
                .and_then(|o| stdout_line(&o));
            }
            DeviceField::Clock24h => {
                st.clock_24h = run_ok(
                    runner,
                    &[
                        "simctl",
                        "spawn",
                        udid,
                        "defaults",
                        "read",
                        ".GlobalPreferences",
                        "AppleICUForce24HourTime",
                    ],
                )
                .and_then(|o| parse_clock_24h(&o));
            }
            DeviceField::StatusBarOverridden => {
                st.status_bar_overridden = run_ok(runner, &["simctl", "status_bar", udid, "list"])
                    .filter(|o| o.success)
                    .map(|o| status_bar_list_has_override(&String::from_utf8_lossy(&o.stdout)));
            }
            DeviceField::Orientation => {
                st.orientation = run_ok(runner, &["simctl", "io", udid, "enumerate"])
                    .filter(|o| o.success)
                    .and_then(|o| primary_orientation(&String::from_utf8_lossy(&o.stdout)));
            }
            DeviceField::HingeDeg => {}
        }
    }
    st
}

/// `UI Orientation` of the `primary` display in `simctl io enumerate` output.
pub(crate) fn primary_orientation(enumerate: &str) -> Option<UiOrientation> {
    let mut name: Option<&str> = None;
    for line in enumerate.lines().map(str::trim) {
        if let Some(n) = line.strip_prefix("Device Name:") {
            name = Some(n.trim());
        } else if let Some(o) = line.strip_prefix("UI Orientation:")
            && name.take() == Some("primary")
        {
            return UiOrientation::parse(o);
        }
    }
    None
}

/// Force (`true`) or stop forcing (`false`: delete the key, so the locale decides) the 24-hour
/// clock, and record the change.
pub(crate) fn set_clock_24h(udid: &str, on: bool) -> Result<()> {
    let before = super::ledger::needs_original(udid, DeviceField::Clock24h)
        .then(|| {
            read_device_state_with(&mut SystemCommandRunner, udid, &[DeviceField::Clock24h])
                .clock_24h
                .map(FieldValue::Clock24h)
        })
        .flatten();
    set_clock_24h_with(&mut SystemCommandRunner, udid, on)?;
    super::record_change(udid, before, FieldValue::Clock24h(on), "sim lease");
    Ok(())
}

pub(crate) fn set_clock_24h_with(
    runner: &mut dyn CommandRunner,
    udid: &str,
    on: bool,
) -> Result<()> {
    let mut args = vec!["simctl", "spawn", udid, "defaults"];
    if on {
        args.extend([
            "write",
            ".GlobalPreferences",
            "AppleICUForce24HourTime",
            "-bool",
            "YES",
        ]);
    } else {
        args.extend(["delete", ".GlobalPreferences", "AppleICUForce24HourTime"]);
    }
    let out = runner.run(
        XCRUN,
        &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    )?;
    if out.success || (!on && parse_clock_24h(&out) == Some(false)) {
        return Ok(());
    }
    bail!(
        "xcrun {} failed on {udid}: {}",
        args.join(" "),
        out.stderr_text()
    )
}
