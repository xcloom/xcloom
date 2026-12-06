//! Headless iOS Simulator posture (fold/unfold/hinge angle for foldable `iPhone Duo`) and
//! device orientation (`xcrun devicectl device orientation set`) controls.
//!
//! Neither operation requires `Simulator.app` or GUI menus:
//! - Hinge angle transitions send CoreDevice `IndigoVendorDefinedEvent` HID payloads
//!   (`usagePage=0xFF61`, `usage=0x005B`, `IOCFSerialize` binary plist) directly over
//!   CoreSimulator's `sim2host` XPC bridge to the booted simulator's `dtuhidd` daemon.
//! - Orientation transitions invoke `xcrun devicectl device orientation set`.

use crate::boot::{is_iphone_duo_device_type, resolve_target_device};
use crate::display::SimDisplayTarget;
use crate::{capture_screenshot_png_bytes_for_display, enumerate_sim_displays};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt;
use std::process::Command;
use std::time::Instant;

/// Default settle time in milliseconds after sending a hinge-angle sweep so SpringBoard finishes
/// switching between the folded Cover display and the unfolded Inner display.
pub const DEFAULT_HINGE_SETTLE_MS: u64 = 1200;

/// Maximum bounded settle time accepted for hinge transitions (`15 s`).
pub const MAX_HINGE_SETTLE_MS: u64 = 15_000;

/// Angle delta within which a requested hinge posture is treated as already satisfied (idempotent).
const HINGE_IDEMPOTENT_EPSILON_DEG: f64 = 0.5;

/// Supported iOS Simulator physical orientations matching `xcrun devicectl device orientation set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimOrientation {
    Portrait,
    PortraitUpsideDown,
    LandscapeLeft,
    LandscapeRight,
    FaceUp,
    FaceDown,
}

impl SimOrientation {
    /// Parse a CLI/MCP orientation token (`portrait`, `portrait-upside-down`, `landscape-left`,
    /// `landscape-right`, `face-up`, `face-down`, plus camelCase and short aliases).
    pub fn parse(raw: &str) -> Result<Self> {
        let norm: String = raw
            .trim()
            .chars()
            .filter(|c| !matches!(c, '-' | '_' | ' '))
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match norm.as_str() {
            "portrait" => Ok(Self::Portrait),
            "portraitupsidedown" | "upsidedown" => Ok(Self::PortraitUpsideDown),
            "landscapeleft" | "landscape" | "left" => Ok(Self::LandscapeLeft),
            "landscaperight" | "right" => Ok(Self::LandscapeRight),
            "faceup" => Ok(Self::FaceUp),
            "facedown" => Ok(Self::FaceDown),
            _ => bail!(
                "unsupported orientation '{}' (expected portrait, portrait-upside-down, landscape-left, landscape-right, face-up, or face-down)",
                raw.trim()
            ),
        }
    }

    /// Canonical argument passed to `xcrun devicectl device orientation set`.
    pub fn devicectl_value(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::PortraitUpsideDown => "portraitUpsideDown",
            Self::LandscapeLeft => "landscapeLeft",
            Self::LandscapeRight => "landscapeRight",
            Self::FaceUp => "faceUp",
            Self::FaceDown => "faceDown",
        }
    }

    /// Kebab-case identifier emitted in CLI and JSON reports.
    pub fn as_cli_str(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::PortraitUpsideDown => "portrait-upside-down",
            Self::LandscapeLeft => "landscape-left",
            Self::LandscapeRight => "landscape-right",
            Self::FaceUp => "face-up",
            Self::FaceDown => "face-down",
        }
    }
}

impl fmt::Display for SimOrientation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_cli_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimRotateReport {
    pub udid: String,
    pub device_name: String,
    pub orientation: String,
    pub devicectl_orientation: String,
    pub elapsed_ms: u128,
    /// `ok` (the interface orientation changed, or `face-up` / `face-down`, which never change
    /// it), `skipped` (it did not change; see `reason`) or `unverified` (`simctl io enumerate`
    /// was unavailable).
    #[serde(default)]
    pub status: String,
    /// `UI Orientation` of each `primary*` display before and after, from `simctl io enumerate`
    /// (`primary=Portrait, primary-1=Landscape Left`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_orientation_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_orientation_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// How long `sim rotate` waits for the interface orientation to change (a regular iPhone
/// reports it within 0.5 s).
const ROTATE_VERIFY_TIMEOUT_MS: u64 = 1500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimHingeReport {
    pub udid: String,
    pub device_name: String,
    pub posture: String,
    pub angle_deg: f64,
    pub settle_ms: u64,
    pub elapsed_ms: u128,
    #[serde(default)]
    pub skipped: bool,
    /// `ok` when the inner display's state matches the posture (lit when unfolded or half
    /// folded, dark when folded), `contradicted` when it does not, `unverified` when its frame
    /// could not be read.
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether the inner display showed a lit frame after the change (`null`: not read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_display_lit: Option<bool>,
}

/// Mean luma under which a near-uniform frame counts as a dark (off) display.
const DARK_FRAME_MAX_LUMA: f64 = 12.0;

/// `true` when `png` is a dark, near-uniform frame: what a powered-off display captures.
pub fn is_dark_frame(png: &[u8]) -> Option<bool> {
    let img = crate::png_diff::decode_png_rgba(png).ok()?;
    let (quads, _) = img.pixels.as_chunks::<4>();
    let px = quads.len().max(1) as f64;
    let sum: f64 = quads
        .iter()
        .map(|c| 0.2126 * f64::from(c[0]) + 0.7152 * f64::from(c[1]) + 0.0722 * f64::from(c[2]))
        .sum();
    Some(sum / px <= DARK_FRAME_MAX_LUMA && crate::capture::is_near_uniform_frame(png))
}

/// Whether the iPhone Duo inner display is lit now, read from one frame of it.
fn observe_inner_lit(udid: &str) -> Option<bool> {
    let png = crate::capture::capture_screenshot_png_bytes_for_display(
        udid,
        Some(SimDisplayTarget::Primary1),
    )
    .ok()?;
    is_dark_frame(&png).map(|dark| !dark)
}

/// Compare the inner display's observed state with the posture of `angle`.
pub(crate) fn hinge_status(angle: f64, inner_lit: Option<bool>) -> (&'static str, Option<String>) {
    let expect_lit = classify_hinge_posture(angle) != "folded";
    match inner_lit {
        Some(lit) if lit == expect_lit => ("ok", None),
        Some(lit) => (
            "contradicted",
            Some(format!(
                "the inner display is {} after setting the hinge to {angle:.0} deg (expected {})",
                if lit { "lit" } else { "dark" },
                if expect_lit { "lit" } else { "dark" }
            )),
        ),
        None => (
            "unverified",
            Some(
                "the inner display's frame could not be read, so the posture was not checked"
                    .into(),
            ),
        ),
    }
}

/// Read the last hinge angle recorded by XCLoom during this simulator's current boot session.
/// Returns `None` if no hinge command has been recorded since the simulator booted.
pub fn recorded_hinge_angle(udid: &str) -> Option<f64> {
    crate::device_state::recorded_hinge_angle(udid)
}

/// Choose the default CoreSimulator display target (`primary` cover vs `primary-1` inner) for an
/// `iPhone Duo` simulator when the caller did not pass `--display`, `--duo-display`, or `--duo-both`.
///
/// Unfolded or half-folded posture (`> 15°`) targets `primary-1` (inner display); folded (`<= 15°`)
/// or unknown posture defaults to `primary` (cover display), avoiding CoreSimulator `EINVAL`
/// (`NSPOSIXErrorDomain code=22`) from bare `simctl io screenshot` without a display selector.
pub fn default_duo_display_for_hinge_angle(angle_deg: Option<f64>) -> SimDisplayTarget {
    match angle_deg {
        Some(deg) if deg.is_finite() && deg > 15.0 => SimDisplayTarget::Primary1,
        _ => SimDisplayTarget::Primary,
    }
}

/// Pure decision helper: returns `true` when `prev_angle` is already within `0.5°` of `target`.
pub(crate) fn is_hinge_already_at_target(prev_angle: Option<f64>, target_angle: f64) -> bool {
    prev_angle.is_some_and(|p| (p - target_angle).abs() <= HINGE_IDEMPOTENT_EPSILON_DEG)
}

/// Build deterministic `xcrun devicectl device orientation set` argv for a booted simulator.
pub fn build_devicectl_orientation_args(udid: &str, orientation: SimOrientation) -> Vec<OsString> {
    vec![
        OsString::from("devicectl"),
        OsString::from("device"),
        OsString::from("orientation"),
        OsString::from("set"),
        OsString::from("--device"),
        OsString::from(udid),
        OsString::from(orientation.devicectl_value()),
    ]
}

/// Validate a requested hinge angle in degrees (`0.0..=180.0`, finite).
pub fn validate_hinge_angle(angle_deg: f64) -> Result<f64> {
    if !angle_deg.is_finite() || !(0.0..=180.0).contains(&angle_deg) {
        bail!("hinge angle must be a finite number in 0..=180 degrees (got {angle_deg})");
    }
    Ok(angle_deg)
}

/// Classify a hinge angle into a concise posture label (`folded`, `half-folded`, `unfolded`).
pub fn classify_hinge_posture(angle_deg: f64) -> &'static str {
    if angle_deg <= 15.0 {
        "folded"
    } else if angle_deg >= 165.0 {
        "unfolded"
    } else {
        "half-folded"
    }
}

/// Returns `true` when `xcrun simctl io <udid> enumerate` output advertises a secondary foldable
/// internal display (`primary-1` / `Main Screen 1`).
pub fn displays_output_indicates_foldable(raw_enumerate: &str) -> bool {
    crate::display::parse_enumerate(raw_enumerate)
        .iter()
        .any(|d| d.device_name == "primary-1")
}

/// `UI Orientation` of every `primary*` display in `xcrun simctl io <udid> enumerate` output,
/// as `primary=Portrait, primary-1=Landscape Left`, or `None` when the listing has none.
pub fn primary_ui_orientations(enumerate: &str) -> Option<String> {
    let parts: Vec<String> = crate::display::parse_enumerate(enumerate)
        .into_iter()
        .filter(|d| d.device_name.starts_with("primary"))
        .filter_map(|d| {
            d.ui_orientation
                .map(|o| format!("{}={}", d.device_name, ui_orientation_label(o)))
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// `simctl io enumerate` spelling of an orientation (`Landscape Left`).
fn ui_orientation_label(o: crate::display::UiOrientation) -> &'static str {
    use crate::display::UiOrientation as O;
    match o {
        O::Portrait => "Portrait",
        O::PortraitUpsideDown => "Portrait Upside Down",
        O::LandscapeLeft => "Landscape Left",
        O::LandscapeRight => "Landscape Right",
    }
}

/// Decide the `sim rotate` status from the `primary` display's interface orientation before and
/// after, against the interface orientation the device orientation should show:
/// - `ok`: the interface now shows it (also when it already did);
/// - `contradicted`: it shows another orientation, or stayed where it was although that is not
///   the requested one (the app or the device refused; an iPhone Duo ignores `devicectl`);
/// - `unverified`: no orientation could be read, or face up / face down, which leave the
///   interface orientation as it was.
pub(crate) fn rotate_status(
    orientation: SimOrientation,
    before: Option<&str>,
    after: Option<&str>,
) -> (&'static str, Option<String>) {
    let Some(expected) = crate::display::UiOrientation::from_device_orientation(orientation) else {
        return (
            "unverified",
            Some("face up and face down do not change the interface orientation, so the rotation cannot be read back".into()),
        );
    };
    let b = before.and_then(primary_quarter_turn);
    let a = after.and_then(primary_quarter_turn);
    match (b, a) {
        (_, Some(a)) if a == expected => ("ok", None),
        (Some(b), Some(a)) if a == b => (
            "contradicted",
            Some(format!(
                "the interface stayed {} instead of turning to {}: the foreground app may not support it (most iPhone apps are portrait-only; Face ID iPhones have no upside-down), or the device ignores devicectl rotation (an iPhone Duo keeps the orientation of its fold posture)",
                a.as_str(),
                expected.as_str()
            )),
        ),
        (_, Some(a)) => (
            "contradicted",
            Some(format!(
                "the interface turned to {} instead of {}",
                a.as_str(),
                expected.as_str()
            )),
        ),
        _ => (
            "unverified",
            Some("`xcrun simctl io enumerate` reported no display orientation, so the rotation was not checked".into()),
        ),
    }
}

/// `(code, message)` when a posture change did not take effect: the shared failure for the CLI
/// exit status and the MCP result.
pub fn posture_failure(status: &str, reason: Option<&str>) -> Option<(&'static str, String)> {
    (status == "contradicted").then(|| {
        (
            "posture_contradicted",
            reason
                .unwrap_or("the device did not reach the requested posture")
                .to_string(),
        )
    })
}

/// Drop everything that remembers the old orientation: the disk tree cache, the live transform,
/// and the resident daemon's snapshots (when a daemon is running; none is started for this).
pub fn invalidate_after_posture_change(udid: &str) {
    crate::capture::invalidate_native_capture(udid);
    crate::tree::invalidate_tree_cache(udid);
    crate::display::invalidate_live_transform(udid);
    let _ = crate::daemon::SimDaemonClient::default().send_direct(
        &crate::daemon::DaemonRequest::InvalidateCache {
            udid: udid.to_string(),
        },
    );
}

fn read_primary_ui_orientations(udid: &str) -> Option<String> {
    enumerate_sim_displays(udid)
        .ok()
        .and_then(|raw| primary_ui_orientations(&raw))
}

/// Rotate a booted iOS Simulator headlessly via `xcrun devicectl device orientation set`, then
/// check that the interface orientation changed (`status` in the report).
pub fn sim_rotate_orientation(
    udid_or_name: &str,
    orientation: SimOrientation,
) -> Result<SimRotateReport> {
    if !cfg!(target_os = "macos") {
        bail!("simulator orientation control requires macOS with Xcode `devicectl`");
    }
    let dev = resolve_target_device(udid_or_name, true)?;
    let before = read_primary_ui_orientations(&dev.udid);
    let t0 = Instant::now();
    let args = build_devicectl_orientation_args(&dev.udid, orientation);
    let out = Command::new("/usr/bin/xcrun")
        .args(&args)
        .output()
        .context("running `xcrun devicectl device orientation set`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!(
            "failed rotating simulator '{}' ({}) to {}: {}",
            dev.name,
            dev.udid,
            orientation.as_cli_str(),
            detail
        );
    }
    let elapsed_ms = t0.elapsed().as_millis();
    let verify = !matches!(
        orientation,
        SimOrientation::FaceUp | SimOrientation::FaceDown
    );
    let deadline = Instant::now() + std::time::Duration::from_millis(ROTATE_VERIFY_TIMEOUT_MS);
    let expected = crate::display::UiOrientation::from_device_orientation(orientation);
    let mut after = read_primary_ui_orientations(&dev.udid);
    while verify
        && before.is_some()
        && after.as_deref().and_then(primary_quarter_turn) != expected
        && Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(150));
        after = read_primary_ui_orientations(&dev.udid);
    }
    invalidate_after_posture_change(&dev.udid);
    let (status, reason) = rotate_status(orientation, before.as_deref(), after.as_deref());
    record_rotation(&dev.udid, orientation, before.as_deref(), after.as_deref());
    Ok(SimRotateReport {
        udid: dev.udid,
        device_name: dev.name,
        orientation: orientation.as_cli_str().to_string(),
        devicectl_orientation: orientation.devicectl_value().to_string(),
        elapsed_ms,
        status: status.to_string(),
        ui_orientation_before: before,
        ui_orientation_after: after,
        reason,
    })
}

/// `primary` display orientation in a [`primary_ui_orientations`] summary.
fn primary_quarter_turn(summary: &str) -> Option<crate::display::UiOrientation> {
    summary
        .split(", ")
        .find_map(|p| p.strip_prefix("primary="))
        .and_then(crate::display::UiOrientation::parse)
}

/// Record a rotation in the device state ledger: the orientation read before, and the one read
/// after (or the requested one when it could not be read). Face up / face down leave the
/// interface orientation as it was.
fn record_rotation(
    udid: &str,
    orientation: SimOrientation,
    before: Option<&str>,
    after: Option<&str>,
) {
    use crate::device_state::{record_change, FieldValue, UiOrientation};
    let Some(requested) = UiOrientation::from_device_orientation(orientation) else {
        return;
    };
    let now = after.and_then(primary_quarter_turn).unwrap_or(requested);
    record_change(
        udid,
        before
            .and_then(primary_quarter_turn)
            .map(FieldValue::Orientation),
        FieldValue::Orientation(now),
        "sim rotate",
    );
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn xcloom_sim_send_duo_hinge_angle(
        udid_cstr: *const std::ffi::c_char,
        dev_dir_cstr: *const std::ffi::c_char,
        start_angle_deg: f64,
        target_angle_deg: f64,
        settle_ms: u32,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
fn resolve_active_developer_dir_for_sim() -> String {
    if let Ok(env_dd) = std::env::var("DEVELOPER_DIR") {
        let t = env_dd.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(out) = Command::new("/usr/bin/xcode-select").arg("-p").output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return p;
        }
    }
    "/Applications/Xcode.app/Contents/Developer".to_string()
}

/// Set the hinge angle (`0.0..=180.0` degrees) of a booted foldable iOS Simulator (`iPhone Duo`)
/// headlessly without opening `Simulator.app`.
pub fn sim_set_hinge_angle(
    udid_or_name: &str,
    target_angle_deg: f64,
    settle_ms: u64,
) -> Result<SimHingeReport> {
    let angle = validate_hinge_angle(target_angle_deg)?;
    if !cfg!(target_os = "macos") {
        bail!("foldable simulator hinge control requires macOS with Xcode CoreSimulator");
    }
    let dev = resolve_target_device(udid_or_name, true)?;
    let is_foldable = is_iphone_duo_device_type(&dev.device_type_id)
        || is_iphone_duo_device_type(&dev.name)
        || enumerate_sim_displays(&dev.udid)
            .map(|raw| displays_output_indicates_foldable(&raw))
            .unwrap_or(false);
    if !is_foldable {
        bail!(
            "simulator '{}' ({}) does not report a foldable secondary display (`primary-1`); boot an iPhone Duo simulator to use `sim unfold` / `sim fold` / `sim hinge`",
            dev.name,
            dev.udid
        );
    }

    let t0 = Instant::now();
    let clamped_settle = settle_ms.min(MAX_HINGE_SETTLE_MS);
    let prev_angle = recorded_hinge_angle(&dev.udid);
    // Skip only when the device agrees with the record: XCLoom's record says nothing about a
    // hinge someone else moved (Simulator.app, another tool).
    if is_hinge_already_at_target(prev_angle, angle) {
        let lit = observe_inner_lit(&dev.udid);
        if let ("ok", _) = hinge_status(angle, lit) {
            return Ok(SimHingeReport {
                udid: dev.udid,
                device_name: dev.name,
                posture: classify_hinge_posture(angle).to_string(),
                angle_deg: angle,
                settle_ms: 0,
                elapsed_ms: t0.elapsed().as_millis(),
                skipped: true,
                status: "ok".into(),
                reason: Some("the hinge was already at this angle".into()),
                inner_display_lit: lit,
            });
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CStr, CString};
        let udid_c = CString::new(dev.udid.as_str()).context("encoding simulator UDID")?;
        let dev_dir = resolve_active_developer_dir_for_sim();
        let dev_dir_c = CString::new(dev_dir.as_str()).context("encoding DEVELOPER_DIR")?;
        let mut err_buf = vec![0u8; 512];
        let start_angle_arg = prev_angle.unwrap_or(-1.0);
        let rc = unsafe {
            xcloom_sim_send_duo_hinge_angle(
                udid_c.as_ptr(),
                dev_dir_c.as_ptr(),
                start_angle_arg,
                angle,
                clamped_settle as u32,
                err_buf.as_mut_ptr().cast(),
                err_buf.len(),
            )
        };
        if rc != 0 {
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr().cast()) }
                .to_string_lossy()
                .trim()
                .to_string();
            bail!(
                "failed setting hinge angle {:.1}° on '{}' ({}) [rc={rc}]: {}",
                angle,
                dev.name,
                dev.udid,
                if msg.is_empty() {
                    "unknown CoreSimulator XPC error"
                } else {
                    &msg
                }
            );
        }
    }

    crate::device_state::record_change(
        &dev.udid,
        prev_angle.map(crate::device_state::FieldValue::HingeDeg),
        crate::device_state::FieldValue::HingeDeg(angle),
        "sim hinge",
    );
    invalidate_after_posture_change(&dev.udid);
    // The inner display takes a moment to light up or go dark after the hinge moves.
    let deadline = Instant::now() + std::time::Duration::from_millis(1500);
    let mut lit = observe_inner_lit(&dev.udid);
    while hinge_status(angle, lit).0 != "ok" && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(150));
        lit = observe_inner_lit(&dev.udid);
    }
    let (status, reason) = hinge_status(angle, lit);

    Ok(SimHingeReport {
        udid: dev.udid,
        device_name: dev.name,
        posture: classify_hinge_posture(angle).to_string(),
        angle_deg: angle,
        settle_ms: clamped_settle,
        elapsed_ms: t0.elapsed().as_millis(),
        skipped: false,
        status: status.into(),
        reason,
        inner_display_lit: lit,
    })
}

/// Unfold a booted foldable iOS Simulator (`iPhone Duo`) to `180°` headlessly.
pub fn sim_unfold(udid_or_name: &str, settle_ms: u64) -> Result<SimHingeReport> {
    sim_set_hinge_angle(udid_or_name, 180.0, settle_ms)
}

/// Fold a booted foldable iOS Simulator (`iPhone Duo`) back to `0°` headlessly.
pub fn sim_fold(udid_or_name: &str, settle_ms: u64) -> Result<SimHingeReport> {
    sim_set_hinge_angle(udid_or_name, 0.0, settle_ms)
}

/// Capture both `iPhone Duo` displays `(cover_png, inner_png)`. When `auto_unfold` is `true`,
/// captures the folded Cover screen first, unfolds headlessly to `180°`, captures the active
/// 7.6" Inner screen (`primary-1`), and puts the hinge back to the angle it had before (`0°` when
/// XCLoom had not set it this boot) even if screenshot capture fails.
pub fn capture_duo_dual_screenshots_with_unfold(
    udid: &str,
    auto_unfold: bool,
    settle_ms: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if !auto_unfold {
        let cover_png =
            capture_screenshot_png_bytes_for_display(udid, Some(SimDisplayTarget::Primary))?;
        let inner_png =
            capture_screenshot_png_bytes_for_display(udid, Some(SimDisplayTarget::Primary1))?;
        return Ok((cover_png, inner_png));
    }

    let cover_png =
        capture_screenshot_png_bytes_for_display(udid, Some(SimDisplayTarget::Primary))?;
    let mut scope = crate::device_state::ScopedDeviceState::begin(udid, true);
    scope.remember(&[crate::device_state::DeviceField::HingeDeg]);
    scope.note_changed(&[crate::device_state::DeviceField::HingeDeg]);
    let _ = sim_unfold(udid, settle_ms)?;
    let inner_png =
        capture_screenshot_png_bytes_for_display(udid, Some(SimDisplayTarget::Primary1))?;
    Ok((cover_png, inner_png))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orientation_parse_handles_kebab_camel_and_aliases() {
        assert_eq!(
            SimOrientation::parse("portrait").unwrap(),
            SimOrientation::Portrait
        );
        assert_eq!(
            SimOrientation::parse("portrait-upside-down").unwrap(),
            SimOrientation::PortraitUpsideDown
        );
        assert_eq!(
            SimOrientation::parse("portraitUpsideDown").unwrap(),
            SimOrientation::PortraitUpsideDown
        );
        assert_eq!(
            SimOrientation::parse("landscape-left").unwrap(),
            SimOrientation::LandscapeLeft
        );
        assert_eq!(
            SimOrientation::parse("landscape").unwrap(),
            SimOrientation::LandscapeLeft
        );
        assert_eq!(
            SimOrientation::parse("landscapeRight").unwrap(),
            SimOrientation::LandscapeRight
        );
        assert_eq!(
            SimOrientation::parse("face-up").unwrap(),
            SimOrientation::FaceUp
        );
        assert_eq!(
            SimOrientation::parse("faceDown").unwrap(),
            SimOrientation::FaceDown
        );
        assert!(SimOrientation::parse("diagonal").is_err());
    }

    #[test]
    fn rotate_status_compares_against_the_expected_interface_orientation() {
        // `simctl io enumerate` excerpts from an iOS 27.3 iPhone Duo (unfolded) and iPhone 18 Pro.
        let duo = "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n        UI Orientation: Landscape Left\n    (2) TVOut:\n        Device Name: external-0\n        UI Orientation: Ambiguous\n    (3) LCD-1:\n        Device Name: primary-1\n        UI Orientation: Landscape Left\n";
        let duo_o = primary_ui_orientations(duo).unwrap();
        assert_eq!(duo_o, "primary=Landscape Left, primary-1=Landscape Left");
        // The Duo ignores the request: the interface stays landscape-left.
        let (status, reason) = rotate_status(SimOrientation::Portrait, Some(&duo_o), Some(&duo_o));
        assert_eq!(status, "contradicted");
        assert!(reason.unwrap().contains("iPhone Duo"));

        let portrait = primary_ui_orientations(
            "        Device Name: primary\n        UI Orientation: Portrait\n",
        );
        let landscape_left = primary_ui_orientations(
            "        Device Name: primary\n        UI Orientation: Landscape Left\n",
        );
        // Device landscape-right shows the interface in landscape-left (measured on iOS 27.3).
        assert_eq!(
            rotate_status(
                SimOrientation::LandscapeRight,
                portrait.as_deref(),
                landscape_left.as_deref()
            ),
            ("ok", None)
        );
        // Turning somewhere else is not success.
        let (s2, r2) = rotate_status(
            SimOrientation::LandscapeLeft,
            portrait.as_deref(),
            landscape_left.as_deref(),
        );
        assert_eq!(s2, "contradicted");
        assert!(r2.unwrap().contains("instead of landscape-right"));
        // Already there: ok.
        assert_eq!(
            rotate_status(
                SimOrientation::Portrait,
                portrait.as_deref(),
                portrait.as_deref()
            )
            .0,
            "ok"
        );
        assert_eq!(
            rotate_status(
                SimOrientation::FaceUp,
                portrait.as_deref(),
                portrait.as_deref()
            )
            .0,
            "unverified"
        );
        assert_eq!(
            rotate_status(SimOrientation::Portrait, None, None).0,
            "unverified"
        );
        assert_eq!(primary_ui_orientations("no screens"), None);
    }

    #[test]
    fn hinge_status_reads_the_inner_display() {
        assert_eq!(hinge_status(180.0, Some(true)).0, "ok");
        assert_eq!(hinge_status(0.0, Some(false)).0, "ok");
        assert_eq!(hinge_status(90.0, Some(true)).0, "ok");
        let (s, r) = hinge_status(180.0, Some(false));
        assert_eq!(s, "contradicted");
        assert!(r.unwrap().contains("dark"));
        assert_eq!(hinge_status(0.0, Some(true)).0, "contradicted");
        assert_eq!(hinge_status(0.0, None).0, "unverified");
    }

    #[test]
    fn dark_frames_are_recognised() {
        use crate::png_diff::{encode_png_rgba, RgbaImage};
        let solid = |v: u8| {
            encode_png_rgba(&RgbaImage {
                width: 32,
                height: 32,
                pixels: [v, v, v, 255].repeat(32 * 32),
            })
            .unwrap()
        };
        assert_eq!(is_dark_frame(&solid(0)), Some(true));
        assert_eq!(is_dark_frame(&solid(255)), Some(false));
        let mut mixed = [0u8, 0, 0, 255].repeat(32 * 32);
        for px in mixed.as_chunks_mut::<4>().0.iter_mut().take(512) {
            px.copy_from_slice(&[230, 230, 230, 255]);
        }
        let mixed = encode_png_rgba(&RgbaImage {
            width: 32,
            height: 32,
            pixels: mixed,
        })
        .unwrap();
        assert_eq!(is_dark_frame(&mixed), Some(false));
        assert_eq!(is_dark_frame(b"not a png"), None);
    }

    #[test]
    fn devicectl_orientation_args_and_hinge_validation() {
        let udid = "00000000-0000-4000-8000-0000000000D4";
        let args = build_devicectl_orientation_args(udid, SimOrientation::LandscapeLeft);
        assert_eq!(
            args,
            vec![
                OsString::from("devicectl"),
                OsString::from("device"),
                OsString::from("orientation"),
                OsString::from("set"),
                OsString::from("--device"),
                OsString::from(udid),
                OsString::from("landscapeLeft"),
            ]
        );

        assert_eq!(validate_hinge_angle(0.0).unwrap(), 0.0);
        assert_eq!(validate_hinge_angle(90.0).unwrap(), 90.0);
        assert_eq!(validate_hinge_angle(180.0).unwrap(), 180.0);
        assert!(validate_hinge_angle(-0.1).is_err());
        assert!(validate_hinge_angle(180.1).is_err());
        assert!(validate_hinge_angle(f64::NAN).is_err());
        assert!(validate_hinge_angle(f64::INFINITY).is_err());

        assert_eq!(classify_hinge_posture(0.0), "folded");
        assert_eq!(classify_hinge_posture(90.0), "half-folded");
        assert_eq!(classify_hinge_posture(180.0), "unfolded");

        assert!(displays_output_indicates_foldable(
            "    (3) LCD-1:\n        Screen ID: 3\n        Device Name: primary-1\n"
        ));
        assert!(!displays_output_indicates_foldable(
            "    (1) LCD:\n        Screen ID: 1\n        Device Name: primary\n"
        ));
        // A display name that merely mentions primary-1 elsewhere is not a foldable.
        assert!(!displays_output_indicates_foldable(
            "Port: primary-1 (Main Screen 1)"
        ));
    }

    #[test]
    fn hinge_posture_state_is_idempotent_within_same_boot_and_resets_across_reboots() {
        use crate::device_state::{FieldValue, LedgerStore};
        let td = tempfile::tempdir().unwrap();
        let store = LedgerStore::new(td.path());
        let udid = "00000000-0000-4000-8000-0000000000A1";
        let hinge = |token: &str| store.load(udid, token).last_known.hinge_deg;
        assert_eq!(hinge("boot-1"), None);
        assert!(!is_hinge_already_at_target(None, 0.0));

        store
            .update(udid, "boot-1", |l| {
                l.record(None, FieldValue::HingeDeg(0.0), "sim hinge", 1)
            })
            .unwrap();
        let loaded = hinge("boot-1");
        assert_eq!(loaded, Some(0.0));
        assert!(is_hinge_already_at_target(loaded, 0.0));
        assert!(!is_hinge_already_at_target(loaded, 180.0));

        // Different simulator boot session invalidates stale posture state.
        assert_eq!(hinge("boot-2"), None);

        // Default iPhone Duo display follows active hinge posture: unfolded -> inner (`primary-1`),
        // folded or unknown -> cover (`primary`).
        assert_eq!(
            default_duo_display_for_hinge_angle(None),
            SimDisplayTarget::Primary
        );
        assert_eq!(
            default_duo_display_for_hinge_angle(Some(0.0)),
            SimDisplayTarget::Primary
        );
        assert_eq!(
            default_duo_display_for_hinge_angle(Some(15.0)),
            SimDisplayTarget::Primary
        );
        assert_eq!(
            default_duo_display_for_hinge_angle(Some(90.0)),
            SimDisplayTarget::Primary1
        );
        assert_eq!(
            default_duo_display_for_hinge_angle(Some(180.0)),
            SimDisplayTarget::Primary1
        );
        assert_eq!(
            default_duo_display_for_hinge_angle(Some(f64::NAN)),
            SimDisplayTarget::Primary
        );
    }
}
